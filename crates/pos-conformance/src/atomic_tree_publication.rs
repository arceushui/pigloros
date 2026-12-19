//! Descriptor-relative atomic publication of a file tree.
//!
//! The destination's parent directory is opened and validated first. The tree is then written into
//! a private staging directory, verified against the expected files, and renamed into place
//! without replacing an existing destination. Only Linux is supported; other targets refuse every
//! open with [`AtomicPublicationErrorV1::Unsupported`].

use std::path::Path;
use thiserror::Error;

/// Why an atomic tree publication was refused.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum AtomicPublicationErrorV1 {
    /// The destination already exists.
    #[error("destination already exists")]
    DestinationExists,
    /// A directory is not private to the effective user, or changed while in use.
    #[error("untrusted output directory")]
    UntrustedDirectory,
    /// A symbolic link was found where a directory or file was required.
    #[error("symbolic link detected in output path")]
    SymlinkDetected,
    /// The platform or file system cannot publish atomically.
    #[error("atomic publication is unsupported")]
    Unsupported,
    /// A write or synchronization failed.
    #[error("durability synchronization failed")]
    DurabilitySyncFailed,
    /// A staged file does not match the bytes that were written.
    #[error("staged content mismatch")]
    ContentMismatch,
    /// A file path is empty or has a component other than a plain name.
    #[error("invalid relative path")]
    InvalidRelativePath,
    /// The destination has no final path component.
    #[error("invalid destination")]
    InvalidDestination,
}

/// One file of a tree to publish.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TreeFileV1<'a> {
    /// Path below the destination, made only of plain names.
    pub relative_path: &'a Path,
    /// File content.
    pub bytes: &'a [u8],
}

/// The validated parent directory of a publication destination.
#[derive(Debug)]
pub struct AtomicTreeParentV1 {
    #[cfg(target_os = "linux")]
    parent: std::os::fd::OwnedFd,
    #[cfg(target_os = "linux")]
    destination_name: std::ffi::CString,
    #[cfg(target_os = "linux")]
    parent_identity: linux::DirectoryIdentity,
}

impl AtomicTreeParentV1 {
    /// Opens and validates the parent of `destination` before any output is computed, so that an
    /// unusable destination is rejected early.
    ///
    /// # Errors
    ///
    /// Returns [`AtomicPublicationErrorV1::InvalidDestination`] when the destination has no final
    /// component, and an untrusted-directory, symbolic-link or unsupported refusal when the parent
    /// cannot be opened as a private directory of the effective user. Always
    /// [`AtomicPublicationErrorV1::Unsupported`] on targets other than Linux.
    pub fn open(destination: &Path) -> Result<Self, AtomicPublicationErrorV1> {
        #[cfg(target_os = "linux")]
        {
            linux::open_parent(destination)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = destination;
            Err(AtomicPublicationErrorV1::Unsupported)
        }
    }
}

/// Publishes `files` as the new directory named by the destination of `parent`.
///
/// # Errors
///
/// Returns the refusal that stopped the publication. On every error nothing is left at the
/// destination and the staging directory is removed.
pub fn publish_tree_v1(
    parent: AtomicTreeParentV1,
    files: &[TreeFileV1<'_>],
) -> Result<(), AtomicPublicationErrorV1> {
    #[cfg(target_os = "linux")]
    {
        linux::publish_tree(parent, files)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (parent, files);
        Err(AtomicPublicationErrorV1::Unsupported)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{AtomicPublicationErrorV1 as PublicationError, AtomicTreeParentV1, TreeFileV1};
    use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, RenameFlags, ResolveFlags, CWD};
    use rustix::io::Errno;
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::{CStr, CString, OsStr, OsString};
    use std::fs::File;
    use std::io::{Read as _, Write as _};
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path};

    struct AtomicPublication {
        parent: OwnedFd,
        staging: OwnedFd,
        staging_name: CString,
        destination_name: CString,
        parent_identity: DirectoryIdentity,
        staging_identity: DirectoryIdentity,
        staging_present: bool,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) struct DirectoryIdentity {
        device: u64,
        inode: u64,
    }

    #[derive(Clone, Copy, Eq, PartialEq)]
    struct FileIdentity {
        device: u64,
        inode: u64,
    }

    struct RelativeFilePath {
        components: Vec<OsString>,
    }

    impl RelativeFilePath {
        fn directories(&self) -> &[OsString] {
            &self.components[..self.components.len() - 1]
        }

        fn file_name(&self) -> &OsStr {
            &self.components[self.components.len() - 1]
        }
    }

    struct ValidatedFile<'a> {
        path: RelativeFilePath,
        file: TreeFileV1<'a>,
    }

    #[derive(Default)]
    struct ExpectedDirectory<'a> {
        directories: BTreeMap<Vec<u8>, Self>,
        files: BTreeMap<Vec<u8>, TreeFileV1<'a>>,
    }

    struct VerifiedPublication<'a, 'f> {
        publication: AtomicPublication,
        files: &'f [ValidatedFile<'a>],
    }

    pub(super) fn open_parent(destination: &Path) -> Result<AtomicTreeParentV1, PublicationError> {
        destination
            .file_name()
            .and_then(|name| CString::new(name.as_bytes()).ok())
            .ok_or(PublicationError::InvalidDestination)
            .and_then(|destination_name| {
                let parent_path = destination
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                open_trusted_parent(parent_path, effective_uid()).map(
                    |(parent, parent_identity)| AtomicTreeParentV1 {
                        parent,
                        destination_name,
                        parent_identity,
                    },
                )
            })
    }

    impl AtomicTreeParentV1 {
        fn stage(self) -> Result<AtomicPublication, PublicationError> {
            let Self {
                parent,
                destination_name,
                parent_identity,
            } = self;
            create_private_staging(&parent, parent_identity, effective_uid()).map(
                |(staging_name, staging, staging_identity)| AtomicPublication {
                    parent,
                    staging,
                    staging_name,
                    destination_name,
                    parent_identity,
                    staging_identity,
                    staging_present: true,
                },
            )
        }
    }

    impl AtomicPublication {
        fn write_file(&self, file: &ValidatedFile<'_>) -> Result<(), PublicationError> {
            let path = &file.path;
            self.write_parent(path.directories()).and_then(|directory| {
                let flags = OFlags::WRONLY
                    .union(OFlags::CREATE)
                    .union(OFlags::EXCL)
                    .union(OFlags::CLOEXEC)
                    .union(OFlags::NOFOLLOW);
                open_at2(
                    &directory,
                    path.file_name(),
                    flags,
                    Mode::from_raw_mode(0o600),
                    ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS),
                )
                .and_then(|fd| {
                    let mut staged: File = fd.into();
                    staged
                        .write_all(file.file.bytes)
                        .map_err(|_| PublicationError::DurabilitySyncFailed)
                        .and_then(|()| fs::fsync(&staged).map_err(sync_error))
                        .and_then(|()| fs::fsync(&directory).map_err(sync_error))
                })
            })
        }

        fn write_parent(&self, directories: &[OsString]) -> Result<OwnedFd, PublicationError> {
            duplicate_fd(&self.staging).and_then(|directory| {
                directories.iter().try_fold(directory, |directory, name| {
                    open_or_create_directory(&directory, name)
                })
            })
        }

        fn verify_and_sync(&self, files: &[ValidatedFile<'_>]) -> Result<(), PublicationError> {
            verify_directory_closure(&self.staging, &ExpectedDirectory::from_files(files))
                .and_then(|()| fs::fsync(&self.staging).map_err(sync_error))
        }

        fn abort(&mut self) -> Result<(), PublicationError> {
            if !self.staging_present {
                return Ok(());
            }
            remove_staging_tree(
                &self.parent,
                self.parent_identity,
                &self.staging_name,
                self.staging_identity,
                effective_uid(),
            )?;
            self.staging_present = false;
            Ok(())
        }
    }

    impl VerifiedPublication<'_, '_> {
        fn publish(self) -> Result<(), PublicationError> {
            let Self {
                mut publication,
                files,
            } = self;
            let result = publication
                .revalidate_for_publish()
                .and_then(|()| publication.verify_and_sync(files))
                .and_then(|()| publication.revalidate_for_publish())
                .and_then(|()| {
                    fs::renameat_with(
                        &publication.parent,
                        publication.staging_name.as_c_str(),
                        &publication.parent,
                        publication.destination_name.as_c_str(),
                        RenameFlags::NOREPLACE,
                    )
                    .map_err(map_publish_error)
                    .and_then(|()| {
                        publication.staging_present = false;
                        fs::fsync(&publication.parent).map_err(sync_error)
                    })
                });
            match result {
                Ok(()) => Ok(()),
                Err(error) => publication.abort().and(Err(error)),
            }
        }
    }

    impl Drop for AtomicPublication {
        fn drop(&mut self) {
            drop(self.abort());
        }
    }

    pub(super) fn publish_tree(
        parent: AtomicTreeParentV1,
        files: &[TreeFileV1<'_>],
    ) -> Result<(), PublicationError> {
        files
            .iter()
            .map(|file| {
                relative_file_path(file.relative_path)
                    .map(|path| ValidatedFile { path, file: *file })
            })
            .collect::<Result<Vec<_>, _>>()
            .and_then(|files| {
                parent.stage().and_then(|mut publication| {
                    let result = files
                        .iter()
                        .try_for_each(|file| publication.write_file(file));
                    match result {
                        Ok(()) => VerifiedPublication {
                            publication,
                            files: &files,
                        }
                        .publish(),
                        Err(error) => publication.abort().and(Err(error)),
                    }
                })
            })
    }

    fn open_trusted_parent(
        parent: &Path,
        effective_uid: u32,
    ) -> Result<(OwnedFd, DirectoryIdentity), PublicationError> {
        CString::new(parent.as_os_str().as_bytes())
            .map_err(|_| PublicationError::UntrustedDirectory)
            .and_then(|parent| {
                open_at2(
                    CWD,
                    &parent,
                    OFlags::RDONLY
                        .union(OFlags::DIRECTORY)
                        .union(OFlags::CLOEXEC),
                    Mode::empty(),
                    ResolveFlags::NO_SYMLINKS,
                )
            })
            .and_then(|parent| {
                trusted_parent_identity(&parent, effective_uid).map(|identity| (parent, identity))
            })
    }

    fn create_private_staging(
        parent: &OwnedFd,
        parent_identity: DirectoryIdentity,
        effective_uid: u32,
    ) -> Result<(CString, OwnedFd, DirectoryIdentity), PublicationError> {
        revalidate_parent(parent, effective_uid).and_then(|()| {
            random_staging_name().and_then(|name| {
                fs::mkdirat(parent, name.as_c_str(), Mode::from_raw_mode(0o700))
                    .map_err(map_open_error)
                    .and_then(|()| {
                        configure_private_staging(parent, &name, parent_identity, effective_uid)
                    })
            })
        })
    }

    fn configure_private_staging(
        parent: &OwnedFd,
        staging_name: &CString,
        parent_identity: DirectoryIdentity,
        effective_uid: u32,
    ) -> Result<(CString, OwnedFd, DirectoryIdentity), PublicationError> {
        configure_staging_descriptor(parent, staging_name, parent_identity, effective_uid)
            .map(|(staging, identity)| (staging_name.clone(), staging, identity))
            .inspect_err(|_| drop(unlink_empty_directory(parent, staging_name)))
    }

    fn configure_staging_descriptor(
        parent: &OwnedFd,
        staging_name: &CStr,
        parent_identity: DirectoryIdentity,
        effective_uid: u32,
    ) -> Result<(OwnedFd, DirectoryIdentity), PublicationError> {
        open_directory(parent, staging_name).and_then(|staging| {
            fs::fchmod(&staging, Mode::from_raw_mode(0o700))
                .map_err(|_| PublicationError::DurabilitySyncFailed)
                .and_then(|()| fs::fsync(&staging).map_err(sync_error))
                .and_then(|()| {
                    staging_identity(
                        parent,
                        staging_name,
                        &staging,
                        parent_identity,
                        effective_uid,
                    )
                })
                .map(|identity| (staging, identity))
        })
    }

    fn random_staging_name() -> Result<CString, PublicationError> {
        let mut random = [0_u8; 16];
        File::open("/dev/urandom")
            .and_then(|mut source| source.read_exact(&mut random))
            .map_err(|_| PublicationError::Unsupported)
            .and_then(|()| {
                let suffix = blake3::hash(&random).to_hex();
                CString::new(format!(".pigloros-conformance-staging-{suffix}"))
                    .map_err(|_| PublicationError::Unsupported)
            })
    }

    fn relative_file_path(path: &Path) -> Result<RelativeFilePath, PublicationError> {
        path.components()
            .map(|component| match component {
                Component::Normal(name) => Some(name.to_os_string()),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()
            .filter(|components| !components.is_empty())
            .map(|components| RelativeFilePath { components })
            .ok_or(PublicationError::InvalidRelativePath)
    }

    impl<'a> ExpectedDirectory<'a> {
        fn from_files(files: &[ValidatedFile<'a>]) -> Self {
            files.iter().fold(Self::default(), |mut expected, file| {
                expected.insert_components(
                    file.path.directories(),
                    file.path.file_name(),
                    file.file,
                );
                expected
            })
        }

        fn insert_components(
            &mut self,
            directories: &[OsString],
            file_name: &OsStr,
            file: TreeFileV1<'a>,
        ) {
            let Some((directory, remaining)) = directories.split_first() else {
                self.files.insert(file_name.as_bytes().to_vec(), file);
                return;
            };
            self.directories
                .entry(directory.as_bytes().to_vec())
                .or_default()
                .insert_components(remaining, file_name, file);
        }
    }

    fn verify_directory_closure(
        directory: &OwnedFd,
        expected: &ExpectedDirectory<'_>,
    ) -> Result<(), PublicationError> {
        Dir::read_from(directory)
            .map_err(map_open_error)
            .and_then(|mut entries| {
                let mut seen = BTreeSet::new();
                entries
                    .try_for_each(|entry| {
                        entry.map_err(map_open_error).and_then(|entry| {
                            let name = entry.file_name();
                            if name.to_bytes() == b"." || name.to_bytes() == b".." {
                                return Ok(());
                            }
                            let name_bytes = name.to_bytes();
                            seen.insert(name_bytes.to_vec());
                            expected.directories.get(name_bytes).map_or_else(
                                || {
                                    expected.files.get(name_bytes).map_or_else(
                                        || reject_unexpected_entry(directory, name),
                                        |file| verify_expected_file(directory, name, *file),
                                    )
                                },
                                |child| verify_expected_directory(directory, name, child),
                            )
                        })
                    })
                    .and_then(|()| verify_all_expected_entries_seen(expected, &seen))
            })
    }

    fn verify_all_expected_entries_seen(
        expected: &ExpectedDirectory<'_>,
        seen: &BTreeSet<Vec<u8>>,
    ) -> Result<(), PublicationError> {
        let expected_count = expected.directories.len() + expected.files.len();
        let all_directories_seen = expected
            .directories
            .keys()
            .all(|name| seen.contains(name.as_slice()));
        let all_files_seen = expected
            .files
            .keys()
            .all(|name| seen.contains(name.as_slice()));
        if seen.len() == expected_count && all_directories_seen && all_files_seen {
            Ok(())
        } else {
            Err(PublicationError::UntrustedDirectory)
        }
    }

    fn reject_unexpected_entry(directory: &OwnedFd, name: &CStr) -> Result<(), PublicationError> {
        fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(map_open_error)
            .and_then(|metadata| {
                if FileType::from_raw_mode(metadata.st_mode) == FileType::Symlink {
                    Err(PublicationError::SymlinkDetected)
                } else {
                    Err(PublicationError::UntrustedDirectory)
                }
            })
    }

    fn verify_expected_directory(
        parent: &OwnedFd,
        name: &CStr,
        expected: &ExpectedDirectory<'_>,
    ) -> Result<(), PublicationError> {
        named_directory_identity(parent, name).and_then(|named_identity| {
            open_directory(parent, name).and_then(|directory| {
                descriptor_directory_identity(&directory)
                    .and_then(|opened_identity| {
                        require_unchanged_identity(&opened_identity, &named_identity)
                            .and_then(|()| verify_directory_closure(&directory, expected))
                    })
                    .and_then(|()| named_directory_identity(parent, name))
                    .and_then(|current_named_identity| {
                        descriptor_directory_identity(&directory).and_then(
                            |current_opened_identity| {
                                require_unchanged_identity(&current_named_identity, &named_identity)
                                    .and_then(|()| {
                                        require_unchanged_identity(
                                            &current_opened_identity,
                                            &named_identity,
                                        )
                                    })
                            },
                        )
                    })
            })
        })
    }

    fn require_unchanged_identity<Identity: Eq>(
        actual: &Identity,
        expected: &Identity,
    ) -> Result<(), PublicationError> {
        if actual == expected {
            Ok(())
        } else {
            Err(PublicationError::UntrustedDirectory)
        }
    }

    fn named_directory_identity(
        parent: &OwnedFd,
        name: &CStr,
    ) -> Result<DirectoryIdentity, PublicationError> {
        fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(map_open_error)
            .and_then(private_directory_identity)
    }

    fn descriptor_directory_identity(
        directory: &OwnedFd,
    ) -> Result<DirectoryIdentity, PublicationError> {
        fs::fstat(directory)
            .map_err(map_open_error)
            .and_then(private_directory_identity)
    }

    fn private_directory_identity(
        metadata: rustix::fs::Stat,
    ) -> Result<DirectoryIdentity, PublicationError> {
        directory_entry_identity(metadata).and_then(|identity| {
            let mode = Mode::from_raw_mode(metadata.st_mode);
            if metadata.st_uid != effective_uid() || mode != Mode::RWXU {
                return Err(PublicationError::UntrustedDirectory);
            }
            Ok(identity)
        })
    }

    fn directory_entry_identity(
        metadata: rustix::fs::Stat,
    ) -> Result<DirectoryIdentity, PublicationError> {
        let file_type = FileType::from_raw_mode(metadata.st_mode);
        if file_type == FileType::Directory {
            return Ok(directory_identity(metadata));
        }
        Err(non_directory_error(file_type))
    }

    #[inline(never)]
    fn non_directory_error(file_type: FileType) -> PublicationError {
        if file_type == FileType::Symlink {
            PublicationError::SymlinkDetected
        } else {
            PublicationError::UntrustedDirectory
        }
    }

    fn verify_expected_file(
        parent: &OwnedFd,
        name: &CStr,
        expected: TreeFileV1<'_>,
    ) -> Result<(), PublicationError> {
        i64::try_from(expected.bytes.len())
            .map_err(|_| PublicationError::ContentMismatch)
            .and_then(|expected_size| {
                open_at2(
                    parent,
                    name,
                    OFlags::RDONLY
                        .union(OFlags::CLOEXEC)
                        .union(OFlags::NOFOLLOW)
                        .union(OFlags::NONBLOCK),
                    Mode::empty(),
                    ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS),
                )
                .and_then(|fd| {
                    let mut file: File = fd.into();
                    verified_file_identity(parent, name, &file, expected_size).and_then(
                        |identity| {
                            let mut bytes = vec![0; expected.bytes.len()];
                            file.read_exact(&mut bytes)
                                .map_err(|_| PublicationError::ContentMismatch)
                                .and_then(|()| {
                                    verified_file_identity(parent, name, &file, expected_size)
                                })
                                .and_then(|current_identity| {
                                    require_unchanged_identity(&current_identity, &identity)
                                        .and_then(|()| verify_staged_bytes(expected, &bytes))
                                })
                        },
                    )
                })
            })
    }

    fn verified_file_identity<Fd: std::os::fd::AsFd>(
        parent: &OwnedFd,
        name: &CStr,
        file: Fd,
        expected_size: i64,
    ) -> Result<FileIdentity, PublicationError> {
        fs::fstat(file)
            .map_err(map_open_error)
            .and_then(|metadata| regular_file_identity(metadata, expected_size))
            .and_then(|descriptor_identity| {
                fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(map_open_error)
                    .and_then(|metadata| regular_file_identity(metadata, expected_size))
                    .and_then(|named_identity| {
                        require_unchanged_identity(&descriptor_identity, &named_identity)
                            .map(|()| descriptor_identity)
                    })
            })
    }

    fn regular_file_identity(
        metadata: rustix::fs::Stat,
        expected_size: i64,
    ) -> Result<FileIdentity, PublicationError> {
        if FileType::from_raw_mode(metadata.st_mode) != FileType::RegularFile {
            return Err(PublicationError::UntrustedDirectory);
        }
        if metadata.st_size != expected_size {
            return Err(PublicationError::ContentMismatch);
        }
        Ok(FileIdentity {
            device: metadata.st_dev,
            inode: metadata.st_ino,
        })
    }

    fn verify_staged_bytes(expected: TreeFileV1<'_>, bytes: &[u8]) -> Result<(), PublicationError> {
        if bytes == expected.bytes {
            Ok(())
        } else {
            Err(PublicationError::ContentMismatch)
        }
    }

    fn open_or_create_directory(
        parent: &OwnedFd,
        name: &OsStr,
    ) -> Result<OwnedFd, PublicationError> {
        match fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(error) => return Err(map_open_error(error)),
        }
        fs::fsync(parent)
            .map_err(sync_error)
            .and_then(|()| open_directory(parent, name))
    }

    fn open_directory<PathArg: rustix::path::Arg>(
        parent: &OwnedFd,
        name: PathArg,
    ) -> Result<OwnedFd, PublicationError> {
        open_at2(
            parent,
            name,
            OFlags::RDONLY
                .union(OFlags::DIRECTORY)
                .union(OFlags::CLOEXEC),
            Mode::empty(),
            ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS),
        )
    }

    fn duplicate_fd(fd: &OwnedFd) -> Result<OwnedFd, PublicationError> {
        rustix::io::dup(fd).map_err(|_| PublicationError::UntrustedDirectory)
    }

    fn open_at2<Fd: std::os::fd::AsFd, PathArg: rustix::path::Arg>(
        directory_fd: Fd,
        path: PathArg,
        flags: OFlags,
        mode: Mode,
        resolve: ResolveFlags,
    ) -> Result<OwnedFd, PublicationError> {
        fs::openat2(directory_fd, path, flags, mode, resolve).map_err(map_open_error)
    }

    fn effective_uid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn trusted_parent_identity(
        parent: &OwnedFd,
        effective_uid: u32,
    ) -> Result<DirectoryIdentity, PublicationError> {
        fs::fstat(parent)
            .map_err(map_open_error)
            .and_then(|metadata| validate_trusted_parent(metadata, effective_uid))
    }

    fn validate_trusted_parent(
        metadata: rustix::fs::Stat,
        effective_uid: u32,
    ) -> Result<DirectoryIdentity, PublicationError> {
        let mode = Mode::from_raw_mode(metadata.st_mode);
        let writable_by_others = mode.intersects(Mode::WGRP.union(Mode::WOTH));
        let owned_directory = (FileType::from_raw_mode(metadata.st_mode), metadata.st_uid)
            == (FileType::Directory, effective_uid);
        let owner_usable = mode.contains(Mode::WUSR.union(Mode::XUSR));
        let others_confined = !writable_by_others || mode.contains(Mode::SVTX);
        if owned_directory && owner_usable && others_confined {
            Ok(directory_identity(metadata))
        } else {
            Err(PublicationError::UntrustedDirectory)
        }
    }

    const fn directory_identity(metadata: rustix::fs::Stat) -> DirectoryIdentity {
        DirectoryIdentity {
            device: metadata.st_dev,
            inode: metadata.st_ino,
        }
    }

    fn revalidate_parent(parent: &OwnedFd, effective_uid: u32) -> Result<(), PublicationError> {
        trusted_parent_identity(parent, effective_uid).map(|_| ())
    }

    fn staging_identity(
        parent: &OwnedFd,
        staging_name: &CStr,
        staging: &OwnedFd,
        parent_identity: DirectoryIdentity,
        effective_uid: u32,
    ) -> Result<DirectoryIdentity, PublicationError> {
        fs::statat(parent, staging_name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(map_open_error)
            .and_then(|named_metadata| {
                fs::fstat(staging)
                    .map_err(map_open_error)
                    .and_then(|retained_metadata| {
                        let named_identity = validate_private_staging(
                            named_metadata,
                            parent_identity,
                            effective_uid,
                        )?;
                        let retained_identity = validate_private_staging(
                            retained_metadata,
                            parent_identity,
                            effective_uid,
                        )?;
                        if named_identity == retained_identity {
                            Ok(named_identity)
                        } else {
                            Err(PublicationError::UntrustedDirectory)
                        }
                    })
            })
    }

    fn validate_private_staging(
        metadata: rustix::fs::Stat,
        parent_identity: DirectoryIdentity,
        effective_uid: u32,
    ) -> Result<DirectoryIdentity, PublicationError> {
        let mode = Mode::from_raw_mode(metadata.st_mode);
        if FileType::from_raw_mode(metadata.st_mode) != FileType::Directory
            || metadata.st_uid != effective_uid
            || metadata.st_dev != parent_identity.device
            || mode != Mode::RWXU
        {
            return Err(PublicationError::UntrustedDirectory);
        }
        Ok(directory_identity(metadata))
    }

    impl AtomicPublication {
        fn revalidate_for_publish(&self) -> Result<(), PublicationError> {
            revalidate_parent(&self.parent, effective_uid()).and_then(|()| {
                staging_identity(
                    &self.parent,
                    self.staging_name.as_c_str(),
                    &self.staging,
                    self.parent_identity,
                    effective_uid(),
                )
                .map(|_| ())
            })
        }
    }

    fn remove_staging_tree(
        parent: &OwnedFd,
        parent_identity: DirectoryIdentity,
        staging_name: &CStr,
        staging_identity_expected: DirectoryIdentity,
        effective_uid: u32,
    ) -> Result<(), PublicationError> {
        revalidate_parent(parent, effective_uid).and_then(|()| {
            open_directory(parent, staging_name).and_then(|staging| {
                staging_identity(
                    parent,
                    staging_name,
                    &staging,
                    parent_identity,
                    effective_uid,
                )
                .and_then(|actual_identity| {
                    if actual_identity == staging_identity_expected {
                        remove_directory_contents(&staging)
                            .and_then(|()| unlink_empty_directory(parent, staging_name))
                    } else {
                        Err(PublicationError::UntrustedDirectory)
                    }
                })
            })
        })
    }

    fn unlink_empty_directory(parent: &OwnedFd, name: &CStr) -> Result<(), PublicationError> {
        fs::unlinkat(parent, name, AtFlags::REMOVEDIR)
            .map_err(map_open_error)
            .and_then(|()| fs::fsync(parent).map_err(sync_error))
    }

    fn remove_directory_contents(directory: &OwnedFd) -> Result<(), PublicationError> {
        Dir::read_from(directory)
            .map_err(map_open_error)
            .and_then(|mut entries| {
                entries.try_for_each(|entry| {
                    entry
                        .map_err(map_open_error)
                        .and_then(|entry| remove_directory_entry(directory, entry.file_name()))
                })
            })
    }

    fn remove_directory_entry(directory: &OwnedFd, name: &CStr) -> Result<(), PublicationError> {
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            return Ok(());
        }
        fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(map_open_error)
            .and_then(|metadata| match FileType::from_raw_mode(metadata.st_mode) {
                FileType::Directory => open_directory(directory, name).and_then(|child| {
                    remove_directory_contents(&child)
                        .and_then(|()| {
                            fs::unlinkat(directory, name, AtFlags::REMOVEDIR)
                                .map_err(map_open_error)
                        })
                        .and_then(|()| fs::fsync(directory).map_err(sync_error))
                }),
                FileType::RegularFile => open_at2(
                    directory,
                    name,
                    OFlags::RDONLY
                        .union(OFlags::CLOEXEC)
                        .union(OFlags::NOFOLLOW),
                    Mode::empty(),
                    ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS),
                )
                .and_then(|file| {
                    fs::fstat(&file)
                        .map_err(map_open_error)
                        .and_then(|file_metadata| {
                            if FileType::from_raw_mode(file_metadata.st_mode)
                                == FileType::RegularFile
                            {
                                fs::unlinkat(directory, name, AtFlags::empty())
                                    .map_err(map_open_error)
                                    .and_then(|()| fs::fsync(directory).map_err(sync_error))
                            } else {
                                Err(PublicationError::UntrustedDirectory)
                            }
                        })
                }),
                FileType::Symlink => Err(PublicationError::SymlinkDetected),
                _ => Err(PublicationError::UntrustedDirectory),
            })
    }

    const fn sync_error(_: Errno) -> PublicationError {
        PublicationError::DurabilitySyncFailed
    }

    const fn map_open_error(error: Errno) -> PublicationError {
        map_atomic_error(AtomicOperation::Open, error)
    }

    const fn map_publish_error(error: Errno) -> PublicationError {
        map_atomic_error(AtomicOperation::Publish, error)
    }

    #[derive(Clone, Copy)]
    enum AtomicOperation {
        Open,
        Publish,
    }

    const fn map_atomic_error(operation: AtomicOperation, error: Errno) -> PublicationError {
        match (operation, error) {
            (AtomicOperation::Publish, Errno::EXIST) => PublicationError::DestinationExists,
            (AtomicOperation::Open, Errno::LOOP) => PublicationError::SymlinkDetected,
            (_, Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP | Errno::XDEV) => {
                PublicationError::Unsupported
            }
            (AtomicOperation::Open | AtomicOperation::Publish, _) => {
                PublicationError::UntrustedDirectory
            }
        }
    }

    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    mod tests {
        use super::*;

        #[test]
        fn directory_identity_rejects_non_directories() -> Result<(), PublicationError> {
            let directory =
                fs::statat(CWD, Path::new("."), AtFlags::empty()).map_err(map_open_error)?;
            assert!(directory_entry_identity(directory).is_ok());

            let regular_file = fs::statat(CWD, Path::new("/dev/null"), AtFlags::empty())
                .map_err(map_open_error)?;
            assert!(matches!(
                directory_entry_identity(regular_file),
                Err(PublicationError::UntrustedDirectory)
            ));

            let symlink = fs::statat(CWD, Path::new("/proc/self/fd/0"), AtFlags::SYMLINK_NOFOLLOW)
                .map_err(map_open_error)?;
            assert!(matches!(
                private_directory_identity(symlink),
                Err(PublicationError::SymlinkDetected)
            ));
            assert!(matches!(
                non_directory_error(FileType::Symlink),
                PublicationError::SymlinkDetected
            ));
            assert!(matches!(
                non_directory_error(FileType::RegularFile),
                PublicationError::UntrustedDirectory
            ));
            Ok(())
        }

        fn proc_self() -> Result<OwnedFd, PublicationError> {
            fs::open(
                "/proc/self",
                OFlags::RDONLY
                    .union(OFlags::DIRECTORY)
                    .union(OFlags::CLOEXEC),
                Mode::empty(),
            )
            .map_err(map_open_error)
        }

        #[test]
        fn unexpected_entries_are_classified_by_type() -> Result<(), PublicationError> {
            let directory = proc_self()?;
            assert!(matches!(
                reject_unexpected_entry(&directory, c"exe"),
                Err(PublicationError::SymlinkDetected)
            ));
            assert!(matches!(
                reject_unexpected_entry(&directory, c"fd"),
                Err(PublicationError::UntrustedDirectory)
            ));
            Ok(())
        }

        #[test]
        fn removal_refuses_entries_that_are_not_files_or_directories(
        ) -> Result<(), PublicationError> {
            let directory = proc_self()?;
            assert!(remove_directory_entry(&directory, c".").is_ok());
            assert!(matches!(
                remove_directory_entry(&directory, c"exe"),
                Err(PublicationError::SymlinkDetected)
            ));
            let devices = fs::open(
                "/dev",
                OFlags::RDONLY
                    .union(OFlags::DIRECTORY)
                    .union(OFlags::CLOEXEC),
                Mode::empty(),
            )
            .map_err(map_open_error)?;
            assert!(matches!(
                remove_directory_entry(&devices, c"null"),
                Err(PublicationError::UntrustedDirectory)
            ));
            Ok(())
        }

        #[test]
        fn staged_content_must_match_and_every_entry_must_be_seen() {
            let file = TreeFileV1 {
                relative_path: Path::new("a"),
                bytes: b"abc",
            };
            assert!(verify_staged_bytes(file, b"abc").is_ok());
            assert!(matches!(
                verify_staged_bytes(file, b"abd"),
                Err(PublicationError::ContentMismatch)
            ));

            let mut expected = ExpectedDirectory::default();
            expected.files.insert(b"a".to_vec(), file);
            let mut seen = BTreeSet::new();
            assert!(matches!(
                verify_all_expected_entries_seen(&expected, &seen),
                Err(PublicationError::UntrustedDirectory)
            ));
            seen.insert(b"a".to_vec());
            assert!(verify_all_expected_entries_seen(&expected, &seen).is_ok());
            seen.insert(b"extra".to_vec());
            assert!(matches!(
                verify_all_expected_entries_seen(&expected, &seen),
                Err(PublicationError::UntrustedDirectory)
            ));
        }

        // The live-staging tests reach this mkdirat failure only when their SIGSTOP lands
        // before the materializer creates the provider directories, so cover it here on
        // every run: a parent that is not a directory fails mkdirat with ENOTDIR.
        #[test]
        fn directory_creation_failure_is_untrusted() -> Result<(), PublicationError> {
            let parent = fs::open(
                "/dev/null",
                OFlags::RDONLY.union(OFlags::CLOEXEC),
                Mode::empty(),
            )
            .map_err(map_open_error)?;
            assert!(matches!(
                open_or_create_directory(&parent, OsStr::new("child")),
                Err(PublicationError::UntrustedDirectory)
            ));
            Ok(())
        }

        type TestResult = Result<(), Box<dyn std::error::Error>>;

        struct Scratch {
            root: std::path::PathBuf,
        }

        impl Scratch {
            fn new() -> Result<Self, std::io::Error> {
                use std::os::unix::fs::DirBuilderExt as _;
                use std::sync::atomic::{AtomicUsize, Ordering};
                static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
                let root = std::env::temp_dir().join(format!(
                    "pigloros-atomic-unit-{}-{}",
                    std::process::id(),
                    SEQUENCE.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::DirBuilder::new().mode(0o700).create(&root)?;
                Ok(Self { root })
            }

            fn path(&self) -> &Path {
                &self.root
            }

            fn open(&self) -> Result<OwnedFd, PublicationError> {
                fs::open(
                    &self.root,
                    OFlags::RDONLY
                        .union(OFlags::DIRECTORY)
                        .union(OFlags::CLOEXEC),
                    Mode::empty(),
                )
                .map_err(map_open_error)
            }

            fn private_directory(&self, name: &str) -> Result<std::path::PathBuf, std::io::Error> {
                let path = self.root.join(name);
                std::fs::create_dir(&path)?;
                set_mode(&path, 0o700)?;
                Ok(path)
            }
        }

        impl Drop for Scratch {
            fn drop(&mut self) {
                drop(set_mode(&self.root, 0o700));
                drop(std::fs::remove_dir_all(&self.root));
            }
        }

        fn set_mode(path: &Path, mode: u32) -> Result<(), std::io::Error> {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        }

        fn entry_count(path: &Path) -> Result<usize, std::io::Error> {
            Ok(std::fs::read_dir(path)?.count())
        }

        fn directory_stat() -> Result<rustix::fs::Stat, PublicationError> {
            let mut stat =
                fs::statat(CWD, Path::new("."), AtFlags::empty()).map_err(map_open_error)?;
            stat.st_mode = FileType::Directory.as_raw_mode() | 0o700;
            Ok(stat)
        }

        #[test]
        fn private_staging_requires_every_property() -> TestResult {
            let stat = directory_stat()?;
            let parent = directory_identity(stat);
            let uid = stat.st_uid;
            assert_eq!(validate_private_staging(stat, parent, uid)?, parent);

            let mut not_a_directory = stat;
            not_a_directory.st_mode = FileType::RegularFile.as_raw_mode() | 0o700;
            let mut not_private = stat;
            not_private.st_mode = FileType::Directory.as_raw_mode() | 0o755;
            let other_device = DirectoryIdentity {
                device: parent.device.wrapping_add(1),
                inode: parent.inode,
            };
            let refused = [
                validate_private_staging(not_a_directory, parent, uid),
                validate_private_staging(not_private, parent, uid),
                validate_private_staging(stat, parent, uid.wrapping_add(1)),
                validate_private_staging(stat, other_device, uid),
            ];
            for result in refused {
                assert_eq!(result, Err(PublicationError::UntrustedDirectory));
            }
            Ok(())
        }

        #[test]
        fn a_trusted_parent_is_an_owned_directory_with_usable_modes() -> TestResult {
            let stat = directory_stat()?;
            let uid = stat.st_uid;
            let with_mode = |mode: u32| {
                let mut stat = stat;
                stat.st_mode = FileType::Directory.as_raw_mode() | mode;
                stat
            };
            for mode in [0o700, 0o755, 0o1777] {
                assert_eq!(
                    validate_trusted_parent(with_mode(mode), uid)?,
                    directory_identity(stat),
                    "{mode:o}"
                );
            }
            for mode in [0o500, 0o600, 0o770, 0o707, 0o777] {
                assert_eq!(
                    validate_trusted_parent(with_mode(mode), uid),
                    Err(PublicationError::UntrustedDirectory),
                    "{mode:o}"
                );
            }
            let mut regular = stat;
            regular.st_mode = FileType::RegularFile.as_raw_mode() | 0o700;
            assert_eq!(
                validate_trusted_parent(regular, uid),
                Err(PublicationError::UntrustedDirectory)
            );
            assert_eq!(
                validate_trusted_parent(stat, uid.wrapping_add(1)),
                Err(PublicationError::UntrustedDirectory)
            );
            Ok(())
        }

        #[test]
        fn identities_must_match() {
            assert_eq!(require_unchanged_identity(&1_u8, &1), Ok(()));
            assert_eq!(
                require_unchanged_identity(&1_u8, &2),
                Err(PublicationError::UntrustedDirectory)
            );
        }

        #[test]
        fn a_destination_without_a_directory_part_resolves_in_the_working_directory() {
            let bare = open_parent(Path::new("out")).map(|parent| parent.parent_identity);
            let dotted = open_parent(Path::new("./out")).map(|parent| parent.parent_identity);
            assert!(bare.is_ok());
            assert_eq!(bare, dotted);
        }

        fn expected_file(name: &'static str, bytes: &'static [u8]) -> TreeFileV1<'static> {
            TreeFileV1 {
                relative_path: Path::new(name),
                bytes,
            }
        }

        fn expected_tree() -> ExpectedDirectory<'static> {
            let mut nested = ExpectedDirectory::default();
            nested
                .files
                .insert(b"g".to_vec(), expected_file("d/g", b"xy"));
            let mut expected = ExpectedDirectory::default();
            expected
                .files
                .insert(b"f".to_vec(), expected_file("f", b"abc"));
            expected.directories.insert(b"d".to_vec(), nested);
            expected
        }

        fn matching_tree(scratch: &Scratch) -> Result<(), std::io::Error> {
            std::fs::write(scratch.path().join("f"), b"abc")?;
            let nested = scratch.private_directory("d")?;
            std::fs::write(nested.join("g"), b"xy")
        }

        fn closure(scratch: &Scratch) -> Result<(), PublicationError> {
            verify_directory_closure(&scratch.open()?, &expected_tree())
        }

        #[test]
        fn a_tree_that_matches_is_verified() -> TestResult {
            let scratch = Scratch::new()?;
            matching_tree(&scratch)?;
            closure(&scratch)?;
            Ok(())
        }

        fn tamper(label: &str, scratch: &Scratch) -> Result<(), std::io::Error> {
            let path = |name: &str| scratch.path().join(name);
            match label {
                "extra nested file" => std::fs::write(path("d/extra"), b""),
                "missing file" => std::fs::remove_file(path("f")),
                "same size, other bytes" => std::fs::write(path("f"), b"abd"),
                "other size" => std::fs::write(path("f"), b"abcd"),
                "directory in place of a file" => {
                    std::fs::remove_file(path("f"))?;
                    scratch.private_directory("f").map(drop)
                }
                "file in place of a directory" => {
                    std::fs::remove_dir_all(path("d"))?;
                    std::fs::write(path("d"), b"")
                }
                "directory that is not private" => set_mode(&path("d"), 0o755),
                _ => {
                    std::fs::remove_file(path("f"))?;
                    std::os::unix::fs::symlink("g", path("f"))
                }
            }
        }

        #[test]
        fn a_tree_that_differs_is_refused() -> TestResult {
            let cases = [
                ("extra nested file", PublicationError::UntrustedDirectory),
                ("missing file", PublicationError::UntrustedDirectory),
                ("same size, other bytes", PublicationError::ContentMismatch),
                ("other size", PublicationError::ContentMismatch),
                (
                    "directory in place of a file",
                    PublicationError::UntrustedDirectory,
                ),
                (
                    "file in place of a directory",
                    PublicationError::UntrustedDirectory,
                ),
                (
                    "directory that is not private",
                    PublicationError::UntrustedDirectory,
                ),
                (
                    "symbolic link in place of a file",
                    PublicationError::SymlinkDetected,
                ),
            ];
            for (label, error) in cases {
                let scratch = Scratch::new()?;
                matching_tree(&scratch)?;
                tamper(label, &scratch)?;
                assert_eq!(closure(&scratch), Err(error), "{label}");
            }
            Ok(())
        }

        #[test]
        fn every_expected_entry_must_be_seen_by_name() {
            let mut expected = ExpectedDirectory::default();
            expected
                .files
                .insert(b"f".to_vec(), expected_file("f", b""));
            expected
                .directories
                .insert(b"d".to_vec(), ExpectedDirectory::default());
            let seen = |names: &[&[u8]]| {
                let set = names.iter().map(|name| name.to_vec()).collect();
                verify_all_expected_entries_seen(&expected, &set).is_ok()
            };
            assert!(seen(&[b"d", b"f"]));
            assert!(!seen(&[b"d", b"x"]));
            assert!(!seen(&[b"f", b"x"]));
            assert!(!seen(&[b"d", b"f", b"x"]));
            assert!(!seen(&[b"d"]));
        }

        fn staged(scratch: &Scratch) -> Result<AtomicPublication, PublicationError> {
            AtomicTreeParentV1::open(&scratch.path().join("out"))?.stage()
        }

        fn staging_path(scratch: &Scratch, publication: &AtomicPublication) -> std::path::PathBuf {
            scratch
                .path()
                .join(OsStr::from_bytes(publication.staging_name.to_bytes()))
        }

        #[test]
        fn a_staged_publication_that_is_dropped_removes_its_staging_directory() -> TestResult {
            let scratch = Scratch::new()?;
            let publication = staged(&scratch)?;
            assert_eq!(entry_count(scratch.path())?, 1);
            drop(publication);
            assert_eq!(entry_count(scratch.path())?, 0);
            Ok(())
        }

        #[test]
        fn verification_refuses_a_staging_tree_that_gained_an_entry() -> TestResult {
            let scratch = Scratch::new()?;
            let publication = staged(&scratch)?;
            let files = vec![ValidatedFile {
                path: relative_file_path(Path::new("a"))?,
                file: expected_file("a", b"abc"),
            }];
            files
                .iter()
                .try_for_each(|file| publication.write_file(file))?;
            publication.verify_and_sync(&files)?;
            std::fs::write(staging_path(&scratch, &publication).join("extra"), b"")?;
            assert_eq!(
                publication.verify_and_sync(&files),
                Err(PublicationError::UntrustedDirectory)
            );
            Ok(())
        }

        #[test]
        fn publishing_revalidates_the_parent_and_the_staging_directory() -> TestResult {
            let scratch = Scratch::new()?;
            let publication = staged(&scratch)?;
            publication.revalidate_for_publish()?;
            set_mode(scratch.path(), 0o777)?;
            assert_eq!(
                publication.revalidate_for_publish(),
                Err(PublicationError::UntrustedDirectory)
            );
            set_mode(scratch.path(), 0o700)?;
            publication.revalidate_for_publish()?;
            set_mode(&staging_path(&scratch, &publication), 0o755)?;
            assert_eq!(
                publication.revalidate_for_publish(),
                Err(PublicationError::UntrustedDirectory)
            );
            Ok(())
        }
    }
}
