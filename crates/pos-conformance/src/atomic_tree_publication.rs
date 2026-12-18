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
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct AtomicTreeParentV1 {
    parent: std::os::fd::OwnedFd,
    destination_name: std::ffi::CString,
    parent_identity: linux::DirectoryIdentity,
}

/// The validated parent directory of a publication destination.
#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub enum AtomicTreeParentV1 {}

#[cfg(not(target_os = "linux"))]
impl AtomicTreeParentV1 {
    /// Opens the parent of `destination`.
    ///
    /// # Errors
    ///
    /// Always [`AtomicPublicationErrorV1::Unsupported`] on this target.
    pub fn open(_destination: &Path) -> Result<Self, AtomicPublicationErrorV1> {
        Err(AtomicPublicationErrorV1::Unsupported)
    }
}

/// Publishes `files` as the new directory named by the destination of `parent`.
///
/// # Errors
///
/// Returns the refusal that stopped the publication. On every error nothing is left at the
/// destination and the staging directory is removed.
#[cfg(target_os = "linux")]
pub fn publish_tree_v1(
    parent: AtomicTreeParentV1,
    files: &[TreeFileV1<'_>],
) -> Result<(), AtomicPublicationErrorV1> {
    linux::publish_tree(parent, files)
}

/// Publishes `files` as the new directory named by the destination of `parent`.
///
/// # Errors
///
/// Never returns on this target, because a parent cannot be opened.
#[cfg(not(target_os = "linux"))]
pub fn publish_tree_v1(
    parent: AtomicTreeParentV1,
    _files: &[TreeFileV1<'_>],
) -> Result<(), AtomicPublicationErrorV1> {
    match parent {}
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

    impl AtomicTreeParentV1 {
        /// Opens and validates the parent of `destination` before any output is computed, so that an
        /// unusable destination is rejected early.
        ///
        /// # Errors
        ///
        /// Returns [`super::AtomicPublicationErrorV1::InvalidDestination`] when the destination
        /// has no final component, and an untrusted-directory, symbolic-link or unsupported
        /// refusal when the parent cannot be opened as a private directory of the effective user.
        pub fn open(destination: &Path) -> Result<Self, PublicationError> {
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
                        |(parent, parent_identity)| Self {
                            parent,
                            destination_name,
                            parent_identity,
                        },
                    )
                })
        }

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
                        .and_then(|()| sync_fd(&staged))
                        .and_then(|()| sync_fd(&directory))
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
                .and_then(|()| sync_fd(&self.staging))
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
                        sync_fd(&publication.parent)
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
                .and_then(|()| sync_fd(&staging))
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
        sync_fd(parent).and_then(|()| open_directory(parent, name))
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
        if FileType::from_raw_mode(metadata.st_mode) != FileType::Directory
            || metadata.st_uid != effective_uid
            || !mode.contains(Mode::WUSR.union(Mode::XUSR))
            || (writable_by_others && !mode.contains(Mode::SVTX))
        {
            return Err(PublicationError::UntrustedDirectory);
        }
        Ok(directory_identity(metadata))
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
            .and_then(|()| sync_fd(parent))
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
                        .and_then(|()| sync_fd(directory))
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
                                    .and_then(|()| sync_fd(directory))
                            } else {
                                Err(PublicationError::UntrustedDirectory)
                            }
                        })
                }),
                FileType::Symlink => Err(PublicationError::SymlinkDetected),
                _ => Err(PublicationError::UntrustedDirectory),
            })
    }

    fn sync_fd<Fd: std::os::fd::AsFd>(fd: Fd) -> Result<(), PublicationError> {
        fs::fsync(fd).map_err(|_| PublicationError::DurabilitySyncFailed)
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
    }
}
