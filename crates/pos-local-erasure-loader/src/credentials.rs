use std::{
    fs::File,
    io::Read,
    os::{fd::AsFd, unix::fs::MetadataExt as _},
    path::{Component, Path, PathBuf},
};

use rustix::fs::{fgetxattr, fgetxattr_query, open, openat, Dir, Mode, OFlags};
use rustix::io::Errno;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

const ROOT_UID: u32 = 0;
const ACCESS_ACL_ATTRIBUTE: &str = "system.posix_acl_access";
const DEFAULT_ACL_ATTRIBUTE: &str = "system.posix_acl_default";
/// The attribute header and five eight-byte entries.
const ACL_BYTES: usize = 44;

const OWNED_DIRECTORY_MODE: u32 = 0o500;
const OWNED_FILE_MODE: u32 = 0o400;
const HAND_BUILT_DIRECTORY_MODE: u32 = 0o700;
/// Only test builds also accept a directory the service built for itself:
/// this crate's unit tests and consumers that enable `hand-built-credentials`
/// from their tests, which cannot create root-owned inodes.
const ACCEPTS_HAND_BUILT: bool = cfg!(any(test, feature = "hand-built-credentials"));
const GRANTED_DIRECTORY_MODE: u32 = 0o550;
const GRANTED_FILE_MODE: u32 = 0o440;
const GRANTED_DIRECTORY_PERMISSION: u16 = 0o5;
const GRANTED_FILE_PERMISSION: u16 = 0o4;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum CredentialErrorV1 {
    #[error("credential unavailable")]
    Unavailable,
    #[error("credential invalid")]
    Invalid,
}

/// The two shapes a credential directory and its files may have. A directory
/// and its files always have the same shape.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Custody {
    /// The service owns them, as systemd leaves them for a root service.
    Owned,
    /// Root owns them and each access ACL grants a non-root service alone,
    /// as systemd does where the credential file system supports ACLs.
    Granted,
}

impl Custody {
    fn of_directory(
        owner: u32,
        mode: u32,
        service_uid: u32,
        access_acl: Option<[u8; ACL_BYTES]>,
        has_no_default_acl: bool,
        accepts_hand_built: bool,
    ) -> Option<Self> {
        let mode = mode & 0o7777;
        if accepts_hand_built
            && owner == service_uid
            && mode == HAND_BUILT_DIRECTORY_MODE
            && has_no_default_acl
        {
            return Some(Self::Owned);
        }
        let (custody, private) = if service_uid == ROOT_UID {
            (Self::Owned, mode == OWNED_DIRECTORY_MODE)
        } else {
            (
                Self::Granted,
                mode == GRANTED_DIRECTORY_MODE
                    && access_acl == Some(granting_acl(service_uid, GRANTED_DIRECTORY_PERMISSION)),
            )
        };
        (owner == ROOT_UID && private && has_no_default_acl).then_some(custody)
    }

    fn admits_file(
        self,
        owner: u32,
        mode: u32,
        service_uid: u32,
        access_acl: Option<[u8; ACL_BYTES]>,
    ) -> bool {
        let mode = mode & 0o7777;
        match self {
            Self::Owned => owner == service_uid && mode == OWNED_FILE_MODE,
            Self::Granted => {
                owner == ROOT_UID
                    && mode == GRANTED_FILE_MODE
                    && access_acl == Some(granting_acl(service_uid, GRANTED_FILE_PERMISSION))
            }
        }
    }
}

/// The only access ACL accepted on a root-owned credential inode, in the
/// kernel's attribute encoding: the owner, one named user and the mask hold
/// `permission`; the owning group and others hold nothing.
fn granting_acl(service_uid: u32, permission: u16) -> [u8; ACL_BYTES] {
    const VERSION: u32 = 2;
    const UNNAMED: u32 = u32::MAX;
    const USER_OBJ: u16 = 0x01;
    const USER: u16 = 0x02;
    const GROUP_OBJ: u16 = 0x04;
    const MASK: u16 = 0x10;
    const OTHER: u16 = 0x20;
    let entries = [
        (USER_OBJ, permission, UNNAMED),
        (USER, permission, service_uid),
        (GROUP_OBJ, 0, UNNAMED),
        (MASK, permission, UNNAMED),
        (OTHER, 0, UNNAMED),
    ];
    let mut value = [0; ACL_BYTES];
    value[..4].copy_from_slice(&VERSION.to_le_bytes());
    for (slot, (tag, permission, id)) in value[4..].chunks_exact_mut(8).zip(entries) {
        slot[..2].copy_from_slice(&tag.to_le_bytes());
        slot[2..4].copy_from_slice(&permission.to_le_bytes());
        slot[4..].copy_from_slice(&id.to_le_bytes());
    }
    value
}

/// The access ACL of an open inode. A missing or unreadable attribute and one
/// longer than [`ACL_BYTES`] are `None`; a shorter one is zero-padded, which
/// never equals [`granting_acl`].
fn access_acl(descriptor: &impl AsFd) -> Option<[u8; ACL_BYTES]> {
    let mut value = [0; ACL_BYTES];
    fgetxattr(descriptor, ACCESS_ACL_ATTRIBUTE, &mut value[..])
        .ok()
        .map(|_| value)
}

/// Whether an open directory is known to have no default ACL; an attribute
/// that cannot be queried counts as present.
fn has_no_default_acl(directory: &impl AsFd) -> bool {
    fgetxattr_query(directory, DEFAULT_ACL_ATTRIBUTE) == Err(Errno::NODATA)
}

/// Anything that is not a directory, a symlink included, and a directory the
/// service may not read, such as another user's, are custody refusals.
const fn directory_open_error(error: Errno) -> CredentialErrorV1 {
    match error {
        Errno::NOTDIR | Errno::ACCESS | Errno::PERM => CredentialErrorV1::Invalid,
        _ => CredentialErrorV1::Unavailable,
    }
}

/// A trailing separator or `.` would follow a symlinked final component
/// despite `NOFOLLOW`, and `..` names a directory other than the one the path
/// appears to.
fn require_plain_absolute_path(directory: &Path) -> Result<(), CredentialErrorV1> {
    if !directory.is_absolute() {
        return Err(CredentialErrorV1::Unavailable);
    }
    if directory
        .components()
        .any(|part| part == Component::ParentDir)
        || directory.components().collect::<PathBuf>().as_os_str() != directory.as_os_str()
    {
        return Err(CredentialErrorV1::Invalid);
    }
    Ok(())
}

pub struct CredentialDirectoryV1 {
    directory: File,
    service_uid: u32,
    custody: Custody,
}

impl CredentialDirectoryV1 {
    /// # Errors
    /// Returns [`CredentialErrorV1::Unavailable`] for a relative or missing
    /// path and [`CredentialErrorV1::Invalid`] for anything but a directory
    /// owned by root with no default ACL and either mode 0500, for a root
    /// service, or mode 0550 and an access ACL naming the non-root service
    /// alone. A path with a trailing or doubled separator, or a `.` or `..`
    /// component, is [`CredentialErrorV1::Invalid`].
    pub fn open(directory: &Path, service_uid: u32) -> Result<Self, CredentialErrorV1> {
        require_plain_absolute_path(directory)
            .and_then(|()| {
                open(
                    directory,
                    OFlags::RDONLY
                        .union(OFlags::DIRECTORY)
                        .union(OFlags::NOFOLLOW)
                        .union(OFlags::CLOEXEC),
                    Mode::empty(),
                )
                .map(File::from)
                .map_err(directory_open_error)
            })
            .and_then(|directory| {
                directory
                    .metadata()
                    .map_err(|_| CredentialErrorV1::Unavailable)
                    .and_then(|metadata| {
                        Custody::of_directory(
                            metadata.uid(),
                            metadata.mode(),
                            service_uid,
                            access_acl(&directory),
                            has_no_default_acl(&directory),
                            ACCEPTS_HAND_BUILT,
                        )
                        .ok_or(CredentialErrorV1::Invalid)
                    })
                    .map(|custody| Self {
                        directory,
                        service_uid,
                        custody,
                    })
            })
    }

    /// # Errors
    /// Returns [`CredentialErrorV1::Unavailable`] when the directory cannot
    /// be listed and [`CredentialErrorV1::Invalid`] for a name that is not
    /// UTF-8.
    pub fn names(&self) -> Result<Vec<String>, CredentialErrorV1> {
        sorted_credential_names(&self.directory)
    }

    /// # Errors
    /// Returns [`CredentialErrorV1::Unavailable`] for a missing or
    /// unreadable credential and [`CredentialErrorV1::Invalid`] for one that
    /// fails a custody check, is over `maximum` or changes size while read.
    pub fn read(
        &self,
        name: &str,
        maximum: usize,
    ) -> Result<Zeroizing<Vec<u8>>, CredentialErrorV1> {
        read_bounded_credential(
            &self.directory,
            name,
            self.service_uid,
            self.custody,
            maximum,
        )
        .map(Zeroizing::new)
    }
}

pub struct ExactCredentialsV1 {
    directory: CredentialDirectoryV1,
}

impl ExactCredentialsV1 {
    /// # Errors
    /// Returns the [`CredentialDirectoryV1::read`] refusals.
    pub fn read(
        &self,
        name: &str,
        maximum: usize,
    ) -> Result<Zeroizing<Vec<u8>>, CredentialErrorV1> {
        self.directory.read(name, maximum)
    }
}

/// # Errors
/// Returns the [`CredentialDirectoryV1::open`] and
/// [`CredentialDirectoryV1::names`] refusals, and
/// [`CredentialErrorV1::Invalid`] when the directory holds other names.
pub fn open_exact_credentials(
    directory: &Path,
    names: &[&str],
    service_uid: u32,
) -> Result<ExactCredentialsV1, CredentialErrorV1> {
    CredentialDirectoryV1::open(directory, service_uid).and_then(|directory| {
        directory
            .names()
            .and_then(|found| {
                (found == names)
                    .then_some(())
                    .ok_or(CredentialErrorV1::Invalid)
            })
            .map(|()| ExactCredentialsV1 { directory })
    })
}

/// # Errors
/// Returns the [`open_exact_credentials`] and [`ExactCredentialsV1::read`]
/// refusals.
pub fn read_single_credential(
    directory: &Path,
    name: &str,
    service_uid: u32,
    maximum: usize,
) -> Result<Zeroizing<Vec<u8>>, CredentialErrorV1> {
    open_exact_credentials(directory, &[name], service_uid)
        .and_then(|credentials| credentials.read(name, maximum))
}

fn sorted_credential_names(directory: &File) -> Result<Vec<String>, CredentialErrorV1> {
    openat(
        directory,
        ".",
        OFlags::RDONLY
            .union(OFlags::DIRECTORY)
            .union(OFlags::CLOEXEC),
        Mode::empty(),
    )
    .and_then(Dir::new)
    .map_err(errno_unavailable)
    .and_then(|entries| {
        entries
            .map(|entry| {
                entry.map_err(errno_unavailable).and_then(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .map(str::to_owned)
                        .map_err(|_| CredentialErrorV1::Invalid)
                })
            })
            .filter(|name| !matches!(name.as_deref(), Ok("." | "..")))
            .collect::<Result<Vec<_>, _>>()
    })
    .map(|mut names| {
        names.sort_unstable();
        names
    })
}

fn read_bounded_credential(
    directory: &File,
    name: &str,
    service_uid: u32,
    custody: Custody,
    maximum: usize,
) -> Result<Vec<u8>, CredentialErrorV1> {
    openat(
        directory,
        name,
        OFlags::RDONLY
            .union(OFlags::NOFOLLOW)
            .union(OFlags::NONBLOCK)
            .union(OFlags::CLOEXEC),
        Mode::empty(),
    )
    .map(File::from)
    .map_err(errno_unavailable)
    .and_then(|mut file| {
        file.metadata()
            .map_err(|_| CredentialErrorV1::Unavailable)
            .and_then(|metadata| {
                if !metadata.is_file()
                    || !custody.admits_file(
                        metadata.uid(),
                        metadata.mode(),
                        service_uid,
                        access_acl(&file),
                    )
                {
                    return Err(CredentialErrorV1::Invalid);
                }
                usize::try_from(metadata.len())
                    .map_err(|_| CredentialErrorV1::Invalid)
                    .and_then(|size| {
                        if size > maximum {
                            return Err(CredentialErrorV1::Invalid);
                        }
                        finish_credential_read(&mut file, size, maximum)
                    })
            })
    })
}

const fn errno_unavailable(_: rustix::io::Errno) -> CredentialErrorV1 {
    CredentialErrorV1::Unavailable
}

fn finish_credential_read(
    reader: &mut impl Read,
    size: usize,
    maximum: usize,
) -> Result<Vec<u8>, CredentialErrorV1> {
    let mut bytes = Vec::with_capacity(size);
    if reader
        .take(u64::try_from(maximum + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)
        .is_err()
    {
        bytes.zeroize();
        return Err(CredentialErrorV1::Unavailable);
    }
    if bytes.len() != size {
        bytes.zeroize();
        return Err(CredentialErrorV1::Invalid);
    }
    Ok(bytes)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::ffi::OsStringExt as _;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn uid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn chmod(path: &Path, mode: u32) -> TestResult {
        Ok(fs::set_permissions(path, fs::Permissions::from_mode(mode))?)
    }

    fn directory(credentials: &[(&str, &[u8])]) -> TestResult<tempfile::TempDir> {
        let directory = tempfile::tempdir()?;
        chmod(directory.path(), 0o700)?;
        for (name, bytes) in credentials {
            let path = directory.path().join(name);
            fs::write(&path, bytes)?;
            chmod(&path, 0o400)?;
        }
        Ok(directory)
    }

    #[test]
    fn the_directory_must_be_an_absolute_private_directory_of_the_service() -> TestResult {
        let directory = directory(&[("a", b"x")])?;
        let path = directory.path();
        assert!(CredentialDirectoryV1::open(path, uid()).is_ok());
        let missing = path.join("missing");
        for (unavailable, label) in [
            (Path::new("relative"), "relative"),
            (missing.as_path(), "missing"),
        ] {
            assert_eq!(
                CredentialDirectoryV1::open(unavailable, uid()).err(),
                Some(CredentialErrorV1::Unavailable),
                "{label}"
            );
        }
        assert_eq!(
            CredentialDirectoryV1::open(&path.join("a"), uid()).err(),
            Some(CredentialErrorV1::Invalid)
        );
        assert_eq!(
            CredentialDirectoryV1::open(path, uid() ^ 1).err(),
            Some(CredentialErrorV1::Invalid)
        );
        chmod(path, 0o750)?;
        assert_eq!(
            CredentialDirectoryV1::open(path, uid()).err(),
            Some(CredentialErrorV1::Invalid)
        );
        Ok(())
    }

    #[test]
    fn the_names_are_sorted_utf8_and_exclude_the_dot_entries() -> TestResult {
        let names = ["e", "c", "a", "d", "b"];
        let credentials = names.map(|name| (name, b"x".as_slice()));
        let directory = directory(&credentials)?;
        let opened = CredentialDirectoryV1::open(directory.path(), uid())?;
        assert_eq!(opened.names()?, ["a", "b", "c", "d", "e"]);
        fs::write(directory.path().join(OsString::from_vec(vec![0xff])), [])?;
        assert_eq!(opened.names().err(), Some(CredentialErrorV1::Invalid));
        Ok(())
    }

    #[test]
    fn a_credential_must_be_a_private_regular_file_within_its_bound() -> TestResult {
        let directory = directory(&[("bound", b"four"), ("loose", b"x")])?;
        chmod(&directory.path().join("loose"), 0o600)?;
        fs::create_dir(directory.path().join("child"))?;
        std::os::unix::fs::symlink(
            directory.path().join("bound"),
            directory.path().join("link"),
        )?;
        let opened = CredentialDirectoryV1::open(directory.path(), uid())?;
        assert_eq!(opened.read("bound", 4)?.as_slice(), b"four");
        for (name, maximum, error) in [
            ("bound", 3, CredentialErrorV1::Invalid),
            ("loose", 4, CredentialErrorV1::Invalid),
            ("child", 4, CredentialErrorV1::Invalid),
            ("link", 4, CredentialErrorV1::Unavailable),
            ("missing", 4, CredentialErrorV1::Unavailable),
        ] {
            assert_eq!(opened.read(name, maximum).err(), Some(error), "{name}");
        }
        assert_eq!(
            read_bounded_credential(&opened.directory, "bound", uid() ^ 1, Custody::Owned, 4).err(),
            Some(CredentialErrorV1::Invalid)
        );
        Ok(())
    }

    /// `user::p,user:<uid>:p,group::---,mask::p,other::---` as the kernel
    /// stores it, written out independently of the production encoder.
    fn acl_bytes(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut bytes = vec![2, 0, 0, 0];
        for (tag, permission, id) in entries {
            bytes.extend(tag.to_le_bytes());
            bytes.extend(permission.to_le_bytes());
            bytes.extend(id.to_le_bytes());
        }
        bytes
    }

    const NONE: u32 = u32::MAX;

    fn systemd_entries(uid: u32, permission: u16) -> [(u16, u16, u32); 5] {
        [
            (0x01, permission, NONE),
            (0x02, permission, uid),
            (0x04, 0, NONE),
            (0x10, permission, NONE),
            (0x20, 0, NONE),
        ]
    }

    fn set_acl(file: &File, attribute: &str, value: &[u8]) -> TestResult {
        Ok(rustix::fs::fsetxattr(
            file,
            attribute,
            value,
            rustix::fs::XattrFlags::empty(),
        )?)
    }

    #[test]
    fn the_granting_acl_is_the_exact_attribute_systemd_writes() {
        for permission in [0o4, 0o5] {
            assert_eq!(
                granting_acl(1001, permission).as_slice(),
                acl_bytes(&systemd_entries(1001, permission))
            );
        }
    }

    #[test]
    fn a_directory_has_exactly_the_accepted_shape_for_the_service() {
        let service = 1001;
        let acl = Some(granting_acl(service, 0o5));
        let of = |owner, mode, service_uid, access_acl, has_no_default_acl| {
            Custody::of_directory(
                owner,
                mode,
                service_uid,
                access_acl,
                has_no_default_acl,
                false,
            )
        };
        for mode in 0..=0o7777 {
            assert_eq!(
                of(0, mode, service, acl, true),
                (mode == 0o550).then_some(Custody::Granted),
                "granted {mode:o}"
            );
            assert_eq!(
                of(0, mode, 0, None, true),
                (mode == 0o500).then_some(Custody::Owned),
                "root {mode:o}"
            );
            assert_eq!(of(service, mode, service, None, true), None, "own {mode:o}");
            assert_eq!(of(service, mode, service, acl, true), None, "own {mode:o}");
            assert_eq!(of(1002, mode, service, acl, true), None, "foreign {mode:o}");
            assert_eq!(of(service, mode, 0, None, true), None, "not root {mode:o}");
        }
        assert_eq!(of(0, 0o40_550, service, acl, true), Some(Custody::Granted));
        assert_eq!(of(0, 0o550, service, None, true), None);
        assert_eq!(of(0, 0o550, service, acl, false), None);
        assert_eq!(of(0, 0o500, 0, None, false), None);
        let file_permission = Some(granting_acl(service, 0o4));
        assert_eq!(of(0, 0o550, service, file_permission, true), None);
    }

    #[test]
    fn a_hand_built_directory_adds_only_the_service_private_shape() {
        let service = 1001;
        let acl = Some(granting_acl(service, 0o5));
        for mode in 0..=0o7777 {
            assert_eq!(
                Custody::of_directory(service, mode, service, None, true, true),
                (mode == 0o700).then_some(Custody::Owned),
                "own {mode:o}"
            );
            assert_eq!(
                Custody::of_directory(1002, mode, service, None, true, true),
                None,
                "foreign {mode:o}"
            );
            assert_eq!(
                Custody::of_directory(0, mode, service, acl, true, true),
                (mode == 0o550).then_some(Custody::Granted),
                "granted {mode:o}"
            );
        }
        assert_eq!(
            Custody::of_directory(service, 0o700, service, None, false, true),
            None
        );
    }

    #[test]
    fn a_file_must_have_the_shape_of_its_directory() {
        let service = 1001;
        let acl = Some(granting_acl(service, 0o4));
        for mode in 0..=0o7777 {
            assert_eq!(
                Custody::Owned.admits_file(0, mode, 0, None),
                mode == 0o400,
                "owned {mode:o}"
            );
            assert_eq!(
                Custody::Granted.admits_file(0, mode, service, acl),
                mode == 0o440,
                "granted {mode:o}"
            );
            assert!(
                !Custody::Owned.admits_file(service, mode, 0, None),
                "{mode:o}"
            );
            assert!(
                !Custody::Granted.admits_file(service, mode, service, acl),
                "{mode:o}"
            );
        }
        assert!(Custody::Owned.admits_file(0, 0o100_400, 0, None));
        assert!(!Custody::Granted.admits_file(0, 0o440, service, None));
    }

    #[test]
    fn a_root_owned_shape_is_refused_for_every_other_acl() {
        let service = 1001;
        let exact = systemd_entries(service, 0o4);
        let mut refused = vec![
            ("another user", systemd_entries(1002, 0o4).to_vec()),
            ("write permission", systemd_entries(service, 0o6).to_vec()),
        ];
        for (label, index, permission) in [
            ("owner permission", 0, 0o6),
            ("named permission", 1, 0o6),
            ("owning group", 2, 0o4),
            ("wider mask", 3, 0o6),
            ("empty mask", 3, 0o0),
            ("others", 4, 0o4),
        ] {
            let mut entries = exact.to_vec();
            entries[index].1 = permission;
            refused.push((label, entries));
        }
        for (label, index) in [
            ("named id on the owner", 0),
            ("named id on the owning group", 2),
            ("named id on the mask", 3),
            ("named id on others", 4),
        ] {
            let mut entries = exact.to_vec();
            entries[index].2 = service;
            refused.push((label, entries));
        }
        for (label, extra, at) in [
            ("second named user", (0x02, 0o4, 1002), 2),
            ("named group", (0x08, 0o4, 100), 3),
        ] {
            let mut entries = exact.to_vec();
            entries.insert(at, extra);
            refused.push((label, entries));
        }
        refused.push(("no named user", [&exact[..1], &exact[2..]].concat()));
        refused.push(("reordered", {
            let mut entries = exact.to_vec();
            entries.swap(0, 1);
            entries
        }));
        let admits = |value: &[u8]| {
            let mut padded = [0; ACL_BYTES];
            let length = value.len().min(ACL_BYTES);
            padded[..length].copy_from_slice(&value[..length]);
            value.len() <= ACL_BYTES
                && Custody::Granted.admits_file(0, 0o440, service, Some(padded))
        };
        assert!(admits(&acl_bytes(&exact)));
        for (label, entries) in refused {
            assert!(!admits(&acl_bytes(&entries)), "{label}");
        }
        let mut wrong_version = acl_bytes(&exact);
        wrong_version[0] = 3;
        assert!(!admits(&wrong_version));
        let complete = acl_bytes(&exact);
        for length in 0..complete.len() {
            assert!(!admits(&complete[..length]), "truncated to {length}");
        }
    }

    #[test]
    fn the_acls_are_read_through_the_open_descriptor() -> TestResult {
        let directory = directory(&[("a", b"x"), ("b", b"y")])?;
        let path = directory.path();
        let opened = CredentialDirectoryV1::open(path, uid())?;
        assert_eq!(access_acl(&opened.directory), None);
        assert_eq!(access_acl(&File::open(path.join("a"))?), None);
        assert!(has_no_default_acl(&opened.directory));
        // An attribute that cannot be queried is not proof of absence.
        let path_only = open(path, OFlags::PATH.union(OFlags::CLOEXEC), Mode::empty())?;
        assert!(!has_no_default_acl(&path_only));

        set_acl(
            &File::open(path.join("a"))?,
            ACCESS_ACL_ATTRIBUTE,
            &acl_bytes(&systemd_entries(uid(), 0o4)),
        )?;
        let mut crowded = systemd_entries(uid(), 0o4).to_vec();
        crowded.insert(2, (0x02, 0o4, uid() ^ 1));
        set_acl(
            &File::open(path.join("b"))?,
            ACCESS_ACL_ATTRIBUTE,
            &acl_bytes(&crowded),
        )?;
        for attribute in [DEFAULT_ACL_ATTRIBUTE, ACCESS_ACL_ATTRIBUTE] {
            set_acl(
                &File::open(path)?,
                attribute,
                &acl_bytes(&systemd_entries(uid(), 0o5)),
            )?;
        }

        assert_eq!(
            access_acl(&File::open(path.join("a"))?),
            Some(granting_acl(uid(), 0o4))
        );
        assert_eq!(access_acl(&File::open(path.join("b"))?), None);
        assert_eq!(
            access_acl(&opened.directory),
            Some(granting_acl(uid(), 0o5))
        );
        assert!(!has_no_default_acl(&opened.directory));
        // A granting ACL does not widen the shapes of a service-owned inode.
        assert_eq!(
            CredentialDirectoryV1::open(path, uid()).err(),
            Some(CredentialErrorV1::Invalid)
        );
        assert_eq!(opened.read("a", 1).err(), Some(CredentialErrorV1::Invalid));
        chmod(path, 0o700)?;
        Ok(())
    }

    #[test]
    fn a_symlinked_or_unreadable_directory_is_refused() -> TestResult {
        let directory = directory(&[])?;
        let real = directory.path().join("real");
        fs::create_dir(&real)?;
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&real, &link)?;
        assert_eq!(
            CredentialDirectoryV1::open(&link, uid()).err(),
            Some(CredentialErrorV1::Invalid)
        );
        chmod(&real, 0o000)?;
        let unreadable = CredentialDirectoryV1::open(&real, uid()).err();
        chmod(&real, 0o700)?;
        assert_eq!(unreadable, Some(CredentialErrorV1::Invalid));
        assert_eq!(
            directory_open_error(Errno::ACCESS),
            CredentialErrorV1::Invalid
        );
        assert_eq!(
            directory_open_error(Errno::NOENT),
            CredentialErrorV1::Unavailable
        );
        Ok(())
    }

    #[test]
    fn a_path_that_would_follow_a_symlinked_directory_is_refused() -> TestResult {
        let directory = directory(&[])?;
        let real = directory.path().join("real");
        fs::create_dir(&real)?;
        chmod(&real, 0o700)?;
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&real, &link)?;
        assert!(CredentialDirectoryV1::open(&real, uid()).is_ok());
        for suffix in ["/", "/.", "//", "/./"] {
            for target in [&link, &real] {
                let mut path = target.clone().into_os_string();
                path.push(suffix);
                assert_eq!(
                    CredentialDirectoryV1::open(Path::new(&path), uid()).err(),
                    Some(CredentialErrorV1::Invalid),
                    "{path:?}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_path_with_a_parent_component_is_refused() -> TestResult {
        let directory = directory(&[])?;
        let real = directory.path().join("real");
        fs::create_dir(&real)?;
        chmod(&real, 0o700)?;
        for suffix in ["real/../real", "real/.."] {
            let path = directory.path().join(suffix);
            assert_eq!(
                CredentialDirectoryV1::open(&path, uid()).err(),
                Some(CredentialErrorV1::Invalid),
                "{path:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_fifo_credential_fails_closed_without_blocking() -> TestResult {
        let directory = directory(&[])?;
        let fifo = directory.path().join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            fifo.as_path(),
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o400),
            0,
        )?;
        let path = directory.path().to_path_buf();
        let service_uid = uid();
        let (sender, receiver) = std::sync::mpsc::channel();
        let _reader = std::thread::spawn(move || {
            sender.send(
                CredentialDirectoryV1::open(&path, service_uid)
                    .and_then(|opened| opened.read("fifo", 4))
                    .err(),
            )
        });
        assert_eq!(
            receiver.recv_timeout(std::time::Duration::from_secs(10)),
            Ok(Some(CredentialErrorV1::Invalid))
        );
        Ok(())
    }

    #[test]
    fn a_short_grown_or_failing_read_fails_closed() {
        struct FailingReader;

        impl Read for FailingReader {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("read fault"))
            }
        }

        let mut short = &b"short"[..];
        assert_eq!(
            finish_credential_read(&mut short, 6, 16),
            Err(CredentialErrorV1::Invalid)
        );
        let grown = vec![0; 116];
        let mut grown = grown.as_slice();
        assert_eq!(
            finish_credential_read(&mut grown, 1, 16),
            Err(CredentialErrorV1::Invalid)
        );
        assert_eq!(grown.len(), 99);
        assert_eq!(
            finish_credential_read(&mut FailingReader, 1, 16),
            Err(CredentialErrorV1::Unavailable)
        );
    }

    #[test]
    fn an_exact_directory_holds_exactly_its_names() -> TestResult {
        let directory = directory(&[("a", b"one"), ("b", b"two")])?;
        let exact = open_exact_credentials(directory.path(), &["a", "b"], uid())?;
        assert_eq!(exact.read("b", 3)?.as_slice(), b"two");
        for names in [&["a"][..], &["a", "b", "c"], &["b", "a"]] {
            assert_eq!(
                open_exact_credentials(directory.path(), names, uid()).err(),
                Some(CredentialErrorV1::Invalid),
                "{names:?}"
            );
        }
        let single = directory_single()?;
        assert_eq!(
            read_single_credential(single.path(), "only", uid(), 4)?.as_slice(),
            b"only"
        );
        assert_eq!(
            read_single_credential(directory.path(), "a", uid(), 4).err(),
            Some(CredentialErrorV1::Invalid)
        );
        assert_eq!(CredentialErrorV1::Invalid.to_string(), "credential invalid");
        Ok(())
    }

    fn directory_single() -> TestResult<tempfile::TempDir> {
        directory(&[("only", b"only")])
    }
}
