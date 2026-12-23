#![cfg(any(test, feature = "test-support"))]

use std::path::{Path, PathBuf};

use rustix::fd::{AsFd, AsRawFd, OwnedFd};
use rustix::fs::{self, AtFlags, FileType, FlockOperation, Mode, OFlags, Stat, StatFs, CWD};
use rustix::io::{self, Errno};
use rustix::path::Arg;

use super::{nonce_ledger_support, HOST_TARGET_OS};
use crate::{BridgeError, UnavailableCode};
use owner_session::SubjectOwnerLocks;
pub use owner_session::{SubjectOwnerExclusiveGuard, SubjectOwnerSharedGuard};

pub use store_file::store_file_id;
pub use subject_keys::{
    SubjectKeyArtifactBeginError, SubjectKeyArtifactContent, SubjectKeyArtifactDeletion,
    SubjectKeyArtifactEntry, SubjectKeyArtifactKind, SubjectKeyArtifactName,
    SubjectKeyArtifactObservation, SubjectKeyArtifactSlot, MAX_SUBJECT_KEY_ARTIFACT_BYTES,
    MAX_SUBJECT_KEY_ARTIFACT_ENTRIES,
};

const LOCK_NAME: &str = "pigloros.subject-encryptor.v1.lock";
const LEAF_NAME: &str = "pigloros";
const HOME_STATE_COMPONENTS: [&str; 2] = [".local", "state"];
const FILE_FLAGS: OFlags = OFlags::RDWR.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);
const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

#[derive(Debug)]
#[must_use = "retain the encryptor lock for the owner-process lifetime"]
pub struct SubjectEncryptorLock {
    _file: OwnedFd,
    directory: OwnedFd,
    subject_owners: SubjectOwnerLocks,
}

impl SubjectEncryptorLock {
    /// # Errors
    /// Returns the closed `Unavailable(InterfaceUnavailable)` on invalid paths,
    /// ownership, modes, links, filesystem, contention, changed path identity,
    /// or any filesystem failure. No supplied path or OS error escapes.
    pub fn acquire(test_directory: &Path) -> Result<Self, BridgeError> {
        Self::acquire_beneath(test_directory, &[])
    }

    /// # Errors
    /// Returns the closed `Unavailable(InterfaceUnavailable)` on the failures
    /// listed for [`Self::acquire`] and on a symlinked or non-directory
    /// component. No supplied path or OS error escapes.
    pub fn acquire_under_home(home: &Path) -> Result<Self, BridgeError> {
        Self::acquire_beneath(home, &HOME_STATE_COMPONENTS)
    }

    /// A path of the held leaf directory. Names below it are resolved through
    /// the open descriptor, so they stay in that directory whatever its own
    /// path names later. It is valid only while the lock is held.
    #[must_use]
    pub fn held_leaf(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd()))
    }

    fn acquire_beneath(base: &Path, components: &[&str]) -> Result<Self, BridgeError> {
        nonce_ledger_support(HOST_TARGET_OS).and_then(|()| {
            open_directory(base, components)
                .and_then(|directory| {
                    validate_directory(&directory)
                        .and_then(|()| {
                            open_locked_file(
                                &directory,
                                LOCK_NAME,
                                FILE_FLAGS.union(OFlags::CREATE),
                            )
                        })
                        .and_then(|file| {
                            nonce_ledger::remove_stale_temporary(&directory).map(|()| Self {
                                _file: file,
                                directory,
                                subject_owners: SubjectOwnerLocks::default(),
                            })
                        })
                })
                .map_err(|_| BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable))
        })
    }
}

fn open_directory(base: &Path, components: &[&str]) -> io::Result<OwnedFd> {
    enforce(base.is_absolute())
        .and_then(|()| fs::openat(CWD, base, DIRECTORY_FLAGS, Mode::empty()))
        .and_then(|base| {
            components
                .iter()
                .copied()
                .chain([LEAF_NAME])
                .try_fold(base, |parent, name| {
                    open_or_create_directory_component(&parent, name)
                })
        })
}

fn open_or_create_directory_component(parent: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    fs::mkdirat(parent, name, Mode::RWXU)
        .or_else(|error| {
            if error == Errno::EXIST {
                Ok(())
            } else {
                Err(error)
            }
        })
        .and_then(|()| {
            fs::openat(
                parent,
                name,
                DIRECTORY_FLAGS.union(OFlags::NOFOLLOW),
                Mode::empty(),
            )
        })
}

fn enforce(accepted: bool) -> io::Result<()> {
    accepted.then_some(()).ok_or(Errno::ACCESS)
}

fn private_metadata(stat: &Stat, kind: FileType, mode: u32) -> bool {
    FileType::from_raw_mode(stat.st_mode) == kind
        && stat.st_uid == rustix::process::geteuid().as_raw()
        && stat.st_mode & 0o7777 == mode
}

const fn not_nfs(stat: &StatFs) -> bool {
    stat.f_type != fs::NFS_SUPER_MAGIC
}

const fn same_file(descriptor: &Stat, path: &Stat) -> bool {
    descriptor.st_dev == path.st_dev && descriptor.st_ino == path.st_ino
}

fn validate_directory(directory: &OwnedFd) -> io::Result<()> {
    fs::fstat(directory)
        .and_then(|stat| enforce(private_metadata(&stat, FileType::Directory, 0o700)))
        .and_then(|()| fs::fstatfs(directory))
        .and_then(|stat| enforce(not_nfs(&stat)))
}

fn open_locked_file(directory: &OwnedFd, name: &str, flags: OFlags) -> io::Result<OwnedFd> {
    fs::openat(directory, name, flags, Mode::RUSR.union(Mode::WUSR))
        .and_then(|file| lock_file(directory, name, &file).map(|()| file))
}

fn private_regular(stat: &Stat) -> bool {
    private_metadata(stat, FileType::RegularFile, 0o600) && stat.st_nlink == 1
}

fn lock_file<P: Arg>(directory: &OwnedFd, name: P, file: &OwnedFd) -> io::Result<()> {
    fs::fstat(file)
        .and_then(|stat| enforce(private_regular(&stat)))
        .and_then(|()| lock_private(directory, name, file))
}

fn lock_private<P: Arg>(directory: &OwnedFd, name: P, file: &OwnedFd) -> io::Result<()> {
    fs::flock(file, FlockOperation::NonBlockingLockExclusive)
        .and_then(|()| validate_file_identity(directory, name, file))
}

fn validate_file_identity<P: Arg>(
    directory: &OwnedFd,
    name: P,
    file: &impl AsFd,
) -> io::Result<()> {
    fs::fstat(file).and_then(|descriptor| {
        fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
            .and_then(|path| enforce(same_file(&descriptor, &path)))
    })
}

mod commit;
mod nonce_ledger;
mod owner_session;
mod store_file;
mod subject_keys;

#[cfg(test)]
mod tests;
