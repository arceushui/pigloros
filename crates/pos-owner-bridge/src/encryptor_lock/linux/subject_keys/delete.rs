#![cfg(any(test, feature = "test-support"))]
//! ADR-137 P5 durable deletion of one reserved `subject-keys.v1` artifact.

use std::io;
use std::marker::PhantomData;

use rustix::fd::OwnedFd;
use rustix::fs::{self, AtFlags, Mode};
use rustix::io::Errno;

use super::super::{
    enforce, lock_private, private_regular, validate_file_identity, SubjectOwnerExclusiveGuard,
    FILE_FLAGS,
};
use super::{SubjectEncryptorLock, SubjectKeyArtifactName};
use crate::{BridgeError, UnavailableCode};

/// The points after which a test may interrupt a deletion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DeletionStage {
    /// Both names were checked; nothing is unlinked yet.
    Checked,
    /// Every present name was unlinked and its file synchronized.
    Unlinked,
    /// The directory was synchronized.
    DirectorySynced,
}

/// Why a deletion could not begin.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SubjectKeyArtifactBeginError {
    /// A present name holds a file that is not a singly linked regular file
    /// owned by the effective UID with mode exactly 0600. No retry clears it.
    #[error("subject key artifact is not private")]
    NotPrivate,
    /// A guard of another lock or owner, an unsafe directory, a name that is
    /// not one path component, contention, or an I/O failure. A later attempt
    /// may succeed.
    #[error("subject key artifact deletion is unavailable")]
    Unavailable,
}

/// The file observed on the opened, locked handle of one present name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectKeyArtifactObservation {
    /// The directory entry name that holds the file.
    pub name: Vec<u8>,
    /// The `[st_dev, st_ino]` pair of the locked handle, taken before any
    /// unlink, as `store_file_id` yields it for the file-id encoding.
    pub file_id: [u64; 2],
}

/// A reserved artifact whose present names are open and locked, awaiting
/// [`finish`](Self::finish).
///
/// Dropping it unlinks nothing and releases the file locks.
#[derive(Debug)]
#[must_use = "dropping the deletion unlinks nothing"]
pub struct SubjectKeyArtifactDeletion<'owner> {
    directory: OwnedFd,
    names: Vec<Vec<u8>>,
    opened: Vec<Option<OwnedFd>>,
    observations: Vec<SubjectKeyArtifactObservation>,
    owner: PhantomData<&'owner ()>,
}

impl SubjectEncryptorLock {
    /// Durably delete one reserved wrap or binding under both its canonical
    /// and its `.tmp` name, as ADR-137 P5 deletes an orphan of this store.
    ///
    /// This is [`begin_subject_key_artifact_deletion`] followed by
    /// [`SubjectKeyArtifactDeletion::finish`], with no observation recorded
    /// and no other name.
    ///
    /// # Errors
    /// Returns `Unavailable(InterfaceUnavailable)` when either call fails.
    ///
    /// [`begin_subject_key_artifact_deletion`]: Self::begin_subject_key_artifact_deletion
    pub fn delete_subject_key_artifact(
        &self,
        owner: &SubjectOwnerExclusiveGuard<'_>,
        name: &SubjectKeyArtifactName,
    ) -> Result<(), BridgeError> {
        self.begin_subject_key_artifact_deletion(owner, name, &[])
            .map_err(|_| BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable))
            .and_then(SubjectKeyArtifactDeletion::finish)
    }

    /// Open and lock each present name of one reserved wrap or binding, and
    /// each name in `others`, and observe its file before anything is
    /// unlinked, so that the caller can make the `Started` receipt durable
    /// first.
    ///
    /// `owner` must be this lock's exclusive session/inventory lock of the
    /// name's owner. The directory is admitted as staging admits it. Every
    /// name, `others` included, must be one path component and must be absent
    /// or name a singly linked regular file owned by the effective UID with
    /// mode exactly 0600 that no other holder locks. The observation of a
    /// present name is the device and inode of that locked handle; an absent
    /// name yields none. The bytes are neither read nor parsed, and nothing is
    /// unlinked or written.
    ///
    /// # Errors
    /// Returns `NotPrivate` when a present name holds a file that is not
    /// private, and `Unavailable` for a guard of another lock or owner, an
    /// unsafe directory, a name that is not one path component, contention, or
    /// any I/O failure. Every name is untouched.
    pub fn begin_subject_key_artifact_deletion<'owner>(
        &self,
        owner: &'owner SubjectOwnerExclusiveGuard<'_>,
        name: &SubjectKeyArtifactName,
        others: &[Vec<u8>],
    ) -> Result<SubjectKeyArtifactDeletion<'owner>, SubjectKeyArtifactBeginError> {
        let names: Vec<Vec<u8>> = [name.canonical().into_bytes(), name.temporary().into_bytes()]
            .into_iter()
            .chain(others.iter().cloned())
            .collect();
        enforce(owner.holds(self, &name.owner_id()))
            .and_then(|()| enforce(components(&names)))
            .and_then(|()| self.admit_artifact_directory())
            .and_then(|directory| {
                names
                    .iter()
                    .map(|name| open_present(&directory, name))
                    .collect::<rustix::io::Result<Vec<_>>>()
                    .map(|opened| (directory, opened))
            })
            .map_err(|_| SubjectKeyArtifactBeginError::Unavailable)
            .and_then(|(directory, opened)| {
                opened
                    .into_iter()
                    .map(Opening::file)
                    .collect::<Result<Vec<_>, _>>()
                    .map(|opened| (directory, opened))
            })
            .and_then(|(directory, opened)| {
                names
                    .iter()
                    .zip(&opened)
                    .filter_map(|(name, file)| file.as_ref().map(|file| (name, file)))
                    .map(|(name, file)| observe(name, file))
                    .collect::<rustix::io::Result<Vec<_>>>()
                    .map_err(|_| SubjectKeyArtifactBeginError::Unavailable)
                    .map(|observations| SubjectKeyArtifactDeletion {
                        directory,
                        names,
                        opened,
                        observations,
                        owner: PhantomData,
                    })
            })
    }
}

impl SubjectKeyArtifactDeletion<'_> {
    /// The observed file of each present name, canonical first.
    #[must_use]
    pub fn observations(&self) -> &[SubjectKeyArtifactObservation] {
        &self.observations
    }

    /// Durably delete every present name: each locked file's path identity is
    /// rechecked just before its unlink, then unlink, file sync, directory
    /// sync, and a no-follow lookup must report both names absent. A repeated
    /// begin and finish of an already deleted artifact succeeds, and the
    /// directory is still synchronized. An `Ok` is the absence evidence the
    /// caller records in the `Confirmed` receipt.
    ///
    /// # Errors
    /// Returns `Unavailable(InterfaceUnavailable)` for a name that no longer
    /// names its observed file, a name present after the directory sync, or
    /// any I/O failure. An error after the first unlink leaves an unconfirmed
    /// outcome that a repeated begin and finish completes.
    pub fn finish(self) -> Result<(), BridgeError> {
        self.finish_observing(|_| Ok(()))
    }

    fn finish_observing(
        self,
        mut after: impl FnMut(DeletionStage) -> io::Result<()>,
    ) -> Result<(), BridgeError> {
        let directory = &self.directory;
        let names = &self.names;
        after(DeletionStage::Checked)
            .and_then(|()| {
                names
                    .iter()
                    .zip(&self.opened)
                    .try_for_each(|(slot, file)| {
                        file.as_ref()
                            .map_or(Ok(()), |file| unlink(directory, slot, file))
                    })
                    .map_err(io::Error::from)
            })
            .and_then(|()| after(DeletionStage::Unlinked))
            .and_then(|()| fs::fsync(directory).map_err(io::Error::from))
            .and_then(|()| after(DeletionStage::DirectorySynced))
            .and_then(|()| {
                names
                    .iter()
                    .try_for_each(|slot| confirm_absent(directory, slot))
                    .map_err(io::Error::from)
            })
            .map_err(|_| BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable))
    }
}

/// The device and inode of the locked `file`.
fn observe(name: &[u8], file: &OwnedFd) -> rustix::io::Result<SubjectKeyArtifactObservation> {
    fs::fstat(file).map(|stat| SubjectKeyArtifactObservation {
        name: name.to_vec(),
        file_id: [stat.st_dev, stat.st_ino],
    })
}

/// What opening one name found.
enum Opening {
    Absent,
    Private(OwnedFd),
    NotPrivate,
}

impl Opening {
    fn file(self) -> Result<Option<OwnedFd>, SubjectKeyArtifactBeginError> {
        match self {
            Self::Absent => Ok(None),
            Self::Private(file) => Ok(Some(file)),
            Self::NotPrivate => Err(SubjectKeyArtifactBeginError::NotPrivate),
        }
    }
}

/// Whether every name is one path component of the directory.
fn components(names: &[Vec<u8>]) -> bool {
    names.iter().all(|name| component(name))
}

/// Whether `name` is one path component: not empty, not a dot entry, and
/// without a separator or a NUL.
fn component(name: &[u8]) -> bool {
    !matches!(name, b"" | b"." | b"..") && !name.iter().any(|byte| matches!(byte, 0 | b'/'))
}

/// Open and lock the file at `name`, or report that no entry has that name or
/// that the file is not private.
fn open_present(directory: &OwnedFd, name: &[u8]) -> rustix::io::Result<Opening> {
    match fs::openat(directory, name, FILE_FLAGS, Mode::empty()) {
        Ok(file) => fs::fstat(&file).and_then(|stat| {
            if private_regular(&stat) {
                lock_private(directory, name, &file).map(|()| Opening::Private(file))
            } else {
                Ok(Opening::NotPrivate)
            }
        }),
        Err(error) if error == Errno::NOENT => Ok(Opening::Absent),
        Err(error) => Err(error),
    }
}

/// Unlink `name` only while it still names the locked `file`, then sync it.
fn unlink(directory: &OwnedFd, name: &[u8], file: &OwnedFd) -> rustix::io::Result<()> {
    validate_file_identity(directory, name, file)
        .and_then(|()| fs::unlinkat(directory, name, AtFlags::empty()))
        .and_then(|()| fs::fsync(file))
}

/// The #206 confirmed absence: the no-follow lookup reports `ENOENT`.
fn confirm_absent(directory: &OwnedFd, name: &[u8]) -> rustix::io::Result<()> {
    enforce(fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).err() == Some(Errno::NOENT))
}

#[cfg(test)]
mod tests;
