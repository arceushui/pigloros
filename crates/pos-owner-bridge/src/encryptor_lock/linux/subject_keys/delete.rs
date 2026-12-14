#![cfg(any(test, feature = "test-support"))]
//! ADR-137 P5 durable deletion of one reserved `subject-keys.v1` artifact.

use std::io;
use std::marker::PhantomData;

use rustix::fd::OwnedFd;
use rustix::fs::{self, AtFlags, Mode};
use rustix::io::Errno;

use super::super::{
    enforce, lock_file, validate_file_identity, SubjectOwnerExclusiveGuard, FILE_FLAGS,
};
use super::{SubjectEncryptorLock, SubjectKeyArtifactName, SubjectKeyArtifactSlot};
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

/// The file observed on the opened, locked handle of one present name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubjectKeyArtifactObservation {
    /// The name that holds the file.
    pub slot: SubjectKeyArtifactSlot,
    /// The `[st_dev, st_ino]` pair of the locked handle, taken before any
    /// unlink, as `store_file_id` yields it for the ADR-123 file-id encoding.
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
    names: [String; 2],
    opened: Vec<Option<OwnedFd>>,
    observations: Vec<SubjectKeyArtifactObservation>,
    owner: PhantomData<&'owner ()>,
}

impl SubjectEncryptorLock {
    /// Durably delete one reserved wrap or binding under both its canonical
    /// and its `.tmp` name, as ADR-137 P5 deletes an orphan of this store.
    ///
    /// This is [`begin_subject_key_artifact_deletion`] followed by
    /// [`SubjectKeyArtifactDeletion::finish`], with no observation recorded.
    ///
    /// # Errors
    /// Returns what those two calls return.
    ///
    /// [`begin_subject_key_artifact_deletion`]: Self::begin_subject_key_artifact_deletion
    pub fn delete_subject_key_artifact(
        &self,
        owner: &SubjectOwnerExclusiveGuard<'_>,
        name: &SubjectKeyArtifactName,
    ) -> Result<(), BridgeError> {
        self.begin_subject_key_artifact_deletion(owner, name)
            .and_then(SubjectKeyArtifactDeletion::finish)
    }

    /// Open and lock each present name of one reserved wrap or binding and
    /// observe its file before anything is unlinked, so that the caller can
    /// make the ADR-137 D1 `Started` receipt durable first.
    ///
    /// `owner` must be this lock's exclusive session/inventory lock of the
    /// name's owner. The directory is admitted as staging admits it. Each
    /// name must be absent or name a singly linked regular file owned by the
    /// effective UID with mode exactly 0600 that no other holder locks. The
    /// observation of a present name is the device and inode of that locked
    /// handle; an absent name yields none. The bytes are neither read nor
    /// parsed, and nothing is unlinked or written.
    ///
    /// # Errors
    /// Returns `Unavailable(InterfaceUnavailable)` for a guard of another lock
    /// or owner, an unsafe directory, an entry at either name that is not such
    /// a file, contention, or any I/O failure. Both names are untouched.
    pub fn begin_subject_key_artifact_deletion<'owner>(
        &self,
        owner: &'owner SubjectOwnerExclusiveGuard<'_>,
        name: &SubjectKeyArtifactName,
    ) -> Result<SubjectKeyArtifactDeletion<'owner>, BridgeError> {
        let names = [name.canonical(), name.temporary()];
        enforce(owner.holds(self, &name.owner_id()))
            .and_then(|()| self.admit_artifact_directory())
            .and_then(|directory| {
                names
                    .iter()
                    .map(|slot| open_present(&directory, slot))
                    .collect::<rustix::io::Result<Vec<_>>>()
                    .map(|opened| (directory, opened))
            })
            .and_then(|(directory, opened)| {
                [
                    SubjectKeyArtifactSlot::Canonical,
                    SubjectKeyArtifactSlot::Temporary,
                ]
                .into_iter()
                .zip(&opened)
                .filter_map(|(slot, file)| file.as_ref().map(|file| (slot, file)))
                .map(|(slot, file)| observe(slot, file))
                .collect::<rustix::io::Result<Vec<_>>>()
                .map(|observations| SubjectKeyArtifactDeletion {
                    directory,
                    names,
                    opened,
                    observations,
                    owner: PhantomData,
                })
            })
            .map_err(|_| BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable))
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
    /// caller records in the D1 `Confirmed` receipt.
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
fn observe(
    slot: SubjectKeyArtifactSlot,
    file: &OwnedFd,
) -> rustix::io::Result<SubjectKeyArtifactObservation> {
    fs::fstat(file).map(|stat| SubjectKeyArtifactObservation {
        slot,
        file_id: [stat.st_dev, stat.st_ino],
    })
}

/// Open and lock the file at `name`, or `None` when no entry has that name.
fn open_present(directory: &OwnedFd, name: &str) -> rustix::io::Result<Option<OwnedFd>> {
    match fs::openat(directory, name, FILE_FLAGS, Mode::empty()) {
        Ok(file) => lock_file(directory, name, &file).map(|()| Some(file)),
        Err(error) if error == Errno::NOENT => Ok(None),
        Err(error) => Err(error),
    }
}

/// Unlink `name` only while it still names the locked `file`, then sync it.
fn unlink(directory: &OwnedFd, name: &str, file: &OwnedFd) -> rustix::io::Result<()> {
    validate_file_identity(directory, name, file)
        .and_then(|()| fs::unlinkat(directory, name, AtFlags::empty()))
        .and_then(|()| fs::fsync(file))
}

/// The #206 confirmed absence: the no-follow lookup reports `ENOENT`.
fn confirm_absent(directory: &OwnedFd, name: &str) -> rustix::io::Result<()> {
    enforce(fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).err() == Some(Errno::NOENT))
}

#[cfg(test)]
mod tests;
