#![cfg(any(test, feature = "test-support"))]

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DeletionStage {
    Checked,
    Unlinked,
    DirectorySynced,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SubjectKeyArtifactBeginError {
    #[error("subject key artifact is not private")]
    NotPrivate,
    #[error("subject key artifact deletion is unavailable")]
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectKeyArtifactObservation {
    pub name: Vec<u8>,
    pub file_id: [u64; 2],
}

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
    /// # Errors
    /// Returns `Unavailable(InterfaceUnavailable)` when beginning or finishing deletion fails.
    pub fn delete_subject_key_artifact(
        &self,
        owner: &SubjectOwnerExclusiveGuard<'_>,
        name: &SubjectKeyArtifactName,
    ) -> Result<(), BridgeError> {
        self.begin_subject_key_artifact_deletion(owner, name, &[])
            .map_err(|_| BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable))
            .and_then(SubjectKeyArtifactDeletion::finish)
    }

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
    #[must_use]
    pub fn observations(&self) -> &[SubjectKeyArtifactObservation] {
        &self.observations
    }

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

fn observe(name: &[u8], file: &OwnedFd) -> rustix::io::Result<SubjectKeyArtifactObservation> {
    fs::fstat(file).map(|stat| SubjectKeyArtifactObservation {
        name: name.to_vec(),
        file_id: [stat.st_dev, stat.st_ino],
    })
}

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

fn components(names: &[Vec<u8>]) -> bool {
    names.iter().all(|name| component(name))
}

fn component(name: &[u8]) -> bool {
    !matches!(name, b"" | b"." | b"..") && !name.iter().any(|byte| matches!(byte, 0 | b'/'))
}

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

fn unlink(directory: &OwnedFd, name: &[u8], file: &OwnedFd) -> rustix::io::Result<()> {
    validate_file_identity(directory, name, file)
        .and_then(|()| fs::unlinkat(directory, name, AtFlags::empty()))
        .and_then(|()| fs::fsync(file))
}

fn confirm_absent(directory: &OwnedFd, name: &[u8]) -> rustix::io::Result<()> {
    enforce(fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).err() == Some(Errno::NOENT))
}

#[cfg(test)]
mod tests;
