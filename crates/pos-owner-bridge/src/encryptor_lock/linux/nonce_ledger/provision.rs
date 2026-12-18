#![cfg(any(test, feature = "test-support"))]

use rustix::fs::{self, AtFlags};
use rustix::io::Errno;

use super::super::commit::StagedFile;
use super::super::enforce;
use super::{SubjectEncryptorLock, LEDGER_NAME, MAX_LEDGER_BYTES, TEMPORARY_NAME};
use crate::{BridgeError, UnavailableCode};

impl SubjectEncryptorLock {
    /// # Errors
    /// Returns `Unavailable(InterfaceUnavailable)` on input above 1 MiB, a
    /// lookup failure other than absence, an unsafe or busy temporary slot, a
    /// readback that differs, or any I/O failure. An error may follow the
    /// rename: the outcome is unconfirmed.
    pub fn provision_nonce_ledger_if_absent(&self, bytes: &[u8]) -> Result<bool, BridgeError> {
        self.ledger_is_absent().and_then(|absent| {
            if absent {
                self.create_ledger(bytes).map(|()| true)
            } else {
                Ok(false)
            }
        })
    }

    fn ledger_is_absent(&self) -> Result<bool, BridgeError> {
        match fs::statat(&self.directory, LEDGER_NAME, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(false),
            Err(Errno::NOENT) => Ok(true),
            Err(_) => Err(BridgeError::Unavailable(
                UnavailableCode::InterfaceUnavailable,
            )),
        }
    }

    fn create_ledger(&self, bytes: &[u8]) -> Result<(), BridgeError> {
        enforce(bytes.len() <= MAX_LEDGER_BYTES)
            .and_then(|()| StagedFile::open(&self.directory, LEDGER_NAME, TEMPORARY_NAME, false))
            .map_err(std::io::Error::from)
            .and_then(|staged| staged.commit(bytes, |_| Ok(())))
            .map_err(|_| BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable))
            .and_then(|()| self.read_nonce_ledger_bytes())
            .and_then(|stored| {
                (stored == bytes)
                    .then_some(())
                    .ok_or(BridgeError::Unavailable(
                        UnavailableCode::InterfaceUnavailable,
                    ))
            })
    }
}
