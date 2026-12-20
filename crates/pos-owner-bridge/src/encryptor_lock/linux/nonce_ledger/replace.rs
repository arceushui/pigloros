#![cfg(any(test, feature = "test-support"))]

use std::io;

use super::super::commit::{CommitStage, StagedFile};
use super::super::enforce;
use super::{SubjectEncryptorLock, LEDGER_NAME, MAX_LEDGER_BYTES, TEMPORARY_NAME};
use crate::{BridgeError, UnavailableCode};

impl SubjectEncryptorLock {
    /// # Errors
    /// Returns `Unavailable(InterfaceUnavailable)` on input above 1 MiB, missing
    /// or unsafe state, contention, or any I/O failure. An error may follow
    /// rename: the outcome is unconfirmed. Keep the guard for recovery, never
    /// restore stale counters or use a candidate nonce on this error alone.
    pub fn replace_nonce_ledger_bytes(&self, bytes: &[u8]) -> Result<(), BridgeError> {
        self.replace_observing(bytes, |_| Ok(()))
    }

    fn replace_observing(
        &self,
        bytes: &[u8],
        after: impl FnMut(CommitStage) -> io::Result<()>,
    ) -> Result<(), BridgeError> {
        enforce(bytes.len() <= MAX_LEDGER_BYTES)
            .and_then(|()| StagedFile::open(&self.directory, LEDGER_NAME, TEMPORARY_NAME, true))
            .map_err(io::Error::from)
            .and_then(|staged| staged.commit(bytes, after))
            .map_err(|_| BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable))
    }
}

#[cfg(test)]
mod tests;
