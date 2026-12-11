//! A host read sender's reads inside the Gateway's fenced consent snapshot.

use super::{
    ConsentSnapshotReadErrorV1, ErasureExecutionHostV1, ErasureHostErrorV1, ErasureReadSenderV1,
};
use pos_core::{ConsentAuthority, ConsentAuthorityErrorV1};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::time::Duration;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

impl ErasureExecutionHostV1 {
    /// Fence every [`Self::read_fenced`] with `authority`'s consent snapshot.
    pub fn bind_consent_read_authority(&mut self, authority: ConsentAuthority) {
        self.consent_read_authority = Some(authority);
    }

    /// Run `read` with a fresh sender, inside the bound authority's fenced
    /// consent snapshot when one is bound.
    ///
    /// # Errors
    /// The refusals of [`ErasureReadSenderV1::with_consent_snapshot`]; with
    /// no authority bound, a stale host or the failure of `read`. A host bound
    /// to a leased consent permit with no read authority refuses every read as
    /// quarantined.
    pub fn read_fenced<T>(
        &mut self,
        read: impl FnOnce(&mut ErasureReadSenderV1<'_>) -> Result<T, ErasureHostErrorV1>,
    ) -> Result<T, ConsentSnapshotReadErrorV1<ErasureHostErrorV1>> {
        let authority = self.consent_read_authority.clone();
        let required = self.consent_read_required;
        let mut sender = self
            .read_sender()
            .map_err(ConsentSnapshotReadErrorV1::Host)?;
        match authority {
            Some(authority) => {
                sender.with_consent_snapshot(&authority, &mut std::thread::sleep, read)
            }
            None if required => Err(ConsentSnapshotReadErrorV1::Authority(
                ConsentAuthorityErrorV1::Quarantined,
            )),
            None => read(&mut sender).map_err(ConsentSnapshotReadErrorV1::Read),
        }
    }
}

impl ErasureReadSenderV1<'_> {
    /// Fence the bound consent read authority on the read transaction a
    /// protected effect interval holds, before any data is read in it.
    ///
    /// # Errors
    /// The authority's refusal; a host bound to a leased consent permit with
    /// no read authority is refused as quarantined.
    pub(super) fn require_consent_in_interval(&self) -> Result<(), ConsentAuthorityErrorV1> {
        match (
            &self.host.consent_read_authority,
            self.host.consent_read_required,
        ) {
            (Some(authority), _) => self
                .host
                .store
                .host_store_ref()
                .require_consent_in_open_transaction(authority),
            (None, true) => Err(ConsentAuthorityErrorV1::Quarantined),
            (None, false) => Ok(()),
        }
    }

    /// Run `read` with this sender inside the fenced consent snapshot.
    ///
    /// The snapshot is open for the whole of `read`, so every sender read in it
    /// sees the store as the fence checked it. It is closed again when `read`
    /// returns or panics.
    ///
    /// # Errors
    /// Returns a stale-generation error, the authority's refusal (`Busy`
    /// leaves it serving; `LeaseFenced` and `Quarantined` mean it is
    /// quarantined), or the failure of `read`.
    pub fn with_consent_snapshot<T, E>(
        &mut self,
        authority: &ConsentAuthority,
        sleep: &mut dyn FnMut(Duration),
        read: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, ConsentSnapshotReadErrorV1<E>> {
        self.host
            .ensure_generation(self.generation)
            .map_err(ConsentSnapshotReadErrorV1::Host)
            .and_then(|()| {
                self.host
                    .store
                    .host_store_ref()
                    .begin_consent_snapshot(authority, sleep)
                    .map_err(ConsentSnapshotReadErrorV1::Authority)
            })
            .and_then(|()| self.read_then_close(authority, read))
    }

    fn read_then_close<T, E>(
        &mut self,
        authority: &ConsentAuthority,
        read: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, ConsentSnapshotReadErrorV1<E>> {
        let outcome = catch_unwind(AssertUnwindSafe(|| read(self)));
        let closed = self
            .host
            .store
            .host_store_ref()
            .end_consent_snapshot(authority);
        match outcome {
            Err(panic) => resume_unwind(panic),
            Ok(result) => closed
                .map_err(ConsentSnapshotReadErrorV1::Authority)
                .and_then(|()| result.map_err(ConsentSnapshotReadErrorV1::Read)),
        }
    }
}
