//! A host read sender's reads inside the Gateway's fenced consent snapshot.

use super::{ConsentSnapshotReadErrorV1, ErasureReadSenderV1};
use pos_core::ConsentAuthority;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::time::Duration;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

impl ErasureReadSenderV1<'_> {
    /// Run `read` with this sender inside the consent authority's fenced read
    /// snapshot, under the current inventory generation.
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
