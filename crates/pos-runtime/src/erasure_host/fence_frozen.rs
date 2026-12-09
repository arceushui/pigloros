#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The Gateway's read of the B6 fence rows to tell a frozen Timeline from a failed read.

use super::{ErasureHostErrorV1, ErasureReadSenderV1, MapStoreErrorV1};
use pos_core::TimelineId;

impl ErasureReadSenderV1<'_> {
    /// Whether the exact Timeline has a verified B6 fence row, that is, is
    /// frozen. A failed or malformed read is an error, never `false`.
    ///
    /// # Errors
    /// Returns a payload-free error when the sender is stale or the rows
    /// cannot be read.
    pub fn timeline_has_fence_rows(
        &mut self,
        timeline: TimelineId,
    ) -> Result<bool, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store_ref()
            .timeline_has_fence_rows(timeline)
            .map_store_error()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
