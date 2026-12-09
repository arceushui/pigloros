//! The Gateway's read of the B6 fence rows to tell a frozen Timeline from a failed read.

use super::{ErasureHostErrorV1, ErasureReadSenderV1, MapStoreErrorV1};
use pos_core::{CoreError, TimelineId};

/// The store side of the frozen-Timeline read.
pub(super) trait ErasureFenceFrozenPortV1 {
    /// Whether the exact Timeline has a verified fence row.
    fn timeline_has_fence_rows(&self, timeline: TimelineId) -> Result<bool, CoreError>;
}

impl ErasureFenceFrozenPortV1 for pos_store::sqlite::SqliteStore {
    fn timeline_has_fence_rows(&self, timeline: TimelineId) -> Result<bool, CoreError> {
        self.timeline_has_erasure_fence_rows(timeline)
    }
}

/// The memory adapter has no fence rows, so no Timeline is frozen by one.
impl ErasureFenceFrozenPortV1 for pos_store::memory::MemoryStore {
    fn timeline_has_fence_rows(&self, _timeline: TimelineId) -> Result<bool, CoreError> {
        Ok(false)
    }
}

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
