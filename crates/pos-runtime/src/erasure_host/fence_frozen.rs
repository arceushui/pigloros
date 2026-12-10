#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The Gateway's read of the B6 fence rows to tell a frozen Timeline from a failed read.

use super::{ErasureExecutionHostV1, ErasureHostErrorV1, ErasureReadSenderV1, MapStoreErrorV1};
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

impl ErasureExecutionHostV1 {
    /// Plant one valid fence row of the exact Timeline on the store's own
    /// connection, for tests.
    ///
    /// # Errors
    /// Returns a payload-free error when the row cannot be written.
    #[cfg(any(test, feature = "test-support"))]
    pub fn plant_fence_row_for_test(
        &mut self,
        timeline: TimelineId,
        lifecycle_code: i64,
    ) -> Result<(), ErasureHostErrorV1> {
        self.store
            .host_store_ref()
            .plant_fence_row_for_test(timeline, lifecycle_code)
            .map_store_error()
    }

    /// Plant one malformed fence row of the exact Timeline, for tests.
    ///
    /// # Errors
    /// Returns a payload-free error when the row cannot be written.
    #[cfg(any(test, feature = "test-support"))]
    pub fn plant_malformed_fence_row_for_test(
        &mut self,
        timeline: TimelineId,
        lifecycle_code: i64,
    ) -> Result<(), ErasureHostErrorV1> {
        self.store
            .host_store_ref()
            .plant_malformed_fence_row_for_test(timeline, lifecycle_code)
            .map_store_error()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
