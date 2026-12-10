//! ADR-097 B6: the host reconciles the erasure fence rows before it is Ready.

use super::ErasureExecutionHostV1;
use pos_core::{ErasureErrorV1, ErasureRecoveryLimitsV1, ErasureVerifiedInventoryV1};
use pos_store::sqlite::erasure_fence_ready::{ErasureFenceNotReadyV1, ErasureFenceReadyV1};

/// The store side of the readiness reconciliation.
pub(super) trait ErasureFenceReadyPortV1 {
    /// Repair the fence rows to match the verified inventory, or refuse.
    fn reconcile_fence_rows_for_ready(
        &mut self,
        inventory: &ErasureVerifiedInventoryV1,
    ) -> Result<ErasureFenceReadyV1, ErasureFenceNotReadyV1>;

    /// Whether the exact Timeline has a verified fence row.
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn timeline_has_fence_rows(
        &self,
        timeline: pos_core::TimelineId,
    ) -> Result<bool, pos_core::CoreError>;

    /// Plant one valid fence row of the exact Timeline for a test.
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn plant_fence_row_for_test(
        &self,
        timeline: pos_core::TimelineId,
        lifecycle_code: i64,
    ) -> Result<(), pos_core::CoreError>;

    /// Plant one malformed fence row of the exact Timeline for a test.
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn plant_malformed_fence_row_for_test(
        &self,
        timeline: pos_core::TimelineId,
        lifecycle_code: i64,
    ) -> Result<(), pos_core::CoreError>;
}

impl ErasureFenceReadyPortV1 for pos_store::sqlite::SqliteStore {
    fn reconcile_fence_rows_for_ready(
        &mut self,
        inventory: &ErasureVerifiedInventoryV1,
    ) -> Result<ErasureFenceReadyV1, ErasureFenceNotReadyV1> {
        self.reconcile_erasure_fence_rows_for_ready(inventory)
    }

    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn timeline_has_fence_rows(
        &self,
        timeline: pos_core::TimelineId,
    ) -> Result<bool, pos_core::CoreError> {
        self.timeline_has_erasure_fence_rows(timeline)
    }

    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn plant_fence_row_for_test(
        &self,
        timeline: pos_core::TimelineId,
        lifecycle_code: i64,
    ) -> Result<(), pos_core::CoreError> {
        self.plant_erasure_fence_row_for_test(timeline, lifecycle_code)
    }

    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn plant_malformed_fence_row_for_test(
        &self,
        timeline: pos_core::TimelineId,
        lifecycle_code: i64,
    ) -> Result<(), pos_core::CoreError> {
        self.plant_malformed_erasure_fence_row_for_test(timeline, lifecycle_code)
    }
}

/// The memory adapter has no fence rows, so it has nothing to reconcile.
impl ErasureFenceReadyPortV1 for pos_store::memory::MemoryStore {
    fn reconcile_fence_rows_for_ready(
        &mut self,
        _inventory: &ErasureVerifiedInventoryV1,
    ) -> Result<ErasureFenceReadyV1, ErasureFenceNotReadyV1> {
        Ok(ErasureFenceReadyV1::NoFenceTable)
    }

    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn timeline_has_fence_rows(
        &self,
        _timeline: pos_core::TimelineId,
    ) -> Result<bool, pos_core::CoreError> {
        Ok(false)
    }

    /// A no-op: the memory adapter has no fence table, and
    /// `timeline_has_fence_rows` is always `Ok(false)` there.
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn plant_fence_row_for_test(
        &self,
        _timeline: pos_core::TimelineId,
        _lifecycle_code: i64,
    ) -> Result<(), pos_core::CoreError> {
        Ok(())
    }

    /// A no-op for the same reason.
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn plant_malformed_fence_row_for_test(
        &self,
        _timeline: pos_core::TimelineId,
        _lifecycle_code: i64,
    ) -> Result<(), pos_core::CoreError> {
        Ok(())
    }
}

impl ErasureExecutionHostV1 {
    /// Verify the inventory is current, then reconcile the fence rows to it.
    ///
    /// # Errors
    /// Returns [`ErasureErrorV1::ProvenanceMissing`] when the inventory is
    /// stale or the reconciliation refuses; the caller then stays not Ready.
    pub(super) fn verify_ready_inventory(
        &mut self,
        inventory: ErasureVerifiedInventoryV1,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<ErasureVerifiedInventoryV1, ErasureErrorV1> {
        let inventory = self.verify_current_inventory(inventory, limits)?;
        self.store
            .host_store()
            .reconcile_fence_rows_for_ready(&inventory)
            .map(|ready| {
                self.fence_readiness = Some(ready);
                inventory
            })
            .map_err(|ErasureFenceNotReadyV1| ErasureErrorV1::ProvenanceMissing)
    }

    /// What the last successful readiness reconciliation did, or `None` while
    /// the host is closed or poisoned.
    #[must_use]
    pub const fn fence_readiness(&self) -> Option<ErasureFenceReadyV1> {
        self.fence_readiness
    }
}
