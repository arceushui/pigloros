//! ADR-097 B6: the host reconciles the erasure fence rows before it is Ready.

use super::ErasureExecutionHostV1;
use pos_core::{ErasureErrorV1, ErasureRecoveryLimitsV1, ErasureVerifiedInventoryV1};
use pos_store::sqlite::erasure_fence_ready::ErasureFenceNotReadyV1;

/// The store side of the readiness reconciliation.
pub(super) trait ErasureFenceReadyPortV1 {
    /// Repair the fence rows to match the verified inventory, or refuse.
    fn reconcile_fence_rows_for_ready(
        &mut self,
        inventory: &ErasureVerifiedInventoryV1,
    ) -> Result<(), ErasureFenceNotReadyV1>;
}

impl ErasureFenceReadyPortV1 for pos_store::sqlite::SqliteStore {
    fn reconcile_fence_rows_for_ready(
        &mut self,
        inventory: &ErasureVerifiedInventoryV1,
    ) -> Result<(), ErasureFenceNotReadyV1> {
        self.reconcile_erasure_fence_rows_for_ready(inventory)
    }
}

/// The memory adapter has no fence rows, so it has nothing to reconcile.
impl ErasureFenceReadyPortV1 for pos_store::memory::MemoryStore {
    fn reconcile_fence_rows_for_ready(
        &mut self,
        _inventory: &ErasureVerifiedInventoryV1,
    ) -> Result<(), ErasureFenceNotReadyV1> {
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
            .map(|()| inventory)
            .map_err(|ErasureFenceNotReadyV1| ErasureErrorV1::ProvenanceMissing)
    }
}
