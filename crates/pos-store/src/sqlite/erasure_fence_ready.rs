//! The ADR-097 B6 readiness entry for the erasure fence rows.
//!
//! The host calls [`SqliteStore::reconcile_erasure_fence_rows_for_ready`]
//! once per verified inventory, before the Gateway reports Ready. A writable
//! handle runs [`SqliteStore::reconcile_erasure_fence_rows`] and any refusal
//! keeps the host not Ready. A read-only handle can neither repair nor
//! contradict a row: it never writes the table, and its schema never creates
//! it, so it is Ready without reconciling.
//!
//! The reconciliation exists only in test-support builds until owner
//! activation (#1438); every other build reports `Ok` without touching the
//! store, exactly as it never creates the table.

use pos_core::ErasureVerifiedInventoryV1;

use super::SqliteStore;

/// The fence rows could not be reconciled, so the host must not become Ready.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErasureFenceNotReadyV1;

impl SqliteStore {
    /// Reconcile the fence rows before Ready; a refusal means not Ready.
    ///
    /// # Errors
    /// Returns [`ErasureFenceNotReadyV1`] when a writable handle's
    /// reconciliation refuses for any reason.
    pub fn reconcile_erasure_fence_rows_for_ready(
        &mut self,
        inventory: &ErasureVerifiedInventoryV1,
    ) -> Result<(), ErasureFenceNotReadyV1> {
        #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
        if !matches!(self.conn.is_readonly("main"), Ok(true)) {
            self.reconcile_erasure_fence_rows(inventory)
                .map_err(|_| ErasureFenceNotReadyV1)?;
        }
        let _ = inventory;
        Ok(())
    }
}
