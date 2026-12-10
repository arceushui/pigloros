//! The ADR-097 B6 readiness entry for the erasure fence rows.
//!
//! The host calls [`SqliteStore::reconcile_erasure_fence_rows_for_ready`]
//! once per verified inventory, before the Gateway reports Ready. A writable
//! handle runs [`SqliteStore::reconcile_erasure_fence_rows`] and any refusal
//! keeps the host not Ready. A read-only handle can neither repair nor
//! contradict a row: it never writes the table, and its schema never creates
//! it, so it is Ready without reconciling.
//!
//! The entry reports what it did as an [`ErasureFenceReadyV1`]: `Reconciled`
//! after a repair, `Skipped` when it did not reconcile.
//!
//! The reconciliation exists only in test-support builds until owner
//! activation (#1438); every other build reports `Skipped` without touching
//! the store, exactly as it never creates the table.
//!
//! That `Skipped` is fail-open, so this gate must change with the other fence
//! gates: the `cfg` of `erasure_fence_rows`, `erasure_fence_reconcile` and the
//! writers in `erasure_fence_writers`, plus their `mod` lines and the schema
//! call in `sqlite.rs`. Ungating in #1438 removes all of them, this one
//! included. The `tests` module below fails when any of those gates is
//! removed or changed alone.

use pos_core::ErasureVerifiedInventoryV1;

use super::SqliteStore;

/// The fence rows could not be reconciled, so the host must not become Ready.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErasureFenceNotReadyV1;

/// What the readiness entry did before the host became Ready.
///
/// It has no `Default`: every outcome is a decision a caller can observe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErasureFenceReadyV1 {
    /// A writable handle reconciled the fence rows to the verified inventory.
    Reconciled,
    /// The handle did not reconcile: it is read-only, or this build has no
    /// fence table.
    Skipped,
    /// The adapter has no fence rows at all.
    NoFenceTable,
}

impl SqliteStore {
    /// Reconcile the fence rows before Ready; a refusal means not Ready.
    ///
    /// # Errors
    /// Returns [`ErasureFenceNotReadyV1`] when a writable handle's
    /// reconciliation refuses for any reason.
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    pub fn reconcile_erasure_fence_rows_for_ready(
        &mut self,
        inventory: &ErasureVerifiedInventoryV1,
    ) -> Result<ErasureFenceReadyV1, ErasureFenceNotReadyV1> {
        if matches!(self.conn.is_readonly("main"), Ok(true)) {
            Ok(ErasureFenceReadyV1::Skipped)
        } else {
            self.reconcile_erasure_fence_rows(inventory)
                .map(|()| ErasureFenceReadyV1::Reconciled)
                .map_err(|_| ErasureFenceNotReadyV1)
        }
    }

    /// Report `Skipped`: this build has no fence table to reconcile.
    ///
    /// # Errors
    /// Never fails in this build.
    #[cfg(not(all(target_os = "linux", any(test, feature = "test-support"))))]
    pub const fn reconcile_erasure_fence_rows_for_ready(
        &mut self,
        _inventory: &ErasureVerifiedInventoryV1,
    ) -> Result<ErasureFenceReadyV1, ErasureFenceNotReadyV1> {
        Ok(ErasureFenceReadyV1::Skipped)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    /// The one predicate every erasure fence gate must spell identically.
    macro_rules! gate {
        ($prefix:literal, $suffix:literal) => {
            concat!(
                $prefix,
                "all(target_os = \"linux\", any(test, feature = \"test-support\"))",
                $suffix
            )
        };
    }

    #[test]
    fn the_fence_gates_of_every_module_change_together() {
        let sources = [
            (
                "erasure_fence_ready.rs",
                include_str!("erasure_fence_ready.rs"),
                gate!(
                    "#[cfg(",
                    ")]\n    pub fn reconcile_erasure_fence_rows_for_ready("
                ),
            ),
            (
                "erasure_fence_ready.rs (complement)",
                include_str!("erasure_fence_ready.rs"),
                gate!(
                    "#[cfg(not(",
                    "))]\n    pub const fn reconcile_erasure_fence_rows_for_ready("
                ),
            ),
            (
                "erasure_fence_reconcile.rs",
                include_str!("erasure_fence_reconcile.rs"),
                gate!("#![cfg(", ")]\n//! ADR-097 B6 readiness"),
            ),
            (
                "erasure_fence_rows.rs",
                include_str!("erasure_fence_rows.rs"),
                gate!("#![cfg(", ")]\n//! ADR-097 B6 durable"),
            ),
            (
                "erasure_fence_frozen.rs",
                include_str!("erasure_fence_frozen.rs"),
                gate!("#![cfg(", ")]\n//! The exact-Timeline read"),
            ),
            (
                "sqlite.rs (frozen mod)",
                include_str!("../sqlite.rs"),
                gate!("#[cfg(", ")]\nmod erasure_fence_frozen;"),
            ),
            (
                "mirror.rs",
                include_str!("erasure_fence_writers/mirror.rs"),
                gate!("#![cfg(", ")]\n//! ADR-097 B6 writers"),
            ),
            (
                "erasure_fence_writers.rs (mod)",
                include_str!("erasure_fence_writers.rs"),
                gate!("#[cfg(", ")]\nmod mirror;"),
            ),
            (
                "erasure_fence_writers.rs (call)",
                include_str!("erasure_fence_writers.rs"),
                gate!("#[cfg(", ")]\n    mirror::write_erasure_fence_rows"),
            ),
            (
                "sqlite.rs (reconcile mod)",
                include_str!("../sqlite.rs"),
                gate!("#[cfg(", ")]\npub mod erasure_fence_reconcile;"),
            ),
            (
                "sqlite.rs (rows mod)",
                include_str!("../sqlite.rs"),
                gate!("#[cfg(", ")]\npub mod erasure_fence_rows;"),
            ),
            (
                "sqlite.rs (schema call)",
                include_str!("../sqlite.rs"),
                gate!(
                    "#[cfg(",
                    ")]\n                    self.prepare_erasure_fence_rows_schema()"
                ),
            ),
            (
                "erasure_fence_writers.rs (complement)",
                include_str!("erasure_fence_writers.rs"),
                gate!("#[cfg(not(", "))]\n    let _ = conn;"),
            ),
        ];
        for (name, source, needle) in sources {
            assert!(
                source.contains(needle),
                "{name} lost the fence gate {needle:?} (or a comment was inserted \
                 between the cfg line and the item)"
            );
        }
    }
}
