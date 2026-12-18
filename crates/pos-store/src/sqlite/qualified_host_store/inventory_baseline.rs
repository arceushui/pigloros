#![cfg(any(test, feature = "test-support"))]
//! The question the host asks before it issues a sender: did another
//! participant commit since the store saved its inventory baseline.

use super::super::sqlite_data_version;
use super::{QualifiedHostStoreV1, SqliteStore, StoreRefusalV1};

impl SqliteStore {
    /// Whether the store's change counter differs from the one saved with the
    /// last complete inventory. A store without a bound gate has no baseline.
    fn inventory_baseline_moved(&self) -> Result<bool, rusqlite::Error> {
        if !self.erasure_gate_bound {
            return Ok(false);
        }
        sqlite_data_version(&self.conn)
            .map(|observed| observed != self.erasure_inventory_data_version)
    }
}

impl QualifiedHostStoreV1 {
    /// Whether another participant committed since the inventory baseline was
    /// saved, in one guarded call.
    ///
    /// # Errors
    /// Returns `Busy` or `Quarantined` for a call refused before it began, and
    /// `Quarantined` when the counter cannot be read.
    pub fn inventory_baseline_moved(&self) -> Result<bool, StoreRefusalV1> {
        self.locked(|state| {
            state.run(&mut |wait| (self.sleep)(wait), |store, _| {
                store.inventory_baseline_moved()
            })
        })
        .and_then(|read| read.map_err(|_| StoreRefusalV1::Quarantined))
    }
}
