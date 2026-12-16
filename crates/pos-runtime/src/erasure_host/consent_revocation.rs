//! The store side of the Gateway's consent revocation journal.

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
mod journal;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub use journal::{
    ConsentRevocationJournalV1, GatewayRevocationSignerErrorV1, GatewayRevocationSignerV1,
};

/// The store side of the revocation journal.
pub(super) trait ConsentRevocationJournalPortV1 {
    /// The journal-bearing store, or `None` for an adapter that has no journal.
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn consent_journal_store(&self) -> Option<&pos_store::sqlite::SqliteStore>;
}

impl ConsentRevocationJournalPortV1 for pos_store::sqlite::SqliteStore {
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn consent_journal_store(&self) -> Option<&pos_store::sqlite::SqliteStore> {
        Some(self)
    }
}

impl ConsentRevocationJournalPortV1 for pos_store::memory::MemoryStore {
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn consent_journal_store(&self) -> Option<&pos_store::sqlite::SqliteStore> {
        None
    }
}
