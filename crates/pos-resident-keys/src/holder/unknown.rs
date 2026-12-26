//! Confirming a database: the keys that it doesn't know are destroyed.

use std::collections::BTreeSet;

use pos_core::ResidentStartFactsV1;

use super::leave::Leave;
use super::{forget, ResidentKeyHolder, Result};
use crate::{noted_number, ResidentFileFactsV1, ResidentStartRefusalV1};

impl ResidentKeyHolder {
    /// Destroys the handed-out keys that have no row in a database that the
    /// operator has confirmed, and returns how many there were. They get no
    /// log entry. `store` is what that store knows for a start of this holder.
    ///
    /// # Errors
    /// Returns the errors of [`Self::check_destroy_unknown`] and of a write.
    pub fn destroy_unknown(&mut self, store: &ResidentStartFactsV1) -> Result<usize> {
        let leave = self.confirmable(store)?;
        let unknown = self.unknown_to(store);
        let mut next = self.content.clone();
        forget(&mut next, &unknown);
        self.commit(next, leave).map(|()| {
            self.copies.due_now();
            unknown.len()
        })
    }

    /// Counts the keys that [`Self::destroy_unknown`] would destroy.
    ///
    /// It makes the same checks and changes nothing. Ask this first, so that
    /// the operator can agree to the loss.
    ///
    /// It refuses a damaged store, and one that notes a higher number than the
    /// file's: the file is older than that store says.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Start`](crate::ResidentKeyErrorV1::Start)
    /// for a damaged store, while the key file is older than it says, or while
    /// the database is too old to know what to delete, and
    /// [`ResidentKeyErrorV1::Closed`](crate::ResidentKeyErrorV1::Closed).
    pub fn check_destroy_unknown(&self, store: &ResidentStartFactsV1) -> Result<usize> {
        self.confirmable(store)
            .map(|_| self.unknown_to(store).len())
    }

    /// Fails unless this database may be confirmed against this key file.
    fn confirmable(&self, store: &ResidentStartFactsV1) -> Result<Leave> {
        self.not_closed()?;
        if ResidentFileFactsV1::store_damaged(Some(&self.facts()), store) {
            return Err(ResidentStartRefusalV1::ResidentStoreDamaged.into());
        }
        let leave = self.not_older_than(&store.files)?;
        self.new_enough(store)?;
        Ok(leave)
    }

    /// Fails while a database has noted no number that reaches the log entries
    /// that were dropped.
    pub(super) fn new_enough(&self, store: &ResidentStartFactsV1) -> Result<()> {
        let shared = &self.content.shared;
        let noted = noted_number(&store.files, shared.file_id).unwrap_or(0);
        if noted < shared.dropped_through {
            return Err(ResidentStartRefusalV1::DatabaseTooOld.into());
        }
        Ok(())
    }

    /// The handed-out keys that a database has no row for.
    pub(super) fn unknown_to(&self, store: &ResidentStartFactsV1) -> Vec<[u8; 16]> {
        let known: BTreeSet<[u8; 16]> = store.keys.iter().map(|row| row.key_id).collect();
        let handed_out = self.content.host.handed_out.iter().copied();
        handed_out.filter(|id| !known.contains(id)).collect()
    }
}
