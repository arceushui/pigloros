//! Confirming a database: the keys that it doesn't know are destroyed.

use std::collections::BTreeSet;

use pos_core::ResidentStartFactsV1;

use super::{forget, ResidentKeyHolder, Result};
use crate::{noted_number, ResidentStartRefusalV1};

impl ResidentKeyHolder {
    /// Destroys the handed-out keys that have no row in a database that the
    /// operator has confirmed, and returns how many there were. They get no
    /// log entry. `store` is what that store knows for a start of this holder.
    ///
    /// It refuses while the store notes a higher number than the file's. The
    /// write would raise the file's number to that one, so a start would take
    /// an older file for the latest, and what only the newer one had logged
    /// would never be logged again.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Start`](crate::ResidentKeyErrorV1::Start)
    /// while the key file is older than the database says, or the database is
    /// too old to know what to delete,
    /// [`ResidentKeyErrorV1::Closed`](crate::ResidentKeyErrorV1::Closed) and
    /// the errors of a write.
    pub fn destroy_unknown(&mut self, store: &ResidentStartFactsV1) -> Result<usize> {
        self.not_closed()?;
        let noted = noted_number(&store.files, self.content.shared.file_id);
        if noted.is_some_and(|number| number > self.content.shared.number) {
            return Err(ResidentStartRefusalV1::KeyFileLostOrOld.into());
        }
        self.new_enough(store)?;
        let unknown = self.unknown_to(store);
        let mut next = self.content.clone();
        forget(&mut next, &unknown);
        self.commit(next).map(|()| {
            self.copies.due_now();
            unknown.len()
        })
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
