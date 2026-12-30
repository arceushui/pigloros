//! The stored form of a Timeline's rows, read without any key.
//!
//! An erasure reads it in pages to see that nothing of a Timeline is left in
//! clear, and which person keys its sealed rows name.

use std::collections::BTreeSet;

use pos_core::{CoreError, EntityId};
use pos_crypto::person_event::PersonEventV1;

/// What one page of the stored rows of a Timeline holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRowsPageV1 {
    /// Where the next page starts, none after the last.
    pub next: Option<Vec<u8>>,
    /// Whether a row of the page holds content in clear, or a table that isn't
    /// written for a person has a row of the Timeline.
    pub clear: bool,
    /// The person and epoch of each key that a sealed row of the page names.
    pub keys: Vec<(EntityId, u64)>,
}

/// One page while a store fills it.
pub(crate) struct StoredRowsFillV1 {
    max_rows: usize,
    max_bytes: usize,
    rows: usize,
    bytes: usize,
    clear: bool,
    keys: BTreeSet<(EntityId, u64)>,
}

impl StoredRowsFillV1 {
    pub(crate) const fn new(max_rows: usize, max_bytes: usize) -> Self {
        Self {
            max_rows,
            max_bytes,
            rows: 0,
            bytes: 0,
            clear: false,
            keys: BTreeSet::new(),
        }
    }

    /// Count a row of `size` stored bytes into the page, unless the page is
    /// full. A page takes at least one row.
    pub(crate) const fn takes(&mut self, size: usize) -> bool {
        let full = self.rows > 0
            && (self.rows >= self.max_rows || size > self.max_bytes.saturating_sub(self.bytes));
        if !full {
            self.rows += 1;
            self.bytes = self.bytes.saturating_add(size);
        }
        !full
    }

    /// Mark the page as holding content in clear if `clear`.
    pub(crate) const fn note_clear(&mut self, clear: bool) {
        self.clear |= clear;
    }

    /// Note a key that a row names.
    pub(crate) fn note_key(&mut self, person: EntityId, epoch: u64) {
        self.keys.insert((person, epoch));
    }

    /// Note the stored payload of one Event: the key it names if it is sealed,
    /// and content in clear otherwise.
    pub(crate) fn note_event(&mut self, payload: &[u8]) {
        if let Ok(sealed) = PersonEventV1::from_bytes(payload) {
            self.note_key(sealed.person_id(), sealed.epoch());
        } else {
            self.note_clear(true);
        }
    }

    pub(crate) fn finish(self, next: Option<Vec<u8>>) -> StoredRowsPageV1 {
        StoredRowsPageV1 {
            next,
            clear: self.clear,
            keys: self.keys.into_iter().collect(),
        }
    }
}

/// The error for a cursor that no page of this store named.
pub(crate) fn cursor_error() -> CoreError {
    CoreError::Storage("the cursor of a stored-rows page is not usable".to_owned())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
