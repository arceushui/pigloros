//! What a key file says without any key, and what a holder is told to write.
//! Every debug form leaves out the ids.

use std::collections::BTreeSet;
use std::fmt;

use pos_core::{ResidentHolderV1, ResidentRoleV1, WallTime};
use pos_crypto::resident::key_file::{ResidentDeletionV1, ResidentLogEntryV1};

use crate::named_keys;

/// One key of a file, without the key.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ResidentKeyFactV1 {
    pub key_id: [u8; 16],
    pub role: ResidentRoleV1,
    pub handed_out: bool,
    pub kept_out_of_copy: bool,
}

impl fmt::Debug for ResidentKeyFactV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentKeyFactV1")
            .field("role", &self.role)
            .field("handed_out", &self.handed_out)
            .field("kept_out_of_copy", &self.kept_out_of_copy)
            .finish_non_exhaustive()
    }
}

/// One entry of the deletion log and whether a confirmed copy holds it.
#[derive(Clone, Eq, PartialEq)]
pub struct ResidentLogFactV1 {
    pub entry: ResidentLogEntryV1,
    pub held: bool,
}

impl fmt::Debug for ResidentLogFactV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentLogFactV1")
            .field("number", &self.entry.number)
            .field("held", &self.held)
            .finish_non_exhaustive()
    }
}

/// What a key file says, without any key, for the start check.
#[derive(Clone, Eq, PartialEq)]
pub struct ResidentFileFactsV1 {
    pub holder: ResidentHolderV1,
    pub file_id: [u8; 16],
    pub number: u64,
    pub dropped_through: u64,
    pub just_restored: bool,
    pub keys: Vec<ResidentKeyFactV1>,
    pub log: Vec<ResidentLogFactV1>,
    /// The number of the last confirmed copy, if there is one.
    pub confirmed_number: Option<u64>,
    /// Whether the file stands in for its confirmed copy: there is none and
    /// none is begun.
    pub stands_in: bool,
    pub backup: bool,
}

impl fmt::Debug for ResidentFileFactsV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentFileFactsV1")
            .field("holder", &self.holder)
            .field("number", &self.number)
            .field("dropped_through", &self.dropped_through)
            .field("just_restored", &self.just_restored)
            .field("keys", &self.keys.len())
            .field("log", &self.log.len())
            .field("confirmed_number", &self.confirmed_number)
            .field("stands_in", &self.stands_in)
            .field("backup", &self.backup)
            .finish_non_exhaustive()
    }
}

/// What a start writes into the key file before the store is changed.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct ResidentFileActionsV1 {
    /// Entries that the log may lack, each with the time the store recorded.
    pub log: Vec<(ResidentDeletionV1, WallTime)>,
    /// Keys to destroy.
    pub destroy: Vec<[u8; 16]>,
    /// Keys to mark as handed out.
    pub mark: Vec<[u8; 16]>,
}

impl fmt::Debug for ResidentFileActionsV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentFileActionsV1")
            .field("log", &self.log.len())
            .field("destroy", &self.destroy.len())
            .field("mark", &self.mark.len())
            .finish()
    }
}

/// What a start couldn't write, because it doesn't fit the key file.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct ResidentStartLeftV1 {
    /// The deletions that aren't logged, with or without keys.
    pub entries: Vec<ResidentDeletionV1>,
    /// The keys they name, which stay.
    pub keys: Vec<[u8; 16]>,
}

impl ResidentStartLeftV1 {
    /// These deletions, with the keys that they name.
    #[must_use]
    pub fn of(entries: Vec<ResidentDeletionV1>) -> Self {
        let keys: BTreeSet<[u8; 16]> = entries.iter().flat_map(named_keys).copied().collect();
        Self {
            entries,
            keys: keys.into_iter().collect(),
        }
    }
}

impl fmt::Debug for ResidentStartLeftV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentStartLeftV1")
            .field("entries", &self.entries.len())
            .field("keys", &self.keys.len())
            .finish()
    }
}

/// What a look at the second place found. With `writable`, a copy can be
/// written there now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentPlaceAnswerV1 {
    /// The place can't be used: nothing is written there and nothing there
    /// counts as confirmed.
    Away,
    /// It holds a copy that the holder may not replace.
    NotOurs,
    /// It holds no copy.
    Empty { writable: bool },
    /// It holds the copy that the holder confirmed last.
    Confirmed { writable: bool },
    /// It holds another copy that the holder may replace.
    Replaceable { writable: bool },
}
