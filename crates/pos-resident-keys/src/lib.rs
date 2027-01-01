//! Keeps one holder's resident key file and its sealed copy on disk, and
//! decides whether a start may go on.
//!
//! A holder is the service that has one key file. Everything that touches a
//! file or a terminal exists only on Linux. The crate starts no thread, reads no
//! environment variable and writes no log, and every time comes from the
//! caller.

#![forbid(unsafe_code)]
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

mod error;
mod facts;
#[cfg(target_os = "linux")]
mod holder;
mod start;
#[cfg(target_os = "linux")]
pub mod terminal;
mod utc;

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use pos_core::{EntityId, ErasureReferenceV1, ResidentGrantRefV1, ResidentNotedFileV1, WallTime};
use pos_crypto::resident::key_file::{ResidentDeletionV1, ResidentLogEntryV1};

pub use error::ResidentKeyErrorV1;
pub use facts::{
    ResidentFileActionsV1, ResidentFileFactsV1, ResidentKeyFactV1, ResidentLogFactV1,
    ResidentPlaceAnswerV1, ResidentStartLeftV1,
};
#[cfg(target_os = "linux")]
pub use holder::{
    ResidentCopiedV1, ResidentCopyJobV1, ResidentCopyOutcomeV1, ResidentFinishedRestoreV1,
    ResidentFinishedV1, ResidentKeyConfigV1, ResidentKeyHolder, ResidentLentKeys,
    ResidentLookJobV1, ResidentLookV1, ResidentNewFileV1, ResidentNotOursHoldV1,
    ResidentPlaceJobV1, ResidentPlaceMountV1, ResidentPlaceSetUpV1, ResidentReceiptStateV1,
    ResidentRestoreCheckV1, ResidentRestoreNoteV1, ResidentRestoreV1, ResidentRestoredV1,
    ResidentStartDoneV1, ResidentStartedAgainV1, ResidentStatusV1,
};
pub use start::{
    check_start, log_for_new_file, resident_start_query, ResidentFilePlanV1, ResidentFileStateV1,
    ResidentRegistryActionV1, ResidentRevocationV1, ResidentStartPlanV1, ResidentStartRefusalV1,
};
pub use utc::resident_utc_text;

/// The highest number noted under a file id, if any was.
fn noted_number(files: &[ResidentNotedFileV1], file_id: [u8; 16]) -> Option<u64> {
    files
        .iter()
        .filter(|file| file.file_id == file_id)
        .filter_map(|file| file.number)
        .map(NonZeroU64::get)
        .max()
}

/// The keys that a deletion names.
fn named_keys(deletion: &ResidentDeletionV1) -> &[[u8; 16]] {
    match deletion {
        ResidentDeletionV1::PermissionEnded { key_id, .. } => key_id.as_slice(),
        ResidentDeletionV1::RetentionEnded { key_ids, .. }
        | ResidentDeletionV1::Erasure { key_ids, .. } => key_ids,
    }
}

/// The request whose erasure an entry records.
const fn erasure_request(deletion: &ResidentDeletionV1) -> Option<ErasureReferenceV1> {
    match deletion {
        ResidentDeletionV1::Erasure { request_digest, .. } => Some(*request_digest),
        ResidentDeletionV1::PermissionEnded { .. } | ResidentDeletionV1::RetentionEnded { .. } => {
            None
        }
    }
}

/// The grant whose end an entry records.
const fn grant_of(deletion: &ResidentDeletionV1) -> Option<ResidentGrantRefV1> {
    match deletion {
        ResidentDeletionV1::PermissionEnded {
            grant_timeline,
            grant_event,
            ..
        } => Some(ResidentGrantRefV1 {
            timeline: *grant_timeline,
            event: *grant_event,
        }),
        ResidentDeletionV1::RetentionEnded { .. } | ResidentDeletionV1::Erasure { .. } => None,
    }
}

/// What the entries of a log are told apart by.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Subject {
    Grant(ResidentGrantRefV1),
    Room(EntityId),
    /// The bytes of an erasure id.
    Erasure([u8; 16]),
}

const fn subject(deletion: &ResidentDeletionV1) -> Subject {
    match deletion {
        ResidentDeletionV1::PermissionEnded {
            grant_timeline,
            grant_event,
            ..
        } => Subject::Grant(ResidentGrantRefV1 {
            timeline: *grant_timeline,
            event: *grant_event,
        }),
        ResidentDeletionV1::RetentionEnded { room, .. } => Subject::Room(*room),
        ResidentDeletionV1::Erasure { erasure_id, .. } => Subject::Erasure(erasure_id.to_bytes()),
    }
}

/// What a log tells of one subject.
struct Told {
    /// The highest number of its entries.
    latest: u64,
    /// The time of the first of them.
    time: WallTime,
    /// Where those that name keys stand.
    naming: Vec<usize>,
}

/// A log that entries are added to, with what it tells of each subject.
struct GrowingLog {
    entries: Vec<ResidentLogEntryV1>,
    told: BTreeMap<Subject, Told>,
}

impl GrowingLog {
    fn new(entries: Vec<ResidentLogEntryV1>) -> Self {
        let mut log = Self {
            entries: Vec::with_capacity(entries.len()),
            told: BTreeMap::new(),
        };
        for entry in entries {
            log.push(entry);
        }
        log
    }

    fn push(&mut self, entry: ResidentLogEntryV1) {
        let told = self
            .told
            .entry(subject(&entry.deletion))
            .or_insert_with(|| Told {
                latest: entry.number,
                time: entry.time,
                naming: Vec::new(),
            });
        told.latest = told.latest.max(entry.number);
        if !named_keys(&entry.deletion).is_empty() {
            told.naming.push(self.entries.len());
        }
        self.entries.push(entry);
    }

    /// Adds the entry of a deletion, unless the log tells of it already, and
    /// returns the highest number under which the log tells of it.
    ///
    /// An erasure or an ended retention that destroys keys in steps gets one
    /// entry for each step, with only the keys of that step and the time of
    /// the first.
    fn record(&mut self, mut deletion: ResidentDeletionV1, mut time: WallTime, number: u64) -> u64 {
        // Key ids ascend, as the key file writes them.
        if let ResidentDeletionV1::RetentionEnded { key_ids, .. }
        | ResidentDeletionV1::Erasure { key_ids, .. } = &mut deletion
        {
            key_ids.sort_unstable();
        }
        if let Some(told) = self.told.get(&subject(&deletion)) {
            time = told.time;
            match &mut deletion {
                ResidentDeletionV1::PermissionEnded { .. } => return told.latest,
                ResidentDeletionV1::RetentionEnded { key_ids, .. }
                | ResidentDeletionV1::Erasure { key_ids, .. } => {
                    // Only the keys of this step go into a set: the entries
                    // that are there may name very many.
                    let step: BTreeSet<[u8; 16]> = key_ids.iter().copied().collect();
                    let named: BTreeSet<[u8; 16]> = told
                        .naming
                        .iter()
                        .flat_map(|&at| named_keys(&self.entries[at].deletion))
                        .filter(|id| step.contains(*id))
                        .copied()
                        .collect();
                    key_ids.retain(|id| !named.contains(id));
                    if key_ids.is_empty() {
                        return told.latest;
                    }
                }
            }
        }
        self.push(ResidentLogEntryV1 {
            number,
            time,
            deletion,
        });
        number
    }
}
