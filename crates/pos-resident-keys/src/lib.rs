//! Keeps one holder's resident key file and its sealed copy on disk, and
//! decides whether a start may go on.
//!
//! A holder is the service that has one key file. Everything that touches a
//! file exists only on Linux. The crate starts no thread, reads no environment
//! variable and writes no log, and every time comes from the caller.

#![forbid(unsafe_code)]
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

mod error;
mod facts;
#[cfg(target_os = "linux")]
mod holder;
mod start;

use std::collections::BTreeSet;

use pos_core::{ErasureReferenceV1, ResidentGrantRefV1, WallTime};
use pos_crypto::resident::key_file::{ResidentDeletionV1, ResidentLogEntryV1};

pub use error::ResidentKeyErrorV1;
pub use facts::{
    ResidentFileActionsV1, ResidentFileFactsV1, ResidentKeyFactV1, ResidentLogFactV1,
    ResidentPlaceAnswerV1, ResidentStartLeftV1,
};
#[cfg(target_os = "linux")]
pub use holder::{
    ResidentCopiedV1, ResidentCopyJobV1, ResidentCopyOutcomeV1, ResidentKeyConfigV1,
    ResidentKeyHolder, ResidentLentKeys, ResidentLookJobV1, ResidentLookV1, ResidentPlaceJobV1,
    ResidentPlaceSetUpV1, ResidentReceiptStateV1, ResidentStatusV1,
};
pub use start::{
    check_start, log_for_new_file, resident_start_query, ResidentFileStateV1,
    ResidentRegistryActionV1, ResidentRevocationV1, ResidentStartPlanV1, ResidentStartRefusalV1,
};

/// Whether two deletions tell of the same ending or erasure.
fn same_subject(one: &ResidentDeletionV1, other: &ResidentDeletionV1) -> bool {
    use ResidentDeletionV1::{Erasure, PermissionEnded, RetentionEnded};
    match (one, other) {
        (
            PermissionEnded {
                grant_timeline,
                grant_event,
                ..
            },
            PermissionEnded {
                grant_timeline: timeline,
                grant_event: event,
                ..
            },
        ) => grant_timeline == timeline && grant_event == event,
        (RetentionEnded { room, .. }, RetentionEnded { room: other, .. }) => room == other,
        (
            Erasure { erasure_id, .. },
            Erasure {
                erasure_id: other, ..
            },
        ) => erasure_id == other,
        _ => false,
    }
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

/// Adds the entry of a deletion, unless the log tells of it already, and
/// returns the highest number under which the log tells of it.
///
/// An erasure or an ended retention that destroys keys in steps gets one entry
/// for each step, with only the keys of that step and the time of the first.
fn record(
    log: &mut Vec<ResidentLogEntryV1>,
    mut deletion: ResidentDeletionV1,
    mut time: WallTime,
    number: u64,
) -> u64 {
    // Key ids ascend, as the key file writes them.
    if let ResidentDeletionV1::RetentionEnded { key_ids, .. }
    | ResidentDeletionV1::Erasure { key_ids, .. } = &mut deletion
    {
        key_ids.sort_unstable();
    }
    let told: Vec<&ResidentLogEntryV1> = log
        .iter()
        .filter(|entry| same_subject(&entry.deletion, &deletion))
        .collect();
    let latest = told.iter().map(|entry| entry.number).max();
    if let Some((latest, first)) = latest.zip(told.first()) {
        time = first.time;
        let named: BTreeSet<[u8; 16]> = told
            .iter()
            .flat_map(|entry| named_keys(&entry.deletion))
            .copied()
            .collect();
        match &mut deletion {
            ResidentDeletionV1::PermissionEnded { .. } => return latest,
            ResidentDeletionV1::RetentionEnded { key_ids, .. }
            | ResidentDeletionV1::Erasure { key_ids, .. } => {
                key_ids.retain(|id| !named.contains(id));
                if key_ids.is_empty() {
                    return latest;
                }
            }
        }
    }
    log.push(ResidentLogEntryV1 {
        number,
        time,
        deletion,
    });
    number
}
