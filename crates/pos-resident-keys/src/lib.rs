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

#[cfg(target_os = "linux")]
use pos_crypto::resident::key_file::ResidentDeletionV1;

pub use error::ResidentKeyErrorV1;
pub use facts::{
    ResidentFileActionsV1, ResidentFileFactsV1, ResidentKeyFactV1, ResidentLogFactV1,
    ResidentPlaceAnswerV1, ResidentStoreNoteV1,
};
#[cfg(target_os = "linux")]
pub use holder::{
    ResidentCopiedV1, ResidentCopyJobV1, ResidentCopyOutcomeV1, ResidentKeyConfigV1,
    ResidentKeyHolder, ResidentLentKeys, ResidentLookJobV1, ResidentLookV1, ResidentPlaceJobV1,
    ResidentPlaceSetUpV1, ResidentReceiptStateV1, ResidentStatusV1,
};

/// Whether two deletions tell of the same ending or erasure.
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
fn named_keys(deletion: &ResidentDeletionV1) -> &[[u8; 16]] {
    match deletion {
        ResidentDeletionV1::PermissionEnded { key_id, .. } => key_id.as_slice(),
        ResidentDeletionV1::RetentionEnded { key_ids, .. }
        | ResidentDeletionV1::Erasure { key_ids, .. } => key_ids,
    }
}
