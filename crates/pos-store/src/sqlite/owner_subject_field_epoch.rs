#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The key epoch of the latest committed value of a subject field.
//!
//! The epoch is read from the clear SDP1 header of the stored Event, on the
//! guarded transaction of the caller, with the lookup the owner append and the
//! owner field read use. It is metadata only: nothing is decrypted or verified
//! here, and the field read re-verifies the Event in its own transaction.
//! Everything here stays test-support gated until owner activation.

use pos_core::{error::CoreError, ids::TimelineId, EntityId, Event};
use pos_crypto::subject_data::SubjectDataV1;

use super::owner_store_binding::ProtectedStoreFileBindingV1;
use super::owner_subject_field_lookup::latest_subject_field_event;

const SUBJECT_FIELD_EPOCH_REFUSED: &str = "subject field epoch lookup was refused";

/// The `SubjectDataEncryption` epoch named by the header of the latest
/// committed value of the subject's field on `timeline`.
///
/// `None` means the field has no value yet.
///
/// # Errors
/// Fails closed with a fixed refusal when the chain or a candidate row cannot
/// be read, or when the newest candidate is not a parsable value, because the
/// latest value is then unknown.
pub fn latest_subject_field_epoch(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    timeline: TimelineId,
    subject: EntityId,
    field_tag: &str,
) -> Result<Option<u64>, CoreError> {
    latest_subject_field_event(&binding.store().conn, (timeline, subject), field_tag)
        .ok()
        .and_then(|found| found.map_or(Some(None), |hit| header_epoch(&hit.event).map(Some)))
        .ok_or_else(|| CoreError::Storage(SUBJECT_FIELD_EPOCH_REFUSED.to_owned()))
}

fn header_epoch(event: &Event) -> Option<u64> {
    SubjectDataV1::from_bytes(event.payload.as_slice())
        .ok()
        .map(|data| data.ciphertext().epoch())
}
