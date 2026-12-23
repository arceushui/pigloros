#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The ADR-137 A3-A5 combined owner append over the qualified owner store (#1562).
//!
//! One call of [`append_owner_subject_data`] runs, under the store's shared
//! admission and its one guarded `BEGIN IMMEDIATE` (ADR-123 §6), the A5 gates
//! in order:
//!
//! 1. the `OwnerConsentPermitV1` check applies to consent grant drafts only, and a
//!    `subject.data.v1` draft is not one, so it has no check here;
//! 2. the exact-Timeline ADR-097 B6 fence rows
//!    ([`require_no_erasure_fence_rows`]): a present, unreadable or malformed
//!    row refuses; then the generic visibility check of every generic append
//!    (`ensure_generic_timeline_visibility`): a Timeline, or an ancestor,
//!    holding geographic evidence refuses as a missing Timeline would;
//! 3. the signing identity must be the owner-process identity, the
//!    compiled-in pair `(piglor-owner, TimelineIntegritySigning)` of any
//!    epoch (ADR-097 B3, ADR-137 Amendment 1 D4);
//! 4. the key registry, re-read in the transaction, must equal the one the
//!    write API read before its reservation;
//! 5. the receipt lookup (A2): an equal request digest answers `Duplicate`
//!    with the stored Event, a different one `OperationConflict`;
//! 6. the predecessor check (A3): the latest committed `subject.data.v1` of
//!    the subject and field tag over the stitched Fork chain must equal the
//!    expected predecessor, else `PredecessorChanged`;
//! 7. both identities are authorized against the re-read registry;
//! 8. the Event context is finalized, the payload encrypted and signed, the
//!    signature verified, the Event appended and the receipt inserted.
//!
//! Gates 5 and 6 read only clear metadata, and no callback runs before gate 8.
//! The B6 rows are the owner's erasure check: the owner composition binds no
//! Gateway `ErasureContainmentGateV1`, so the append writes through the
//! store's committed-row writer, not through `append_committed`.
//!
//! The predecessor lookup is the tag-aware `owner_subject_field_lookup`,
//! shared with the owner field read: it visits each segment of the
//! stitched Fork chain newest first, through `idx_events_entity_type` with
//! `INDEXED BY` (a missing index refuses instead of scanning), skips another
//! field's Events and refuses on a candidate whose SDP1 payload does not
//! parse, because the latest value cannot then be established.
//!
//! A guarded operation that quarantines the owner context (a commit or
//! rollback whose result is unknown or unproved) answers
//! `AppendIndeterminate`. Everything here stays test-support gated until
//! owner activation (#1438).

use std::slice;

use pos_core::clock::Seq;
use pos_core::{
    CanonicalBytes, EntityId, Event, EventDraft, EventId, KeyIdentityV1, KeyRegistryStateV1, Kind,
    PreparedSubjectAppendAuthorizationV1, Signature, TimelineEventEnvelopeInputV1,
    TimelineEventEnvelopeV1, TimelineId,
};
use pos_crypto::subject_data::{SubjectDataV1, SUBJECT_DATA_EVENT_TYPE};
use rusqlite::{params, Connection, OptionalExtension};

use super::erasure_fence_rows::require_no_erasure_fence_rows;
use super::owner_subject_field_lookup::latest_subject_field_event;
use super::subject_append_receipts::{
    insert_subject_append_receipt, lookup_subject_append_receipt, subject_append_request_digest,
    SubjectAppendReceiptLookupV1, SubjectAppendReceiptRefusalV1, SubjectAppendReceiptV1,
};
use super::subject_key_staging::{OWNER_SIGNING_OWNER_ID, OWNER_SIGNING_ROLE};
use super::{sqlite_fork_prefix, sqlite_load_key_registry, SqliteStore};
use crate::owner_store_binding::{OwnerStoreBindingErrorV1, QualifiedSqliteStoreV1};
use crate::subject_data_consumer::owner_write::{
    SubjectDataAppendOutcomeV1, SubjectDataOperationIdV1,
};
use crate::subject_data_consumer::SubjectDataConsumerErrorV1;

/// The local sequence of a receipt's Event in the receipt's own Timeline.
const RECEIPT_EVENT_SQL: &str = "SELECT seq FROM events WHERE timeline_id = ?1 AND event_id = ?2";

/// The head and chain hash of the Timeline that receives the append.
const TIMELINE_HEAD_SQL: &str =
    "SELECT head_seq, chain_head, fork_seq FROM timelines WHERE id = ?1";

#[cfg(test)]
thread_local! {
    /// Test-only seam: end the guarded transaction early so its finish fails.
    static END_TRANSACTION_EARLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// One owner append bound to its receipt identity and A2 request digest.
///
/// The digest is computed from the same fields the transaction checks, so
/// the two cannot disagree.
pub struct OwnerSubjectAppendRequestV1<'a> {
    pub(super) timeline: TimelineId,
    pub(super) subject: EntityId,
    pub(super) field_tag: &'a str,
    pub(super) expected_predecessor: Option<EventId>,
    pub(super) operation: SubjectDataOperationIdV1,
    pub(super) request_digest: [u8; 32],
}

impl<'a> OwnerSubjectAppendRequestV1<'a> {
    /// Bind the request and compute its A2 request digest.
    ///
    /// # Errors
    /// Returns `InvalidRequest` for a nil subject or a `field_tag` outside the SDP1 rules.
    pub fn bind(
        (timeline, subject): (TimelineId, EntityId),
        field_tag: &'a str,
        expected_predecessor: Option<EventId>,
        operation: SubjectDataOperationIdV1,
    ) -> Result<Self, SubjectAppendReceiptRefusalV1> {
        subject_append_request_digest(
            subject,
            timeline,
            field_tag,
            expected_predecessor,
            &operation.request_mac,
        )
        .map(|request_digest| Self {
            timeline,
            subject,
            field_tag,
            expected_predecessor,
            operation,
            request_digest,
        })
    }
}

/// The registry the write API read before its reservation and the identities it authorizes.
pub struct OwnerAppendAuthorityV1 {
    /// The registry read before the reservation; gate 4 requires it unchanged.
    pub registry: KeyRegistryStateV1,
    /// The encryption and signing identities gate 7 authorizes.
    pub authorization: PreparedSubjectAppendAuthorizationV1,
}

/// The owner's two non-escaping crypto callbacks; each answers `None` on any failure.
pub struct OwnerAppendCallbacksV1<'a> {
    /// Encrypts the plaintext into the SDP1 payload for the finalized context.
    pub prepare_payload: &'a mut dyn FnMut(&TimelineEventEnvelopeInputV1) -> Option<CanonicalBytes>,
    /// Signs the final envelope with the owner-process identity.
    pub sign: &'a mut dyn FnMut(
        &mut KeyRegistryStateV1,
        &TimelineEventEnvelopeV1,
        &CanonicalBytes,
    ) -> Option<Signature>,
}

/// Read the key registry in one guarded transaction of the qualified store.
///
/// # Errors
/// Returns `RegistryUnavailable` when the guarded operation or the read fails.
pub fn read_owner_key_registry(
    store: &mut QualifiedSqliteStoreV1,
) -> Result<Option<KeyRegistryStateV1>, SubjectDataConsumerErrorV1> {
    store
        .guarded(|binding| sqlite_load_key_registry(&binding.store().conn))
        .ok()
        .and_then(Result::ok)
        .ok_or(SubjectDataConsumerErrorV1::RegistryUnavailable)
}

/// Run the A5 gates and the append in one guarded `BEGIN IMMEDIATE`.
///
/// # Errors
/// Returns `OperationConflict`, `PredecessorChanged`, `AppendRefused` for
/// every other refusal, and `AppendIndeterminate` when the guarded operation
/// quarantined the context (the commit result is unknown or unproved).
pub fn append_owner_subject_data(
    store: &mut QualifiedSqliteStoreV1,
    request: &OwnerSubjectAppendRequestV1<'_>,
    authority: &OwnerAppendAuthorityV1,
    callbacks: OwnerAppendCallbacksV1<'_>,
) -> Result<SubjectDataAppendOutcomeV1, SubjectDataConsumerErrorV1> {
    let finish = store.guarded(|binding| {
        let outcome = run_gates(binding.store(), request, authority, callbacks);
        #[cfg(test)]
        if END_TRANSACTION_EARLY.with(std::cell::Cell::get) {
            binding.store().conn.execute_batch("COMMIT").unwrap_or(());
        }
        outcome
    });
    transaction_result(finish)
}

/// Map the guarded operation's result: an unproved finish is indeterminate.
pub(super) fn transaction_result(
    finish: Result<
        Result<SubjectDataAppendOutcomeV1, SubjectDataConsumerErrorV1>,
        OwnerStoreBindingErrorV1,
    >,
) -> Result<SubjectDataAppendOutcomeV1, SubjectDataConsumerErrorV1> {
    match finish {
        Ok(outcome) => outcome,
        Err(OwnerStoreBindingErrorV1::Quarantined) => {
            Err(SubjectDataConsumerErrorV1::AppendIndeterminate)
        }
        Err(_) => Err(SubjectDataConsumerErrorV1::AppendRefused),
    }
}

/// Gates 2 to 8, with the visibility check, inside the guarded transaction.
fn run_gates(
    store: &SqliteStore,
    request: &OwnerSubjectAppendRequestV1<'_>,
    authority: &OwnerAppendAuthorityV1,
    callbacks: OwnerAppendCallbacksV1<'_>,
) -> Result<SubjectDataAppendOutcomeV1, SubjectDataConsumerErrorV1> {
    require_no_erasure_fence_rows(&store.conn, request.timeline)
        .map_err(|_| SubjectDataConsumerErrorV1::AppendRefused)
        .and_then(|()| {
            store
                .ensure_generic_timeline_visibility(request.timeline)
                .map_err(|_| SubjectDataConsumerErrorV1::AppendRefused)
        })
        .and_then(|()| require_owner_signing_identity(authority.authorization.signing_identity))
        .and_then(|()| reread_registry(&store.conn, &authority.registry))
        .and_then(|registry| {
            receipt_gate(&store.conn, request).and_then(|duplicate| {
                duplicate.map_or_else(
                    || {
                        require_predecessor(&store.conn, request)
                            .and_then(|()| {
                                commit_append(store, request, registry, authority, callbacks)
                            })
                            .map(SubjectDataAppendOutcomeV1::Committed)
                    },
                    |event_id| {
                        require_current_mode(store)
                            .and_then(|()| receipt_event(&store.conn, request.timeline, event_id))
                            .map(SubjectDataAppendOutcomeV1::Duplicate)
                    },
                )
            })
        })
}

/// A duplicate commits nothing, so it makes the empty commit's mode check.
pub(super) fn require_current_mode(store: &SqliteStore) -> Result<(), SubjectDataConsumerErrorV1> {
    store
        .empty_commit_mode_check()
        .map_err(|_| SubjectDataConsumerErrorV1::AppendRefused)
}

/// Gate 3: only the owner-process identity signs `subject.data.v1`.
pub(super) fn require_owner_signing_identity(
    identity: KeyIdentityV1,
) -> Result<(), SubjectDataConsumerErrorV1> {
    if (identity.owner_id.as_str(), identity.role) == (OWNER_SIGNING_OWNER_ID, OWNER_SIGNING_ROLE) {
        Ok(())
    } else {
        Err(SubjectDataConsumerErrorV1::AppendRefused)
    }
}

/// Gate 4: the registry read in this transaction must equal the expected one.
pub(super) fn reread_registry(
    conn: &Connection,
    expected: &KeyRegistryStateV1,
) -> Result<KeyRegistryStateV1, SubjectDataConsumerErrorV1> {
    sqlite_load_key_registry(conn)
        .ok()
        .flatten()
        .filter(|registry| registry == expected)
        .ok_or(SubjectDataConsumerErrorV1::AppendRefused)
}

/// Gate 5: `Some` names the Event of an equal receipt.
pub(super) fn receipt_gate(
    conn: &Connection,
    request: &OwnerSubjectAppendRequestV1<'_>,
) -> Result<Option<EventId>, SubjectDataConsumerErrorV1> {
    lookup_subject_append_receipt(
        conn,
        &request.operation.operation_key,
        &request.request_digest,
    )
    .map_err(|_| SubjectDataConsumerErrorV1::AppendRefused)
    .and_then(receipt_answer)
}

const fn receipt_answer(
    lookup: SubjectAppendReceiptLookupV1,
) -> Result<Option<EventId>, SubjectDataConsumerErrorV1> {
    match lookup {
        SubjectAppendReceiptLookupV1::Absent => Ok(None),
        SubjectAppendReceiptLookupV1::Duplicate(event) => Ok(Some(event)),
        SubjectAppendReceiptLookupV1::OperationConflict => {
            Err(SubjectDataConsumerErrorV1::OperationConflict)
        }
    }
}

/// The stored Event a duplicate receipt names; a missing one refuses.
pub(super) fn receipt_event(
    conn: &Connection,
    timeline: TimelineId,
    event_id: EventId,
) -> Result<Event, SubjectDataConsumerErrorV1> {
    conn.query_row(
        RECEIPT_EVENT_SQL,
        params![timeline.to_string(), event_id.to_string()],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .ok()
    .flatten()
    .and_then(|seq| u64::try_from(seq).ok())
    .map(Seq::from_u64)
    .and_then(|seq| SqliteStore::read_own_events_on(conn, timeline, seq, Some(seq)).ok())
    .and_then(|events| events.into_iter().next())
    .ok_or(SubjectDataConsumerErrorV1::AppendRefused)
}

/// Gate 6: the latest value of the field must be the expected predecessor.
fn require_predecessor(
    conn: &Connection,
    request: &OwnerSubjectAppendRequestV1<'_>,
) -> Result<(), SubjectDataConsumerErrorV1> {
    latest_subject_field_event(conn, (request.timeline, request.subject), request.field_tag)
        .map_err(|()| SubjectDataConsumerErrorV1::AppendRefused)
        .and_then(|latest| match latest {
            None => Ok(None),
            Some(hit) if hit.parsed => Ok(Some(hit.event.id)),
            Some(_) => Err(SubjectDataConsumerErrorV1::AppendRefused),
        })
        .and_then(|latest| {
            if latest == request.expected_predecessor {
                Ok(())
            } else {
                Err(SubjectDataConsumerErrorV1::PredecessorChanged)
            }
        })
}

/// Gates 7 and 8: authorize, finalize, encrypt, sign, verify, append and insert the receipt.
fn commit_append(
    store: &SqliteStore,
    request: &OwnerSubjectAppendRequestV1<'_>,
    mut registry: KeyRegistryStateV1,
    authority: &OwnerAppendAuthorityV1,
    callbacks: OwnerAppendCallbacksV1<'_>,
) -> Result<Event, SubjectDataConsumerErrorV1> {
    let OwnerAppendCallbacksV1 {
        prepare_payload,
        sign,
    } = callbacks;
    let authorization = &authority.authorization;
    let draft = EventDraft::new(
        request.subject,
        Kind::new(SUBJECT_DATA_EVENT_TYPE),
        CanonicalBytes::from_static(&[]),
    );
    crate::authorize_prepared_subject_append(&mut registry, authorization)
        .ok()
        .and_then(|()| timeline_head(&store.conn, request.timeline))
        .and_then(|(head, chain_head, prefix)| {
            crate::prepare_timeline_signing_input(
                request.timeline,
                head,
                prefix,
                &draft,
                authorization.signing_identity,
            )
            .ok()
            .and_then(|context| prepare_payload(&context.input).map(|payload| (context, payload)))
            .filter(|(_, payload)| payload_matches_request(payload, request))
            .and_then(|(context, payload)| {
                crate::finalize_timeline_signing_event(context, payload, store.hasher.as_ref()).ok()
            })
            .and_then(|(event, envelope)| {
                let mut signing_registry = registry.clone();
                sign(&mut signing_registry, &envelope, &event.payload)
                    .map(|signature| (event, envelope, signature))
            })
            .and_then(|(mut event, envelope, signature)| {
                crate::verify_new_timeline_signature(
                    authorization.signing_public_key,
                    authorization.signing_identity,
                    &envelope,
                    &event.payload,
                    &signature,
                )
                .ok()
                .map(|()| {
                    event.signature = Some(signature);
                    event.signature_identity = Some(authorization.signing_identity);
                    event
                })
            })
            .and_then(|event| insert_event(store, request.timeline, (head, chain_head), event))
        })
        .and_then(|event| insert_receipt(store, request, event))
        .ok_or(SubjectDataConsumerErrorV1::AppendRefused)
}

/// The prepared SDP1 payload must carry the requested subject and field tag.
fn payload_matches_request(
    payload: &CanonicalBytes,
    request: &OwnerSubjectAppendRequestV1<'_>,
) -> bool {
    SubjectDataV1::from_bytes(payload.as_slice()).is_ok_and(|data| {
        data.ciphertext().field_tag() == request.field_tag
            && data.ciphertext().subject_id() == request.subject
    })
}

/// The receiving Timeline's local head, chain hash and inherited Fork prefix.
pub(super) fn timeline_head(
    conn: &Connection,
    timeline: TimelineId,
) -> Option<(Seq, pos_core::Hash, u64)> {
    conn.query_row(TIMELINE_HEAD_SQL, params![timeline.to_string()], |row| {
        row.get::<_, i64>(0).and_then(|head| {
            row.get::<_, Vec<u8>>(1)
                .and_then(|chain| row.get::<_, Option<i64>>(2).map(|fork| (head, chain, fork)))
        })
    })
    .ok()
    .and_then(|(head, chain, fork)| {
        u64::try_from(head)
            .ok()
            .zip(<[u8; 32]>::try_from(chain).ok())
            .zip(sqlite_fork_prefix(fork).ok())
            .map(|((head, chain), prefix)| {
                (
                    Seq::from_u64(head),
                    pos_core::Hash::from_bytes(chain),
                    prefix,
                )
            })
    })
}

/// Write the one Event at the head read in this transaction.
///
/// An admitted Fork refuses, as on every generic append. The Event was
/// finalized at that head with a fresh id, so no batch re-validation runs;
/// the `events` keys still refuse a duplicate row.
pub(super) fn insert_event(
    store: &SqliteStore,
    timeline: TimelineId,
    (head, chain_head): (Seq, pos_core::Hash),
    event: Event,
) -> Option<Event> {
    let written = store
        .ensure_generic_fork_append_is_rejected(timeline)
        .and_then(|()| {
            store.write_committed_rows(timeline, head, chain_head, slice::from_ref(&event))
        });
    written.ok().map(|()| event)
}

/// Insert the receipt in the append's transaction.
pub(super) fn insert_receipt(
    store: &SqliteStore,
    request: &OwnerSubjectAppendRequestV1<'_>,
    event: Event,
) -> Option<Event> {
    insert_subject_append_receipt(
        &store.conn,
        &SubjectAppendReceiptV1 {
            operation_key: request.operation.operation_key,
            subject: request.subject,
            request_digest: request.request_digest,
            event_id: event.id,
        },
    )
    .ok()
    .map(|()| event)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
