#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The owner consent grant append over the qualified owner store.
//!
//! One call of [`append_owner_consent_data`] runs, in the store's one guarded
//! `BEGIN IMMEDIATE`, the gates of the combined owner append in order:
//!
//! 1. the owner consent permit presented by the caller must be the one bound
//!    to the store; a store that binds the Gateway permit instead, or none,
//!    refuses;
//! 2. the request must be a first grant;
//! 3. the erasure fence rows and the generic visibility check of the Timeline;
//! 4. the signing identity must be the owner-process identity, and the
//!    encryption identity must be the request subject's own;
//! 5. the key registry re-read in the transaction must equal the one the
//!    write API read before its reservation;
//! 6. the receipt lookup: an equal request digest answers `Duplicate`, a
//!    different one `OperationConflict`;
//! 7. both identities are authorized, the payload is prepared for the
//!    finalized context, signed and verified, and the Event and its receipt
//!    are written.
//!
//! A grant has no predecessor: the request must carry the grant Event type as
//! its field tag and no expected predecessor. The payload
//! is prepared inside the transaction because the grant sequence it carries
//! must equal the logical sequence the committed Event receives. The gates
//! and the writers are the ones of the subject-data append; only the permit
//! gate and the payload check are new.

use pos_core::{
    CanonicalBytes, ConsentGrantPolicyV1, EntityId, Event, EventDraft, EventStore,
    KeyRegistryStateV1, Kind, OwnerConsentPermitV1, TimelineEventEnvelopeInputV1,
};
use pos_crypto::consent_grant::{
    ConsentGrantPayloadV1, ConsentPurposeCiphertextV1, CONSENT_GRANTED_V1_EVENT_TYPE,
};
use pos_crypto::subject_ciphertext::SubjectCiphertextV1;
use pos_crypto::subject_key::subject_owner_id;

use super::erasure_fence_rows::require_no_erasure_fence_rows;
use super::owner_subject_append::{
    insert_event, insert_receipt, receipt_event, receipt_gate, require_owner_signing_identity,
    reread_registry, timeline_head, transaction_result, OwnerAppendAuthorityV1,
    OwnerAppendCallbacksV1, OwnerSubjectAppendRequestV1,
};
use super::SqliteStore;
use crate::owner_store_binding::{OwnerStoreBindingErrorV1, QualifiedSqliteStoreV1};
use crate::subject_data_consumer::owner_write::SubjectDataAppendOutcomeV1;
use crate::subject_data_consumer::SubjectDataConsumerErrorV1;

/// Who may receive the grant and the permit that authorizes writing it.
pub struct OwnerConsentGateV1 {
    /// The grantee the committed payload must name.
    pub grantee: EntityId,
    /// The owner consent permit the store must have bound.
    pub permit: OwnerConsentPermitV1,
}

/// Bind the owner consent permit to the store inside one guarded operation.
///
/// # Errors
/// Returns the guarded operation's refusal, and `Unavailable` when the store
/// already binds the Gateway permit or a different owner permit.
pub fn bind_owner_consent_permit(
    store: &mut QualifiedSqliteStoreV1,
    permit: OwnerConsentPermitV1,
) -> Result<(), OwnerStoreBindingErrorV1> {
    store
        .guarded(|binding| binding.store().bind_owner_consent_permit(permit))
        .and_then(|bound| bound.map_err(|_| OwnerStoreBindingErrorV1::Unavailable))
}

/// Run the gates and the append in one guarded `BEGIN IMMEDIATE`.
///
/// # Errors
/// Returns `OperationConflict`, `AppendRefused` for every other refusal, and
/// `AppendIndeterminate` when the guarded operation quarantined the context.
pub fn append_owner_consent_data(
    store: &mut QualifiedSqliteStoreV1,
    request: &OwnerSubjectAppendRequestV1<'_>,
    gate: &OwnerConsentGateV1,
    authority: &OwnerAppendAuthorityV1,
    callbacks: OwnerAppendCallbacksV1<'_>,
) -> Result<SubjectDataAppendOutcomeV1, SubjectDataConsumerErrorV1> {
    transaction_result(
        store.guarded(|binding| run_gates(binding.store(), request, gate, authority, callbacks)),
    )
}

/// Gates 1 to 7 inside the guarded transaction.
fn run_gates(
    store: &SqliteStore,
    request: &OwnerSubjectAppendRequestV1<'_>,
    gate: &OwnerConsentGateV1,
    authority: &OwnerAppendAuthorityV1,
    callbacks: OwnerAppendCallbacksV1<'_>,
) -> Result<SubjectDataAppendOutcomeV1, SubjectDataConsumerErrorV1> {
    require_owner_permit(store, gate.permit)
        .and_then(|()| require_first_grant(request))
        .and_then(|()| {
            require_no_erasure_fence_rows(&store.conn, request.timeline)
                .map_err(|_| SubjectDataConsumerErrorV1::AppendRefused)
        })
        .and_then(|()| {
            store
                .ensure_generic_timeline_visibility(request.timeline)
                .map_err(|_| SubjectDataConsumerErrorV1::AppendRefused)
        })
        .and_then(|()| require_owner_signing_identity(authority.authorization.signing_identity))
        .and_then(|()| require_subject_encryption(request.subject, authority))
        .and_then(|()| reread_registry(&store.conn, &authority.registry))
        .and_then(|registry| {
            receipt_gate(&store.conn, request).and_then(|duplicate| {
                duplicate.map_or_else(
                    || {
                        commit_grant(
                            store,
                            request,
                            registry,
                            (gate.grantee, authority),
                            callbacks,
                        )
                        .map(SubjectDataAppendOutcomeV1::Committed)
                    },
                    |event_id| {
                        receipt_event(&store.conn, request.timeline, event_id)
                            .and_then(|event| require_stored_grantee(event, gate.grantee))
                            .map(SubjectDataAppendOutcomeV1::Duplicate)
                    },
                )
            })
        })
}

/// Gate 6: a duplicate receipt answers only when the stored grant names the gate's grantee.
fn require_stored_grantee(
    event: Event,
    grantee: EntityId,
) -> Result<Event, SubjectDataConsumerErrorV1> {
    let names_grantee = ConsentGrantPayloadV1::from_bytes(event.payload.as_slice())
        .is_ok_and(|grant| grant.policy().grantee_id == grantee);
    if names_grantee {
        Ok(event)
    } else {
        Err(SubjectDataConsumerErrorV1::AppendRefused)
    }
}

/// Gate 1: the presented permit must be the one this store binds.
fn require_owner_permit(
    store: &SqliteStore,
    permit: OwnerConsentPermitV1,
) -> Result<(), SubjectDataConsumerErrorV1> {
    if store.consent_permits.owner() == Some(permit) {
        Ok(())
    } else {
        Err(SubjectDataConsumerErrorV1::AppendRefused)
    }
}

/// Gate 2: a grant is the first Event of its own type, with no predecessor.
fn require_first_grant(
    request: &OwnerSubjectAppendRequestV1<'_>,
) -> Result<(), SubjectDataConsumerErrorV1> {
    let first = request.expected_predecessor.is_none();
    if first && request.field_tag == CONSENT_GRANTED_V1_EVENT_TYPE {
        Ok(())
    } else {
        Err(SubjectDataConsumerErrorV1::AppendRefused)
    }
}

/// Gate 4: the encryption identity must be the request subject's own.
fn require_subject_encryption(
    subject: EntityId,
    authority: &OwnerAppendAuthorityV1,
) -> Result<(), SubjectDataConsumerErrorV1> {
    let owner = authority.authorization.encryption_identity.owner_id;
    if subject_owner_id(subject).is_ok_and(|expected| expected == owner.as_str()) {
        Ok(())
    } else {
        Err(SubjectDataConsumerErrorV1::AppendRefused)
    }
}

/// Gate 7: authorize, finalize, prepare the payload, sign, verify, append and insert the receipt.
fn commit_grant(
    store: &SqliteStore,
    request: &OwnerSubjectAppendRequestV1<'_>,
    mut registry: KeyRegistryStateV1,
    (grantee, authority): (EntityId, &OwnerAppendAuthorityV1),
    callbacks: OwnerAppendCallbacksV1<'_>,
) -> Result<Event, SubjectDataConsumerErrorV1> {
    let OwnerAppendCallbacksV1 {
        prepare_payload,
        sign,
    } = callbacks;
    let authorization = &authority.authorization;
    let draft = EventDraft::new(
        request.subject,
        Kind::new(CONSENT_GRANTED_V1_EVENT_TYPE),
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
            .filter(|(context, payload)| {
                payload_matches_grant(
                    payload,
                    &context.input,
                    (
                        request.subject,
                        grantee,
                        authorization.encryption_identity.epoch,
                    ),
                )
            })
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

/// The prepared payload must be a grant of the subject to the grantee, sealed
/// under the authorized epoch in the Event's own context.
fn payload_matches_grant(
    payload: &CanonicalBytes,
    input: &TimelineEventEnvelopeInputV1,
    (subject, grantee, epoch): (EntityId, EntityId, u64),
) -> bool {
    ConsentGrantPayloadV1::from_bytes(payload.as_slice()).is_ok_and(|grant| {
        policy_matches(grant.policy(), input, (subject, grantee))
            && matches!(
                grant.encrypted_purpose(),
                ConsentPurposeCiphertextV1::Owner(purpose) if purpose_matches(purpose, input, epoch)
            )
    })
}

fn policy_matches(
    policy: &ConsentGrantPolicyV1,
    input: &TimelineEventEnvelopeInputV1,
    (subject, grantee): (EntityId, EntityId),
) -> bool {
    policy.subject_id == subject
        && policy.grantee_id == grantee
        && policy.grant_seq == input.origin_logical_seq.as_u64()
}

fn purpose_matches(
    purpose: &SubjectCiphertextV1,
    input: &TimelineEventEnvelopeInputV1,
    epoch: u64,
) -> bool {
    purpose.origin_timeline_id() == input.origin_timeline_id
        && purpose.event_id() == input.event_id
        && purpose.epoch() == epoch
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
