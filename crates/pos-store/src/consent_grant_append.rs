//! The gates and the signing of the consent grant append, which both adapters
//! run inside their own transaction.

use pos_core::{
    hasher::Hasher, is_consent_event_type, CanonicalBytes, ConsentGrantAppendV1,
    ConsentGrantBuildV1, ConsentGrantSignV1, CoreError, Event, EventDraft, KeyRegistryStateV1,
    Kind, Seq, TimelineEventEnvelopeInputV1, TimelineEventEnvelopeV1, TimelineId,
    EVENT_TYPE_CONSENT_GRANTED_V1,
};
use pos_crypto::consent_grant::{ConsentGrantPayloadV1, ConsentPurposeCiphertextV1};

use crate::resident_keys::person::has_active_person_key;
use crate::resident_keys::{ResidentHostV1, ResidentRecordsV1};
use crate::AppendScreenV1;

/// The screen of an append that admits consent Events: only geographic Events
/// stay refused.
pub(crate) struct ConsentAppendScreenV1;

impl AppendScreenV1 for ConsentAppendScreenV1 {
    fn screen(events: &[Event], timeline: TimelineId) -> Result<(), CoreError> {
        match events
            .iter()
            .find(|event| pos_core::is_geographic_event_type(&event.event_type))
        {
            Some(_) => Err(CoreError::TimelineNotFound(timeline)),
            None => Ok(()),
        }
    }
}

fn refused() -> CoreError {
    CoreError::Storage("the consent grant append is refused".to_owned())
}

/// The signed grant Event at the head of the consent Timeline, for the caller
/// to append in the same transaction.
pub(crate) fn signed_grant(
    store: &impl ResidentHostV1,
    records: &impl ResidentRecordsV1,
    hasher: &dyn Hasher,
    grant: &ConsentGrantAppendV1<'_>,
    build: &mut ConsentGrantBuildV1<'_>,
    sign: &mut ConsentGrantSignV1<'_>,
) -> Result<Event, CoreError> {
    gates(store, records, grant).and_then(|(registry, head)| {
        prepared(hasher, head, grant, build)
            .and_then(|(event, envelope)| signed(registry, grant, (event, envelope), sign))
    })
}

/// The expected registry and the head of the consent Timeline, once the
/// grantor's person key is usable and the Timeline holds only consent Events.
fn gates(
    store: &impl ResidentHostV1,
    records: &impl ResidentRecordsV1,
    grant: &ConsentGrantAppendV1<'_>,
) -> Result<(KeyRegistryStateV1, Seq), CoreError> {
    let registry = store
        .load_key_registry()?
        .filter(|registry| registry == grant.expected_registry)
        .ok_or_else(refused)?;
    let usable = has_active_person_key(records, &registry, grant.grantor, grant.person_key_epoch)
        .map_err(|error| CoreError::Storage(error.to_string()))?;
    let head = store
        .get_timeline(grant.timeline)?
        .filter(|timeline| timeline.meta.fork_point.is_none())
        .ok_or_else(refused)?
        .head;
    let only_consent = store
        .timeline_events(grant.timeline)?
        .iter()
        .all(|event| is_consent_event_type(&event.event_type));
    (usable && only_consent)
        .then_some((registry, head))
        .ok_or_else(refused)
}

/// The finalized, unsigned grant Event after `head`, with the payload that
/// `build` made for it.
fn prepared(
    hasher: &dyn Hasher,
    head: Seq,
    grant: &ConsentGrantAppendV1<'_>,
    build: &mut ConsentGrantBuildV1<'_>,
) -> Result<(Event, TimelineEventEnvelopeV1), CoreError> {
    let draft = EventDraft::new(
        grant.grantor,
        Kind::new(EVENT_TYPE_CONSENT_GRANTED_V1),
        CanonicalBytes::from_static(&[]),
    );
    crate::prepare_timeline_signing_input(grant.timeline, head, 0, &draft, grant.signer).and_then(
        |context| {
            let payload = build(&context.input)?;
            require_grant(&payload, &context.input, grant)?;
            crate::finalize_timeline_signing_event(context, payload, hasher)
        },
    )
}

/// The payload is a grant of the grantor at this Event's sequence, whose
/// purpose is under their person key of that epoch and sealed for this Event.
fn require_grant(
    payload: &CanonicalBytes,
    input: &TimelineEventEnvelopeInputV1,
    grant: &ConsentGrantAppendV1<'_>,
) -> Result<(), CoreError> {
    ConsentGrantPayloadV1::from_bytes(payload.as_slice())
        .ok()
        .filter(|decoded| {
            let policy = decoded.policy();
            policy.subject_id == grant.grantor
                && policy.grant_seq == input.origin_logical_seq.as_u64()
                && matches!(
                    decoded.encrypted_purpose(),
                    ConsentPurposeCiphertextV1::Person(purpose)
                        if purpose.epoch() == grant.person_key_epoch
                            && purpose.origin_timeline_id() == input.origin_timeline_id
                            && purpose.event_id() == input.event_id
                )
        })
        .map(drop)
        .ok_or_else(refused)
}

/// `event` with the signature of the registered signer, made under its
/// registry authorization.
fn signed(
    mut registry: KeyRegistryStateV1,
    grant: &ConsentGrantAppendV1<'_>,
    (mut event, envelope): (Event, TimelineEventEnvelopeV1),
    sign: &mut ConsentGrantSignV1<'_>,
) -> Result<Event, CoreError> {
    let (material_digest, public_key) = registry
        .key_record(grant.signer)
        .and_then(|record| {
            record
                .private_material_digest
                .zip(record.public_verification_key)
        })
        .ok_or_else(refused)?;
    let mut signing_registry = registry.clone();
    let signature = registry
        .with_signing_authorization(grant.signer, material_digest, public_key, || {
            sign(&mut signing_registry, &envelope, &event.payload)
        })
        .map_err(|error| {
            CoreError::Storage(format!("Timeline signing authorization: {error}"))
        })??;
    crate::verify_new_timeline_signature(
        public_key,
        grant.signer,
        &envelope,
        &event.payload,
        &signature,
    )?;
    event.signature = Some(signature);
    event.signature_identity = Some(grant.signer);
    Ok(event)
}
