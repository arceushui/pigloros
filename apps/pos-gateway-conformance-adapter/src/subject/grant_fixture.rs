//! The fixture consent grants of the `authorized-consented` and `authorized-rooms`
//! compositions.
//!
//! A Local Principal document with consents provisions in two phases, and its consent grants
//! are recorded between them. This module records them for a fixture store: it registers a
//! fixture key under the Gateway's signing identity and records one signed, encrypted
//! `consent.granted.v1` Event per consent on the Principal's consent Timeline. Only the key, the
//! person key and the purpose ciphertext are fixture data.

use std::sync::Arc;

use piglor_gateway::gateway_signer::gateway_revocation_signer_identity_v1;
use piglor_gateway::local_principal::{LocalConsentDraftV1, LocalConsentGrantDraftV1};
use piglor_gateway::mode_profile::attach_offline_writer_v1;
use pos_core::{
    store::EventStore as _, CanonicalBytes, ConsentGrantPolicyV1, CoreError,
    ErasureContainmentGateV1, EventDraft, EventId, KeyIdentityV1, KeyRegistrationV1,
    KeyRegistryStateV1, KeyRoleV1, Kind, Seq, TimelineEventEnvelopeInputV1,
    TimelineEventEnvelopeV1, TimelineId, WallTime, EVENT_TYPE_CONSENT_GRANTED_V1,
};
use pos_crypto::consent_grant::{
    consent_policy_public_header, consent_purpose_digest, consent_purpose_plaintext,
    ConsentGrantPayloadV1, ConsentPurposeCiphertextV1,
};
use pos_crypto::key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial};
use pos_crypto::person_record::PersonKeyV1;
use pos_crypto::resident::keys::ResidentKeyV1;
use pos_crypto::signing::generate_keypair;
use pos_crypto::subject_ciphertext::SubjectCiphertextV2;
use pos_crypto::subject_key::SubjectKeyUseV1;
use pos_local_erasure_loader::local_principal::local_principal_consent_timeline;
use pos_store::consent_seed::ConsentSeedingStoreV1;
use pos_store::sqlite::SqliteStore;

/// Record the signed grants of `consent` on the consent Timeline of the `SQLite` store at
/// `path`, in document order.
pub(super) fn record_consent_grants(path: &str, consent: &LocalConsentDraftV1) -> Option<()> {
    let (secret, _) = generate_keypair();
    let material = SigningKeyMaterial::new(secret);
    let identity = gateway_revocation_signer_identity_v1(1);
    signer_registry(identity, &material)
        .and_then(|registry| seeded_store(path, &registry).map(|store| (registry, store)))
        .and_then(|(registry, mut store)| {
            record_all(&mut store, &registry, (&material, identity), consent)
        })
}

fn signer_registry(
    identity: KeyIdentityV1,
    material: &SigningKeyMaterial,
) -> Option<KeyRegistryStateV1> {
    let mut registry = KeyRegistryStateV1::new();
    registry
        .register_key_for_fixture(KeyRegistrationV1::new(
            identity,
            material.material_digest(),
            Some(material.public_verification_key()),
        ))
        .ok()
        .and(Some(registry))
}

fn seeded_store(path: &str, registry: &KeyRegistryStateV1) -> Option<SqliteStore> {
    SqliteStore::open(path).ok().and_then(|mut store| {
        let bound = store
            .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
            .ok();
        let attached = attach_offline_writer_v1(&mut store).ok();
        let saved = store.save_key_registry(registry).ok();
        bound.and(attached).and(saved).and(Some(store))
    })
}

fn record_all(
    store: &mut SqliteStore,
    registry: &KeyRegistryStateV1,
    (material, identity): (&SigningKeyMaterial, KeyIdentityV1),
    consent: &LocalConsentDraftV1,
) -> Option<()> {
    let timeline = local_principal_consent_timeline();
    let mut sign = |authorized: &mut KeyRegistryStateV1,
                    envelope: &TimelineEventEnvelopeV1,
                    payload: &CanonicalBytes| {
        sign_timeline_event_for_registered_role(authorized, material, envelope, payload)
            .or(Err(CoreError::SignatureVerificationFailed))
    };
    consent
        .grants
        .iter()
        .zip(1_u64..)
        .all(|(grant, grant_seq)| {
            grant_event(consent, grant, grant_seq, timeline)
                .and_then(|draft| {
                    store
                        .seed_timeline_signed_authorized(
                            timeline,
                            registry,
                            draft,
                            identity,
                            material.material_digest(),
                            material.public_verification_key(),
                            &mut sign,
                        )
                        .ok()
                })
                .is_some()
        })
        .then_some(())
}

/// The draft of the grant Event of `grant` at consent Timeline sequence `grant_seq`.
fn grant_event(
    consent: &LocalConsentDraftV1,
    grant: &LocalConsentGrantDraftV1,
    grant_seq: u64,
    timeline: TimelineId,
) -> Option<EventDraft> {
    consent_purpose_plaintext(&grant.purpose)
        .ok()
        .and_then(|purpose| {
            let policy = ConsentGrantPolicyV1 {
                subject_id: consent.subject,
                grantee_id: consent.grantee,
                purpose_digest: consent_purpose_digest(consent.subject, consent.grantee, &purpose),
                modalities: 0,
                min_geo_resolution: 0,
                fork_permitted: grant.fork_permitted,
                export_permitted: grant.export_permitted,
                retention_days: 0,
                expiry_secs: 0,
                grant_seq,
            };
            grant_payload(policy, &purpose, timeline)
        })
        .map(|payload| {
            EventDraft::new(
                consent.subject,
                Kind::new(EVENT_TYPE_CONSENT_GRANTED_V1),
                CanonicalBytes::from_vec(payload),
            )
        })
}

/// The canonical grant payload of `policy` with `purpose` sealed under the fixture person key.
fn grant_payload(
    policy: ConsentGrantPolicyV1,
    purpose: &[u8],
    timeline: TimelineId,
) -> Option<Vec<u8>> {
    let subject = policy.subject_id;
    let seed = |label: &str| {
        *blake3::Hasher::new()
            .update(&subject.inner().to_bytes())
            .update(label.as_bytes())
            .finalize()
            .as_bytes()
    };
    let key_id = seed("person-key-id");
    let context = TimelineEventEnvelopeInputV1 {
        identity: gateway_revocation_signer_identity_v1(1),
        origin_timeline_id: timeline,
        event_id: EventId::new(),
        origin_logical_seq: Seq::from_u64(policy.grant_seq),
        entity_id: subject,
        event_type: Kind::new(EVENT_TYPE_CONSENT_GRANTED_V1),
        schema_version: 1,
        wall_time: WallTime::from_micros(1),
        causation_id: None,
        correlation_id: None,
    };
    ResidentKeyV1::new(std::array::from_fn(|i| key_id[i]), seed("person-key"))
        .ok()
        .and_then(|key| {
            consent_policy_public_header(&policy)
                .ok()
                .and_then(|header| {
                    let person = PersonKeyV1 {
                        key: &key,
                        person: subject,
                        epoch: 1,
                    };
                    let key_use = SubjectKeyUseV1::Bootstrap;
                    SubjectCiphertextV2::encrypt(
                        person, key_use, &context, &header, "purpose", purpose,
                    )
                    .ok()
                })
        })
        .and_then(|sealed| {
            let purpose = ConsentPurposeCiphertextV1::Person(sealed);
            ConsentGrantPayloadV1::new(policy, purpose).ok()
        })
        .map(|grant| grant.as_bytes().to_vec())
}
