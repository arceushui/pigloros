//! The fixture owner of the `authorized-consented` and `authorized-rooms` compositions.
//!
//! A Local Principal document with consents provisions in two phases, and the owner process
//! records the document's consents between them. This module does what that process does for a
//! fixture store: it registers a fixture owner signing key and records one signed, encrypted
//! `consent.granted.v1` Event per consent on the Principal's consent Timeline. Only the key, the
//! subject key and the purpose ciphertext are fixture data.

use std::sync::Arc;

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
    ConsentGrantPayloadV1,
};
use pos_crypto::key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial};
use pos_crypto::signing::generate_keypair;
use pos_crypto::subject_ciphertext::SubjectCiphertextV1;
use pos_crypto::subject_key::{
    SubjectKeyUseV1, SubjectKeyWrapParamsV1, SubjectKeyWrapV1, SubjectPrfOutputV1, SubjectRootKeyV1,
};
use pos_local_erasure_loader::local_principal::local_principal_consent_timeline;
use pos_store::consent_seed::ConsentSeedingStoreV1;
use pos_store::sqlite::SqliteStore;

/// The owner id the Gateway accepts timeline-integrity signatures from.
const OWNER_ID: &str = "piglor-owner";

/// Record the owner's signed grants of `consent` on the consent Timeline of the `SQLite` store at
/// `path`, in document order.
pub(super) fn record_owner_grants(path: &str, consent: &LocalConsentDraftV1) -> Option<()> {
    let (secret, _) = generate_keypair();
    let material = SigningKeyMaterial::new(secret);
    let identity = KeyIdentityV1::new(OWNER_ID, KeyRoleV1::TimelineIntegritySigning, 1);
    owner_registry(identity, &material)
        .and_then(|registry| seeded_store(path, &registry).map(|store| (registry, store)))
        .and_then(|(registry, mut store)| {
            record_all(&mut store, &registry, (&material, identity), consent)
        })
}

fn owner_registry(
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

/// The canonical grant payload of `policy` with `purpose` sealed under the fixture subject key.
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
    let root = SubjectRootKeyV1::from_bytes(seed("root"));
    let prf = SubjectPrfOutputV1::from_bytes(seed("prf-output"));
    SubjectKeyWrapV1::seal(
        SubjectKeyWrapParamsV1 {
            subject_id: policy.subject_id,
            epoch: 1,
            rp_id: "localhost".to_owned(),
            credential_id: vec![9; 16],
            prf_input: seed("prf-input"),
            wrap_salt: seed("wrap-salt"),
            subkey_salt: seed("subkey-salt"),
            wrap_nonce: std::array::from_fn(|i| seed("wrap-nonce")[i]),
        },
        &root,
        &prf,
    )
    .ok()
    .and_then(|wrap| wrap.derive_subkey(&root, SubjectKeyUseV1::Bootstrap).ok())
    .and_then(|subkey| {
        let context = TimelineEventEnvelopeInputV1 {
            identity: KeyIdentityV1::new(OWNER_ID, KeyRoleV1::TimelineIntegritySigning, 1),
            origin_timeline_id: timeline,
            event_id: EventId::new(),
            origin_logical_seq: Seq::from_u64(policy.grant_seq),
            entity_id: policy.subject_id,
            event_type: Kind::new(EVENT_TYPE_CONSENT_GRANTED_V1),
            schema_version: 1,
            wall_time: WallTime::from_micros(1),
            causation_id: None,
            correlation_id: None,
        };
        consent_policy_public_header(&policy)
            .ok()
            .and_then(|header| {
                SubjectCiphertextV1::encrypt(&subkey, 1, &context, &header, "purpose", purpose).ok()
            })
            .and_then(|ciphertext| ConsentGrantPayloadV1::new(policy, ciphertext).ok())
            .map(|grant| grant.as_bytes().to_vec())
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use pos_core::SeqRange;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// The Fork permission of each recorded grant of `consent` read back from a fixture store.
    fn recorded_fork_permissions(
        consent: &LocalConsentDraftV1,
    ) -> Result<Vec<bool>, Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!("owner-fixture-{}.sqlite", EventId::new()));
        let text = path.to_string_lossy().into_owned();
        record_owner_grants(&text, consent).ok_or("the owner grants record")?;
        let mut store = SqliteStore::open(&text)?;
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        let events = store.read(local_principal_consent_timeline(), SeqRange::all())?;
        let recorded = events
            .iter()
            .map(|event| {
                ConsentGrantPayloadV1::from_bytes(event.payload.as_slice())
                    .map(|grant| grant.policy().fork_permitted)
            })
            .collect::<Result<Vec<_>, _>>()?;
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.clone().into_os_string();
            file.push(suffix);
            std::fs::remove_file(file).ok();
        }
        Ok(recorded)
    }

    /// The fixture owner records each grant with the Fork permission its draft names.
    #[test]
    fn recorded_grants_carry_the_draft_fork_permission() -> TestResult {
        let actor = pos_core::EntityId::new();
        let grant = |categories: &str, fork_permitted| LocalConsentGrantDraftV1 {
            purpose: format!("operation.{categories}"),
            data_categories: vec![categories.to_owned()],
            export_permitted: false,
            fork_permitted,
        };
        let consent = LocalConsentDraftV1 {
            subject: actor,
            grantee: actor,
            grants: vec![
                grant("timeline", true),
                grant("society.signal", false),
                grant("world.action.v1", true),
            ],
        };
        assert_eq!(recorded_fork_permissions(&consent)?, [true, false, true]);
        Ok(())
    }
}
