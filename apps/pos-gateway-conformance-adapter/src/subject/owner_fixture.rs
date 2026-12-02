//! The fixture owner of the `authorized-consented` and `authorized-rooms` compositions.
//!
//! A Local Principal document with consents provisions in two phases, and the owner process
//! records the document's consents between them. This module does what that process does for a
//! fixture store: it registers a fixture owner signing key and records one signed, encrypted
//! `consent.granted.v1` Event per consent on the Principal's consent Timeline. Only the key, the
//! subject key and the purpose ciphertext are fixture data.

use piglor_gateway::local_principal::{
    local_principal_consent_timeline, LocalConsentDraftV1, LocalConsentGrantDraftV1,
};
use pos_core::{
    CanonicalBytes, ConsentGrantPolicyV1, CoreError, EventDraft, EventId, KeyIdentityV1,
    KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, Kind, Seq, TimelineEventEnvelopeInputV1,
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
use pos_runtime::ErasureExecutionHostV1;

/// The owner id the Gateway accepts timeline-integrity signatures from.
const OWNER_ID: &str = "piglor-owner";

/// Record the owner's signed grants of `consent` on the consent Timeline of the store `host`
/// owns, in document order.
pub(super) fn record_owner_grants(
    host: &mut ErasureExecutionHostV1,
    consent: &LocalConsentDraftV1,
) -> Option<()> {
    let (secret, _) = generate_keypair();
    let material = SigningKeyMaterial::new(secret);
    let identity = KeyIdentityV1::new(OWNER_ID, KeyRoleV1::TimelineIntegritySigning, 1);
    let mut registry = KeyRegistryStateV1::new();
    let timeline = local_principal_consent_timeline();
    registry
        .register_key(KeyRegistrationV1::new(
            identity,
            material.material_digest(),
            Some(material.public_verification_key()),
        ))
        .ok()
        .and_then(|_| host.command_sender().ok())
        .and_then(|mut sender| {
            sender
                .save_key_registry(timeline, &registry)
                .ok()
                .map(|()| sender)
        })
        .and_then(|mut sender| {
            consent
                .grants
                .iter()
                .zip(1_u64..)
                .all(|(grant, grant_seq)| {
                    grant_event(consent, grant, grant_seq, timeline)
                        .and_then(|draft| {
                            let mut sign =
                                |authorized: &mut KeyRegistryStateV1,
                                 envelope: &TimelineEventEnvelopeV1,
                                 payload: &CanonicalBytes| {
                                    sign_timeline_event_for_registered_role(
                                        authorized, &material, envelope, payload,
                                    )
                                    .or(Err(CoreError::SignatureVerificationFailed))
                                };
                            sender
                                .append_timeline_signed_authorized(
                                    timeline,
                                    &registry,
                                    &draft,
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
        })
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
                fork_permitted: false,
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
    let root = SubjectRootKeyV1::from_bytes([7; 32]);
    let prf = SubjectPrfOutputV1::from_bytes([8; 32]);
    SubjectKeyWrapV1::seal(
        SubjectKeyWrapParamsV1 {
            subject_id: policy.subject_id,
            epoch: 1,
            rp_id: "localhost".to_owned(),
            credential_id: vec![9; 16],
            prf_input: [1; 32],
            wrap_salt: [2; 32],
            subkey_salt: [3; 32],
            wrap_nonce: [4; 12],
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
