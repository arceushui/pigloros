#![cfg(all(
    feature = "sqlite",
    target_os = "linux",
    any(test, feature = "test-support")
))]
//! The owner write API for one consent grant over the qualified owner store.
//!
//! [`append_owner_consent_grant`] is the owner process's only consent grant
//! write path. Before any nonce reservation and before any transaction it
//! refuses a purpose or clear policy the grant codec does not accept, a
//! locked epoch, and a key registry that does not hold the epoch as the
//! active encryption key. It then computes the operation identity, reserves
//! one bootstrap counter and runs the owner consent append in one guarded
//! `BEGIN IMMEDIATE`. The purpose is sealed inside that transaction, after
//! the Event's sequence is known, so the grant carries the sequence it is
//! committed at. Every refusal after the reservation spends its counter.
//!
//! The retry identity is derived from the subject, the grantee, the grant's
//! ordinal in its document and the digest of the document bytes, so running
//! the same command again finds its receipt and a changed document is a new
//! request. Everything here stays test-support gated until owner activation.

use pos_core::{
    CanonicalBytes, ConsentGrantPolicyV1, EntityId, KeyIdentityV1, KeyRegistryStateV1,
    OwnerConsentPermitV1, PreparedSubjectAppendAuthorizationV1, Signature,
    TimelineEventEnvelopeInputV1, TimelineEventEnvelopeV1, TimelineId,
};
use pos_crypto::consent_grant::{
    consent_policy_public_header, consent_purpose_digest, consent_purpose_plaintext,
    ConsentGrantPayloadV1, ConsentPurposeCiphertextV1, CONSENT_GRANTED_V1_EVENT_TYPE,
};
use pos_crypto::key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial};
use pos_crypto::subject_ciphertext::SubjectCiphertextV1;
use pos_crypto::subject_key::SubjectKeyUseV1;

use super::owner_write::{
    active_registry, bind_refusal, operation_key, SubjectDataAppendOutcomeV1,
    SubjectDataOperationIdV1,
};
use super::{
    SubjectDataConsumerErrorV1, SubjectKeyringV1, SubjectNonceReservationPortV1, UnlockedEpoch,
};
use crate::owner_store_binding::QualifiedSqliteStoreV1;
use crate::sqlite::owner_consent_append::{append_owner_consent_data, OwnerConsentGateV1};
use crate::sqlite::owner_subject_append::{
    OwnerAppendAuthorityV1, OwnerAppendCallbacksV1, OwnerSubjectAppendRequestV1,
};
use crate::sqlite::subject_append_receipts::SubjectAppendMacKeyV1;

/// BLAKE3 key-derivation context of a grant's retry identity.
const RETRY_CONTEXT: &str = "pigloros/consent-grant-retry/v1";

/// The field tag of the encrypted purpose.
const PURPOSE_FIELD_TAG: &str = "purpose";

/// The clear terms of one grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsentGrantTermsV1 {
    /// The grantee.
    pub grantee_id: EntityId,
    /// The four modality bits.
    pub modalities: u8,
    /// 0 = no floor, 1 = the geographic floor.
    pub min_geo_resolution: u8,
    /// Whether the grant permits a Fork.
    pub fork_permitted: bool,
    /// Whether the grant permits export.
    pub export_permitted: bool,
    /// 0 remains session-only.
    pub retention_days: u16,
    /// 0 remains no expiry.
    pub expiry_secs: u32,
}

/// One grant to append for the keyring's subject.
pub struct OwnerConsentGrantAppendV1<'a> {
    /// The consent Timeline that receives the `consent.granted.v1` Event.
    pub timeline_id: TimelineId,
    /// The unlocked, active `SubjectDataEncryption` epoch.
    pub epoch: u64,
    /// The clear terms.
    pub terms: ConsentGrantTermsV1,
    /// The purpose, the only encrypted field.
    pub purpose: &'a str,
    /// The position of this grant in its policy document.
    pub grant_ordinal: u32,
    /// The exact bytes of the policy document the grant came from.
    pub document: &'a [u8],
    /// The owner consent permit bound to the store.
    pub permit: OwnerConsentPermitV1,
    /// The owner-process `TimelineIntegritySigning` material of the keyring's anchor.
    pub signing: &'a SigningKeyMaterial,
}

/// A grant whose purpose and receipt identity are ready for the transaction.
struct PreparedGrantV1 {
    bound: OwnerSubjectAppendRequestV1<'static>,
    purpose: Vec<u8>,
    digest: [u8; 32],
}

/// What the sealing callback needs: one reserved counter and the grant's parts.
struct SealingV1<'a> {
    unlocked: &'a UnlockedEpoch,
    counter: u64,
    subject: EntityId,
    terms: ConsentGrantTermsV1,
    prepared: &'a PreparedGrantV1,
}

/// Append one grant through the owner consent transaction.
///
/// # Errors
/// Returns `InvalidConsentPolicy` for a purpose or clear field the codec
/// refuses, `AppendRefused` for signing material that is not the keyring's
/// pinned key, `KeyLocked`, `RegistryUnavailable` or `KeyNotActive` before any
/// reservation, `NonceReservationRefused` from the reservation, and after it
/// `OperationConflict`, `AppendRefused` for every other refusal, or
/// `AppendIndeterminate` when the commit result is unknown.
pub fn append_owner_consent_grant(
    store: &mut QualifiedSqliteStoreV1,
    keys: &mut SubjectKeyringV1,
    nonces: &mut dyn SubjectNonceReservationPortV1,
    mac_key: &SubjectAppendMacKeyV1,
    request: &OwnerConsentGrantAppendV1<'_>,
) -> Result<SubjectDataAppendOutcomeV1, SubjectDataConsumerErrorV1> {
    prepare(mac_key, keys.subject, request)
        .and_then(|prepared| require_anchor(keys, request).map(|()| prepared))
        .and_then(|prepared| reserve_and_commit(store, (keys, nonces), (request, &prepared)))
}

/// Reserve one counter for the unlocked epoch and run the owner consent transaction.
fn reserve_and_commit(
    store: &mut QualifiedSqliteStoreV1,
    (keys, nonces): (
        &mut SubjectKeyringV1,
        &mut dyn SubjectNonceReservationPortV1,
    ),
    (request, prepared): (&OwnerConsentGrantAppendV1<'_>, &PreparedGrantV1),
) -> Result<SubjectDataAppendOutcomeV1, SubjectDataConsumerErrorV1> {
    let subject = keys.subject;
    let identity = keys.key_identity(request.epoch);
    let signing_identity = keys.timeline_signing_anchor().0;
    keys.epochs
        .get_mut(&request.epoch)
        .ok_or(SubjectDataConsumerErrorV1::KeyLocked)
        .and_then(|unlocked| {
            active_registry(store, identity, unlocked)
                .and_then(|registry| {
                    reserve(nonces, unlocked, identity).map(|counter| (registry, counter))
                })
                .and_then(|(registry, counter)| {
                    let authority =
                        authority(registry, unlocked, (identity, signing_identity), request);
                    let sealing = SealingV1 {
                        unlocked,
                        counter,
                        subject,
                        terms: request.terms,
                        prepared,
                    };
                    commit(store, request, &authority, &sealing)
                })
        })
}

/// The signing material must be the keyring's pinned owner-process key.
fn require_anchor(
    keys: &SubjectKeyringV1,
    request: &OwnerConsentGrantAppendV1<'_>,
) -> Result<(), SubjectDataConsumerErrorV1> {
    if request.signing.public_verification_key() == keys.timeline_signing_anchor().1 {
        Ok(())
    } else {
        Err(SubjectDataConsumerErrorV1::AppendRefused)
    }
}

/// The registry the write API read and the identities the transaction authorizes.
fn authority(
    registry: KeyRegistryStateV1,
    unlocked: &UnlockedEpoch,
    (encryption_identity, signing_identity): (KeyIdentityV1, KeyIdentityV1),
    request: &OwnerConsentGrantAppendV1<'_>,
) -> OwnerAppendAuthorityV1 {
    OwnerAppendAuthorityV1 {
        registry,
        authorization: PreparedSubjectAppendAuthorizationV1 {
            encryption_identity,
            encryption_material_digest: unlocked.root.material_digest(),
            signing_identity,
            signing_material_digest: request.signing.material_digest(),
            signing_public_key: request.signing.public_verification_key(),
        },
    }
}

/// The retry identity: BLAKE3 key derivation over the subject, the grantee,
/// the grant's ordinal and the digest of the document bytes.
fn retry_identity(subject: EntityId, request: &OwnerConsentGrantAppendV1<'_>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(RETRY_CONTEXT);
    hasher.update(&subject.inner().to_bytes());
    hasher.update(&request.terms.grantee_id.inner().to_bytes());
    hasher.update(&request.grant_ordinal.to_be_bytes());
    hasher.update(blake3::hash(request.document).as_bytes());
    *hasher.finalize().as_bytes()
}

/// The request plaintext: the fixed-width clear fields, then the purpose.
///
/// The sequence is not an input, because the transaction assigns it.
fn request_plaintext(subject: EntityId, terms: &ConsentGrantTermsV1, purpose: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&subject.inner().to_bytes());
    bytes.extend_from_slice(&terms.grantee_id.inner().to_bytes());
    bytes.push(terms.modalities);
    bytes.push(terms.min_geo_resolution);
    bytes.push(u8::from(terms.fork_permitted));
    bytes.push(u8::from(terms.export_permitted));
    bytes.extend_from_slice(&terms.retention_days.to_be_bytes());
    bytes.extend_from_slice(&terms.expiry_secs.to_be_bytes());
    bytes.extend_from_slice(purpose);
    bytes
}

/// The clear policy of a grant at `grant_seq`.
const fn policy(
    subject: EntityId,
    terms: &ConsentGrantTermsV1,
    purpose_digest: [u8; 32],
    grant_seq: u64,
) -> ConsentGrantPolicyV1 {
    ConsentGrantPolicyV1 {
        subject_id: subject,
        grantee_id: terms.grantee_id,
        purpose_digest,
        modalities: terms.modalities,
        min_geo_resolution: terms.min_geo_resolution,
        fork_permitted: terms.fork_permitted,
        export_permitted: terms.export_permitted,
        retention_days: terms.retention_days,
        expiry_secs: terms.expiry_secs,
        grant_seq,
    }
}

/// Validate the purpose and clear fields, then bind the receipt identity.
fn prepare(
    mac_key: &SubjectAppendMacKeyV1,
    subject: EntityId,
    request: &OwnerConsentGrantAppendV1<'_>,
) -> Result<PreparedGrantV1, SubjectDataConsumerErrorV1> {
    let terms = &request.terms;
    let purpose = consent_purpose_plaintext(request.purpose)
        .map_err(|_| SubjectDataConsumerErrorV1::InvalidConsentPolicy)?;
    let digest = consent_purpose_digest(subject, terms.grantee_id, &purpose);
    consent_policy_public_header(&policy(subject, terms, digest, 1))
        .map_err(|_| SubjectDataConsumerErrorV1::InvalidConsentPolicy)?;
    mac_key
        .request_mac(
            CONSENT_GRANTED_V1_EVENT_TYPE,
            &request_plaintext(subject, terms, &purpose),
        )
        .map_err(bind_refusal)
        .and_then(|request_mac| {
            OwnerSubjectAppendRequestV1::bind(
                (request.timeline_id, subject),
                CONSENT_GRANTED_V1_EVENT_TYPE,
                None,
                SubjectDataOperationIdV1 {
                    operation_key: operation_key(subject, &retry_identity(subject, request)),
                    request_mac,
                },
            )
            .map_err(bind_refusal)
        })
        .map(|bound| PreparedGrantV1 {
            bound,
            purpose,
            digest,
        })
}

/// Reserve one bootstrap counter above every one this keyring used for the epoch.
fn reserve(
    nonces: &mut dyn SubjectNonceReservationPortV1,
    unlocked: &mut UnlockedEpoch,
    identity: KeyIdentityV1,
) -> Result<u64, SubjectDataConsumerErrorV1> {
    nonces
        .reserve_bootstrap_counter(identity, unlocked.root.material_digest())
        .and_then(|counter| {
            if counter > unlocked.last_bootstrap_counter {
                unlocked.last_bootstrap_counter = counter;
                Ok(counter)
            } else {
                Err(SubjectDataConsumerErrorV1::NonceReservationRefused)
            }
        })
}

/// Run the owner consent transaction with the owner's two crypto callbacks.
///
/// Both callbacks answer `None` for every failure, so no typed cause of key
/// derivation, header, AES-GCM or signing refusal crosses the boundary.
fn commit(
    store: &mut QualifiedSqliteStoreV1,
    request: &OwnerConsentGrantAppendV1<'_>,
    authority: &OwnerAppendAuthorityV1,
    sealing: &SealingV1<'_>,
) -> Result<SubjectDataAppendOutcomeV1, SubjectDataConsumerErrorV1> {
    let mut prepare_payload = |input: &TimelineEventEnvelopeInputV1| seal(sealing, input);
    let mut sign = |authorized: &mut KeyRegistryStateV1,
                    envelope: &TimelineEventEnvelopeV1,
                    payload: &CanonicalBytes|
     -> Option<Signature> {
        sign_timeline_event_for_registered_role(authorized, request.signing, envelope, payload).ok()
    };
    append_owner_consent_data(
        store,
        &sealing.prepared.bound,
        &OwnerConsentGateV1 {
            grantee: request.terms.grantee_id,
            permit: request.permit,
        },
        authority,
        OwnerAppendCallbacksV1 {
            prepare_payload: &mut prepare_payload,
            sign: &mut sign,
        },
    )
}

/// Seal the purpose under the reserved counter into a grant payload at the Event's sequence.
fn seal(sealing: &SealingV1<'_>, input: &TimelineEventEnvelopeInputV1) -> Option<CanonicalBytes> {
    let unlocked = sealing.unlocked;
    let clear = policy(
        sealing.subject,
        &sealing.terms,
        sealing.prepared.digest,
        input.origin_logical_seq.as_u64(),
    );
    unlocked
        .wrap
        .derive_subkey(&unlocked.root, SubjectKeyUseV1::Bootstrap)
        .ok()
        .zip(consent_policy_public_header(&clear).ok())
        .and_then(|(subkey, header)| {
            SubjectCiphertextV1::encrypt(
                &subkey,
                sealing.counter,
                input,
                &header,
                PURPOSE_FIELD_TAG,
                &sealing.prepared.purpose,
            )
            .ok()
        })
        .and_then(|ciphertext| {
            ConsentGrantPayloadV1::new(clear, ConsentPurposeCiphertextV1::Owner(ciphertext)).ok()
        })
        .map(|grant| CanonicalBytes::from_vec(grant.as_bytes().to_vec()))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
