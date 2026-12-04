#![cfg(all(
    feature = "sqlite",
    target_os = "linux",
    any(test, feature = "test-support")
))]
//! The ADR-137 A2-A5 owner write API over the qualified owner store (#1562).
//!
//! [`append_owner_subject_field`] is the owner process's only subject-data
//! write path (ADR-097 B4). Before any nonce reservation and before any
//! transaction it refuses, in order: a `field_tag` outside the SDP1 rules or
//! other than the one registered field, with the payload-free
//! [`SubjectDataConsumerErrorV1::InvalidFieldTag`] (ADR-137 Amendment 1, A2);
//! a plaintext outside the ADR-097 B4 grammar; a locked epoch; and a key
//! registry, read in its own guarded transaction, that does not hold the
//! epoch as the active encryption key. It then computes the
//! [`SubjectDataOperationIdV1`], reserves one data counter and runs the
//! combined transaction (ADR-137 A5) in one guarded `BEGIN IMMEDIATE` of the
//! store. Every refusal after the reservation spends its counter (A4).
//!
//! An [`SubjectDataConsumerErrorV1::AppendIndeterminate`] means the commit
//! result is unknown: the store has quarantined the owner's ADR-121/123
//! context, and the caller restarts the owner and retries with the same retry
//! identity and the same append-MAC key, which recompute the same operation
//! identity. Everything here stays test-support gated until owner activation
//! (#1438).

use pos_core::{
    CanonicalBytes, EntityId, Event, EventId, Hash, KeyIdentityV1, KeyRecordV1, KeyRegistryStateV1,
    PreparedSubjectAppendAuthorizationV1, Signature, TimelineEventEnvelopeInputV1,
    TimelineEventEnvelopeV1, TimelineId,
};
use pos_crypto::key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial};
use pos_crypto::preference_weights::validate_preference_weights;
use pos_crypto::subject_ciphertext::SubjectCiphertextV1;
use pos_crypto::subject_data::{subject_data_public_header, SubjectDataV1};
use pos_crypto::subject_key::SubjectKeyUseV1;

use super::{
    SubjectDataConsumerErrorV1, SubjectKeyringV1, SubjectNonceReservationPortV1, UnlockedEpoch,
    PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG,
};
use crate::owner_store_binding::QualifiedSqliteStoreV1;
use crate::sqlite::owner_subject_append::{
    append_owner_subject_data, read_owner_key_registry, OwnerAppendAuthorityV1,
    OwnerAppendCallbacksV1, OwnerSubjectAppendRequestV1,
};
use crate::sqlite::subject_append_receipts::{
    SubjectAppendMacKeyV1, SubjectAppendReceiptRefusalV1,
};

/// BLAKE3 key-derivation context of the operation key (ADR-137 A2).
const OPERATION_KEY_CONTEXT: &str = "pigloros/subject-data-append-operation/v1";

/// The receipt identity of one owner append (ADR-137 A2).
///
/// The write API computes both values; an external caller never supplies them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubjectDataOperationIdV1 {
    /// The BLAKE3 key-derivation hash of the subject and the caller's retry
    /// identity; it is not keyed by the append-MAC key (see `operation_key`).
    pub operation_key: [u8; 32],
    /// The keyed request MAC over the field tag and the plaintext.
    pub request_mac: [u8; 32],
}

/// How an owner append ended (ADR-137 A4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SubjectDataAppendOutcomeV1 {
    /// This call committed the Event and its receipt.
    Committed(Event),
    /// A receipt for the same request already names this Event; no callback ran.
    Duplicate(Event),
}

/// One complete field value to append for the keyring's subject.
pub struct OwnerSubjectFieldAppendV1<'a> {
    /// The subject Timeline that receives the `subject.data.v1` Event.
    pub timeline_id: TimelineId,
    /// The unlocked, active `SubjectDataEncryption` epoch.
    pub epoch: u64,
    /// The field tag; only `persona.preference_weights` is registered.
    pub field_tag: &'a str,
    /// The complete plaintext weight set in the ADR-097 B4 grammar.
    pub plaintext: &'a [u8],
    /// The caller's retry identity: a retry of the same append reuses it.
    pub retry_identity: &'a [u8; 32],
    /// The latest committed value of the field this append replaces, if any (A3).
    pub expected_predecessor: Option<EventId>,
    /// The owner-process `TimelineIntegritySigning` material of the keyring's anchor.
    pub signing: &'a SigningKeyMaterial,
}

/// Append one field value through the A5 combined owner transaction.
///
/// # Errors
/// Returns [`SubjectDataConsumerErrorV1::InvalidFieldTag`],
/// `InvalidSubject`, `InvalidPlaintext`, `KeyLocked`, `RegistryUnavailable` or `KeyNotActive`
/// before any reservation, `NonceReservationRefused` from the reservation,
/// and after it `OperationConflict`, `PredecessorChanged`, `AppendRefused`
/// for every other refusal, or `AppendIndeterminate` when the commit result
/// is unknown.
pub fn append_owner_subject_field(
    store: &mut QualifiedSqliteStoreV1,
    keys: &mut SubjectKeyringV1,
    nonces: &mut dyn SubjectNonceReservationPortV1,
    mac_key: &SubjectAppendMacKeyV1,
    request: &OwnerSubjectFieldAppendV1<'_>,
) -> Result<SubjectDataAppendOutcomeV1, SubjectDataConsumerErrorV1> {
    let subject = keys.subject;
    let identity = keys.key_identity(request.epoch);
    let signing_identity = keys.timeline_signing_anchor().0;
    bind_request(mac_key, subject, request)
        .and_then(|bound| validated_plaintext(request.plaintext).map(|()| bound))
        .and_then(|bound| {
            keys.epochs
                .get_mut(&request.epoch)
                .ok_or(SubjectDataConsumerErrorV1::KeyLocked)
                .and_then(|unlocked| {
                    active_registry(store, identity, unlocked)
                        .and_then(|registry| {
                            reserve(nonces, unlocked, identity).map(|counter| (registry, counter))
                        })
                        .and_then(|(registry, counter)| {
                            let authority = OwnerAppendAuthorityV1 {
                                registry,
                                authorization: PreparedSubjectAppendAuthorizationV1 {
                                    encryption_identity: identity,
                                    encryption_material_digest: unlocked.root.material_digest(),
                                    signing_identity,
                                    signing_material_digest: request.signing.material_digest(),
                                    signing_public_key: request.signing.public_verification_key(),
                                },
                            };
                            let sealing = SealingV1 {
                                unlocked,
                                counter,
                                subject,
                                plaintext: request.plaintext,
                            };
                            commit(store, &bound, &authority, &sealing, request.signing)
                        })
                })
        })
}

/// The A2 operation key: BLAKE3 in key-derivation mode over the subject's
/// sixteen ULID bytes and the 32-byte retry identity.
///
/// It is deliberately not keyed by the append-MAC key, although ADR-137 A2
/// speaks of a keyed hash like `AppendDedupKey`: the only reading consistent
/// with `OperationConflict` after the MAC key was regenerated is a key that
/// does not change with it. A retry after regeneration therefore finds its
/// receipt (same operation key, different request MAC) and answers
/// `OperationConflict`, where a MAC-keyed operation key would miss the
/// receipt and append a second Event. The subject and the retry identity are
/// not secret from the owner, so the receipt table gains no confidentiality
/// from a key here.
#[must_use]
pub(crate) fn operation_key(subject: EntityId, retry_identity: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(OPERATION_KEY_CONTEXT);
    hasher.update(&subject.inner().to_bytes());
    hasher.update(retry_identity);
    *hasher.finalize().as_bytes()
}

/// Bind the receipt identity, refusing any tag but the registered one.
///
/// The request MAC checks the SDP1 tag rules first; a tag that passes them
/// but is not the one registered field is refused the same way. A keyring
/// never holds a nil subject, so a refusal of the bind itself can only name
/// the subject.
fn bind_request<'a>(
    mac_key: &SubjectAppendMacKeyV1,
    subject: EntityId,
    request: &OwnerSubjectFieldAppendV1<'a>,
) -> Result<OwnerSubjectAppendRequestV1<'a>, SubjectDataConsumerErrorV1> {
    mac_key
        .request_mac(request.field_tag, request.plaintext)
        .ok()
        .filter(|_| request.field_tag == PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG)
        .ok_or(SubjectDataConsumerErrorV1::InvalidFieldTag)
        .and_then(|request_mac| {
            OwnerSubjectAppendRequestV1::bind(
                (request.timeline_id, subject),
                request.field_tag,
                request.expected_predecessor,
                SubjectDataOperationIdV1 {
                    operation_key: operation_key(subject, request.retry_identity),
                    request_mac,
                },
            )
            .map_err(bind_refusal)
        })
}

/// A refused bind after the tag checks names the subject: the payload-free `InvalidSubject`.
pub(crate) const fn bind_refusal(
    _refusal: SubjectAppendReceiptRefusalV1,
) -> SubjectDataConsumerErrorV1 {
    SubjectDataConsumerErrorV1::InvalidSubject
}

fn validated_plaintext(plaintext: &[u8]) -> Result<(), SubjectDataConsumerErrorV1> {
    validate_preference_weights(plaintext).map_err(|_| SubjectDataConsumerErrorV1::InvalidPlaintext)
}

/// The registry, read in its own guarded transaction, holding the epoch as active.
pub(super) fn active_registry(
    store: &mut QualifiedSqliteStoreV1,
    identity: KeyIdentityV1,
    unlocked: &UnlockedEpoch,
) -> Result<KeyRegistryStateV1, SubjectDataConsumerErrorV1> {
    let digest = unlocked.root.material_digest();
    read_owner_key_registry(store).and_then(|loaded| {
        loaded
            .filter(|registry| is_active_encryption_key(registry, identity, digest))
            .ok_or(SubjectDataConsumerErrorV1::KeyNotActive)
    })
}

fn is_active_encryption_key(
    registry: &KeyRegistryStateV1,
    identity: KeyIdentityV1,
    digest: Hash,
) -> bool {
    registry.active_key(&identity.owner_id, identity.role)
        == Some(KeyRecordV1 {
            identity,
            private_material_digest: Some(digest),
            public_verification_key: None,
        })
}

/// Reserve one data counter above every counter this keyring used for the epoch.
fn reserve(
    nonces: &mut dyn SubjectNonceReservationPortV1,
    unlocked: &mut UnlockedEpoch,
    identity: KeyIdentityV1,
) -> Result<u64, SubjectDataConsumerErrorV1> {
    nonces
        .reserve_data_counter(identity, unlocked.root.material_digest())
        .and_then(|counter| {
            if counter > unlocked.last_data_counter {
                unlocked.last_data_counter = counter;
                Ok(counter)
            } else {
                Err(SubjectDataConsumerErrorV1::NonceReservationRefused)
            }
        })
}

/// What the encryption callback seals: one reserved counter and the plaintext.
struct SealingV1<'a> {
    unlocked: &'a UnlockedEpoch,
    counter: u64,
    subject: EntityId,
    plaintext: &'a [u8],
}

/// Run the combined transaction with the owner's two crypto callbacks.
///
/// Both callbacks answer `None` for every failure, so no typed cause of key
/// derivation, header, AES-GCM or signing refusal crosses the boundary.
fn commit(
    store: &mut QualifiedSqliteStoreV1,
    bound: &OwnerSubjectAppendRequestV1<'_>,
    authority: &OwnerAppendAuthorityV1,
    sealing: &SealingV1<'_>,
    signing: &SigningKeyMaterial,
) -> Result<SubjectDataAppendOutcomeV1, SubjectDataConsumerErrorV1> {
    let mut prepare_payload = |input: &TimelineEventEnvelopeInputV1| seal(sealing, input);
    let mut sign = |authorized: &mut KeyRegistryStateV1,
                    envelope: &TimelineEventEnvelopeV1,
                    payload: &CanonicalBytes|
     -> Option<Signature> {
        sign_timeline_event_for_registered_role(authorized, signing, envelope, payload).ok()
    };
    append_owner_subject_data(
        store,
        bound,
        authority,
        OwnerAppendCallbacksV1 {
            prepare_payload: &mut prepare_payload,
            sign: &mut sign,
        },
    )
}

/// Encrypt the plaintext under the reserved counter into an SDP1 payload.
fn seal(sealing: &SealingV1<'_>, input: &TimelineEventEnvelopeInputV1) -> Option<CanonicalBytes> {
    let unlocked = sealing.unlocked;
    unlocked
        .wrap
        .derive_subkey(&unlocked.root, SubjectKeyUseV1::Data)
        .ok()
        .zip(subject_data_public_header(sealing.subject, PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG).ok())
        .and_then(|(subkey, header)| {
            SubjectCiphertextV1::encrypt(
                &subkey,
                sealing.counter,
                input,
                &header,
                PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG,
                sealing.plaintext,
            )
            .ok()
        })
        .and_then(|ciphertext| SubjectDataV1::new(ciphertext).ok())
        .map(|data| CanonicalBytes::from_vec(data.as_bytes().to_vec()))
}
