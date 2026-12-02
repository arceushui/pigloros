#![cfg(any(test, feature = "test-support"))]
//! Test-support keyring, volatile nonce reservation and shared read delivery for
//! `SubjectDataEncryption`.
//!
//! This is not the protected owner adapter: it has no native file binding,
//! Gateway lease, durable intent or receipt protocol, or durable nonce
//! reservation. The only implementation of [`SubjectNonceReservationPortV1`]
//! here is volatile.
//!
//! The one subject-data write is `owner_write`, over the qualified owner store.
//! The owner field read delivers through `deliver_latest`.
//!
//! Private bytes stay in `pos-crypto` values held by [`SubjectKeyringV1`];
//! nothing here hands a root, subkey or plaintext to `pos-core` or to a store.

use std::collections::BTreeMap;

use pos_core::{
    deletion_receipt, CanonicalBytes, EntityId, Event, EventStore, FieldStateV1, Hash,
    KeyDestructionOutcomeV1, KeyDestructionRequestV1, KeyIdentityV1, KeyRecordV1,
    KeyRegistryErrorV1, KeyRegistryHistoricalDecryptionPortV1, KeyRegistryStateV1, KeyRoleV1,
    OwnerIdV1, PublicKey, TimelineEventEnvelopeV1, TimelineEventVerificationV1,
};
use pos_crypto::key_roles::verify_committed_timeline_event_v1;
use pos_crypto::preference_weights::validate_preference_weights;
use pos_crypto::subject_data::SubjectDataV1;
use pos_crypto::subject_field_read::{
    SubjectFieldReadCallbackErrorV1, SubjectFieldReadError, SubjectFieldReadResultV1,
};
use pos_crypto::subject_key::{
    subject_owner_id, SubjectKeyUseV1, SubjectKeyWrapV1, SubjectPrfOutputV1, SubjectRootKeyV1,
};
use pos_crypto::subject_nonce_ledger::{SubjectNonceLedgerRowV1, SubjectNonceLedgerV1};
use thiserror::Error;
use zeroize::Zeroizing;

/// The accepted field tag of `SubjectFieldSelectorV1::PersonaPreferenceWeights`.
pub const PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG: &str = "persona.preference_weights";

pub mod owner_consent_write;
pub mod owner_write;

/// A closed, payload-free refusal of this consumer's key and write operations.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum SubjectDataConsumerErrorV1 {
    /// The nil subject has no ADR-091 subject key owner; this is also the
    /// answer to a refused bind of a nil subject.
    #[error("subject has no subject key owner")]
    InvalidSubject,
    /// The wrap names a subject other than the keyring's.
    #[error("subject key wrap belongs to another subject")]
    WrapSubjectMismatch,
    /// The wrap's epoch already holds an unlocked root; it is never replaced.
    #[error("subject key epoch is already unlocked")]
    AlreadyUnlocked,
    /// The wrap did not authenticate under the supplied PRF output.
    #[error("subject key wrap did not open")]
    UnlockFailed,
    /// The requested epoch is not unlocked in the keyring.
    #[error("subject key epoch is locked")]
    KeyLocked,
    /// The store could not load its key registry; nothing was reserved.
    #[error("key registry is unavailable")]
    RegistryUnavailable,
    /// The store has no registry, or its registry does not hold this exact
    /// owner, `SubjectDataEncryption` role, epoch and root fingerprint as the
    /// active epoch.
    #[error("subject key is not the active encryption epoch")]
    KeyNotActive,
    /// The plaintext is not an accepted ADR-097 B4 `persona.preference_weights`
    /// value, including one over its 8,192-byte raw cap.
    #[error("subject field plaintext is not an accepted preference weight set")]
    InvalidPlaintext,
    /// The consent grant's purpose or clear policy fields are not accepted.
    #[error("consent grant policy is not accepted")]
    InvalidConsentPolicy,
    /// No exact nonce row exists, its data counter is exhausted, or the port
    /// returned a counter that is not above the last one this keyring used
    /// for the epoch.
    #[error("subject nonce reservation was refused")]
    NonceReservationRefused,
    /// The combined prepared append failed; no Event was committed and the
    /// reserved counter stays spent. Every cause collapses here without
    /// distinction: a registry that changed since it was loaded, a refused
    /// encryption or signing authorization, a missing Timeline or one the
    /// generic visibility check refuses for geographic evidence, erasure
    /// containment, a refused encryption or signature, and any insertion or
    /// commit failure of the store.
    #[error("subject data append was refused")]
    AppendRefused,
    /// The request names another owner or the registry refused it.
    #[error("subject key destruction was refused")]
    DestructionRefused,
    /// The owner write API refused the `field_tag`: it breaks the SDP1 rules
    /// (1 to 128 ASCII bytes) or is not a registered field. Raised before any
    /// nonce reservation and before the transaction (ADR-137 A2 as amended).
    #[error("subject field tag is invalid")]
    InvalidFieldTag,
    /// A receipt for the operation key holds a different request; no
    /// callback ran and the reserved counter stays spent (ADR-137 A2).
    #[error("subject data operation conflicts with its receipt")]
    OperationConflict,
    /// The latest committed value of the field is not the expected
    /// predecessor; no callback ran and the reserved counter stays spent
    /// (ADR-137 A3).
    #[error("subject field predecessor changed")]
    PredecessorChanged,
    /// The guarded operation quarantined the owner store context, so the
    /// commit result is unknown or unproved: restart the owner and retry with
    /// the same retry identity (ADR-137 A4).
    #[error("subject data append outcome is indeterminate")]
    AppendIndeterminate,
}

/// The unlocked subject roots of one subject, with the pinned owner-process
/// Timeline signing trust anchor that `subject.data.v1` Events must carry.
///
/// A root is held only between [`Self::unlock`] and [`Self::lock`] or
/// [`destroy_subject_key`]. Roots are wiped on drop and never printed.
#[derive(Debug)]
pub struct SubjectKeyringV1 {
    subject: EntityId,
    owner: OwnerIdV1,
    timeline_signing_anchor: (KeyIdentityV1, PublicKey),
    epochs: BTreeMap<u64, UnlockedEpoch>,
}

/// One unlocked root and the highest data counter this keyring has used with it.
#[derive(Debug)]
struct UnlockedEpoch {
    wrap: SubjectKeyWrapV1,
    root: SubjectRootKeyV1,
    last_data_counter: u64,
    last_bootstrap_counter: u64,
}

impl SubjectKeyringV1 {
    /// Whether this keyring is the one that may read `subject`.
    pub(crate) fn reads_subject(&self, subject: EntityId) -> bool {
        self.subject == subject
    }

    /// Create a keyring with every epoch locked.
    ///
    /// # Errors
    /// Returns [`SubjectDataConsumerErrorV1::InvalidSubject`] for the nil subject.
    pub fn new(
        subject: EntityId,
        timeline_signing_identity: KeyIdentityV1,
        timeline_signing_public_key: PublicKey,
    ) -> Result<Self, SubjectDataConsumerErrorV1> {
        subject_owner_id(subject)
            .ok()
            .and_then(|owner| OwnerIdV1::new(owner).ok())
            .map(|owner| Self {
                subject,
                owner,
                timeline_signing_anchor: (timeline_signing_identity, timeline_signing_public_key),
                epochs: BTreeMap::new(),
            })
            .ok_or(SubjectDataConsumerErrorV1::InvalidSubject)
    }

    /// The `SubjectDataEncryption` identity of this subject at `epoch`.
    #[must_use]
    pub const fn key_identity(&self, epoch: u64) -> KeyIdentityV1 {
        KeyIdentityV1::from_parts(self.owner, KeyRoleV1::SubjectDataEncryption, epoch)
    }

    /// Open `wrap` under `prf` and hold its root for the wrap's epoch.
    ///
    /// # Errors
    /// Returns [`SubjectDataConsumerErrorV1::WrapSubjectMismatch`] for another
    /// subject's wrap, [`SubjectDataConsumerErrorV1::AlreadyUnlocked`] when
    /// the epoch already holds a root, and
    /// [`SubjectDataConsumerErrorV1::UnlockFailed`] when the wrap does not
    /// authenticate; none of them changes the keyring.
    pub fn unlock(
        &mut self,
        wrap: SubjectKeyWrapV1,
        prf: &SubjectPrfOutputV1,
    ) -> Result<KeyIdentityV1, SubjectDataConsumerErrorV1> {
        if wrap.params().subject_id != self.subject {
            return Err(SubjectDataConsumerErrorV1::WrapSubjectMismatch);
        }
        let epoch = wrap.params().epoch;
        if self.epochs.contains_key(&epoch) {
            return Err(SubjectDataConsumerErrorV1::AlreadyUnlocked);
        }
        wrap.open(prf)
            .map(|root| {
                let unlocked = UnlockedEpoch {
                    wrap,
                    root,
                    last_data_counter: 0,
                    last_bootstrap_counter: 0,
                };
                self.epochs.insert(epoch, unlocked);
                self.key_identity(epoch)
            })
            .map_err(|_| SubjectDataConsumerErrorV1::UnlockFailed)
    }

    /// Drop the root held for `epoch`, if any, with its counter high-water.
    pub fn lock(&mut self, epoch: u64) {
        self.epochs.remove(&epoch);
    }
}

/// Reserves the next data-use nonce counter before AES-GCM may use it.
///
/// An implementation must make the reservation durable before returning and
/// must never return the same counter twice for one identity and root. The
/// consumer additionally refuses a counter that is not above the last one the
/// same keyring used for the epoch since its unlock; that volatile guard does
/// not replace the port's durable obligation.
pub trait SubjectNonceReservationPortV1 {
    /// Reserve the next data counter of `identity` under `root_material_digest`.
    ///
    /// # Errors
    /// Returns [`SubjectDataConsumerErrorV1::NonceReservationRefused`] when no
    /// exact row exists or the counter is exhausted.
    fn reserve_data_counter(
        &mut self,
        identity: KeyIdentityV1,
        root_material_digest: Hash,
    ) -> Result<u64, SubjectDataConsumerErrorV1>;

    /// Reserve the next consent-bootstrap counter of `identity` under `root_material_digest`.
    ///
    /// # Errors
    /// Returns [`SubjectDataConsumerErrorV1::NonceReservationRefused`] when no
    /// exact row exists or the counter is exhausted.
    fn reserve_bootstrap_counter(
        &mut self,
        identity: KeyIdentityV1,
        root_material_digest: Hash,
    ) -> Result<u64, SubjectDataConsumerErrorV1>;
}

/// An in-memory SNL1 artifact advanced in place: structurally exact, never durable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VolatileSubjectNonceLedgerV1 {
    ledger: SubjectNonceLedgerV1,
}

impl VolatileSubjectNonceLedgerV1 {
    /// Hold an already enrolled SNL1 artifact.
    #[must_use]
    pub const fn new(ledger: SubjectNonceLedgerV1) -> Self {
        Self { ledger }
    }

    /// The current SNL1 artifact, including every spent reservation.
    #[must_use]
    pub const fn ledger(&self) -> &SubjectNonceLedgerV1 {
        &self.ledger
    }
}

impl VolatileSubjectNonceLedgerV1 {
    fn reserve(
        &mut self,
        identity: KeyIdentityV1,
        root_material_digest: Hash,
        key_use: SubjectKeyUseV1,
    ) -> Result<u64, SubjectDataConsumerErrorV1> {
        let reserved = self
            .ledger
            .rows()
            .find(|row| {
                row.owner_id == identity.owner_id.as_str()
                    && row.epoch == identity.epoch
                    && row.root_material_digest == *root_material_digest.as_bytes()
            })
            .and_then(|row| {
                self.ledger
                    .advance_counter(row, key_use)
                    .ok()
                    .map(|next| (row_counter(row, key_use), next))
            });
        reserved
            .map(|(counter, next)| {
                self.ledger = next;
                counter
            })
            .ok_or(SubjectDataConsumerErrorV1::NonceReservationRefused)
    }
}

impl SubjectNonceReservationPortV1 for VolatileSubjectNonceLedgerV1 {
    fn reserve_data_counter(
        &mut self,
        identity: KeyIdentityV1,
        root_material_digest: Hash,
    ) -> Result<u64, SubjectDataConsumerErrorV1> {
        self.reserve(identity, root_material_digest, SubjectKeyUseV1::Data)
    }

    fn reserve_bootstrap_counter(
        &mut self,
        identity: KeyIdentityV1,
        root_material_digest: Hash,
    ) -> Result<u64, SubjectDataConsumerErrorV1> {
        self.reserve(identity, root_material_digest, SubjectKeyUseV1::Bootstrap)
    }
}

/// The next counter of `row` for `key_use`.
pub(crate) const fn row_counter(row: &SubjectNonceLedgerRowV1, key_use: SubjectKeyUseV1) -> u64 {
    match key_use {
        SubjectKeyUseV1::Data => row.data_next,
        SubjectKeyUseV1::Bootstrap => row.bootstrap_next,
    }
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

pub(crate) fn deliver_latest<S: KeyRegistryHistoricalDecryptionPortV1>(
    store: &mut S,
    keys: &SubjectKeyringV1,
    registry: Option<&KeyRegistryStateV1>,
    (subject_id, latest): (EntityId, Option<&Event>),
    field_tag: &str,
    deliver: &mut dyn FnMut(
        SubjectFieldReadResultV1,
    ) -> Result<(), SubjectFieldReadCallbackErrorV1>,
) -> Result<(), SubjectFieldReadCallbackErrorV1> {
    // The requester's context is checked before any Event or key state, so
    // another subject's keyring learns neither existence nor destruction.
    if !keys.reads_subject(subject_id) {
        return deliver(Err(SubjectFieldReadError::Integrity));
    }
    let Some(event) = latest else {
        return deliver(Err(SubjectFieldReadError::NoValue));
    };
    let Some((data, envelope)) = verified_subject_data(keys, registry, event) else {
        return deliver(Err(SubjectFieldReadError::Integrity));
    };
    let identity = keys.key_identity(data.ciphertext().epoch());
    let Some(unlocked) = keys.epochs.get(&identity.epoch) else {
        return deliver(locked_outcome(registry, identity));
    };
    let digest = unlocked.root.material_digest();
    let authorized = store.with_decryption_authorization(identity, digest, || {
        let staged = open_subject_field(unlocked, &data, &envelope, field_tag);
        deliver(
            staged
                .as_ref()
                .map(|plaintext| {
                    FieldStateV1::Present(CanonicalBytes::from_vec(plaintext.to_vec()))
                })
                .map_err(|error| *error),
        )
    });
    authorized.unwrap_or_else(|denial| deliver(denied_outcome(denial)))
}

fn verified_subject_data(
    keys: &SubjectKeyringV1,
    registry: Option<&KeyRegistryStateV1>,
    event: &Event,
) -> Option<(SubjectDataV1, TimelineEventEnvelopeV1)> {
    SubjectDataV1::from_bytes(event.payload.as_slice())
        .ok()
        .zip(TimelineEventEnvelopeV1::from_committed_event(event).ok())
        .filter(|(data, _)| {
            data.ciphertext().subject_id() == keys.subject
                && verify_committed_timeline_event_v1(
                    event,
                    registry,
                    Some(keys.timeline_signing_anchor),
                ) == TimelineEventVerificationV1::Verified
        })
}

/// Every failure is the one payload-free `Integrity` outcome ADR-121 allows:
/// a typed derivation, context, authentication or grammar cause never reaches
/// the callback.
fn open_subject_field(
    unlocked: &UnlockedEpoch,
    data: &SubjectDataV1,
    envelope: &TimelineEventEnvelopeV1,
    field_tag: &str,
) -> Result<Zeroizing<Vec<u8>>, SubjectFieldReadError> {
    unlocked
        .wrap
        .derive_subkey(&unlocked.root, SubjectKeyUseV1::Data)
        .ok()
        .and_then(|subkey| {
            data.ciphertext()
                .decrypt(&subkey, envelope.input(), &data.public_header(), field_tag)
                .ok()
        })
        .filter(|plaintext| validate_preference_weights(plaintext).is_ok())
        .ok_or(SubjectFieldReadError::Integrity)
}

fn locked_outcome(
    registry: Option<&KeyRegistryStateV1>,
    identity: KeyIdentityV1,
) -> SubjectFieldReadResultV1 {
    let destroyed = registry.and_then(|registry| registry.tombstone(identity));
    if destroyed.is_some() {
        Ok(FieldStateV1::RedactedDestroyed)
    } else {
        Err(SubjectFieldReadError::KeyUnavailable)
    }
}

const fn denied_outcome(denial: KeyRegistryErrorV1) -> SubjectFieldReadResultV1 {
    match denial {
        KeyRegistryErrorV1::Destroyed => Ok(FieldStateV1::RedactedDestroyed),
        KeyRegistryErrorV1::DestructionPending => Err(SubjectFieldReadError::KeyUnavailable),
        _ => Err(SubjectFieldReadError::Integrity),
    }
}

/// Record pending destruction, drop the keyring's root, then commit the
/// `Destroyed` tombstone with the request-bound deletion receipt.
///
/// Repeating the exact request is idempotent and resumes a pending request.
///
/// # Errors
/// Returns [`SubjectDataConsumerErrorV1::DestructionRefused`] when the request
/// names another owner or role, or when the registry refuses either phase. A
/// request refused before the pending state leaves the root unlocked.
pub fn destroy_subject_key<S: EventStore + ?Sized>(
    store: &mut S,
    keys: &mut SubjectKeyringV1,
    request: KeyDestructionRequestV1,
) -> Result<KeyDestructionOutcomeV1, SubjectDataConsumerErrorV1> {
    if request.identity != keys.key_identity(request.identity.epoch) {
        return Err(SubjectDataConsumerErrorV1::DestructionRefused);
    }
    store
        .begin_key_registry_destruction(request)
        .and_then(|_| {
            keys.lock(request.identity.epoch);
            store.complete_key_registry_destruction(request, deletion_receipt(&request))
        })
        .map(|(outcome, _)| outcome)
        .map_err(|_| SubjectDataConsumerErrorV1::DestructionRefused)
}
