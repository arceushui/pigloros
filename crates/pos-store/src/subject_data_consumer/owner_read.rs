#![cfg(all(
    feature = "sqlite",
    target_os = "linux",
    any(test, feature = "test-support")
))]
//! The shared owner field-read delivery over a [`SubjectKeyringV1`].

use pos_core::{
    CanonicalBytes, EntityId, Event, FieldStateV1, KeyIdentityV1, KeyRegistryErrorV1,
    KeyRegistryHistoricalDecryptionPortV1, KeyRegistryStateV1, TimelineEventEnvelopeV1,
    TimelineEventVerificationV1,
};
use pos_crypto::key_roles::verify_committed_timeline_event_v1;
use pos_crypto::preference_weights::validate_preference_weights;
use pos_crypto::subject_data::SubjectDataV1;
use pos_crypto::subject_field_read::{
    SubjectFieldReadCallbackErrorV1, SubjectFieldReadError, SubjectFieldReadResultV1,
};
use pos_crypto::subject_key::SubjectKeyUseV1;
use zeroize::Zeroizing;

use super::{SubjectKeyringV1, UnlockedEpoch};

impl SubjectKeyringV1 {
    /// Whether this keyring is the one that may read `subject`.
    pub(crate) fn reads_subject(&self, subject: EntityId) -> bool {
        self.subject == subject
    }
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
                    Some(keys.timeline_signing_anchor()),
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
