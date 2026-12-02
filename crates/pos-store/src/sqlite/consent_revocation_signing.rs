#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The Gateway signature on the `consent.revoked.v1` Event the journal append writes.
//!
//! The append runs inside the journal transaction, so the signing identity is
//! authorized against the registry the transaction reads, and the signed Event
//! is inserted in that same transaction. An identity that is absent, inactive,
//! destroyed or pending destruction refuses the append with
//! [`super::consent_revocation_types::ConsentRevocationJournalErrorV1::SigningIdentityUnavailable`]; the
//! transaction rolls back and the journal row stays `Pending`.
//!
//! Everything here stays test-support gated until owner activation.

use pos_core::{
    CanonicalBytes, CoreError, Event, EventDraft, Hash, KeyIdentityV1, KeyRegistryErrorV1,
    KeyRegistryStateV1, PublicKey, Seq, Signature, TimelineEventEnvelopeV1, TimelineId,
};

use super::consent_revocation_types::ConsentRevocationJournalErrorV1 as Refusal;
use super::{read_append_context, sqlite_load_key_registry, SqliteStore};

/// Signs one finalized revocation envelope with the Gateway's private key.
///
/// The store hands the callback the authorized registry, the immutable
/// envelope and the payload; the callback never sees the transaction.
pub type ConsentRevocationSignerV1<'a> = &'a dyn Fn(
    &mut KeyRegistryStateV1,
    &TimelineEventEnvelopeV1,
    &CanonicalBytes,
) -> Result<Signature, CoreError>;

/// The Gateway `TimelineIntegritySigning` identity that signs the revocation Event.
pub struct ConsentRevocationSigningV1<'a> {
    /// The registered identity.
    pub identity: KeyIdentityV1,
    /// The digest of the identity's private material.
    pub material_digest: Hash,
    /// The public key the registry holds for the identity.
    pub public_verification_key: PublicKey,
    /// The signing callback.
    pub sign: ConsentRevocationSignerV1<'a>,
}

/// Whether the registry refused because the Gateway's identity cannot sign at all.
const fn identity_unavailable(error: &KeyRegistryErrorV1) -> bool {
    matches!(
        error,
        KeyRegistryErrorV1::NotFound
            | KeyRegistryErrorV1::Destroyed
            | KeyRegistryErrorV1::DestructionPending
            | KeyRegistryErrorV1::InactiveKey
    )
}

/// The journal refusal for a registry refusal.
const fn registry_refusal(error: &KeyRegistryErrorV1) -> Refusal {
    if identity_unavailable(error) {
        Refusal::SigningIdentityUnavailable
    } else {
        Refusal::Indeterminate
    }
}

impl SqliteStore {
    /// Sign and insert one revocation Event inside the caller's open transaction.
    ///
    /// `owned_head` and `inherited_prefix` are the leaf's own head and the
    /// logical prefix it inherits. The registry is read in the same
    /// transaction, so a rotation or destruction that committed before it is
    /// seen. The signature is verified against the registered public key
    /// before the Event is written.
    pub(super) fn append_signed_revocation(
        &self,
        timeline: TimelineId,
        coordinates: (u64, u64),
        draft: EventDraft,
        signing: &ConsentRevocationSigningV1<'_>,
    ) -> Result<Event, Refusal> {
        let (owned_head, inherited_prefix) = coordinates;
        let context =
            read_append_context(&self.conn, timeline, CoreError::TimelineNotFound(timeline))?;
        let (mut event, envelope) = crate::prepare_timeline_signing_event(
            timeline,
            Seq::from_u64(owned_head),
            inherited_prefix,
            draft,
            signing.identity,
            self.hasher.as_ref(),
        )?;
        let mut registry =
            sqlite_load_key_registry(&self.conn)?.ok_or(Refusal::SigningIdentityUnavailable)?;
        let mut signing_registry = registry.clone();
        registry
            .with_signing_authorization(
                signing.identity,
                signing.material_digest,
                signing.public_verification_key,
                || {
                    self.sign_and_write(
                        timeline,
                        (Seq::from_u64(owned_head), context.chain_head),
                        (&mut event, &envelope),
                        (&mut signing_registry, signing),
                    )
                },
            )
            .map_err(|error| registry_refusal(&error))
            .and_then(|written| written.map_err(Refusal::from))
            .map(|()| event)
    }

    /// Sign `event`, verify the signature against the registered key and write the Event.
    fn sign_and_write(
        &self,
        timeline: TimelineId,
        (head, chain_head): (Seq, Hash),
        (event, envelope): (&mut Event, &TimelineEventEnvelopeV1),
        (registry, signing): (&mut KeyRegistryStateV1, &ConsentRevocationSigningV1<'_>),
    ) -> Result<(), CoreError> {
        let signature = (signing.sign)(registry, envelope, &event.payload)?;
        crate::verify_new_timeline_signature(
            signing.public_verification_key,
            signing.identity,
            envelope,
            &event.payload,
            &signature,
        )?;
        event.signature = Some(signature);
        event.signature_identity = Some(signing.identity);
        self.write_committed_rows(timeline, head, chain_head, std::slice::from_ref(event))
    }
}
