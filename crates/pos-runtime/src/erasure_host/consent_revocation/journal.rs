#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The Gateway's consent revocation journal through the host store.

use super::super::{ErasureCommandSenderV1, ErasureExecutionHostV1, ErasureHostErrorV1};
use pos_core::{
    CanonicalBytes, ConsentLeaseGenerationV1, CoreError, Hash, KeyIdentityV1, KeyRegistryStateV1,
    PublicKey, Signature, TimelineEventEnvelopeV1,
};
use pos_store::sqlite::consent_revocation_coordinator::PendingConsentRevocationV1;
use pos_store::sqlite::consent_revocation_signing::ConsentRevocationSigningV1;
use pos_store::sqlite::consent_revocation_types::{
    ConsentRevocationAppendV1, ConsentRevocationIntentV1,
    ConsentRevocationJournalErrorV1 as Refusal, ConsentRevocationPublishedStateV1,
    ConsentRevocationRequestV1,
};
use pos_store::sqlite::consent_revocation_writers::ConsentRevocationAppendRequestV1;
use pos_store::sqlite::SqliteStore;
use std::time::Duration;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

type SignRevocation = dyn Fn(
        &mut KeyRegistryStateV1,
        &TimelineEventEnvelopeV1,
        &CanonicalBytes,
    ) -> Result<Signature, CoreError>
    + Send
    + Sync;

/// The Gateway's `TimelineIntegritySigning` identity and its signing callback.
pub struct GatewayRevocationSignerV1 {
    identity: KeyIdentityV1,
    material_digest: Hash,
    public_verification_key: PublicKey,
    sign: Box<SignRevocation>,
}

impl GatewayRevocationSignerV1 {
    /// Build the signer of `identity`, whose registry entry holds `public_verification_key`.
    #[must_use]
    pub fn new(
        identity: KeyIdentityV1,
        material_digest: Hash,
        public_verification_key: PublicKey,
        sign: impl Fn(
                &mut KeyRegistryStateV1,
                &TimelineEventEnvelopeV1,
                &CanonicalBytes,
            ) -> Result<Signature, CoreError>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        Self {
            identity,
            material_digest,
            public_verification_key,
            sign: Box::new(sign),
        }
    }

    fn signing(&self) -> ConsentRevocationSigningV1<'_> {
        ConsentRevocationSigningV1 {
            identity: self.identity,
            material_digest: self.material_digest,
            public_verification_key: self.public_verification_key,
            sign: &*self.sign,
        }
    }
}

/// The journal writers of the host's store, bound to the current host generation.
pub struct ConsentRevocationJournalV1<'host> {
    store: &'host SqliteStore,
    signer: Option<&'host GatewayRevocationSignerV1>,
}

impl ConsentRevocationJournalV1<'_> {
    /// Record the durable intent to revoke one session.
    ///
    /// # Errors
    /// Returns the journal refusal of the write.
    pub fn begin_intent(
        &self,
        request: &ConsentRevocationRequestV1,
        generation: ConsentLeaseGenerationV1,
        published: ConsentRevocationPublishedStateV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<ConsentRevocationIntentV1, Refusal> {
        self.store
            .begin_consent_revocation_intent(request, generation, published, sleep)
    }

    /// Append the revocation Event for a journal row, signed by the installed signer.
    ///
    /// # Errors
    /// Returns the journal refusal of the write, and
    /// `SigningIdentityUnavailable` while no signer is installed.
    pub fn append(
        &self,
        request: &ConsentRevocationAppendRequestV1,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<ConsentRevocationAppendV1, Refusal> {
        self.signer
            .ok_or(Refusal::SigningIdentityUnavailable)
            .and_then(|signer| {
                self.store
                    .append_consent_revocation(request, &signer.signing(), generation, sleep)
            })
    }

    /// Re-stamp the `Pending` row to `generation` and return it.
    ///
    /// # Errors
    /// Returns the journal refusal of the write.
    pub fn restamp_pending(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<Option<PendingConsentRevocationV1>, Refusal> {
        self.store
            .restamp_pending_consent_revocation(generation, sleep)
            .map(|row| {
                row.map(
                    |(operation_id, request, requested_fence)| PendingConsentRevocationV1 {
                        operation_id,
                        request,
                        requested_fence,
                    },
                )
            })
    }

    /// Verify every `Committed` row and reject extra rows.
    ///
    /// # Errors
    /// Returns the readback refusal.
    pub fn verify(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<(), Refusal> {
        self.store
            .verify_consent_revocation_journal(generation, sleep)
    }
}

impl<'host> ErasureCommandSenderV1<'host> {
    /// The revocation journal of the host store, or `None` when the store has none.
    ///
    /// # Errors
    /// Returns a stale-generation error.
    pub fn consent_revocation_journal(
        self,
    ) -> Result<Option<ConsentRevocationJournalV1<'host>>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let host: &'host ErasureExecutionHostV1 = self.host;
        Ok(host
            .store
            .host_store_ref()
            .consent_journal_store()
            .map(|store| ConsentRevocationJournalV1 {
                store,
                signer: host.consent_revocation_signer.as_ref(),
            }))
    }
}

impl ErasureExecutionHostV1 {
    /// Install the Gateway signer the revocation append uses, for tests.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn install_consent_revocation_signer(&mut self, signer: GatewayRevocationSignerV1) {
        self.consent_revocation_signer = Some(signer);
    }
}
