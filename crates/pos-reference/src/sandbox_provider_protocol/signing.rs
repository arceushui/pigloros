//! The sealed input of the runtime-attestation signer (ADR-069 R9 §5).
//!
//! A [`SelfDigested`] record exists only after a complete record of a
//! runtime-signed kind was validated, canonically encoded and self-digested
//! under `PiglorOS.<M>.v1\0` by this crate's encoder. The signer derives its
//! message, `PiglorOS.<M>.Signature.v1\0 || self_digest`, from that record
//! alone: it accepts no bytes, digest or kind from a caller, so it is not a
//! signing oracle.
//!
//! [`RuntimeSigned`] is sealed. Its kinds are a subset of the R9 §5 set, and
//! a kind joins only when its encoder does: AGR1, RLS1, SDY1, SCA1, SCY1, SRY1,
//! SPE1, RCA1, SAU1, SPR1 and SPY1 now. RQE1, KOE1, TME1 and RDY1 never do.

use ed25519_dalek::{Signature, VerifyingKey};

use super::codec::signature_message;
use super::{
    AdmissionGrantFields, ExecutionReleaseFields, RevocationAcknowledgementFields,
    SandboxAuditRecordFields, SandboxDescribeResponseFields, SandboxProviderErrorFields,
    SandboxProviderProtocolError, SandboxProviderReceiptFields, SandboxProviderResultFields,
};

mod runtime_signed_sealed {
    /// Only this crate names the record kinds the runtime key signs.
    pub trait Sealed {}
}

/// A record kind that the runtime-attestation key signs.
pub trait RuntimeSigned: runtime_signed_sealed::Sealed {
    /// The record magic, `M` of the R9 §5 domains.
    const MAGIC: &'static str;
    /// The validated unsigned fields of a record of this kind.
    type Body: Clone + std::fmt::Debug + Eq;

    /// The runtime-attestation key ID the record names.
    fn key_id(body: &Self::Body) -> &str;
}

/// AGR1, the admission grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Agr1 {}

impl runtime_signed_sealed::Sealed for Agr1 {}

impl RuntimeSigned for Agr1 {
    const MAGIC: &'static str = "AGR1";
    type Body = AdmissionGrantFields;

    fn key_id(body: &Self::Body) -> &str {
        &body.runtime_attestation_key_id
    }
}

/// RLS1, `ReleaseV1`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rls1 {}

impl runtime_signed_sealed::Sealed for Rls1 {}

impl RuntimeSigned for Rls1 {
    const MAGIC: &'static str = "RLS1";
    type Body = ExecutionReleaseFields;

    fn key_id(body: &Self::Body) -> &str {
        &body.runtime_attestation_key_id
    }
}

/// SAU1, one lifecycle audit event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sau1 {}

impl runtime_signed_sealed::Sealed for Sau1 {}

impl RuntimeSigned for Sau1 {
    const MAGIC: &'static str = "SAU1";
    type Body = SandboxAuditRecordFields;

    fn key_id(body: &Self::Body) -> &str {
        &body.runtime_attestation_key_id
    }
}

/// SDY1, the signed `describe` response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sdy1 {}

impl runtime_signed_sealed::Sealed for Sdy1 {}

impl RuntimeSigned for Sdy1 {
    const MAGIC: &'static str = "SDY1";
    type Body = SandboxDescribeResponseFields;

    fn key_id(body: &Self::Body) -> &str {
        &body.runtime_attestation_key_id
    }
}

/// SCY1, the signed `cancel` response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scy1 {}

impl runtime_signed_sealed::Sealed for Scy1 {}

impl RuntimeSigned for Scy1 {
    const MAGIC: &'static str = "SCY1";
    type Body = super::SandboxCancelResponseFields;

    fn key_id(body: &Self::Body) -> &str {
        &body.runtime_attestation_key_id
    }
}

/// SCA1, the signed record that a cancellation was recorded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sca1 {}

impl runtime_signed_sealed::Sealed for Sca1 {}

impl RuntimeSigned for Sca1 {
    const MAGIC: &'static str = "SCA1";
    type Body = super::SandboxCancelRecordedFields;

    fn key_id(body: &Self::Body) -> &str {
        &body.runtime_attestation_key_id
    }
}

/// SRY1, the signed successful `reconcile` response (ADR-069 R15).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sry1 {}

impl runtime_signed_sealed::Sealed for Sry1 {}

impl RuntimeSigned for Sry1 {
    const MAGIC: &'static str = "SRY1";
    type Body = super::SandboxReconcileResponseFields;

    fn key_id(body: &Self::Body) -> &str {
        &body.runtime_attestation_key_id
    }
}

/// SPR1, the attempt receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Spr1 {}

impl runtime_signed_sealed::Sealed for Spr1 {}

impl RuntimeSigned for Spr1 {
    const MAGIC: &'static str = "SPR1";
    type Body = SandboxProviderReceiptFields;

    fn key_id(body: &Self::Body) -> &str {
        &body.runtime_attestation_key_id
    }
}

/// SPY1, the terminal execute result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Spy1 {}

impl runtime_signed_sealed::Sealed for Spy1 {}

impl RuntimeSigned for Spy1 {
    const MAGIC: &'static str = "SPY1";
    type Body = SandboxProviderResultFields;

    fn key_id(body: &Self::Body) -> &str {
        &body.runtime_attestation_key_id
    }
}

/// SPE1, the signed provider error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Spe1 {}

impl runtime_signed_sealed::Sealed for Spe1 {}

impl RuntimeSigned for Spe1 {
    const MAGIC: &'static str = "SPE1";
    type Body = SandboxProviderErrorFields;

    fn key_id(body: &Self::Body) -> &str {
        &body.runtime_attestation_key_id
    }
}

/// RCA1, the signed revocation acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rca1 {}

impl runtime_signed_sealed::Sealed for Rca1 {}

impl RuntimeSigned for Rca1 {
    const MAGIC: &'static str = "RCA1";
    type Body = RevocationAcknowledgementFields;

    fn key_id(body: &Self::Body) -> &str {
        &body.runtime_attestation_key_id
    }
}

/// One complete, validated record of kind `M` and its self-digest.
///
/// Only this crate's record encoders construct one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelfDigested<M: RuntimeSigned> {
    body: M::Body,
    digest: [u8; 32],
}

impl<M: RuntimeSigned> SelfDigested<M> {
    pub(super) const fn sealed(body: M::Body, digest: [u8; 32]) -> Self {
        Self { body, digest }
    }

    /// The validated unsigned fields.
    #[must_use]
    pub const fn body(&self) -> &M::Body {
        &self.body
    }

    /// The self-digest under `PiglorOS.<M>.v1\0`.
    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// The exact Ed25519 message: `PiglorOS.<M>.Signature.v1\0 || digest`.
    #[must_use]
    pub fn signature_message(&self) -> Vec<u8> {
        signature_message(M::MAGIC, &self.digest)
    }

    /// The runtime-attestation key ID the record names.
    #[must_use]
    pub fn key_id(&self) -> &str {
        M::key_id(&self.body)
    }

    /// Verify `signature` over this record's message under `key`, strictly:
    /// the only way to a [`Verified`] record.
    ///
    /// # Errors
    /// `SignatureInvalid` when it does not verify.
    pub fn verify(
        self,
        signature: [u8; 64],
        key: &VerifyingKey,
    ) -> Result<Verified<M>, SandboxProviderProtocolError> {
        key.verify_strict(
            &self.signature_message(),
            &Signature::from_bytes(&signature),
        )
        .map(|()| Verified {
            record: self,
            signature,
            key: *key,
        })
        .map_err(|_| SandboxProviderProtocolError::SignatureInvalid)
    }
}

/// A record with a signature and the public key it verified under.
///
/// Only [`SelfDigested::verify`] constructs one, so no signed record can be
/// assembled from an unverified signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Verified<M: RuntimeSigned> {
    record: SelfDigested<M>,
    signature: [u8; 64],
    key: VerifyingKey,
}

impl<M: RuntimeSigned> Verified<M> {
    /// The verified record.
    #[must_use]
    pub const fn record(&self) -> &SelfDigested<M> {
        &self.record
    }

    /// The verified signature.
    #[must_use]
    pub const fn signature(&self) -> [u8; 64] {
        self.signature
    }

    /// The public key the signature verified under.
    #[must_use]
    pub const fn key(&self) -> &VerifyingKey {
        &self.key
    }

    pub(super) fn into_parts(self) -> (M::Body, [u8; 32], [u8; 64]) {
        (self.record.body, self.record.digest, self.signature)
    }
}
