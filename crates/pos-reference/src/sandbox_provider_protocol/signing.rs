use ed25519_dalek::{Signature, VerifyingKey};

use super::codec::signature_message;
use super::{
    AdmissionGrantFields, ExecutionReleaseFields, RevocationAcknowledgementFields,
    SandboxAuditRecordFields, SandboxDescribeResponseFields, SandboxProviderErrorFields,
    SandboxProviderProtocolError, SandboxProviderReceiptFields, SandboxProviderResultFields,
};

mod runtime_signed_sealed {
    pub trait Sealed {}
}

pub trait RuntimeSigned: runtime_signed_sealed::Sealed {
    const MAGIC: &'static str;
    type Body: Clone + std::fmt::Debug + Eq;

    fn key_id(body: &Self::Body) -> &str;
}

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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelfDigested<M: RuntimeSigned> {
    body: M::Body,
    digest: [u8; 32],
}

impl<M: RuntimeSigned> SelfDigested<M> {
    pub(super) const fn sealed(body: M::Body, digest: [u8; 32]) -> Self {
        Self { body, digest }
    }

    #[must_use]
    pub const fn body(&self) -> &M::Body {
        &self.body
    }

    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }

    #[must_use]
    pub fn signature_message(&self) -> Vec<u8> {
        signature_message(M::MAGIC, &self.digest)
    }

    #[must_use]
    pub fn key_id(&self) -> &str {
        M::key_id(&self.body)
    }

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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Verified<M: RuntimeSigned> {
    record: SelfDigested<M>,
    signature: [u8; 64],
    key: VerifyingKey,
}

impl<M: RuntimeSigned> Verified<M> {
    #[must_use]
    pub const fn record(&self) -> &SelfDigested<M> {
        &self.record
    }

    #[must_use]
    pub const fn signature(&self) -> [u8; 64] {
        self.signature
    }

    #[must_use]
    pub const fn key(&self) -> &VerifyingKey {
        &self.key
    }

    pub(super) fn into_parts(self) -> (M::Body, [u8; 32], [u8; 64]) {
        (self.record.body, self.record.digest, self.signature)
    }
}
