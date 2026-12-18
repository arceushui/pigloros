use ed25519_dalek::VerifyingKey;
use pos_core::{
    ForkAttributionAuthorityEnvelopeV1, ForkAttributionIssuerPolicyV1, ForkAttributionIssuerV1,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ForkAttributionAuthoritySignatureErrorV1 {
    #[error("Fork attribution issuer key is invalid")]
    InvalidIssuerKey,
    #[error("Fork attribution envelope signature is invalid")]
    InvalidSignature,
}

/// # Errors
/// Returns [`ForkAttributionAuthoritySignatureErrorV1::InvalidIssuerKey`] for
/// bytes that are not a point encoding or that encode a small-order point.
pub fn verify_fork_attribution_issuer_key_v1(
    issuer: &ForkAttributionIssuerV1,
) -> Result<(), ForkAttributionAuthoritySignatureErrorV1> {
    issuer_key(issuer).map(|_| ())
}

/// # Errors
/// Returns [`ForkAttributionAuthoritySignatureErrorV1::InvalidIssuerKey`] for
/// the first invalid entry key.
pub fn verify_fork_attribution_issuer_policy_keys_v1(
    policy: &ForkAttributionIssuerPolicyV1,
) -> Result<(), ForkAttributionAuthoritySignatureErrorV1> {
    policy
        .input()
        .entries
        .iter()
        .try_for_each(|entry| verify_fork_attribution_issuer_key_v1(&entry.issuer))
}

/// # Errors
/// Returns [`ForkAttributionAuthoritySignatureErrorV1::InvalidIssuerKey`] for
/// invalid or weak key material, and
/// [`ForkAttributionAuthoritySignatureErrorV1::InvalidSignature`] for any
/// signature that does not verify.
pub fn verify_fork_attribution_authority_envelope_signature_v1(
    envelope: &ForkAttributionAuthorityEnvelopeV1,
) -> Result<(), ForkAttributionAuthoritySignatureErrorV1> {
    let unsigned = envelope.unsigned();
    issuer_key(&unsigned.input().issuer).and_then(|key| {
        key.verify_strict(
            &unsigned.signature_message(),
            &ed25519_dalek::Signature::from_bytes(envelope.signature().as_bytes()),
        )
        .map_err(|_| ForkAttributionAuthoritySignatureErrorV1::InvalidSignature)
    })
}

fn issuer_key(
    issuer: &ForkAttributionIssuerV1,
) -> Result<VerifyingKey, ForkAttributionAuthoritySignatureErrorV1> {
    VerifyingKey::from_bytes(issuer.public_key().as_bytes())
        .ok()
        .filter(|key| !key.is_weak())
        .ok_or(ForkAttributionAuthoritySignatureErrorV1::InvalidIssuerKey)
}
