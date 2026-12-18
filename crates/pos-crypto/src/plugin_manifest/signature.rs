use ed25519_dalek::VerifyingKey;
use pos_core::{CanonicalBytes, KeyIdentityV1, KeyRoleV1, OwnerIdV1, Signature};
use pos_plugin_release::VerifiedReleaseBundleV1;
use thiserror::Error;

use super::{validate_bundle, Digest, PluginManifestErrorV1};
use crate::key_roles::verify_for_role;
use crate::plugin_trust::ResolvedPluginTrustAuthorizationV1;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum PluginReleaseSignatureErrorV1 {
    #[error(transparent)]
    Manifest(#[from] PluginManifestErrorV1),
    #[error("trust authorization is bound to a different PMF1")]
    AuthorizationMismatch,
    #[error("PMF1 release signature does not verify")]
    InvalidSignature,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedPluginReleaseSignatureV1 {
    pmf1_digest: Digest,
    release_digest: Digest,
    owner: OwnerIdV1,
    epoch: u64,
    public_key: [u8; 32],
}

impl VerifiedPluginReleaseSignatureV1 {
    #[must_use]
    pub const fn pmf1_digest(&self) -> Digest {
        self.pmf1_digest
    }

    #[must_use]
    pub const fn release_digest(&self) -> Digest {
        self.release_digest
    }

    #[must_use]
    pub const fn owner(&self) -> OwnerIdV1 {
        self.owner
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    #[must_use]
    pub const fn public_key(&self) -> [u8; 32] {
        self.public_key
    }
}

#[cfg(feature = "test-support")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PluginReleaseSignatureFixtureV1 {
    pub pmf1_digest: Digest,
    pub release_digest: Digest,
    pub owner: OwnerIdV1,
    pub epoch: u64,
    pub public_key: [u8; 32],
}

#[cfg(feature = "test-support")]
impl From<PluginReleaseSignatureFixtureV1> for VerifiedPluginReleaseSignatureV1 {
    fn from(fixture: PluginReleaseSignatureFixtureV1) -> Self {
        Self {
            pmf1_digest: fixture.pmf1_digest,
            release_digest: fixture.release_digest,
            owner: fixture.owner,
            epoch: fixture.epoch,
            public_key: fixture.public_key,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PluginReleaseSignatureClaimV1 {
    pmf1_digest: Digest,
    release_digest: Digest,
    owner: OwnerIdV1,
    epoch: u64,
    signature: [u8; 64],
}

impl PluginReleaseSignatureClaimV1 {
    #[must_use]
    pub const fn pmf1_digest(&self) -> Digest {
        self.pmf1_digest
    }

    #[must_use]
    pub const fn release_digest(&self) -> Digest {
        self.release_digest
    }

    #[must_use]
    pub const fn owner(&self) -> OwnerIdV1 {
        self.owner
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    #[must_use]
    pub const fn signature(&self) -> [u8; 64] {
        self.signature
    }
}

/// # Errors
/// Returns the strict decode, closure, or digest failure.
pub fn decode_plugin_release_signature_claim_v1(
    bundle: &VerifiedReleaseBundleV1,
) -> Result<PluginReleaseSignatureClaimV1, PluginManifestErrorV1> {
    let validated = validate_bundle(bundle)?;
    let signed = &validated.pmf1.signed;
    Ok(PluginReleaseSignatureClaimV1 {
        pmf1_digest: validated.pmf1_digest,
        release_digest: signed.release_digest,
        owner: signed.owner,
        epoch: signed.epoch,
        signature: signed.signature,
    })
}

/// # Errors
/// Returns the strict decode, closure, or digest failure; or
/// `AuthorizationMismatch` when the authorization was resolved for other PMF1
/// bytes; or `InvalidSignature` when the signature does not verify under the key.
pub fn verify_plugin_release_signature_v1(
    bundle: &VerifiedReleaseBundleV1,
    authorization: &ResolvedPluginTrustAuthorizationV1,
) -> Result<VerifiedPluginReleaseSignatureV1, PluginReleaseSignatureErrorV1> {
    let validated = validate_bundle(bundle)?;
    if validated.pmf1_digest != authorization.pmf1_digest() {
        return Err(PluginReleaseSignatureErrorV1::AuthorizationMismatch);
    }
    let signed = &validated.pmf1.signed;
    let public_key = authorization.resolved_public_key();
    let identity =
        KeyIdentityV1::from_parts(signed.owner, KeyRoleV1::PluginReleaseSigning, signed.epoch);
    let payload = CanonicalBytes::from_vec(signed.release_digest.to_vec());
    let signature = Signature::from_bytes(signed.signature);
    // PTR1 decoding already proved the key is a curve point; a key that still
    // fails to parse is rejected like a signature that does not verify.
    let valid = VerifyingKey::from_bytes(&public_key)
        .is_ok_and(|key| verify_for_role(&key, identity, &payload, &signature).is_ok());
    if !valid {
        return Err(PluginReleaseSignatureErrorV1::InvalidSignature);
    }
    Ok(VerifiedPluginReleaseSignatureV1 {
        pmf1_digest: validated.pmf1_digest,
        release_digest: signed.release_digest,
        owner: signed.owner,
        epoch: signed.epoch,
        public_key,
    })
}
