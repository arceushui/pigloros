use ed25519_dalek::VerifyingKey;
use pos_core::{
    CanonicalBytes, CoreError, ForkAdmissionRecordV1, ForkAttributionCodecErrorV1,
    ForkReproManifestV1, KeyIdentityV1, KeyRegistryErrorV1, KeyRegistrySigningPortV1, KeyRoleV1,
    PublicKey, Signature, SignedForkReproManifestV1,
};

use crate::{
    key_roles::{sign_for_registered_role, verify_for_role, SigningKeyMaterial},
    signing::verifying_key_from_public_key,
};

#[derive(Debug, thiserror::Error)]
pub enum ForkAttributionSigningErrorV1 {
    #[error(transparent)]
    Codec(#[from] ForkAttributionCodecErrorV1),
    #[error(transparent)]
    Registry(#[from] KeyRegistryErrorV1),
}

/// # Errors
///
/// Returns the precise codec error for invalid construction input, or the
/// closed registry error from the signing operation.
pub fn sign_local_fork_manifest_from_admission_signature_only<R: KeyRegistrySigningPortV1>(
    registry: &mut R,
    signing_key: &SigningKeyMaterial,
    admission: &ForkAdmissionRecordV1,
    epoch: u64,
    manifest: ForkReproManifestV1,
) -> Result<SignedForkReproManifestV1, ForkAttributionSigningErrorV1> {
    let identity = KeyIdentityV1::from_parts(
        admission.input().creator,
        KeyRoleV1::SubjectAttributionSigning,
        epoch,
    );
    sign_local_fork_manifest_for_identity_signature_only(
        registry,
        signing_key,
        identity,
        admission,
        manifest,
    )
}

/// # Errors
///
/// Returns [`ForkAttributionCodecErrorV1::FieldOutOfBounds`] for a zero epoch
/// or a role other than `SubjectAttributionSigning`,
/// [`ForkAttributionCodecErrorV1::FieldMismatch`] for a creator or manifest
/// that disagrees with `FAR1`, or the closed registry error from signing.
pub fn sign_local_fork_manifest_for_identity_signature_only<R: KeyRegistrySigningPortV1>(
    registry: &mut R,
    signing_key: &SigningKeyMaterial,
    identity: KeyIdentityV1,
    admission: &ForkAdmissionRecordV1,
    manifest: ForkReproManifestV1,
) -> Result<SignedForkReproManifestV1, ForkAttributionSigningErrorV1> {
    let placeholder = Signature::from_bytes([0; 64]);
    let unsigned =
        SignedForkReproManifestV1::new(identity, manifest, placeholder).and_then(|record| {
            record
                .validate_against_admission(admission)
                .map(|()| record)
        })?;
    let payload = CanonicalBytes::from_vec(unsigned.manifest_bytes());
    let signature = sign_for_registered_role(registry, signing_key, identity, &payload)?;
    Ok(unsigned.with_signature(signature))
}

/// # Errors
///
/// Returns [`CoreError::SignatureVerificationFailed`] for invalid public key,
/// identity, inner bytes, or signature.
pub fn verify_local_fork_manifest_signature_only(
    manifest: &SignedForkReproManifestV1,
    public_key: PublicKey,
) -> Result<(), CoreError> {
    let verifying_key: VerifyingKey = verifying_key_from_public_key(&public_key)
        .map_err(|_| CoreError::SignatureVerificationFailed)?;
    let payload = CanonicalBytes::from_vec(manifest.manifest_bytes());
    verify_for_role(
        &verifying_key,
        manifest.identity(),
        &payload,
        &manifest.signature(),
    )
}
