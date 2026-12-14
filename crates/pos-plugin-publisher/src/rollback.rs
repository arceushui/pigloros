use pos_conformance::PluginTrustPolicyAnchorV1;
use pos_core::trusted_clock::PluginTrustWallSourceV1;
use pos_crypto::plugin_execution::PluginExecutionProjectionV1;
use pos_crypto::plugin_manifest::{
    PluginManifestErrorV1, PluginReleaseSignatureErrorV1, VerifiedPluginReleaseSignatureV1,
};
use pos_crypto::plugin_trust::{PluginTrustErrorV1, VerifiedPluginTrustEvidenceV1};
use pos_plugin_content::PluginBundleContentErrorV1;
use pos_plugin_release::{BundleAddressV1, ReleaseSourceErrorV1, ReleaseSourceV1};
use pos_store::plugin_trust_registry::{
    ActivationEventInputV1, PluginRollbackReceiptV1, PluginTrustPolicyRegistryErrorV1,
    PluginTrustPolicyRegistryV1,
};
use thiserror::Error;

use super::verify_release_v1;

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum PluginReleaseRollbackErrorV1 {
    #[error(transparent)]
    Source(#[from] ReleaseSourceErrorV1),
    #[error(transparent)]
    Manifest(#[from] PluginManifestErrorV1),
    #[error(transparent)]
    Authorization(#[from] PluginTrustErrorV1),
    #[error(transparent)]
    Signature(#[from] PluginReleaseSignatureErrorV1),
    #[error(transparent)]
    Content(#[from] PluginBundleContentErrorV1),
    #[error(transparent)]
    Registry(#[from] PluginTrustPolicyRegistryErrorV1),
}

#[derive(Debug)]
pub struct PluginRollbackRequestV1<'a> {
    pub anchor: &'a PluginTrustPolicyAnchorV1,
    pub tps1_bytes: &'a [u8],
    pub evidence: &'a VerifiedPluginTrustEvidenceV1,
    pub activation: ActivationEventInputV1,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RolledBackPluginReleaseV1 {
    receipt: PluginRollbackReceiptV1,
    execution: PluginExecutionProjectionV1,
    signature: VerifiedPluginReleaseSignatureV1,
}

impl RolledBackPluginReleaseV1 {
    #[must_use]
    pub const fn receipt(&self) -> &PluginRollbackReceiptV1 {
        &self.receipt
    }

    #[must_use]
    pub const fn execution(&self) -> &PluginExecutionProjectionV1 {
        &self.execution
    }

    #[must_use]
    pub const fn release_signature(&self) -> VerifiedPluginReleaseSignatureV1 {
        self.signature
    }
}

/// # Errors
/// Returns `Source` when the closure cannot be read, `Manifest` when its PMF1
/// is not a canonical V1 manifest, `Authorization` when the evidence does not
/// authorize the target, `Signature` when field 26 does not verify under the
/// authorized key, `Content` when a required content check fails, and
/// `Registry` for a trusted-time failure or the registry's own typed refusal
/// of the rollback (for example `UnknownRollbackTarget`, `NoActiveRelease`, or
/// `RollbackTargetActive`).
pub fn rollback_plugin_release_v1(
    source: &impl ReleaseSourceV1,
    address: &BundleAddressV1,
    registry: &mut (impl PluginTrustPolicyRegistryV1 + ?Sized),
    wall: &mut impl PluginTrustWallSourceV1,
    request: PluginRollbackRequestV1<'_>,
) -> Result<RolledBackPluginReleaseV1, PluginReleaseRollbackErrorV1> {
    let verified =
        verify_release_v1::<PluginReleaseRollbackErrorV1>(source, address, request.evidence, wall)?;
    let receipt = registry.rollback(
        request.anchor,
        request.tps1_bytes,
        request.evidence,
        &verified.projection,
        (&verified.signature, &verified.content),
        verified.point,
        request.activation,
    )?;
    Ok(RolledBackPluginReleaseV1 {
        receipt,
        execution: verified.execution,
        signature: verified.signature,
    })
}
