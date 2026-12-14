use pos_conformance::PluginTrustPolicyAnchorV1;
use pos_core::trusted_clock::PluginTrustWallSourceV1;
use pos_crypto::plugin_execution::PluginExecutionProjectionV1;
use pos_crypto::plugin_manifest::{
    verify_plugin_release_signature_v1, PluginManifestErrorV1, PluginReleaseSignatureErrorV1,
    VerifiedPluginReleaseSignatureV1,
};
use pos_crypto::plugin_trust::{
    PluginTrustErrorV1, ResolvedPluginTrustAuthorizationV1, ValidatedPluginManifestProjectionV1,
    VerifiedPluginTrustEvidenceV1,
};
use pos_plugin_content::{
    validate_plugin_bundle_content_v1, PluginBundleContentErrorV1, ValidatedPluginBundleContentV1,
};
use pos_plugin_release::{
    BundleAddressV1, ContentValidationV1, ReleaseSourceErrorV1, ReleaseSourceV1,
    VerifiedReleaseBundleV1,
};
use pos_store::plugin_trust_registry::{
    ActivationEventInputV1, AdmittedPluginReleaseReceiptV1, PluginTrustPolicyRegistryErrorV1,
    PluginTrustPolicyRegistryV1, TrustEvaluationPointV1, TrustedUtcSecondV1,
};
use thiserror::Error;

#[path = "rollback.rs"]
mod rollback;

pub use rollback::{
    rollback_plugin_release_v1, PluginReleaseRollbackErrorV1, PluginRollbackRequestV1,
    RolledBackPluginReleaseV1,
};

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum PluginReleaseInstallErrorV1 {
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
pub struct PluginInstallRequestV1<'a> {
    pub anchor: &'a PluginTrustPolicyAnchorV1,
    pub tps1_bytes: &'a [u8],
    pub evidence: &'a VerifiedPluginTrustEvidenceV1,
    pub activation: ActivationEventInputV1,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstalledPluginReleaseV1 {
    admission: AdmittedPluginReleaseReceiptV1,
    execution: PluginExecutionProjectionV1,
    signature: VerifiedPluginReleaseSignatureV1,
}

impl InstalledPluginReleaseV1 {
    #[must_use]
    pub const fn admission(&self) -> &AdmittedPluginReleaseReceiptV1 {
        &self.admission
    }

    #[must_use]
    pub const fn execution(&self) -> &PluginExecutionProjectionV1 {
        &self.execution
    }

    #[must_use]
    pub const fn release_signature(&self) -> VerifiedPluginReleaseSignatureV1 {
        self.signature
    }

    #[must_use]
    pub const fn content_validation(&self) -> ContentValidationV1 {
        ContentValidationV1::BasicPackageV1
    }
}

/// # Errors
/// Returns `Source` when the closure cannot be read, `Manifest` when its PMF1
/// is not a canonical V1 manifest, `Authorization` when the evidence does not
/// authorize the release, `Signature` when field 26 does not verify under the
/// authorized key, `Content` when a required content check fails, and
/// `Registry` for a trusted-time failure or the registry's own typed refusal.
pub fn install_plugin_release_v1(
    source: &impl ReleaseSourceV1,
    address: &BundleAddressV1,
    registry: &mut (impl PluginTrustPolicyRegistryV1 + ?Sized),
    wall: &mut impl PluginTrustWallSourceV1,
    request: PluginInstallRequestV1<'_>,
) -> Result<InstalledPluginReleaseV1, PluginReleaseInstallErrorV1> {
    let verified =
        verify_release_v1::<PluginReleaseInstallErrorV1>(source, address, request.evidence, wall)?;
    let admission = registry.admit(
        request.anchor,
        request.tps1_bytes,
        request.evidence,
        &verified.projection,
        (&verified.signature, &verified.content),
        verified.point,
        request.activation,
    )?;
    Ok(InstalledPluginReleaseV1 {
        admission,
        execution: verified.execution,
        signature: verified.signature,
    })
}

struct VerifiedReleaseV1 {
    projection: ValidatedPluginManifestProjectionV1,
    execution: PluginExecutionProjectionV1,
    signature: VerifiedPluginReleaseSignatureV1,
    content: ValidatedPluginBundleContentV1,
    point: TrustEvaluationPointV1,
}

fn verify_release_v1<E>(
    source: &impl ReleaseSourceV1,
    address: &BundleAddressV1,
    evidence: &VerifiedPluginTrustEvidenceV1,
    wall: &mut impl PluginTrustWallSourceV1,
) -> Result<VerifiedReleaseV1, E>
where
    E: From<ReleaseSourceErrorV1>
        + From<PluginManifestErrorV1>
        + From<PluginTrustErrorV1>
        + From<PluginReleaseSignatureErrorV1>
        + From<PluginBundleContentErrorV1>
        + From<PluginTrustPolicyRegistryErrorV1>,
{
    let bundle = source.read_verified(address)?;
    let (projection, execution) = project(&bundle)?;
    let authorization = evidence.authorize_release(&projection)?;
    let (signature, content) = verify_release_artifacts::<E>(&bundle, &authorization)?;
    let trusted_utc = TrustedUtcSecondV1::from_source(wall)?;
    let (_, tick) = evidence.evaluation_coordinates();
    Ok(VerifiedReleaseV1 {
        projection,
        execution,
        signature,
        content,
        point: TrustEvaluationPointV1::new(trusted_utc, tick),
    })
}

fn verify_release_artifacts<E>(
    bundle: &VerifiedReleaseBundleV1,
    authorization: &ResolvedPluginTrustAuthorizationV1,
) -> Result<
    (
        VerifiedPluginReleaseSignatureV1,
        ValidatedPluginBundleContentV1,
    ),
    E,
>
where
    E: From<PluginReleaseSignatureErrorV1> + From<PluginBundleContentErrorV1>,
{
    let signature = verify_plugin_release_signature_v1(bundle, authorization)?;
    let content = validate_plugin_bundle_content_v1(bundle)?;
    Ok((signature, content))
}

type Projections = (
    ValidatedPluginManifestProjectionV1,
    PluginExecutionProjectionV1,
);

fn project(bundle: &VerifiedReleaseBundleV1) -> Result<Projections, PluginManifestErrorV1> {
    ValidatedPluginManifestProjectionV1::from_verified_bundle(bundle).and_then(|projection| {
        PluginExecutionProjectionV1::from_verified_bundle(bundle)
            .map(|execution| (projection, execution))
    })
}
