use pos_core::trusted_clock::PluginTrustWallSourceV1;
use pos_crypto::plugin_execution::PluginExecutionProjectionV1;
use pos_crypto::plugin_manifest::verify_plugin_release_signature_v1;
use pos_crypto::plugin_trust::{
    verify_plugin_trust_v1, ValidatedPluginManifestProjectionV1, VerifiedPluginTrustEvidenceV1,
};
use pos_plugin_content::{validate_plugin_bundle_content_v1, PluginBundleContentErrorV1};
use pos_plugin_release::{BundleAddressV1, ReleaseSourceV1, VerifiedReleaseBundleV1};
use pos_store::plugin_trust_registry::{PluginTrustPolicyRegistryV1, TrustedUtcSecondV1};

use super::error::{BundleContentReasonV1, CommunityPluginHostErrorV1};

mod mapping;
mod material;
mod pass;
mod released;

pub use mapping::{
    host_error_for_registry_v1, host_error_for_release_signature_v1,
    host_error_for_release_source_v1, host_error_for_trust_authorization_v1,
    host_error_for_trust_verification_v1,
};
pub use material::{
    CommunityPluginTrustMaterialV1, PluginTrustMaterialSourceV1, PluginTrustMaterialUnavailableV1,
};
pub use pass::CommunityPassV1;
pub use released::{CommunityPassAuthorizationV1, GatedCommunityReleaseV1, ReleaseIdentityV1};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommunityPluginExpectationV1 {
    pub plugin_id: String,
    pub release: Option<([u8; 32], [u8; 32])>,
}

const COMPONENT_MEMBER: &str = "component";

/// # Errors
/// Returns the closed host error for the first failing gate step.
pub fn gate_community_release_v1(
    registry: &(impl PluginTrustPolicyRegistryV1 + ?Sized),
    expected: &CommunityPluginExpectationV1,
    source: &(impl ReleaseSourceV1 + ?Sized),
    address: &BundleAddressV1,
    material: &(impl PluginTrustMaterialSourceV1 + ?Sized),
    pass: &CommunityPassV1,
) -> Result<(GatedCommunityReleaseV1, CommunityPassAuthorizationV1), CommunityPluginHostErrorV1> {
    if !pass.is_open() {
        return Err(mapping::TRUST_STATE_UNAVAILABLE);
    }
    let bundle = source
        .read_verified(address)
        .map_err(host_error_for_release_source_v1)?;
    let (projection, execution) = project(&bundle)?;
    require_expected(expected, &execution)?;
    let trust = material
        .material()
        .or(Err(mapping::TRUST_STATE_UNAVAILABLE))?;
    let evidence = verify_plugin_trust_v1(
        trust.root_anchor(),
        &slices(trust.roots()),
        &slices(trust.revocations()),
        pass.utc().as_i64(),
        pass.tick(),
    )
    .map_err(host_error_for_trust_verification_v1)?;
    let evaluation = registry
        .evaluate_current_release(
            trust.policy_anchor(),
            trust.tps1_bytes(),
            &evidence,
            &projection,
            pass.utc(),
            pass.tick(),
        )
        .map_err(host_error_for_registry_v1)?;
    verify_release_artifacts(&bundle, &evidence, &projection)?;
    let gated = GatedCommunityReleaseV1::new(
        execution,
        component_bytes(&bundle),
        evaluation.tps1_digest(),
        pass.utc().as_i64(),
        pass.tick(),
        pos_plugin_release::ContentValidationV1::BasicPackageV1,
    );
    let authorization = CommunityPassAuthorizationV1::issue(&gated, pass);
    Ok((gated, authorization))
}

fn verify_release_artifacts(
    bundle: &VerifiedReleaseBundleV1,
    evidence: &VerifiedPluginTrustEvidenceV1,
    projection: &ValidatedPluginManifestProjectionV1,
) -> Result<(), CommunityPluginHostErrorV1> {
    verify_signature(bundle, evidence, projection)?;
    validate_plugin_bundle_content_v1(bundle)
        .map(|_| ())
        .map_err(host_error_for_content_v1)
}

pub(super) const fn host_error_for_content_v1(
    error: PluginBundleContentErrorV1,
) -> CommunityPluginHostErrorV1 {
    let reason = match error {
        PluginBundleContentErrorV1::Manifest(_) => {
            return CommunityPluginHostErrorV1::InvalidManifest
        }
        PluginBundleContentErrorV1::BoundsExceeded { .. } => BundleContentReasonV1::BoundsExceeded,
        PluginBundleContentErrorV1::UnsupportedFormat { .. } => {
            BundleContentReasonV1::UnsupportedFormat
        }
        PluginBundleContentErrorV1::Malformed { .. } => BundleContentReasonV1::Malformed,
        PluginBundleContentErrorV1::ReferenceMismatch { .. } => {
            BundleContentReasonV1::ReferenceMismatch
        }
    };
    CommunityPluginHostErrorV1::InvalidBundleContent { reason }
}

/// # Errors
/// Returns the closed host error of the failed sample or of the first failing gate step.
pub fn gate_for_driver(
    trust: &(impl PluginTrustPolicyRegistryV1 + ?Sized),
    expectation: &CommunityPluginExpectationV1,
    source: &(impl ReleaseSourceV1 + ?Sized),
    address: &BundleAddressV1,
    material: &(impl PluginTrustMaterialSourceV1 + ?Sized),
    wall: &mut impl PluginTrustWallSourceV1,
    tick: u64,
) -> Result<GatedCommunityReleaseV1, CommunityPluginHostErrorV1> {
    TrustedUtcSecondV1::from_source(wall)
        .map_err(host_error_for_registry_v1)
        .and_then(|utc| {
            let pass = CommunityPassV1::open(utc, tick);
            gate_at(trust, expectation, source, address, material, &pass)
        })
}

fn gate_at(
    trust: &(impl PluginTrustPolicyRegistryV1 + ?Sized),
    expectation: &CommunityPluginExpectationV1,
    source: &(impl ReleaseSourceV1 + ?Sized),
    address: &BundleAddressV1,
    material: &(impl PluginTrustMaterialSourceV1 + ?Sized),
    pass: &CommunityPassV1,
) -> Result<GatedCommunityReleaseV1, CommunityPluginHostErrorV1> {
    gate_community_release_v1(trust, expectation, source, address, material, pass)
        .map(|(gated, _authorization)| gated)
}

type Projections = (
    ValidatedPluginManifestProjectionV1,
    PluginExecutionProjectionV1,
);

fn project(bundle: &VerifiedReleaseBundleV1) -> Result<Projections, CommunityPluginHostErrorV1> {
    let invalid = CommunityPluginHostErrorV1::InvalidManifest;
    ValidatedPluginManifestProjectionV1::from_verified_bundle(bundle)
        .and_then(|projection| {
            PluginExecutionProjectionV1::from_verified_bundle(bundle)
                .map(|execution| (projection, execution))
        })
        .or(Err(invalid))
        .and_then(|(projection, execution)| {
            execution
                .is_bound_to(&projection)
                .then_some((projection, execution))
                .ok_or(invalid)
        })
}

fn require_expected(
    expected: &CommunityPluginExpectationV1,
    execution: &PluginExecutionProjectionV1,
) -> Result<(), CommunityPluginHostErrorV1> {
    let release_matches = expected.release.is_none_or(|(pmf1, release)| {
        execution.pmf1_digest() == pmf1 && execution.release_digest() == release
    });
    let matches = execution.plugin_id() == expected.plugin_id && release_matches;
    matches.then_some(()).ok_or(mapping::NOT_ACTIVE)
}

pub(in crate::community_plugin_host) fn slices(records: &[Vec<u8>]) -> Vec<&[u8]> {
    records.iter().map(Vec::as_slice).collect()
}

fn verify_signature(
    bundle: &VerifiedReleaseBundleV1,
    evidence: &VerifiedPluginTrustEvidenceV1,
    projection: &ValidatedPluginManifestProjectionV1,
) -> Result<(), CommunityPluginHostErrorV1> {
    evidence
        .authorize_release(projection)
        .map_err(host_error_for_trust_authorization_v1)
        .and_then(|authorization| {
            verify_plugin_release_signature_v1(bundle, &authorization)
                .map(|_| ())
                .map_err(host_error_for_release_signature_v1)
        })
}

fn component_bytes(bundle: &VerifiedReleaseBundleV1) -> Vec<u8> {
    bundle
        .members()
        .iter()
        .zip(bundle.member_bytes())
        .find(|(member, _)| member.member() == COMPONENT_MEMBER)
        .map(|(_, bytes)| bytes.to_vec())
        .unwrap_or_default()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
