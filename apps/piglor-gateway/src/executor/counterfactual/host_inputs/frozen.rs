//! Availability of the Intervention value artifacts a claim carries.

use pos_conformance::counterfactual::plan::FrozenArtifactDescriptorV1;
use pos_runtime::counterfactual::coordinator::{
    CounterfactualFrozenArtifactsV1, FrozenArtifactAvailabilityV1,
};

/// Reserved schema ID of a Gateway Intervention value artifact.
///
/// The value is chosen by the Gateway; it is not assigned by any published
/// registry.
pub const INTERVENTION_VALUE_SCHEMA_ID: u32 = 0x4749_5631;

const VALUE_DOMAIN: &[u8] = b"PiglorOS.GatewayInterventionValue.v1\0";

/// The digest of one canonical Intervention value.
#[must_use]
pub fn intervention_value_digest(value: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(VALUE_DOMAIN);
    hasher.update(value);
    *hasher.finalize().as_bytes()
}

/// The Intervention value artifacts held by one admission claim.
///
/// An artifact is `Present` when its schema is the Intervention value schema
/// and its digest is that of a held value, and `Missing` otherwise. No held
/// artifact is keyed by anything but its digest, so a digest mismatch is never
/// reported.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayFrozenArtifactsV1 {
    digests: Vec<[u8; 32]>,
}

impl GatewayFrozenArtifactsV1 {
    /// Hold the canonical value bytes of every Intervention of the claim.
    #[must_use]
    pub fn from_values<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> Self {
        Self {
            digests: values.into_iter().map(intervention_value_digest).collect(),
        }
    }
}

impl CounterfactualFrozenArtifactsV1 for GatewayFrozenArtifactsV1 {
    fn availability(
        &self,
        descriptor: &FrozenArtifactDescriptorV1,
    ) -> FrozenArtifactAvailabilityV1 {
        if descriptor.schema_id == INTERVENTION_VALUE_SCHEMA_ID
            && self.digests.contains(&descriptor.artifact_digest)
        {
            FrozenArtifactAvailabilityV1::Present
        } else {
            FrozenArtifactAvailabilityV1::Missing
        }
    }
}
