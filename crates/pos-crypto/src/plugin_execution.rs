use pos_plugin_release::VerifiedReleaseBundleV1;

use crate::plugin_manifest::{self, PluginManifestErrorV1};
use crate::plugin_trust::ValidatedPluginManifestProjectionV1;

pub const COMMUNITY_PLUGIN_WORLD_V1: &str = "pigloros:plugin/community-plugin@0.1.0";
pub const WASM_PAGE_BYTES_V1: u64 = 65_536;

#[must_use]
pub fn is_valid_id_v1(value: &str) -> bool {
    plugin_manifest::valid_id_text(value)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginAbiRequirementV1 {
    pub major: u16,
    pub min_minor: u16,
    pub max_minor: u16,
    pub required_features: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginCapabilityDescriptorV1 {
    pub capability_id: String,
    pub operation: String,
    pub resource_pattern: String,
    pub purpose: String,
    pub audience: String,
    pub required: bool,
    pub max_calls: u64,
    pub max_request_bytes: u64,
    pub max_response_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeterministicBudgetV1 {
    pub memory_bytes: u64,
    pub fuel: u64,
    pub host_calls: u64,
    pub event_count: u64,
    pub event_bytes: u64,
    pub state_bytes: u64,
    pub log_calls: u64,
    pub log_bytes: u64,
}

impl DeterministicBudgetV1 {
    pub const MINIMA: Self = Self {
        memory_bytes: WASM_PAGE_BYTES_V1,
        fuel: 1,
        host_calls: 0,
        event_count: 0,
        event_bytes: 0,
        state_bytes: 0,
        log_calls: 0,
        log_bytes: 0,
    };

    pub const MAXIMA: Self = Self {
        memory_bytes: 4_294_967_296,
        fuel: u64::MAX,
        // `host_calls` and `event_bytes` share their origin with the PMF1
        // codec's capability `max_calls` and byte bounds, which derive from
        // them.
        host_calls: 1_000_000,
        event_count: 1_024,
        event_bytes: 16_777_216,
        state_bytes: 1_048_576,
        log_calls: 64,
        log_bytes: 16_384,
    };
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginExecutionProjectionV1 {
    pub(crate) pmf1_digest: [u8; 32],
    pub(crate) release_digest: [u8; 32],
    pub(crate) plugin_id: String,
    pub(crate) abi: PluginAbiRequirementV1,
    pub(crate) capabilities: Vec<PluginCapabilityDescriptorV1>,
    pub(crate) budget: DeterministicBudgetV1,
}

impl PluginExecutionProjectionV1 {
    /// # Errors
    /// Returns the first PMF1 V1 decode, closure, inner-digest, or
    /// manifest/release-digest failure, and no projection.
    pub fn from_verified_bundle(
        bundle: &VerifiedReleaseBundleV1,
    ) -> Result<Self, PluginManifestErrorV1> {
        plugin_manifest::project_execution(bundle)
    }

    #[must_use]
    pub fn is_bound_to(&self, manifest: &ValidatedPluginManifestProjectionV1) -> bool {
        self.pmf1_digest == manifest.pmf1_digest && self.release_digest == manifest.release_digest
    }

    #[must_use]
    pub const fn pmf1_digest(&self) -> [u8; 32] {
        self.pmf1_digest
    }

    #[must_use]
    pub const fn release_digest(&self) -> [u8; 32] {
        self.release_digest
    }

    #[must_use]
    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
    }

    #[must_use]
    pub const fn abi(&self) -> &PluginAbiRequirementV1 {
        &self.abi
    }

    #[must_use]
    pub fn capabilities(&self) -> &[PluginCapabilityDescriptorV1] {
        &self.capabilities
    }

    #[must_use]
    pub const fn budget(&self) -> DeterministicBudgetV1 {
        self.budget
    }
}

#[cfg(feature = "test-support")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginExecutionProjectionFixtureV1 {
    pub pmf1_digest: [u8; 32],
    pub release_digest: [u8; 32],
    pub plugin_id: String,
    pub abi: PluginAbiRequirementV1,
    pub capabilities: Vec<PluginCapabilityDescriptorV1>,
    pub budget: DeterministicBudgetV1,
}

#[cfg(feature = "test-support")]
impl From<PluginExecutionProjectionFixtureV1> for PluginExecutionProjectionV1 {
    fn from(fixture: PluginExecutionProjectionFixtureV1) -> Self {
        Self {
            pmf1_digest: fixture.pmf1_digest,
            release_digest: fixture.release_digest,
            plugin_id: fixture.plugin_id,
            abi: fixture.abi,
            capabilities: fixture.capabilities,
            budget: fixture.budget,
        }
    }
}
