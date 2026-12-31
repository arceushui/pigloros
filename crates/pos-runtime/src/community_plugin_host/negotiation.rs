use pos_crypto::plugin_execution::{
    is_valid_id_v1, DeterministicBudgetV1, PluginCapabilityDescriptorV1,
};

use super::profile::{CommunityPluginCeilingsV1, CommunityPluginModeV1, PinnedComponentRuntimeV1};

#[cfg(target_os = "linux")]
mod gated;
mod transport;

#[cfg(target_os = "linux")]
pub use gated::negotiate_community_plugin_v1;
pub use transport::{NegotiatedTransportErrorV1, NegotiatedTransportV1};

pub const COMMUNITY_PLUGIN_ABI_MAJOR_V1: u16 = 0;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CommunityPluginHostAbiErrorV1 {
    #[error("community Plugin host ABI minor range is empty")]
    EmptyMinorRange,
    #[error("community Plugin host feature {index} is not a valid ID")]
    InvalidFeature { index: usize },
    #[error("community Plugin host feature {index} is out of order")]
    UnorderedFeature { index: usize },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommunityPluginHostAbiV1 {
    min_minor: u16,
    max_minor: u16,
    features: Vec<String>,
}

impl CommunityPluginHostAbiV1 {
    #[must_use]
    pub const fn v1() -> Self {
        Self {
            min_minor: 0,
            max_minor: 0,
            features: Vec::new(),
        }
    }

    /// # Errors
    /// Returns `EmptyMinorRange` when `min_minor > max_minor`, then
    /// `InvalidFeature` for the first feature outside the PMF1 ID grammar,
    /// then `UnorderedFeature` for the first feature that is not strictly
    /// greater than the one before it.
    pub fn new(
        min_minor: u16,
        max_minor: u16,
        features: Vec<String>,
    ) -> Result<Self, CommunityPluginHostAbiErrorV1> {
        let failure = (min_minor > max_minor)
            .then_some(CommunityPluginHostAbiErrorV1::EmptyMinorRange)
            .or_else(|| feature_failure(&features));
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(Self {
            min_minor,
            max_minor,
            features,
        })
    }

    #[must_use]
    pub const fn min_minor(&self) -> u16 {
        self.min_minor
    }

    #[must_use]
    pub const fn max_minor(&self) -> u16 {
        self.max_minor
    }

    #[must_use]
    pub fn features(&self) -> &[String] {
        &self.features
    }
}

fn feature_failure(features: &[String]) -> Option<CommunityPluginHostAbiErrorV1> {
    let invalid = features
        .iter()
        .position(|feature| !is_valid_id_v1(feature))
        .map(|index| CommunityPluginHostAbiErrorV1::InvalidFeature { index });
    let unordered = features
        .iter()
        .zip(features.iter().skip(1))
        .position(|(earlier, later)| earlier >= later)
        .map(|index| CommunityPluginHostAbiErrorV1::UnorderedFeature { index: index + 1 });
    invalid.or(unordered)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectiveExecutionLimitsV1 {
    limits: DeterministicBudgetV1,
}

impl EffectiveExecutionLimitsV1 {
    #[must_use]
    pub fn clamp(budget: DeterministicBudgetV1, ceilings: CommunityPluginCeilingsV1) -> Self {
        Self {
            limits: ceilings.clamp(budget),
        }
    }

    #[must_use]
    pub const fn values(&self) -> DeterministicBudgetV1 {
        self.limits
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NegotiatedCommunityPluginV1 {
    world: &'static str,
    plugin_id: String,
    pmf1_digest: [u8; 32],
    release_digest: [u8; 32],
    abi_minor: u16,
    declared_minors: (u16, u16),
    required_features: Vec<String>,
    not_granted_capabilities: Vec<PluginCapabilityDescriptorV1>,
    mode: CommunityPluginModeV1,
    limits: EffectiveExecutionLimitsV1,
    runtime: Option<PinnedComponentRuntimeV1>,
    execution_profile_digest: Option<[u8; 32]>,
}

impl NegotiatedCommunityPluginV1 {
    #[must_use]
    pub const fn world(&self) -> &'static str {
        self.world
    }

    #[must_use]
    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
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
    pub const fn abi(&self) -> (u16, u16) {
        (COMMUNITY_PLUGIN_ABI_MAJOR_V1, self.abi_minor)
    }

    #[must_use]
    pub const fn declared_minor_range(&self) -> (u16, u16) {
        self.declared_minors
    }

    #[must_use]
    pub fn required_features(&self) -> &[String] {
        &self.required_features
    }

    #[must_use]
    pub fn not_granted_capabilities(&self) -> &[PluginCapabilityDescriptorV1] {
        &self.not_granted_capabilities
    }

    #[must_use]
    pub const fn mode(&self) -> CommunityPluginModeV1 {
        self.mode
    }

    #[must_use]
    pub const fn limits(&self) -> EffectiveExecutionLimitsV1 {
        self.limits
    }

    #[must_use]
    pub const fn runtime(&self) -> Option<&PinnedComponentRuntimeV1> {
        self.runtime.as_ref()
    }

    #[must_use]
    pub const fn execution_profile_digest(&self) -> Option<[u8; 32]> {
        self.execution_profile_digest
    }
}
