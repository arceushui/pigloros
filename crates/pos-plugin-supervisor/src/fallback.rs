use std::collections::BTreeMap;

use pos_core::store::EventStore;
use pos_core::{
    FallbackSkipReasonV1, FallbackSkippedCandidateV1, FallbackTriggerCodeV1, Hash,
    ImplementationKeyV1, PluginId,
};
use pos_plugin_release::{BundleAddressV1, ReleaseSourceV1};
use pos_runtime::community_plugin_host::{
    CommunityPluginExecutionProfileV1, CommunityPluginHostAbiV1, CommunityPluginHostV1,
    PluginTrustMaterialSourceV1,
};
use pos_runtime::{
    FallbackCandidateFactsV1, FallbackHostFactsV1, FallbackTriggerCauseV1, PluginRegistry,
    RequiredPluginCompositionV1,
};
use pos_store::composition_fallback_registry::{
    CompositionFallbackRegistryErrorV1, CompositionFallbackRegistryV1, CompositionFallbackTargetV1,
    FallbackLedgerRowV1,
};

use crate::adapter::CommunityDriverSettingsV1;
use crate::member::CommunityMemberV1;

mod boundary;
mod candidate;
mod closure;
mod derive;
mod restart;
mod trigger;

pub use closure::{
    fallback_tenures_v1, FallbackClosureErrorV1, FallbackTenureEvidenceV1, FallbackTenureV1,
    FallbackTenuresV1,
};
pub use derive::{
    effective_composition_v1, FallbackEffectiveCompositionV1, FallbackEffectiveEntryV1,
};
pub use restart::{compose_restart_v1, FallbackRestartSlotV1, FallbackRestartV1};
pub use trigger::fallback_trigger_cause_v1;

type Host = CommunityPluginHostV1<CommunityMemberV1>;
type Context<'c, 'a, S, T, W> = &'c mut FallbackBoundaryContextV1<'a, S, T, W>;

pub const COMPOSITION_FALLBACK_ACTIVATE_GRANT_V1: &str = "composition.fallback.activate";

pub trait FallbackBoundaryStoreV1: EventStore + CompositionFallbackRegistryV1 {}

impl<T: EventStore + CompositionFallbackRegistryV1 + ?Sized> FallbackBoundaryStoreV1 for T {}

pub struct FallbackCandidateInputV1 {
    pub plugin: Box<dyn pos_core::Plugin>,
    pub source: Box<dyn ReleaseSourceV1>,
    pub address: BundleAddressV1,
    pub material: Box<dyn PluginTrustMaterialSourceV1>,
    pub settings: CommunityDriverSettingsV1,
    pub host_abi: CommunityPluginHostAbiV1,
    pub profile: CommunityPluginExecutionProfileV1,
    pub host: FallbackHostFactsV1,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FallbackReferenceV1 {
    pub composition: RequiredPluginCompositionV1,
    pub primary: FallbackCandidateFactsV1,
}

pub trait FallbackReleaseSupplyV1 {
    fn candidate(
        &mut self,
        entry_key: &str,
        key: &ImplementationKeyV1,
    ) -> Option<FallbackCandidateInputV1>;

    fn reference(&self, entry_key: &str) -> Option<FallbackReferenceV1>;
}

pub struct FallbackBoundaryContextV1<'a, S: ?Sized, T: ?Sized, W> {
    pub registry: &'a mut PluginRegistry,
    pub store: &'a mut S,
    pub trust: &'a T,
    pub wall: &'a mut W,
    pub supply: &'a mut dyn FallbackReleaseSupplyV1,
    pub tick: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FallbackBoundaryErrorV1 {
    #[error("the composition boundary has faulted; the host must restart")]
    Faulted,
    #[error("composition boundary invariant fault: {0}")]
    InvariantFault(&'static str),
    #[error("composition fallback registry refused: {0}")]
    Registry(CompositionFallbackRegistryErrorV1),
    #[error("the principal does not hold composition.fallback.activate")]
    NotGranted,
    #[error("the entry is not in the current fallback policy")]
    UnknownEntry,
    #[error("the owner activation target is not another listed implementation")]
    InvalidTarget,
    #[error("no current eligible observation for the entry")]
    NoObservation,
    #[error("the observed trigger code is not declared for the entry")]
    TriggerNotDeclared,
    #[error("a restart slot cannot be composed: {0:?}")]
    SlotUnavailable(FallbackSkipReasonV1),
    #[error("the Event store could not be read")]
    StoreUnavailable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FallbackEntryOutcomeV1 {
    Activated {
        entry_key: String,
        to: Box<ImplementationKeyV1>,
        skipped: Vec<FallbackSkippedCandidateV1>,
        row: Box<FallbackLedgerRowV1>,
    },
    AwaitingOwner {
        entry_key: String,
        code: FallbackTriggerCodeV1,
    },
    Exhausted {
        entry_key: String,
        skipped: Vec<FallbackSkippedCandidateV1>,
    },
    NotCommitted {
        entry_key: String,
        error: CompositionFallbackRegistryErrorV1,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ObservationV1 {
    effective: Hash,
    cause: FallbackTriggerCauseV1,
    code: FallbackTriggerCodeV1,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompositionBoundaryV1 {
    scope: String,
    target: CompositionFallbackTargetV1,
    bindings: BTreeMap<String, PluginId>,
    observations: BTreeMap<String, ObservationV1>,
    faulted: bool,
}

impl CompositionBoundaryV1 {
    #[must_use]
    pub const fn new(
        scope: String,
        target: CompositionFallbackTargetV1,
        bindings: BTreeMap<String, PluginId>,
    ) -> Self {
        Self {
            scope,
            target,
            bindings,
            observations: BTreeMap::new(),
            faulted: false,
        }
    }

    #[must_use]
    pub fn binding(&self, entry_key: &str) -> Option<PluginId> {
        self.bindings.get(entry_key).copied()
    }

    #[must_use]
    pub fn observation(&self, entry_key: &str) -> Option<FallbackTriggerCodeV1> {
        self.observations
            .get(entry_key)
            .map(|observed| observed.code)
    }

    #[must_use]
    pub const fn is_faulted(&self) -> bool {
        self.faulted
    }

    pub fn forget_observations_v1(&mut self) {
        self.observations.clear();
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
