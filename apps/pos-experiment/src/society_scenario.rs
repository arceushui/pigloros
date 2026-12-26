//! The three-area society scenario: its area composition and the plans of its
//! counterfactual Forks.
//!
//! It is fixture support, compiled with the `test-support` feature, on Linux
//! only. A host runs the factual Timeline and every Fork over
//! [`SocietyScenarioV1::registry`], and admits the `CFP1` plan that
//! [`SocietyPlanVariantV1::plan`] seals. The two variants are ordinary
//! counterfactual Forks whose plans differ only in the value assigned to area
//! A. The variant's name is in no plan, record or wire value.

use std::num::{NonZeroU64, NonZeroU8};
use std::sync::Arc;

use pos_conformance::counterfactual::plan::{
    CounterfactualPlanContractErrorV1, CounterfactualPlanV1, PlanExecutionProfileRefV1,
    PlanTrustPolicyRefV1,
};
use pos_conformance::counterfactual::{InterventionOperationV1, InterventionV1};
use pos_conformance::{ReplayClaimV1, UnknownEdgePolicyV1};
use pos_core::{
    factual_classification_bundle_digest, CoreError, EntityId, ErasureGate, FactualHeadV1,
    TimelineId,
};
use pos_plugin_society::{SocietyArea, SocietyAreaDriver, SocietyAreaPlugin};
use pos_runtime::counterfactual::intervention_value::intervention_value_cbor_v1;
use pos_runtime::counterfactual::request_plan::{
    intervention_value_digest_of_bytes_v1, intervention_value_digest_v1,
};
use pos_runtime::{CounterfactualInterventionValueReadPortV1, PluginRegistry, RuntimeError};

/// Scenario Room identifier that the scenario's plans bind.
pub const SOCIETY_ROOM_ID_V1: &str = "room.society";

/// Scenario Room closure digest that the scenario's plans bind.
pub const SOCIETY_ROOM_DIGEST_V1: [u8; 32] = [2; 32];

/// Plugin composition digest that the scenario's plans bind.
pub const SOCIETY_COMPOSITION_DIGEST_V1: [u8; 32] = [6; 32];

/// The three area Plugins, whose Drivers emit onto one entity.
pub struct SocietyScenarioV1 {
    entity: EntityId,
    plugins: [SocietyAreaPlugin; 3],
}

impl SocietyScenarioV1 {
    /// Create the scenario whose area Drivers emit onto `entity`.
    #[must_use]
    pub fn new(entity: EntityId) -> Self {
        Self {
            entity,
            plugins: SocietyArea::all().map(SocietyAreaPlugin::new),
        }
    }

    /// A fresh registry of the area Plugins and Drivers, in area order.
    ///
    /// # Errors
    /// Returns the registry's error when a registration is refused.
    pub fn registry(&self, gate: Arc<dyn ErasureGate>) -> Result<PluginRegistry, RuntimeError> {
        let mut registry = PluginRegistry::new().with_erasure_gate(gate);
        self.plugins
            .iter()
            .zip(SocietyArea::all())
            .try_for_each(|(plugin, area)| {
                let driver = SocietyAreaDriver::new(area, self.entity);
                registry.register_generated(plugin, None, Some(Box::new(driver)))
            })
            .and_then(|()| registry.compose_non_participant_drivers())
            .map(|()| registry)
    }
}

/// Where a Fork of the scenario is cut, and what its plan binds from the host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SocietyForkPointV1 {
    /// The factual Timeline that the Fork is cut from.
    pub parent: TimelineId,
    /// The factual head at the cut.
    pub cut: FactualHeadV1,
    /// Digest of the parent cut.
    pub parent_cut_digest: [u8; 32],
    /// Ticks the Fork recomputes after the cut.
    pub ticks: NonZeroU64,
    /// Execution profile of the run.
    pub execution_profile: PlanExecutionProfileRefV1,
    /// Trust policy of the run.
    pub trust_policy: PlanTrustPolicyRefV1,
}

/// The entity that an assignment to `area` names as its target.
const fn area_entity_id(area: SocietyArea) -> &'static str {
    match area {
        SocietyArea::A => "area-a",
        SocietyArea::B => "area-b",
        SocietyArea::C => "area-c",
    }
}

/// An assignment to the Intervention target of `area` at `effective_tick`.
#[must_use]
pub fn society_intervention_v1(
    area: SocietyArea,
    id: NonZeroU8,
    effective_tick: u64,
    value_digest: [u8; 32],
) -> InterventionV1 {
    InterventionV1 {
        intervention_id: [id.get(); 16],
        target_schema_id: area.intervention_schema_id(),
        target_entity_id: area_entity_id(area).to_owned(),
        target_field: area.intervention_field().to_owned(),
        operation: InterventionOperationV1::AssignValue,
        value_digest,
        effective_tick,
        ordinal: 0,
        principal_id: "principal:operator".to_owned(),
        capability: "intervene".to_owned(),
        consent_epoch: 3,
        consent_decision_digest: [4; 32],
        rationale: "what if".to_owned(),
        provenance_digest: [6; 32],
    }
}

/// The Tick `ticks` after the cut, when there is one.
fn tick_after_cut(cut_tick: u64, ticks: u64) -> Result<u64, CounterfactualPlanContractErrorV1> {
    cut_tick
        .checked_add(ticks)
        .ok_or(CounterfactualPlanContractErrorV1::FieldOutOfBounds)
}

/// Seal and validate the scenario's `CFP1` plan over `interventions`.
///
/// # Errors
/// Returns the plan contract error when the plan breaks a `CFP1` rule, and
/// [`CounterfactualPlanContractErrorV1::FieldOutOfBounds`] when its horizon is
/// past the last Tick.
pub fn society_plan_v1(
    point: &SocietyForkPointV1,
    interventions: Vec<InterventionV1>,
) -> Result<CounterfactualPlanV1, CounterfactualPlanContractErrorV1> {
    tick_after_cut(point.cut.tick, 1)
        .and_then(|first_tick| {
            tick_after_cut(point.cut.tick, point.ticks.get())
                .map(|horizon_tick| (first_tick, horizon_tick))
        })
        .and_then(|(first_tick, horizon_tick)| {
            let mut plan = CounterfactualPlanV1 {
                plan_id: [1; 16],
                room_id: SOCIETY_ROOM_ID_V1.to_owned(),
                room_digest: SOCIETY_ROOM_DIGEST_V1,
                parent_timeline_id: point.parent.inner().to_bytes(),
                parent_cut_seq: point.cut.last_seq.as_u64(),
                parent_cut_tick: point.cut.tick,
                parent_cut_digest: point.parent_cut_digest,
                first_tick,
                horizon_tick,
                interventions,
                exogenous_descriptors: Vec::new(),
                fixed_policy_descriptors: Vec::new(),
                classification_bundle_digest: *factual_classification_bundle_digest().as_bytes(),
                unknown_edge_policy: UnknownEdgePolicyV1::Reject,
                execution_profile: point.execution_profile.clone(),
                trust_policy: point.trust_policy.clone(),
                plugin_composition_digest: SOCIETY_COMPOSITION_DIGEST_V1,
                scheduler_digest: [7; 32],
                numeric_profile_digest: [8; 32],
                budget_digest: [9; 32],
                failure_policy_digest: [10; 32],
                replay_claim: ReplayClaimV1::Exact,
                previous_plan_digest: None,
                plan_digest: [0; 32],
            };
            plan.digest()
                .and_then(|digest| {
                    plan.plan_digest = digest;
                    plan.validate()
                })
                .map(|()| plan)
        })
}

/// Which counterfactual plan of the scenario to build.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocietyPlanVariantV1 {
    /// Area A is assigned a moderate positive value.
    Ordinary,
    /// Area A is assigned a negative value, so the areas move the other way.
    Adversarial,
}

impl SocietyPlanVariantV1 {
    /// The value the variant assigns to area A, in micro-units.
    #[must_use]
    pub const fn value_micro(self) -> i64 {
        match self {
            Self::Ordinary => 250_000,
            Self::Adversarial => -750_000,
        }
    }

    /// The variant's plan: one assignment to area A from the first Tick.
    ///
    /// # Errors
    /// Returns the errors of [`society_plan_v1`].
    pub fn plan(
        self,
        point: &SocietyForkPointV1,
    ) -> Result<CounterfactualPlanV1, CounterfactualPlanContractErrorV1> {
        let digest = intervention_value_digest_v1(self.value_micro());
        tick_after_cut(point.cut.tick, 1).and_then(|first_tick| {
            let assigned =
                society_intervention_v1(SocietyArea::A, NonZeroU8::MIN, first_tick, digest);
            society_plan_v1(point, vec![assigned])
        })
    }
}

/// Intervention value bytes that a host holds, resolved by their digest.
pub struct SocietyInterventionValuesV1(Vec<Vec<u8>>);

impl SocietyInterventionValuesV1 {
    /// Hold exactly `values`.
    #[must_use]
    pub const fn new(values: Vec<Vec<u8>>) -> Self {
        Self(values)
    }

    /// Hold the values of both plan variants.
    #[must_use]
    pub fn of_variants() -> Self {
        let variants = [
            SocietyPlanVariantV1::Ordinary,
            SocietyPlanVariantV1::Adversarial,
        ];
        Self::new(
            variants
                .map(|variant| intervention_value_cbor_v1(variant.value_micro()))
                .into(),
        )
    }
}

impl CounterfactualInterventionValueReadPortV1 for SocietyInterventionValuesV1 {
    fn value_bytes(&self, value_digest: &[u8; 32]) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self
            .0
            .iter()
            .find(|value| intervention_value_digest_of_bytes_v1(value) == *value_digest)
            .cloned())
    }
}
