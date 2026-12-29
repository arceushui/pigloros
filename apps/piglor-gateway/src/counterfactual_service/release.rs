//! The release inputs of Forks: what the launch composition and the installed
//! profiles fix.
//!
//! Admission and the worker's members are installed together, and only when
//! every launch entry registered. Both turn one trust policy read of an
//! installed profile into plan values with the same function.

use std::sync::Arc;

use pos_conformance::counterfactual::plan::{PlanExecutionProfileRefV1, PlanTrustPolicyRefV1};
use pos_conformance::{ReplayClaimV1, UnknownEdgePolicyV1};
use pos_plugin_society::SocietyArea;
use pos_runtime::{counterfactual::request_plan::PlanBindingsV1, PluginRegistry};
use pos_time::counterfactual::dependency_graph::{
    DependencyGraphBoundsV1, MAX_DEPENDENCY_GRAPH_EDGES_V1, MAX_DEPENDENCY_GRAPH_NODES_V1,
};

use crate::{
    counterfactual_routes::{bound_to_gate, AdmissionInputsPortV1},
    decision_preview::{passing_epf1, InstalledEpf1V1, InstalledProfilesV1},
    executor::counterfactual::{
        admission::InstalledAdmissionV1,
        claim_ports::member::{MemberInputsPortV1, MemberInputsV1},
        claim_records::ClaimRefV1,
        member_steps::MemberHostInputsV1,
    },
    launch_composition::InstalledLaunchV1,
    Gateway,
};

/// The most one member loads at once: the parent's part and the Fork's own
/// part together. The declared inputs share the edge bound.
const MEMBER_GRAPH_BOUNDS: DependencyGraphBoundsV1 = DependencyGraphBoundsV1 {
    max_nodes: MAX_DEPENDENCY_GRAPH_NODES_V1,
    max_edges: MAX_DEPENDENCY_GRAPH_EDGES_V1,
};

/// Each society area writes one Event per Fork Tick.
const TICK_EVENTS: u64 = SocietyArea::all().len() as u64;

/// What a registered launch composition admits and runs Forks with.
struct ReleaseForksV1 {
    profiles: Arc<dyn InstalledProfilesV1>,
    admission: InstalledAdmissionV1,
}

/// The bindings before the room, the parent and the profile gate fill them.
const fn unbound(composition: [u8; 32]) -> PlanBindingsV1 {
    PlanBindingsV1 {
        plan_id: [0; 16],
        room_id: String::new(),
        room_digest: [0; 32],
        room_max_ticks: 0,
        intervention_policy: 0,
        parent_timeline_id: [0; 16],
        parent_cut_seq: 0,
        parent_cut_tick: 0,
        parent_cut_digest: [0; 32],
        classification_bundle_digest: [0; 32],
        unknown_edge_policy: UnknownEdgePolicyV1::Reject,
        execution_profile: PlanExecutionProfileRefV1 {
            profile_id: String::new(),
            semantic_version: String::new(),
            profile_digest: [0; 32],
        },
        trust_policy: PlanTrustPolicyRefV1 {
            policy_id: String::new(),
            epoch: 0,
            snapshot_digest: [0; 32],
        },
        plugin_composition_digest: composition,
        scheduler_digest: [0; 32],
        numeric_profile_digest: [0; 32],
        budget_digest: [0; 32],
        failure_policy_digest: [0; 32],
        replay_claim: ReplayClaimV1::UnverifiableArtifactsMissing,
        exogenous_descriptors: Vec::new(),
        fixed_policy_descriptors: Vec::new(),
    }
}

/// What the installed `registry` fixes for a room that names all its Plugins.
fn composed_admission(registry: &PluginRegistry) -> InstalledAdmissionV1 {
    // No room has the zero digest, so a composition that does not read
    // admits nothing.
    let composition = registry
        .room_composition_hash_v1()
        .map_or([0; 32], |hash| *hash.as_bytes());
    InstalledAdmissionV1 {
        bindings: unbound(composition),
        profile_digest: [0; 32],
        targets: registry
            .declared_intervention_targets()
            .into_iter()
            .map(|target| (target.target_schema_id, target.target_field))
            .collect(),
        tick_events: TICK_EVENTS,
    }
}

impl AdmissionInputsPortV1 for ReleaseForksV1 {
    /// The composition's part; the profile gate refuses every other profile.
    fn installed(&self, _profile_id: &str) -> Option<InstalledAdmissionV1> {
        Some(self.admission.clone())
    }
}

impl ReleaseForksV1 {
    /// The inputs of a member under the read `gated`.
    fn gated_member(&self, gated: InstalledEpf1V1) -> Option<MemberInputsV1> {
        let (trust_policy, values) = (gated.3.clone(), gated.4.clone());
        bound_to_gate(self.admission.clone(), gated)
            .zip(values)
            .map(|(admission, values)| MemberInputsV1 {
                admission,
                host: MemberHostInputsV1 {
                    execution_profile: values.record.as_ref().clone(),
                    trust_policy,
                    bounds: MEMBER_GRAPH_BOUNDS,
                    evaluator_identity_digest: values.evaluator_identity_digest,
                },
            })
    }
}

impl MemberInputsPortV1 for ReleaseForksV1 {
    /// One read of the trust policy, which asks what a fresh request asks.
    fn member_inputs(&self, claim: ClaimRefV1<'_>, _member: u8) -> Option<MemberInputsV1> {
        passing_epf1(self.profiles.as_ref(), &claim.record.profile_id)
            .and_then(|gated| self.gated_member(gated))
    }
}

impl Gateway {
    /// This Gateway serving Forks, when the launch composition registered.
    #[must_use]
    pub(crate) fn with_release_forks(mut self, launched: Option<InstalledLaunchV1>) -> Self {
        let profiles = self.decision_previews.installed.clone();
        if let Some((launch, profiles)) = launched.zip(profiles) {
            let forks = Arc::new(ReleaseForksV1 {
                profiles,
                admission: composed_admission(&self.action_registry),
            });
            self.counterfactual.installed = Arc::<ReleaseForksV1>::clone(&forks);
            self.counterfactual.member_inputs = forks;
            self.counterfactual.registries = Arc::new(launch);
        }
        self
    }
}
