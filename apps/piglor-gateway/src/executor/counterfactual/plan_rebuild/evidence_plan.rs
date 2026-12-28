//! The plan of a committed member, rebuilt for a read of its evidence.
//!
//! Unlike a resumed run, a read takes what the generation recorded rather
//! than what the host runs now: the Plugin composition the room admitted, the
//! schema of every Intervention its frontier names and the unknown-edge policy
//! the plan digest was sealed over. So a Fork that ran on an earlier
//! composition, or with other Intervention targets, still reads. The host's
//! other bindings must derive the stored plan.
//!
//! Only those bindings can make a read an incompatible one: stored records
//! that form no plan are corrupt.

use pos_conformance::{
    counterfactual::plan::CounterfactualPlanV1, RecomputationFrontierV1, UnknownEdgePolicyV1,
};
use pos_core::{
    CounterfactualStoreErrorV1, ForkGenerationV1, FrontierSuffixBindingV1, Hash, TimelineId,
};
use pos_runtime::counterfactual::request_plan::PlanBindingsV1;
use pos_runtime::{CounterfactualHostPortsV1, ErasureExecutionHostV1};

use super::{
    committed_cut_tick, content_resume, horizon_of, load_claim_content, load_room_sources,
    pinned_authority, replay_claim_of, room_resume, stored_member, AdmittedInputsV1, ClaimRefV1,
    CommitSourcesV1, MemberPlanner, ResumeRefusalV1, WriteRefusalV1, CORRUPT,
};
use crate::executor::counterfactual::{
    admission::InstalledAdmissionV1,
    commit::CommitErrorV1,
    held_member::{check_erasure, lost_for_good, on_fork},
    records::InterventionRequestV1,
};

/// Why the frontier of a generation was not read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FrontierRefusalV1 {
    /// The parent or the Fork is erased.
    Erased,
    /// The Fork has another generation than the one read.
    Changed,
    /// A record of the generation is lost or damaged.
    Corrupt,
    /// The read failed and may succeed later.
    Unavailable,
}

/// The digest a receipt names with the bytes stored under it, if it is there.
type StoredFrontierV1 = Option<(Hash, Option<Vec<u8>>)>;

/// The `RCF1` record the generation `at` committed under, read once.
///
/// # Errors
/// An erased parent or Fork, a Fork at another generation, a record that is
/// lost or not the one the receipt names, or a failed read.
pub(crate) fn evidence_frontier(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    at: ForkGenerationV1,
) -> Result<RecomputationFrontierV1, FrontierRefusalV1> {
    let parent = TimelineId::from_ulid(claim.record.parent_cut.timeline_id);
    check_erasure(host, parent)
        .and_then(|()| on_fork(host, at.fork, |ports| stored_frontier(ports, at)))
        .map_err(host_refusal)
        .and_then(|read| read.map_err(store_refusal))
        .and_then(frontier_of)
}

fn stored_frontier(
    ports: &dyn CounterfactualHostPortsV1,
    at: ForkGenerationV1,
) -> Result<StoredFrontierV1, CounterfactualStoreErrorV1> {
    ports.committed_generation_receipt(at).and_then(|receipt| {
        receipt
            .map(|receipt| {
                let digest = receipt.frontier_digest();
                ports
                    .read_generation_artifact(at, digest)
                    .map(|bytes| (digest, bytes))
            })
            .transpose()
    })
}

/// The frontier `stored` holds, when it is the one its receipt names.
pub(crate) fn frontier_of(
    stored: StoredFrontierV1,
) -> Result<RecomputationFrontierV1, FrontierRefusalV1> {
    stored
        .and_then(|(digest, bytes)| {
            bytes
                .and_then(|bytes| RecomputationFrontierV1::from_canonical_cbor(&bytes).ok())
                .filter(|frontier| frontier.frontier_digest == *digest.as_bytes())
        })
        .ok_or(FrontierRefusalV1::Corrupt)
}

/// How a refusal by the host is answered.
pub(crate) const fn host_refusal(refusal: WriteRefusalV1) -> FrontierRefusalV1 {
    match refusal {
        WriteRefusalV1::Erased => FrontierRefusalV1::Erased,
        WriteRefusalV1::Stale | WriteRefusalV1::Refused => FrontierRefusalV1::Unavailable,
    }
}

/// How a failed read of the counterfactual store is answered.
pub(crate) const fn store_refusal(error: CounterfactualStoreErrorV1) -> FrontierRefusalV1 {
    match lost_for_good(error) {
        Ok(_) => FrontierRefusalV1::Corrupt,
        Err(CounterfactualStoreErrorV1::MixedForkGeneration) => FrontierRefusalV1::Changed,
        Err(_) => FrontierRefusalV1::Unavailable,
    }
}

/// The plan member `member` committed under, rebuilt from its claim, the
/// `frontier` of its generation and the host's other bindings, or `None` when
/// those bindings derive another plan or none.
///
/// # Errors
/// As [`super::rebuild_committed_member_plan`] answers its reads. Stored
/// records that name different plans, or form none, are corrupt.
pub(crate) fn evidence_member_plan(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    member: u8,
    frontier: &RecomputationFrontierV1,
    installed: &InstalledAdmissionV1,
) -> Result<Option<CounterfactualPlanV1>, ResumeRefusalV1> {
    let record = claim.record;
    let binding = FrontierSuffixBindingV1 {
        endogenous_suffix_end_tick: frontier.endogenous_suffix_end_tick,
        provenance_digest: Hash::from_bytes(frontier.provenance_digest),
    };
    let cut_tick = committed_cut_tick(claim, member, Some(binding)).ok_or(CORRUPT)?;
    let room = load_room_sources(host, &record.scenario_room).map_err(room_resume)?;
    let content = load_claim_content(host, claim.entity, record).map_err(content_resume)?;
    let stored = stored_member(&content, member)
        .filter(|stored| stored.plan_digest == frontier.plan_digest)
        .ok_or(CORRUPT)?;
    let pinned = pinned_authority(
        record.kind,
        record.principal_id.to_bytes(),
        stored.consent_epoch,
        stored.consent_decision_digest,
    );
    // The seeds are the Interventions in their canonical order.
    let schemas: Vec<u32> = frontier
        .intervention_seed_nodes
        .iter()
        .map(|seed| seed.schema_id)
        .collect();
    let bindings = PlanBindingsV1 {
        parent_cut_tick: cut_tick,
        plugin_composition_digest: room.plugin_composition_hash,
        replay_claim: replay_claim_of(stored.replay_claim),
        ..installed.bindings.clone()
    };
    let sources = CommitSourcesV1 {
        room,
        parent_cut_digest: frontier.parent_cut_digest,
    };
    let bindings = sources.bind(&record.parent_cut, bindings);
    // The frontier records the policy the parent's graph needed, not the one
    // the plan binds, so the plan digest decides which of the two it was.
    sealed_under(stored.plan_digest, |unknown_edge_policy| {
        let inputs = AdmittedInputsV1 {
            bindings: PlanBindingsV1 {
                unknown_edge_policy,
                ..bindings.clone()
            },
            room: record.scenario_room.clone(),
            mode_profile_digest: record.mode_profile_digest,
            profile_digest: record.profile_digest,
            schema_ids: Vec::new(),
        };
        let planner = MemberPlanner {
            consent_refs: &record.consent_refs,
            pinned: pinned.clone(),
            inputs: &inputs,
            entity: claim.entity,
            request_digest: stored.request_digest,
            horizon: horizon_of(record.horizon_ticks),
        };
        formed(&planner, member, stored.interventions, &schemas)
    })
}

/// The plan the stored records form under the planner's bindings, or `None`
/// when the bindings form none.
fn formed(
    planner: &MemberPlanner<'_>,
    member: u8,
    requested: &[InterventionRequestV1],
    schemas: &[u32],
) -> Result<Option<CounterfactualPlanV1>, ResumeRefusalV1> {
    let interventions = planner
        .interventions(member, requested, schemas)
        .or(Err(CORRUPT))?;
    match planner.plan(member, interventions) {
        Ok(plan) => Ok(Some(plan)),
        // The request and the room revision cause a rejection.
        Err(CommitErrorV1::Rejected) => Err(CORRUPT),
        Err(_) => Ok(None),
    }
}

/// The plan `form` gives under the unknown-edge policy that yields
/// `plan_digest`, if either policy does.
pub(crate) fn sealed_under(
    plan_digest: [u8; 32],
    form: impl Fn(UnknownEdgePolicyV1) -> Result<Option<CounterfactualPlanV1>, ResumeRefusalV1>,
) -> Result<Option<CounterfactualPlanV1>, ResumeRefusalV1> {
    for policy in [
        UnknownEdgePolicyV1::Reject,
        UnknownEdgePolicyV1::FullSuffixFromCut,
    ] {
        let sealed = form(policy)?.filter(|plan| plan.plan_digest == plan_digest);
        if sealed.is_some() {
            return Ok(sealed);
        }
    }
    Ok(None)
}
