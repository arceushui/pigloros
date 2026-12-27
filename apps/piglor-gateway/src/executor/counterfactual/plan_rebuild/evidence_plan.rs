//! The plan of a committed member, rebuilt for a read of its evidence.
//!
//! Unlike a resumed run, a read takes what the generation recorded rather
//! than what the host runs now: the Plugin composition the room admitted, the
//! schema of every Intervention its frontier names and the unknown-edge policy
//! the plan digest was sealed over. So a Fork that ran on an earlier
//! composition, or with other Intervention targets, still reads. The host's
//! other bindings must derive the stored plan.

use pos_conformance::{
    counterfactual::plan::CounterfactualPlanV1, RecomputationFrontierV1, UnknownEdgePolicyV1,
};
use pos_core::{ForkGenerationV1, FrontierSuffixBindingV1, Hash};
use pos_runtime::counterfactual::request_plan::PlanBindingsV1;
use pos_runtime::ErasureExecutionHostV1;

use super::{
    committed_cut_tick, content_resume, derived_plan, load_claim_content, load_room_sources,
    pinned_authority, reload_receipt, room_resume, stored_member, AdmittedInputsV1, ClaimRefV1,
    CommitSourcesV1, ResumeRefusalV1, CORRUPT,
};
use crate::executor::counterfactual::admission::InstalledAdmissionV1;

/// The `RCF1` record the generation `at` committed under, read once.
///
/// # Errors
/// As [`super::reload_receipt`], then a failed read, then a record that is
/// lost or not the one the receipt names, which is corrupt.
pub(crate) fn evidence_frontier(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    at: ForkGenerationV1,
) -> Result<RecomputationFrontierV1, ResumeRefusalV1> {
    reload_receipt(host, claim, at)
        .and_then(|receipt| stored_frontier(host, at, receipt.frontier_digest()))
}

/// The stored frontier of the generation `at`, whose digest is `digest`.
fn stored_frontier(
    host: &mut ErasureExecutionHostV1,
    at: ForkGenerationV1,
    digest: Hash,
) -> Result<RecomputationFrontierV1, ResumeRefusalV1> {
    host.command_sender()
        .and_then(|mut commands| {
            commands.with_counterfactual_store(at.fork, |ports| {
                ports.read_generation_artifact(at, digest)
            })
        })
        .or(Err(ResumeRefusalV1::Unread))
        .and_then(|read| read.or(Err(ResumeRefusalV1::Unread)))
        .and_then(|bytes| {
            bytes
                .and_then(|bytes| RecomputationFrontierV1::from_canonical_cbor(&bytes).ok())
                .filter(|frontier| frontier.frontier_digest == *digest.as_bytes())
                .ok_or(CORRUPT)
        })
}

/// The plan member `member` committed under, rebuilt from its claim, the
/// `frontier` of its generation and the host's other bindings, or `None` when
/// those bindings derive another plan.
///
/// # Errors
/// As [`super::rebuild_committed_member_plan`] answers its reads. A frontier
/// and a content record that name different plans are corrupt.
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
    // The seeds are the Interventions in their canonical order, and the
    // planner reads only this member's entry.
    let schemas: Vec<u32> = frontier
        .intervention_seed_nodes
        .iter()
        .map(|seed| seed.schema_id)
        .collect();
    let bindings = PlanBindingsV1 {
        parent_cut_tick: cut_tick,
        plugin_composition_digest: room.plugin_composition_hash,
        ..installed.bindings.clone()
    };
    let sources = CommitSourcesV1 {
        room,
        parent_cut_digest: frontier.parent_cut_digest,
    };
    let derived = |unknown_edge_policy| {
        let admitted = AdmittedInputsV1 {
            bindings: PlanBindingsV1 {
                unknown_edge_policy,
                ..bindings.clone()
            },
            room: record.scenario_room.clone(),
            mode_profile_digest: record.mode_profile_digest,
            schema_ids: vec![schemas.clone(); usize::from(member).saturating_add(1)],
        };
        derived_plan(claim, member, stored, pinned.clone(), &sources, admitted)
    };
    // The frontier records the policy the parent's graph needed, not the one
    // the plan binds, so the plan digest decides which of the two it was.
    Ok([
        UnknownEdgePolicyV1::Reject,
        UnknownEdgePolicyV1::FullSuffixFromCut,
    ]
    .into_iter()
    .filter_map(derived)
    .find(|plan| plan.plan_digest == stored.plan_digest))
}
