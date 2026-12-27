//! The plan of a committed member, rebuilt for a read of its evidence.
//!
//! Unlike a resumed run, a read binds what the generation recorded rather than
//! what the host runs now: the Plugin composition the room admitted and the
//! schema of every Intervention its frontier names. So a Fork that ran on an
//! earlier composition, or with other Intervention targets, still reads.

use std::collections::HashMap;

use pos_conformance::{counterfactual::plan::CounterfactualPlanV1, RecomputationFrontierV1};
use pos_core::{ForkGenerationV1, FrontierSuffixBindingV1, Hash};
use pos_runtime::counterfactual::request_plan::PlanBindingsV1;
use pos_runtime::ErasureExecutionHostV1;

use super::{
    committed_cut_tick, committed_frontier, content_resume, derived_plan, load_claim_content,
    load_room_sources, pinned_authority, room_resume, stored_member, AdmittedInputsV1, ClaimRefV1,
    CommitSourcesV1, ResumeRefusalV1, CORRUPT,
};
use crate::executor::counterfactual::{
    admission::InstalledAdmissionV1, records::InterventionRequestV1,
};

/// The `RCF1` record the generation `at` committed under.
///
/// # Errors
/// As [`super::rebuild_committed_member_plan`] answers its reads.
pub(crate) fn evidence_frontier(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    at: ForkGenerationV1,
) -> Result<RecomputationFrontierV1, ResumeRefusalV1> {
    committed_frontier(host, claim, at).and_then(|_| stored_frontier(host, at).ok_or(CORRUPT))
}

/// The stored frontier of the generation `at`, when it can be read.
fn stored_frontier(
    host: &mut ErasureExecutionHostV1,
    at: ForkGenerationV1,
) -> Option<RecomputationFrontierV1> {
    host.command_sender()
        .and_then(|mut commands| {
            commands.with_counterfactual_store(at.fork, |ports| {
                ports
                    .committed_generation_receipt(at)
                    .ok()
                    .flatten()
                    .and_then(|receipt| {
                        ports
                            .read_generation_artifact(at, receipt.frontier_digest())
                            .ok()
                            .flatten()
                    })
            })
        })
        .ok()
        .flatten()
        .and_then(|bytes| RecomputationFrontierV1::from_canonical_cbor(&bytes).ok())
}

/// The plan member `member` committed under, rebuilt from its claim and the
/// `frontier` of its generation.
///
/// # Errors
/// As [`super::rebuild_committed_member_plan`] answers its reads. A plan whose
/// digest is not the stored one is corrupt.
pub(crate) fn evidence_member_plan(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    member: u8,
    frontier: &RecomputationFrontierV1,
    installed: &InstalledAdmissionV1,
) -> Result<CounterfactualPlanV1, ResumeRefusalV1> {
    let record = claim.record;
    let binding = FrontierSuffixBindingV1 {
        endogenous_suffix_end_tick: frontier.endogenous_suffix_end_tick,
        provenance_digest: Hash::from_bytes(frontier.provenance_digest),
    };
    let cut_tick = committed_cut_tick(claim, member, Some(binding)).ok_or(CORRUPT)?;
    let room = load_room_sources(host, &record.scenario_room).map_err(room_resume)?;
    let content = load_claim_content(host, claim.entity, record).map_err(content_resume)?;
    let bindings = PlanBindingsV1 {
        parent_cut_tick: cut_tick,
        plugin_composition_digest: room.plugin_composition_hash,
        ..installed.bindings.clone()
    };
    let sources = CommitSourcesV1 {
        room,
        parent_cut_digest: frontier.parent_cut_digest,
    };
    stored_member(&content, member)
        .filter(|stored| stored.plan_digest == frontier.plan_digest)
        .and_then(|stored| {
            member_schema_ids(member, stored.interventions, frontier)
                .map(|schema_ids| (stored, schema_ids))
        })
        .and_then(|(stored, schema_ids)| {
            let pinned = pinned_authority(
                record.kind,
                record.principal_id.to_bytes(),
                stored.consent_epoch,
                stored.consent_decision_digest,
            );
            let admitted = AdmittedInputsV1 {
                bindings,
                room: record.scenario_room.clone(),
                mode_profile_digest: record.mode_profile_digest,
                schema_ids,
            };
            derived_plan(claim, member, stored, pinned, &sources, admitted)
                .filter(|plan| plan.plan_digest == stored.plan_digest)
        })
        .ok_or(CORRUPT)
}

/// The schemas the planner takes for member `member`: of every one of
/// `interventions`, what the frontier's seed at its Tick and ordinal records.
fn member_schema_ids(
    member: u8,
    interventions: &[InterventionRequestV1],
    frontier: &RecomputationFrontierV1,
) -> Option<Vec<Vec<u32>>> {
    let seeds: HashMap<(u64, u32), u32> = frontier
        .intervention_seed_nodes
        .iter()
        .map(|seed| ((seed.tick, seed.output_ordinal), seed.schema_id))
        .collect();
    interventions
        .iter()
        .map(|item| {
            let at = (item.effective_tick, u32::from(item.ordinal));
            seeds.get(&at).copied()
        })
        .collect::<Option<Vec<u32>>>()
        .map(|schemas| {
            // The planner reads only this member's entry.
            let mut members = vec![Vec::new(); usize::from(member)];
            members.push(schemas);
            members
        })
}
