//! The plan of a committed member, rebuilt for a read of its evidence.
//!
//! Unlike a resumed run, a read binds the Plugin composition the room
//! admitted, whatever the host runs now, so a Fork that ran on an earlier
//! composition still reads.

use pos_conformance::counterfactual::plan::CounterfactualPlanV1;
use pos_core::ForkGenerationV1;
use pos_runtime::counterfactual::request_plan::PlanBindingsV1;
use pos_runtime::ErasureExecutionHostV1;

use super::{
    committed_cut_tick, committed_frontier, content_resume, derived_plan, load_claim_content,
    load_room_sources, pinned_authority, room_resume, stored_member, unless_poisoned,
    AdmittedInputsV1, ClaimRefV1, CommitSourcesV1, ResumeRefusalV1, StoredContentV1, CORRUPT,
};
use crate::executor::counterfactual::{
    admission::{member_schemas, InstalledAdmissionV1},
    records::InterventionRequestV1,
};

/// The schema of every Intervention of `claim`, member by member, or `None`
/// when the installed profile cannot check the claim's Forks: another EPF1 or
/// trust policy, or an Intervention without a target.
///
/// # Errors
/// As [`super::rebuild_committed_member_plan`] answers its reads.
pub(crate) fn evidence_schema_ids(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    installed: &InstalledAdmissionV1,
) -> Result<Option<Vec<Vec<u32>>>, ResumeRefusalV1> {
    let record = claim.record;
    let bindings = &installed.bindings;
    if bindings.execution_profile.profile_digest != record.profile_digest
        || bindings.trust_policy.snapshot_digest != record.trust_policy_digest
    {
        return Ok(None);
    }
    load_claim_content(host, claim.entity, record)
        .map_err(content_resume)
        .map(|content| member_schemas(&member_interventions(&content), &installed.targets).ok())
        .map_err(|refusal| unless_poisoned(host, refusal))
}

/// The plan member `member` committed generation `at` under, with the schemas
/// [`evidence_schema_ids`] gave.
///
/// # Errors
/// As [`super::rebuild_committed_member_plan`] answers its reads. A plan whose
/// digest is not the stored one is corrupt.
pub(crate) fn evidence_member_plan(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    member: u8,
    at: ForkGenerationV1,
    installed: &InstalledAdmissionV1,
    schema_ids: Vec<Vec<u32>>,
) -> Result<CounterfactualPlanV1, ResumeRefusalV1> {
    committed_evidence_plan(host, claim, member, at, installed, schema_ids)
        .map_err(|refusal| unless_poisoned(host, refusal))
}

/// The interventions of every member of `content`, in member order.
fn member_interventions(content: &StoredContentV1) -> Vec<&[InterventionRequestV1]> {
    match content {
        StoredContentV1::Fork(fork) => vec![&fork.request.interventions],
        StoredContentV1::Ensemble(ensemble) => ensemble
            .request
            .forks
            .iter()
            .map(|fork| fork.interventions.as_slice())
            .collect(),
    }
}

/// [`evidence_member_plan`] before the poisoned host probe.
fn committed_evidence_plan(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    member: u8,
    at: ForkGenerationV1,
    installed: &InstalledAdmissionV1,
    schema_ids: Vec<Vec<u32>>,
) -> Result<CounterfactualPlanV1, ResumeRefusalV1> {
    let record = claim.record;
    let committed = committed_frontier(host, claim, at)?;
    let cut_tick = committed_cut_tick(claim, member, committed.suffix_binding).ok_or(CORRUPT)?;
    let room = load_room_sources(host, &record.scenario_room).map_err(room_resume)?;
    let content = load_claim_content(host, claim.entity, record).map_err(content_resume)?;
    let admitted = AdmittedInputsV1 {
        bindings: PlanBindingsV1 {
            parent_cut_tick: cut_tick,
            plugin_composition_digest: room.plugin_composition_hash,
            ..installed.bindings.clone()
        },
        room: record.scenario_room.clone(),
        mode_profile_digest: record.mode_profile_digest,
        schema_ids,
    };
    let sources = CommitSourcesV1 {
        room,
        parent_cut_digest: committed.parent_cut_digest,
    };
    stored_member(&content, member)
        .filter(|stored| stored.plan_digest == committed.plan_digest)
        .and_then(|stored| {
            let pinned = pinned_authority(
                record.kind,
                record.principal_id.to_bytes(),
                stored.consent_epoch,
                stored.consent_decision_digest,
            );
            derived_plan(claim, member, stored, pinned, &sources, admitted)
                .filter(|plan| plan.plan_digest == stored.plan_digest)
        })
        .ok_or(CORRUPT)
}
