//! The rebuild of a committed member's plan, and what it refuses.

use pos_conformance::RecomputationFrontierV1;
use pos_core::ForkGenerationV1;
use pos_runtime::ErasureExecutionHostV1;
use ulid::Ulid;

use super::lab::{fork_timeline, lab, on_host, stored_claim, PlanV1, TestResult};
use crate::executor::counterfactual::{
    admission::InstalledAdmissionV1,
    claim_ports::StoredClaimV1,
    plan_rebuild::{
        evidence_plan::{evidence_frontier, evidence_member_plan},
        ResumeRefusalV1,
    },
    worker::ClaimEndV1,
};

/// What the read answers of a stored record that does not fit the others.
const CORRUPT: ResumeRefusalV1 = ResumeRefusalV1::Claim(ClaimEndV1::Corrupt);

/// Rebuild the first member of `claim`, whose generation is `at`, from its
/// records and from each of them changed.
fn rebuilds(
    host: &mut ErasureExecutionHostV1,
    claim: &StoredClaimV1,
    at: ForkGenerationV1,
    installed: &InstalledAdmissionV1,
) -> Result<(), String> {
    // A generation without a receipt has lost its frontier.
    let generation = at.generation.saturating_add(1);
    let never = ForkGenerationV1 { generation, ..at };
    let lost = evidence_frontier(host, claim.claim_ref(), never);
    assert_eq!(lost.map(drop), Err(CORRUPT));
    let frontier =
        evidence_frontier(host, claim.claim_ref(), at).map_err(|refusal| format!("{refusal:?}"))?;

    let mut rebuild = |claim: &StoredClaimV1, frontier: &RecomputationFrontierV1| {
        let claim = claim.claim_ref();
        evidence_member_plan(host, claim, 0, frontier, installed).map(|plan| plan.is_some())
    };
    assert_eq!(rebuild(claim, &frontier), Ok(true));

    // A seed of another schema derives another plan.
    let mut reseeded = frontier.clone();
    for seed in &mut reseeded.intervention_seed_nodes {
        seed.schema_id = seed.schema_id.wrapping_add(1);
    }
    assert_eq!(rebuild(claim, &reseeded), Ok(false));

    // The suffix cannot end before the horizon.
    let mut early = frontier.clone();
    early.endogenous_suffix_end_tick = 0;
    assert_eq!(rebuild(claim, &early), Err(CORRUPT));

    let mut other_plan = frontier.clone();
    other_plan.plan_digest = [0; 32];
    assert_eq!(rebuild(claim, &other_plan), Err(CORRUPT));

    let mut roomless = claim.clone();
    roomless.record.scenario_room.room_id = Ulid::generate();
    assert_eq!(rebuild(&roomless, &frontier), Err(CORRUPT));

    let mut contentless = claim.clone();
    contentless.record.request_content_ref.event_id = Ulid::generate();
    let unread = rebuild(&contentless, &frontier);
    assert!(
        matches!(unread, Err(ResumeRefusalV1::Member(_))),
        "{unread:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_members_plan_is_rebuilt_only_from_records_that_agree() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let answer = lab.read(&lab.uri()).await?;
    let generation = answer["forks"][0]["fork_generation"].as_u64();
    let at = ForkGenerationV1 {
        fork: fork_timeline(&lab, 0)?,
        generation: generation.ok_or("the first Fork has a generation")?,
    };
    let claim = stored_claim(&lab.gateway, lab.ensemble_id).await?;
    let installed = lab.installed.clone();
    on_host(&lab.gateway, move |host| {
        rebuilds(host, &claim, at, &installed)
    })
    .await?;
    drop(lab);
    Ok(())
}
