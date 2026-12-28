//! The rebuild of a committed member's plan, and what it refuses.

use pos_conformance::{
    counterfactual::plan::CounterfactualPlanV1, RecomputationFrontierV1, UnknownEdgePolicyV1,
};
use pos_core::{ForkGenerationV1, Hash};
use pos_runtime::ErasureExecutionHostV1;
use ulid::Ulid;

use super::lab::{fork_timeline, lab, on_host, stored_claim, PlanV1, TestResult};
use crate::executor::counterfactual::{
    admission::InstalledAdmissionV1,
    claim_ports::StoredClaimV1,
    plan_rebuild::{
        evidence_plan::{
            evidence_frontier, evidence_member_plan, frontier_of, sealed_under, FrontierRefusalV1,
        },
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
    assert_eq!(lost.map(drop), Err(FrontierRefusalV1::Corrupt));
    let frontier =
        evidence_frontier(host, claim.claim_ref(), at).map_err(|refusal| format!("{refusal:?}"))?;

    only_the_named_frontier_is_taken(&frontier)?;

    let built = evidence_member_plan(host, claim.claim_ref(), 0, &frontier, installed);
    let plan = built
        .map_err(|refusal| format!("{refusal:?}"))?
        .ok_or("the installed bindings derive the stored plan")?;
    the_plan_digest_picks_the_policy(&plan);

    // Bindings that form no plan are the host's, not damage.
    let mut unbound = installed.clone();
    unbound.bindings.failure_policy_digest = [0; 32];
    let none = evidence_member_plan(host, claim.claim_ref(), 0, &frontier, &unbound);
    assert_eq!(none, Ok(None));

    let mut rebuild = |claim: &StoredClaimV1, frontier: &RecomputationFrontierV1| {
        let claim = claim.claim_ref();
        evidence_member_plan(host, claim, 0, frontier, installed).map(|plan| plan.is_some())
    };

    // The stored records form no plan: an Intervention has no schema, or the
    // horizon lies beyond the room.
    let mut pruned = frontier.clone();
    pruned.intervention_seed_nodes.pop();
    assert_eq!(rebuild(claim, &pruned), Err(CORRUPT));

    let mut late = frontier.clone();
    late.endogenous_suffix_end_tick = late.endogenous_suffix_end_tick.saturating_add(10_000);
    assert_eq!(rebuild(claim, &late), Err(CORRUPT));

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

/// Only bytes that decode to the frontier the receipt names are taken.
fn only_the_named_frontier_is_taken(frontier: &RecomputationFrontierV1) -> Result<(), String> {
    let bytes = frontier
        .to_canonical_cbor()
        .map_err(|error| format!("{error:?}"))?;
    let digest = Hash::from_bytes(frontier.frontier_digest);
    let taken = frontier_of(Some((digest, Some(bytes.clone()))));
    assert_eq!(taken.as_ref(), Ok(frontier));
    let other = Hash::from_bytes([9; 32]);
    for stored in [
        None,
        Some((digest, None)),
        Some((digest, Some(vec![0]))),
        Some((other, Some(bytes))),
    ] {
        let refused = frontier_of(stored).map(drop);
        assert_eq!(refused, Err(FrontierRefusalV1::Corrupt));
    }
    Ok(())
}

/// The policy whose plan has the stored digest is the one the plan was sealed
/// under.
fn the_plan_digest_picks_the_policy(plan: &CounterfactualPlanV1) {
    let form = |unknown_edge_policy: UnknownEdgePolicyV1| {
        let digest = match unknown_edge_policy {
            UnknownEdgePolicyV1::Reject => [1; 32],
            UnknownEdgePolicyV1::FullSuffixFromCut => [2; 32],
        };
        Ok(Some(CounterfactualPlanV1 {
            unknown_edge_policy,
            plan_digest: digest,
            ..plan.clone()
        }))
    };
    let picked =
        |digest| sealed_under(digest, form).map(|plan| plan.map(|plan| plan.unknown_edge_policy));
    assert_eq!(picked([1; 32]), Ok(Some(UnknownEdgePolicyV1::Reject)));
    let full = Ok(Some(UnknownEdgePolicyV1::FullSuffixFromCut));
    assert_eq!(picked([2; 32]), full);
    assert_eq!(picked([3; 32]), Ok(None));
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
