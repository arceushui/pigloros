//! The assembler's reads of a Committed frontier.

use pos_core::community_lifecycle::{
    community_prepared_input_set_digest_v1, CommunityLifecycleErrorV1 as Error,
    CommunityProfileMemberV1,
};
use pos_core::Hash;

use super::{
    build, commit_at, publication, Case, Fallible, Roster, Spec, TestResult, HORIZON, NOW,
    OPERATION, SEAL,
};
use crate::community::pass_pipeline::assemble::tests::{
    assembled, member_digests, view_facts, Scene, REQUEST,
};
use crate::community::pass_planner::CommunityPassRequestV1;
use crate::community::pass_publish::tests::reference;
use crate::community::{CommunityPassObservationSuppliedV1, CommunityReserveInputV1};

/// The Reserve horizon is the sample plus the recovery window: widen it so
/// the committed root outlasts the decision bound.
fn widen(case: &mut Case<'_>) -> TestResult {
    case.domain
        .world
        .domain
        .pass_horizons
        .as_mut()
        .ok_or("horizons")?
        .retention
        .recovery_window_micros = 30_000_000;
    Ok(())
}

/// The identity of the `[cmb1, cin1]` pairs of the Reserve input.
fn input_set(input: &CommunityReserveInputV1) -> Fallible<Hash> {
    let mut pairs: Vec<(Hash, Hash)> = input
        .pass
        .members
        .iter()
        .map(|member| (member.cmb1_digest, member.cin1_digest))
        .collect();
    pairs.sort_by_key(|pair| pair.0);
    Ok(community_prepared_input_set_digest_v1(&pairs)?)
}

/// The Reserve input of the real roster members.
fn real_members(case: &Case<'_>) -> Fallible<CommunityReserveInputV1> {
    let digests = member_digests(&case.domain.world.domain)?;
    let mut input = case.input(OPERATION)?;
    input.request.requested_evidence_horizon = HORIZON;
    for (member, digest) in input.pass.members.iter_mut().zip(&digests) {
        member.cmb1_digest = *digest;
    }
    input.request.prepared_input_set_digest = input_set(&input)?;
    Ok(input)
}

/// Publish a Reserve of the real roster members.
fn reserved(case: &mut Case<'_>) -> TestResult {
    let input = real_members(case)?;
    let staged = case.domain.world.domain.stage_reserve(input)?;
    let publication = publication(&case.profile, &case.policy);
    case.domain
        .world
        .domain
        .publish_reserved_pass(&SEAL, staged, publication, None)?;
    Ok(())
}

/// Commit a pass of the real roster members, which last stepped at 40.
fn committed(case: &mut Case<'_>) -> TestResult {
    reserved(case)?;
    let presented = build(case, &Spec::standard())?;
    commit_at(case, &presented, NOW)??;
    Ok(())
}

/// [`committed`] at a Reserve horizon that outlasts the decision bound.
pub(in crate::community) fn committed_wide(case: &mut Case<'_>) -> TestResult {
    widen(case)?;
    committed(case)
}

/// The scene of a request at Simulation Time `simulation_time`, after the
/// committed Tick 4.
fn scene_at(simulation_time: u64) -> Scene {
    Scene {
        request: CommunityPassRequestV1 {
            tick: 4,
            simulation_time,
            ..REQUEST
        },
        ..Scene::standard()
    }
}

#[test]
fn a_committed_frontier_gives_the_progress_its_pass_committed() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed(&mut case)?;
    let facts = view_facts(&case.domain.world.domain)?;
    assert_eq!(facts.tick, Some(4));
    assert_eq!(facts.simulation_time, Some(40));
    assert_eq!(facts.last_steps, vec![Some(40), Some(40)]);
    Ok(())
}

#[test]
fn a_committed_root_below_the_decision_bound_expires_the_pass() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed(&mut case)?;
    assert!(view_facts(&case.domain.world.domain)?.root_not_after_micros < 1_000_000);
    let observation = CommunityPassObservationSuppliedV1::Reused(reference());
    let result = assembled(&mut case, &scene_at(1_000_000), observation, |_, run| {
        run.is_some()
    })?;
    assert_eq!(result, Err(Error::EvidenceExpired));
    Ok(())
}

#[test]
fn members_that_stepped_at_the_request_time_leave_nothing_due() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed_wide(&mut case)?;
    let observation = CommunityPassObservationSuppliedV1::Reused(reference());
    let due = assembled(&mut case, &scene_at(40), observation, |_, run| {
        run.is_some()
    })?;
    assert_eq!(due, Ok(false));
    Ok(())
}

#[test]
fn members_are_due_again_once_their_cadence_has_passed() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed_wide(&mut case)?;
    let cadence = rows
        .iter()
        .map(CommunityProfileMemberV1::cadence_interval_ns)
        .max()
        .ok_or("a roster")?;
    let observation = CommunityPassObservationSuppliedV1::Reused(reference());
    let seen = assembled(&mut case, &scene_at(40 + cadence), observation, |_, run| {
        run.map(|run| {
            run.with_run(|run| {
                let progress = run.plan.view.host_progress;
                (progress.host_tick(), progress.simulation_time())
            })
        })
    })?;
    assert_eq!(seen, Ok(Some((Some(4), Some(40)))));
    Ok(())
}
