//! The assembler's reads of a Committed frontier.

use pos_core::community_lifecycle::{
    community_prepared_input_set_digest_v1, CommunityLifecycleErrorV1 as Error,
};
use pos_core::Hash;

use super::{build, commit_at, publication, Case, Roster, Spec, TestResult, NOW, OPERATION, SEAL};
use crate::community::pass_pipeline::assemble::tests::{assembled, member_digests, Scene, REQUEST};
use crate::community::pass_planner::CommunityPassRequestV1;
use crate::community::pass_publish::tests::{reference, target};
use crate::community::CommunityPassObservationSuppliedV1;

/// Commit a pass of the real roster members, which last stepped at 40.
fn committed(case: &mut Case<'_>) -> TestResult {
    let digests = member_digests(&case.domain.world.domain)?;
    let mut input = case.input(OPERATION)?;
    for (member, digest) in input.pass.members.iter_mut().zip(&digests) {
        member.cmb1_digest = *digest;
    }
    let mut pairs: Vec<(Hash, Hash)> = input
        .pass
        .members
        .iter()
        .map(|member| (member.cmb1_digest, member.cin1_digest))
        .collect();
    pairs.sort_by_key(|pair| pair.0);
    input.request.prepared_input_set_digest = community_prepared_input_set_digest_v1(&pairs)?;
    let staged = case.domain.world.domain.stage_reserve(input)?;
    let publication = publication(&case.profile, &case.policy);
    case.domain
        .world
        .domain
        .publish_reserved_pass(&SEAL, staged, publication, None)?;
    let presented = build(case, &Spec::standard())?;
    commit_at(case, &presented, NOW)??;
    Ok(())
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
    let read = case.domain.world.domain.pass_read(target())?;
    let view = read.view();
    assert_eq!(view.host_progress.host_tick(), Some(4));
    assert_eq!(view.host_progress.simulation_time(), Some(40));
    let last: Vec<_> = view
        .members
        .iter()
        .map(|member| member.last_step_simulation_time)
        .collect();
    assert_eq!(last, vec![Some(40), Some(40)]);
    Ok(())
}

#[test]
fn a_committed_root_that_cannot_outlast_the_decision_bound_is_expired() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed(&mut case)?;
    let observation = CommunityPassObservationSuppliedV1::Reused(reference());
    let result = assembled(&mut case, &scene_at(1_000_000), observation, |_, run| {
        run.is_some()
    })?;
    assert_eq!(result, Err(Error::EvidenceExpired));
    Ok(())
}
