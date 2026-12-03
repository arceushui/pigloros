//! A Reserve that publishes its records, then a Commit of that pass: the
//! Commit leaves T's selected view at the head it selects and closes both
//! keys the Reserve provisioned.

use pos_core::community_lifecycle::{
    CommunityMaterializationReferenceV1, CommunityPassFrontierV1, CommunitySharedCountsV1,
};
use pos_core::ErasureArtifactClassV1;

use super::abort::seals;
use super::{publication, target, Case, Roster, TestResult, FAILURE, METADATA, OPERATION, SEAL};
use crate::community::pass_writer::CommunityCommitInputV1;
use crate::community_initialization_fixture::hash;

/// A Commit of the published pass that binds no row and selects `head`.
fn commit(case: &Case<'_>, head: u8) -> Result<CommunityCommitInputV1, Box<dyn std::error::Error>> {
    let state = case
        .domain
        .world
        .domain
        .pass_states
        .get(&target())
        .ok_or("state")?;
    Ok(CommunityCommitInputV1 {
        timeline: target(),
        reservation_operation_id: OPERATION,
        selected_head: hash(head),
        graph: state.graph,
        additions: CommunitySharedCountsV1::default(),
        annotations: 0,
        closure: Vec::new(),
        observation: None,
        bound_rows: 0,
        scope_rows: Vec::new(),
        registration_closure: vec![hash(0x78)],
        head_ref: CommunityMaterializationReferenceV1 {
            owner_reference: hash(0x71),
            artifact_class: ErasureArtifactClassV1::TimelineReplay,
            object_address: hash(0x72),
            artifact_digest: hash(0x73),
            registration_address: hash(0x74),
            attestation_address: hash(0x75),
        },
        host_tick: 4,
    })
}

/// R16.3 and R16.5(4): after a Commit the pass metadata key and the failure
/// cohort key refuse to encrypt, T's selected view is the committed head with
/// the pass as its frontier, and its registration closure and Tick are the
/// Commit's.
#[test]
fn a_commit_closes_both_keys_and_moves_the_selected_view() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let staged = case.stage(OPERATION)?;
    let pass_key = staged.record.reserved.reservation.pass_key;
    let publication = publication(&case.profile, &case.policy);
    case.domain
        .world
        .domain
        .publish_reserved_pass(&SEAL, staged, publication)?;
    assert!(seals(&mut case, METADATA)?);
    assert!(seals(&mut case, FAILURE)?);
    let before = case.domain.world.domain.registration_closure(target());
    assert!(!before.is_empty());
    assert!(!before.contains(&hash(0x78)));

    let input = commit(&case, 0x77)?;
    let domain = &mut case.domain.world.domain;
    let staged = domain.stage_commit(input)?;
    domain.apply_commit(&SEAL, staged)?;

    assert!(!seals(&mut case, METADATA)?);
    assert!(!seals(&mut case, FAILURE)?);
    let domain = &case.domain.world.domain;
    assert_eq!(domain.registration_closure(target()), vec![hash(0x78)]);
    assert_eq!(domain.committed_host_tick(target()), 4);
    let view = domain.agreed_view(target()).ok_or("selected view")?;
    assert_eq!(view.head_digest, hash(0x77));
    assert!(view.frontier == CommunityPassFrontierV1::Committed(pass_key));
    assert!(view.head_ref == commit(&case, 0x77)?.head_ref);
    Ok(())
}
