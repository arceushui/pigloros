//! A Reserve that publishes its records, then a Commit of that pass: the
//! Commit leaves T's selected view at the head it selects and closes the
//! pass metadata key, the failure cohort key and every cohort key the
//! Reserve published.

use pos_core::community_lifecycle::{
    CommunityLifecycleErrorV1 as Error, CommunityMaterializationReferenceV1,
    CommunityMetadataSchemaV1, CommunityPassFrontierV1, CommunitySharedCountsV1,
};
use pos_core::ErasureArtifactClassV1;

use super::materialization::published_key_ids;
use super::{
    publication, target, Case, Fallible, Roster, TestResult, FAILURE, HORIZON, METADATA, OPERATION,
    SEAL,
};
use crate::community::pass_writer::CommunityCommitInputV1;
use crate::community::sealer::SealedMetadataV1;
use crate::community_initialization_fixture::hash;

/// One record sealed under the key `id` with the Reserve's cover, or the
/// key's refusal.
fn try_seal(case: &mut Case<'_>, id: [u8; 16]) -> Fallible<Result<SealedMetadataV1, Error>> {
    let domain = &mut case.domain.world.domain;
    let generation = domain.pass_states.get(&target()).ok_or("state")?.generation;
    let scope = super::super::reserve_scope(
        domain.store_incarnation,
        (target(), generation),
        domain.keys.get(&METADATA).ok_or("metadata key")?,
        HORIZON,
    )?;
    Ok(domain.keys.get_mut(&id).ok_or("key")?.seal(
        &scope,
        CommunityMetadataSchemaV1::Cab1,
        b"probe",
    ))
}

/// One record sealed under the open key `id`.
fn probe(case: &mut Case<'_>, id: [u8; 16]) -> Fallible<SealedMetadataV1> {
    Ok(try_seal(case, id)??)
}

/// Whether the key `id` still opens `sealed`.
fn opens(case: &Case<'_>, id: [u8; 16], sealed: &SealedMetadataV1) -> Fallible<bool> {
    let vault = case.domain.world.domain.keys.get(&id).ok_or("key")?;
    Ok(vault
        .open(sealed)
        .is_ok_and(|opened| opened.as_slice() == b"probe"))
}

/// A Commit of the published pass that binds no row and selects `head`.
pub(super) fn commit(
    case: &Case<'_>,
    head: u8,
) -> Result<CommunityCommitInputV1, Box<dyn std::error::Error>> {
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

/// After a Commit the pass metadata key and the failure cohort key refuse to
/// encrypt but still open what they sealed, T's selected view is the committed head with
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
        .publish_reserved_pass(&SEAL, staged, publication, None)?;
    let sealed = [probe(&mut case, METADATA)?, probe(&mut case, FAILURE)?];

    let input = commit(&case, 0x77)?;
    let domain = &mut case.domain.world.domain;
    let staged = domain.stage_commit(input)?;
    domain.apply_commit(&SEAL, staged)?;

    for id in [METADATA, FAILURE] {
        assert_eq!(
            try_seal(&mut case, id)?.err(),
            Some(Error::CapacityExhausted)
        );
    }
    assert!(opens(&case, METADATA, &sealed[0])?);
    assert!(opens(&case, FAILURE, &sealed[1])?);
    let domain = &case.domain.world.domain;
    assert_eq!(domain.registration_closure(target()), vec![hash(0x78)]);
    assert_eq!(domain.committed_host_tick(target()), 4);
    let view = domain.agreed_view(target()).ok_or("selected view")?;
    assert_eq!(view.head_digest, hash(0x77));
    assert!(view.frontier == CommunityPassFrontierV1::Committed(pass_key));
    assert!(view.head_ref == commit(&case, 0x77)?.head_ref);
    Ok(())
}

/// The cohort keys of a Reserve that minted a materialization close with
/// the Commit, and still open what they sealed.
#[test]
fn a_commit_closes_the_cohort_keys_of_the_minted_materialization() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let ids = published_key_ids(&mut case, &rows)?;
    assert_eq!(ids.len(), 2);
    let sealed = [probe(&mut case, ids[0])?, probe(&mut case, ids[1])?];

    let input = commit(&case, 0x77)?;
    let domain = &mut case.domain.world.domain;
    let staged = domain.stage_commit(input)?;
    domain.apply_commit(&SEAL, staged)?;
    for (id, sealed) in ids.iter().zip(&sealed) {
        assert_eq!(
            try_seal(&mut case, *id)?.err(),
            Some(Error::CapacityExhausted)
        );
        assert!(opens(&case, *id, sealed)?);
    }
    Ok(())
}
