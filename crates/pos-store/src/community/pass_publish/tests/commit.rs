//! A Reserve that publishes its records, then a Commit of that pass: the
//! Commit leaves T's selected view at the head it selects and closes both
//! keys the Reserve provisioned.

use pos_core::community_lifecycle::{
    CommunityArtifactKindV1, CommunityArtifactOperationV1, CommunityArtifactPurposeV1,
    CommunityKeyIntentInputV1, CommunityMaterializationReferenceV1, CommunityMemberSlotsV1,
    CommunityMetadataSchemaV1, CommunityPassFrontierV1, CommunityRecordKindsV1,
    CommunitySharedCountsV1,
};
use pos_core::{ErasureArtifactClassV1, Hash};

use super::abort::seals;
use super::{
    publication, target, Case, Fallible, Roster, TestResult, FAILURE, HORIZON, METADATA, OPERATION,
    SEAL,
};
use crate::community::pass_writer::CommunityCommitInputV1;
use crate::community::private_hash::scope_set_digest;
use crate::community::sealer::SealedMetadataV1;
use crate::community::vault::VaultKeyV1;
use crate::community_initialization_fixture::hash;

/// One record sealed under the key `id` with the Reserve's cover.
fn probe(case: &mut Case<'_>, id: [u8; 16]) -> Fallible<SealedMetadataV1> {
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
    )?)
}

/// Whether the key `id` still opens `sealed`.
fn opens(case: &Case<'_>, id: [u8; 16], sealed: &SealedMetadataV1) -> Fallible<bool> {
    let vault = case.domain.world.domain.keys.get(&id).ok_or("key")?;
    Ok(vault
        .open(sealed)
        .is_ok_and(|opened| opened.as_slice() == b"probe"))
}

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
    assert!(seals(&mut case, METADATA)?);
    assert!(seals(&mut case, FAILURE)?);
    let sealed = [probe(&mut case, METADATA)?, probe(&mut case, FAILURE)?];

    let input = commit(&case, 0x77)?;
    let domain = &mut case.domain.world.domain;
    let staged = domain.stage_commit(input)?;
    domain.apply_commit(&SEAL, staged)?;

    assert!(!seals(&mut case, METADATA)?);
    assert!(!seals(&mut case, FAILURE)?);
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

/// The cohort keys the Reserve published close with the Commit too.
#[test]
fn a_commit_closes_the_cohort_keys_of_its_reserve() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let staged = case.stage(OPERATION)?;
    let pass_key = staged.record.reserved.reservation.pass_key;
    let publication = publication(&case.profile, &case.policy);
    let spare = [0x73; 16];
    let key = VaultKeyV1::provision(CommunityKeyIntentInputV1 {
        protection_operation_id: spare,
        parent_operation: CommunityArtifactOperationV1::Pass(pass_key),
        timeline: target(),
        generation: pass_key.generation(),
        purpose: CommunityArtifactPurposeV1::LifecycleControl,
        scope_set_digest: scope_set_digest(&[0x80]),
        evidence_not_after_micros: HORIZON,
        allowed_record_kinds: CommunityRecordKindsV1::empty()
            .with(CommunityArtifactKindV1::LifecycleControl),
        member_slots: CommunityMemberSlotsV1::empty(),
        material_fingerprint: Hash::zero(),
        authority_request_digest: hash(0x45),
    })?;
    let domain = &mut case.domain.world.domain;
    domain.publish_reserved_pass(&SEAL, staged, publication, None)?;
    domain.keys.insert(spare, key);
    domain.retain_reserve_cohort_keys_for_test((target(), OPERATION), vec![spare]);
    assert!(seals(&mut case, spare)?);
    let sealed = probe(&mut case, spare)?;

    let input = commit(&case, 0x77)?;
    let domain = &mut case.domain.world.domain;
    let staged = domain.stage_commit(input)?;
    domain.apply_commit(&SEAL, staged)?;
    assert!(!seals(&mut case, spare)?);
    assert!(opens(&case, spare, &sealed)?);
    Ok(())
}
