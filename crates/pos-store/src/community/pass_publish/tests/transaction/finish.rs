//! The Seal and the Commit in one call over a Reserved pass.

use pos_core::community_lifecycle::{
    CommunityDigestListV1 as Digests, CommunityGraphRootInputV1, CommunityGraphRootV1,
    CommunityLifecycleErrorV1 as Error, CommunityNativeNodeReferenceV1 as Reference,
    CommunityNativeNodeReferencesV1, CommunitySharedCountsV1,
};
use pos_core::Hash;

use super::{
    fresh_batch, graph_counts, head_digest, head_ref_of, progress_digest, publication, ready,
    target, Case, Presented, Roster, TestResult, NOW, OPERATION, REQUIRED, REVISIONS, SEAL, STEPS,
};
use crate::community::pass_record::CommunityPassStatusV1;
use crate::community::{
    CommunityAnnotationPlanV1, CommunityPassCommitReceiptV1, CommunityPassFinishV1,
    CommunitySealCandidateV1, CommunitySealInputV1,
};
use crate::community_initialization_fixture::hash;

/// The recording digest the scene's Seal binds.
const RECORDING: Hash = hash(0x63);

/// The pieces of a Seal that outlive its input.
struct Pieces {
    roots: Vec<Reference>,
    listed: Vec<Hash>,
    root_digest: Hash,
}

impl Pieces {
    fn input<'a>(&'a self, presented: &Presented) -> CommunitySealInputV1<'a> {
        CommunitySealInputV1 {
            timeline: target(),
            reservation_operation_id: OPERATION,
            candidate: CommunitySealCandidateV1 {
                invocation_step_digests: Digests::from_digests(&STEPS),
                event_draft_vector_digest: hash(0x60),
                event_draft_manifest_digest: hash(0x61),
                new_revision_digests: Digests::from_digests(&REVISIONS),
                new_member_progress_digests: Digests::from_digests(&self.listed),
                candidate_head_digest: head_digest(&presented.head),
                graph_root_digest: self.root_digest,
                factual_binding: None,
                required_node_digests: Digests::from_digests(&REQUIRED),
                additions: CommunitySharedCountsV1::default(),
                graph_counts: graph_counts(),
            },
            invocations: Vec::new(),
            retained: &[],
            graph_roots: &self.roots,
        }
    }
}

/// A Commit ready to present over a Reserved pass, and the Seal that
/// precedes it.
fn reserved(case: &mut Case<'_>) -> Result<(Presented, Pieces), Box<dyn std::error::Error>> {
    let mut presented = ready(case)?;
    let domain = &mut case.domain.world.domain;
    let record = domain
        .pass_records
        .get_mut(&(target(), OPERATION))
        .ok_or("record")?;
    record.status = CommunityPassStatusV1::Reserved;
    record.sealed_result_digest = None;
    let reservation = record.reserved.reservation;
    let horizon = record.reserved.generation_horizon_micros;
    let members = record.reserved.members.len();
    let roots: Vec<Reference> = (0_u8..)
        .take(members)
        .map(|byte| Reference {
            store_incarnation: domain.store_incarnation,
            producer_ordinal: reservation.native_producer_ordinal,
            node_ordinal: 17 + 32 * u32::from(byte),
            node_digest: hash(0xc0 + byte),
        })
        .collect();
    let root = CommunityGraphRootV1::new(CommunityGraphRootInputV1 {
        store_incarnation: domain.store_incarnation,
        timeline: target(),
        generation: reservation.pass_key.generation(),
        profile_digest: reservation.profile_digest,
        selected_head_digest: head_digest(&presented.head),
        roots: CommunityNativeNodeReferencesV1::from_references(&roots),
        graph_counts: graph_counts(),
        evidence_not_after_micros: horizon,
    })?;
    let (root_digest, root_bytes) = (root.digest(), root.to_canonical_cbor().to_vec());
    let pieces = Pieces {
        roots,
        listed: presented
            .progress
            .iter()
            .map(|bytes| progress_digest(bytes))
            .collect(),
        root_digest,
    };
    let input = pieces.input(&presented);
    let plan = domain.plan_annotations(&input)?;
    let staged = domain.stage_seal(&input, RECORDING, &plan)?;
    presented.sealed = staged.sealed().sealed_result.to_vec();
    presented.bundle = staged.sealed().dependency_bundle.to_vec();
    presented.sealed_digest = staged.sealed().result_digest;
    presented.root = root_bytes;
    presented.batch = fresh_batch(
        &presented,
        presented.generation,
        (Some(pieces.root_digest), vec![hash(0x78)]),
    )?;
    presented.effects.head_ref = head_ref_of(case, &presented)?;
    Ok((presented, pieces))
}

fn finish(
    case: &mut Case<'_>,
    (presented, pieces): (&Presented, &Pieces),
    recording: impl FnOnce(&CommunityAnnotationPlanV1) -> Result<Hash, Error>,
) -> Result<CommunityPassCommitReceiptV1, Error> {
    let context = publication(&case.profile, &case.policy).context;
    let refs = presented.refs();
    let mut commit = presented.call(context, &refs);
    commit.plaintexts.sealed_result = &[];
    commit.plaintexts.dependency_bundle = &[];
    case.domain.world.domain.seal_and_commit_pass(
        &SEAL,
        CommunityPassFinishV1 {
            seal: pieces.input(presented),
            commit,
            writer_time_micros: NOW,
        },
        recording,
    )
}

fn status(case: &Case<'_>) -> Option<CommunityPassStatusV1> {
    case.domain.world.domain.pass_status(target(), OPERATION)
}

#[test]
fn a_reserved_pass_is_sealed_and_committed_in_one_call() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let scene = reserved(&mut case)?;
    let receipt = finish(&mut case, (&scene.0, &scene.1), |_| Ok(RECORDING))?;
    let record = case
        .domain
        .world
        .domain
        .pass_record(target(), OPERATION)
        .ok_or("record")?;
    assert_eq!(status(&case), Some(CommunityPassStatusV1::Committed));
    assert_eq!(record.sealed_result_digest, Some(scene.0.sealed_digest));
    assert_eq!(
        (receipt.timeline(), receipt.reservation_operation_id()),
        (target(), OPERATION)
    );
    Ok(())
}

#[test]
fn the_seal_and_the_commit_must_name_one_pass() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (presented, pieces) = reserved(&mut case)?;
    let context = publication(&case.profile, &case.policy).context;
    let refs = presented.refs();
    let mut commit = presented.call(context, &refs);
    commit.reservation_operation_id = [0x99; 16];
    let finish = CommunityPassFinishV1 {
        seal: pieces.input(&presented),
        commit,
        writer_time_micros: NOW,
    };
    let refusal = case
        .domain
        .world
        .domain
        .seal_and_commit_pass(&SEAL, finish, |_| Ok(RECORDING))
        .err();
    assert_eq!(refusal, Some(Error::InvalidBinding));
    assert_eq!(status(&case), Some(CommunityPassStatusV1::Reserved));
    Ok(())
}

#[test]
fn a_latched_or_busy_context_refuses_before_anything_changes() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let scene = reserved(&mut case)?;
    let held = case.domain.world.domain.enter_context()?;
    assert_eq!(
        finish(&mut case, (&scene.0, &scene.1), |_| Ok(RECORDING)).err(),
        Some(Error::OperationActive)
    );
    held.latch();
    drop(held);
    assert_eq!(
        finish(&mut case, (&scene.0, &scene.1), |_| Ok(RECORDING)).err(),
        Some(Error::ContextClosed)
    );
    assert_eq!(status(&case), Some(CommunityPassStatusV1::Reserved));
    Ok(())
}

#[test]
fn roots_that_are_not_the_candidates_refuse_the_seal() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (presented, mut pieces) = reserved(&mut case)?;
    pieces.root_digest = hash(0xee);
    assert_eq!(
        finish(&mut case, (&presented, &pieces), |_| Ok(RECORDING)).err(),
        Some(Error::InvalidBinding)
    );
    assert_eq!(status(&case), Some(CommunityPassStatusV1::Reserved));
    Ok(())
}

#[test]
fn a_recording_the_caller_cannot_build_leaves_the_pass_reserved() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let scene = reserved(&mut case)?;
    assert_eq!(
        finish(&mut case, (&scene.0, &scene.1), |_| Err(
            Error::BoundsExceeded
        ))
        .err(),
        Some(Error::BoundsExceeded)
    );
    assert_eq!(status(&case), Some(CommunityPassStatusV1::Reserved));
    Ok(())
}

#[test]
fn a_refused_commit_leaves_the_pass_sealed_and_the_call_can_be_retried() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (mut presented, pieces) = reserved(&mut case)?;
    let metadata = presented.metadata.take();
    assert_eq!(
        finish(&mut case, (&presented, &pieces), |_| Ok(RECORDING)).err(),
        Some(Error::EvidenceUnavailable)
    );
    assert_eq!(status(&case), Some(CommunityPassStatusV1::Sealed));
    presented.metadata = metadata;
    finish(&mut case, (&presented, &pieces), |_| Ok(RECORDING))?;
    assert_eq!(status(&case), Some(CommunityPassStatusV1::Committed));
    Ok(())
}
