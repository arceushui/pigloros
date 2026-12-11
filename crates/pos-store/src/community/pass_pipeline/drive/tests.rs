//! The Run-half driver over a real initialized domain.

use pos_core::community_lifecycle::{
    CommunityAbortReasonV1 as Reason, CommunityAbortV1, CommunityLifecycleErrorV1 as Error,
};
use pos_core::AuthorityTrustRootSealV1;

use super::super::assemble::tests::{member_digests, members_of, Scene, STATE_LIMITS};
use super::super::{
    CommunityFixtureFailureV1, CommunityFixtureWorkerV1, CommunityPassAuthorityV1,
    CommunityPassObservationSuppliedV1, CommunityPassRunOutcomeV1, CommunityPassSuppliedV1,
};
use super::CommunityDrivenPassV1;
use crate::community::pass_planner::{CommunityPassInstallationV1, CommunityPassRequestV1};
use crate::community::pass_publish::tests::{publication, reference, Case, OPERATION};
use crate::community::pass_record::CommunityPassStatusV1;
use crate::community_initialization_fixture::{hash, target, Fallible, Roster, HORIZON};

const SEAL: AuthorityTrustRootSealV1 = AuthorityTrustRootSealV1::for_composition_root();

type TestResult = Fallible<()>;
type Driven = Result<Option<CommunityDrivenPassV1>, Error>;

/// One call of the driver over `scene`, with `gate` and `worker`.
fn drive(
    case: &mut Case<'_>,
    scene: &Scene,
    worker: &mut CommunityFixtureWorkerV1,
    gate: &mut impl FnMut() -> bool,
) -> Fallible<Driven> {
    let Case {
        domain,
        profile,
        policy,
        ..
    } = case;
    let digests = member_digests(&domain.world.domain)?;
    let members = members_of(&digests, scene)?;
    let publication = publication(profile, policy);
    let supplied = CommunityPassSuppliedV1 {
        installation: CommunityPassInstallationV1 {
            profile,
            state_limit_bytes: &STATE_LIMITS,
        },
        context: publication.context,
        timeline: scene.timeline,
        request: scene.request,
        reservation_operation_id: OPERATION,
        metadata_request_digest: publication.metadata_request_digest,
        roster_digest: hash(81),
        authority_request_digest: hash(88),
        source_closure_digest: hash(89),
        requested_evidence_horizon: 1_001,
        metadata_key: [0x61; 16],
        failure_cohort_key: [0x62; 16],
        trace_cohort_keys: [[0x65; 16], [0x66; 16]],
        members: &members,
        control_operation_ids: &scene.control,
    };
    let observation = CommunityPassObservationSuppliedV1::Reused(reference());
    let world = &mut domain.world;
    Ok(world.domain.drive_pass(
        &SEAL,
        (supplied, observation),
        CommunityPassAuthorityV1 {
            lifecycle: &mut world.authority,
            metadata: &mut domain.metadata,
        },
        (worker, gate),
    ))
}

fn scene(check: impl FnOnce(&mut Case<'_>) -> TestResult) -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    case.install(HORIZON, HORIZON);
    check(&mut case)
}

fn status(case: &Case<'_>) -> Option<CommunityPassStatusV1> {
    case.domain.world.domain.pass_status(target(), OPERATION)
}

fn driven(result: Driven) -> Fallible<CommunityDrivenPassV1> {
    result?.ok_or_else(|| "a due pass".into())
}

#[test]
fn a_due_pass_runs_every_member_and_hands_the_finish_side_its_facts() -> TestResult {
    scene(|case| {
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &Scene::standard(), &mut worker, &mut || true)?;
        let pass = driven(result)?;
        let CommunityPassRunOutcomeV1::Workers(outputs) = pass.outcome else {
            return Err("workers".into());
        };
        assert_eq!(outputs.len(), 2);
        let facts = pass.facts;
        assert_eq!(facts.timeline, target());
        assert_eq!(facts.reservation_operation_id, OPERATION);
        let indices: Vec<usize> = facts.members.iter().map(|m| m.roster_index).collect();
        assert_eq!(indices, [0, 1]);
        assert!(!facts.quote.is_empty());
        assert!(!facts.scope_binding.is_empty());
        assert!(!facts.provenance.is_empty());
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        assert!(case.domain.world.domain.pass_is_live(target(), OPERATION));
        Ok(())
    })
}

#[test]
fn a_failed_invocation_aborts_the_pass_and_the_facts_still_come_back() -> TestResult {
    scene(|case| {
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::Invocation);
        let pass = driven(drive(case, &Scene::standard(), &mut worker, &mut || true)?)?;
        let CommunityPassRunOutcomeV1::Aborted(receipt) = pass.outcome else {
            return Err("an Abort".into());
        };
        let abort = CommunityAbortV1::from_canonical_cbor(receipt.abort())?;
        assert!(matches!(
            abort.as_input().reason,
            Reason::ValidatedInvocationFailure
        ));
        assert_eq!(pass.facts.members.len(), 2);
        assert_eq!(status(case), Some(CommunityPassStatusV1::Aborted));
        Ok(())
    })
}

#[test]
fn a_launch_refusal_aborts_the_pass_with_its_own_reason() -> TestResult {
    scene(|case| {
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::Launch);
        let pass = driven(drive(case, &Scene::standard(), &mut worker, &mut || true)?)?;
        let CommunityPassRunOutcomeV1::Aborted(receipt) = pass.outcome else {
            return Err("an Abort".into());
        };
        let abort = CommunityAbortV1::from_canonical_cbor(receipt.abort())?;
        assert!(matches!(abort.as_input().reason, Reason::AdmissionRefused));
        Ok(())
    })
}

#[test]
fn a_context_closing_failure_latches_the_context() -> TestResult {
    scene(|case| {
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(1, CommunityFixtureFailureV1::ContextClosing);
        let result = drive(case, &Scene::standard(), &mut worker, &mut || true)?;
        assert_eq!(result.err(), Some(Error::ContextClosed));
        Ok(())
    })
}

#[test]
fn a_gate_that_is_lost_closes_the_context_before_any_member_runs() -> TestResult {
    scene(|case| {
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &Scene::standard(), &mut worker, &mut || false)?;
        assert_eq!(result.err(), Some(Error::ContextClosed));
        assert!(worker.invoked().is_empty());
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn a_due_member_without_a_supplied_step_is_refused_before_a_reserve() -> TestResult {
    scene(|case| {
        let scene = Scene {
            steps: vec![0],
            ..Scene::standard()
        };
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &scene, &mut worker, &mut || true)?;
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert!(worker.invoked().is_empty());
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn a_stale_request_is_refused_by_the_planner() -> TestResult {
    scene(|case| {
        let scene = Scene {
            request: CommunityPassRequestV1 {
                reservation_sample_micros: HORIZON,
                ..Scene::standard().request
            },
            ..Scene::standard()
        };
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &scene, &mut worker, &mut || true)?;
        assert_eq!(result.err(), Some(Error::EvidenceExpired));
        Ok(())
    })
}

#[test]
fn a_pass_left_reserved_refuses_the_next_call() -> TestResult {
    scene(|case| {
        let mut worker = CommunityFixtureWorkerV1::new();
        driven(drive(case, &Scene::standard(), &mut worker, &mut || true)?)?;
        let again = drive(case, &Scene::standard(), &mut worker, &mut || true)?;
        assert_eq!(again.err(), Some(Error::PassUnresolved));
        Ok(())
    })
}
