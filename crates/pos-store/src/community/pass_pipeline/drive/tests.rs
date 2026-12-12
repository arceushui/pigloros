//! The Run-half driver over a real initialized domain.

use pos_core::community_lifecycle::{
    CommunityAbortReasonV1 as Reason, CommunityAbortV1, CommunityBudgetQuoteV1,
    CommunityLifecycleErrorV1 as Error, CommunityOriginalProvenanceV1, CommunityScopeBindingV1,
};
use pos_core::AuthorityTrustRootSealV1;

use super::super::assemble::tests::{member_digests, members_of, Scene, STATE_LIMITS};
use super::super::{
    CommunityFixtureFailureV1, CommunityFixtureWorkerV1, CommunityPassAuthorityV1,
    CommunityPassObservationSuppliedV1, CommunityPassRunOutcomeV1, CommunityPassSuppliedV1,
};
use super::CommunityDrivenPassV1;
use crate::community::pass_planner::{CommunityPassInstallationV1, CommunityPassRequestV1};
use crate::community::pass_publish::tests::transaction::assemble_view::committed_wide;
use crate::community::pass_publish::tests::{publication, reference, Case, OPERATION};
use crate::community::pass_record::CommunityPassStatusV1;
use crate::community_initialization_fixture::{
    hash, metadata_authority, metadata_registry, other_timeline, target, Fallible, Roster, HORIZON,
};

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

fn live(case: &Case<'_>) -> bool {
    case.domain.world.domain.pass_is_live(target(), OPERATION)
}

fn driven(result: Driven) -> Fallible<CommunityDrivenPassV1> {
    result?.ok_or_else(|| "a due pass".into())
}

fn run(case: &mut Case<'_>, worker: &mut CommunityFixtureWorkerV1) -> Fallible<Driven> {
    drive(case, &Scene::standard(), worker, &mut || true)
}

#[test]
fn a_due_pass_runs_every_member_and_the_facts_are_the_reserved_records() -> TestResult {
    scene(|case| {
        let mut worker = CommunityFixtureWorkerV1::new();
        let pass = driven(run(case, &mut worker)?)?;
        let CommunityPassRunOutcomeV1::Workers(outputs) = pass.outcome else {
            return Err("workers".into());
        };
        assert_eq!(outputs.len(), 2);
        let facts = pass.facts;
        assert_eq!(facts.timeline, target());
        assert_eq!(facts.reservation_operation_id, OPERATION);
        let domain = &case.domain.world.domain;
        let record = domain.pass_record(target(), OPERATION).ok_or("a record")?;
        let reserved = &record.reserved;
        assert_eq!(
            CommunityBudgetQuoteV1::from_canonical_cbor(&facts.quote)?.digest(),
            reserved.cbq1_digest
        );
        assert_eq!(
            CommunityScopeBindingV1::from_canonical_cbor(&facts.scope_binding)?.digest(),
            reserved.csb1_digest
        );
        assert_eq!(
            CommunityOriginalProvenanceV1::from_canonical_cbor(&facts.provenance)?.digest(),
            reserved.cpv1_digest
        );
        assert_eq!(facts.generation, reserved.reservation.pass_key.generation());
        let state = domain.pass_states.get(&target()).ok_or("a state")?;
        assert_eq!(facts.generation, state.generation);
        assert_eq!(facts.selected_head, state.head);
        assert!(facts.members == reserved.members);
        let indices: Vec<usize> = facts.members.iter().map(|m| m.roster_index).collect();
        assert_eq!(indices, [0, 1]);
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        assert!(live(case));
        Ok(())
    })
}

#[test]
fn a_failed_invocation_aborts_the_pass_and_the_facts_still_come_back() -> TestResult {
    scene(|case| {
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::Invocation);
        let pass = driven(run(case, &mut worker)?)?;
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
        let pass = driven(run(case, &mut worker)?)?;
        let CommunityPassRunOutcomeV1::Aborted(receipt) = pass.outcome else {
            return Err("an Abort".into());
        };
        let abort = CommunityAbortV1::from_canonical_cbor(receipt.abort())?;
        assert!(matches!(abort.as_input().reason, Reason::AdmissionRefused));
        Ok(())
    })
}

#[test]
fn a_refused_abort_hands_back_the_facts_and_the_failures_and_ends_the_call() -> TestResult {
    scene(|case| {
        let mut denied = metadata_authority(&SEAL, metadata_registry(&SEAL)?, 0)?;
        std::mem::swap(&mut case.domain.metadata, &mut denied);
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::Invocation);
        let pass = driven(run(case, &mut worker)?)?;
        let CommunityPassRunOutcomeV1::AbortRefused(refusal) = pass.outcome else {
            return Err("a refused Abort".into());
        };
        assert_eq!(refusal.error, Error::EvidenceUnavailable);
        assert_eq!(refusal.failures.len(), 1);
        assert_eq!(pass.facts.members.len(), 2);
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        assert!(!live(case));
        assert!(case.domain.world.domain.enter_context().is_ok());
        Ok(())
    })
}

#[test]
fn a_context_closing_failure_latches_the_context_and_leaves_the_pass_live() -> TestResult {
    scene(|case| {
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(1, CommunityFixtureFailureV1::ContextClosing);
        let result = run(case, &mut worker)?;
        assert_eq!(result.err(), Some(Error::ContextClosed));
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        assert!(live(case));
        let domain = &mut case.domain.world.domain;
        domain.end_live_call(&SEAL, target(), OPERATION);
        assert!(!domain.pass_is_live(target(), OPERATION));
        assert_eq!(domain.enter_context().err(), Some(Error::ContextClosed));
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
fn a_latched_context_refuses_before_anything_is_read() -> TestResult {
    scene(|case| {
        case.domain.world.domain.enter_context()?.latch();
        let scene = Scene {
            timeline: other_timeline(),
            ..Scene::standard()
        };
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &scene, &mut worker, &mut || true)?;
        assert_eq!(result.err(), Some(Error::ContextClosed));
        assert!(worker.invoked().is_empty());
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn an_active_call_refuses_before_anything_is_read() -> TestResult {
    scene(|case| {
        let held = case.domain.world.domain.enter_context()?;
        let scene = Scene {
            timeline: other_timeline(),
            ..Scene::standard()
        };
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &scene, &mut worker, &mut || true)?;
        assert_eq!(result.err(), Some(Error::OperationActive));
        drop(held);
        assert!(worker.invoked().is_empty());
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn a_latched_context_wins_over_an_active_call() -> TestResult {
    scene(|case| {
        let held = case.domain.world.domain.enter_context()?;
        held.latch();
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = run(case, &mut worker)?;
        assert_eq!(result.err(), Some(Error::ContextClosed));
        drop(held);
        Ok(())
    })
}

#[test]
fn members_that_stepped_at_the_request_time_leave_nothing_to_drive() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed_wide(&mut case)?;
    let passes = case.domain.world.domain.pass_records.len();
    let standard = Scene::standard();
    let scene = Scene {
        request: CommunityPassRequestV1 {
            tick: 4,
            simulation_time: 40,
            ..standard.request
        },
        ..standard
    };
    let mut worker = CommunityFixtureWorkerV1::new();
    let result = drive(&mut case, &scene, &mut worker, &mut || true)?;
    assert!(matches!(result, Ok(None)));
    assert!(worker.invoked().is_empty());
    assert_eq!(case.domain.world.domain.pass_records.len(), passes);
    Ok(())
}

#[test]
fn nothing_assembled_reserves_nothing_and_runs_no_member() -> TestResult {
    scene(|case| {
        let mut worker = CommunityFixtureWorkerV1::new();
        let world = &mut case.domain.world;
        let result = world.domain.run_assembled(
            &SEAL,
            None,
            CommunityPassAuthorityV1 {
                lifecycle: &mut world.authority,
                metadata: &mut case.domain.metadata,
            },
            (&mut worker, &mut || true),
        );
        assert!(matches!(result, Ok(None)));
        assert!(worker.invoked().is_empty());
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn a_timeline_with_no_selected_state_is_unavailable() -> TestResult {
    scene(|case| {
        let scene = Scene {
            timeline: other_timeline(),
            ..Scene::standard()
        };
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &scene, &mut worker, &mut || true)?;
        assert_eq!(result.err(), Some(Error::EvidenceUnavailable));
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
        driven(run(case, &mut worker)?)?;
        let again = run(case, &mut worker)?;
        assert_eq!(again.err(), Some(Error::PassUnresolved));
        Ok(())
    })
}
