//! The pipeline from the guard to the end of the worker loop, over a real
//! initialized domain, the Reserve writer and the failure Abort.

use pos_core::community_lifecycle::{
    CommunityAbortReasonV1 as Reason, CommunityAbortV1, CommunityArtifactOperationV1,
    CommunityBudgetQuoteInputV1, CommunityBudgetQuoteV1, CommunityDueMemberBudgetV1,
    CommunityHostProgressV1, CommunityLifecycleErrorV1 as Error,
    CommunityOriginalProvenanceInputV1, CommunityOriginalProvenanceV1, CommunityPassKeyV1,
    CommunityPreparedInvocationV1, CommunityScopeBindingInputV1, CommunityScopeBindingV1,
    CommunityScopeCoverageRowsV1, CommunityScopeMembersV1, CommunitySharedCountsV1,
    CommunityTypedInputRefsV1,
};
use pos_core::AuthorityTrustRootSealV1;

use super::super::tests::{closes_at, declared, prepared, request};
use super::super::{CommunityFixtureFailureV1, CommunityFixtureWorkerV1};
use super::{
    CommunityPassAbortInputV1, CommunityPassAuthorityV1, CommunityPassPlanInputV1,
    CommunityPassReserveV1, CommunityPassRunOutcomeV1, CommunityPassRunV1,
};
use crate::community::pass_abort::CommunityPassAbortScopeV1;
use crate::community::pass_planner::{
    CommunityPassInstallationV1, CommunityPassMemberViewV1, CommunityPassObservationUseV1,
    CommunityPassRequestV1, CommunityPassStepInputsV1, CommunityPassViewV1,
};
use crate::community::pass_publish::tests::{publication, reference, Case, OPERATION, SAMPLE};
use crate::community::pass_record::CommunityPassStatusV1;
use crate::community_initialization_fixture::{
    hash, target, Fallible, Roster, GENERATION, HORIZON, INCARNATION,
};

/// The trust-root seal of the test composition.
const SEAL: AuthorityTrustRootSealV1 = AuthorityTrustRootSealV1::for_composition_root();

type TestResult = Fallible<()>;

/// The CMB1 digests of the two due members, which the Reserve facts name.
const MEMBERS: [u8; 2] = [100, 101];

/// The pass scope bytes a live call holds.
struct ScopeBytes {
    csb1: Vec<u8>,
    cpv1: Vec<u8>,
    cbq1: Vec<u8>,
    digests: [pos_core::Hash; 3],
}

impl ScopeBytes {
    fn new(profile_digest: pos_core::Hash) -> Fallible<Self> {
        let operation =
            CommunityArtifactOperationV1::Pass(CommunityPassKeyV1::new(target(), GENERATION, 7)?);
        let quote = CommunityBudgetQuoteV1::new(CommunityBudgetQuoteInputV1 {
            timeline: target(),
            generation: GENERATION,
            profile_digest,
            prior_shared_counts: CommunitySharedCountsV1 {
                nodes: 0,
                edges: 0,
                declared_inputs: 0,
                encoded_record_bytes: 0,
            },
            due_members: vec![CommunityDueMemberBudgetV1 {
                member_binding_digest: hash(MEMBERS[0]),
                negotiated_tuple_digest: hash(88),
            }],
            maximum_required_nodes: 0,
            maximum_required_edges: 0,
            maximum_required_bytes: 16_384,
        })?;
        let scope = CommunityScopeBindingV1::new(CommunityScopeBindingInputV1 {
            store_incarnation: INCARNATION,
            timeline: target(),
            generation: GENERATION,
            operation,
            input_identity: hash(90),
            coverage_rows: CommunityScopeCoverageRowsV1::from_rows(&[]),
            scope_members: CommunityScopeMembersV1::from_members(&[]),
            policy_revision: hash(91),
            evidence_not_after_micros: HORIZON,
        })?;
        let provenance = CommunityOriginalProvenanceV1::new(CommunityOriginalProvenanceInputV1 {
            store_incarnation: INCARNATION,
            timeline: target(),
            generation: GENERATION,
            operation,
            input_identity: hash(90),
            scope_binding_digest: scope.digest(),
            source_root_refs: CommunityTypedInputRefsV1::from_references(&[]),
            rule_bundle_digest: hash(92),
            budget_identity: quote.digest(),
            evidence_not_after_micros: HORIZON,
        })?;
        Ok(Self {
            csb1: scope.to_canonical_cbor().to_vec(),
            cpv1: provenance.to_canonical_cbor().to_vec(),
            cbq1: quote.to_canonical_cbor().to_vec(),
            digests: [quote.digest(), scope.digest(), provenance.digest()],
        })
    }

    fn scope(&self) -> CommunityPassAbortScopeV1<'_> {
        CommunityPassAbortScopeV1 {
            csb1: &self.csb1,
            cpv1: &self.cpv1,
            cbq1: &self.cbq1,
        }
    }
}

/// What a call reads that is not the domain's: T's selected state, the
/// members' invocations and the failure Abort's inputs.
struct Parts {
    progress: CommunityHostProgressV1,
    members: Vec<CommunityPassMemberViewV1>,
    prepared: [CommunityPreparedInvocationV1<'static>; 2],
    bytes: ScopeBytes,
    control_ids: Vec<[u8; 16]>,
    unresolved: bool,
    steps: usize,
}

fn generation(case: &Case<'_>) -> Fallible<[u8; 16]> {
    Ok(case
        .domain
        .world
        .domain
        .pass_states
        .get(&target())
        .ok_or("state")?
        .generation)
}

fn progress(case: &Case<'_>) -> Fallible<CommunityHostProgressV1> {
    Ok(CommunityHostProgressV1::new(
        target(),
        generation(case)?,
        None,
        None,
    )?)
}

fn member_views() -> Vec<CommunityPassMemberViewV1> {
    MEMBERS
        .iter()
        .map(|member| CommunityPassMemberViewV1 {
            member_binding_digest: hash(*member),
            last_step_simulation_time: None,
        })
        .collect()
}

fn prepared_pair() -> Fallible<[CommunityPreparedInvocationV1<'static>; 2]> {
    Ok([prepared(MEMBERS[0])?, prepared(MEMBERS[1])?])
}

impl Parts {
    fn new(case: &Case<'_>) -> Fallible<Self> {
        Ok(Self {
            progress: progress(case)?,
            members: member_views(),
            prepared: prepared_pair()?,
            bytes: ScopeBytes::new(case.profile.digest())?,
            control_ids: vec![[0x71; 16], [0x72; 16]],
            unresolved: false,
            steps: 2,
        })
    }
}

/// One call of `run_pass` over `case`.
fn drive<W: super::CommunityPassWorkerV1>(
    case: &mut Case<'_>,
    parts: &Parts,
    worker: &mut W,
    gate: &mut impl FnMut() -> bool,
) -> Fallible<Result<CommunityPassRunOutcomeV1, Error>> {
    let mut input = case.input(OPERATION)?;
    input.pass.cbq1_digest = parts.bytes.digests[0];
    input.pass.csb1_digest = parts.bytes.digests[1];
    input.pass.cpv1_digest = parts.bytes.digests[2];
    Ok(drive_with(case, parts, input, worker, gate))
}

fn drive_with<W: super::CommunityPassWorkerV1>(
    case: &mut Case<'_>,
    parts: &Parts,
    input: crate::community::pass_writer::CommunityReserveInputV1,
    worker: &mut W,
    gate: &mut impl FnMut() -> bool,
) -> Result<CommunityPassRunOutcomeV1, Error> {
    let Case {
        domain,
        profile,
        policy,
        ..
    } = case;
    let steps: Vec<CommunityPassStepInputsV1<'_>> = parts
        .prepared
        .iter()
        .take(parts.steps)
        .map(|prepared| CommunityPassStepInputsV1 {
            prepared_invocation: *prepared.as_input(),
            step_inputs: &[],
            consumes_minted_observation: false,
        })
        .collect();
    let requests = [
        request(0, &parts.prepared[0]),
        request(1, &parts.prepared[1]),
    ];
    let view = CommunityPassViewV1 {
        host_progress: &parts.progress,
        members: &parts.members,
        operation_active: false,
        unresolved_pass: parts.unresolved,
        selected_root_not_after_micros: HORIZON,
    };
    let run = CommunityPassRunV1 {
        plan: CommunityPassPlanInputV1 {
            installation: CommunityPassInstallationV1 {
                profile,
                state_limit_bytes: &[100, 100],
            },
            view,
            request: CommunityPassRequestV1 {
                tick: 1,
                simulation_time: 10,
                reservation_sample_micros: SAMPLE,
            },
            steps: &steps,
            observation: CommunityPassObservationUseV1::Reused(reference()),
        },
        reserve: CommunityPassReserveV1 {
            input,
            publication: publication(profile, policy),
            observation: None,
        },
        requests: &requests,
        abort: CommunityPassAbortInputV1 {
            scope: parts.bytes.scope(),
            control_operation_ids: &parts.control_ids,
        },
    };
    let world = &mut domain.world;
    world.domain.run_pass(
        &SEAL,
        run,
        CommunityPassAuthorityV1 {
            lifecycle: &mut world.authority,
            metadata: &mut domain.metadata,
        },
        worker,
        gate,
    )
}

fn status(case: &Case<'_>) -> Option<CommunityPassStatusV1> {
    case.domain.world.domain.pass_status(target(), OPERATION)
}

fn live(case: &Case<'_>) -> bool {
    case.domain.world.domain.pass_is_live(target(), OPERATION)
}

/// Run `check` over a fresh case and its parts.
fn scene(check: impl FnOnce(&mut Case<'_>, Parts) -> TestResult) -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    case.install(HORIZON, HORIZON);
    let parts = Parts::new(&case)?;
    check(&mut case, parts)
}

/// The reason of the CAB1 of an Aborted outcome.
fn abort_reason(outcome: CommunityPassRunOutcomeV1) -> Fallible<Reason> {
    match outcome {
        CommunityPassRunOutcomeV1::Aborted(receipt) => {
            Ok(CommunityAbortV1::from_canonical_cbor(receipt.abort())?
                .as_input()
                .reason)
        }
        _ => Err("an Abort".into()),
    }
}

fn always() -> impl FnMut() -> bool {
    || true
}

#[test]
fn every_due_member_runs_and_the_pass_stays_reserved() -> TestResult {
    scene(|case, parts| {
        let mut worker = CommunityFixtureWorkerV1::new();
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        let CommunityPassRunOutcomeV1::Workers(outputs) = outcome else {
            return Err("workers".into());
        };
        assert_eq!(outputs.len(), 2);
        assert_eq!(worker.invoked(), [0, 1]);
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        assert!(live(case));
        Ok(())
    })
}

#[test]
fn no_due_member_reserves_nothing() -> TestResult {
    scene(|case, mut parts| {
        for member in &mut parts.members {
            member.last_step_simulation_time = Some(10);
        }
        let mut worker = CommunityFixtureWorkerV1::new();
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        assert!(matches!(outcome, CommunityPassRunOutcomeV1::NoPass));
        assert!(worker.invoked().is_empty());
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn a_failed_invocation_aborts_the_pass_and_the_later_member_still_runs() -> TestResult {
    scene(|case, parts| {
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::Invocation);
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        assert_eq!(worker.invoked(), [0, 1]);
        assert!(matches!(
            abort_reason(outcome)?,
            Reason::ValidatedInvocationFailure
        ));
        assert_eq!(status(case), Some(CommunityPassStatusV1::Aborted));
        assert!(!live(case));
        Ok(())
    })
}

#[test]
fn a_guest_declared_failure_aborts_the_pass() -> TestResult {
    scene(|case, parts| {
        let failure = CommunityFixtureFailureV1::GuestDeclared(declared(None));
        let mut worker = CommunityFixtureWorkerV1::new().failing(1, failure);
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        assert!(matches!(
            abort_reason(outcome)?,
            Reason::ValidatedInvocationFailure
        ));
        assert_eq!(status(case), Some(CommunityPassStatusV1::Aborted));
        Ok(())
    })
}

#[test]
fn a_launch_refusal_aborts_the_pass_with_its_own_reason() -> TestResult {
    scene(|case, parts| {
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::Launch);
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        assert_eq!(worker.invoked(), [0]);
        assert!(matches!(abort_reason(outcome)?, Reason::AdmissionRefused));
        assert_eq!(status(case), Some(CommunityPassStatusV1::Aborted));
        Ok(())
    })
}

#[test]
fn a_refusal_after_a_failed_invocation_leaves_the_failed_invocation() -> TestResult {
    scene(|case, parts| {
        let mut worker = CommunityFixtureWorkerV1::new()
            .failing(0, CommunityFixtureFailureV1::Invocation)
            .failing(1, CommunityFixtureFailureV1::Launch);
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        assert_eq!(worker.invoked(), [0, 1]);
        assert!(matches!(
            abort_reason(outcome)?,
            Reason::ValidatedInvocationFailure
        ));
        Ok(())
    })
}

#[test]
fn a_failure_that_quarantines_a_member_needs_its_control_identity() -> TestResult {
    scene(|case, mut parts| {
        parts.control_ids.clear();
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::Invocation);
        let result = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        Ok(())
    })
}

#[test]
fn a_failure_that_records_nothing_latches_the_context() -> TestResult {
    scene(|case, parts| {
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::ContextClosing);
        let result = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(result.err(), Some(Error::ContextClosed));
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        let mut later = CommunityFixtureWorkerV1::new();
        let again = drive(case, &parts, &mut later, &mut always())?;
        assert_eq!(again.err(), Some(Error::ContextClosed));
        assert!(later.invoked().is_empty());
        Ok(())
    })
}

#[test]
fn a_gate_that_fails_latches_the_context_before_any_delivery() -> TestResult {
    scene(|case, parts| {
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut closes_at(1))?;
        assert_eq!(result.err(), Some(Error::ContextClosed));
        assert!(worker.invoked().is_empty());
        let enter = case.domain.world.domain.enter_context();
        assert_eq!(enter.err(), Some(Error::ContextClosed));
        Ok(())
    })
}

#[test]
fn the_guard_gives_17_before_15() -> TestResult {
    scene(|case, parts| {
        let held = case.domain.world.domain.enter_context()?;
        let mut worker = CommunityFixtureWorkerV1::new();
        let busy = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(busy.err(), Some(Error::OperationActive));
        held.latch();
        let closed = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(closed.err(), Some(Error::ContextClosed));
        assert!(worker.invoked().is_empty());
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn the_planner_refuses_before_anything_is_reserved() -> TestResult {
    scene(|case, mut parts| {
        parts.unresolved = true;
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(result.err(), Some(Error::PassUnresolved));
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn the_admission_refuses_a_full_retained_outcome_cap() -> TestResult {
    scene(|case, parts| {
        let domain = &mut case.domain.world.domain;
        let state = domain.pass_states.get_mut(&target()).ok_or("state")?;
        state
            .generations
            .entry(state.generation)
            .or_default()
            .outcomes = pos_core::community_lifecycle::COMMUNITY_RETAINED_PASS_OUTCOMES_V1;
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(result.err(), Some(Error::CapacityExhausted));
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn the_quote_refuses_steps_that_do_not_cover_the_due_set() -> TestResult {
    scene(|case, mut parts| {
        parts.steps = 1;
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn the_reserve_writer_refuses_facts_it_cannot_check() -> TestResult {
    scene(|case, parts| {
        let mut input = case.input(OPERATION)?;
        input.pass.trace_rows += 1;
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive_with(case, &parts, input, &mut worker, &mut always());
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        assert!(worker.invoked().is_empty());
        Ok(())
    })
}
