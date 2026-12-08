//! The pipeline from the guard to the end of the worker loop, over a real
//! initialized domain, the Reserve writer and the failure Abort.

use pos_core::community_lifecycle::{
    CommunityAbortReasonV1 as Reason, CommunityAbortV1, CommunityArtifactOperationV1,
    CommunityBudgetQuoteV1, CommunityHostProgressV1, CommunityLifecycleErrorV1 as Error,
    CommunityOriginalProvenanceInputV1, CommunityOriginalProvenanceV1, CommunityPassKeyV1,
    CommunityPreparedInvocationV1, CommunityScopeBindingInputV1, CommunityScopeBindingV1,
    CommunityScopeCoverageRowsV1, CommunityScopeMembersV1, CommunityTypedInputRefsV1,
};
use pos_core::AuthorityTrustRootSealV1;

use super::super::tests::{closes_at, declared, prepared, request};
use super::super::{CommunityFixtureFailureV1, CommunityFixtureWorkerV1};
use super::{
    CommunityPassAbortInputV1, CommunityPassAuthorityV1, CommunityPassPlanInputV1,
    CommunityPassReserveV1, CommunityPassRunOutcomeV1, CommunityPassRunV1,
};
use crate::community::pass_abort::{
    CommunityObservedFailureV1, CommunityPassAbortFailureCallV1, CommunityPassAbortFailureInputV1,
    CommunityPassAbortFailureV1, CommunityPassAbortScopeV1,
};
use crate::community::pass_planner::tests::minted_sources;
use crate::community::pass_planner::{
    plan_community_pass_v1, CommunityPassInstallationV1, CommunityPassMemberViewV1,
    CommunityPassObservationUseV1, CommunityPassPlanV1, CommunityPassRequestV1,
    CommunityPassStepInputsV1, CommunityPassViewV1,
};
use crate::community::pass_publish::tests::{publication, reference, Case, OPERATION, SAMPLE};
use crate::community::pass_record::CommunityPassStatusV1;
use crate::community::pass_writer::CommunityReserveInputV1;
use crate::community::CommunityObservationSourcesV1;
use crate::community_initialization_fixture::{
    hash, metadata_authority, metadata_registry, target, Fallible, Roster, GENERATION, HORIZON,
    INCARNATION,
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
    maxima: [u64; 3],
}

impl ScopeBytes {
    fn new(quote: &CommunityBudgetQuoteV1) -> Fallible<Self> {
        Self::linked(quote, [None, None])
    }

    /// The scope bytes whose CPV1 names `links` in place of the quote and
    /// scope binding it should chain to.
    fn linked(
        quote: &CommunityBudgetQuoteV1,
        links: [Option<pos_core::Hash>; 2],
    ) -> Fallible<Self> {
        let operation =
            CommunityArtifactOperationV1::Pass(CommunityPassKeyV1::new(target(), GENERATION, 7)?);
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
            scope_binding_digest: links[1].unwrap_or_else(|| scope.digest()),
            source_root_refs: CommunityTypedInputRefsV1::from_references(&[]),
            rule_bundle_digest: hash(92),
            budget_identity: links[0].unwrap_or_else(|| quote.digest()),
            evidence_not_after_micros: HORIZON,
        })?;
        Ok(Self {
            csb1: scope.to_canonical_cbor().to_vec(),
            cpv1: provenance.to_canonical_cbor().to_vec(),
            cbq1: quote.to_canonical_cbor().to_vec(),
            digests: [quote.digest(), scope.digest(), provenance.digest()],
            maxima: [
                quote.as_input().maximum_required_nodes,
                quote.as_input().maximum_required_edges,
                quote.as_input().maximum_required_bytes,
            ],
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
    request_indices: [usize; 2],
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

/// The prepared invocations as the planner's steps, `count` of them.
fn steps_of<'a>(
    prepared: &'a [CommunityPreparedInvocationV1<'static>; 2],
    count: usize,
) -> Vec<CommunityPassStepInputsV1<'a>> {
    prepared
        .iter()
        .take(count)
        .map(|prepared| CommunityPassStepInputsV1 {
            prepared_invocation: *prepared.as_input(),
            step_inputs: &[],
            consumes_minted_observation: false,
        })
        .collect()
}

const STATE_LIMITS: [u64; 2] = [100, 100];

fn plan_view<'a>(
    progress: &'a CommunityHostProgressV1,
    members: &'a [CommunityPassMemberViewV1],
    unresolved_pass: bool,
) -> CommunityPassViewV1<'a> {
    CommunityPassViewV1 {
        host_progress: progress,
        members,
        operation_active: false,
        unresolved_pass,
        selected_root_not_after_micros: HORIZON,
    }
}

const REQUEST: CommunityPassRequestV1 = CommunityPassRequestV1 {
    tick: 1,
    simulation_time: 10,
    reservation_sample_micros: SAMPLE,
};

/// The CBQ1 the planner quotes for the two members.
fn planned_quote(
    case: &Case<'_>,
    progress: &CommunityHostProgressV1,
    members: &[CommunityPassMemberViewV1],
    prepared: &[CommunityPreparedInvocationV1<'static>; 2],
) -> Fallible<CommunityBudgetQuoteV1> {
    let port = &case.domain.world.domain;
    let installation = CommunityPassInstallationV1 {
        profile: &case.profile,
        state_limit_bytes: &STATE_LIMITS,
    };
    let view = plan_view(progress, members, false);
    let CommunityPassPlanV1::Due(due) = plan_community_pass_v1(port, installation, view, REQUEST)?
    else {
        return Err("a due pass".into());
    };
    let steps = steps_of(prepared, 2);
    let observation = CommunityPassObservationUseV1::Reused(reference());
    Ok(due
        .quote(port, &steps, observation)?
        .quote()
        .quote()
        .clone())
}

impl Parts {
    fn new(case: &Case<'_>) -> Fallible<Self> {
        let progress = progress(case)?;
        let members = member_views();
        let prepared = prepared_pair()?;
        let quote = planned_quote(case, &progress, &members, &prepared)?;
        Ok(Self {
            progress,
            members,
            prepared,
            bytes: ScopeBytes::new(&quote)?,
            control_ids: vec![[0x71; 16], [0x72; 16]],
            unresolved: false,
            steps: 2,
            request_indices: [0, 1],
        })
    }
}

/// The Reserve facts bound to the planner's quote and the scope bytes.
fn bound_input(case: &Case<'_>, parts: &Parts) -> Fallible<CommunityReserveInputV1> {
    let mut input = case.input(OPERATION)?;
    input.pass.cbq1_digest = parts.bytes.digests[0];
    input.pass.csb1_digest = parts.bytes.digests[1];
    input.pass.cpv1_digest = parts.bytes.digests[2];
    input.pass.quote_maxima = parts.bytes.maxima;
    Ok(input)
}

/// One call of `run_pass` over `case`.
fn drive<W: super::CommunityPassWorkerV1>(
    case: &mut Case<'_>,
    parts: &Parts,
    worker: &mut W,
    gate: &mut impl FnMut() -> bool,
) -> Fallible<Result<CommunityPassRunOutcomeV1, Error>> {
    let input = bound_input(case, parts)?;
    Ok(drive_with(case, parts, input, worker, gate))
}

fn drive_with<W: super::CommunityPassWorkerV1>(
    case: &mut Case<'_>,
    parts: &Parts,
    input: CommunityReserveInputV1,
    worker: &mut W,
    gate: &mut impl FnMut() -> bool,
) -> Result<CommunityPassRunOutcomeV1, Error> {
    let observation = CommunityPassObservationUseV1::Reused(reference());
    run_with(case, parts, (input, observation), worker, gate)
}

/// A call whose plan mints the observation of `sources`.
fn drive_minted<W: super::CommunityPassWorkerV1>(
    case: &mut Case<'_>,
    parts: &Parts,
    (input, sources): (CommunityReserveInputV1, &CommunityObservationSourcesV1),
    worker: &mut W,
) -> Result<CommunityPassRunOutcomeV1, Error> {
    let observation = CommunityPassObservationUseV1::Minted(sources);
    run_with(case, parts, (input, observation), worker, &mut always())
}

fn run_with<W: super::CommunityPassWorkerV1>(
    case: &mut Case<'_>,
    parts: &Parts,
    (input, observation): (CommunityReserveInputV1, CommunityPassObservationUseV1<'_>),
    worker: &mut W,
    gate: &mut impl FnMut() -> bool,
) -> Result<CommunityPassRunOutcomeV1, Error> {
    let Case {
        domain,
        profile,
        policy,
        ..
    } = case;
    let steps = steps_of(&parts.prepared, parts.steps);
    let [first, second] = parts.request_indices;
    let requests = [
        request(first, &parts.prepared[0]),
        request(second, &parts.prepared[1]),
    ];
    let view = plan_view(&parts.progress, &parts.members, parts.unresolved);
    let run = CommunityPassRunV1 {
        plan: CommunityPassPlanInputV1 {
            installation: CommunityPassInstallationV1 {
                profile,
                state_limit_bytes: &STATE_LIMITS,
            },
            view,
            request: REQUEST,
            steps: &steps,
            observation,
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

/// The CAB1 of an Aborted outcome.
fn abort_of(outcome: CommunityPassRunOutcomeV1) -> Fallible<CommunityAbortV1> {
    match outcome {
        CommunityPassRunOutcomeV1::Aborted(receipt) => {
            Ok(CommunityAbortV1::from_canonical_cbor(receipt.abort())?)
        }
        _ => Err("an Abort".into()),
    }
}

/// The reason of the CAB1 of an Aborted outcome.
fn abort_reason(outcome: CommunityPassRunOutcomeV1) -> Fallible<Reason> {
    Ok(abort_of(outcome)?.as_input().reason)
}

/// Whether a later call can enter the context: the last call released it.
fn released(case: &Case<'_>) -> bool {
    case.domain.world.domain.enter_context().is_ok()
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
        assert!(released(case));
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
        let abort = abort_of(outcome)?;
        let fields = abort.as_input();
        assert!(matches!(fields.reason, Reason::ValidatedInvocationFailure));
        assert!(fields.failure_evidence_digest.is_some());
        assert!(fields.quarantine_delta_digest.is_some());
        assert_eq!(status(case), Some(CommunityPassStatusV1::Aborted));
        assert!(!live(case));
        assert!(released(case));
        let controls = &case.domain.world.domain.quarantine_controls;
        assert!(controls.contains_key(&(target(), parts.control_ids[0])));
        assert!(!controls.contains_key(&(target(), parts.control_ids[1])));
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
fn every_due_member_needs_a_control_identity_before_anything_is_reserved() -> TestResult {
    for ids in [
        vec![],
        vec![[0x71; 16]],
        vec![[0x71; 16], [0; 16]],
        vec![[0x71; 16], [0x71; 16]],
    ] {
        scene(|case, mut parts| {
            parts.control_ids = ids.clone();
            let mut worker = CommunityFixtureWorkerV1::new();
            let result = drive(case, &parts, &mut worker, &mut always())?;
            assert_eq!(result.err(), Some(Error::InvalidBinding));
            assert_eq!(status(case), None);
            assert!(worker.invoked().is_empty());
            assert!(released(case));
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn a_control_identity_the_domain_already_uses_is_refused_before_a_reserve() -> TestResult {
    scene(|case, parts| {
        case.domain
            .world
            .domain
            .materialization_ids
            .insert((target(), parts.control_ids[1]));
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        assert!(released(case));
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
        assert!(live(case));
        let mut later = CommunityFixtureWorkerV1::new();
        let again = drive(case, &parts, &mut later, &mut always())?;
        assert_eq!(again.err(), Some(Error::ContextClosed));
        assert!(later.invoked().is_empty());
        Ok(())
    })
}

#[test]
fn a_gate_that_fails_at_entry_latches_the_context_before_a_reserve() -> TestResult {
    scene(|case, parts| {
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut closes_at(1))?;
        assert_eq!(result.err(), Some(Error::ContextClosed));
        assert!(worker.invoked().is_empty());
        assert_eq!(status(case), None);
        let enter = case.domain.world.domain.enter_context();
        assert_eq!(enter.err(), Some(Error::ContextClosed));
        Ok(())
    })
}

#[test]
fn a_gate_that_fails_before_a_delivery_latches_a_reserved_pass() -> TestResult {
    scene(|case, parts| {
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut closes_at(2))?;
        assert_eq!(result.err(), Some(Error::ContextClosed));
        assert!(worker.invoked().is_empty());
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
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
        let mut input = bound_input(case, &parts)?;
        input.pass.trace_rows += 1;
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive_with(case, &parts, input, &mut worker, &mut always());
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        assert!(worker.invoked().is_empty());
        Ok(())
    })
}

/// One run over `case` whose Reserve input `edit` changes after it is bound.
fn refused_with(edit: impl FnOnce(&mut CommunityReserveInputV1, &mut Parts)) -> TestResult {
    scene(|case, mut parts| {
        let mut input = bound_input(case, &parts)?;
        edit(&mut input, &mut parts);
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive_with(case, &parts, input, &mut worker, &mut always());
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        assert!(worker.invoked().is_empty());
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn the_reserve_must_name_the_due_members() -> TestResult {
    refused_with(|input, _| input.pass.members[1].roster_index = 2)
}

#[test]
fn the_reserve_must_name_the_members_by_the_requests_digests() -> TestResult {
    refused_with(|input, _| input.pass.members[1].cmb1_digest = hash(0x66))
}

#[test]
fn the_requests_must_be_the_due_members() -> TestResult {
    refused_with(|_, parts| parts.request_indices = [0, 2])
}

#[test]
fn the_reserve_must_carry_the_planned_quote_digest() -> TestResult {
    refused_with(|input, _| input.pass.cbq1_digest = hash(0x67))
}

#[test]
fn the_reserve_must_carry_the_planned_quote_maxima() -> TestResult {
    refused_with(|input, _| input.pass.quote_maxima[2] += 1)
}

#[test]
fn the_reserve_must_use_the_planned_observation() -> TestResult {
    scene(|case, parts| {
        let mut input = bound_input(case, &parts)?;
        let mut other = reference();
        other.node_ordinal += 1;
        input.reused = Some(other);
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive_with(case, &parts, input, &mut worker, &mut always());
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn the_pass_provenance_must_chain_to_its_quote_and_scope_binding() -> TestResult {
    for links in [[Some(hash(0x6a)), None], [None, Some(hash(0x6b))]] {
        scene(|case, mut parts| {
            let quote = planned_quote(case, &parts.progress, &parts.members, &parts.prepared)?;
            parts.bytes = ScopeBytes::linked(&quote, links)?;
            let mut worker = CommunityFixtureWorkerV1::new();
            let result = drive(case, &parts, &mut worker, &mut always())?;
            assert_eq!(result.err(), Some(Error::InvalidBinding));
            assert_eq!(status(case), None);
            assert!(released(case));
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn the_pass_scope_bytes_must_be_the_reserves() -> TestResult {
    refused_with(|input, _| input.pass.csb1_digest = hash(0x68))?;
    refused_with(|input, _| input.pass.cpv1_digest = hash(0x69))?;
    scene(|case, mut parts| {
        parts.bytes.cbq1.clear();
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn a_reused_observation_needs_no_control_operation() -> TestResult {
    scene(|case, parts| {
        let domain = &mut case.domain.world.domain;
        let state = domain.pass_states.get_mut(&target()).ok_or("state")?;
        state
            .generations
            .entry(state.generation)
            .or_default()
            .materializations = pos_core::community_lifecycle::COMMUNITY_CONTROL_OPERATIONS_V1;
        let mut worker = CommunityFixtureWorkerV1::new();
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        assert!(matches!(outcome, CommunityPassRunOutcomeV1::Workers(_)));
        Ok(())
    })
}

#[test]
fn a_minted_observation_needs_a_control_operation() -> TestResult {
    scene(|case, parts| {
        let domain = &mut case.domain.world.domain;
        let state = domain.pass_states.get_mut(&target()).ok_or("state")?;
        state
            .generations
            .entry(state.generation)
            .or_default()
            .materializations = pos_core::community_lifecycle::COMMUNITY_CONTROL_OPERATIONS_V1;
        let sources = minted_sources(0)?;
        let mut input = bound_input(case, &parts)?;
        input.reused = None;
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive_minted(case, &parts, (input, &sources), &mut worker);
        assert_eq!(result.err(), Some(Error::CapacityExhausted));
        assert_eq!(status(case), None);
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn a_refused_launch_abort_hands_back_its_one_failure() -> TestResult {
    scene(|case, parts| {
        let mut denied = metadata_authority(&SEAL, metadata_registry(&SEAL)?, 0)?;
        std::mem::swap(&mut case.domain.metadata, &mut denied);
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::Launch);
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        let CommunityPassRunOutcomeV1::AbortRefused(refusal) = outcome else {
            return Err("a refused Abort".into());
        };
        assert!(matches!(refusal.reason, Reason::AdmissionRefused));
        assert_eq!(refusal.failures.len(), 1);
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        Ok(())
    })
}

#[test]
fn a_refused_abort_hands_back_the_failures_to_abort_again() -> TestResult {
    scene(|case, parts| {
        let mut denied = metadata_authority(&SEAL, metadata_registry(&SEAL)?, 0)?;
        std::mem::swap(&mut case.domain.metadata, &mut denied);
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::Invocation);
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        std::mem::swap(&mut case.domain.metadata, &mut denied);
        let CommunityPassRunOutcomeV1::AbortRefused(refusal) = outcome else {
            return Err("a refused Abort".into());
        };
        assert_eq!(refusal.error, Error::EvidenceUnavailable);
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        assert!(live(case));
        assert!(released(case));
        let rows: Vec<CommunityObservedFailureV1<'_>> = refusal
            .failures
            .iter()
            .filter_map(|failure| failure.observed(Some(parts.control_ids[failure.roster_index()])))
            .collect();
        let sealed = CommunityPassAbortFailureV1::new(
            &SEAL,
            CommunityPassAbortFailureInputV1 {
                timeline: target(),
                reservation_operation_id: OPERATION,
                reason: refusal.reason,
                failures: &rows,
            },
        );
        let Case {
            domain,
            profile,
            policy,
            ..
        } = case;
        let world = &mut domain.world;
        world.domain.abort_pass_failure(
            &SEAL,
            publication(profile, policy).context,
            &mut world.authority,
            &mut domain.metadata,
            CommunityPassAbortFailureCallV1 {
                failure: &sealed,
                scope: parts.bytes.scope(),
            },
        )?;
        assert_eq!(status(case), Some(CommunityPassStatusV1::Aborted));
        Ok(())
    })
}
