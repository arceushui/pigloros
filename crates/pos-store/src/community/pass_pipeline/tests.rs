//! The worker port: failure classes, how failures combine across members,
//! the output limits and the failure an Abort observes.

use pos_core::community_lifecycle::{
    ArtifactRefV1, AtomicCommitFailureV1, BundleContentReasonV1, CommunityGuestErrorV1,
    CommunityPluginHostErrorV1 as HostError, CommunityPreparedInvocationInputV1,
    CommunityPreparedInvocationV1, ComponentTrapClassV1, GuestPluginErrorV1, MeteringV1,
    PluginErrorCodeV1, RevocationBasisV1, TimelinePositionV1, TrapReproductionV1,
    TrustDenialBasisV1,
};
use pos_core::{Hash, TimelineId};
use pos_crypto::plugin_execution::DeterministicBudgetV1;
use ulid::Ulid;
use zeroize::Zeroizing;

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Answer = Result<CommunityPassWorkerOutputV1, CommunityWorkerFailureV1>;

const STATE_LIMIT: usize = 64;
const MEMORY_LIMIT: u64 = 65_536;
const CALL_LIMIT: u64 = 10;
const FUEL_LIMIT: u64 = 1_000;

const fn hash(byte: u8) -> Hash {
    Hash::from_bytes([byte; 32])
}

const fn reference(index: u32) -> ArtifactRefV1 {
    ArtifactRefV1 {
        schema_id: index,
        byte_length: 40,
        digest: [7; 32],
    }
}

fn prepared_input(member: u8) -> CommunityPreparedInvocationInputV1<'static> {
    CommunityPreparedInvocationInputV1 {
        member_binding_digest: hash(member),
        invocation_id: [member; 16],
        timeline_position: TimelinePositionV1 {
            timeline_id: TimelineId::from_ulid(Ulid::from_bytes([1; 16]))
                .inner()
                .to_bytes(),
            seq: 300,
            tick: 7,
            scheduler_position: 2,
        },
        output_base_ordinal: 2,
        principal_ref: reference(0x4341_0003),
        authorization_ref: reference(0x4341_0002),
        observation_snapshot_ref: reference(9),
        observation_bytes: b"observation",
        prior_state_schema_digest: [5; 32],
        prior_state_bytes: b"",
        execution_profile_digest: [13; 32],
        trust_policy_snapshot_digest: [14; 32],
        deterministic_budget_id: "budget-a",
        deterministic_random_domain: [15; 32],
        provenance_root: [16; 32],
        simulation_time: 1_000,
        watchdog_epochs: 3,
    }
}

pub(super) fn prepared(
    member: u8,
) -> Result<CommunityPreparedInvocationV1<'static>, Box<dyn std::error::Error>> {
    Ok(CommunityPreparedInvocationV1::new(prepared_input(member))?)
}

pub(super) const fn limits() -> CommunityWorkerLimitsV1 {
    CommunityWorkerLimitsV1 {
        state_schema_digest: hash(5),
        effective: DeterministicBudgetV1 {
            memory_bytes: MEMORY_LIMIT,
            fuel: FUEL_LIMIT,
            host_calls: CALL_LIMIT,
            event_count: 0,
            event_bytes: 0,
            state_bytes: STATE_LIMIT as u64,
            log_calls: 0,
            log_bytes: 0,
        },
    }
}

const fn metering(startup_fuel: u64, call_fuel: u64) -> MeteringV1 {
    MeteringV1 {
        startup_fuel,
        call_fuel,
        memory_bytes: MEMORY_LIMIT,
        host_calls: CALL_LIMIT,
    }
}

fn output_with(
    state_len: usize,
    schema: Hash,
    metering: MeteringV1,
) -> CommunityPassWorkerOutputV1 {
    CommunityPassWorkerOutputV1 {
        state_schema_digest: schema,
        state: Zeroizing::new(vec![9; state_len]),
        validated_output_digest: hash(41),
        metering,
        validated_annotation_count: 0,
    }
}

fn output(state_len: usize) -> CommunityPassWorkerOutputV1 {
    output_with(state_len, hash(5), metering(1, 2))
}

fn failed(host: HostError) -> Answer {
    Err(CommunityWorkerFailureV1::host(host))
}

/// A worker that answers each call from a closure and records the roster
/// indices it was asked for.
struct Scripted<F> {
    answer: F,
    seen: Vec<usize>,
}

impl<F: FnMut(usize) -> Answer> CommunityPassWorkerV1 for Scripted<F> {
    fn invoke(&mut self, request: &CommunityWorkerRequestV1<'_>) -> Answer {
        self.seen.push(request.roster_index);
        (self.answer)(request.roster_index)
    }
}

const fn scripted<F>(answer: F) -> Scripted<F> {
    Scripted {
        answer,
        seen: Vec::new(),
    }
}

pub(super) const fn request<'a>(
    roster_index: usize,
    prepared: &'a CommunityPreparedInvocationV1<'a>,
) -> CommunityWorkerRequestV1<'a> {
    CommunityWorkerRequestV1 {
        roster_index,
        prepared,
        limits: limits(),
    }
}

/// The requests of members 1 and 4 (and 6, for three) run through a scripted
/// worker.
struct Run {
    seen: Vec<usize>,
    result: Result<Vec<CommunityPassWorkerOutputV1>, CommunityPassWorkStopV1>,
}

fn run_members(
    count: usize,
    answer: impl FnMut(usize) -> Answer,
    gate: &mut impl FnMut() -> bool,
) -> Result<Run, Box<dyn std::error::Error>> {
    let (first, second, third) = (prepared(0x21)?, prepared(0x22)?, prepared(0x23)?);
    let all = [request(1, &first), request(4, &second), request(6, &third)];
    let mut worker = scripted(answer);
    let result = run_pass_workers(&mut worker, &all[..count], gate);
    Ok(Run {
        seen: worker.seen,
        result,
    })
}

fn run(answer: impl FnMut(usize) -> Answer) -> Result<Run, Box<dyn std::error::Error>> {
    run_members(2, answer, &mut || true)
}

fn run_three(answer: impl FnMut(usize) -> Answer) -> Result<Run, Box<dyn std::error::Error>> {
    run_members(3, answer, &mut || true)
}

/// A gate that holds until its `closing`th question.
pub(super) fn closes_at(closing: usize) -> impl FnMut() -> bool {
    let mut asked = 0;
    move || {
        asked += 1;
        asked != closing
    }
}

fn stopped(run: Run) -> Result<CommunityPassWorkStopV1, Box<dyn std::error::Error>> {
    run.result
        .err()
        .ok_or_else(|| "the pass should have stopped".into())
}

fn failures(
    stop: CommunityPassWorkStopV1,
) -> Result<Vec<CommunityPassWorkFailureV1>, Box<dyn std::error::Error>> {
    match stop {
        CommunityPassWorkStopV1::Failed(failures) => Ok(failures),
        other => Err(format!("expected failed invocations, got {other:?}").into()),
    }
}

/// The failure of a single member whose worker answered with `answer`.
fn member_failure(
    answer: Answer,
) -> Result<CommunityPassWorkFailureV1, Box<dyn std::error::Error>> {
    let first = prepared(0x21)?;
    let mut answer = Some(answer);
    let mut worker = scripted(|_| {
        answer
            .take()
            .unwrap_or_else(|| failed(HostError::WorkerCrashed))
    });
    run_member(&mut worker, &request(1, &first))
        .err()
        .map(|boxed| *boxed)
        .ok_or_else(|| "the member should have failed".into())
}

#[test]
fn every_member_runs_in_request_order_and_its_output_is_returned() -> TestResult {
    let run = run(|index| Ok(output(index)))?;
    assert_eq!(run.seen, [1, 4]);
    let outputs = run.result.map_err(|_| "the pass should have succeeded")?;
    let lengths: Vec<usize> = outputs.iter().map(|made| made.state.len()).collect();
    assert_eq!(lengths, [1, 4]);
    Ok(())
}

#[test]
fn no_requests_return_no_outputs() -> TestResult {
    let mut worker = scripted(|_| Ok(output(0)));
    let outputs = run_pass_workers(&mut worker, &[], &mut || true)
        .map_err(|_| "an empty pass should succeed")?;
    assert!(outputs.is_empty());
    assert!(worker.seen.is_empty());
    Ok(())
}

#[test]
fn every_failed_invocation_is_reported_in_roster_order() -> TestResult {
    let run = run(|_| failed(HostError::WorkerCrashed))?;
    assert_eq!(run.seen, [1, 4]);
    let found = failures(stopped(run)?)?;
    let order: Vec<usize> = found
        .iter()
        .map(CommunityPassWorkFailureV1::roster_index)
        .collect();
    assert_eq!(order, [1, 4]);
    Ok(())
}

#[test]
fn a_failure_after_a_success_discards_the_output() -> TestResult {
    let run = run(|index| {
        if index == 1 {
            Ok(output(1))
        } else {
            failed(HostError::FuelExhausted)
        }
    })?;
    let found = failures(stopped(run)?)?;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].roster_index(), 4);
    Ok(())
}

#[test]
fn a_failure_before_a_success_still_runs_the_later_member() -> TestResult {
    let run = run(|index| {
        if index == 1 {
            failed(HostError::WorkerCrashed)
        } else {
            Ok(output(1))
        }
    })?;
    assert_eq!(run.seen, [1, 4]);
    let found = failures(stopped(run)?)?;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].roster_index(), 1);
    Ok(())
}

#[test]
fn a_launch_refusal_is_the_only_failure_and_stops_the_pass() -> TestResult {
    let run = run(|_| failed(HostError::InvalidManifest))?;
    assert_eq!(run.seen, [1]);
    match stopped(run)? {
        CommunityPassWorkStopV1::Refused(refused) => {
            assert_eq!(refused.roster_index(), 1);
            let observed = refused.observed(None).ok_or("a refusal is observable")?;
            assert_eq!(observed.invocation_id, None);
            assert_eq!(observed.host_failure, HostError::InvalidManifest);
            assert_eq!(observed.member_binding_digest, hash(0x21));
            Ok(())
        }
        other => Err(format!("expected a refusal, got {other:?}").into()),
    }
}

#[test]
fn a_launch_refusal_after_a_success_discards_the_output() -> TestResult {
    let run = run(|index| {
        if index == 1 {
            Ok(output(1))
        } else {
            failed(HostError::IncompatibleAbi)
        }
    })?;
    assert_eq!(run.seen, [1, 4]);
    assert!(matches!(
        stopped(run)?,
        CommunityPassWorkStopV1::Refused(refused) if refused.roster_index() == 4
    ));
    Ok(())
}

#[test]
fn a_launch_refusal_after_a_failed_invocation_leaves_the_recorded_failures() -> TestResult {
    let run = run_three(|index| {
        if index == 1 {
            failed(HostError::WorkerCrashed)
        } else {
            failed(HostError::InvalidManifest)
        }
    })?;
    assert_eq!(run.seen, [1, 4]);
    let found = failures(stopped(run)?)?;
    let order: Vec<usize> = found
        .iter()
        .map(CommunityPassWorkFailureV1::roster_index)
        .collect();
    assert_eq!(order, [1]);
    Ok(())
}

#[test]
fn a_launch_refusal_first_is_returned_alone() -> TestResult {
    let run = run_three(|_| failed(HostError::InvalidManifest))?;
    assert_eq!(run.seen, [1]);
    assert!(matches!(
        stopped(run)?,
        CommunityPassWorkStopV1::Refused(refused) if refused.roster_index() == 1
    ));
    Ok(())
}

#[test]
fn several_failed_invocations_before_a_refusal_are_all_kept() -> TestResult {
    let run = run_three(|index| {
        if index == 6 {
            failed(HostError::InvalidManifest)
        } else {
            failed(HostError::WorkerCrashed)
        }
    })?;
    assert_eq!(run.seen, [1, 4, 6]);
    let found = failures(stopped(run)?)?;
    assert_eq!(found.len(), 2);
    Ok(())
}

#[test]
fn a_refusal_after_a_failure_and_a_success_drops_the_output() -> TestResult {
    let run = run_three(|index| match index {
        1 => failed(HostError::WorkerCrashed),
        4 => Ok(output(1)),
        _ => failed(HostError::InvalidManifest),
    })?;
    assert_eq!(run.seen, [1, 4, 6]);
    let found = failures(stopped(run)?)?;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].roster_index(), 1);
    Ok(())
}

#[test]
fn an_index_the_abort_cannot_hold_is_an_invalid_output() -> TestResult {
    let pairs = [
        (
            HostError::MissingFeature { index: 255 },
            HostError::MissingFeature { index: 256 },
        ),
        (
            HostError::CapabilityDenied { index: 255 },
            HostError::CapabilityDenied { index: 256 },
        ),
    ];
    for (fits, too_big) in pairs {
        assert_eq!(class_of(fits)?, Class::Launch);
        let failure = member_failure(failed(too_big))?;
        let observed = failure.observed(None).ok_or("observable")?;
        assert_eq!(observed.host_failure, HostError::InvalidGuestOutput);
        assert_eq!(observed.invocation_id, Some([0x21; 16]));
    }
    Ok(())
}

#[test]
fn a_context_closing_failure_drops_the_recorded_failures() -> TestResult {
    let run = run_three(|index| {
        if index == 1 {
            failed(HostError::WorkerCrashed)
        } else {
            failed(HostError::OperationalWatchdogStop)
        }
    })?;
    assert_eq!(run.seen, [1, 4]);
    assert_eq!(stopped(run)?, CommunityPassWorkStopV1::ContextClosing);
    Ok(())
}

#[test]
fn a_gate_that_fails_before_delivery_invokes_nothing() -> TestResult {
    let run = run_members(2, |index| Ok(output(index)), &mut closes_at(1))?;
    assert!(run.seen.is_empty());
    assert_eq!(stopped(run)?, CommunityPassWorkStopV1::ContextClosing);
    Ok(())
}

#[test]
fn a_gate_that_fails_after_a_result_discards_it() -> TestResult {
    let run = run_members(1, |index| Ok(output(index)), &mut closes_at(2))?;
    assert_eq!(run.seen, [1]);
    assert_eq!(stopped(run)?, CommunityPassWorkStopV1::ContextClosing);
    Ok(())
}

#[test]
fn a_gate_that_fails_after_a_failure_does_not_record_it() -> TestResult {
    let run = run_members(1, |_| failed(HostError::WorkerCrashed), &mut closes_at(2))?;
    assert_eq!(run.seen, [1]);
    assert_eq!(stopped(run)?, CommunityPassWorkStopV1::ContextClosing);
    Ok(())
}

#[test]
fn a_gate_that_fails_before_a_later_delivery_discards_earlier_outputs() -> TestResult {
    let run = run_members(2, |index| Ok(output(index)), &mut closes_at(3))?;
    assert_eq!(run.seen, [1]);
    assert_eq!(stopped(run)?, CommunityPassWorkStopV1::ContextClosing);
    Ok(())
}

#[test]
fn the_gate_is_asked_around_every_member() -> TestResult {
    let mut asked = 0;
    let mut gate = || {
        asked += 1;
        true
    };
    let run = run_members(2, |index| Ok(output(index)), &mut gate)?;
    assert!(run.result.is_ok());
    assert_eq!(asked, 4);
    Ok(())
}

#[test]
fn a_watchdog_stop_closes_the_context_without_a_failure() -> TestResult {
    let run = run(|_| failed(HostError::OperationalWatchdogStop))?;
    assert_eq!(run.seen, [1]);
    assert_eq!(stopped(run)?, CommunityPassWorkStopV1::ContextClosing);
    let failure = member_failure(failed(HostError::OperationalWatchdogStop))?;
    assert!(failure.observed(None).is_none());
    Ok(())
}

#[test]
fn codes_that_no_abort_records_close_the_context() -> TestResult {
    for host in [
        HostError::GuestDeclaredFailure,
        HostError::StateMigrationFailed,
        HostError::DeterministicDeadlineExceeded,
    ] {
        let run = run(|_| failed(host))?;
        assert_eq!(stopped(run)?, CommunityPassWorkStopV1::ContextClosing);
    }
    Ok(())
}

#[test]
fn invocation_failures_carry_the_invocation_and_no_guest_error() -> TestResult {
    for host in [
        HostError::InvalidInvocation,
        HostError::InvalidGuestOutput,
        HostError::UnsupportedSchema,
        HostError::WorkerCrashed,
        HostError::FuelExhausted,
        HostError::MemoryLimitExceeded,
        HostError::HostCallLimitExceeded,
        HostError::OutputLimitExceeded,
    ] {
        let failure = member_failure(failed(host))?;
        let observed = failure.observed(Some([0x33; 16])).ok_or("observable")?;
        assert_eq!(observed.host_failure, host);
        assert_eq!(observed.invocation_id, Some([0x21; 16]));
        assert_eq!(observed.member_binding_digest, hash(0x21));
        assert_eq!(observed.control_operation_id, Some([0x33; 16]));
        assert!(observed.guest_error.is_none());
    }
    Ok(())
}

#[test]
fn launch_refusals_carry_no_invocation() -> TestResult {
    for host in [
        HostError::InvalidManifest,
        HostError::IncompatibleAbi,
        HostError::MissingFeature { index: 0 },
        HostError::CapabilityDenied { index: 0 },
    ] {
        let failure = member_failure(failed(host))?;
        let observed = failure.observed(None).ok_or("observable")?;
        assert_eq!(observed.host_failure, host);
        assert_eq!(observed.invocation_id, None);
    }
    Ok(())
}

pub(super) fn declared(coordinate: Option<Vec<u8>>) -> GuestPluginErrorV1 {
    GuestPluginErrorV1 {
        code: PluginErrorCodeV1::DeterministicBudgetExhausted,
        canonical_coordinate: coordinate,
        related_digest: None,
    }
}

#[test]
fn a_guest_declared_failure_carries_the_guest_error() -> TestResult {
    let error = declared(Some(vec![1; 128]));
    let failure = member_failure(Err(CommunityWorkerFailureV1::guest_declared(error.clone())))?;
    let observed = failure.observed(None).ok_or("observable")?;
    assert_eq!(observed.host_failure, HostError::GuestDeclaredFailure);
    assert_eq!(observed.invocation_id, Some([0x21; 16]));
    assert!(observed.guest_error == Some(CommunityGuestErrorV1::from_guest_error(&error)));
    Ok(())
}

#[test]
fn a_guest_error_without_a_coordinate_is_declared() -> TestResult {
    let error = CommunityWorkerFailureV1::guest_declared(declared(None));
    let failure = member_failure(Err(error))?;
    let observed = failure.observed(None).ok_or("observable")?;
    assert_eq!(observed.host_failure, HostError::GuestDeclaredFailure);
    Ok(())
}

#[test]
fn an_oversized_guest_coordinate_is_an_invalid_output() -> TestResult {
    let error = declared(Some(vec![1; 129]));
    let failure = member_failure(Err(CommunityWorkerFailureV1::guest_declared(error)))?;
    let observed = failure.observed(None).ok_or("observable")?;
    assert_eq!(observed.host_failure, HostError::InvalidGuestOutput);
    assert!(observed.guest_error.is_none());
    Ok(())
}

fn limit_failure(
    output: CommunityPassWorkerOutputV1,
) -> Result<Option<HostError>, Box<dyn std::error::Error>> {
    let first = prepared(0x21)?;
    let mut slot = Some(output);
    let mut worker = scripted(|_| {
        slot.take()
            .map_or_else(|| failed(HostError::WorkerCrashed), Ok)
    });
    let result = run_member(&mut worker, &request(1, &first));
    Ok(result
        .err()
        .and_then(|failure| failure.observed(None).map(|observed| observed.host_failure)))
}

#[test]
fn a_state_over_its_limit_is_an_output_limit_failure() -> TestResult {
    let over = limit_failure(output(STATE_LIMIT + 1))?;
    assert_eq!(over, Some(HostError::OutputLimitExceeded));
    assert_eq!(limit_failure(output(STATE_LIMIT))?, None);
    Ok(())
}

#[test]
fn another_state_schema_is_an_invalid_output() -> TestResult {
    let other = output_with(1, hash(6), metering(1, 2));
    assert_eq!(limit_failure(other)?, Some(HostError::InvalidGuestOutput));
    Ok(())
}

#[test]
fn memory_over_its_limit_is_a_memory_failure() -> TestResult {
    let mut over = metering(1, 2);
    over.memory_bytes = MEMORY_LIMIT + 1;
    let found = limit_failure(output_with(1, hash(5), over))?;
    assert_eq!(found, Some(HostError::MemoryLimitExceeded));
    Ok(())
}

#[test]
fn host_calls_over_their_limit_are_a_host_call_failure() -> TestResult {
    let mut over = metering(1, 2);
    over.host_calls = CALL_LIMIT + 1;
    let found = limit_failure(output_with(1, hash(5), over))?;
    assert_eq!(found, Some(HostError::HostCallLimitExceeded));
    Ok(())
}

#[test]
fn startup_and_call_fuel_together_are_held_to_the_fuel_limit() -> TestResult {
    let at = output_with(1, hash(5), metering(FUEL_LIMIT - 1, 1));
    assert_eq!(limit_failure(at)?, None);
    let over = output_with(1, hash(5), metering(FUEL_LIMIT, 1));
    assert_eq!(limit_failure(over)?, Some(HostError::FuelExhausted));
    let wide = output_with(1, hash(5), metering(u64::MAX, u64::MAX));
    assert_eq!(limit_failure(wide)?, Some(HostError::FuelExhausted));
    Ok(())
}

fn over_memory(mut metering: MeteringV1) -> MeteringV1 {
    metering.memory_bytes = MEMORY_LIMIT + 1;
    metering
}

fn over_calls(mut metering: MeteringV1) -> MeteringV1 {
    metering.host_calls = CALL_LIMIT + 1;
    metering
}

#[test]
fn memory_is_checked_before_host_calls() -> TestResult {
    let both = over_memory(over_calls(metering(1, 2)));
    let found = limit_failure(output_with(1, hash(5), both))?;
    assert_eq!(found, Some(HostError::MemoryLimitExceeded));
    Ok(())
}

#[test]
fn host_calls_are_checked_before_fuel() -> TestResult {
    let both = over_calls(metering(FUEL_LIMIT + 1, 0));
    let found = limit_failure(output_with(1, hash(5), both))?;
    assert_eq!(found, Some(HostError::HostCallLimitExceeded));
    Ok(())
}

#[test]
fn fuel_is_checked_before_the_schema() -> TestResult {
    let found = limit_failure(output_with(1, hash(6), metering(FUEL_LIMIT + 1, 0)))?;
    assert_eq!(found, Some(HostError::FuelExhausted));
    Ok(())
}

#[test]
fn the_schema_is_checked_before_the_state_size() -> TestResult {
    let found = limit_failure(output_with(STATE_LIMIT + 1, hash(6), metering(1, 2)))?;
    assert_eq!(found, Some(HostError::InvalidGuestOutput));
    Ok(())
}

#[test]
fn a_zero_output_digest_is_an_invalid_output() -> TestResult {
    let zero = CommunityPassWorkerOutputV1 {
        validated_output_digest: Hash::zero(),
        ..output(1)
    };
    assert_eq!(limit_failure(zero)?, Some(HostError::InvalidGuestOutput));
    Ok(())
}

#[test]
fn a_zero_output_digest_is_checked_before_the_state_size() -> TestResult {
    let zero = CommunityPassWorkerOutputV1 {
        validated_output_digest: Hash::zero(),
        ..output(STATE_LIMIT + 1)
    };
    assert_eq!(limit_failure(zero)?, Some(HostError::InvalidGuestOutput));
    Ok(())
}

#[test]
fn more_trace_annotations_than_one_invocation_holds_is_an_output_limit_failure() -> TestResult {
    let most = 1_024;
    let at = CommunityPassWorkerOutputV1 {
        validated_annotation_count: most,
        ..output(1)
    };
    assert_eq!(limit_failure(at)?, None);
    let over = CommunityPassWorkerOutputV1 {
        validated_annotation_count: most + 1,
        ..output(1)
    };
    assert_eq!(limit_failure(over)?, Some(HostError::OutputLimitExceeded));
    Ok(())
}

#[test]
fn a_guest_error_with_an_invalid_capability_id_is_an_invalid_output() -> TestResult {
    let error = GuestPluginErrorV1 {
        code: PluginErrorCodeV1::CapabilityRequired("Bad ID!".to_owned()),
        canonical_coordinate: None,
        related_digest: None,
    };
    let failure = member_failure(Err(CommunityWorkerFailureV1::guest_declared(error)))?;
    let observed = failure.observed(None).ok_or("observable")?;
    assert_eq!(observed.host_failure, HostError::InvalidGuestOutput);
    assert!(observed.guest_error.is_none());
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
enum Class {
    Invocation,
    Launch,
    Closing,
}

fn class_of(host: HostError) -> Result<Class, Box<dyn std::error::Error>> {
    let failure = member_failure(failed(host))?;
    Ok(match failure.observed(None) {
        None => Class::Closing,
        Some(observed) if observed.invocation_id.is_some() => Class::Invocation,
        Some(_) => Class::Launch,
    })
}

#[test]
fn every_host_failure_has_the_class_its_code_gives() -> TestResult {
    let table = [
        (HostError::InvalidManifest, Class::Launch),
        (
            HostError::ArtifactTrustDenied {
                basis: TrustDenialBasisV1::Expired,
            },
            Class::Launch,
        ),
        (
            HostError::ArtifactRevoked {
                basis: RevocationBasisV1::Artifact,
            },
            Class::Closing,
        ),
        (HostError::IncompatibleAbi, Class::Launch),
        (HostError::MissingFeature { index: 0 }, Class::Launch),
        (HostError::CapabilityDenied { index: 0 }, Class::Launch),
        (HostError::InvalidInvocation, Class::Invocation),
        (HostError::InvalidGuestOutput, Class::Invocation),
        (HostError::UnsupportedSchema, Class::Invocation),
        (HostError::StateMigrationFailed, Class::Closing),
        (HostError::GuestDeclaredFailure, Class::Closing),
        (
            HostError::ComponentTrap {
                class: ComponentTrapClassV1::Unreachable,
                reproduction: TrapReproductionV1::Unverified,
            },
            Class::Invocation,
        ),
        (HostError::WorkerCrashed, Class::Invocation),
        (HostError::FuelExhausted, Class::Invocation),
        (HostError::MemoryLimitExceeded, Class::Invocation),
        (HostError::HostCallLimitExceeded, Class::Invocation),
        (HostError::OutputLimitExceeded, Class::Invocation),
        (HostError::DeterministicDeadlineExceeded, Class::Closing),
        (HostError::OperationalWatchdogStop, Class::Closing),
        (
            HostError::AtomicCommitFailed {
                failure: AtomicCommitFailureV1::Operational,
            },
            Class::Invocation,
        ),
        (
            HostError::InvalidBundleContent {
                reason: BundleContentReasonV1::Malformed,
            },
            Class::Launch,
        ),
    ];
    for (host, class) in table {
        assert_eq!(class_of(host)?, class, "{host:?}");
    }
    Ok(())
}
