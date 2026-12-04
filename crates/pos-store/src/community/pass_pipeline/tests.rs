//! The worker port: member order, the first failure, the output limits and
//! the failure an Abort observes.

use pos_core::community_lifecycle::{
    ArtifactRefV1, CommunityGuestErrorV1, CommunityPluginHostErrorV1 as HostError,
    CommunityPreparedInvocationInputV1, CommunityPreparedInvocationV1, GuestPluginErrorV1,
    MeteringV1, PluginErrorCodeV1, TimelinePositionV1,
};
use pos_core::{Hash, TimelineId};
use ulid::Ulid;
use zeroize::Zeroizing;

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Answer = Result<CommunityPassWorkerOutputV1, CommunityWorkerFailureV1>;

const LIMIT: usize = 64;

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

fn prepared(
    member: u8,
) -> Result<CommunityPreparedInvocationV1<'static>, Box<dyn std::error::Error>> {
    Ok(CommunityPreparedInvocationV1::new(prepared_input(member))?)
}

const fn limits() -> CommunityWorkerLimitsV1 {
    CommunityWorkerLimitsV1 {
        state_schema_digest: hash(5),
        state_limit_bytes: LIMIT as u64,
    }
}

fn output(state_len: usize, schema: Hash) -> CommunityPassWorkerOutputV1 {
    CommunityPassWorkerOutputV1 {
        state_schema_digest: schema,
        state: Zeroizing::new(vec![9; state_len]),
        validated_output_digest: hash(41),
        metering: MeteringV1 {
            startup_fuel: 1,
            call_fuel: 2,
            memory_bytes: 3,
            host_calls: 4,
        },
        validated_annotation_count: 0,
    }
}

fn crashed() -> Answer {
    Err(CommunityWorkerFailureV1::host(HostError::WorkerCrashed))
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

const fn request<'a>(
    roster_index: usize,
    prepared: &'a CommunityPreparedInvocationV1<'a>,
) -> CommunityWorkerRequestV1<'a> {
    CommunityWorkerRequestV1 {
        roster_index,
        prepared,
        limits: limits(),
    }
}

fn first_failure(
    answer: impl FnMut(usize) -> Answer,
) -> Result<Box<CommunityPassWorkFailureV1>, Box<dyn std::error::Error>> {
    let (first, second) = (prepared(0x21)?, prepared(0x22)?);
    let requests = [request(1, &first), request(4, &second)];
    run_pass_workers(&mut scripted(answer), &requests)
        .err()
        .ok_or_else(|| "the pass should have failed".into())
}

#[test]
fn every_member_runs_in_request_order_and_its_output_is_returned() -> TestResult {
    let (first, second) = (prepared(0x21)?, prepared(0x22)?);
    let requests = [request(1, &first), request(4, &second)];
    let mut worker = scripted(|index| Ok(output(index, hash(5))));
    let outputs =
        run_pass_workers(&mut worker, &requests).map_err(|_| "the pass should have succeeded")?;
    assert_eq!(worker.seen, [1, 4]);
    let lengths: Vec<usize> = outputs.iter().map(|made| made.state.len()).collect();
    assert_eq!(lengths, [1, 4]);
    Ok(())
}

#[test]
fn no_requests_return_no_outputs() -> TestResult {
    let mut worker = scripted(|_| Ok(output(0, hash(5))));
    let outputs = run_pass_workers(&mut worker, &[]).map_err(|_| "an empty pass should succeed")?;
    assert!(outputs.is_empty());
    assert!(worker.seen.is_empty());
    Ok(())
}

#[test]
fn the_first_failure_stops_the_pass_before_the_next_member() -> TestResult {
    let (first, second) = (prepared(0x21)?, prepared(0x22)?);
    let requests = [request(1, &first), request(4, &second)];
    let mut worker = scripted(|_| crashed());
    let failure = run_pass_workers(&mut worker, &requests)
        .err()
        .ok_or("the pass should have failed")?;
    assert_eq!(worker.seen, [1]);
    assert_eq!(failure.roster_index(), 1);
    Ok(())
}

#[test]
fn a_later_member_failure_names_that_member() -> TestResult {
    let failure = first_failure(|index| {
        if index == 1 {
            Ok(output(1, hash(5)))
        } else {
            Err(CommunityWorkerFailureV1::host(HostError::FuelExhausted))
        }
    })?;
    assert_eq!(failure.roster_index(), 4);
    let observed = failure.observed(None);
    assert_eq!(observed.member_binding_digest, hash(0x22));
    assert_eq!(observed.invocation_id, Some([0x22; 16]));
    assert_eq!(observed.host_failure, HostError::FuelExhausted);
    Ok(())
}

#[test]
fn a_state_over_its_limit_is_an_output_limit_failure() -> TestResult {
    let failure = first_failure(|_| Ok(output(LIMIT + 1, hash(5))))?;
    assert_eq!(
        failure.observed(None).host_failure,
        HostError::OutputLimitExceeded
    );
    Ok(())
}

#[test]
fn a_state_at_its_limit_is_accepted() -> TestResult {
    let first = prepared(0x21)?;
    let requests = [request(1, &first)];
    let mut worker = scripted(|_| Ok(output(LIMIT, hash(5))));
    let outputs = run_pass_workers(&mut worker, &requests)
        .map_err(|_| "a State at its limit should be accepted")?;
    assert_eq!(outputs.len(), 1);
    Ok(())
}

#[test]
fn another_state_schema_is_an_invalid_output() -> TestResult {
    let failure = first_failure(|_| Ok(output(1, hash(6))))?;
    assert_eq!(
        failure.observed(None).host_failure,
        HostError::InvalidGuestOutput
    );
    Ok(())
}

#[test]
fn a_host_failure_carries_no_guest_error_and_keeps_the_control_identity() -> TestResult {
    let failure = first_failure(|_| crashed())?;
    let observed = failure.observed(Some([0x33; 16]));
    assert!(observed.guest_error.is_none());
    assert_eq!(observed.control_operation_id, Some([0x33; 16]));
    assert_eq!(observed.member_binding_digest, hash(0x21));
    assert_eq!(observed.invocation_id, Some([0x21; 16]));
    Ok(())
}

#[test]
fn a_guest_declared_failure_carries_the_guest_error() -> TestResult {
    let error = GuestPluginErrorV1 {
        code: PluginErrorCodeV1::DeterministicBudgetExhausted,
        canonical_coordinate: None,
        related_digest: None,
    };
    let declared = CommunityWorkerFailureV1::guest_declared(error.clone());
    assert_eq!(declared.host_failure(), HostError::GuestDeclaredFailure);
    let failure = first_failure(|_| Err(declared.clone()))?;
    let observed = failure.observed(None);
    assert_eq!(observed.host_failure, HostError::GuestDeclaredFailure);
    assert!(observed.guest_error == Some(CommunityGuestErrorV1::from_guest_error(&error)));
    Ok(())
}
