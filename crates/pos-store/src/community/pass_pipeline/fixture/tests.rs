//! The fixture worker: valid outputs inside the limits, each failure class,
//! mixed failures and the gate's latch, all through the pipeline's loop.

use pos_core::community_lifecycle::{
    CommunityGuestErrorV1, CommunityPluginHostErrorV1 as HostError, GuestPluginErrorV1,
    PluginErrorCodeV1,
};
use pos_core::Hash;
use pos_crypto::plugin_execution::DeterministicBudgetV1;

use super::super::tests::{closes_at, limits, prepared, request};
use super::super::{
    run_pass_workers, CommunityPassWorkFailureV1, CommunityPassWorkStopV1,
    CommunityPassWorkerOutputV1, CommunityPassWorkerV1, CommunityWorkerLimitsV1,
    CommunityWorkerRequestV1,
};
use super::{CommunityFixtureFailureV1, CommunityFixtureWorkerV1};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Run members 1, 4 and 6 through `worker` under `gate`.
fn run(
    worker: &mut CommunityFixtureWorkerV1,
    gate: &mut impl FnMut() -> bool,
) -> Result<
    Result<Vec<CommunityPassWorkerOutputV1>, CommunityPassWorkStopV1>,
    Box<dyn std::error::Error>,
> {
    let (first, second, third) = (prepared(0x21)?, prepared(0x22)?, prepared(0x23)?);
    let all = [request(1, &first), request(4, &second), request(6, &third)];
    Ok(run_pass_workers(worker, &all, gate))
}

fn stop(
    result: Result<Vec<CommunityPassWorkerOutputV1>, CommunityPassWorkStopV1>,
) -> Result<CommunityPassWorkStopV1, Box<dyn std::error::Error>> {
    result
        .err()
        .ok_or_else(|| "the pass should have stopped".into())
}

fn guest_error() -> GuestPluginErrorV1 {
    GuestPluginErrorV1 {
        code: PluginErrorCodeV1::DeterministicBudgetExhausted,
        canonical_coordinate: None,
        related_digest: None,
    }
}

#[test]
fn every_member_gets_a_valid_output_inside_its_limits() -> TestResult {
    let mut worker = CommunityFixtureWorkerV1::new();
    let outputs = run(&mut worker, &mut || true)?.map_err(|_| "the pass should succeed")?;
    assert_eq!(worker.invoked(), [1, 4, 6]);
    let ids = [0x21_u8, 0x22, 0x23];
    assert_eq!(outputs.len(), ids.len());
    for (output, id) in outputs.iter().zip(ids) {
        assert_eq!(output.state.as_slice(), [id; 16]);
        assert_eq!(output.state_schema_digest, limits().state_schema_digest);
        assert_eq!(
            output.validated_output_digest,
            Hash::from_bytes({
                let mut digest = [0xF1; 32];
                digest[..16].copy_from_slice(&[id; 16]);
                digest
            })
        );
        assert_eq!(output.metering.startup_fuel, 0);
        assert_eq!(output.metering.call_fuel, 500);
        assert_eq!(output.metering.memory_bytes, 32_768);
        assert_eq!(output.metering.host_calls, 5);
        assert_eq!(output.validated_annotation_count, 0);
    }
    Ok(())
}

#[test]
fn the_state_is_cut_to_the_state_limit() -> TestResult {
    let member = prepared(0x21)?;
    let small = CommunityWorkerLimitsV1 {
        effective: DeterministicBudgetV1 {
            state_bytes: 4,
            ..limits().effective
        },
        ..limits()
    };
    let asked = CommunityWorkerRequestV1 {
        limits: small,
        ..request(1, &member)
    };
    let output = CommunityFixtureWorkerV1::new()
        .invoke(&asked)
        .map_err(|_| "the member should succeed")?;
    assert_eq!(output.state.as_slice(), [0x21; 4]);
    Ok(())
}

#[test]
fn a_failed_invocation_is_recorded_and_the_rest_still_run() -> TestResult {
    let mut worker =
        CommunityFixtureWorkerV1::new().failing(4, CommunityFixtureFailureV1::Invocation);
    let stopped = stop(run(&mut worker, &mut || true)?)?;
    assert_eq!(worker.invoked(), [1, 4, 6]);
    let CommunityPassWorkStopV1::Failed(failures) = stopped else {
        return Err("expected failed invocations".into());
    };
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].roster_index(), 4);
    let observed = failures[0].observed(None).ok_or("observable")?;
    assert_eq!(observed.host_failure, HostError::WorkerCrashed);
    assert_eq!(observed.invocation_id, Some([0x22; 16]));
    Ok(())
}

#[test]
fn a_launch_refusal_is_the_only_failure() -> TestResult {
    let mut worker = CommunityFixtureWorkerV1::new().failing(4, CommunityFixtureFailureV1::Launch);
    let stopped = stop(run(&mut worker, &mut || true)?)?;
    assert_eq!(worker.invoked(), [1, 4]);
    let CommunityPassWorkStopV1::Refused(refusal) = stopped else {
        return Err("expected a launch refusal".into());
    };
    assert_eq!(refusal.roster_index(), 4);
    let observed = refusal.observed(Some([3; 16])).ok_or("observable")?;
    assert_eq!(observed.host_failure, HostError::InvalidManifest);
    assert_eq!(observed.invocation_id, None);
    Ok(())
}

#[test]
fn a_context_closing_failure_records_nothing() -> TestResult {
    let mut worker = CommunityFixtureWorkerV1::new()
        .failing(1, CommunityFixtureFailureV1::Invocation)
        .failing(4, CommunityFixtureFailureV1::ContextClosing);
    let stopped = stop(run(&mut worker, &mut || true)?)?;
    assert_eq!(worker.invoked(), [1, 4]);
    assert_eq!(stopped, CommunityPassWorkStopV1::ContextClosing);
    Ok(())
}

#[test]
fn a_guest_declared_failure_carries_its_error() -> TestResult {
    let mut worker = CommunityFixtureWorkerV1::new()
        .failing(6, CommunityFixtureFailureV1::GuestDeclared(guest_error()));
    let stopped = stop(run(&mut worker, &mut || true)?)?;
    let CommunityPassWorkStopV1::Failed(failures) = stopped else {
        return Err("expected failed invocations".into());
    };
    assert_eq!(failures.len(), 1);
    let observed = failures[0].observed(None).ok_or("observable")?;
    assert_eq!(observed.host_failure, HostError::GuestDeclaredFailure);
    assert_eq!(observed.invocation_id, Some([0x23; 16]));
    assert!(observed.guest_error == Some(CommunityGuestErrorV1::from_guest_error(&guest_error())));
    Ok(())
}

#[test]
fn failed_invocations_and_a_later_launch_refusal_report_the_invocations() -> TestResult {
    let mut worker = CommunityFixtureWorkerV1::new()
        .failing(1, CommunityFixtureFailureV1::Invocation)
        .failing(4, CommunityFixtureFailureV1::GuestDeclared(guest_error()))
        .failing(6, CommunityFixtureFailureV1::Launch);
    let stopped = stop(run(&mut worker, &mut || true)?)?;
    assert_eq!(worker.invoked(), [1, 4, 6]);
    let CommunityPassWorkStopV1::Failed(failures) = stopped else {
        return Err("expected failed invocations".into());
    };
    let indices: Vec<usize> = failures
        .iter()
        .map(CommunityPassWorkFailureV1::roster_index)
        .collect();
    assert_eq!(indices, [1, 4]);
    Ok(())
}

#[test]
fn a_gate_that_closes_latches_before_any_delivery() -> TestResult {
    let mut worker = CommunityFixtureWorkerV1::new();
    let stopped = stop(run(&mut worker, &mut closes_at(1))?)?;
    assert!(worker.invoked().is_empty());
    assert_eq!(stopped, CommunityPassWorkStopV1::ContextClosing);
    Ok(())
}

#[test]
fn a_gate_that_closes_after_a_result_drops_the_output() -> TestResult {
    let mut worker = CommunityFixtureWorkerV1::new();
    let stopped = stop(run(&mut worker, &mut closes_at(2))?)?;
    assert_eq!(worker.invoked(), [1]);
    assert_eq!(stopped, CommunityPassWorkStopV1::ContextClosing);
    Ok(())
}
