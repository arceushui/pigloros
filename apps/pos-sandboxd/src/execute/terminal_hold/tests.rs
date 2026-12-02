use pos_reference::sandbox_provider_protocol::CancelSource;

use super::super::{recheck_and_open, AttemptCancel, Bounds};
use super::*;
use crate::terminal_capture::custody_tests::{terminal_fixture, TerminalFixture, INVOCATION};
use crate::test_fixtures::{capture_store, checked_root, LoopbackConnector, TestResult, ATTEMPT};
use crate::{ActiveAttempt, AttemptLimitEventSource, ReleaseResources, TerminalServiceError};

const LIMIT: Duration = Duration::from_secs(10);

async fn run_to_settled(
    cancelled: bool,
    settled_invocation: [u8; 16],
) -> TestResult<(Result<SystemdExecution, SystemdFailure>, bool)> {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(settled_invocation).await?;
    let (store_root, store) = capture_store()?;
    let cancel = AttemptCancel::new();
    let signal = cancel.signal();
    if cancelled {
        cancel.cancel(CancelSource::CancelRequest);
    }
    let evidence = ReleaseResources::new(
        crate::launcher::clock::monotonic_ns()?,
        cgroup.capture_limit_events()?,
        cgroup.read_effective_limits()?,
    );
    let (_, stdio, channels) = recheck_and_open(&attempt, || Ok(checked_root(&attempt)))?;
    drop(stdio);
    let deadline = Instant::now() + LIMIT;
    let released = ReleasedUnit {
        active: ActiveAttempt::record(attempt, deadline, [0x62; 32]),
        started,
        cgroup,
        evidence,
        bound: Bound::<LoopbackConnector>::None,
        store,
        bounds: Bounds {
            deadline,
            call: Duration::from_secs(1),
        },
        cancel: signal,
        channels,
    };
    let seconds = Duration::from_secs;
    let cleanup = CleanupBudget::new(seconds(6), seconds(7), seconds(8), seconds(9), LIMIT)?;
    let (execution, fixture) = tokio::join!(
        Box::pin(manager.supervise_terminal_hold(released, release, cleanup)),
        processes.finish_after_retirement(cancelled, LIMIT)
    );
    fixture?;
    drop(store_root);
    Ok((execution, processes.unpinned()))
}

fn assert_settled_execution(execution: &SystemdExecution, ending: AttemptEnding) -> TestResult {
    assert_eq!(execution.attempt_id, ATTEMPT);
    assert_eq!(execution.ending, ending);
    assert!(matches!(execution.network, NetworkEvidence::None));
    let terminal = execution
        .evidence
        .terminal()
        .ok_or("missing terminal evidence")?;
    let snapshot = terminal.terminal().as_ref().map_err(ToString::to_string)?;
    assert_eq!(
        snapshot.raw(AttemptLimitEventSource::PidsEventsLocal),
        b"max 0\n"
    );
    let service = terminal.service().as_ref().map_err(ToString::to_string)?;
    assert_eq!(service.invocation_id(), INVOCATION);
    assert_eq!(service.result(), SystemdServiceResult::Success);
    assert!(terminal.unpinned().is_ok());
    Ok(())
}

#[tokio::test]
async fn the_owner_captures_before_retirement_then_settles_the_empty_invocation() -> TestResult {
    let (execution, unpinned) = Box::pin(run_to_settled(false, INVOCATION)).await?;
    assert_settled_execution(&execution?, AttemptEnding::CgroupEmpty)?;
    assert!(unpinned);
    Ok(())
}

#[tokio::test]
async fn cancellation_requests_stop_and_keeps_the_same_terminal_custody_order() -> TestResult {
    let (execution, unpinned) = Box::pin(run_to_settled(true, INVOCATION)).await?;
    assert_settled_execution(&execution?, AttemptEnding::Cancelled { watchdog: None })?;
    assert!(unpinned);
    Ok(())
}

#[tokio::test]
async fn a_settled_result_from_another_invocation_yields_no_terminal_evidence() -> TestResult {
    let (execution, unpinned) = Box::pin(run_to_settled(false, [0x22; 16])).await?;
    let Err(failure) = execution else {
        return Err("another invocation cannot settle the attempt".into());
    };
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the qualified owner did not reject the terminal capture".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Settled(TerminalServiceError::Read(
            SystemdUnitResultError::InvocationMismatch
        )))
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!unpinned);
    Ok(())
}
