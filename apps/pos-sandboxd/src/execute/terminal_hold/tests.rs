use pos_reference::sandbox_provider_protocol::CancelSource;

use super::super::{recheck_and_open, AttemptCancel, Bounds};
use super::*;
use crate::terminal_capture::custody_tests::{terminal_fixture, TerminalFixture, INVOCATION};
use crate::test_fixtures::{capture_store, checked_root, LoopbackConnector, TestResult, ATTEMPT};
use crate::{
    ActiveAttempt, AttemptCgroupError, AttemptLimitEventSource, ReleaseResources,
    TerminalServiceError,
};

const LIMIT: Duration = Duration::from_secs(10);
const GRACE: Duration = Duration::from_secs(6);

#[derive(Clone, Copy)]
enum Finish {
    PayloadExit,
    Cancelled,
    Escalated,
    TimeoutWithWitness,
    TimeoutWithoutWitness,
}

struct SupervisorRun {
    execution: Result<SystemdExecution, SystemdFailure>,
    unpinned: bool,
    started_at: Instant,
    stop_seen: Option<Instant>,
    running: Option<RunningTimeoutWitness>,
}

async fn run_supervisor(finish: Finish, settled_invocation: [u8; 16]) -> TestResult<SupervisorRun> {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(
        settled_invocation,
        matches!(
            finish,
            Finish::TimeoutWithWitness | Finish::TimeoutWithoutWitness
        ),
    )
    .await?;
    let (store_root, store) = capture_store()?;
    let cancel = AttemptCancel::new();
    let signal = cancel.signal();
    let cancelled = matches!(finish, Finish::Cancelled | Finish::Escalated);
    if cancelled {
        cancel.cancel(CancelSource::CancelRequest);
    }
    let running = if matches!(finish, Finish::TimeoutWithWitness) {
        Some(
            manager
                .read_running_timeout_witness(&started, INVOCATION)
                .await?
                .ok_or("the manager did not supply an initial running witness")?,
        )
    } else {
        None
    };
    let evidence = ReleaseResources::new(
        crate::launcher::clock::monotonic_ns()?,
        cgroup.capture_limit_events()?,
        cgroup.read_effective_limits()?,
    )
    .with_running(running);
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
    let cleanup = CleanupBudget::new(GRACE, seconds(7), seconds(8), seconds(9), LIMIT)?;
    let started_at = Instant::now();
    let (execution, stop_seen) = tokio::join!(
        Box::pin(manager.supervise_terminal_hold(released, release, cleanup)),
        async {
            match finish {
                Finish::Escalated => processes.observe_fallback(LIMIT).await.map(Some),
                _ => processes
                    .finish_after_retirement(cancelled, LIMIT)
                    .await
                    .map(|()| None),
            }
        }
    );
    if matches!(finish, Finish::Escalated) {
        assert_eq!(processes.stop_calls(), 1);
    }
    let stop_seen = stop_seen?;
    drop(store_root);
    Ok(SupervisorRun {
        execution,
        unpinned: processes.unpinned(),
        started_at,
        stop_seen,
        running,
    })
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
    let run = Box::pin(run_supervisor(Finish::PayloadExit, INVOCATION)).await?;
    assert_settled_execution(&run.execution?, AttemptEnding::CgroupEmpty)?;
    assert!(run.unpinned);
    Ok(())
}

#[tokio::test]
async fn cancellation_requests_stop_and_keeps_the_same_terminal_custody_order() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::Cancelled, INVOCATION)).await?;
    assert_settled_execution(&run.execution?, AttemptEnding::Cancelled { watchdog: None })?;
    assert!(run.unpinned);
    Ok(())
}

#[tokio::test]
async fn a_settled_result_from_another_invocation_yields_no_terminal_evidence() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::PayloadExit, [0x22; 16])).await?;
    let Err(failure) = run.execution else {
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
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn an_extra_cgroup_member_forfeits_capture_and_keeps_the_first_stop_deadlines() -> TestResult
{
    let run = Box::pin(run_supervisor(Finish::Escalated, INVOCATION)).await?;
    let Err(failure) = run.execution else {
        return Err("a nonexclusive helper cannot produce terminal evidence".into());
    };
    assert_eq!(failure.unit, UnitState::Killed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the qualified owner did not reject the terminal capture".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Cgroup(
            AttemptCgroupError::ControlProcessNotAlone
        ))
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    let deadlines = evidence
        .terminal_deadlines()
        .ok_or("cleanup deadlines were lost")?;
    let stop_seen = run.stop_seen.ok_or("the first StopUnit was not observed")?;
    let grace = deadlines.shutdown().grace().into_std();
    assert!((run.started_at + GRACE..=stop_seen + GRACE).contains(&grace));
    assert_eq!(
        deadlines
            .released()
            .into_std()
            .checked_duration_since(grace),
        LIMIT.checked_sub(GRACE),
    );
    Ok(())
}

#[tokio::test]
async fn a_settled_timeout_binds_the_original_running_witness_and_stop_post_capture() -> TestResult
{
    let run = Box::pin(run_supervisor(Finish::TimeoutWithWitness, INVOCATION)).await?;
    let running = run.running.ok_or("missing initial running witness")?;
    assert!(run.unpinned);
    let execution = run.execution?;
    let terminal = execution
        .evidence
        .terminal()
        .ok_or("missing terminal evidence")?;
    let proof = terminal
        .timeout_proof()
        .ok_or("missing runtime timeout proof")?;
    assert_eq!(proof.invocation_id, INVOCATION);
    assert_eq!(proof.running_started_at, running.started_at);
    assert_eq!(proof.running_checked_at, running.checked_at);
    let service = terminal.service().as_ref().map_err(ToString::to_string)?;
    assert_eq!(service.result(), SystemdServiceResult::Timeout);
    assert_eq!(proof.stop_post_service, ServiceFacts::from(service));
    let observed = terminal
        .terminal()
        .as_ref()
        .map_err(ToString::to_string)?
        .observed_at_ns()
        .ok_or("terminal capture lacks a timestamp")?;
    assert!(proof.running_checked_at.get() <= observed);
    assert!(proof.running_started_at <= proof.active_exit);
    assert!((proof.active_exit.get()..=proof.stop_post_checked_at.get()).contains(&observed));
    Ok(())
}

#[tokio::test]
async fn a_settled_timeout_without_a_running_witness_cannot_produce_terminal_evidence() -> TestResult
{
    let run = Box::pin(run_supervisor(Finish::TimeoutWithoutWitness, INVOCATION)).await?;
    let Err(failure) = run.execution else {
        return Err("a timeout without a running witness cannot produce terminal evidence".into());
    };
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the qualified owner did not reject the terminal capture".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::TimeoutProof)
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    Ok(())
}
