use pos_reference::sandbox_provider_protocol::{
    CancelSource, LocalNetworkTermination, SandboxExecutionMode,
};

use super::super::{recheck_and_open, AttemptCancel, Bounds};
use super::*;
use crate::terminal_capture::custody_tests::{
    terminal_fixture, terminal_fixture_with_delayed_helper_exec,
    terminal_fixture_without_payload_pidfd, TerminalFixture, EXIT_CODE, INVOCATION, SIGNALLED,
};
use crate::test_fixtures::{capture_store, checked_root, TestResult, ATTEMPT, REQUEST};
use crate::{
    ActiveAttempt, AdmittedAttempt, AttemptCgroupError, AttemptLimitEventSource, ReleaseResources,
    SystemdUnitResultError, TerminalServiceError,
};
use std::io::{Read as _, Write as _};
use std::os::{fd::OwnedFd, unix::net::UnixStream};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

const LIMIT: Duration = Duration::from_secs(10);
const GRACE: Duration = Duration::from_secs(3);
const READ_LIMIT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
enum Finish {
    PayloadExit,
    Cancelled,
    Escalated,
    MissingHelper,
    HelperStartsDuringKill,
    CancelledAfterCapture,
    HoldSettledResult,
    HelperTimeout,
    TimeoutFirstVisibleAfterCapture,
    TimeoutWithWitness,
    TimeoutWithoutWitness,
    PayloadPidfdUnavailable,
    LocalProtocolFailure,
    LocalProtocolFailureKillFails,
    CancelledLocalProtocolFailure,
    WatchdogKill,
    WatchdogKillFails,
    WatchdogKillStalls,
    CancelledAfterFailedWatchdogKill,
    LocalServeFailure,
    AdapterReadStalls,
    NetworkJoinStalls,
    NonzeroExit,
    Signalled,
    UnpinFails,
    CgroupStaysPopulated,
}

#[derive(Clone, Copy)]
enum SettleFault {
    None,
    UnpinFails,
    CgroupStaysPopulated,
}

#[derive(Clone, Copy)]
enum MainKill {
    Acknowledged,
    Fails,
    Stalls,
}

#[derive(Clone, Copy)]
enum FixtureMode {
    Standard,
    DelayedHelperExec,
    PayloadPidfdUnavailable,
}

#[derive(Clone, Copy)]
enum ServiceMode {
    Success,
    TimeoutAfterCapture,
    RuntimeTimeoutWithWitness,
    RuntimeTimeoutWithoutWitness,
    NonzeroExit,
    Signalled,
}

impl ServiceMode {
    const fn runtime_timeout(self) -> bool {
        matches!(
            self,
            Self::RuntimeTimeoutWithWitness | Self::RuntimeTimeoutWithoutWitness
        )
    }

    const fn needs_running_witness(self) -> bool {
        matches!(self, Self::RuntimeTimeoutWithWitness)
    }
}

#[derive(Clone, Copy)]
enum ProcessObservation {
    RetirePayload {
        await_stop: bool,
    },
    ProtocolFailureKill,
    MainProcessKill,
    IndependentExitAfterKillFailure,
    CancelAfterFailedKillFallback,
    Untouched,
    Escalate {
        wait_for_stop: bool,
        start_helper_during_kill: bool,
    },
}

impl ProcessObservation {
    const fn expects_stop_call(self) -> bool {
        match self {
            Self::RetirePayload { await_stop } => await_stop,
            Self::ProtocolFailureKill | Self::MainProcessKill | Self::Untouched => false,
            Self::IndependentExitAfterKillFailure | Self::CancelAfterFailedKillFallback => true,
            Self::Escalate { wait_for_stop, .. } => wait_for_stop,
        }
    }
}

#[derive(Clone, Copy)]
enum CaptureObservation {
    None,
    CancelAfterControlPid,
    HoldSettledResult,
}

#[derive(Clone, Copy)]
enum NetworkObservation {
    None,
    LocalProtocolFailure,
    LocalServeFailure,
    LocalIdle,
}

#[derive(Clone, Copy)]
struct FinishScenario {
    fixture: FixtureMode,
    service: ServiceMode,
    cancel_before_capture: bool,
    keep_adapter_stdio: bool,
    main_kill: MainKill,
    hide_stop_post_helper: bool,
    processes: ProcessObservation,
    capture: CaptureObservation,
    network: NetworkObservation,
    settle: SettleFault,
}

impl FinishScenario {
    const STANDARD: Self = Self {
        fixture: FixtureMode::Standard,
        service: ServiceMode::Success,
        cancel_before_capture: false,
        keep_adapter_stdio: false,
        main_kill: MainKill::Acknowledged,
        hide_stop_post_helper: false,
        processes: ProcessObservation::RetirePayload { await_stop: false },
        capture: CaptureObservation::None,
        network: NetworkObservation::None,
        settle: SettleFault::None,
    };

    const fn for_late_finish(finish: Finish) -> Self {
        match finish {
            Finish::WatchdogKill => Self {
                processes: ProcessObservation::MainProcessKill,
                ..Self::STANDARD
            },
            Finish::WatchdogKillFails => Self {
                main_kill: MainKill::Fails,
                processes: ProcessObservation::IndependentExitAfterKillFailure,
                ..Self::STANDARD
            },
            Finish::WatchdogKillStalls => Self {
                main_kill: MainKill::Stalls,
                processes: ProcessObservation::Untouched,
                ..Self::STANDARD
            },
            Finish::CancelledAfterFailedWatchdogKill => Self {
                main_kill: MainKill::Fails,
                processes: ProcessObservation::CancelAfterFailedKillFallback,
                ..Self::STANDARD
            },
            Finish::LocalServeFailure => Self {
                network: NetworkObservation::LocalServeFailure,
                processes: ProcessObservation::Untouched,
                ..Self::STANDARD
            },
            Finish::NetworkJoinStalls => Self {
                network: NetworkObservation::LocalIdle,
                ..Self::STANDARD
            },
            Finish::AdapterReadStalls => Self {
                keep_adapter_stdio: true,
                ..Self::STANDARD
            },
            Finish::NonzeroExit => Self {
                service: ServiceMode::NonzeroExit,
                ..Self::STANDARD
            },
            Finish::Signalled => Self {
                service: ServiceMode::Signalled,
                ..Self::STANDARD
            },
            Finish::UnpinFails => Self {
                settle: SettleFault::UnpinFails,
                ..Self::STANDARD
            },
            Finish::CgroupStaysPopulated => Self {
                settle: SettleFault::CgroupStaysPopulated,
                ..Self::STANDARD
            },
            _ => Self::STANDARD,
        }
    }

    const fn for_finish(finish: Finish) -> Self {
        match finish {
            Finish::PayloadExit => Self::STANDARD,
            Finish::Cancelled => Self {
                cancel_before_capture: true,
                processes: ProcessObservation::RetirePayload { await_stop: true },
                ..Self::STANDARD
            },
            Finish::Escalated => Self {
                cancel_before_capture: true,
                processes: ProcessObservation::Escalate {
                    wait_for_stop: true,
                    start_helper_during_kill: false,
                },
                ..Self::STANDARD
            },
            Finish::MissingHelper => Self {
                cancel_before_capture: true,
                hide_stop_post_helper: true,
                processes: ProcessObservation::Escalate {
                    wait_for_stop: true,
                    start_helper_during_kill: false,
                },
                ..Self::STANDARD
            },
            Finish::HelperStartsDuringKill => Self {
                fixture: FixtureMode::DelayedHelperExec,
                cancel_before_capture: true,
                hide_stop_post_helper: true,
                processes: ProcessObservation::Escalate {
                    wait_for_stop: true,
                    start_helper_during_kill: true,
                },
                ..Self::STANDARD
            },
            Finish::CancelledAfterCapture => Self {
                fixture: FixtureMode::DelayedHelperExec,
                capture: CaptureObservation::CancelAfterControlPid,
                ..Self::STANDARD
            },
            Finish::HoldSettledResult => Self {
                capture: CaptureObservation::HoldSettledResult,
                ..Self::STANDARD
            },
            Finish::HelperTimeout => Self {
                fixture: FixtureMode::DelayedHelperExec,
                processes: ProcessObservation::Escalate {
                    wait_for_stop: false,
                    start_helper_during_kill: false,
                },
                ..Self::STANDARD
            },
            Finish::TimeoutFirstVisibleAfterCapture => Self {
                service: ServiceMode::TimeoutAfterCapture,
                ..Self::STANDARD
            },
            Finish::TimeoutWithWitness => Self {
                service: ServiceMode::RuntimeTimeoutWithWitness,
                ..Self::STANDARD
            },
            Finish::TimeoutWithoutWitness => Self {
                service: ServiceMode::RuntimeTimeoutWithoutWitness,
                ..Self::STANDARD
            },
            Finish::PayloadPidfdUnavailable => Self {
                fixture: FixtureMode::PayloadPidfdUnavailable,
                processes: ProcessObservation::Escalate {
                    wait_for_stop: false,
                    start_helper_during_kill: false,
                },
                ..Self::STANDARD
            },
            Finish::LocalProtocolFailure => Self {
                network: NetworkObservation::LocalProtocolFailure,
                processes: ProcessObservation::ProtocolFailureKill,
                ..Self::STANDARD
            },
            Finish::LocalProtocolFailureKillFails => Self {
                network: NetworkObservation::LocalProtocolFailure,
                processes: ProcessObservation::IndependentExitAfterKillFailure,
                main_kill: MainKill::Fails,
                ..Self::STANDARD
            },
            Finish::CancelledLocalProtocolFailure => Self {
                network: NetworkObservation::LocalProtocolFailure,
                processes: ProcessObservation::RetirePayload { await_stop: true },
                cancel_before_capture: true,
                ..Self::STANDARD
            },
            late => Self::for_late_finish(late),
        }
    }
}

fn local_attempt(attempt: &AdmittedAttempt) -> TestResult<AdmittedAttempt> {
    Ok(
        AdmittedAttempt::for_test(ATTEMPT, attempt.authority(), SandboxExecutionMode::Local)?
            .with_launcher(attempt.launcher().clone()),
    )
}

struct TestConnector {
    panics: bool,
}

impl crate::NetworkReadback for TestConnector {
    fn readback(
        &self,
        _deadline: std::time::Instant,
    ) -> Result<pos_reference::sandbox_provider_protocol::LocalNetworkReadback, crate::ReadbackError>
    {
        Err(crate::ReadbackError::Transport)
    }
}

impl crate::RemoveNetwork for TestConnector {
    fn remove(&mut self) -> Result<(), crate::NetworkRemovalFailure> {
        Ok(())
    }
}

impl NetworkEndpointConnector for TestConnector {
    fn connect(
        &mut self,
        endpoint: std::net::SocketAddr,
        timeout: Duration,
    ) -> std::io::Result<std::net::TcpStream> {
        if self.panics {
            std::panic::resume_unwind(Box::new("the connector failed"));
        }
        std::net::TcpStream::connect_timeout(&endpoint, timeout)
    }
}

fn network_bound(observation: NetworkObservation) -> TestResult<Bound<TestConnector>> {
    let panics = matches!(observation, NetworkObservation::LocalServeFailure);
    match observation {
        NetworkObservation::None => Ok(Bound::None),
        NetworkObservation::LocalProtocolFailure
        | NetworkObservation::LocalServeFailure
        | NetworkObservation::LocalIdle => {
            let plan = crate::test_fixtures::plan()?;
            let (adapter, binding, connector) = crate::test_fixtures::bound_proxy(
                plan.clone(),
                std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
                TestConnector { panics },
            )?;
            let mut adapter = UnixStream::from(OwnedFd::from(adapter));
            if panics {
                pos_reference::sandbox_provider_protocol::NetworkExchangeRequest::new(
                    &plan, REQUEST,
                )?
                .write_to(&mut adapter)?;
                std::thread::spawn(move || adapter.read_to_end(&mut Vec::new()));
            } else if matches!(observation, NetworkObservation::LocalIdle) {
                std::thread::spawn(move || adapter.read_to_end(&mut Vec::new()));
            } else {
                adapter.write_all(&[0, 0, 0, 0])?;
                drop(adapter);
            }
            Ok(Bound::Local(Box::new(binding), connector))
        }
    }
}

struct SupervisorRun {
    execution: Result<SystemdExecution, SystemdFailure>,
    unpinned: bool,
    cgroup_killed: bool,
    cgroup_empty: bool,
    stop_calls: usize,
    started_at: Instant,
    completed_at: Instant,
    stop_seen: Option<Instant>,
    running: Option<RunningTimeoutWitness>,
    main_kill_calls: usize,
}

async fn run_supervisor(finish: Finish, settled_invocation: [u8; 16]) -> TestResult<SupervisorRun> {
    let scenario = FinishScenario::for_finish(finish);
    let mut fixture = fixture_for(scenario, settled_invocation).await?;
    match scenario.main_kill {
        MainKill::Acknowledged => {}
        MainKill::Fails => fixture.processes.fail_main_kill(),
        MainKill::Stalls => fixture.processes.stall_main_kill(),
    }
    if !matches!(scenario.network, NetworkObservation::None) {
        fixture.attempt = local_attempt(&fixture.attempt)?;
    }
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = fixture;
    let (store_root, store) = capture_store()?;
    let bound = network_bound(scenario.network)?;
    let cancel = AttemptCancel::new();
    let signal = cancel.signal();
    if scenario.cancel_before_capture {
        cancel.cancel(CancelSource::CancelRequest);
    }
    let running = if scenario.service.needs_running_witness() {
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
        None,
    )
    .with_runtime_timeout(running);
    let (_, stdio, channels) = recheck_and_open(&attempt, || Ok(checked_root(&attempt)))?;
    let held_stdio = scenario.keep_adapter_stdio.then_some(stdio);
    if matches!(scenario.capture, CaptureObservation::HoldSettledResult) {
        processes.hold_settled_result();
    }
    let control_pid_reads = processes.control_pid_reads();
    let result_gate = processes.settled_result_gate();
    let attempt_limit = attempt_limit(finish);
    let deadline = Instant::now() + attempt_limit;
    let released = ReleasedUnit {
        active: ActiveAttempt::record(attempt, deadline, [0x62; 32]),
        started,
        cgroup,
        evidence,
        bound,
        store,
        bounds: Bounds {
            deadline,
            call: call_limit(finish),
        },
        cancel: signal,
        channels,
    };
    let seconds = Duration::from_secs;
    let cleanup = CleanupBudget::new(grace_of(finish), seconds(7), seconds(8), seconds(9), LIMIT)?;
    let started_at = Instant::now();
    let (execution, stop_seen, observation) = tokio::join!(
        Box::pin(manager.settle_release(Ok(released), release, cleanup)),
        observe_processes(scenario.processes, &mut processes, &cancel),
        observe_capture(scenario.capture, &cancel, control_pid_reads, result_gate),
    );
    observation?;
    if scenario.processes.expects_stop_call() {
        assert_eq!(processes.stop_calls(), 1);
    }
    let stop_seen = stop_seen?;
    let cgroup_killed = processes.cgroup_kill_requested()?;
    let cgroup_empty = processes.cgroup_empty()?;
    let stop_calls = processes.stop_calls();
    let main_kill_calls = processes.main_kill_calls();
    let completed_at = Instant::now();
    drop((store_root, held_stdio));
    Ok(SupervisorRun {
        execution,
        unpinned: processes.unpinned(),
        cgroup_killed,
        cgroup_empty,
        stop_calls,
        started_at,
        completed_at,
        stop_seen,
        running,
        main_kill_calls,
    })
}

fn grace_of(finish: Finish) -> Duration {
    if matches!(finish, Finish::CgroupStaysPopulated) {
        Duration::from_millis(1_500)
    } else {
        GRACE
    }
}

fn call_limit(finish: Finish) -> Duration {
    if matches!(finish, Finish::WatchdogKillStalls) {
        Duration::from_secs(10)
    } else {
        Duration::from_secs(1)
    }
}

fn attempt_limit(finish: Finish) -> Duration {
    if matches!(finish, Finish::HelperTimeout) {
        Duration::from_secs(2)
    } else if matches!(
        finish,
        Finish::WatchdogKill
            | Finish::WatchdogKillFails
            | Finish::WatchdogKillStalls
            | Finish::CancelledAfterFailedWatchdogKill
    ) {
        Duration::from_millis(100)
    } else {
        LIMIT
    }
}

async fn fixture_for(
    scenario: FinishScenario,
    settled_invocation: [u8; 16],
) -> TestResult<TerminalFixture> {
    let mut fixture = match scenario.fixture {
        FixtureMode::Standard => {
            terminal_fixture(settled_invocation, scenario.service.runtime_timeout()).await?
        }
        FixtureMode::DelayedHelperExec => {
            terminal_fixture_with_delayed_helper_exec(
                settled_invocation,
                scenario.service.runtime_timeout(),
                true,
            )
            .await?
        }
        FixtureMode::PayloadPidfdUnavailable => {
            terminal_fixture_without_payload_pidfd(settled_invocation).await?
        }
    };
    match scenario.settle {
        SettleFault::None => {}
        SettleFault::UnpinFails => fixture.processes.fail_unpin(),
        SettleFault::CgroupStaysPopulated => fixture.processes.keep_cgroup_populated(),
    }
    if scenario.hide_stop_post_helper {
        fixture.processes.hide_stop_post_helper();
    }
    if matches!(scenario.service, ServiceMode::TimeoutAfterCapture) {
        fixture.processes.timeout_after_settle();
    }
    match scenario.service {
        ServiceMode::NonzeroExit => fixture.processes.exit_with(EXIT_CODE),
        ServiceMode::Signalled => fixture.processes.exit_with(SIGNALLED),
        _ => {}
    }
    Ok(fixture)
}

async fn observe_processes(
    observation: ProcessObservation,
    processes: &mut crate::terminal_capture::custody_tests::FixtureProcesses,
    cancel: &AttemptCancel,
) -> std::io::Result<Option<Instant>> {
    match observation {
        ProcessObservation::Untouched => Ok(None),
        ProcessObservation::CancelAfterFailedKillFallback => {
            processes.await_failed_kill_fallback(LIMIT).await?;
            cancel.cancel(CancelSource::CancelRequest);
            tokio::time::sleep(Duration::from_millis(100)).await;
            processes.finish_after_retirement(false, LIMIT).await?;
            Ok(None)
        }
        ProcessObservation::RetirePayload { await_stop } => processes
            .finish_after_retirement(await_stop, LIMIT)
            .await
            .map(|()| None),
        ProcessObservation::ProtocolFailureKill => {
            processes.finish_after_main_kill(LIMIT).await.map(|()| None)
        }
        ProcessObservation::MainProcessKill => {
            processes.finish_after_main_kill(LIMIT).await.map(|()| None)
        }
        ProcessObservation::IndependentExitAfterKillFailure => processes
            .exit_payload_after_failed_kill(LIMIT)
            .await
            .map(|()| None),
        ProcessObservation::Escalate {
            wait_for_stop,
            start_helper_during_kill,
        } => processes
            .observe_fallback(LIMIT, wait_for_stop, start_helper_during_kill, false)
            .await
            .map(Some),
    }
}

async fn observe_capture(
    observation: CaptureObservation,
    cancel: &AttemptCancel,
    control_pid_reads: Arc<AtomicUsize>,
    result_gate: Arc<crate::terminal_capture::custody_tests::SettledResultGate>,
) -> std::io::Result<()> {
    match observation {
        CaptureObservation::None => Ok(()),
        CaptureObservation::CancelAfterControlPid => {
            tokio::time::timeout(LIMIT, async {
                while control_pid_reads.load(Ordering::Acquire) == 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .map_err(std::io::Error::other)?;
            cancel.cancel(CancelSource::CancelRequest);
            Ok(())
        }
        CaptureObservation::HoldSettledResult => result_gate.wait_until_entered(LIMIT).await,
    }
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
    assert!(run.cgroup_empty);
    assert!(!run.cgroup_killed);
    assert_settled_execution(&run.execution?, AttemptEnding::CgroupEmpty)?;
    assert!(run.unpinned);
    Ok(())
}

#[tokio::test]
async fn a_local_protocol_failure_kills_main_and_keeps_terminal_capture() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::LocalProtocolFailure, INVOCATION)).await?;
    assert!(run.cgroup_empty);
    assert!(!run.cgroup_killed);
    assert!(run.unpinned);
    assert_eq!(run.main_kill_calls, 1);
    let execution = run.execution?;
    assert_eq!(execution.ending, AttemptEnding::ProtocolFailureKilled);
    assert_eq!(
        execution.network.termination(),
        Some(LocalNetworkTermination::ProtocolFailure)
    );
    assert!(execution.network.transcript_digests().is_empty());
    let terminal = execution
        .evidence
        .terminal()
        .ok_or("the Local protocol failure lost terminal evidence")?;
    assert!(terminal.terminal().is_ok());
    assert!(terminal.unpinned().is_ok());
    Ok(())
}

#[tokio::test]
async fn a_failed_local_protocol_kill_aborts_capture_with_no_terminal_evidence() -> TestResult {
    let run = Box::pin(run_supervisor(
        Finish::LocalProtocolFailureKillFails,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_killed);
    assert!(!run.unpinned);
    assert_eq!(run.stop_calls, 1);
    assert_eq!(run.main_kill_calls, 1);
    let Err(failure) = run.execution else {
        return Err("an unacknowledged Local kill cannot produce terminal evidence".into());
    };
    assert!(failure
        .evidence
        .as_ref()
        .is_some_and(|evidence| evidence.terminal().is_none()));
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not report the unacknowledged kill".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::MainKillUnacknowledged)
    ));
    Ok(())
}

#[tokio::test]
async fn watchdog_main_kill_causes_the_helper_and_keeps_terminal_capture() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::WatchdogKill, INVOCATION)).await?;
    assert!(run.cgroup_empty);
    assert!(!run.cgroup_killed);
    assert_eq!(run.stop_calls, 0);
    assert_eq!(run.main_kill_calls, 1);
    let execution = run.execution?;
    assert_eq!(execution.ending, AttemptEnding::WatchdogKilled);
    let terminal = execution
        .evidence
        .terminal()
        .ok_or("watchdog terminal capture was lost")?;
    assert!(terminal.terminal().is_ok());
    Ok(())
}

#[tokio::test]
async fn an_unacknowledged_watchdog_kill_aborts_capture_with_no_terminal_evidence() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::WatchdogKillFails, INVOCATION)).await?;
    assert!(run.cgroup_killed);
    assert!(!run.unpinned);
    assert_eq!(run.stop_calls, 1);
    assert_eq!(run.main_kill_calls, 1);
    let Err(failure) = run.execution else {
        return Err("an unacknowledged watchdog kill cannot produce terminal evidence".into());
    };
    assert!(failure
        .evidence
        .as_ref()
        .is_some_and(|evidence| evidence.terminal().is_none()));
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not report the unacknowledged watchdog kill".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::MainKillUnacknowledged)
    ));
    Ok(())
}

#[tokio::test]
async fn cancellation_before_local_protocol_failure_uses_stop_without_a_main_kill() -> TestResult {
    let run = Box::pin(run_supervisor(
        Finish::CancelledLocalProtocolFailure,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_empty);
    assert!(!run.cgroup_killed);
    assert!(run.unpinned);
    assert_eq!(run.stop_calls, 1);
    assert_eq!(run.main_kill_calls, 0);
    let execution = run.execution?;
    assert_eq!(
        execution.ending,
        AttemptEnding::Cancelled { watchdog: None }
    );
    assert_eq!(
        execution.network.termination(),
        Some(LocalNetworkTermination::ProtocolFailure)
    );
    let terminal = execution
        .evidence
        .terminal()
        .ok_or("cancellation lost terminal evidence")?;
    assert!(terminal.terminal().is_ok());
    assert!(terminal.unpinned().is_ok());
    Ok(())
}

#[tokio::test]
async fn cancellation_requests_stop_and_keeps_the_same_terminal_custody_order() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::Cancelled, INVOCATION)).await?;
    assert!(run.cgroup_empty);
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
    assert_eq!(failure.unit, UnitState::KillFailed);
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
    assert!(run.cgroup_killed);
    assert!(run.cgroup_empty);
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
async fn a_missing_stop_post_helper_fails_closed_and_escalates_the_cgroup() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::MissingHelper, INVOCATION)).await?;
    assert!(run.cgroup_killed);
    assert!(run.cgroup_empty);
    let Err(failure) = run.execution else {
        return Err("terminal evidence cannot be produced when the helper is missing".into());
    };
    assert_eq!(failure.unit, UnitState::Killed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not fail closed on the missing helper".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn an_unavailable_payload_pidfd_forfeits_terminal_capture_and_kills_the_cgroup() -> TestResult
{
    let run = Box::pin(run_supervisor(Finish::PayloadPidfdUnavailable, INVOCATION)).await?;
    assert!(run.cgroup_killed);
    assert!(run.cgroup_empty);
    assert_eq!(run.stop_calls, 0);
    let Err(failure) = run.execution else {
        return Err("terminal evidence cannot be captured without the payload pidfd".into());
    };
    assert_eq!(failure.unit, UnitState::Killed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not fail closed on an unavailable payload pidfd".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Process(
            crate::KernelObservationError::NoMainProcess
        ))
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn a_helper_starting_during_kill_unit_cannot_create_terminal_evidence() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::HelperStartsDuringKill, INVOCATION)).await?;
    assert!(run.cgroup_killed);
    assert!(run.cgroup_empty);
    let Err(failure) = run.execution else {
        return Err("a helper appearing during escalation cannot create terminal evidence".into());
    };
    assert_eq!(failure.unit, UnitState::Killed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not fail closed during helper escalation".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn a_settled_result_read_held_past_its_limit_returns_before_the_grace_deadline() -> TestResult
{
    let run = Box::pin(run_supervisor(Finish::HoldSettledResult, INVOCATION)).await?;
    let Err(failure) = run.execution else {
        return Err("a held settled-result read cannot produce terminal evidence".into());
    };
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not bound the settled-result read".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    let deadlines = evidence
        .terminal_deadlines()
        .ok_or("the original cleanup deadlines were lost")?;
    let grace = deadlines.shutdown().grace().into_std();
    assert!(run.completed_at < grace);
    assert!((run.started_at + GRACE..=run.completed_at + GRACE).contains(&grace));
    Ok(())
}

#[tokio::test]
async fn cancellation_after_capture_entry_keeps_terminal_custody() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::CancelledAfterCapture, INVOCATION)).await?;
    assert!(run.cgroup_empty);
    assert_eq!(run.stop_calls, 0);
    assert!(run.unpinned);
    assert_settled_execution(&run.execution?, AttemptEnding::Cancelled { watchdog: None })?;
    Ok(())
}

#[tokio::test]
async fn a_successful_payload_with_a_helper_that_never_execs_forfeits_capture_and_kills_the_cgroup(
) -> TestResult {
    let run = Box::pin(run_supervisor(Finish::HelperTimeout, INVOCATION)).await?;
    assert!(run.cgroup_killed);
    assert!(run.cgroup_empty);
    let Err(failure) = run.execution else {
        return Err("a helper that never execs cannot produce terminal evidence".into());
    };
    assert_eq!(failure.unit, UnitState::Killed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not report the bounded helper timeout".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn a_stop_phase_timeout_first_seen_after_capture_fails_closed() -> TestResult {
    let run = Box::pin(run_supervisor(
        Finish::TimeoutFirstVisibleAfterCapture,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_empty);
    assert!(run.cgroup_killed);
    let Err(failure) = run.execution else {
        return Err("a changed stop-phase result cannot produce terminal evidence".into());
    };
    assert_eq!(failure.unit, UnitState::KillFailed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not reject the changed stop-phase result".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Changed)
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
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
async fn runtime_timeout_keeps_the_release_witness_when_a_helper_read_crosses_enforcement(
) -> TestResult {
    let TerminalFixture {
        manager,
        started,
        mut cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture_with_delayed_helper_exec(INVOCATION, true, true).await?;
    let control_pid_gate = processes.control_pid_gate();
    control_pid_gate.hold();
    let running = manager
        .read_running_timeout_witness(&started, INVOCATION)
        .await?
        .ok_or("the manager did not supply a running witness")?;
    let release_witness = running;
    let enforcement = Instant::now() + Duration::from_secs(1);
    let cancel = AttemptCancel::new();
    let (_proxy_failure, proxy_failed) = tokio::sync::watch::channel(false);
    let (_kill_failure, kill_failed) = tokio::sync::watch::channel(false);
    let owner = TerminalOwner {
        manager: &manager,
        started: &started,
        cgroup: &mut cgroup,
        attempt: &attempt,
        release: &release,
        cancel: cancel.signal(),
        proxy_failed,
        kill_failed,
        cleanup_budget: CleanupBudget::new(
            Duration::from_secs(4),
            Duration::from_millis(4_250),
            Duration::from_millis(4_500),
            Duration::from_millis(4_750),
            Duration::from_secs(5),
        )?,
        enforcement,
        call: Duration::from_secs(1),
        running: Some(release_witness),
    };
    let start_stop_post = async { processes.finish_after_main_kill(READ_LIMIT).await };
    let release_control_pid = async {
        control_pid_gate.wait_until_entered(READ_LIMIT).await?;
        let entered_at = Instant::now();
        tokio::time::sleep_until((enforcement + Duration::from_millis(25)).into()).await;
        control_pid_gate.release();
        Ok::<_, std::io::Error>(entered_at)
    };
    let (decision, start_result, release_result) =
        tokio::join!(owner.capture(), start_stop_post, release_control_pid);
    start_result?;
    let entered_at = release_result?;
    assert!(entered_at < enforcement + Duration::from_millis(25));
    let TerminalCaptureDecision {
        deadlines,
        capture,
        running,
        watchdog_kill,
    } = decision;
    let (capture, capture_cutoff) = capture?;
    assert_eq!(watchdog_kill, Some(true));
    let running = running.ok_or("the release-time running witness was lost")?;
    assert_eq!(running.started_at, release_witness.started_at);
    assert_eq!(running.checked_at, release_witness.checked_at);
    assert!(capture_cutoff > enforcement);
    assert!(capture_cutoff <= enforcement + Duration::from_secs(1));
    let helper_cutoff = deadlines
        .helper_cutoff()
        .ok_or("the runtime timeout had no helper window")?;
    assert!(capture_cutoff <= helper_cutoff);
    assert_eq!(capture.stop_post.result, SystemdServiceResult::Timeout);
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

#[tokio::test]
async fn a_stalled_watchdog_kill_is_bounded_by_the_helper_schedule() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::WatchdogKillStalls, INVOCATION)).await?;
    assert_eq!(run.main_kill_calls, 1);
    assert!(run.completed_at < run.started_at + Duration::from_secs(8));
    assert!(run.cgroup_killed);
    let Err(failure) = run.execution else {
        return Err("a stalled kill cannot produce terminal evidence".into());
    };
    assert_eq!(failure.unit, UnitState::KillFailed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not fail closed on the stalled kill".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    assert!(failure
        .evidence
        .ok_or("release evidence was lost")?
        .terminal()
        .is_none());
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn cancellation_after_an_unacknowledged_watchdog_kill_aborts_capture() -> TestResult {
    let run = Box::pin(run_supervisor(
        Finish::CancelledAfterFailedWatchdogKill,
        INVOCATION,
    ))
    .await?;
    assert_eq!(run.stop_calls, 1);
    assert_eq!(run.main_kill_calls, 1);
    assert!(!run.unpinned);
    let Err(failure) = run.execution else {
        return Err("an unacknowledged watchdog kill cannot produce terminal evidence".into());
    };
    assert!(failure
        .evidence
        .as_ref()
        .is_some_and(|evidence| evidence.terminal().is_none()));
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not report the unacknowledged watchdog kill".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::MainKillUnacknowledged)
    ));
    Ok(())
}

#[tokio::test]
async fn a_failed_local_proxy_forfeits_capture_and_kills_the_unit() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::LocalServeFailure, INVOCATION)).await?;
    assert!(run.cgroup_killed);
    assert!(!run.unpinned);
    let Err(failure) = run.execution else {
        return Err("a failed proxy cannot produce terminal evidence".into());
    };
    assert_eq!(failure.unit, UnitState::KillFailed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not report the proxy failure".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::ProxyFailed)
    ));
    Ok(())
}

#[tokio::test]
async fn a_silent_adapter_channel_cannot_hold_the_settlement() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::AdapterReadStalls, INVOCATION)).await?;
    assert!(run.completed_at < run.started_at + LIMIT);
    assert!(!run.cgroup_killed);
    assert!(run.unpinned);
    let execution = run.execution?;
    assert_eq!(execution.ending, AttemptEnding::CgroupEmpty);
    assert!(execution.evidence.terminal().is_some());
    Ok(())
}

#[tokio::test]
async fn a_stalled_network_join_fails_the_settlement_at_its_deadline() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::NetworkJoinStalls, INVOCATION)).await?;
    assert!(run.completed_at < run.started_at + LIMIT);
    assert!(run.cgroup_killed);
    assert!(!run.unpinned);
    let Err(failure) = run.execution else {
        return Err("a stalled network join cannot produce terminal evidence".into());
    };
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not fail the settlement".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    assert!(failure
        .evidence
        .ok_or("release evidence was lost")?
        .terminal()
        .is_none());
    Ok(())
}

#[tokio::test]
async fn a_nonzero_exit_and_a_signal_are_settled_through_the_owner() -> TestResult {
    for (finish, result) in [
        (Finish::NonzeroExit, SystemdServiceResult::ExitCode),
        (Finish::Signalled, SystemdServiceResult::Signal),
    ] {
        let run = Box::pin(run_supervisor(finish, INVOCATION)).await?;
        assert!(run.cgroup_empty);
        assert!(!run.cgroup_killed);
        assert!(run.unpinned);
        let execution = run.execution?;
        assert_eq!(execution.ending, AttemptEnding::CgroupEmpty);
        let terminal = execution
            .evidence
            .terminal()
            .ok_or("missing terminal evidence")?;
        let service = terminal.service().as_ref().map_err(ToString::to_string)?;
        assert_eq!(service.result(), result);
    }
    Ok(())
}

fn budget() -> TestResult<CleanupBudget> {
    let seconds = Duration::from_secs;
    Ok(CleanupBudget::new(
        GRACE,
        seconds(7),
        seconds(8),
        seconds(9),
        LIMIT,
    )?)
}

fn exhausted() -> TestResult<TerminalDeadlines> {
    let now = Instant::now();
    Ok(TerminalDeadlines::bounded(now, budget()?, now))
}

fn owner_of<'a>(
    fixture: &'a mut TerminalFixture,
    cancel: &AttemptCancel,
) -> TestResult<TerminalOwner<'a>> {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        ..
    } = fixture;
    Ok(TerminalOwner {
        manager: &*manager,
        started: &*started,
        cgroup,
        attempt: &*attempt,
        release: &*release,
        cancel: cancel.signal(),
        proxy_failed: tokio::sync::watch::channel(false).1,
        kill_failed: tokio::sync::watch::channel(false).1,
        cleanup_budget: budget()?,
        enforcement: Instant::now() + LIMIT,
        call: LIMIT,
        running: None,
    })
}

#[test]
fn a_helper_schedule_without_time_left_has_no_cutoff() -> TestResult {
    let wait = HelperWait {
        schedule: Some(exhausted()?),
        ..HelperWait::default()
    };
    assert!(wait.cutoff(Instant::now() + LIMIT).is_none());
    let now = Instant::now();
    let open = TerminalDeadlines::bounded(now, budget()?, now + LIMIT);
    let helper = open.helper_cutoff().ok_or("no helper cutoff")?;
    let enforcement = now + Duration::from_millis(1);
    let pending = HelperWait {
        schedule: Some(open),
        ..HelperWait::default()
    };
    assert_eq!(pending.cutoff(enforcement), Some(enforcement));
    let enforced = HelperWait {
        watchdog_enforced: true,
        ..pending
    };
    assert_eq!(enforced.cutoff(enforcement), Some(helper));
    assert_eq!(HelperWait::default().cutoff(enforcement), Some(enforcement));
    Ok(())
}

#[tokio::test]
async fn a_replay_bound_serves_its_recorded_exchanges_without_a_proxy() -> TestResult {
    let (_root, store) = capture_store()?;
    let bound = Bound::<TestConnector>::Replay(Vec::new());
    let (served, protocol_failure) = serve_bound(bound, store, Instant::now() + LIMIT).await;
    assert!(matches!(
        served,
        Ok(NetworkEvidence::Replay(ref exchanges)) if exchanges.is_empty()
    ));
    assert!(!protocol_failure);
    Ok(())
}

#[tokio::test]
async fn the_owner_fails_closed_when_the_payload_pidfd_is_unavailable() -> TestResult {
    let mut fixture = terminal_fixture_without_payload_pidfd(INVOCATION).await?;
    let cancel = AttemptCancel::new();
    let mut owner = owner_of(&mut fixture, &cancel)?;
    let no_process = |result: Result<(), TerminalCaptureError>| {
        matches!(
            result,
            Err(TerminalCaptureError::Process(
                crate::KernelObservationError::NoMainProcess
            ))
        )
    };
    assert!(no_process(owner.main_running().map(|_| ())));
    let mut wait = HelperWait::default();
    assert!(no_process(
        owner.request_payload_stop(&mut wait).map(|_| ())
    ));
    cancel.cancel(CancelSource::CancelRequest);
    assert!(no_process(
        owner.await_sole_helper(&mut wait).await.map(|_| ())
    ));
    assert!(wait.stop_requested);
    let mut wait = HelperWait::default();
    assert!(no_process(owner.enforce_watchdog(&mut wait).await));
    assert!(wait.watchdog_enforced);
    let mut wait = HelperWait::default();
    let enforcement = owner.enforcement;
    assert!(no_process(
        owner.on_deadline(&mut wait, enforcement).await.map(|_| ())
    ));
    Ok(())
}

#[tokio::test]
async fn an_exhausted_helper_schedule_is_a_deadline_everywhere() -> TestResult {
    let mut fixture = terminal_fixture(INVOCATION, false).await?;
    let cancel = AttemptCancel::new();
    let mut owner = owner_of(&mut fixture, &cancel)?;
    let spent = || HelperWait {
        schedule: exhausted().ok(),
        ..HelperWait::default()
    };
    let deadline = |result: Result<(), TerminalCaptureError>| {
        matches!(result, Err(TerminalCaptureError::Deadline))
    };
    assert!(deadline(owner.anchored_cutoff(&mut spent()).map(|_| ())));
    assert!(deadline(
        owner.await_sole_helper(&mut spent()).await.map(|_| ())
    ));
    assert!(deadline(
        owner.on_kill_failed(&mut spent()).await.map(|_| ())
    ));
    assert!(deadline(owner.enforce_watchdog(&mut spent()).await));
    assert!(deadline(
        owner.request_payload_stop(&mut spent()).map(|_| ())
    ));
    Ok(())
}

#[tokio::test]
async fn an_owner_without_a_released_invocation_cannot_observe_the_payload() -> TestResult {
    let mut fixture = terminal_fixture(INVOCATION, false).await?;
    fixture.release = ReleaseOutcome::new(None, None, None);
    let cancel = AttemptCancel::new();
    let owner = owner_of(&mut fixture, &cancel)?;
    assert!(matches!(
        owner.main_running(),
        Err(TerminalCaptureError::ReleasedInvocation)
    ));
    Ok(())
}

#[tokio::test]
async fn a_failed_unpin_fails_the_settlement_and_keeps_the_release_evidence() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::UnpinFails, INVOCATION)).await?;
    let Err(failure) = run.execution else {
        return Err("a failed unpin cannot produce terminal evidence".into());
    };
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not fail the settlement".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Unpin(_))
    ));
    assert!(failure
        .evidence
        .ok_or("release evidence was lost")?
        .terminal()
        .is_none());
    Ok(())
}

#[tokio::test]
async fn a_cgroup_that_never_empties_fails_the_settlement_at_its_deadline() -> TestResult {
    let run = Box::pin(run_supervisor(Finish::CgroupStaysPopulated, INVOCATION)).await?;
    assert!(!run.unpinned);
    let Err(failure) = run.execution else {
        return Err("a populated cgroup cannot produce terminal evidence".into());
    };
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not fail the settlement".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    Ok(())
}

#[tokio::test]
async fn a_helper_that_cannot_be_captured_is_not_retired_or_timed() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(INVOCATION, false).await?;
    processes.exit_payload()?;
    let now = Instant::now();
    let deadlines = TerminalDeadlines::bounded(now, budget()?, now + LIMIT);
    let helper = manager
        .terminal_helper(&started, &cgroup, &attempt, &release, now + LIMIT)
        .await?
        .ok_or("the helper was not observed")?;
    std::fs::remove_file(processes.cgroup_file("pids.events.local"))?;
    assert!(matches!(
        capture_helper(helper, deadlines).await,
        Err(TerminalCaptureError::Cgroup(_))
    ));
    assert!(processes.helper_is_running()?);
    Ok(())
}

#[tokio::test]
async fn a_settled_timeout_needs_the_stop_post_active_exit_as_well() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(INVOCATION, false).await?;
    processes.exit_payload()?;
    let cutoff = Instant::now() + LIMIT;
    let capture = manager
        .terminal_helper(&started, &cgroup, &attempt, &release, cutoff)
        .await?
        .ok_or("the helper was not observed")?
        .capture(cutoff)
        .await?
        .retire(cutoff)
        .await?;
    let settled = crate::SystemdUnitResultObservation::for_test(&started, "timeout", 0, 0)?;
    let at = std::num::NonZeroU64::MIN;
    let running = crate::RunningTimeoutWitness {
        started_at: at,
        checked_at: at,
    };
    assert!(matches!(
        timeout_proof(&capture, &settled, Some(running)),
        Err(TerminalCaptureError::TimeoutProof)
    ));
    let success = crate::SystemdUnitResultObservation::for_test(&started, "success", 1, 0)?;
    assert!(matches!(
        timeout_proof(&capture, &success, Some(running)),
        Ok(None)
    ));
    Ok(())
}

#[tokio::test]
async fn a_helper_lookup_passes_through_everything_but_a_deadline() -> TestResult {
    let mut fixture = terminal_fixture(INVOCATION, false).await?;
    let cancel = AttemptCancel::new();
    let mut owner = owner_of(&mut fixture, &cancel)?;
    let mut wait = HelperWait::default();
    let cutoff = Instant::now() + LIMIT;
    assert!(matches!(
        owner.on_helper(&mut wait, cutoff, Ok(None)).await,
        Ok(None)
    ));
    assert!(matches!(
        owner
            .on_helper(&mut wait, cutoff, Err(TerminalCaptureError::Changed))
            .await,
        Err(TerminalCaptureError::Changed)
    ));
    assert!(matches!(
        owner
            .on_helper(&mut wait, cutoff, Err(TerminalCaptureError::Deadline))
            .await,
        Err(TerminalCaptureError::Deadline)
    ));
    Ok(())
}

#[tokio::test]
async fn a_found_helper_is_handed_back_by_the_event_and_a_missing_one_is_not() -> TestResult {
    let mut fixture = terminal_fixture(INVOCATION, false).await?;
    fixture.processes.exit_payload()?;
    let cancel = AttemptCancel::new();
    let mut owner = owner_of(&mut fixture, &cancel)?;
    let mut wait = HelperWait::default();
    let cutoff = Instant::now() + LIMIT;
    let HelperEvent::Helper(found) = owner.next_event(&mut wait, cutoff).await else {
        return Err("expected a helper event".into());
    };
    let helper = (*found)?;
    assert!(helper.is_some());
    assert!(matches!(
        owner.on_helper(&mut wait, cutoff, Ok(helper)).await,
        Ok(Some(_))
    ));
    assert!(matches!(
        owner.on_helper(&mut wait, cutoff, Ok(None)).await,
        Ok(None)
    ));
    Ok(())
}

#[tokio::test]
async fn an_exhausted_capture_schedule_is_a_deadline_before_any_capture() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(INVOCATION, false).await?;
    processes.exit_payload()?;
    let helper = manager
        .terminal_helper(
            &started,
            &cgroup,
            &attempt,
            &release,
            Instant::now() + LIMIT,
        )
        .await?
        .ok_or("the helper was not observed")?;
    assert!(matches!(
        capture_helper(helper, exhausted()?).await,
        Err(TerminalCaptureError::Deadline)
    ));
    Ok(())
}

#[test]
fn only_a_protocol_failure_kill_that_was_not_acknowledged_is_unacknowledged() {
    assert!(!MainProcessKill::NotRequested.unacknowledged());
    assert!(!MainProcessKill::ProtocolFailure { acknowledged: true }.unacknowledged());
    assert!(MainProcessKill::ProtocolFailure {
        acknowledged: false
    }
    .unacknowledged());
    assert_eq!(
        MainProcessKill::NotRequested.ending(false, Some(false)),
        AttemptEnding::WatchdogKillFailed
    );
    assert_eq!(
        MainProcessKill::ProtocolFailure {
            acknowledged: false
        }
        .ending(false, None),
        AttemptEnding::ProtocolFailureKillFailed
    );
}

#[test]
fn a_hold_ends_cleanly_unless_a_kill_went_unacknowledged_or_the_watchdog_kill_failed() {
    let kills = [
        (MainProcessKill::NotRequested, true),
        (
            MainProcessKill::ProtocolFailure { acknowledged: true },
            true,
        ),
        (
            MainProcessKill::ProtocolFailure {
                acknowledged: false,
            },
            false,
        ),
    ];
    for (kill, kill_is_clean) in kills {
        assert_eq!(ended_cleanly(kill, None), kill_is_clean);
        assert_eq!(ended_cleanly(kill, Some(true)), kill_is_clean);
        assert!(!ended_cleanly(kill, Some(false)));
    }
}

#[tokio::test]
async fn dropping_the_workers_reports_an_unclean_end_and_stops_both_tasks() -> TestResult {
    let (network_stopped, network_dropped) = tokio::sync::oneshot::channel::<()>();
    let (adapter_stopped, adapter_dropped) = tokio::sync::oneshot::channel::<()>();
    let (ended, observed) = tokio::sync::watch::channel(None);
    let workers = TerminalWorkers {
        network: tokio::spawn(async move {
            let _held = network_stopped;
            std::future::pending().await
        }),
        adapter: tokio::spawn(async move {
            let _held = adapter_stopped;
            std::future::pending().await
        }),
        ended,
    };
    assert_eq!(*observed.borrow(), None);
    drop(workers);
    assert_eq!(*observed.borrow(), Some(false));
    assert!(tokio::time::timeout(LIMIT, network_dropped).await?.is_err());
    assert!(tokio::time::timeout(LIMIT, adapter_dropped).await?.is_err());
    Ok(())
}

#[tokio::test]
async fn joined_acknowledged_network_rejects_an_unacknowledged_kill() -> TestResult {
    let mut task = tokio::spawn(async {
        Ok(TerminalNetworkResult {
            evidence: NetworkEvidence::None,
            main_process_kill: MainProcessKill::ProtocolFailure {
                acknowledged: false,
            },
        })
    });
    assert!(matches!(
        joined_acknowledged_network(Instant::now() + LIMIT, &mut task).await,
        Err(TerminalCaptureError::MainKillUnacknowledged)
    ));
    Ok(())
}
