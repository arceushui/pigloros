use pos_reference::sandbox_provider_protocol::{
    CancelSource, LocalNetworkTermination, SandboxExecutionMode,
};

use super::super::{recheck_and_open, AttemptCancel, Bounds};
use super::*;
use crate::terminal_capture::custody_tests::{
    require_held, terminal_fixture, terminal_fixture_with_delayed_helper_exec,
    terminal_fixture_without_payload_pidfd, TerminalFixture, EXIT_CODE, INVOCATION, SIGNALLED,
};
use crate::test_fixtures::{capture_store, checked_root, TestResult, ATTEMPT, REQUEST};
use crate::{
    ActiveAttempt, AdmittedAttempt, AttemptCgroupError, AttemptLimitEventSource,
    ExecuteFailureCleanup, ReleaseResources, SystemdUnitResultError, TerminalServiceError,
};
use std::io::{Read as _, Write as _};
use std::os::{fd::OwnedFd, unix::net::UnixStream};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

const LIMIT: Duration = Duration::from_secs(10);
const GRACE: Duration = Duration::from_secs(3);

#[derive(Clone, Copy)]
enum Finish {
    PayloadExit,
    Cancelled,
    Escalated,
    MissingHelper,
    HelperEndedBeforeObservation,
    HelperStartsDuringKill,
    CancelledAfterCapture,
    HoldSettledResult,
    HelperTimeout,
    TimeoutFirstVisibleAfterCapture,
    TimeoutWithWitness,
    TimeoutWithoutWitness,
    RuntimeTimeoutHelperReadCrossesEnforcement,
    PayloadPidfdUnavailable,
    LocalProtocolFailure,
    LocalProtocolFailureKillFails,
    CancelledDuringLocalProtocolFailureKill,
    CancelledLocalProtocolFailure,
    WatchdogKill,
    WatchdogKillFails,
    WatchdogKillStalls,
    CancelledAfterFailedWatchdogKill,
    CancelledLocalAfterFailedWatchdogKill,
    CancelledLocalWatchdogKillDeadline,
    CancelledLocalDuringWatchdogFallbackControlPid,
    CancelledLocalDuringWatchdogFallbackStop,
    LocalWatchdogKillFails,
    CancelledDuringFinalWatchdogAbort,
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
    FailedKillFallback,
    CancelAfterFailedKillFallback,
    CancelAfterMainKillAttempt,
    CancelAfterMainKillAttemptOnly,
    CancelDuringFinalWatchdogAbort,
    CancelDuringFallbackStop,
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
            Self::ProtocolFailureKill
            | Self::MainProcessKill
            | Self::Untouched
            | Self::CancelAfterMainKillAttemptOnly => false,
            Self::FailedKillFallback
            | Self::CancelAfterFailedKillFallback
            | Self::CancelDuringFallbackStop
            | Self::CancelAfterMainKillAttempt
            | Self::CancelDuringFinalWatchdogAbort => true,
            Self::Escalate { wait_for_stop, .. } => wait_for_stop,
        }
    }
}

#[derive(Clone, Copy)]
enum CaptureObservation {
    None,
    CancelAfterControlPid,
    ReleaseControlPidAfterEnforcement,
    HoldSettledResult,
}

#[derive(Clone, Copy)]
enum HelperSetup {
    Normal,
    Hidden,
    EndedBeforeObservation,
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
    helper: HelperSetup,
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
        helper: HelperSetup::Normal,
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
                processes: ProcessObservation::FailedKillFallback,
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
            Finish::CancelledLocalAfterFailedWatchdogKill
            | Finish::CancelledLocalWatchdogKillDeadline => Self {
                main_kill: MainKill::Stalls,
                processes: ProcessObservation::CancelAfterMainKillAttemptOnly,
                network: NetworkObservation::LocalIdle,
                ..Self::STANDARD
            },
            Finish::CancelledLocalDuringWatchdogFallbackControlPid => Self {
                main_kill: MainKill::Fails,
                processes: ProcessObservation::Untouched,
                network: NetworkObservation::LocalIdle,
                capture: CaptureObservation::CancelAfterControlPid,
                ..Self::STANDARD
            },
            Finish::CancelledLocalDuringWatchdogFallbackStop => Self {
                main_kill: MainKill::Fails,
                processes: ProcessObservation::CancelDuringFallbackStop,
                network: NetworkObservation::LocalIdle,
                ..Self::STANDARD
            },
            Finish::LocalWatchdogKillFails => Self {
                main_kill: MainKill::Fails,
                processes: ProcessObservation::Untouched,
                network: NetworkObservation::LocalIdle,
                ..Self::STANDARD
            },
            Finish::CancelledDuringFinalWatchdogAbort => Self {
                main_kill: MainKill::Fails,
                processes: ProcessObservation::CancelDuringFinalWatchdogAbort,
                network: NetworkObservation::LocalIdle,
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
            Finish::Cancelled
            | Finish::Escalated
            | Finish::MissingHelper
            | Finish::HelperStartsDuringKill => Self::for_pre_capture_cancel(finish),
            Finish::HelperEndedBeforeObservation => Self {
                helper: HelperSetup::EndedBeforeObservation,
                processes: ProcessObservation::Untouched,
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
            Finish::RuntimeTimeoutHelperReadCrossesEnforcement => Self {
                fixture: FixtureMode::DelayedHelperExec,
                service: ServiceMode::RuntimeTimeoutWithWitness,
                processes: ProcessObservation::MainProcessKill,
                capture: CaptureObservation::ReleaseControlPidAfterEnforcement,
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
                processes: ProcessObservation::FailedKillFallback,
                main_kill: MainKill::Fails,
                ..Self::STANDARD
            },
            Finish::CancelledDuringLocalProtocolFailureKill => Self {
                network: NetworkObservation::LocalProtocolFailure,
                processes: ProcessObservation::CancelAfterMainKillAttempt,
                main_kill: MainKill::Stalls,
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

    const fn for_pre_capture_cancel(finish: Finish) -> Self {
        match finish {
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
                helper: HelperSetup::Hidden,
                processes: ProcessObservation::Escalate {
                    wait_for_stop: true,
                    start_helper_during_kill: false,
                },
                ..Self::STANDARD
            },
            Finish::HelperStartsDuringKill => Self {
                fixture: FixtureMode::DelayedHelperExec,
                cancel_before_capture: true,
                helper: HelperSetup::Hidden,
                processes: ProcessObservation::Escalate {
                    wait_for_stop: true,
                    start_helper_during_kill: true,
                },
                ..Self::STANDARD
            },
            _ => Self::STANDARD,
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
    enforcement: Instant,
    capture_release_at: Option<Instant>,
}

async fn run_supervisor(finish: Finish, settled_invocation: [u8; 16]) -> TestResult<SupervisorRun> {
    let scenario = FinishScenario::for_finish(finish);
    let fixture = fixture_for(scenario, settled_invocation).await?;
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
    let control_pid_gate = processes.control_pid_gate();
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
    let execution = Box::pin(manager.supervise_terminal_hold(released, release, cleanup));
    let (execution, observations) = tokio::join!(
        execution,
        observe_run(
            scenario,
            &mut processes,
            &cancel,
            control_pid_reads,
            control_pid_gate,
            result_gate,
            deadline,
        ),
    );
    let (stop_seen, capture_release_at) = observations?;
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
        enforcement: deadline,
        capture_release_at,
    })
}

async fn observe_run(
    scenario: FinishScenario,
    processes: &mut crate::terminal_capture::custody_tests::FixtureProcesses,
    cancel: &AttemptCancel,
    control_pid_reads: Arc<AtomicUsize>,
    control_pid_gate: Arc<crate::terminal_capture::custody_tests::ControlPidGate>,
    result_gate: Arc<crate::terminal_capture::custody_tests::SettledResultGate>,
    deadline: Instant,
) -> std::io::Result<(Option<Instant>, Option<Instant>)> {
    let (stop_seen, capture_release_at) = tokio::join!(
        observe_processes(scenario.processes, processes, cancel),
        observe_capture(
            scenario.capture,
            cancel,
            control_pid_reads,
            control_pid_gate,
            result_gate,
            deadline,
        ),
    );
    if scenario.processes.expects_stop_call() {
        assert_eq!(processes.stop_calls(), 1);
    }
    Ok((stop_seen?, capture_release_at?))
}

fn grace_of(finish: Finish) -> Duration {
    if matches!(finish, Finish::CgroupStaysPopulated) {
        Duration::from_millis(1_500)
    } else {
        GRACE
    }
}

fn call_limit(finish: Finish) -> Duration {
    if matches!(
        finish,
        Finish::WatchdogKillStalls | Finish::CancelledLocalWatchdogKillDeadline
    ) {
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
            | Finish::CancelledLocalAfterFailedWatchdogKill
            | Finish::CancelledLocalWatchdogKillDeadline
            | Finish::CancelledLocalDuringWatchdogFallbackStop
            | Finish::LocalWatchdogKillFails
            | Finish::CancelledDuringFinalWatchdogAbort
    ) {
        Duration::from_millis(100)
    } else if matches!(finish, Finish::RuntimeTimeoutHelperReadCrossesEnforcement) {
        Duration::from_secs(1)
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
    match scenario.main_kill {
        MainKill::Acknowledged => {}
        MainKill::Fails => fixture.processes.fail_main_kill(),
        MainKill::Stalls => fixture.processes.stall_main_kill(),
    }
    if !matches!(scenario.network, NetworkObservation::None) {
        fixture.attempt = local_attempt(&fixture.attempt)?;
    }
    match scenario.settle {
        SettleFault::None => {}
        SettleFault::UnpinFails => fixture.processes.fail_unpin(),
        SettleFault::CgroupStaysPopulated => fixture.processes.keep_cgroup_populated(),
    }
    match scenario.helper {
        HelperSetup::Normal => {}
        HelperSetup::Hidden => fixture.processes.hide_stop_post_helper(),
        HelperSetup::EndedBeforeObservation => {
            fixture.processes.finish_before_helper_observation()?;
        }
    }
    if matches!(
        scenario.capture,
        CaptureObservation::CancelAfterControlPid
            | CaptureObservation::ReleaseControlPidAfterEnforcement
    ) {
        fixture.processes.control_pid_gate().hold();
    }
    if matches!(
        scenario.processes,
        ProcessObservation::CancelDuringFallbackStop
    ) {
        fixture.processes.stall_stop();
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
            Ok(None)
        }
        ProcessObservation::CancelDuringFallbackStop => {
            processes.wait_for_stop_call(LIMIT).await?;
            cancel.cancel(CancelSource::CancelRequest);
            Ok(None)
        }
        ProcessObservation::CancelAfterMainKillAttempt => {
            processes.wait_for_main_kill_attempt(LIMIT).await?;
            cancel.cancel(CancelSource::CancelRequest);
            processes.finish_after_retirement(true, LIMIT).await?;
            Ok(None)
        }
        ProcessObservation::CancelAfterMainKillAttemptOnly => {
            processes.wait_for_main_kill_attempt(LIMIT).await?;
            cancel.cancel(CancelSource::CancelRequest);
            Ok(None)
        }
        ProcessObservation::CancelDuringFinalWatchdogAbort => {
            processes.wait_for_abort_kill(LIMIT).await?;
            cancel.cancel(CancelSource::CancelRequest);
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
        ProcessObservation::FailedKillFallback => processes
            .await_failed_kill_fallback(LIMIT)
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
    control_pid_gate: Arc<crate::terminal_capture::custody_tests::ControlPidGate>,
    result_gate: Arc<crate::terminal_capture::custody_tests::SettledResultGate>,
    enforcement: Instant,
) -> std::io::Result<Option<Instant>> {
    match observation {
        CaptureObservation::None => Ok(None),
        CaptureObservation::CancelAfterControlPid => {
            tokio::time::timeout(LIMIT, async {
                while control_pid_reads.load(Ordering::Acquire) == 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .map_err(std::io::Error::other)?;
            cancel.cancel(CancelSource::CancelRequest);
            Ok(None)
        }
        CaptureObservation::ReleaseControlPidAfterEnforcement => {
            control_pid_gate.wait_until_entered(LIMIT).await?;
            tokio::time::sleep_until((enforcement + Duration::from_millis(25)).into()).await;
            let released_at = Instant::now();
            control_pid_gate.release();
            Ok(Some(released_at))
        }
        CaptureObservation::HoldSettledResult => {
            result_gate.wait_until_entered(LIMIT).await?;
            Ok(None)
        }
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
async fn cancellation_during_a_local_protocol_kill_keeps_its_unacknowledged_result() -> TestResult {
    let run = Box::pin(run_supervisor(
        Finish::CancelledDuringLocalProtocolFailureKill,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_killed);
    assert!(!run.unpinned);
    assert_eq!(run.stop_calls, 1);
    assert_eq!(run.main_kill_calls, 1);
    let Err(failure) = run.execution else {
        return Err(
            "an in-flight unacknowledged Local kill cannot produce terminal evidence".into(),
        );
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
    let run = Box::pin(run_supervisor(
        Finish::RuntimeTimeoutHelperReadCrossesEnforcement,
        INVOCATION,
    ))
    .await?;
    assert!(
        run.capture_release_at
            .ok_or("the held helper read was not released")?
            > run.enforcement
    );
    let running = run
        .running
        .ok_or("the release-time running witness was lost")?;
    let execution = run.execution?;
    let terminal = execution
        .evidence
        .terminal()
        .ok_or("the runtime timeout lacked terminal evidence")?;
    let proof = terminal
        .timeout_proof()
        .ok_or("the runtime timeout proof was lost across enforcement")?;
    assert_eq!(proof.running_started_at, running.started_at);
    assert_eq!(proof.running_checked_at, running.checked_at);
    let service = terminal.service().as_ref().map_err(ToString::to_string)?;
    assert_eq!(service.result(), SystemdServiceResult::Timeout);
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
async fn local_cancellation_during_an_unacknowledged_watchdog_kill_has_no_follow_up_kill_or_stop(
) -> TestResult {
    for finish in [
        Finish::CancelledLocalAfterFailedWatchdogKill,
        Finish::CancelledLocalWatchdogKillDeadline,
        Finish::CancelledLocalDuringWatchdogFallbackControlPid,
    ] {
        let run = Box::pin(run_supervisor(finish, INVOCATION)).await?;
        assert_eq!(run.main_kill_calls, 1);
        assert_eq!(run.stop_calls, 0);
        assert!(!run.cgroup_killed);
        assert!(!run.unpinned);
        let Err(failure) = run.execution else {
            return Err(
                "a Local cancellation after an unacknowledged watchdog kill cannot capture".into(),
            );
        };
        assert_eq!(failure.unit, UnitState::KillFailed);
        assert_eq!(
            failure.cleanup,
            ExecuteFailureCleanup::PreserveForReconciliation
        );
        let ExecuteError::TerminalCapture(error) = failure.error else {
            return Err("the owner did not preserve the uncertain unit for reconciliation".into());
        };
        assert!(matches!(
            error.downcast_ref::<TerminalCaptureError>(),
            Some(TerminalCaptureError::MainKillUnacknowledged)
        ));
        assert!(failure
            .evidence
            .ok_or("release evidence was lost")?
            .terminal()
            .is_none());
    }
    Ok(())
}

#[tokio::test]
async fn an_uncancelled_local_watchdog_kill_failure_runs_abort_and_defers_cleanup_decision(
) -> TestResult {
    let run = Box::pin(run_supervisor(Finish::LocalWatchdogKillFails, INVOCATION)).await?;
    assert_eq!(run.main_kill_calls, 1);
    assert_eq!(run.stop_calls, 1);
    assert!(run.cgroup_killed);
    assert!(!run.unpinned);
    let Err(failure) = run.execution else {
        return Err(
            "an unacknowledged Local watchdog kill cannot capture terminal evidence".into(),
        );
    };
    assert_eq!(
        failure.cleanup,
        ExecuteFailureCleanup::PreserveForReconciliationIfCancelled
    );
    assert_eq!(failure.unit, UnitState::KillFailed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not report the unacknowledged watchdog kill".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::MainKillUnacknowledged)
    ));
    assert!(failure
        .evidence
        .ok_or("release evidence was lost")?
        .terminal()
        .is_none());
    Ok(())
}

#[tokio::test]
async fn cancellation_during_the_final_local_watchdog_abort_skips_cgroup_kill() -> TestResult {
    let run = Box::pin(run_supervisor(
        Finish::CancelledDuringFinalWatchdogAbort,
        INVOCATION,
    ))
    .await?;
    assert_eq!(run.main_kill_calls, 1);
    assert_eq!(run.stop_calls, 1);
    assert!(!run.cgroup_killed);
    assert!(!run.unpinned);
    let Err(failure) = run.execution else {
        return Err(
            "a Local cancellation cannot capture after an unacknowledged watchdog kill".into(),
        );
    };
    assert_eq!(
        failure.cleanup,
        ExecuteFailureCleanup::PreserveForReconciliation
    );
    assert_eq!(failure.unit, UnitState::KillFailed);
    assert!(failure
        .evidence
        .ok_or("release evidence was lost")?
        .terminal()
        .is_none());
    Ok(())
}

#[tokio::test]
async fn cancellation_during_local_watchdog_fallback_stop_preserves_the_attempt() -> TestResult {
    let run = Box::pin(run_supervisor(
        Finish::CancelledLocalDuringWatchdogFallbackStop,
        INVOCATION,
    ))
    .await?;
    assert_eq!(run.main_kill_calls, 1);
    assert_eq!(run.stop_calls, 1);
    assert!(!run.cgroup_killed);
    assert!(!run.unpinned);
    let Err(failure) = run.execution else {
        return Err("a cancelled fallback stop cannot produce terminal evidence".into());
    };
    assert_eq!(
        failure.cleanup,
        ExecuteFailureCleanup::PreserveForReconciliation
    );
    assert_eq!(failure.unit, UnitState::KillFailed);
    assert!(failure
        .evidence
        .ok_or("release evidence was lost")?
        .terminal()
        .is_none());
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not preserve the cancelled fallback".into());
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
        network_is_local: false,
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
        .await?;
    let capture = require_held(capture)?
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
async fn an_ended_helper_uses_the_populated_zero_terminal_capture() -> TestResult {
    let run = Box::pin(run_supervisor(
        Finish::HelperEndedBeforeObservation,
        INVOCATION,
    ))
    .await?;
    let execution = run.execution?;
    assert_eq!(execution.ending, AttemptEnding::CgroupEmpty);
    let terminal = execution
        .evidence
        .terminal()
        .ok_or("missing terminal evidence")?;
    let snapshot = terminal.terminal().as_ref().map_err(ToString::to_string)?;
    assert_eq!(
        snapshot.raw(AttemptLimitEventSource::PidsEventsLocal),
        b"max 1\n"
    );
    Ok(())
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
