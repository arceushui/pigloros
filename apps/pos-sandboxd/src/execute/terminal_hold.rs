//! The execute owner chooses terminal capture or hard escalation once.

use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use super::{
    release_unit, AttemptEnding, AttemptExecution, Bound, CancelSignal, ExecuteError,
    ExecuteFailure, ExecuteJob, Failure, LaunchBarrier, NetworkEvidence, ReleasedUnit,
    SubmissionGuard, UnitHost, UnitState,
};
use crate::network_removal::RemovalReport;
use crate::terminal_capture::{
    by, capture_plain_terminal, prove_empty, RetiredTerminalSnapshot, TerminalCaptureError,
    TerminalDeadlines, TerminalHelperState, VerifiedTerminalHelper,
};
use crate::{
    AdapterIo, AdmittedAttempt, BoundAttemptCgroup, CheckedRoot, CleanupBudget,
    ImageActivationError, LocalNetworkPort, ReleaseOutcome, ResourceEvidence,
    RunningTimeoutWitness, SystemdServiceResult, SystemdTransientUnitTransport,
    SystemdVerifiedStart, TerminalResources, UnitCgroup as _,
};
use pos_reference::sandbox_provider_protocol::{
    LocalNetworkTermination, NetworkEndpointConnector, RuntimeTimeoutProof, ServiceFacts,
    WATCHDOG_GRACE_NS,
};

const WITNESS_POLL: Duration = Duration::from_millis(10);

pub(super) struct TerminalOwner<'a> {
    pub(super) manager: &'a SystemdTransientUnitTransport,
    pub(super) started: &'a SystemdVerifiedStart,
    pub(super) cgroup: &'a mut BoundAttemptCgroup,
    pub(super) attempt: &'a AdmittedAttempt,
    pub(super) release: &'a ReleaseOutcome,
    pub(super) cancel: CancelSignal,
    pub(super) proxy_failed: tokio::sync::watch::Receiver<bool>,
    pub(super) kill_failed: tokio::sync::watch::Receiver<bool>,
    pub(super) cleanup_budget: CleanupBudget,
    pub(super) enforcement: Instant,
    pub(super) call: Duration,
    pub(super) running: Option<RunningTimeoutWitness>,
    network_is_local: bool,
}

pub(super) struct TerminalCaptureDecision {
    pub(super) deadlines: TerminalDeadlines,
    pub(super) capture: Result<(RetiredTerminalSnapshot, Instant), TerminalCaptureError>,
    pub(super) running: Option<RunningTimeoutWitness>,
    pub(super) watchdog_kill: bool,
    abort_action: TerminalAbortAction,
    local_watchdog_kill_unacknowledged: bool,
    cancel: CancelSignal,
}

struct TerminalRunWitness {
    invocation_id: Option<[u8; 16]>,
    running_timeout: Option<RunningTimeoutWitness>,
}

type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The settle cutoff and the schedule that extends it for the service result.
#[derive(Clone, Copy)]
struct SettleWindow {
    deadlines: TerminalDeadlines,
    settle_by: Instant,
}

/// The timing line for one settle step and the time left to `cutoff`.
#[cfg(feature = "test-support")]
fn settle_step_report(unit: &str, step: &str, cutoff: Instant, ok: bool) -> String {
    format!(
        "terminal-capture timing: unit {unit} settle {step} ok={ok} remaining {:?}",
        cutoff.saturating_duration_since(Instant::now())
    )
}

#[derive(Default)]
struct HelperWait {
    schedule: Option<TerminalDeadlines>,
    watchdog_kill: WatchdogKillState,
    watchdog_enforced: bool,
    stop_requested: bool,
    pending_stop: Option<Pending<'static, ()>>,
    abort_action: TerminalAbortAction,
}

#[derive(Clone, Copy, Default)]
enum WatchdogKillState {
    #[default]
    NotAttempted,
    Acknowledged,
    UnacknowledgedLocal,
    UnacknowledgedNonLocal,
}

impl WatchdogKillState {
    const fn unacknowledged(local: bool) -> Self {
        if local {
            Self::UnacknowledgedLocal
        } else {
            Self::UnacknowledgedNonLocal
        }
    }

    const fn was_acknowledged(self) -> bool {
        matches!(self, Self::Acknowledged)
    }

    const fn was_unacknowledged_local(self) -> bool {
        matches!(self, Self::UnacknowledgedLocal)
    }
}

impl HelperWait {
    fn cutoff(&self, enforcement: Instant) -> Option<Instant> {
        let Some(schedule) = self.schedule else {
            return Some(enforcement);
        };
        let helper = schedule.helper_cutoff()?;
        Some(if self.watchdog_enforced {
            helper
        } else {
            helper.min(enforcement)
        })
    }
}

enum HelperEvent {
    Deadline,
    ProxyFailed,
    KillFailed,
    Cancel,
    StopFinished,
    Helper(Box<Result<Option<CaptureSource>, TerminalCaptureError>>),
}

enum CaptureSource {
    Helper(VerifiedTerminalHelper),
    PopulatedZero,
}

struct WorkerSignals {
    proxy: tokio::sync::watch::Sender<bool>,
    kill: tokio::sync::watch::Sender<bool>,
}

struct CapturedTerminal {
    capture: RetiredTerminalSnapshot,
    cutoff: Instant,
    deadlines: TerminalDeadlines,
    running: Option<RunningTimeoutWitness>,
    watchdog_kill: bool,
}

struct AbortedHold {
    error: TerminalCaptureError,
    unit: UnitState,
}

#[derive(Clone, Copy, Default)]
enum TerminalAbortAction {
    #[default]
    KillAll,
    LeaveForReconciliation,
}

pub(super) type SystemdExecution =
    AttemptExecution<SystemdVerifiedStart, BoundAttemptCgroup, ResourceEvidence>;
pub(super) type SystemdFailure =
    ExecuteFailure<BoundAttemptCgroup, ResourceEvidence, SystemdVerifiedStart>;
type TerminalHoldOutcome = Result<SettledTerminalHold, TerminalCaptureError>;
type FinishedHold = Result<SettledTerminalHold, AbortedHold>;

struct TerminalWorkers {
    network: tokio::task::JoinHandle<Result<TerminalNetworkResult, crate::ServeError>>,
    adapter: tokio::task::JoinHandle<AdapterIo>,
    ended: tokio::sync::watch::Sender<Option<bool>>,
}

struct TerminalNetworkResult {
    evidence: NetworkEvidence,
    main_process_kill: MainProcessKill,
}

struct SettledTerminalHold {
    terminal: TerminalResources,
    network: NetworkEvidence,
    adapter: AdapterIo,
    protocol_failure_killed: bool,
    watchdog_kill: bool,
}

struct TerminalNetworkControl {
    manager: SystemdTransientUnitTransport,
    unit: crate::TransientServiceUnitName,
    call: Duration,
    cancel: CancelSignal,
}

#[derive(Clone, Copy)]
enum MainProcessKill {
    NotRequested,
    Killed,
    KillUnacknowledged,
}

impl MainProcessKill {
    const fn unacknowledged(self) -> bool {
        matches!(self, Self::KillUnacknowledged)
    }
}

const fn attempt_ending(
    cancelled: bool,
    protocol_failure_killed: bool,
    watchdog_kill: bool,
) -> AttemptEnding {
    if cancelled {
        AttemptEnding::Cancelled {
            watchdog: watchdog_kill,
        }
    } else if protocol_failure_killed {
        AttemptEnding::ProtocolFailureKilled
    } else if watchdog_kill {
        AttemptEnding::WatchdogKilled
    } else {
        AttemptEnding::CgroupEmpty
    }
}

impl TerminalWorkers {
    fn start<C>(
        bound: Bound<C>,
        store: std::sync::Arc<pos_reference::sandbox_provider_protocol::NetworkCaptureStore>,
        end: Instant,
        control: TerminalNetworkControl,
        channels: crate::adapter_stdio::AdapterChannels,
    ) -> (
        Self,
        tokio::sync::watch::Receiver<bool>,
        tokio::sync::watch::Receiver<bool>,
    )
    where
        C: NetworkEndpointConnector + Send + 'static,
    {
        let (ended, on_end) = tokio::sync::watch::channel(None);
        let (proxy, proxy_failed) = tokio::sync::watch::channel(false);
        let (kill, kill_failed) = tokio::sync::watch::channel(false);
        let signals = WorkerSignals { proxy, kill };
        let network = tokio::spawn(terminal_network(bound, store, end, control, signals));
        let adapter = tokio::spawn(channels.run(on_end));
        (
            Self {
                network,
                adapter,
                ended,
            },
            proxy_failed,
            kill_failed,
        )
    }
}

impl Drop for TerminalWorkers {
    fn drop(&mut self) {
        self.ended.send_replace(Some(false));
        self.adapter.abort();
        self.network.abort();
    }
}

impl SystemdTransientUnitTransport {
    pub(crate) async fn execute_terminal_hold<H, B, N>(
        &self,
        host: &H,
        barrier: &mut B,
        network: &N,
        job: ExecuteJob,
        recheck: impl FnOnce() -> Result<CheckedRoot, ImageActivationError> + Send,
        cleanup_budget: CleanupBudget,
    ) -> Result<SystemdExecution, SystemdFailure>
    where
        H: UnitHost<
                Started = SystemdVerifiedStart,
                Cgroup = BoundAttemptCgroup,
                Evidence = crate::ReleaseResources,
            > + Sync,
        B: LaunchBarrier<Evidence = ReleaseOutcome> + Send,
        N: LocalNetworkPort + Sync,
    {
        job.attempt
            .claim_execution()
            .map_err(|error| ExecuteFailure {
                network_removal: None,
                error,
                unit: UnitState::NotStarted,
                cgroup: None,
                evidence: None,
                started: None,
                cleanup: super::ExecuteFailureCleanup::Finish,
            })?;
        let mut guard = SubmissionGuard::new();
        let report = RemovalReport::default();
        let released =
            release_unit(host, barrier, network, job, recheck, &mut guard, &report).await;
        let release = barrier.evidence();
        let result = self
            .settle_release::<H, _>(released, release, cleanup_budget, &report)
            .await;
        guard.disarm();
        result.map_err(|failure| ExecuteFailure {
            network_removal: report.take(),
            ..failure
        })
    }

    async fn settle_release<H, C>(
        &self,
        released: Result<
            ReleasedUnit<SystemdVerifiedStart, BoundAttemptCgroup, crate::ReleaseResources, C>,
            Failure<H>,
        >,
        release: ReleaseOutcome,
        cleanup_budget: CleanupBudget,
        report: &RemovalReport,
    ) -> Result<SystemdExecution, SystemdFailure>
    where
        H: UnitHost<
            Started = SystemdVerifiedStart,
            Cgroup = BoundAttemptCgroup,
            Evidence = crate::ReleaseResources,
        >,
        C: NetworkEndpointConnector + Send + 'static,
    {
        match released {
            Ok(released) => {
                self.supervise_terminal_hold(released, release, cleanup_budget, report)
                    .await
            }
            Err(failure) => Err(qualified_start_failure::<H>(failure, release)),
        }
    }

    async fn supervise_terminal_hold<C>(
        &self,
        released: ReleasedUnit<
            SystemdVerifiedStart,
            BoundAttemptCgroup,
            crate::ReleaseResources,
            C,
        >,
        release: ReleaseOutcome,
        cleanup_budget: CleanupBudget,
        report: &RemovalReport,
    ) -> Result<SystemdExecution, SystemdFailure>
    where
        C: NetworkEndpointConnector + Send + 'static,
    {
        let ReleasedUnit {
            active,
            started,
            mut cgroup,
            evidence,
            bound,
            store,
            cancel,
            bounds,
            channels,
        } = released;
        let network_is_local = matches!(&bound, Bound::Local(..));
        let (mut workers, proxy_failed, kill_failed) = TerminalWorkers::start(
            bound,
            store,
            bounds.deadline,
            TerminalNetworkControl {
                manager: self.clone(),
                unit: active.unit_name().clone(),
                call: bounds.call,
                cancel: cancel.clone(),
            },
            channels,
        );
        let owner = TerminalOwner {
            manager: self,
            started: &started,
            cgroup: &mut cgroup,
            attempt: active.admitted(),
            release: &release,
            cancel: cancel.clone(),
            proxy_failed,
            kill_failed,
            cleanup_budget,
            enforcement: bounds.deadline,
            call: bounds.call,
            running: evidence.runtime_timeout(),
            network_is_local,
        };
        let decision = Box::pin(owner.capture()).await;
        let (deadlines, outcome, abort_action, local_watchdog_kill_unacknowledged) = self
            .finish_terminal_capture(&started, &cgroup, &mut workers, decision, bounds.call)
            .await;
        let mut resources = ResourceEvidence::new(Some(evidence), release);
        resources.record_terminal_deadlines(deadlines.cleanup());
        match outcome {
            Ok(settled) => {
                use crate::UnitCgroup as _;
                let identity = cgroup.invocation_id().map(|id| (id, cgroup.identity()));
                resources.conclude(identity, settled.terminal);
                Ok(AttemptExecution {
                    attempt_id: active.attempt_id(),
                    started,
                    cgroup,
                    ending: attempt_ending(
                        cancel.is_requested(),
                        settled.protocol_failure_killed,
                        settled.watchdog_kill,
                    ),
                    network: settled.network,
                    evidence: resources,
                    adapter: settled.adapter,
                    network_removal: report.take(),
                })
            }
            Err(AbortedHold { error, unit }) => {
                #[cfg(feature = "test-support")]
                crate::report(&format!("terminal-capture diagnostic: {error}"));
                Err(ExecuteFailure {
                    network_removal: None,
                    error: ExecuteError::TerminalCapture(Box::new(error)),
                    unit,
                    cgroup: Some(cgroup),
                    evidence: Some(resources),
                    started: Some(started),
                    cleanup: failure_cleanup(FailureCleanupFacts {
                        local_watchdog_kill_unacknowledged,
                        cancelled: cancel.is_requested(),
                        abort_action,
                    }),
                })
            }
        }
    }

    async fn finish_terminal_capture(
        &self,
        started: &SystemdVerifiedStart,
        cgroup: &BoundAttemptCgroup,
        workers: &mut TerminalWorkers,
        decision: TerminalCaptureDecision,
        call: Duration,
    ) -> (TerminalDeadlines, FinishedHold, TerminalAbortAction, bool) {
        let TerminalCaptureDecision {
            deadlines,
            capture,
            running,
            watchdog_kill,
            mut abort_action,
            local_watchdog_kill_unacknowledged,
            cancel,
        } = decision;
        let settled = match capture {
            Ok((capture, cutoff)) => {
                let captured = CapturedTerminal {
                    capture,
                    cutoff,
                    deadlines,
                    running,
                    watchdog_kill,
                };
                self.settle_capture(started, cgroup, workers, captured)
                    .await
            }
            Err(error) => Err(error),
        };
        let finished = match settled {
            Ok(settled) => Ok(settled),
            Err(error) => {
                workers.ended.send_replace(Some(false));
                let plan = AbortPlan {
                    deadlines,
                    call,
                    cancel: &cancel,
                    local_unacknowledged: local_watchdog_kill_unacknowledged,
                };
                let (unit, action) = self.abort_hold(started, cgroup, plan, abort_action).await;
                abort_action = action;
                Err(AbortedHold { error, unit })
            }
        };
        (
            deadlines,
            finished,
            abort_action,
            local_watchdog_kill_unacknowledged,
        )
    }

    async fn abort_terminal_hold_after_local_watchdog_failure(
        &self,
        started: &SystemdVerifiedStart,
        cgroup: &BoundAttemptCgroup,
        deadlines: TerminalDeadlines,
        call: Duration,
        cancel: &CancelSignal,
    ) -> Option<UnitState> {
        let now = Instant::now();
        let kill_by = deadlines.abort_cutoff(now, now + call);
        let killed = cancel
            .await_unless_requested(by(kill_by, self.kill(started.unit_name().clone())))
            .await
            .ok()?;
        Some(unit_state_after_kill(&killed, cgroup.kill_all().is_ok()))
    }

    async fn abort_hold(
        &self,
        started: &SystemdVerifiedStart,
        cgroup: &BoundAttemptCgroup,
        plan: AbortPlan<'_>,
        action: TerminalAbortAction,
    ) -> (UnitState, TerminalAbortAction) {
        let AbortPlan {
            deadlines,
            call,
            cancel,
            local_unacknowledged,
        } = plan;
        let action = if local_unacknowledged && cancel.is_requested() {
            TerminalAbortAction::LeaveForReconciliation
        } else {
            action
        };
        match action {
            TerminalAbortAction::KillAll if local_unacknowledged => self
                .abort_terminal_hold_after_local_watchdog_failure(
                    started, cgroup, deadlines, call, cancel,
                )
                .await
                .map_or(
                    (
                        UnitState::KillFailed,
                        TerminalAbortAction::LeaveForReconciliation,
                    ),
                    |unit| (unit, TerminalAbortAction::KillAll),
                ),
            TerminalAbortAction::KillAll => (
                self.abort_terminal_hold(started, cgroup, deadlines, call)
                    .await,
                TerminalAbortAction::KillAll,
            ),
            TerminalAbortAction::LeaveForReconciliation => (
                UnitState::KillFailed,
                TerminalAbortAction::LeaveForReconciliation,
            ),
        }
    }

    async fn abort_terminal_hold(
        &self,
        started: &SystemdVerifiedStart,
        cgroup: &BoundAttemptCgroup,
        deadlines: TerminalDeadlines,
        call: Duration,
    ) -> UnitState {
        let now = Instant::now();
        let kill_by = deadlines.abort_cutoff(now, now + call);
        let killed = by(kill_by, self.kill(started.unit_name().clone())).await;
        unit_state_after_kill(&killed, cgroup.kill_all().is_ok())
    }

    async fn settle_capture(
        &self,
        started: &SystemdVerifiedStart,
        cgroup: &BoundAttemptCgroup,
        workers: &mut TerminalWorkers,
        captured: CapturedTerminal,
    ) -> TerminalHoldOutcome {
        let CapturedTerminal {
            capture,
            cutoff,
            deadlines,
            running,
            watchdog_kill,
        } = captured;
        let settle_by = deadlines.handoff_cutoff(capture.retired_at, cutoff);
        let stopped = prove_stop_post_empty(&capture, cgroup, settle_by).await;
        #[cfg(feature = "test-support")]
        crate::report(&settle_step_report(
            started.unit_name().as_str(),
            "stop-post-empty",
            settle_by,
            stopped.is_ok(),
        ));
        stopped?;
        let network = joined_acknowledged_network(settle_by, &mut workers.network).await;
        #[cfg(feature = "test-support")]
        crate::report(&settle_step_report(
            started.unit_name().as_str(),
            "network",
            settle_by,
            network.is_ok(),
        ));
        let network = network?;
        workers.ended.send_replace(Some(true));
        let witness = TerminalRunWitness {
            invocation_id: cgroup.invocation_id(),
            running_timeout: running,
        };
        self.settle_terminal_hold(
            started,
            witness,
            capture,
            SettleWindow {
                deadlines,
                settle_by,
            },
            network,
            watchdog_kill,
            &mut workers.adapter,
        )
        .await
    }

    async fn settle_terminal_hold(
        &self,
        started: &SystemdVerifiedStart,
        witness: TerminalRunWitness,
        capture: RetiredTerminalSnapshot,
        window: SettleWindow,
        network: TerminalNetworkResult,
        watchdog_kill: bool,
        adapter: &mut tokio::task::JoinHandle<AdapterIo>,
    ) -> TerminalHoldOutcome {
        let unit = witness.invocation_id.map(|id| (started, id));
        let result_by = window
            .deadlines
            .result_cutoff(window.settle_by, Instant::now());
        let service = self.settled_result(unit, result_by.into());
        #[cfg(feature = "test-support")]
        let (adapter, service) = {
            let began = Instant::now();
            let name = started.unit_name().as_str();
            (
                Box::pin(async move {
                    let joined = adapter.await;
                    crate::report(&format!(
                        "terminal-capture timing: unit {name} settle result adapter joined after {:?}",
                        began.elapsed()
                    ));
                    joined
                }),
                Box::pin(async move {
                    let read = service.await;
                    crate::report(&format!(
                        "terminal-capture timing: unit {name} settle result service read after {:?} ok={}",
                        began.elapsed(),
                        read.is_ok()
                    ));
                    read
                }),
            )
        };
        let joined = by(result_by, async { tokio::join!(adapter, service) }).await;
        #[cfg(feature = "test-support")]
        crate::report(&settle_step_report(
            started.unit_name().as_str(),
            "result",
            result_by,
            joined.is_ok(),
        ));
        let (adapter, service) = joined?;
        let service = service?;
        let consistent = capture.basis.stop_post().map_or_else(
            || settled_without_stop_post(service.active_state(), service.stop_post().is_some()),
            |observation| {
                (service.result(), service.main_exit())
                    == (observation.result, observation.main_exit)
            },
        );
        if !consistent {
            return Err(TerminalCaptureError::Changed);
        }
        let proof = timeout_proof(&capture, &service, witness.running_timeout)?;
        let unpin_by = window
            .deadlines
            .unpin_cutoff(window.settle_by, (result_by, Instant::now()));
        let unpinned = by(unpin_by, self.unpin(started.unit_name())).await;
        #[cfg(feature = "test-support")]
        crate::report(&settle_step_report(
            started.unit_name().as_str(),
            "unpin",
            unpin_by,
            unpinned.is_ok(),
        ));
        unpinned.and_then(|unpinned| unpinned.map_err(Into::into))?;
        let resources = TerminalResources::new(
            Ok(capture.terminal),
            capture.work_after.map(Ok),
            Ok(service),
            Ok(()),
        )
        .with_timeout_proof(proof);
        adapter
            .map_err(TerminalCaptureError::Observer)
            .map(|adapter| SettledTerminalHold {
                terminal: resources,
                network: network.evidence,
                adapter,
                protocol_failure_killed: matches!(
                    network.main_process_kill,
                    MainProcessKill::Killed
                ),
                watchdog_kill,
            })
    }
}

async fn prove_stop_post_empty(
    capture: &RetiredTerminalSnapshot,
    cgroup: &BoundAttemptCgroup,
    settle_by: Instant,
) -> Result<(), TerminalCaptureError> {
    if capture.basis.stop_post().is_some() {
        prove_empty(cgroup, settle_by).await
    } else {
        Ok(())
    }
}

fn capture_source(state: TerminalHelperState) -> Option<CaptureSource> {
    match state {
        TerminalHelperState::Pending => None,
        TerminalHelperState::Held(helper) => Some(CaptureSource::Helper(helper)),
        TerminalHelperState::Ended => Some(CaptureSource::PopulatedZero),
    }
}

struct AbortPlan<'a> {
    deadlines: TerminalDeadlines,
    call: Duration,
    cancel: &'a CancelSignal,
    local_unacknowledged: bool,
}

fn settled_without_stop_post(active_state: &str, has_stop_post: bool) -> bool {
    ["inactive", "failed"].contains(&active_state) && !has_stop_post
}

#[derive(Clone, Copy)]
struct FailureCleanupFacts {
    local_watchdog_kill_unacknowledged: bool,
    cancelled: bool,
    abort_action: TerminalAbortAction,
}

const fn failure_cleanup(facts: FailureCleanupFacts) -> super::ExecuteFailureCleanup {
    if !facts.local_watchdog_kill_unacknowledged {
        super::ExecuteFailureCleanup::Finish
    } else if facts.cancelled
        || matches!(
            facts.abort_action,
            TerminalAbortAction::LeaveForReconciliation
        )
    {
        super::ExecuteFailureCleanup::PreserveForReconciliation
    } else {
        super::ExecuteFailureCleanup::PreserveForReconciliationIfCancelled
    }
}

const fn unit_state_after_kill<E, F>(
    killed: &Result<Result<(), E>, F>,
    cgroup_killed: bool,
) -> UnitState {
    if cgroup_killed && matches!(killed, Ok(Ok(()))) {
        UnitState::Killed
    } else {
        UnitState::KillFailed
    }
}

fn timeout_proof(
    capture: &RetiredTerminalSnapshot,
    settled: &crate::SystemdUnitResultObservation,
    running: Option<RunningTimeoutWitness>,
) -> Result<Option<RuntimeTimeoutProof>, TerminalCaptureError> {
    if settled.result() != SystemdServiceResult::Timeout {
        return Ok(None);
    }
    running
        .zip(
            capture
                .basis
                .stop_post()
                .and_then(|stop_post| stop_post.active_exit.map(|exit| (stop_post, exit))),
        )
        .map(|(running, (stop_post, active_exit))| {
            Some(RuntimeTimeoutProof {
                invocation_id: settled.invocation_id(),
                running_started_at: running.started_at,
                running_checked_at: running.checked_at,
                stop_post_checked_at: capture.checked_at,
                control_pid: stop_post.control_pid,
                stop_post_service: ServiceFacts::from(settled),
                active_exit,
            })
        })
        .ok_or(TerminalCaptureError::TimeoutProof)
}

fn qualified_start_failure<H>(failure: Failure<H>, release: ReleaseOutcome) -> SystemdFailure
where
    H: UnitHost<
        Started = SystemdVerifiedStart,
        Cgroup = BoundAttemptCgroup,
        Evidence = crate::ReleaseResources,
    >,
{
    ExecuteFailure {
        error: failure.error,
        unit: failure.unit,
        cgroup: failure.cgroup,
        evidence: Some(ResourceEvidence::new(failure.evidence, release)),
        started: failure.started,
        network_removal: failure.network_removal,
        cleanup: failure.cleanup,
    }
}

async fn terminal_network<C: NetworkEndpointConnector + Send + 'static>(
    bound: Bound<C>,
    store: std::sync::Arc<pos_reference::sandbox_provider_protocol::NetworkCaptureStore>,
    end: Instant,
    control: TerminalNetworkControl,
    signals: WorkerSignals,
) -> Result<TerminalNetworkResult, crate::ServeError> {
    let (result, protocol_failure) = serve_bound(bound, store, end).await;
    signals.proxy.send_replace(result.is_err());
    let evidence = result?;
    let main_process_kill = if protocol_failure {
        request_protocol_failure_kill(&control, end, &signals).await
    } else {
        MainProcessKill::NotRequested
    };
    Ok(TerminalNetworkResult {
        evidence,
        main_process_kill,
    })
}

async fn serve_bound<C: NetworkEndpointConnector + Send + 'static>(
    bound: Bound<C>,
    store: std::sync::Arc<pos_reference::sandbox_provider_protocol::NetworkCaptureStore>,
    end: Instant,
) -> (Result<NetworkEvidence, crate::ServeError>, bool) {
    match bound {
        Bound::None => (Ok(NetworkEvidence::None), false),
        Bound::Replay(replayed) => (Ok(NetworkEvidence::Replay(replayed)), false),
        Bound::Local(binding, connector) => {
            let local = binding.serve_until(connector, store, end).await;
            let protocol_failure = matches!(
                local.as_ref().map(|served| served.session.termination()),
                Ok(Some(LocalNetworkTermination::ProtocolFailure))
            );
            (local.map(NetworkEvidence::Local), protocol_failure)
        }
    }
}

async fn request_protocol_failure_kill(
    control: &TerminalNetworkControl,
    end: Instant,
    signals: &WorkerSignals,
) -> MainProcessKill {
    let kill_by = end.min(Instant::now() + control.call);
    let Some(result) = control
        .cancel
        .await_unless_cancelled_before_start(by(
            kill_by,
            control.manager.kill_main(control.unit.clone()),
        ))
        .await
    else {
        return MainProcessKill::NotRequested;
    };
    let acknowledged = matches!(result, Ok(Ok(())));
    signals.kill.send_replace(!acknowledged);
    if acknowledged {
        MainProcessKill::Killed
    } else {
        MainProcessKill::KillUnacknowledged
    }
}

impl TerminalOwner<'_> {
    pub(super) async fn capture(mut self) -> TerminalCaptureDecision {
        let mut wait = HelperWait::default();
        #[cfg(feature = "test-support")]
        crate::lag_probe::start();
        #[cfg(feature = "test-support")]
        let waiting = Instant::now();
        let source = self.await_sole_helper(&mut wait).await;
        let deadlines = *wait.schedule.get_or_insert_with(|| self.anchor());
        #[cfg(feature = "test-support")]
        crate::report(&format!(
            "terminal-capture timing: unit {} helper wait {:?} ok={}",
            self.attempt.unit_name().as_str(),
            waiting.elapsed(),
            source.is_ok()
        ));
        let capture = self.capture_from(source, deadlines).await;
        TerminalCaptureDecision {
            deadlines,
            capture,
            running: self.running,
            watchdog_kill: wait.watchdog_kill.was_acknowledged(),
            abort_action: wait.abort_action,
            local_watchdog_kill_unacknowledged: wait.watchdog_kill.was_unacknowledged_local(),
            cancel: self.cancel,
        }
    }

    async fn capture_from(
        &self,
        source: Result<CaptureSource, TerminalCaptureError>,
        deadlines: TerminalDeadlines,
    ) -> Result<(RetiredTerminalSnapshot, Instant), TerminalCaptureError> {
        match source {
            Ok(CaptureSource::Helper(helper)) => {
                capture_helper(
                    helper,
                    deadlines,
                    #[cfg(feature = "test-support")]
                    self.attempt.unit_name().as_str(),
                )
                .await
            }
            Ok(CaptureSource::PopulatedZero) => {
                capture_plain_terminal(self.cgroup, self.release.work(), deadlines).await
            }
            Err(fault) => Err(fault),
        }
    }

    fn anchor(&self) -> TerminalDeadlines {
        TerminalDeadlines::bounded(
            Instant::now(),
            self.cleanup_budget,
            self.enforcement + Duration::from_nanos(WATCHDOG_GRACE_NS),
        )
    }

    fn anchored_cutoff(&self, wait: &mut HelperWait) -> Result<Instant, TerminalCaptureError> {
        wait.schedule
            .get_or_insert_with(|| self.anchor())
            .helper_cutoff()
            .ok_or(TerminalCaptureError::Deadline)
    }

    fn main_running(&self) -> Result<bool, TerminalCaptureError> {
        let release = self
            .release
            .released_observation()
            .ok_or(TerminalCaptureError::ReleasedInvocation)?;
        Ok(!release.main_has_exited()?)
    }

    async fn await_sole_helper(
        &mut self,
        wait: &mut HelperWait,
    ) -> Result<CaptureSource, TerminalCaptureError> {
        loop {
            let cutoff = wait
                .cutoff(self.enforcement)
                .ok_or(TerminalCaptureError::Deadline)?;
            let found = match self.next_event(wait, cutoff).await {
                HelperEvent::Deadline => self.on_deadline(wait, cutoff).await?,
                HelperEvent::KillFailed => self.on_kill_failed(wait).await?,
                HelperEvent::Helper(found) => self.on_helper(wait, cutoff, *found).await?,
                HelperEvent::ProxyFailed => return Err(TerminalCaptureError::ProxyFailed),
                HelperEvent::Cancel => {
                    wait.stop_requested = true;
                    wait.pending_stop = self.request_payload_stop(wait)?;
                    None
                }
                HelperEvent::StopFinished => {
                    wait.pending_stop = None;
                    None
                }
            };
            if let Some(helper) = found {
                return Ok(helper);
            }
        }
    }

    async fn next_event(&self, wait: &mut HelperWait, cutoff: Instant) -> HelperEvent {
        let stop_requested = wait.stop_requested;
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(cutoff.into()) => HelperEvent::Deadline,
            () = raised(self.proxy_failed.clone()) => HelperEvent::ProxyFailed,
            () = raised(self.kill_failed.clone()) => HelperEvent::KillFailed,
            () = self.cancel.clone().requested(), if !stop_requested => HelperEvent::Cancel,
            () = poll_pending(&mut wait.pending_stop) => HelperEvent::StopFinished,
            helper = async {
                let helper = self
                    .manager
                    .terminal_helper(
                        self.started,
                        self.cgroup,
                        self.attempt,
                        self.release,
                        cutoff,
                    )
                    .await;
                if helper
                    .as_ref()
                    .is_ok_and(|state| matches!(state, TerminalHelperState::Pending))
                {
                    tokio::time::sleep(WITNESS_POLL).await;
                }
                helper.map(capture_source)
            } => HelperEvent::Helper(Box::new(helper)),
        }
    }

    async fn on_helper(
        &mut self,
        wait: &mut HelperWait,
        cutoff: Instant,
        found: Result<Option<CaptureSource>, TerminalCaptureError>,
    ) -> Result<Option<CaptureSource>, TerminalCaptureError> {
        match found {
            Err(TerminalCaptureError::Deadline) => self.on_deadline(wait, cutoff).await,
            other => other,
        }
    }

    async fn on_deadline(
        &mut self,
        wait: &mut HelperWait,
        cutoff: Instant,
    ) -> Result<Option<CaptureSource>, TerminalCaptureError> {
        if wait.watchdog_enforced || cutoff != self.enforcement {
            return Err(TerminalCaptureError::Deadline);
        }
        wait.watchdog_enforced = true;
        self.enforce_watchdog(wait).await?;
        Ok(None)
    }

    async fn on_kill_failed(
        &mut self,
        wait: &mut HelperWait,
    ) -> Result<Option<CaptureSource>, TerminalCaptureError> {
        let cutoff = self.anchored_cutoff(wait)?;
        self.reap(wait, cutoff).await;
        Err(TerminalCaptureError::MainKillUnacknowledged)
    }

    async fn enforce_watchdog(
        &mut self,
        wait: &mut HelperWait,
    ) -> Result<(), TerminalCaptureError> {
        let cutoff = self.anchored_cutoff(wait)?;
        if !self.main_running()? {
            return Ok(());
        }
        self.kill_main_by(wait, cutoff).await
    }

    async fn kill_main_by(
        &mut self,
        wait: &mut HelperWait,
        cutoff: Instant,
    ) -> Result<(), TerminalCaptureError> {
        let result = by(
            cutoff,
            super::sigkill_main(self.manager, self.attempt.unit_name(), self.call),
        )
        .await;
        let cancelled_local = self.network_is_local && self.cancel.is_requested();
        let killed = match result {
            Ok(killed) => killed,
            Err(_) if cancelled_local => {
                wait.watchdog_kill = WatchdogKillState::UnacknowledgedLocal;
                wait.abort_action = TerminalAbortAction::LeaveForReconciliation;
                return Err(TerminalCaptureError::MainKillUnacknowledged);
            }
            Err(error) => {
                wait.watchdog_kill = WatchdogKillState::unacknowledged(self.network_is_local);
                return Err(error);
            }
        };
        if !killed {
            wait.watchdog_kill = WatchdogKillState::unacknowledged(self.network_is_local);
            self.reap(wait, cutoff).await;
            return Err(TerminalCaptureError::MainKillUnacknowledged);
        }
        wait.watchdog_kill = WatchdogKillState::Acknowledged;
        Ok(())
    }

    async fn reap(&mut self, wait: &mut HelperWait, cutoff: Instant) {
        wait.stop_requested = true;
        if wait.watchdog_kill.was_unacknowledged_local() {
            self.reap_local(wait, cutoff).await;
        } else {
            self.reap_unacknowledged(cutoff).await;
        }
    }

    async fn reap_local(&mut self, wait: &mut HelperWait, cutoff: Instant) {
        let held = tokio::select! {
            biased;
            () = self.cancel.clone().requested() => {
                wait.abort_action = TerminalAbortAction::LeaveForReconciliation;
                return;
            }
            held = by(
                cutoff,
                async {
                    tokio::time::timeout(
                        self.call,
                        self.manager.control_pid(self.attempt.unit_name()),
                    )
                    .await
                    .ok()
                    .flatten()
                },
            ) => held.ok().flatten(),
        };
        if self.cgroup.kill_except(held).is_err() {
            wait.abort_action = TerminalAbortAction::LeaveForReconciliation;
        }
        if self
            .cancel
            .await_unless_requested(by(
                cutoff,
                super::request_stop(self.manager, self.attempt.unit_name(), self.call),
            ))
            .await
            .is_err()
        {
            wait.abort_action = TerminalAbortAction::LeaveForReconciliation;
        }
    }

    async fn reap_unacknowledged(&mut self, cutoff: Instant) {
        by(
            cutoff,
            super::finish_unacknowledged_kill(
                self.manager,
                self.attempt.unit_name(),
                Some(self.cgroup),
                self.call,
            ),
        )
        .await
        .ok();
    }

    fn request_payload_stop(
        &self,
        wait: &mut HelperWait,
    ) -> Result<Option<Pending<'static, ()>>, TerminalCaptureError> {
        if !self.main_running()? {
            return Ok(None);
        }
        let cutoff = self.anchored_cutoff(wait)?;
        let manager = self.manager.clone();
        let unit = self.attempt.unit_name().clone();
        Ok(Some(Box::pin(async move {
            let _request = by(cutoff, manager.stop(unit)).await;
        })))
    }
}

async fn capture_helper(
    helper: VerifiedTerminalHelper,
    deadlines: TerminalDeadlines,
    #[cfg(feature = "test-support")] unit: &str,
) -> Result<(RetiredTerminalSnapshot, Instant), TerminalCaptureError> {
    let began = Instant::now();
    let Some(cutoff) = deadlines.capture_cutoff(began) else {
        #[cfg(feature = "test-support")]
        crate::report(&format!(
            "terminal-capture timing: unit {unit} capture cutoff already exhausted"
        ));
        return Err(TerminalCaptureError::Deadline);
    };
    let captured = helper.capture(cutoff).await;
    #[cfg(feature = "test-support")]
    let (capture_took, capture_ok) = (began.elapsed(), captured.is_ok());
    let retired = match captured {
        Ok(snapshot) => snapshot.retire(cutoff).await,
        Err(error) => Err(error),
    };
    #[cfg(feature = "test-support")]
    {
        let total = began.elapsed();
        crate::report(&format!(
            "terminal-capture timing: unit {unit} capture {capture_took:?} of {:?} ok={capture_ok}",
            cutoff.saturating_duration_since(began)
        ));
        if capture_ok {
            crate::report(&format!(
                "terminal-capture timing: unit {unit} capture and retire {total:?} ok={}",
                retired.is_ok()
            ));
        }
    }
    retired.map(|capture| (capture, cutoff))
}

async fn joined_acknowledged_network(
    cutoff: Instant,
    task: &mut tokio::task::JoinHandle<Result<TerminalNetworkResult, crate::ServeError>>,
) -> Result<TerminalNetworkResult, TerminalCaptureError> {
    let network = joined_network(cutoff, task).await?;
    if network.main_process_kill.unacknowledged() {
        return Err(TerminalCaptureError::MainKillUnacknowledged);
    }
    Ok(network)
}

async fn joined_network(
    cutoff: Instant,
    task: &mut tokio::task::JoinHandle<Result<TerminalNetworkResult, crate::ServeError>>,
) -> Result<TerminalNetworkResult, TerminalCaptureError> {
    by(cutoff, task)
        .await
        .and_then(|joined| joined.map_err(TerminalCaptureError::Observer))
        .and_then(|served| served.map_err(Into::into))
}

async fn poll_pending<T>(operation: &mut Option<Pending<'_, T>>) -> T {
    match operation {
        Some(future) => future.await,
        None => std::future::pending().await,
    }
}

async fn raised(mut report: tokio::sync::watch::Receiver<bool>) {
    if report.wait_for(|failed| *failed).await.is_err() {
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
