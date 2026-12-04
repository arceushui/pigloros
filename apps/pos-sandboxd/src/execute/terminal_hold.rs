//! The execute owner chooses terminal capture or hard escalation once.

use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use super::{
    instant_at_monotonic, release_unit, with_removal, AttemptEnding, AttemptExecution, Bound,
    CancelSignal, ExecuteError, ExecuteFailure, ExecuteJob, Failure, LaunchBarrier,
    NetworkEvidence, PrepareUnit, ReleasedUnit, SubmissionGuard, UnitHost as _, UnitState,
};
use crate::network_removal::RemovalReport;
use crate::terminal_capture::{
    by, prove_empty, RetiredTerminalSnapshot, TerminalCaptureError, TerminalDeadlines,
    VerifiedTerminalHelper,
};
use crate::{
    AdapterIo, AdmittedAttempt, BoundAttemptCgroup, CheckedRoot, CleanupBudget,
    ImageActivationError, LocalNetworkPort, ReleaseOutcome, ResourceEvidence,
    RunningTimeoutWitness, SystemdServiceResult, SystemdTransientUnitTransport,
    SystemdUnitResultError, SystemdVerifiedStart, TerminalResources,
};
use pos_reference::sandbox_provider_protocol::{
    AttemptEvidenceProfile, LocalNetworkTermination, NetworkEndpointConnector, RuntimeTimeoutProof,
    ServiceFacts, WATCHDOG_GRACE_NS,
};

const WITNESS_POLL: Duration = Duration::from_millis(10);
const WITNESS_REFRESH: Duration = Duration::from_secs(25);
const WITNESS_CALL: Duration = Duration::from_millis(100);

pub(super) struct TerminalOwner<'a> {
    pub(super) manager: &'a SystemdTransientUnitTransport,
    pub(super) started: &'a SystemdVerifiedStart,
    pub(super) cgroup: &'a BoundAttemptCgroup,
    pub(super) attempt: &'a AdmittedAttempt,
    pub(super) release: &'a ReleaseOutcome,
    pub(super) cancel: CancelSignal,
    pub(super) proxy_failed: tokio::sync::watch::Receiver<bool>,
    pub(super) cleanup_budget: CleanupBudget,
    pub(super) enforcement: Instant,
    pub(super) running: Option<RunningTimeoutWitness>,
}

pub(super) struct TerminalCaptureDecision {
    pub(super) deadlines: TerminalDeadlines,
    pub(super) capture: Result<(RetiredTerminalSnapshot, Instant), TerminalCaptureError>,
    pub(super) running: Option<RunningTimeoutWitness>,
}

struct TerminalRunWitness {
    invocation_id: Option<[u8; 16]>,
    running_timeout: Option<RunningTimeoutWitness>,
}

type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type Refresh = Result<Option<RunningTimeoutWitness>, TerminalCaptureError>;

type SystemdExecution =
    AttemptExecution<SystemdVerifiedStart, BoundAttemptCgroup, ResourceEvidence>;
type SystemdFailure = ExecuteFailure<BoundAttemptCgroup, ResourceEvidence, SystemdVerifiedStart>;
type TerminalHoldOutcome = Result<SettledTerminalHold, TerminalCaptureError>;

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
    main_process_kill: MainProcessKill,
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
    Acknowledged,
    Unacknowledged,
}

impl MainProcessKill {
    const fn ending(self, cancelled: bool) -> AttemptEnding {
        if cancelled {
            return AttemptEnding::Cancelled { watchdog: None };
        }
        match self {
            Self::NotRequested => AttemptEnding::CgroupEmpty,
            Self::Acknowledged => AttemptEnding::ProtocolFailureKilled,
            Self::Unacknowledged => AttemptEnding::ProtocolFailureKillFailed,
        }
    }
}

impl TerminalWorkers {
    fn start<C>(
        bound: Bound<C>,
        store: std::sync::Arc<pos_reference::sandbox_provider_protocol::NetworkCaptureStore>,
        end: Instant,
        control: TerminalNetworkControl,
        channels: crate::adapter_stdio::AdapterChannels,
    ) -> (Self, tokio::sync::watch::Receiver<bool>)
    where
        C: NetworkEndpointConnector + Send + 'static,
    {
        let (ended, on_end) = tokio::sync::watch::channel(None);
        let (failure, proxy_failed) = tokio::sync::watch::channel(false);
        let network = tokio::spawn(terminal_network(bound, store, end, control, failure));
        let adapter = tokio::spawn(channels.run(on_end));
        (
            Self {
                network,
                adapter,
                ended,
            },
            proxy_failed,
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
    pub(crate) async fn execute_terminal_hold<B, N>(
        &self,
        barrier: &mut B,
        network: &N,
        job: ExecuteJob,
        recheck: impl FnOnce() -> Result<CheckedRoot, ImageActivationError> + Send,
        cleanup_budget: CleanupBudget,
    ) -> Result<SystemdExecution, SystemdFailure>
    where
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
            })?;
        let mut guard = SubmissionGuard::new();
        let report = RemovalReport::default();
        let released = release_unit(
            self,
            barrier,
            network,
            job,
            recheck,
            &mut guard,
            PrepareUnit {
                report: &report,
                profile: AttemptEvidenceProfile::SystemdTerminalHold,
            },
        )
        .await;
        let release = barrier.evidence();
        let result = match released {
            Ok(released) => {
                self.supervise_terminal_hold(released, release, cleanup_budget)
                    .await
            }
            Err(failure) => Err(qualified_start_failure(failure, release)),
        };
        guard.disarm();
        with_removal(result, &report)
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
    ) -> Result<SystemdExecution, SystemdFailure>
    where
        C: NetworkEndpointConnector + Send + 'static,
    {
        let ReleasedUnit {
            active,
            started,
            cgroup,
            evidence,
            bound,
            store,
            cancel,
            bounds,
            channels,
        } = released;
        let (mut workers, proxy_failed) = TerminalWorkers::start(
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
            cgroup: &cgroup,
            attempt: active.admitted(),
            release: &release,
            cancel: cancel.clone(),
            proxy_failed,
            cleanup_budget,
            enforcement: bounds.deadline,
            running: evidence.runtime_timeout(),
        };
        let decision = owner.capture().await;
        let (deadlines, outcome, unit_state) = self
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
                    ending: settled.main_process_kill.ending(cancel.is_requested()),
                    network: settled.network,
                    evidence: resources,
                    adapter: settled.adapter,
                    network_removal: None,
                })
            }
            Err(error) => {
                #[cfg(feature = "test-support")]
                crate::report(&format!("terminal-capture diagnostic: {error}"));
                Err(ExecuteFailure {
                    network_removal: None,
                    error: ExecuteError::TerminalCapture(Box::new(error)),
                    unit: unit_state,
                    cgroup: Some(cgroup),
                    evidence: Some(resources),
                    started: Some(started),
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
    ) -> (TerminalDeadlines, TerminalHoldOutcome, UnitState) {
        let deadlines = decision.deadlines;
        let mut unit_state = UnitState::KillFailed;
        let outcome = match decision.capture {
            Ok((capture, capture_cutoff)) => {
                let settle_by = deadlines.handoff_cutoff(capture.retired_at, capture_cutoff);
                let empty = prove_empty(cgroup, settle_by).await;
                workers.ended.send_replace(Some(empty.is_ok()));
                match empty {
                    Ok(()) => {
                        self.settle_terminal_hold(
                            started,
                            TerminalRunWitness {
                                invocation_id: cgroup.invocation_id(),
                                running_timeout: decision.running,
                            },
                            capture,
                            settle_by,
                            &mut workers.network,
                            &mut workers.adapter,
                        )
                        .await
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => {
                let now = Instant::now();
                let kill_by = deadlines.handoff_cutoff(now, now + call);
                if matches!(
                    by(kill_by, self.kill(started.unit_name().clone())).await,
                    Ok(Ok(()))
                ) {
                    unit_state = UnitState::Killed;
                }
                cgroup.kill_all().ok();
                Err(error)
            }
        };
        (deadlines, outcome, unit_state)
    }

    async fn settle_terminal_hold(
        &self,
        started: &SystemdVerifiedStart,
        witness: TerminalRunWitness,
        capture: RetiredTerminalSnapshot,
        settle_by: Instant,
        network: &mut tokio::task::JoinHandle<Result<TerminalNetworkResult, crate::ServeError>>,
        adapter: &mut tokio::task::JoinHandle<AdapterIo>,
    ) -> TerminalHoldOutcome {
        let unit = witness.invocation_id.map(|id| (started, id));
        let service = self.settled_result(unit, settle_by.into());
        let (network, adapter, service) =
            by(settle_by, async { tokio::join!(network, adapter, service) }).await?;
        let service = service?;
        if (service.result(), service.main_exit())
            != (capture.stop_post.result, capture.stop_post.main_exit)
        {
            return Err(TerminalCaptureError::Changed);
        }
        let proof = timeout_proof(&capture, &service, witness.running_timeout)?;
        by(settle_by, self.unpin(started.unit_name())).await??;
        let resources = TerminalResources::new(
            Ok(capture.terminal),
            capture.work_after.map(Ok),
            Ok(service),
            Ok(()),
        )
        .with_timeout_proof(proof);
        let network = network.map_err(TerminalCaptureError::Observer)??;
        let adapter = adapter.map_err(TerminalCaptureError::Observer)?;
        Ok(SettledTerminalHold {
            terminal: resources,
            network: network.evidence,
            adapter,
            main_process_kill: network.main_process_kill,
        })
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
    let running = running.ok_or(TerminalCaptureError::TimeoutProof)?;
    let active_exit = capture
        .stop_post
        .active_exit
        .ok_or(TerminalCaptureError::TimeoutProof)?;
    Ok(Some(RuntimeTimeoutProof {
        invocation_id: settled.invocation_id(),
        running_started_at: running.started_at,
        running_checked_at: running.checked_at,
        stop_post_checked_at: capture.checked_at,
        control_pid: capture.stop_post.control_pid,
        stop_post_service: ServiceFacts::from(settled),
        active_exit,
    }))
}

fn qualified_start_failure(
    failure: Failure<SystemdTransientUnitTransport>,
    release: ReleaseOutcome,
) -> SystemdFailure {
    ExecuteFailure {
        error: failure.error,
        unit: failure.unit,
        cgroup: failure.cgroup,
        evidence: Some(ResourceEvidence::new(failure.evidence, release)),
        started: failure.started,
        network_removal: failure.network_removal,
    }
}

async fn terminal_network<C: NetworkEndpointConnector + Send + 'static>(
    bound: Bound<C>,
    store: std::sync::Arc<pos_reference::sandbox_provider_protocol::NetworkCaptureStore>,
    end: Instant,
    control: TerminalNetworkControl,
    failure: tokio::sync::watch::Sender<bool>,
) -> Result<TerminalNetworkResult, crate::ServeError> {
    let (result, protocol_failure) = match bound {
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
    };
    let failed = result.is_err();
    failure.send_replace(failed);
    let evidence = result?;
    let main_process_kill = if protocol_failure {
        let kill_by = end.min(Instant::now() + control.call);
        tokio::select! {
            biased;
            () = control.cancel.clone().requested() => MainProcessKill::NotRequested,
            result = by(kill_by, control.manager.kill_main(control.unit.clone())) => {
                if matches!(result, Ok(Ok(()))) {
                    MainProcessKill::Acknowledged
                } else {
                    MainProcessKill::Unacknowledged
                }
            }
        }
    } else {
        MainProcessKill::NotRequested
    };
    Ok(TerminalNetworkResult {
        evidence,
        main_process_kill,
    })
}

impl TerminalOwner<'_> {
    pub(super) async fn capture(self) -> TerminalCaptureDecision {
        let mut schedule = None;
        let mut running = self.running;
        let helper = self.await_sole_helper(&mut schedule, &mut running).await;
        let deadlines = *schedule.get_or_insert_with(|| self.anchor());
        let capture = match helper {
            Ok(helper) => {
                let cutoff = deadlines.capture_cutoff(Instant::now());
                let capture = match cutoff {
                    Some(cutoff) => self
                        .capture_exclusively(helper, cutoff)
                        .await
                        .map(|capture| (capture, cutoff)),
                    None => Err(TerminalCaptureError::Deadline),
                };
                capture
            }
            Err(fault) => Err(fault),
        };
        TerminalCaptureDecision {
            deadlines,
            capture,
            running,
        }
    }

    fn anchor(&self) -> TerminalDeadlines {
        TerminalDeadlines::bounded(
            Instant::now(),
            self.cleanup_budget,
            self.enforcement + Duration::from_nanos(WATCHDOG_GRACE_NS),
        )
    }

    async fn await_sole_helper<'a>(
        &'a self,
        schedule: &mut Option<TerminalDeadlines>,
        running: &mut Option<RunningTimeoutWitness>,
    ) -> Result<VerifiedTerminalHelper<'a>, TerminalCaptureError> {
        let mut stop_requested = false;
        let mut pending_stop = None;
        let mut pending_refresh: Option<Pending<'_, Refresh>> = None;
        let start = self
            .running
            .and_then(|witness| instant_at_monotonic(witness.started_at.get()))
            .unwrap_or_else(Instant::now)
            + WITNESS_REFRESH;
        let mut refresh = tokio::time::interval_at(start.into(), WITNESS_REFRESH);
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let cutoff = match *schedule {
                Some(deadlines) => deadlines
                    .helper_cutoff()
                    .ok_or(TerminalCaptureError::Deadline)?,
                None => self.enforcement,
            };
            let try_helper = self.find_sole_helper(cutoff);
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(cutoff.into()) => {
                    if schedule.is_some() {
                        return Err(TerminalCaptureError::Deadline);
                    }
                    *schedule = Some(self.anchor());
                }
                () = proxy_failed(self.proxy_failed.clone()) => return Err(TerminalCaptureError::ProxyFailed),
                () = self.cancel.clone().requested(), if !stop_requested => {
                    stop_requested = true;
                    pending_stop = self.request_payload_stop(schedule)?;
                }
                () = poll_pending(&mut pending_stop) => pending_stop = None,
                _ = refresh.tick(), if !stop_requested && pending_refresh.is_none() => {
                    pending_refresh = Some(Box::pin(self.refresh_running(cutoff)));
                }
                refreshed = poll_pending(&mut pending_refresh) => {
                    pending_refresh = None;
                    let witness = refreshed?;
                    if let Some(witness) = witness {
                        *running = Some(witness);
                    }
                }
                helper = try_helper => {
                    let helper = helper?;
                    if let Some(helper) = helper {
                        return Ok(helper);
                    }
                }
            }
        }
    }

    async fn refresh_running(&self, cutoff: Instant) -> Refresh {
        let Some(invocation) = self.cgroup.invocation_id() else {
            return Err(TerminalCaptureError::ReleasedInvocation);
        };
        let refresh_by = cutoff.min(Instant::now() + WITNESS_CALL);
        let read = by(
            refresh_by,
            self.manager
                .read_running_timeout_witness(self.started, invocation),
        )
        .await;
        match read {
            Ok(Ok(witness)) => Ok(witness),
            Ok(Err(error @ SystemdUnitResultError::InvocationMismatch)) => Err(error.into()),
            _ => Ok(None),
        }
    }

    async fn find_sole_helper(
        &self,
        cutoff: Instant,
    ) -> Result<Option<VerifiedTerminalHelper<'_>>, TerminalCaptureError> {
        let helper = self
            .manager
            .terminal_helper(
                self.started,
                self.cgroup,
                self.attempt,
                self.release,
                cutoff,
            )
            .await?;
        if helper.is_none() {
            tokio::time::sleep(WITNESS_POLL).await;
        }
        Ok(helper)
    }

    fn request_payload_stop<'a>(
        &'a self,
        schedule: &mut Option<TerminalDeadlines>,
    ) -> Result<Option<Pending<'a, ()>>, TerminalCaptureError> {
        let release = self
            .release
            .released_observation()
            .ok_or(TerminalCaptureError::ReleasedInvocation)?;
        if release.main_has_exited()? {
            return Ok(None);
        }
        let schedule = *schedule.get_or_insert_with(|| self.anchor());
        let cutoff = schedule
            .helper_cutoff()
            .ok_or(TerminalCaptureError::Deadline)?;
        Ok(Some(Box::pin(async move {
            let _request = by(cutoff, self.manager.stop(self.attempt.unit_name().clone())).await;
        })))
    }

    async fn capture_exclusively(
        &self,
        helper: VerifiedTerminalHelper<'_>,
        cutoff: Instant,
    ) -> Result<RetiredTerminalSnapshot, TerminalCaptureError> {
        helper.capture(cutoff).await?.retire(cutoff).await
    }
}

async fn poll_pending<T>(operation: &mut Option<Pending<'_, T>>) -> T {
    match operation {
        Some(future) => future.await,
        None => std::future::pending().await,
    }
}

async fn proxy_failed(mut report: tokio::sync::watch::Receiver<bool>) {
    if report.wait_for(|failed| *failed).await.is_err() {
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
