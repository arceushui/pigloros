//! The execute owner chooses terminal capture or hard escalation once.

use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use super::{
    release_unit, with_removal, AttemptEnding, AttemptExecution, Bound, CancelSignal, ExecuteError,
    ExecuteFailure, ExecuteJob, Failure, LaunchBarrier, NetworkEvidence, PrepareUnit, ReleasedUnit,
    SubmissionGuard, UnitHost as _, UnitState,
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
    SystemdVerifiedStart, TerminalResources,
};
use pos_reference::sandbox_provider_protocol::{
    AttemptEvidenceProfile, LocalNetworkTermination, NetworkEndpointConnector, RuntimeTimeoutProof,
    ServiceFacts, WATCHDOG_GRACE_NS,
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
    pub(super) cleanup_budget: CleanupBudget,
    pub(super) enforcement: Instant,
    pub(super) call: Duration,
    pub(super) running: Option<RunningTimeoutWitness>,
}

pub(super) struct TerminalCaptureDecision {
    pub(super) deadlines: TerminalDeadlines,
    pub(super) capture: Result<(RetiredTerminalSnapshot, Instant), TerminalCaptureError>,
    pub(super) running: Option<RunningTimeoutWitness>,
    pub(super) watchdog_kill: Option<bool>,
}

struct TerminalRunWitness {
    invocation_id: Option<[u8; 16]>,
    running_timeout: Option<RunningTimeoutWitness>,
}

type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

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
    watchdog_kill: Option<bool>,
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
    ProtocolFailure { acknowledged: bool },
}

impl MainProcessKill {
    const fn ending(self, cancelled: bool, watchdog_kill: Option<bool>) -> AttemptEnding {
        if cancelled {
            return AttemptEnding::Cancelled {
                watchdog: watchdog_kill,
            };
        }
        match self {
            Self::NotRequested => match watchdog_kill {
                Some(true) => AttemptEnding::WatchdogKilled,
                Some(false) => AttemptEnding::WatchdogKillFailed,
                None => AttemptEnding::CgroupEmpty,
            },
            Self::ProtocolFailure { acknowledged: true } => AttemptEnding::ProtocolFailureKilled,
            Self::ProtocolFailure {
                acknowledged: false,
            } => AttemptEnding::ProtocolFailureKillFailed,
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
            mut cgroup,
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
            cgroup: &mut cgroup,
            attempt: active.admitted(),
            release: &release,
            cancel: cancel.clone(),
            proxy_failed,
            cleanup_budget,
            enforcement: bounds.deadline,
            call: bounds.call,
            running: evidence.runtime_timeout(),
        };
        let decision = owner.capture().await;
        let (deadlines, outcome, unit_state) = self
            .finish_terminal_capture(&started, &mut cgroup, &mut workers, decision, bounds.call)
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
                    ending: settled
                        .main_process_kill
                        .ending(cancel.is_requested(), settled.watchdog_kill),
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
        cgroup: &mut BoundAttemptCgroup,
        workers: &mut TerminalWorkers,
        decision: TerminalCaptureDecision,
        call: Duration,
    ) -> (TerminalDeadlines, TerminalHoldOutcome, UnitState) {
        let TerminalCaptureDecision {
            deadlines,
            capture,
            running,
            watchdog_kill,
        } = decision;
        let mut unit_state = UnitState::KillFailed;
        let outcome = match capture {
            Ok((capture, capture_cutoff)) => {
                let settle_by = deadlines.handoff_cutoff(capture.retired_at, capture_cutoff);
                let empty = prove_empty(cgroup, settle_by).await;
                if let Err(error) = empty {
                    workers.ended.send_replace(Some(false));
                    Err(error)
                } else {
                    let network = match by(settle_by, &mut workers.network).await {
                        Err(error) => Err(error),
                        Ok(Err(error)) => Err(TerminalCaptureError::Observer(error)),
                        Ok(Ok(Err(error))) => Err(error.into()),
                        Ok(Ok(Ok(network))) => Ok(network),
                    };
                    match network {
                        Err(error) => {
                            workers.ended.send_replace(Some(false));
                            Err(error)
                        }
                        Ok(network) => {
                            let failed_protocol_kill = matches!(
                                network.main_process_kill,
                                MainProcessKill::ProtocolFailure {
                                    acknowledged: false,
                                }
                            );
                            let fallback = if failed_protocol_kill {
                                by(
                                    settle_by,
                                    super::finish_unacknowledged_kill(
                                        self,
                                        started.unit_name(),
                                        Some(cgroup),
                                        false,
                                        call,
                                    ),
                                )
                                .await
                            } else {
                                Ok(())
                            };
                            if let Err(error) = fallback {
                                workers.ended.send_replace(Some(false));
                                Err(error)
                            } else {
                                workers.ended.send_replace(Some(
                                    !failed_protocol_kill && watchdog_kill != Some(false),
                                ));
                                self.settle_terminal_hold(
                                    started,
                                    TerminalRunWitness {
                                        invocation_id: cgroup.invocation_id(),
                                        running_timeout: running,
                                    },
                                    capture,
                                    settle_by,
                                    network,
                                    watchdog_kill,
                                    &mut workers.adapter,
                                )
                                .await
                            }
                        }
                    }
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
        network: TerminalNetworkResult,
        watchdog_kill: Option<bool>,
        adapter: &mut tokio::task::JoinHandle<AdapterIo>,
    ) -> TerminalHoldOutcome {
        let unit = witness.invocation_id.map(|id| (started, id));
        let service = self.settled_result(unit, settle_by.into());
        let (adapter, service) = by(settle_by, async { tokio::join!(adapter, service) }).await?;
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
        let adapter = adapter.map_err(TerminalCaptureError::Observer)?;
        Ok(SettledTerminalHold {
            terminal: resources,
            network: network.evidence,
            adapter,
            main_process_kill: network.main_process_kill,
            watchdog_kill,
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
                    MainProcessKill::ProtocolFailure {
                        acknowledged: true,
                    }
                } else {
                    MainProcessKill::ProtocolFailure {
                        acknowledged: false,
                    }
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
    pub(super) async fn capture(mut self) -> TerminalCaptureDecision {
        let mut schedule = None;
        let mut watchdog_kill = None;
        let helper = self
            .await_sole_helper(&mut schedule, &mut watchdog_kill)
            .await;
        let deadlines = *schedule.get_or_insert_with(|| self.anchor());
        let capture = match helper {
            Ok(helper) => {
                let cutoff = deadlines.capture_cutoff(Instant::now());
                let capture = match cutoff {
                    Some(cutoff) => match helper.capture(cutoff).await {
                        Ok(snapshot) => snapshot
                            .retire(cutoff)
                            .await
                            .map(|capture| (capture, cutoff)),
                        Err(error) => Err(error),
                    },
                    None => Err(TerminalCaptureError::Deadline),
                };
                capture
            }
            Err(fault) => Err(fault),
        };
        TerminalCaptureDecision {
            deadlines,
            capture,
            running: self.running,
            watchdog_kill,
        }
    }

    fn anchor(&self) -> TerminalDeadlines {
        TerminalDeadlines::bounded(
            Instant::now(),
            self.cleanup_budget,
            self.enforcement + Duration::from_nanos(WATCHDOG_GRACE_NS),
        )
    }

    async fn await_sole_helper(
        &mut self,
        schedule: &mut Option<TerminalDeadlines>,
        watchdog_kill: &mut Option<bool>,
    ) -> Result<VerifiedTerminalHelper, TerminalCaptureError> {
        enum Event {
            Deadline,
            ProxyFailed,
            Cancel,
            StopFinished,
            Helper(Box<Result<Option<VerifiedTerminalHelper>, TerminalCaptureError>>),
        }

        let mut stop_requested = false;
        let mut pending_stop = None;
        let mut watchdog_enforced = false;
        loop {
            let helper_cutoff = schedule.and_then(TerminalDeadlines::helper_cutoff);
            let cutoff = match (watchdog_enforced, helper_cutoff) {
                (false, Some(helper)) => self.enforcement.min(helper),
                (false, None) if schedule.is_none() => self.enforcement,
                (_, None) => return Err(TerminalCaptureError::Deadline),
                (true, Some(helper)) => helper,
            };
            let event = tokio::select! {
                biased;
                () = tokio::time::sleep_until(cutoff.into()) => Event::Deadline,
                () = proxy_failed(self.proxy_failed.clone()) => Event::ProxyFailed,
                () = self.cancel.clone().requested(), if !stop_requested => Event::Cancel,
                () = poll_pending(&mut pending_stop) => Event::StopFinished,
                helper = self.find_sole_helper(cutoff) => Event::Helper(Box::new(helper)),
            };
            match event {
                Event::Deadline => {
                    if watchdog_enforced || cutoff != self.enforcement {
                        return Err(TerminalCaptureError::Deadline);
                    }
                    self.enforce_watchdog(schedule, watchdog_kill).await?;
                    watchdog_enforced = true;
                }
                Event::ProxyFailed => return Err(TerminalCaptureError::ProxyFailed),
                Event::Cancel => {
                    stop_requested = true;
                    pending_stop = self.request_payload_stop(schedule)?;
                }
                Event::StopFinished => pending_stop = None,
                Event::Helper(helper) => match *helper {
                    Err(TerminalCaptureError::Deadline)
                        if !watchdog_enforced && cutoff == self.enforcement =>
                    {
                        self.enforce_watchdog(schedule, watchdog_kill).await?;
                        watchdog_enforced = true;
                    }
                    Err(fault) => return Err(fault),
                    Ok(Some(helper)) => return Ok(helper),
                    Ok(None) => {}
                },
            }
        }
    }

    async fn enforce_watchdog(
        &mut self,
        schedule: &mut Option<TerminalDeadlines>,
        watchdog_kill: &mut Option<bool>,
    ) -> Result<(), TerminalCaptureError> {
        schedule.get_or_insert_with(|| self.anchor());
        let release = self
            .release
            .released_observation()
            .ok_or(TerminalCaptureError::ReleasedInvocation)?;
        if release.main_has_exited()? {
            return Ok(());
        }
        let killed = super::sigkill_main(self.manager, self.attempt.unit_name(), self.call).await;
        *watchdog_kill = Some(killed);
        super::finish_unacknowledged_kill(
            self.manager,
            self.attempt.unit_name(),
            Some(self.cgroup),
            killed,
            self.call,
        )
        .await;
        Ok(())
    }

    async fn find_sole_helper(
        &self,
        cutoff: Instant,
    ) -> Result<Option<VerifiedTerminalHelper>, TerminalCaptureError> {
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

    fn request_payload_stop(
        &self,
        schedule: &mut Option<TerminalDeadlines>,
    ) -> Result<Option<Pending<'static, ()>>, TerminalCaptureError> {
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
        let manager = self.manager.clone();
        let unit = self.attempt.unit_name().clone();
        Ok(Some(Box::pin(async move {
            let _request = by(cutoff, manager.stop(unit)).await;
        })))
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
