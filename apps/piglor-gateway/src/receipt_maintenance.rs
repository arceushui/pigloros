//! The receipt-maintenance supervisor of `serve`.
//!
//! A human action admission receipt expires seven days after its commit and
//! must be physically deleted within one hour after that. `serve` installs
//! the supervisor before it builds its router, which holds action admission
//! unready, and spawns its one worker once the listener is bound. The worker
//! runs a catch-up pass at once and then one pass every 30 minutes, skipping
//! missed ticks. A pass deletes 4,096 receipts per batch until fewer remain;
//! it releases action admission only when it finished inside its budgets and
//! latches it again when a later pass fails or overruns.
//!
//! The budgets of one pass are the 30 minutes left after the interval:
//! five minutes of scheduler jitter, five minutes for each batch to get the
//! store, ten minutes of batches and ten minutes of retry backoff. Reads and
//! every other route stay available while admission is held.

use std::{future::Future, num::NonZeroUsize, time::Duration};

use pos_core::PurgeOutcome;
use tokio::{
    task::JoinHandle,
    time::{interval, sleep, timeout, Instant, MissedTickBehavior},
};

use crate::{
    executor::{StoreExecutor, StoreExecutorError},
    simulated_action::ActionAdmissionReadinessV1,
    telemetry::{TaskV1, TelemetryV1},
    Gateway,
};

/// The time between two scheduled passes.
pub const RECEIPT_PURGE_INTERVAL: Duration = Duration::from_mins(30);
/// The receipts one batch deletes.
const BATCH_ROWS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(4_095);
/// The first wait after a failed batch; each failure doubles it.
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
/// The failures after which the wait stops doubling: the longest wait is
/// 256 seconds.
const BACKOFF_DOUBLINGS: u32 = 8;
/// The purge calls one batch may make before the pass gives up on it.
const MAX_BATCH_ATTEMPTS: u32 = 16;

/// The time limits of one pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PassBudgetsV1 {
    /// How late after its scheduled time a pass may start.
    pub(crate) jitter: Duration,
    /// How long one batch may take to get the store and finish.
    pub(crate) lock_wait: Duration,
    /// How long the batches of one pass may take, retries left out.
    pub(crate) drain: Duration,
    /// How long failed batches and the waits after them may take in one pass.
    pub(crate) retry: Duration,
}

impl PassBudgetsV1 {
    /// The budgets that keep a receipt's deletion inside its hour: with the
    /// 30-minute interval they sum to 60 minutes.
    pub(crate) const RELEASE: Self = Self {
        jitter: Duration::from_mins(5),
        lock_wait: Duration::from_mins(5),
        drain: Duration::from_mins(10),
        retry: Duration::from_mins(10),
    };
}

/// The bounded class of a pass that did not finish well.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PassFailureV1 {
    /// The pass started later than its jitter budget.
    Jitter,
    /// A batch took longer than the lock-wait budget.
    LockWait,
    /// The batches took longer than the drain budget.
    Drain,
    /// The failed batches used the retry budget up.
    Retry,
}

impl PassFailureV1 {
    /// The label of the class in a status line.
    const fn label(self) -> &'static str {
        match self {
            Self::Jitter => "jitter",
            Self::LockWait => "lock-wait",
            Self::Drain => "drain",
            Self::Retry => "retry",
        }
    }
}

/// What one pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PassReportV1 {
    /// The batches that succeeded.
    pub(crate) batches: u32,
    /// The receipts those batches deleted.
    pub(crate) removed: usize,
    /// Whether the last successful batch left more behind.
    pub(crate) more_may_remain: bool,
    /// The purge calls the pass made, failed ones included.
    pub(crate) attempts: u32,
    /// Why the pass failed, if it did.
    pub(crate) failure: Option<PassFailureV1>,
}

/// The port a pass deletes through.
pub(crate) trait ReceiptPurgeV1: Send + Sync {
    /// Delete at most `limit` expired receipts.
    ///
    /// # Errors
    /// The store failure that kept the batch from running.
    fn purge(
        &self,
        limit: NonZeroUsize,
    ) -> impl Future<Output = Result<PurgeOutcome, StoreExecutorError>> + Send;
}

impl ReceiptPurgeV1 for StoreExecutor {
    async fn purge(&self, limit: NonZeroUsize) -> Result<PurgeOutcome, StoreExecutorError> {
        self.purge_expired_action_receipts(limit).await
    }
}

/// One pass over its port.
struct PassV1<'port, P> {
    port: &'port P,
    budgets: PassBudgetsV1,
    report: PassReportV1,
    /// The failed batches so far.
    failures: u32,
    /// The time spent in failed batches and waiting after them.
    retry_spent: Duration,
}

impl<P: ReceiptPurgeV1> PassV1<'_, P> {
    /// One purge call: its outcome, `None` after a failure that waited for a
    /// retry, or the failure that ends the pass.
    async fn attempt(&mut self) -> Result<Option<PurgeOutcome>, PassFailureV1> {
        self.report.attempts += 1;
        let began = Instant::now();
        match timeout(self.budgets.lock_wait, self.port.purge(BATCH_ROWS)).await {
            Err(_) => Err(PassFailureV1::LockWait),
            Ok(Ok(outcome)) => Ok(Some(outcome)),
            Ok(Err(error)) => self.back_off(began, &error).await.map(|()| None),
        }
    }

    /// Wait before the next attempt, unless `error` is terminal or the
    /// failed call that began at `began` and that wait would use more than
    /// the retry budget.
    async fn back_off(
        &mut self,
        began: Instant,
        error: &StoreExecutorError,
    ) -> Result<(), PassFailureV1> {
        self.retry_spent += began.elapsed();
        let doublings = self.failures.min(BACKOFF_DOUBLINGS);
        let wait = INITIAL_BACKOFF.saturating_mul(1 << doublings);
        self.failures += 1;
        let terminal = matches!(
            error,
            StoreExecutorError::Closed | StoreExecutorError::Unhealthy
        );
        if terminal || self.retry_spent.saturating_add(wait) > self.budgets.retry {
            return Err(PassFailureV1::Retry);
        }
        let slept = Instant::now();
        sleep(wait).await;
        self.retry_spent += slept.elapsed();
        Ok(())
    }

    /// One batch, retried until it succeeds or a budget or the attempt bound
    /// ends the pass.
    async fn batch(&mut self) -> Result<PurgeOutcome, PassFailureV1> {
        for _ in 0..MAX_BATCH_ATTEMPTS {
            let attempted = self.attempt().await;
            if let Some(outcome) = attempted? {
                return Ok(outcome);
            }
        }
        Err(PassFailureV1::Retry)
    }

    /// Whether the batches since `started` stayed inside the drain budget.
    fn check_drain(&self, started: Instant) -> Result<(), PassFailureV1> {
        let drained = started.elapsed().saturating_sub(self.retry_spent);
        if drained > self.budgets.drain {
            Err(PassFailureV1::Drain)
        } else {
            Ok(())
        }
    }

    /// Batches until one leaves nothing behind.
    async fn drain(&mut self) -> Result<(), PassFailureV1> {
        let started = Instant::now();
        loop {
            let outcome = self.batch().await?;
            self.report.batches += 1;
            self.report.removed += outcome.removed;
            self.report.more_may_remain = outcome.more_may_remain;
            self.check_drain(started)?;
            if !outcome.more_may_remain {
                return Ok(());
            }
        }
    }
}

/// One pass scheduled for `scheduled_at`: batches until no overdue receipt
/// remains, inside the `budgets`.
pub(crate) async fn run_pass<P: ReceiptPurgeV1>(
    port: &P,
    scheduled_at: Instant,
    budgets: PassBudgetsV1,
) -> PassReportV1 {
    let late = scheduled_at.elapsed() > budgets.jitter;
    let mut pass = PassV1 {
        port,
        budgets,
        report: PassReportV1::default(),
        failures: 0,
        retry_spent: Duration::ZERO,
    };
    let ended = pass.drain().await.err();
    PassReportV1 {
        failure: late.then_some(PassFailureV1::Jitter).or(ended),
        ..pass.report
    }
}

/// The worker's place in its life, as a status line names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorkerStateV1 {
    /// The startup pass has not succeeded yet.
    StartupCatchUp,
    /// The last pass succeeded.
    Ready,
    /// The last pass failed and the next one is due.
    Retrying,
}

impl WorkerStateV1 {
    /// The label of the state in a status line.
    const fn state_label(self) -> &'static str {
        match self {
            Self::StartupCatchUp => "startup_catch_up",
            Self::Ready => "ready",
            Self::Retrying => "retrying",
        }
    }
}

/// What the supervisor knows between two passes.
#[derive(Clone, Copy, Debug)]
struct SupervisorStatusV1 {
    state: WorkerStateV1,
    /// Whether the worker has not completed a pass yet.
    startup: bool,
    last_success: Option<Instant>,
}

impl SupervisorStatusV1 {
    const fn new() -> Self {
        Self {
            state: WorkerStateV1::StartupCatchUp,
            startup: true,
            last_success: None,
        }
    }

    /// The label of the phase the next pass runs in.
    const fn phase(&self) -> &'static str {
        if self.startup {
            "startup"
        } else {
            "periodic"
        }
    }

    /// The status after `report`, finished at `now`.
    const fn after(self, report: &PassReportV1, now: Instant) -> Self {
        let ready = report.failure.is_none();
        Self {
            state: self.next_state(ready),
            startup: self.startup && !ready,
            last_success: if ready { Some(now) } else { self.last_success },
        }
    }

    /// The state after a pass that was `ready` or not: a worker that has
    /// not yet succeeded is still catching up.
    const fn next_state(&self, ready: bool) -> WorkerStateV1 {
        if ready {
            WorkerStateV1::Ready
        } else if self.startup {
            WorkerStateV1::StartupCatchUp
        } else {
            WorkerStateV1::Retrying
        }
    }

    /// The seconds since the last successful pass, or `never`.
    fn age_label(&self, now: Instant) -> String {
        self.last_success.map_or_else(
            || "never".to_owned(),
            |at| now.saturating_duration_since(at).as_secs().to_string(),
        )
    }

    /// The one-line status of a pass of `phase` that ended in this status.
    /// It names only the enumerated low-cardinality fields: no key,
    /// Principal or Timeline.
    fn line(&self, report: &PassReportV1, phase: &str, now: Instant) -> String {
        let age = self.age_label(now);
        let readiness = if report.failure.is_none() {
            "ready"
        } else {
            "unready"
        };
        let error = report.failure.map_or("none", PassFailureV1::label);
        format!(
            "piglor-gateway receipt maintenance: state={} phase={phase} error={error} \
             attempts={} batches={} removed={} more_may_remain={} \
             last_success_age_secs={age} readiness={readiness}",
            self.state.state_label(),
            report.attempts,
            report.batches,
            report.removed,
            report.more_may_remain,
        )
    }
}

/// The status line of one pass, as the numbers and states it is written from.
#[derive(Clone, Copy)]
pub(crate) struct PassLineV1 {
    /// The status the pass started in.
    before: SupervisorStatusV1,
    report: PassReportV1,
    /// When the pass ended.
    now: Instant,
}

impl PassLineV1 {
    /// The line without its newline.
    pub(crate) fn text(&self) -> String {
        let after = self.before.after(&self.report, self.now);
        after.line(&self.report, self.before.phase(), self.now)
    }

    /// Whether the pass failed.
    pub(crate) const fn failed(&self) -> bool {
        self.report.failure.is_some()
    }

    /// The receipts the pass deleted.
    pub(crate) const fn removed(&self) -> u64 {
        self.report.removed as u64
    }
}

/// The supervisor loop: one pass per tick over the port `source` hands out,
/// ending when it hands out none. Each pass logs its status line.
pub(crate) async fn supervise<P: ReceiptPurgeV1>(
    mut source: impl FnMut() -> Option<P> + Send,
    readiness: ActionAdmissionReadinessV1,
    (every, budgets): (Duration, PassBudgetsV1),
    telemetry: TelemetryV1,
) {
    let mut ticks = interval(every);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut status = SupervisorStatusV1::new();
    loop {
        let scheduled_at = ticks.tick().await;
        let Some(port) = source() else {
            readiness.set_ready(false);
            break;
        };
        let report = run_pass(&port, scheduled_at, budgets).await;
        readiness.set_ready(report.failure.is_none());
        let line = PassLineV1 {
            before: status,
            report,
            now: Instant::now(),
        };
        status = status.after(&report, line.now);
        telemetry.receipt_pass(line);
    }
}

/// The proof that a Gateway's action admission is held unready.
///
/// It is the one way to spawn that Gateway's receipt maintenance, and it names
/// the Gateway and its clones. Dropping it unspawned leaves admission held
/// and the Gateway unclaimed, so a later hold can still spawn.
#[must_use]
pub struct ReceiptMaintenanceHeldV1 {
    family: u64,
}

/// Hold `gateway`'s action admission unready until the supervisor's first
/// pass succeeds. The supervisor does not run yet. A Gateway whose worker is
/// already claimed keeps its admission as it is.
pub fn hold_action_admission(gateway: &Gateway) -> ReceiptMaintenanceHeldV1 {
    gateway.action_readiness.hold();
    ReceiptMaintenanceHeldV1 {
        family: gateway.action_readiness.family(),
    }
}

/// Spawn the one worker of `gateway` once its admission is held; it ends with
/// the Gateway's executor or when [`ReceiptMaintenanceTaskV1::stop`] aborts it.
///
/// A token of another Gateway, or a second spawn for a Gateway that already
/// has its worker, runs no worker and changes no Gateway's admission.
#[must_use]
pub fn spawn_receipt_maintenance(
    gateway: &Gateway,
    ReceiptMaintenanceHeldV1 { family }: ReceiptMaintenanceHeldV1,
) -> ReceiptMaintenanceTaskV1 {
    let readiness = &gateway.action_readiness;
    let admitted = family == readiness.family() && readiness.claim();
    let executor = gateway.store.downgrade();
    let source = move || executor.upgrade().filter(StoreExecutor::is_ready);
    let supervisor = supervise(
        source,
        readiness.clone(),
        (RECEIPT_PURGE_INTERVAL, PassBudgetsV1::RELEASE),
        gateway.telemetry.clone(),
    );
    ReceiptMaintenanceTaskV1 {
        task: admitted.then(|| tokio::spawn(supervisor)),
        telemetry: gateway.telemetry.clone(),
    }
}

/// The running worker of the receipt maintenance, if one was admitted.
pub struct ReceiptMaintenanceTaskV1 {
    task: Option<JoinHandle<()>>,
    telemetry: TelemetryV1,
}

impl Drop for ReceiptMaintenanceTaskV1 {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl ReceiptMaintenanceTaskV1 {
    /// Stop the worker before the executor drains, and log whether it had
    /// panicked.
    pub async fn stop(self) {
        self.stop_and_log().await;
    }

    async fn stop_and_log(mut self) {
        let Some(task) = self.task.take() else {
            return;
        };
        task.abort();
        let ended = task.await;
        self.telemetry
            .task_ended(TaskV1::ReceiptMaintenance, &ended);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
