//! Content-free log lines and metrics of the serving process.
//!
//! A line or a metric is built from closed enums, whole numbers and the keyed
//! digest of a resource identifier: nothing here takes text, so no request
//! content can reach either sink. A request only adds to counters and tries to
//! put a line in a bounded queue; two threads of their own do the writing.

pub mod layer;
mod metrics;
mod sinks;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod canary_tests;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;

use std::{
    future::Future,
    sync::{
        atomic::{AtomicU8, Ordering},
        mpsc::{SyncSender, TrySendError},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use pos_core::WallTime;
use rand::RngExt;
use tokio::task::JoinError;
use ulid::Ulid;

use self::{
    metrics::{add, add_some, time_bucket, MetricsV1},
    sinks::{EntryV1, LineV1},
};
#[cfg(target_os = "linux")]
use crate::executor::counterfactual::records::MemberStateV1;
use crate::receipt_maintenance::{PassPhaseV1, PassReportV1, WorkerStateV1};

pub use sinks::{install_panic_hook, start_sinks, SinksV1};

/// A background task that reports its state.
#[derive(Clone, Copy)]
pub(crate) enum TaskV1 {
    ReceiptMaintenance,
    ErasureDriver,
    CounterfactualWorker,
    MetricsFile,
    Shutdown,
}

impl TaskV1 {
    /// The number of tasks.
    const COUNT: usize = 5;

    /// The task as a line names it.
    const fn name(self) -> &'static str {
        match self {
            Self::ReceiptMaintenance => "receipt-maintenance",
            Self::ErasureDriver => "erasure-driver",
            Self::CounterfactualWorker => "counterfactual-worker",
            Self::MetricsFile => "metrics-file",
            Self::Shutdown => "shutdown",
        }
    }
}

/// The state of a background task.
#[derive(Clone, Copy)]
pub(crate) enum TaskStateV1 {
    /// The state every task starts in, which no line reports as a change.
    Ok,
    Deferred,
    Failed,
    Stopped,
    Panicked,
}

impl TaskStateV1 {
    /// The state as a line names it.
    const fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Deferred => "deferred",
            Self::Failed => "failed",
            Self::Stopped => "stopped",
            Self::Panicked => "panicked",
        }
    }
}

/// The counters and the line queue of one Gateway and its clones.
#[derive(Clone, Default)]
pub(crate) struct TelemetryV1(Arc<InnerV1>);

struct InnerV1 {
    metrics: MetricsV1,
    /// Unset until the sinks start; until then lines go nowhere.
    queue: OnceLock<SyncSender<EntryV1>>,
    /// The key of the resource digests, drawn per start and never written.
    key: [u8; 32],
    /// The time since an instant.
    elapsed: fn(Instant) -> Duration,
    /// The last state of each task.
    tasks: [AtomicU8; TaskV1::COUNT],
}

impl Default for InnerV1 {
    fn default() -> Self {
        let mut key = [0; 32];
        rand::rng().fill(&mut key);
        Self {
            metrics: MetricsV1::default(),
            queue: OnceLock::new(),
            key,
            elapsed: |since| since.elapsed(),
            tasks: Default::default(),
        }
    }
}

impl TelemetryV1 {
    /// Time `write`, the one committing write of a request.
    ///
    /// The write is boxed, so no future of a caller grows with its size.
    pub(crate) fn commit<F: Future>(&self, write: F) -> impl Future<Output = F::Output> + use<F> {
        let (inner, write) = (Arc::clone(&self.0), Box::pin(write));
        async move {
            let started = Instant::now();
            let output = write.await;
            let elapsed = (inner.elapsed)(started);
            add(&inner.metrics.commit[time_bucket(elapsed)]);
            output
        }
    }

    /// Count a projection read `events` behind its Timeline head.
    pub(crate) fn projection_lag(&self, events: u64) {
        self.0.metrics.projection_lag(events);
    }

    /// Count a Fork claim that ended in `state`, if its marker was
    /// `appended`.
    #[cfg(target_os = "linux")]
    pub(crate) fn fork_claim(&self, state: MemberStateV1, appended: bool) {
        let counter = &self.0.metrics.fork_claims[state as usize];
        add_some(counter, u64::from(appended));
    }

    /// Count a member result of `state` if it was `appended`.
    #[cfg(target_os = "linux")]
    pub(crate) fn evaluator_result(&self, state: MemberStateV1, appended: bool) {
        let counter = &self.0.metrics.evaluator_results[state as usize];
        add_some(counter, u64::from(appended));
    }

    /// Log the state of `task` when it changes.
    pub(crate) fn task(&self, task: TaskV1, state: TaskStateV1, count: u64) {
        let before = self.0.tasks[task as usize].swap(state as u8, Ordering::Relaxed);
        if before != state as u8 {
            self.send(LineV1::Task { task, state, count });
        }
    }

    /// Log that `task` ended: stopped, or panicked.
    pub(crate) fn task_ended(&self, task: TaskV1, ended: &Result<(), JoinError>) {
        let panicked = ended.as_ref().is_err_and(JoinError::is_panic);
        let state = if panicked {
            TaskStateV1::Panicked
        } else {
            TaskStateV1::Stopped
        };
        self.task(task, state, 0);
    }

    /// Show the erasures a wake of the driver left `unfinished`, the oldest
    /// of them frozen at `frozen`.
    #[cfg(target_os = "linux")]
    pub(crate) fn erasures(&self, unfinished: usize, frozen: Option<WallTime>, now: WallTime) {
        self.0.metrics.erasures.show(unfinished, frozen, now);
    }

    /// Count one receipt maintenance pass and log a change of its outcome.
    pub(crate) fn receipt_pass(&self, report: &PassReportV1) {
        self.0.metrics.receipt.pass(report);
        let state = if report.failure.is_some() {
            TaskStateV1::Failed
        } else {
            TaskStateV1::Ok
        };
        self.task(TaskV1::ReceiptMaintenance, state, report.removed as u64);
    }

    /// Show the receipt maintenance worker as `state` after a pass of
    /// `phase`.
    pub(crate) fn receipt_status(&self, phase: PassPhaseV1, state: WorkerStateV1) {
        self.0.metrics.receipt.phase(phase);
        self.receipt_state(state);
    }

    /// Show the receipt maintenance worker as `state`.
    pub(crate) fn receipt_state(&self, state: WorkerStateV1) {
        self.0.metrics.receipt.state(state);
    }

    /// Show that the receipt maintenance no longer releases admission.
    pub(crate) fn receipt_unready(&self) {
        self.0.metrics.receipt.ready(false);
    }

    /// Queue the panic line without waiting, and say whether a log writer
    /// holds the queue. A line a full queue cannot take is counted.
    fn queue_panic(&self) -> bool {
        let queued = self
            .0
            .queue
            .get()
            .map(|queue| queue.try_send(EntryV1::Line(LineV1::Panic)));
        match queued {
            None | Some(Err(TrySendError::Disconnected(_))) => false,
            Some(Err(TrySendError::Full(_))) => {
                add(&self.0.metrics.lines_dropped);
                true
            }
            Some(Ok(())) => true,
        }
    }

    /// Queue `line` without waiting; a line the queue cannot take is counted.
    fn send(&self, line: LineV1) {
        let Some(queue) = self.0.queue.get() else {
            return;
        };
        if queue.try_send(EntryV1::Line(line)).is_err() {
            add(&self.0.metrics.lines_dropped);
        }
    }

    /// Queue lines to `queue` from now on; the first queue stays.
    fn attach(&self, queue: SyncSender<EntryV1>) {
        self.0.queue.set(queue).ok();
    }

    /// The keyed digest a line names the resource `id` by.
    fn resource(&self, id: Ulid) -> u64 {
        let digest = blake3::keyed_hash(&self.0.key, &id.to_bytes());
        let mut head = [0; 8];
        head.copy_from_slice(&digest.as_bytes()[..8]);
        u64::from_be_bytes(head)
    }
}
