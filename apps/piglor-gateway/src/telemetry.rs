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
pub mod tests;

use std::{
    sync::{
        atomic::{AtomicU8, Ordering},
        mpsc::SyncSender,
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};

use rand::RngExt;
use ulid::Ulid;

use self::{
    metrics::{add, MetricsV1},
    sinks::{EntryV1, LineV1},
};
pub use sinks::{install_panic_hook, start_sinks, SinksV1};

/// A background task that reports its state.
#[derive(Clone, Copy)]
pub(crate) enum TaskV1 {
    MetricsFile,
}

impl TaskV1 {
    /// The number of tasks.
    const COUNT: usize = 1;

    /// The task as a line names it.
    const fn name(self) -> &'static str {
        match self {
            Self::MetricsFile => "metrics-file",
        }
    }
}

/// The state of a background task.
#[derive(Clone, Copy)]
pub(crate) enum TaskStateV1 {
    /// The state every task starts in, which no line reports as a change.
    Ok,
    Failed,
}

impl TaskStateV1 {
    /// The state as a line names it.
    const fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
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
    /// Log the state of `task` when it changes.
    pub(crate) fn task(&self, task: TaskV1, state: TaskStateV1, count: u64) {
        let before = self.0.tasks[task as usize].swap(state as u8, Ordering::Relaxed);
        if before != state as u8 {
            self.send(LineV1::Task { task, state, count });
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
