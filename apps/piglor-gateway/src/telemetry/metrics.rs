//! The counters and histograms, and their Prometheus text.

use std::{
    fmt::Write as _,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, PoisonError,
    },
    time::{Duration, Instant},
};

use crate::receipt_maintenance::{PassPhaseV1, PassReportV1, WorkerStateV1};
use pos_core::WallTime;

/// The upper bounds of the time buckets; the last bucket has none.
const TIME_BOUNDS: [Duration; 7] = [
    Duration::from_millis(5),
    Duration::from_millis(10),
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(5),
];
const TIME_LE: [&str; 8] = ["0.005", "0.01", "0.05", "0.1", "0.5", "1", "5", "+Inf"];
/// The upper bounds of the projection lag buckets, in Events.
const LAG_BOUNDS: [u64; 6] = [0, 1, 10, 100, 1_000, 10_000];
const LAG_LE: [&str; 7] = ["0", "1", "10", "100", "1000", "10000", "+Inf"];
/// The member states, in declaration order.
const STATES: [&str; 3] = ["complete", "incomplete", "failed"];
/// The reasons, in the order of [`ReasonV1`].
const REASONS: [&str; 7] = [
    "erasures-closed",
    "erasure-repeat",
    "not-installed",
    "too-late",
    "busy",
    "store-down",
    "temporary",
];

/// The receipt maintenance worker states, in the order of [`WorkerStateV1`].
const WORKER_STATES: [&str; 5] = [
    "startup_catch_up",
    "ready",
    "retrying",
    "stopping",
    "stopped",
];
/// The pass phases, in the order of [`PassPhaseV1`].
const PHASES: [&str; 2] = ["startup", "periodic"];
/// The pass error classes, in the order of its failures.
const FAILURES: [&str; 4] = ["jitter", "lock-wait", "drain", "retry"];

/// Why a request was answered as unavailable.
#[derive(Clone, Copy)]
pub(super) enum ReasonV1 {
    ErasuresClosed,
    ErasureRepeat,
    NotInstalled,
    TooLate,
    Busy,
    StoreDown,
    Temporary,
}

/// The bucket of a time.
pub(super) fn time_bucket(elapsed: Duration) -> usize {
    bucket(&TIME_BOUNDS, &elapsed)
}

/// The index of the first bound `value` does not pass, or one past the last.
fn bucket<T: PartialOrd>(bounds: &[T], value: &T) -> usize {
    bounds
        .iter()
        .position(|bound| value <= bound)
        .unwrap_or(bounds.len())
}

/// Count one more.
pub(super) fn add(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Count `more`.
pub(super) fn add_some(counter: &AtomicU64, more: u64) {
    counter.fetch_add(more, Ordering::Relaxed);
}

/// Set the sample at `shown` to 1 and every other one to 0.
fn show(samples: &[AtomicU64], shown: Option<usize>) {
    for (index, sample) in samples.iter().enumerate() {
        sample.store(u64::from(shown == Some(index)), Ordering::Relaxed);
    }
}

/// The receipt maintenance: where it is, its last pass and what every pass
/// did.
#[derive(Default)]
pub(super) struct ReceiptMetricsV1 {
    state: [AtomicU64; 5],
    phase: [AtomicU64; 2],
    failure: [AtomicU64; 4],
    attempts: AtomicU64,
    batches: AtomicU64,
    removed: AtomicU64,
    more_may_remain: AtomicU64,
    ready: AtomicU64,
    last_success: Mutex<Option<Instant>>,
}

impl ReceiptMetricsV1 {
    /// Show the worker as `state`.
    pub(super) fn state(&self, state: WorkerStateV1) {
        show(&self.state, Some(state as usize));
    }

    /// Show `phase` as the phase of the pass.
    pub(super) fn phase(&self, phase: PassPhaseV1) {
        show(&self.phase, Some(phase as usize));
    }

    /// Show whether the maintenance lets admission proceed.
    pub(super) fn ready(&self, ready: bool) {
        self.ready.store(u64::from(ready), Ordering::Relaxed);
    }

    /// Count what one pass did and show how it ended.
    pub(super) fn pass(&self, report: &PassReportV1) {
        show(
            &self.failure,
            report.failure.map(|failure| failure as usize),
        );
        add_some(&self.attempts, u64::from(report.attempts));
        add_some(&self.batches, u64::from(report.batches));
        add_some(&self.removed, report.removed as u64);
        self.more_may_remain
            .store(u64::from(report.more_may_remain), Ordering::Relaxed);
        self.ready(report.failure.is_none());
        let succeeded = report.failure.is_none().then(Instant::now);
        let mut last = self
            .last_success
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *last = succeeded.or(*last);
    }

    /// Append the series; `elapsed` gives the time since an instant.
    fn render(&self, text: &mut String, elapsed: fn(Instant) -> Duration) {
        labelled(
            text,
            ("gauge", "piglor_receipt_maintenance_state", "state"),
            &WORKER_STATES,
            &self.state,
        );
        labelled(
            text,
            ("gauge", "piglor_receipt_maintenance_phase", "phase"),
            &PHASES,
            &self.phase,
        );
        labelled(
            text,
            ("gauge", "piglor_receipt_maintenance_error", "class"),
            &FAILURES,
            &self.failure,
        );
        for (kind, name, value) in [
            (
                "counter",
                "piglor_receipt_maintenance_attempts_total",
                &self.attempts,
            ),
            (
                "counter",
                "piglor_receipt_maintenance_batches_total",
                &self.batches,
            ),
            (
                "counter",
                "piglor_receipt_maintenance_removed_rows_total",
                &self.removed,
            ),
            (
                "gauge",
                "piglor_receipt_maintenance_more_may_remain",
                &self.more_may_remain,
            ),
            ("gauge", "piglor_receipt_maintenance_ready", &self.ready),
        ] {
            single(text, (kind, name), value.load(Ordering::Relaxed));
        }
        let last = *self
            .last_success
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = last {
            // Whole minutes, so the age does not give the pass's time away.
            let age = elapsed(at).as_secs() / 60 * 60;
            single(
                text,
                (
                    "gauge",
                    "piglor_receipt_maintenance_last_success_age_seconds",
                ),
                age,
            );
        }
    }
}

/// The unfinished erasures and the freeze time of the oldest, as the driver's
/// last complete wake left them; nothing before the first.
#[derive(Default)]
pub(super) struct ErasureMetricsV1(Mutex<Option<(u64, Option<WallTime>)>>);

impl ErasureMetricsV1 {
    /// Keep `unfinished` erasures, the oldest frozen at `frozen`.
    #[cfg(target_os = "linux")]
    pub(super) fn show(&self, unfinished: usize, frozen: Option<WallTime>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some((unfinished as u64, frozen));
    }

    /// Append the series, the age as of `written_at` seconds since the Unix
    /// epoch; without a freeze time there is no age. Before the first wake
    /// that is shown both series are left out: a zero would be a guess.
    fn render(&self, text: &mut String, written_at: u64) {
        let shown = *self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((unfinished, frozen)) = shown else {
            return;
        };
        single(text, ("gauge", "piglor_erasures_unfinished"), unfinished);
        if let Some(frozen) = frozen {
            // Whole minutes, so the age alone dates the freeze no finer than that.
            let age = Duration::from_secs(written_at)
                .saturating_sub(Duration::from_micros(frozen.as_micros()));
            single(
                text,
                ("gauge", "piglor_erasure_oldest_age_seconds"),
                age.as_secs() / 60 * 60,
            );
        }
    }
}

/// Every series; counters and histograms start at zero.
#[derive(Default)]
pub(super) struct MetricsV1 {
    pub(super) admission: [AtomicU64; 8],
    pub(super) commit: [AtomicU64; 8],
    pub(super) append_conflicts: AtomicU64,
    lag: [AtomicU64; 7],
    pub(super) fork_claims: [AtomicU64; 3],
    pub(super) evaluator_results: [AtomicU64; 3],
    pub(super) erasures: ErasureMetricsV1,
    pub(super) unavailable: [AtomicU64; 7],
    pub(super) receipt: ReceiptMetricsV1,
    pub(super) lines_dropped: AtomicU64,
    pub(super) write_failures: AtomicU64,
}

impl MetricsV1 {
    /// Count a projection read `events` behind its head.
    pub(super) fn projection_lag(&self, events: u64) {
        add(&self.lag[bucket(&LAG_BOUNDS, &events)]);
    }

    /// Every series as Prometheus text, written at `written_at` seconds
    /// since the Unix epoch; `elapsed` gives the time since an instant.
    /// Histograms have no sum.
    pub(super) fn render(&self, written_at: u64, elapsed: fn(Instant) -> Duration) -> String {
        let mut text = format!(
            "# TYPE piglor_written_timestamp_seconds gauge\n\
             piglor_written_timestamp_seconds {written_at}\n"
        );
        histogram(
            &mut text,
            "piglor_admission_seconds",
            &self.admission,
            &TIME_LE,
        );
        histogram(&mut text, "piglor_commit_seconds", &self.commit, &TIME_LE);
        single(
            &mut text,
            ("counter", "piglor_append_conflicts_total"),
            self.append_conflicts.load(Ordering::Relaxed),
        );
        histogram(
            &mut text,
            "piglor_projection_lag_events",
            &self.lag,
            &LAG_LE,
        );
        labelled(
            &mut text,
            ("counter", "piglor_fork_claims_total", "state"),
            &STATES,
            &self.fork_claims,
        );
        labelled(
            &mut text,
            ("counter", "piglor_evaluator_results_total", "state"),
            &STATES,
            &self.evaluator_results,
        );
        self.erasures.render(&mut text, written_at);
        labelled(
            &mut text,
            ("counter", "piglor_unavailable_total", "reason"),
            &REASONS,
            &self.unavailable,
        );
        self.receipt.render(&mut text, elapsed);
        single(
            &mut text,
            ("counter", "piglor_log_lines_dropped_total"),
            self.lines_dropped.load(Ordering::Relaxed),
        );
        single(
            &mut text,
            ("counter", "piglor_metrics_write_failures_total"),
            self.write_failures.load(Ordering::Relaxed),
        );
        text
    }
}

/// One sample without labels.
fn single(text: &mut String, (kind, name): (&'static str, &'static str), value: u64) {
    writeln!(text, "# TYPE {name} {kind}\n{name} {value}").ok();
}

/// One sample per value of its label.
fn labelled(
    text: &mut String,
    (kind, name, label): (&'static str, &'static str, &'static str),
    values: &[&'static str],
    counts: &[AtomicU64],
) {
    writeln!(text, "# TYPE {name} {kind}").ok();
    for (value, count) in values.iter().zip(counts) {
        let count = count.load(Ordering::Relaxed);
        writeln!(text, "{name}{{{label}=\"{value}\"}} {count}").ok();
    }
}

/// One histogram: its cumulative buckets and its count.
fn histogram(
    text: &mut String,
    name: &'static str,
    buckets: &[AtomicU64],
    bounds: &[&'static str],
) {
    writeln!(text, "# TYPE {name} histogram").ok();
    let mut total = 0;
    for (count, bound) in buckets.iter().zip(bounds) {
        total += count.load(Ordering::Relaxed);
        writeln!(text, "{name}_bucket{{le=\"{bound}\"}} {total}").ok();
    }
    writeln!(text, "{name}_count {total}").ok();
}
