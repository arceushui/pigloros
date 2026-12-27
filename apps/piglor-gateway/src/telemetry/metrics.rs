//! The counters and histograms, and their Prometheus text.

use std::{
    fmt::Write as _,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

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
const REASONS: [&str; 6] = [
    "erasures-closed",
    "not-installed",
    "too-late",
    "busy",
    "store-down",
    "temporary",
];

/// Why a request was answered as unavailable.
#[derive(Clone, Copy)]
pub(super) enum ReasonV1 {
    ErasuresClosed,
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

/// Every counter; all start at zero.
#[derive(Default)]
pub(super) struct MetricsV1 {
    pub(super) admission: [AtomicU64; 8],
    pub(super) commit: [AtomicU64; 8],
    pub(super) append_conflicts: AtomicU64,
    lag: [AtomicU64; 7],
    pub(super) fork_claims: [AtomicU64; 3],
    pub(super) evaluator_results: [AtomicU64; 3],
    pub(super) unavailable: [AtomicU64; 6],
    pub(super) lines_dropped: AtomicU64,
    pub(super) write_failures: AtomicU64,
}

impl MetricsV1 {
    /// Count a projection read `events` behind its head.
    pub(super) fn projection_lag(&self, events: u64) {
        add(&self.lag[bucket(&LAG_BOUNDS, &events)]);
    }

    /// Every series as Prometheus text, written at `written_at` seconds
    /// since the Unix epoch. Histograms have no sum.
    pub(super) fn render(&self, written_at: u64) -> String {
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
        counter(
            &mut text,
            "piglor_append_conflicts_total",
            &self.append_conflicts,
        );
        histogram(
            &mut text,
            "piglor_projection_lag_events",
            &self.lag,
            &LAG_LE,
        );
        labelled(
            &mut text,
            ("piglor_fork_claims_total", "state"),
            &STATES,
            &self.fork_claims,
        );
        labelled(
            &mut text,
            ("piglor_evaluator_results_total", "state"),
            &STATES,
            &self.evaluator_results,
        );
        labelled(
            &mut text,
            ("piglor_unavailable_total", "reason"),
            &REASONS,
            &self.unavailable,
        );
        counter(
            &mut text,
            "piglor_log_lines_dropped_total",
            &self.lines_dropped,
        );
        counter(
            &mut text,
            "piglor_metrics_write_failures_total",
            &self.write_failures,
        );
        text
    }
}

/// One counter without labels.
fn counter(text: &mut String, name: &'static str, value: &AtomicU64) {
    let value = value.load(Ordering::Relaxed);
    writeln!(text, "# TYPE {name} counter\n{name} {value}").ok();
}

/// One counter per value of its label.
fn labelled(
    text: &mut String,
    (name, label): (&'static str, &'static str),
    values: &[&'static str],
    counts: &[AtomicU64],
) {
    writeln!(text, "# TYPE {name} counter").ok();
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
