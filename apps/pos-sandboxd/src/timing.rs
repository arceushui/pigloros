//! Timing lines on standard error for restart reconciliation.
//!
//! Each timed step writes one line, so that a slow or failed one can be
//! diagnosed from the runtime's log.

#[cfg(test)]
use std::cell::RefCell;
use std::error::Error;
use std::future::Future;
use std::io::Write;
use std::time::Duration;

use tokio::time::Instant;

#[cfg(test)]
thread_local! {
    static STEPS: RefCell<Vec<(&'static str, bool)>> = const { RefCell::new(Vec::new()) };
}

/// The steps this thread has timed since the last call: each one's name, and
/// whether it ended well.
#[cfg(test)]
pub(crate) fn take_steps() -> Vec<(&'static str, bool)> {
    STEPS.take()
}

/// `error` and each of its causes, joined with `": "` on a single line.
pub(crate) fn with_causes(error: &impl Error) -> String {
    std::iter::successors(error.source(), |&cause| cause.source())
        .fold(error.to_string(), |all, cause| format!("{all}: {cause}"))
        .replace(['\n', '\r'], " ")
}

/// Run `work`, and report how long it took and how it ended.
pub(crate) fn timed<T, E: Error>(
    what: &'static str,
    work: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let started = Instant::now();
    let outcome = work();
    emit(what, started.elapsed(), &outcome);
    outcome
}

/// [`timed`] for a future. A future dropped before it ends reports nothing.
pub(crate) async fn timed_async<T, E: Error>(
    what: &'static str,
    work: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    let started = Instant::now();
    let outcome = work.await;
    emit(what, started.elapsed(), &outcome);
    outcome
}

/// Report one step on standard error. Tests also record it, since what is
/// written there cannot be read back.
fn emit<T, E: Error>(what: &'static str, elapsed: Duration, outcome: &Result<T, E>) {
    #[cfg(test)]
    STEPS.with_borrow_mut(|steps| steps.push((what, outcome.is_ok())));
    report(&mut std::io::stderr(), what, elapsed, outcome);
}

/// Write the timing line of one step to `sink`. It is always a single line:
/// the journal would otherwise hold the rest of an error as entries of their
/// own, which do not say that they are timing diagnostics.
fn report<T, E: Error>(
    sink: &mut impl Write,
    what: &str,
    elapsed: Duration,
    outcome: &Result<T, E>,
) {
    let ended = outcome
        .as_ref()
        .map_or_else(with_causes, |_| "ok".to_owned());
    let millis = elapsed.as_millis();
    writeln!(
        sink,
        "pos-sandboxd: timing: {what} took {millis} ms: {ended}"
    )
    .ok();
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
