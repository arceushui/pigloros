//! One line on standard error per timed step of restart reconciliation, so
//! that a slow or failed one can be diagnosed from the runtime's log.

use std::error::Error;
use std::future::Future;
use std::io::Write;
use std::time::Duration;

use tokio::time::Instant;

/// `error` and each of its causes, joined with `": "`.
pub(crate) fn with_causes(error: &impl Error) -> String {
    std::iter::successors(error.source(), |&cause| cause.source())
        .fold(error.to_string(), |all, cause| format!("{all}: {cause}"))
}

/// Run `work`, and report how long it took and how it ended.
pub(crate) fn timed<T, E: Error>(what: &str, work: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    let started = Instant::now();
    let outcome = work();
    report(&mut std::io::stderr(), what, started.elapsed(), &outcome);
    outcome
}

/// [`timed`] for a future. A future dropped before it ends reports nothing.
pub(crate) async fn timed_async<T, E: Error>(
    what: &str,
    work: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    let started = Instant::now();
    let outcome = work.await;
    report(&mut std::io::stderr(), what, started.elapsed(), &outcome);
    outcome
}

/// Write the timing line of one step to `sink`.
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
