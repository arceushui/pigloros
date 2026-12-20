use std::os::unix::net::UnixStream;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;

use rustix::event::{poll, PollFd, PollFlags, Timespec};

use super::recovery_pending::report_diagnostic;
use super::{io_error, DiagnosticSink};
use crate::selector::SelectorBoundaryError;

#[derive(Default)]
pub(super) struct InFlightAttempt {
    state: Mutex<AttemptState>,
    changed: Condvar,
    #[cfg(test)]
    waiting: AtomicUsize,
}

#[derive(Default)]
struct AttemptState {
    agr1_digest: Option<[u8; 32]>,
    finished: bool,
}

impl InFlightAttempt {
    fn state(&self) -> MutexGuard<'_, AttemptState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn granted(&self, agr1_digest: [u8; 32]) {
        self.state().agr1_digest = Some(agr1_digest);
        self.changed.notify_all();
    }

    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.waiting.load(Ordering::Acquire)
    }

    pub(super) fn finish(&self) {
        self.state().finished = true;
        self.changed.notify_all();
    }

    fn wait_for_running_grant(&self) -> Option<[u8; 32]> {
        let mut state = self.state();
        while state.agr1_digest.is_none() && !state.finished {
            #[cfg(test)]
            self.waiting.fetch_add(1, Ordering::Release);
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
            #[cfg(test)]
            self.waiting.fetch_sub(1, Ordering::Release);
        }
        let running = (!state.finished).then_some(state.agr1_digest);
        drop(state);
        running.flatten()
    }
}

fn is_gone(revents: PollFlags) -> bool {
    [PollFlags::HUP, PollFlags::ERR, PollFlags::NVAL]
        .iter()
        .any(|flag| revents.contains(*flag))
}

fn wait_for_hang_up(
    evaluator: &UnixStream,
    wake: &UnixStream,
    timeout: Option<&Timespec>,
) -> rustix::io::Result<bool> {
    let mut descriptors = [
        PollFd::new(evaluator, PollFlags::empty()),
        PollFd::new(wake, PollFlags::IN),
    ];
    rustix::io::retry_on_intr(|| poll(&mut descriptors, timeout))
        .map(|_| descriptors[1].revents().is_empty() && is_gone(descriptors[0].revents()))
}

fn watch_evaluator(
    evaluator: &UnixStream,
    wake: &UnixStream,
    timeout: Option<&Timespec>,
    in_flight: &InFlightAttempt,
    cancel: impl FnOnce([u8; 32]),
    diagnostics: &DiagnosticSink,
) {
    match wait_for_hang_up(evaluator, wake, timeout) {
        Ok(hung_up) => {
            let running = hung_up
                .then(|| in_flight.wait_for_running_grant())
                .flatten();
            if let Some(agr1_digest) = running {
                cancel(agr1_digest);
            }
        }
        Err(errno) => report_diagnostic(diagnostics, "evaluator watch failed", &errno),
    }
}

/// # Errors
/// Fails closed, before `execute` runs, when the wake pair or the watcher
/// thread cannot be created.
pub(super) fn execute_watched<R>(
    evaluator: &UnixStream,
    in_flight: &InFlightAttempt,
    cancel: impl Fn([u8; 32]) + Sync,
    diagnostics: &DiagnosticSink,
    execute: impl FnOnce() -> R,
) -> Result<R, SelectorBoundaryError> {
    UnixStream::pair()
        .map_err(io_error)
        .and_then(|(wake, woken)| {
            thread::scope(|scope| {
                thread::Builder::new()
                    .spawn_scoped(scope, || {
                        watch_evaluator(evaluator, &woken, None, in_flight, &cancel, diagnostics);
                    })
                    .map_err(io_error)
                    .map(|_watcher| {
                        // `AssertUnwindSafe` is sound here: after a panic `execute`
                        // is never called again, and its captures are only
                        // observed through the re-raised panic. State captured by
                        // reference (the admission lease, `in_flight`) is not
                        // torn: its destructors run during the unwind, and each
                        // takes its lock or releases its own count independently.
                        let outcome = catch_unwind(AssertUnwindSafe(execute));
                        in_flight.finish();
                        drop(wake);
                        outcome.unwrap_or_else(|panic| resume_unwind(panic))
                    })
            })
        })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
