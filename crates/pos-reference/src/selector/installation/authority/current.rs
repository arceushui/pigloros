//! Shared fresh runs of one computation.
//!
//! Concurrent asks share one run, but an ask is only ever served by a run
//! that started after the ask: a run already in flight when an ask arrives
//! never serves it. Such an ask queues for the next run, which every ask made
//! during the same run shares. At most one run is in flight and one queued.
//!
//! Lock order is the coalescer's slots, then a run's phase, never the
//! reverse: a phase is only locked while the slots are held, and no phase
//! guard is held across a wait. The computation itself runs with no lock
//! held, and must not ask the same coalescer.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

/// Shares fresh runs of one computation between concurrent asks.
pub(super) struct Coalescer<R> {
    slots: Mutex<Slots<R>>,
    changed: Condvar,
    /// Runs started, so tests can tell which calls a run served.
    #[cfg(test)]
    runs: std::sync::atomic::AtomicUsize,
}

/// The run in flight and the run that waits for it to finish.
struct Slots<R> {
    running: Option<Arc<Run<R>>>,
    queued: Option<Arc<Run<R>>>,
}

/// One run, shared by its runner and every ask that joined it.
struct Run<R> {
    phase: Mutex<Phase<R>>,
}

enum Phase<R> {
    /// Joinable; it starts once the run in flight finishes.
    Queued,
    Running,
    Done(R),
    /// Its runner unwound; every ask that joined it asks again.
    Abandoned,
}

/// What an ask does next.
enum Role<R> {
    Run(Arc<Run<R>>),
    Wait(Arc<Run<R>>),
}

/// How a wait for a joined run ended.
enum Waited<R> {
    Done(R),
    /// The joined run may start, and this ask runs it.
    Claimed,
    Abandoned,
}

/// Publishes its run's result on every exit, unwinding included.
struct Publish<'coalescer, R> {
    coalescer: &'coalescer Coalescer<R>,
    run: &'coalescer Run<R>,
    result: Option<R>,
}

impl<R: Clone> Coalescer<R> {
    /// An idle coalescer.
    pub(super) const fn new() -> Self {
        Self {
            slots: Mutex::new(Slots {
                running: None,
                queued: None,
            }),
            changed: Condvar::new(),
            #[cfg(test)]
            runs: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// The result of a run of `compute` that started after this call, shared
    /// with every concurrent ask that the same run serves.
    pub(super) fn ask_with(&self, compute: impl FnOnce() -> R) -> R {
        loop {
            let run = match self.join() {
                Role::Run(run) => return self.run(&run, compute),
                Role::Wait(run) => run,
            };
            let waited = self.wait(&run);
            match waited {
                Waited::Done(result) => return result,
                Waited::Claimed => return self.run(&run, compute),
                Waited::Abandoned => {}
            }
        }
    }

    /// Join the queued run, start a run when none is in flight, or queue one.
    fn join(&self) -> Role<R> {
        let mut slots = self.lock();
        let role = match (slots.queued.clone(), slots.running.is_some()) {
            (Some(queued), _) => Role::Wait(queued),
            (None, true) => {
                let run = Run::new(Phase::Queued);
                slots.queued = Some(Arc::clone(&run));
                Role::Wait(run)
            }
            (None, false) => {
                let run = Run::new(Phase::Running);
                slots.running = Some(Arc::clone(&run));
                Role::Run(run)
            }
        };
        drop(slots);
        role
    }

    /// Wait until the joined `run` is done or abandoned, or may start.
    fn wait(&self, run: &Run<R>) -> Waited<R> {
        let mut slots = self.lock();
        loop {
            if let Some(waited) = run.step(&mut slots) {
                return waited;
            }
            slots = self
                .changed
                .wait(slots)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn run(&self, run: &Run<R>, compute: impl FnOnce() -> R) -> R {
        let mut publish = Publish {
            coalescer: self,
            run,
            result: None,
        };
        #[cfg(test)]
        self.runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let result = compute();
        publish.result = Some(result.clone());
        result
    }
}

impl<R> Coalescer<R> {
    fn lock(&self) -> MutexGuard<'_, Slots<R>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs started so far.
    #[cfg(test)]
    pub(super) fn runs(&self) -> usize {
        self.runs.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Asks that joined the queued run, read under the lock.
    #[cfg(test)]
    pub(super) fn queued_waiters(&self) -> usize {
        self.lock()
            .queued
            .as_ref()
            .map_or(0, |queued| Arc::strong_count(queued).saturating_sub(1))
    }
}

impl<R> std::fmt::Debug for Coalescer<R> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Coalescer").finish_non_exhaustive()
    }
}

impl<R: Clone> Run<R> {
    fn new(phase: Phase<R>) -> Arc<Self> {
        Arc::new(Self {
            phase: Mutex::new(phase),
        })
    }

    /// One look at this joined run under the coalescer's `slots`; a queued
    /// run whose predecessor finished is claimed here.
    fn step(&self, slots: &mut Slots<R>) -> Option<Waited<R>> {
        let mut phase = self.lock();
        let waited = match &*phase {
            Phase::Done(result) => Some(Waited::Done(result.clone())),
            Phase::Abandoned => Some(Waited::Abandoned),
            Phase::Queued if slots.running.is_none() => {
                *phase = Phase::Running;
                slots.running = slots.queued.take();
                Some(Waited::Claimed)
            }
            Phase::Queued | Phase::Running => None,
        };
        drop(phase);
        waited
    }
}

impl<R> Run<R> {
    fn lock(&self) -> MutexGuard<'_, Phase<R>> {
        self.phase.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<R> Drop for Publish<'_, R> {
    fn drop(&mut self) {
        let phase = self.result.take().map_or(Phase::Abandoned, Phase::Done);
        let mut slots = self.coalescer.lock();
        *self.run.lock() = phase;
        slots.running = None;
        drop(slots);
        self.coalescer.changed.notify_all();
    }
}
