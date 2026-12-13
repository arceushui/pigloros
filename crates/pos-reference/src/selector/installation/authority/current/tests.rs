use super::{Coalescer, Run};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Weak};
use std::thread;
use std::time::{Duration, Instant};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Spin until `ready`, bounded so a broken coalescer fails instead of hanging.
fn until(mut ready: impl FnMut() -> bool) -> TestResult {
    let deadline = Instant::now() + Duration::from_mins(1);
    while !ready() {
        if Instant::now() > deadline {
            return Err("the coalescer did not reach the expected state".into());
        }
        thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

/// Asks that joined the queued run, read under the coalescer's lock.
fn queued_waiters<R>(coalescer: &Coalescer<R>) -> usize {
    coalescer
        .lock()
        .queued
        .as_ref()
        .map_or(0, |queued| Arc::strong_count(queued).saturating_sub(1))
}

fn queued_run<R>(coalescer: &Coalescer<R>) -> Option<Weak<Run<R>>> {
    coalescer.lock().queued.as_ref().map(Arc::downgrade)
}

fn idle<R>(coalescer: &Coalescer<R>) -> bool {
    let slots = coalescer.lock();
    slots.running.is_none() && slots.queued.is_none()
}

/// A computation that reports its start, then blocks until released (or
/// until its releaser is dropped on any early test exit).
fn blocking<R>(started: Sender<()>, release: Receiver<()>, result: R) -> impl FnOnce() -> R {
    move || {
        let _started = started.send(());
        let _released = release.recv();
        result
    }
}

#[test]
fn an_uncontended_ask_runs_at_once_and_every_ask_runs_afresh() {
    let coalescer = &Coalescer::new();
    let runs = AtomicUsize::new(0);
    let compute = || runs.fetch_add(1, Ordering::SeqCst);
    assert_eq!(coalescer.ask_with(compute), 0);
    assert_eq!(coalescer.ask_with(compute), 1);
    assert!(idle(coalescer));
}

#[test]
fn asks_during_a_run_share_exactly_one_next_run_and_never_the_running_one() -> TestResult {
    let coalescer = &Coalescer::new();
    let later = &AtomicUsize::new(0);
    thread::scope(|scope| -> TestResult {
        let (started, starts) = channel();
        let (release, released) = channel();
        let first = scope.spawn(move || coalescer.ask_with(blocking(started, released, 1_u32)));
        starts.recv_timeout(Duration::from_mins(1))?;
        let asks: Vec<_> = (0..3)
            .map(|_| {
                scope.spawn(move || {
                    coalescer.ask_with(|| {
                        later.fetch_add(1, Ordering::SeqCst);
                        2_u32
                    })
                })
            })
            .collect();
        until(|| queued_waiters(coalescer) == 3)?;
        release.send(())?;
        assert_eq!(first.join().map_err(|_| "the first ask unwound")?, 1);
        for ask in asks {
            assert_eq!(ask.join().map_err(|_| "an ask unwound")?, 2);
        }
        Ok(())
    })?;
    assert_eq!(later.load(Ordering::SeqCst), 1);
    assert!(idle(coalescer));
    Ok(())
}

#[test]
fn an_ask_during_the_queued_runs_own_run_queues_a_further_run() -> TestResult {
    let coalescer = &Coalescer::new();
    thread::scope(|scope| -> TestResult {
        let (started, starts) = channel();
        let (release_first, first_released) = channel();
        let (release_second, second_released) = channel();
        let first = scope.spawn({
            let started = started.clone();
            move || coalescer.ask_with(blocking(started, first_released, 1_u8))
        });
        starts.recv_timeout(Duration::from_mins(1))?;
        let second =
            scope.spawn(move || coalescer.ask_with(blocking(started, second_released, 2_u8)));
        until(|| queued_waiters(coalescer) == 1)?;
        release_first.send(())?;
        // The queued run has started: a new ask may not share it.
        starts.recv_timeout(Duration::from_mins(1))?;
        let third = scope.spawn(move || coalescer.ask_with(|| 3_u8));
        until(|| queued_waiters(coalescer) == 1)?;
        release_second.send(())?;
        assert_eq!(first.join().map_err(|_| "unwound")?, 1);
        assert_eq!(second.join().map_err(|_| "unwound")?, 2);
        assert_eq!(third.join().map_err(|_| "unwound")?, 3);
        Ok(())
    })?;
    assert!(idle(coalescer));
    Ok(())
}

#[test]
fn a_failed_run_fails_every_ask_it_serves_and_no_later_ask() -> TestResult {
    let coalescer: &Coalescer<Result<u8, usize>> = &Coalescer::new();
    let runs = &AtomicUsize::new(0);
    // Each computation fails with its own number, so a shared failure shows.
    let fail = move || Err(runs.fetch_add(1, Ordering::SeqCst));
    thread::scope(|scope| -> TestResult {
        let (started, starts) = channel();
        let (release, released) = channel();
        let first = scope.spawn(move || coalescer.ask_with(blocking(started, released, Ok(1))));
        starts.recv_timeout(Duration::from_mins(1))?;
        let (one, other) = (
            scope.spawn(move || coalescer.ask_with(fail)),
            scope.spawn(move || coalescer.ask_with(fail)),
        );
        until(|| queued_waiters(coalescer) == 2)?;
        release.send(())?;
        assert_eq!(first.join().map_err(|_| "unwound")?, Ok(1));
        assert_eq!(one.join().map_err(|_| "unwound")?, Err(0));
        assert_eq!(other.join().map_err(|_| "unwound")?, Err(0));
        Ok(())
    })?;
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    assert_eq!(coalescer.ask_with(|| Ok(3)), Ok(3));
    assert!(idle(coalescer));
    Ok(())
}

#[test]
fn an_unwound_run_without_waiters_leaves_the_coalescer_idle() {
    let coalescer = &Coalescer::new();
    assert!(catch_unwind(AssertUnwindSafe(|| {
        coalescer.ask_with(|| -> u8 { resume_unwind(Box::new(())) })
    }))
    .is_err());
    assert!(idle(coalescer));
    assert_eq!(coalescer.ask_with(|| 4_u8), 4);
}

#[test]
fn an_unwound_running_run_leaves_its_queued_waiters_to_their_own_run() -> TestResult {
    let coalescer = &Coalescer::new();
    thread::scope(|scope| -> TestResult {
        let (started, starts) = channel();
        let (release, released) = channel::<()>();
        let first = scope.spawn(move || {
            catch_unwind(AssertUnwindSafe(|| {
                coalescer.ask_with(move || -> u8 {
                    let _started = started.send(());
                    let _released = released.recv();
                    resume_unwind(Box::new(()))
                })
            }))
        });
        starts.recv_timeout(Duration::from_mins(1))?;
        let (one, other) = (
            scope.spawn(move || coalescer.ask_with(|| 6_u8)),
            scope.spawn(move || coalescer.ask_with(|| 6_u8)),
        );
        until(|| queued_waiters(coalescer) == 2)?;
        release.send(())?;
        assert!(first.join().map_err(|_| "the catch unwound")?.is_err());
        assert_eq!(one.join().map_err(|_| "unwound")?, 6);
        assert_eq!(other.join().map_err(|_| "unwound")?, 6);
        Ok(())
    })?;
    assert!(idle(coalescer));
    Ok(())
}

#[test]
fn the_waiters_of_an_unwound_claimed_run_are_served_by_a_fresh_run() -> TestResult {
    let coalescer = &Coalescer::new();
    let computed = &AtomicUsize::new(0);
    // The first claimed computation unwinds; any later one returns 5.
    let compute = move || {
        if computed.fetch_add(1, Ordering::SeqCst) == 0 {
            resume_unwind(Box::new(()))
        }
        5_u8
    };
    let abandoned = thread::scope(|scope| -> TestResult<Weak<Run<u8>>> {
        let (started, starts) = channel();
        let (release, released) = channel();
        let first = scope.spawn(move || coalescer.ask_with(blocking(started, released, 1_u8)));
        starts.recv_timeout(Duration::from_mins(1))?;
        let ask = move || catch_unwind(AssertUnwindSafe(|| coalescer.ask_with(compute)));
        let (one, other) = (scope.spawn(ask), scope.spawn(ask));
        until(|| queued_waiters(coalescer) == 2)?;
        let abandoned = queued_run(coalescer).ok_or("no queued run")?;
        release.send(())?;
        assert_eq!(first.join().map_err(|_| "unwound")?, 1);
        let mut results = [
            one.join().map_err(|_| "the catch unwound")?,
            other.join().map_err(|_| "the catch unwound")?,
        ];
        results.sort_by_key(Result::is_ok);
        assert!(results[0].is_err());
        assert_eq!(results[1].as_ref().ok(), Some(&5));
        Ok(abandoned)
    })?;
    assert_eq!(computed.load(Ordering::SeqCst), 2);
    assert!(abandoned.upgrade().is_none());
    assert!(idle(coalescer));
    Ok(())
}

#[test]
fn an_unwound_claimed_run_with_no_other_waiter_is_released() -> TestResult {
    let coalescer = &Coalescer::new();
    let abandoned = thread::scope(|scope| -> TestResult<Weak<Run<u8>>> {
        let (started, starts) = channel();
        let (release, released) = channel();
        let first = scope.spawn(move || coalescer.ask_with(blocking(started, released, 1_u8)));
        starts.recv_timeout(Duration::from_mins(1))?;
        let claimer = scope.spawn(move || {
            catch_unwind(AssertUnwindSafe(|| {
                coalescer.ask_with(|| -> u8 { resume_unwind(Box::new(())) })
            }))
        });
        until(|| queued_waiters(coalescer) == 1)?;
        let abandoned = queued_run(coalescer).ok_or("no queued run")?;
        release.send(())?;
        assert_eq!(first.join().map_err(|_| "unwound")?, 1);
        assert!(claimer.join().map_err(|_| "the catch unwound")?.is_err());
        Ok(abandoned)
    })?;
    assert!(abandoned.upgrade().is_none());
    assert!(idle(coalescer));
    Ok(())
}

#[test]
fn a_coalescer_formats_without_its_state() {
    assert_eq!(format!("{:?}", Coalescer::<u8>::new()), "Coalescer { .. }");
}
