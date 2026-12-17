#![cfg(any(test, feature = "test-support"))]

use std::panic;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use super::{serialized, DURABLE_WRITE};

const BOUND: Duration = Duration::from_secs(10);
const WATCH: Duration = Duration::from_millis(200);

#[test]
fn a_poisoned_binding_mutex_refuses_and_runs_no_update() {
    let mutex = Mutex::new(());
    let poisoned = thread::scope(|scope| {
        scope
            .spawn(|| {
                let _held = mutex.lock();
                panic::resume_unwind(Box::new("poison the binding mutex"));
            })
            .join()
    });
    assert!(poisoned.is_err());
    assert!(mutex.is_poisoned());
    let mut ran = false;
    let outcome = serialized(&mutex, || {
        ran = true;
        Ok(())
    });
    assert_eq!(outcome, Err(DURABLE_WRITE));
    assert!(!ran);
}

#[test]
fn a_held_binding_mutex_blocks_a_second_update_until_it_is_released() {
    let mutex = &Mutex::new(());
    let (entered, first_entered) = mpsc::sync_channel(1);
    let (release, released) = mpsc::sync_channel(1);
    let (second, second_ran) = mpsc::sync_channel(1);
    thread::scope(|scope| {
        let first = scope.spawn(move || {
            serialized(mutex, || {
                assert!(entered.send(()).is_ok());
                assert_eq!(released.recv_timeout(BOUND), Ok(()));
                Ok(())
            })
        });
        assert_eq!(first_entered.recv_timeout(BOUND), Ok(()));
        let blocked = scope.spawn(move || {
            serialized(mutex, || {
                assert!(second.send(()).is_ok());
                Ok(())
            })
        });
        assert_eq!(
            second_ran.recv_timeout(WATCH),
            Err(RecvTimeoutError::Timeout)
        );
        assert!(release.send(()).is_ok());
        assert_eq!(second_ran.recv_timeout(BOUND), Ok(()));
        assert_eq!(first.join().ok(), Some(Ok(())));
        assert_eq!(blocked.join().ok(), Some(Ok(())));
    });
}
