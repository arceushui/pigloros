//! Cancel the exact running adapter witnessed by the guest selector.

use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Duration;

use pos_reference::provider_transport::guest::{GuestExchange, GuestExecution};
use pos_reference::sandbox_provider_protocol::{
    AdmittedSandboxProvider, AuthenticatedCancellation, SandboxCancelRequest,
    SandboxCancelResponse, SandboxCancellationResult, SandboxProviderResult,
    SandboxTerminalOutcome,
};

use super::released::{self, Exchange};
use super::{refused, ConformanceError};
use crate::{MainProcess, TransientServiceUnitName};
const CONTROL_WINDOW: Duration = Duration::from_secs(30);
const KNOWN_WINDOW: Duration = Duration::from_secs(30);

pub(super) fn execute(
    exchange: &Exchange<'_, impl GuestExchange + Sync>,
    input: &mut Cursor<Vec<u8>>,
    wait: impl FnOnce(&TransientServiceUnitName, &AtomicBool) -> Result<MainProcess, ConformanceError>
        + Send,
) -> Result<(GuestExecution, bool), ConformanceError> {
    let (client, admitted) = (exchange.client, exchange.admitted);
    let recorded = AtomicBool::new(false);
    released::execute(exchange, input, wait, |_, attempt_id, agr1_digest, _| {
        cancel_once(
            client,
            admitted,
            (attempt_id, agr1_digest),
            (|| {}, || recorded.store(true, Ordering::SeqCst)),
        )
    })
    .and_then(ensure_cancelled)
    .map(|execution| (execution, recorded.load(Ordering::SeqCst)))
}

/// Cancel the granted attempt before it can have released the adapter.
///
/// The exchange holds its input back once the grant is authenticated and reads it only after the
/// provider's authenticated acknowledgement that it recorded the cancellation, or once the
/// cancellation exchange has ended without one. The provider ends an attempt whose cancellation
/// is recorded before its input is admitted without a release.
pub(super) fn execute_before_release(
    exchange: &Exchange<'_, impl GuestExchange + Sync>,
    input: &mut Cursor<Vec<u8>>,
) -> Result<(GuestExecution, bool), ConformanceError> {
    execute_before_release_within(exchange, input, KNOWN_WINDOW)
}

/// [`execute_before_release`], failing the held input read if it is not opened within `window`.
fn execute_before_release_within(
    exchange: &Exchange<'_, impl GuestExchange + Sync>,
    input: &mut Cursor<Vec<u8>>,
    window: Duration,
) -> Result<(GuestExecution, bool), ConformanceError> {
    let (client, admitted) = (exchange.client, exchange.admitted);
    let gate = Gate::new(window);
    let recorded = AtomicBool::new(false);
    released::execute_holding(
        exchange,
        &mut HeldInput { input, gate: &gate },
        || gate.hold(),
        (
            |_: &_, _: &_| Ok(()),
            |(), attempt_id, agr1_digest, _: &AtomicBool| {
                let _opens = Opens(&gate);
                cancel_once(
                    client,
                    admitted,
                    (attempt_id, agr1_digest),
                    (
                        || {},
                        || {
                            recorded.store(true, Ordering::SeqCst);
                            gate.open();
                        },
                    ),
                )
            },
        ),
    )
    .and_then(ensure_cancelled)
    .map(|execution| (execution, recorded.load(Ordering::SeqCst)))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Hold {
    Free,
    Held,
    Open,
}

/// Holds back the reads of an input from the grant until the cancellation is acknowledged.
struct Gate {
    state: Mutex<Hold>,
    changed: Condvar,
    window: Duration,
}

impl Gate {
    const fn new(window: Duration) -> Self {
        Self {
            state: Mutex::new(Hold::Free),
            changed: Condvar::new(),
            window,
        }
    }

    /// Hold the input if it is not held or opened yet: a replayed grant does not close it again.
    fn hold(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if *state == Hold::Free {
            *state = Hold::Held;
        }
    }

    fn open(&self) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = Hold::Open;
        self.changed.notify_all();
    }

    fn pass(&self) -> io::Result<()> {
        let (_state, waited) = self
            .changed
            .wait_timeout_while(
                self.state.lock().unwrap_or_else(PoisonError::into_inner),
                self.window,
                |state| *state == Hold::Held,
            )
            .unwrap_or_else(PoisonError::into_inner);
        if waited.timed_out() {
            Err(io::Error::from(io::ErrorKind::TimedOut))
        } else {
            Ok(())
        }
    }
}

/// Opens the gate when dropped, so a held input is never left waiting.
struct Opens<'gate>(&'gate Gate);

impl Drop for Opens<'_> {
    fn drop(&mut self) {
        self.0.open();
    }
}

struct HeldInput<'gate, 'input> {
    input: &'input mut Cursor<Vec<u8>>,
    gate: &'gate Gate,
}

impl Read for HeldInput<'_, '_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.gate.pass()?;
        self.input.read(buffer)
    }
}

impl Seek for HeldInput<'_, '_> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.input.seek(position)
    }
}

/// The execution of a cancelled attempt, once the provider's answer is shown to bind its terminal
/// result.
fn ensure_cancelled(
    (execution, cancellation, attempt_id): (GuestExecution, AuthenticatedCancellation, [u8; 16]),
) -> Result<GuestExecution, ConformanceError> {
    check_cancelled(execution.spy1_bytes(), cancellation.response(), attempt_id).map(|()| execution)
}

/// Send the cancellation once. `sent` runs when the request is written, before its answer is read,
/// and `recorded` when the provider's acknowledgement that it recorded the cancellation is
/// authenticated.
fn cancel_once(
    client: &impl GuestExchange,
    admitted: &AdmittedSandboxProvider,
    (attempt_id, agr1_digest): ([u8; 16], [u8; 32]),
    observers: (impl FnOnce(), impl FnOnce()),
) -> Result<AuthenticatedCancellation, ConformanceError> {
    cancel_request(admitted, attempt_id, agr1_digest).and_then(|(request, bytes)| {
        client
            .cancel(admitted, &request, &bytes, None, CONTROL_WINDOW, observers)
            .map_err(refused)
    })
}

fn cancel_request(
    admitted: &AdmittedSandboxProvider,
    attempt_id: [u8; 16],
    agr1_digest: [u8; 32],
) -> Result<(SandboxCancelRequest, Vec<u8>), ConformanceError> {
    let (request_id, nonce) = fixture_ids(attempt_id);
    admitted
        .cancel_request(request_id, nonce, attempt_id, agr1_digest)
        .map_err(refused)
}

fn fixture_ids(attempt_id: [u8; 16]) -> ([u8; 16], [u8; 16]) {
    let identity = blake3::derive_key("PiglorOS.GuestCancellationFixture.v1", &attempt_id);
    (
        std::array::from_fn(|index| identity[index]),
        std::array::from_fn(|index| identity[index + 16]),
    )
}

fn check_cancelled(
    spy1: &[u8],
    cancelled: &SandboxCancelResponse,
    attempt_id: [u8; 16],
) -> Result<(), ConformanceError> {
    let result = SandboxProviderResult::from_canonical_cbor(spy1).map_err(refused)?;
    let observed = (
        cancelled.result,
        cancelled.terminal_spy1_digest,
        result.outcome,
        result.attempt_id,
    );
    let expected = (
        SandboxCancellationResult::CancelledAndCleaned,
        result.result_digest(),
        SandboxTerminalOutcome::Cancelled,
        attempt_id,
    );
    if observed != expected {
        return Err(refused(
            "the authenticated cancellation did not bind the cancelled attempt",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(super) mod tests {
    use std::error::Error;

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use super::super::tests::fake_exchange::{
        cancel_answer, execution, runtime_child, Case, FakeExchange,
    };
    use super::*;
    use crate::RetainedResponse;
    use pos_reference::provider_transport::guest::{GuestControlError, GuestRefusal};
    use pos_reference::sandbox_provider_protocol::TerminalEvidenceCheck;

    pub(in super::super) type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

    #[test]
    fn only_the_cancellation_of_the_cancelled_attempt_is_accepted() -> TestResult {
        let retained = RetainedResponse::withdrawn_for_test()?;
        let spy1 = retained.response().result;
        let result = SandboxProviderResult::from_canonical_cbor(spy1)?;
        assert_eq!(result.outcome, SandboxTerminalOutcome::Cancelled);
        let (attempt, digest) = (result.attempt_id, result.result_digest());
        let cancelled = SandboxCancellationResult::CancelledAndCleaned;
        check_cancelled(spy1, &cancel_answer(cancelled, digest, attempt), attempt)?;
        for (response, expected) in [
            (
                cancel_answer(SandboxCancellationResult::AlreadyTerminal, digest, attempt),
                attempt,
            ),
            (cancel_answer(cancelled, [0x11; 32], attempt), attempt),
            (cancel_answer(cancelled, digest, attempt), [0x22; 16]),
        ] {
            assert_eq!(
                check_cancelled(spy1, &response, expected)
                    .err()
                    .map(|error| error.to_string()),
                Some(
                    "the provider exchange could not be set up: the authenticated cancellation \
                     did not bind the cancelled attempt"
                        .to_owned()
                )
            );
        }
        Ok(())
    }

    #[test]
    fn a_result_that_is_not_cancelled_or_not_a_result_is_refused() -> TestResult {
        let (failed, _, _) = RetainedResponse::qualified_input_failure_for_test()?;
        let spy1 = failed.response().result;
        let result = SandboxProviderResult::from_canonical_cbor(spy1)?;
        assert_ne!(result.outcome, SandboxTerminalOutcome::Cancelled);
        let matching = cancel_answer(
            SandboxCancellationResult::CancelledAndCleaned,
            result.result_digest(),
            result.attempt_id,
        );
        assert!(check_cancelled(spy1, &matching, result.attempt_id).is_err());
        assert!(check_cancelled(b"not an spy1", &matching, result.attempt_id).is_err());
        Ok(())
    }

    const GRANT: [u8; 32] = [0x5e; 32];
    const NONE: (fn(), fn()) = (|| {}, || {});

    pub(in super::super) type Requests = Arc<Mutex<Vec<([u8; 16], [u8; 32])>>>;

    pub(in super::super) struct Cancelled {
        pub(in super::super) spy1: Vec<u8>,
        pub(in super::super) attempt: [u8; 16],
        pub(in super::super) digest: [u8; 32],
    }

    pub(in super::super) fn cancelled() -> TestResult<Cancelled> {
        let retained = RetainedResponse::withdrawn_for_test()?;
        let spy1 = retained.response().result.to_vec();
        let result = SandboxProviderResult::from_canonical_cbor(&spy1)?;
        Ok(Cancelled {
            attempt: result.attempt_id,
            digest: result.result_digest(),
            spy1,
        })
    }

    pub(in super::super) fn granting(spy1: Vec<u8>) -> FakeExchange {
        FakeExchange::running(move |_, granted| {
            granted(GRANT);
            Ok(execution(&spy1))
        })
    }

    pub(in super::super) fn answering(
        result: SandboxCancellationResult,
        digest: [u8; 32],
        attempt: [u8; 16],
        requests: &Requests,
    ) -> impl Fn(&SandboxCancelRequest) -> Result<AuthenticatedCancellation, GuestControlError>
           + Send
           + Sync
           + use<> {
        let requests = Arc::clone(requests);
        move |request| {
            requests
                .lock()
                .map(|mut seen| seen.push((request.attempt_id, request.agr1_digest)))
                .ok();
            Ok(AuthenticatedCancellation::from_response_for_test(
                cancel_answer(result, digest, attempt),
                TerminalEvidenceCheck::Unverified,
            ))
        }
    }

    #[test]
    fn the_released_adapter_is_cancelled_and_its_cancellation_bound() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let (_child, pid) = runtime_child()?;
        let requests = Arc::new(Mutex::new(Vec::new()));
        let fake = granting(ended.spy1.clone()).cancelling(answering(
            SandboxCancellationResult::CancelledAndCleaned,
            ended.digest,
            ended.attempt,
            &requests,
        ));
        let (execution, recorded) = execute(
            &case.exchange(&fake),
            &mut Cursor::new(Vec::new()),
            |_: &TransientServiceUnitName, _: &AtomicBool| MainProcess::open(pid).map_err(refused),
        )?;
        assert_eq!(execution.spy1_bytes(), ended.spy1);
        assert!(!recorded);
        assert_eq!(
            requests.lock().map(|seen| seen.clone()).ok(),
            Some(vec![(ended.attempt, GRANT)])
        );
        Ok(())
    }

    #[test]
    fn a_cancellation_that_does_not_bind_the_attempt_or_is_refused_fails_the_case() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let (_child, pid) = runtime_child()?;
        let requests = Arc::new(Mutex::new(Vec::new()));
        let wait =
            |_: &TransientServiceUnitName, _: &AtomicBool| MainProcess::open(pid).map_err(refused);
        let unbound = granting(ended.spy1.clone()).cancelling(answering(
            SandboxCancellationResult::AlreadyTerminal,
            ended.digest,
            ended.attempt,
            &requests,
        ));
        let failed = execute(&case.exchange(&unbound), &mut Cursor::new(Vec::new()), wait);
        assert_eq!(
            failed.err().map(|error| error.to_string()),
            Some(
                "the provider exchange could not be set up: the authenticated cancellation did \
                 not bind the cancelled attempt"
                    .to_owned()
            )
        );
        let refused_cancel = granting(ended.spy1);
        let failed = execute(
            &case.exchange(&refused_cancel),
            &mut Cursor::new(Vec::new()),
            wait,
        );
        assert_eq!(
            failed.err().map(|error| error.to_string()),
            Some(format!(
                "the provider exchange could not be set up: {}",
                GuestControlError::Refused(GuestRefusal::UnknownAttempt)
            ))
        );
        Ok(())
    }

    #[test]
    fn an_exchange_that_fails_is_reported_before_the_missing_adapter() -> TestResult {
        let case = Case::new([0x31; 16])?;
        let fake =
            FakeExchange::running(|_, _| {
                Err(pos_reference::provider_transport::guest::GuestWaitError::Execute(
                pos_reference::provider_transport::guest::GuestExecuteError::BeforeAdmission,
            ))
            });
        let failed = execute(
            &case.exchange(&fake),
            &mut Cursor::new(Vec::new()),
            |_: &TransientServiceUnitName, _: &AtomicBool| Err(refused("no adapter")),
        );
        assert_eq!(
            failed.err().map(|error| error.to_string()),
            Some(
                "the provider exchange could not be set up: provider execute failed: \
                 provider execution failed before admission"
                    .to_owned()
            )
        );
        Ok(())
    }

    fn counting(
        calls: &Arc<Mutex<Vec<[u8; 16]>>>,
        granted: SandboxCancelResponse,
    ) -> impl Fn(&SandboxCancelRequest) -> Result<AuthenticatedCancellation, GuestControlError>
           + Send
           + Sync
           + use<> {
        let calls = Arc::clone(calls);
        move |request| {
            calls
                .lock()
                .map(|mut seen| seen.push(request.request.request_id))
                .ok();
            Ok(AuthenticatedCancellation::from_response_for_test(
                granted.clone(),
                TerminalEvidenceCheck::Unverified,
            ))
        }
    }

    #[test]
    fn a_cancellation_is_sent_once_and_reports_its_write() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let fake = granting(ended.spy1).cancelling(counting(
            &calls,
            cancel_answer(
                SandboxCancellationResult::CancelledAndCleaned,
                ended.digest,
                ended.attempt,
            ),
        ));
        let sent = AtomicUsize::new(0);
        let answered = cancel_once(
            &fake,
            case.provider(),
            (ended.attempt, GRANT),
            (
                || {
                    sent.fetch_add(1, Ordering::SeqCst);
                },
                || {},
            ),
        )?;
        assert_eq!(
            answered.response().result,
            SandboxCancellationResult::CancelledAndCleaned
        );
        assert_eq!(sent.load(Ordering::SeqCst), 1);
        assert_eq!(calls.lock().map(|seen| seen.len()).ok(), Some(1));
        cancel_once(&fake, case.provider(), (ended.attempt, GRANT), NONE)?;
        cancel_once(&fake, case.provider(), ([8; 16], GRANT), NONE)?;
        let identities = calls.lock().map(|seen| seen.clone()).unwrap_or_default();
        assert_eq!(identities.len(), 3);
        assert!(identities[0] == identities[1] && identities[1] != identities[2]);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let recording = granting(Vec::new()).cancelling(move |request| {
            recorder
                .lock()
                .map(|mut seen| seen.push((request.request.request_id, request.request.nonce)))
                .ok();
            Err(GuestControlError::Refused(GuestRefusal::Other))
        });
        assert!(cancel_once(&recording, case.provider(), (ended.attempt, GRANT), NONE).is_err());
        let derived = blake3::derive_key("PiglorOS.GuestCancellationFixture.v1", &ended.attempt);
        let identity = seen.lock().map(|seen| seen.clone()).unwrap_or_default();
        assert_eq!(identity.len(), 1);
        assert_eq!(identity[0].0[..], derived[..16]);
        assert_eq!(identity[0].1[..], derived[16..]);
        assert_ne!(identity[0].0, identity[0].1);
        let refused_by_the_provider = granting(Vec::new());
        assert!(cancel_once(
            &refused_by_the_provider,
            case.provider(),
            (ended.attempt, GRANT),
            NONE
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn a_request_that_cannot_be_built_is_never_sent() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let fake = granting(ended.spy1).cancelling(counting(
            &calls,
            cancel_answer(
                SandboxCancellationResult::CancelledAndCleaned,
                [1; 32],
                ended.attempt,
            ),
        ));
        let sent = AtomicUsize::new(0);
        let failed = cancel_once(
            &fake,
            case.provider(),
            (ended.attempt, [0; 32]),
            (
                || {
                    sent.fetch_add(1, Ordering::SeqCst);
                },
                || {},
            ),
        );
        assert!(failed.is_err());
        assert_eq!(calls.lock().map(|seen| seen.len()).ok(), Some(0));
        assert_eq!(sent.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[test]
    fn a_cancellation_before_the_release_waits_for_no_adapter() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let fake = granting(ended.spy1.clone()).cancelling(counting(
            &calls,
            cancel_answer(
                SandboxCancellationResult::CancelledAndCleaned,
                ended.digest,
                ended.attempt,
            ),
        ));
        let (execution, recorded) =
            execute_before_release(&case.exchange(&fake), &mut Cursor::new(Vec::new()))?;
        assert_eq!(execution.spy1_bytes(), ended.spy1);
        assert!(!recorded);
        assert_eq!(calls.lock().map(|seen| seen.len()).ok(), Some(1));
        Ok(())
    }

    #[test]
    fn an_acknowledged_cancellation_is_reported_recorded() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let (_child, pid) = runtime_child()?;
        let fake = granting(ended.spy1.clone())
            .cancelled(ended.attempt, ended.digest)
            .acknowledging();
        let wait =
            |_: &TransientServiceUnitName, _: &AtomicBool| MainProcess::open(pid).map_err(refused);
        let (_, recorded) = execute(&case.exchange(&fake), &mut Cursor::new(Vec::new()), wait)?;
        assert!(recorded);
        let (_, recorded) =
            execute_before_release(&case.exchange(&fake), &mut Cursor::new(Vec::new()))?;
        assert!(recorded);
        Ok(())
    }

    #[test]
    fn the_input_opens_at_the_acknowledgement_not_at_the_answer() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let read = Arc::new(AtomicBool::new(false));
        let read_before_answer = Arc::new(AtomicBool::new(false));
        let (reading, waiting, answered) = (
            Arc::clone(&read),
            Arc::clone(&read),
            Arc::clone(&read_before_answer),
        );
        let spy1 = ended.spy1.clone();
        let (digest, attempt) = (ended.digest, ended.attempt);
        let fake = FakeExchange::running(move |input, granted| {
            granted(GRANT);
            assert!(input.read(&mut [0_u8; 1]).is_ok());
            reading.store(true, Ordering::SeqCst);
            Ok(execution(&spy1))
        })
        .cancelling(move |_| {
            let seen = (0..500).any(|_| {
                let seen = waiting.load(Ordering::SeqCst);
                if !seen {
                    std::thread::sleep(Duration::from_millis(10));
                }
                seen
            });
            answered.store(seen, Ordering::SeqCst);
            Ok(AuthenticatedCancellation::from_response_for_test(
                cancel_answer(
                    SandboxCancellationResult::CancelledAndCleaned,
                    digest,
                    attempt,
                ),
                TerminalEvidenceCheck::Unverified,
            ))
        })
        .acknowledging();
        execute_before_release(&case.exchange(&fake), &mut Cursor::new(vec![1]))?;
        assert!(read_before_answer.load(Ordering::SeqCst));
        Ok(())
    }

    #[test]
    fn the_input_stays_held_when_the_request_is_written_but_not_acknowledged() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let read = Arc::new(AtomicBool::new(false));
        let read_early = Arc::new(AtomicBool::new(true));
        let (reading, watching, early) = (
            Arc::clone(&read),
            Arc::clone(&read),
            Arc::clone(&read_early),
        );
        let spy1 = ended.spy1.clone();
        let (digest, attempt) = (ended.digest, ended.attempt);
        let fake = FakeExchange::running(move |input, granted| {
            granted(GRANT);
            assert!(input.read(&mut [0_u8; 1]).is_ok());
            reading.store(true, Ordering::SeqCst);
            Ok(execution(&spy1))
        })
        .cancelling(move |_| {
            std::thread::sleep(Duration::from_millis(300));
            early.store(watching.load(Ordering::SeqCst), Ordering::SeqCst);
            Ok(AuthenticatedCancellation::from_response_for_test(
                cancel_answer(
                    SandboxCancellationResult::CancelledAndCleaned,
                    digest,
                    attempt,
                ),
                TerminalEvidenceCheck::Unverified,
            ))
        });
        execute_before_release_within(
            &case.exchange(&fake),
            &mut Cursor::new(vec![1]),
            Duration::from_secs(5),
        )?;
        assert!(!read_early.load(Ordering::SeqCst));
        assert!(read.load(Ordering::SeqCst));
        Ok(())
    }

    #[test]
    fn the_input_is_read_only_after_the_cancellation_is_acknowledged() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let log = Arc::new(Mutex::new(Vec::new()));
        let (reading, writing, spy1) = (Arc::clone(&log), Arc::clone(&log), ended.spy1);
        let fake = FakeExchange::running(move |input, granted| {
            let mut byte = [0_u8; 1];
            assert_eq!(input.seek(SeekFrom::Start(1)).ok(), Some(1));
            assert!(input.read(&mut byte).is_ok());
            assert_eq!(byte, [2]);
            assert_eq!(input.seek(SeekFrom::Start(0)).ok(), Some(0));
            granted(GRANT);
            assert!(input.read(&mut [0_u8; 1]).is_ok());
            reading.lock().map(|mut seen| seen.push("read")).ok();
            Ok(execution(&spy1))
        })
        .writing(move || {
            std::thread::sleep(Duration::from_millis(100));
            writing.lock().map(|mut seen| seen.push("written")).ok();
        })
        .cancelling(counting(
            &Arc::new(Mutex::new(Vec::new())),
            cancel_answer(
                SandboxCancellationResult::CancelledAndCleaned,
                ended.digest,
                ended.attempt,
            ),
        ))
        .acknowledging();
        execute_before_release(&case.exchange(&fake), &mut Cursor::new(vec![1, 2]))?;
        assert_eq!(
            log.lock().map(|seen| seen.clone()).ok(),
            Some(vec!["written", "read"])
        );
        Ok(())
    }

    #[test]
    fn a_cancellation_that_cannot_be_built_still_lets_the_exchange_read_its_input() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let read = Arc::new(AtomicBool::new(false));
        let (reading, spy1) = (Arc::clone(&read), ended.spy1);
        let fake = FakeExchange::running(move |input, granted| {
            granted([0; 32]);
            reading.store(input.read(&mut [0_u8; 1]).is_ok(), Ordering::SeqCst);
            Ok(execution(&spy1))
        });
        let failed = execute_before_release(&case.exchange(&fake), &mut Cursor::new(vec![1]));
        assert!(failed.is_err());
        assert!(read.load(Ordering::SeqCst));
        Ok(())
    }

    #[test]
    fn an_input_that_is_never_opened_fails_its_read_instead_of_hanging() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let timed_out = Arc::new(AtomicBool::new(false));
        let kind = Arc::new(Mutex::new(None));
        let (reading, recorded, waiting) =
            (Arc::clone(&kind), Arc::clone(&kind), Arc::clone(&timed_out));
        let spy1 = ended.spy1.clone();
        let (digest, attempt) = (ended.digest, ended.attempt);
        let fake = FakeExchange::running(move |input, granted| {
            granted(GRANT);
            let read = input.read(&mut [0_u8; 1]);
            reading
                .lock()
                .map(|mut seen| *seen = read.err().map(|error| error.kind()))
                .ok();
            Ok(execution(&spy1))
        })
        .unreported()
        .cancelling(move |_| {
            (0..500).any(|_| {
                let seen = recorded.lock().is_ok_and(|seen| seen.is_some());
                if !seen {
                    std::thread::sleep(Duration::from_millis(10));
                }
                seen
            });
            waiting.store(true, Ordering::SeqCst);
            Ok(AuthenticatedCancellation::from_response_for_test(
                cancel_answer(
                    SandboxCancellationResult::CancelledAndCleaned,
                    digest,
                    attempt,
                ),
                TerminalEvidenceCheck::Unverified,
            ))
        });
        execute_before_release_within(
            &case.exchange(&fake),
            &mut Cursor::new(vec![1]),
            Duration::from_millis(50),
        )?;
        assert!(timed_out.load(Ordering::SeqCst));
        assert_eq!(
            kind.lock().map(|seen| *seen).ok(),
            Some(Some(io::ErrorKind::TimedOut))
        );
        Ok(())
    }

    #[test]
    fn a_replayed_grant_does_not_hold_the_input_again() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let second = Arc::new(Mutex::new(None));
        let (reading, spy1) = (Arc::clone(&second), ended.spy1.clone());
        let fake = FakeExchange::running(move |input, granted| {
            granted(GRANT);
            assert!(input.read(&mut [0_u8; 1]).is_ok());
            granted(GRANT);
            let replayed = input.read(&mut [0_u8; 1]);
            reading
                .lock()
                .map(|mut seen| *seen = Some(replayed.is_ok()))
                .ok();
            Ok(execution(&spy1))
        })
        .cancelled(ended.attempt, ended.digest);
        execute_before_release_within(
            &case.exchange(&fake),
            &mut Cursor::new(vec![1, 2]),
            Duration::from_secs(5),
        )?;
        assert_eq!(second.lock().map(|seen| *seen).ok(), Some(Some(true)));
        Ok(())
    }
}
