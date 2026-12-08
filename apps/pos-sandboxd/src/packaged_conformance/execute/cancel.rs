//! Cancel the exact running adapter witnessed by the guest selector.

use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use pos_reference::provider_transport::guest::{
    GuestCommitment, GuestControlError, GuestExchange, GuestExecuteJob, GuestExecution,
    GuestRefusal,
};
use pos_reference::sandbox_provider_protocol::{
    AdmittedSandboxProvider, AuthenticatedCancellation, SandboxCancelRequest,
    SandboxCancelResponse, SandboxCancellationResult, SandboxProviderResult,
    SandboxTerminalOutcome,
};

use super::{refused, released, ConformanceError};
use crate::{MainProcess, TransientServiceUnitName};
const CONTROL_WINDOW: Duration = Duration::from_secs(30);
const KNOWN_WINDOW: Duration = Duration::from_secs(30);
const RETRY_PAUSE: Duration = Duration::from_millis(2);

pub(super) fn execute(
    client: &(impl GuestExchange + Sync),
    admitted: &AdmittedSandboxProvider,
    grant: &GuestCommitment,
    job: &GuestExecuteJob<'_>,
    input: &mut Cursor<Vec<u8>>,
    wait: impl FnOnce(&TransientServiceUnitName, &AtomicBool) -> Result<MainProcess, ConformanceError>
        + Send,
) -> Result<GuestExecution, ConformanceError> {
    released::execute(
        client,
        admitted,
        grant,
        job,
        input,
        wait,
        |_, attempt_id, agr1_digest, exchanged| {
            cancel_by(
                Instant::now(),
                exchanged,
                client,
                admitted,
                (attempt_id, agr1_digest),
            )
        },
    )
    .and_then(bound)
}

/// Cancel as soon as the provider knows the attempt, before it can have released the adapter.
pub(super) fn execute_before_release(
    client: &(impl GuestExchange + Sync),
    admitted: &AdmittedSandboxProvider,
    grant: &GuestCommitment,
    job: &GuestExecuteJob<'_>,
    input: &mut Cursor<Vec<u8>>,
) -> Result<GuestExecution, ConformanceError> {
    released::execute(
        client,
        admitted,
        grant,
        job,
        input,
        |_, _| Ok(()),
        |(), attempt_id, agr1_digest, exchanged| {
            cancel_by(
                Instant::now() + KNOWN_WINDOW,
                exchanged,
                client,
                admitted,
                (attempt_id, agr1_digest),
            )
        },
    )
    .and_then(bound)
}

fn bound(
    (execution, cancellation, attempt_id): (GuestExecution, AuthenticatedCancellation, [u8; 16]),
) -> Result<GuestExecution, ConformanceError> {
    check_cancelled(execution.spy1_bytes(), cancellation.response(), attempt_id).map(|()| execution)
}

/// Whether a cancellation the provider did not recognise may be sent again: `deadline` has not
/// passed and the exchange has not ended.
fn may_retry(deadline: Instant, exchanged: &AtomicBool) -> bool {
    [
        !deadline.saturating_duration_since(Instant::now()).is_zero(),
        !exchanged.load(Ordering::Acquire),
    ]
    .into_iter()
    .all(std::convert::identity)
}

/// Send the cancellation, again with a fresh identity while the provider does not know the
/// attempt yet and [`may_retry`] holds.
fn cancel_by(
    deadline: Instant,
    exchanged: &AtomicBool,
    client: &impl GuestExchange,
    admitted: &AdmittedSandboxProvider,
    (attempt_id, agr1_digest): ([u8; 16], [u8; 32]),
) -> Result<AuthenticatedCancellation, ConformanceError> {
    let mut tries = 0_u32;
    loop {
        let (request, bytes) = cancel_request(admitted, attempt_id, agr1_digest, tries)?;
        match client.cancel(admitted, &request, &bytes, None, CONTROL_WINDOW) {
            Err(GuestControlError::Refused(GuestRefusal::UnknownAttempt))
                if may_retry(deadline, exchanged) =>
            {
                std::thread::sleep(RETRY_PAUSE);
                tries = tries.saturating_add(1);
            }
            answer => return answer.map_err(refused),
        }
    }
}

fn cancel_request(
    admitted: &AdmittedSandboxProvider,
    attempt_id: [u8; 16],
    agr1_digest: [u8; 32],
    tries: u32,
) -> Result<(SandboxCancelRequest, Vec<u8>), ConformanceError> {
    let (request_id, nonce) = fixture_ids(attempt_id, tries);
    admitted
        .cancel_request(request_id, nonce, attempt_id, agr1_digest)
        .map_err(refused)
}

fn fixture_ids(attempt_id: [u8; 16], tries: u32) -> ([u8; 16], [u8; 16]) {
    let mut seed = attempt_id.to_vec();
    seed.extend(tries.to_le_bytes());
    let identity = blake3::derive_key("PiglorOS.GuestCancellationFixture.v1", &seed);
    (
        std::array::from_fn(|index| identity[index]),
        std::array::from_fn(|index| identity[index + 16]),
    )
}

pub(super) fn check_cancelled(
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

    use std::sync::{Arc, Mutex};

    use super::super::tests::fake_exchange::{execution, runtime_child, Case, FakeExchange};
    use super::*;
    use crate::RetainedResponse;
    use pos_reference::sandbox_provider_protocol::TerminalEvidenceCheck;

    pub(in super::super) type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

    fn answer(
        result: SandboxCancellationResult,
        terminal_spy1_digest: [u8; 32],
        attempt_id: [u8; 16],
    ) -> SandboxCancelResponse {
        SandboxCancelResponse {
            request_id: [1; 16],
            attempt_id,
            result,
            terminal_spy1_digest,
            runtime_attestation_key_id: String::new(),
            response_digest: [2; 32],
            signature: [3; 64],
        }
    }

    #[test]
    fn the_request_and_nonce_are_the_halves_of_one_derived_identity() {
        let attempt = [9; 16];
        let mut seed = attempt.to_vec();
        seed.extend(0_u32.to_le_bytes());
        let derived = blake3::derive_key("PiglorOS.GuestCancellationFixture.v1", &seed);
        let (request_id, nonce) = fixture_ids(attempt, 0);
        assert_eq!(request_id[..], derived[..16]);
        assert_eq!(nonce[..], derived[16..]);
        assert_ne!(fixture_ids([8; 16], 0), (request_id, nonce));
        assert_ne!(fixture_ids(attempt, 1), (request_id, nonce));
    }

    #[test]
    fn only_the_cancellation_of_the_cancelled_attempt_is_accepted() -> TestResult {
        let retained = RetainedResponse::withdrawn_for_test()?;
        let spy1 = retained.response().result;
        let result = SandboxProviderResult::from_canonical_cbor(spy1)?;
        assert_eq!(result.outcome, SandboxTerminalOutcome::Cancelled);
        let (attempt, digest) = (result.attempt_id, result.result_digest());
        let cancelled = SandboxCancellationResult::CancelledAndCleaned;
        check_cancelled(spy1, &answer(cancelled, digest, attempt), attempt)?;
        for (response, expected) in [
            (
                answer(SandboxCancellationResult::AlreadyTerminal, digest, attempt),
                attempt,
            ),
            (answer(cancelled, [0x11; 32], attempt), attempt),
            (answer(cancelled, digest, attempt), [0x22; 16]),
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
        let matching = answer(
            SandboxCancellationResult::CancelledAndCleaned,
            result.result_digest(),
            result.attempt_id,
        );
        assert!(check_cancelled(spy1, &matching, result.attempt_id).is_err());
        assert!(check_cancelled(b"not an spy1", &matching, result.attempt_id).is_err());
        Ok(())
    }

    const GRANT: [u8; 32] = [0x5e; 32];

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
                answer(result, digest, attempt),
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
        let execution = execute(
            &fake,
            case.provider(),
            &case.grant,
            &case.job(),
            &mut Cursor::new(Vec::new()),
            |_: &TransientServiceUnitName, _: &AtomicBool| MainProcess::open(pid).map_err(refused),
        )?;
        assert_eq!(execution.spy1_bytes(), ended.spy1);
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
        let failed = execute(
            &unbound,
            case.provider(),
            &case.grant,
            &case.job(),
            &mut Cursor::new(Vec::new()),
            wait,
        );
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
            &refused_cancel,
            case.provider(),
            &case.grant,
            &case.job(),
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
            &fake,
            case.provider(),
            &case.grant,
            &case.job(),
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

    /// More repeats than any bounded retry makes: a loop that does not stop ends here, fast.
    const RETRY_CAP: usize = 300;

    fn counting(
        calls: &Arc<Mutex<Vec<[u8; 16]>>>,
        unknown: usize,
        granted: SandboxCancelResponse,
    ) -> impl Fn(&SandboxCancelRequest) -> Result<AuthenticatedCancellation, GuestControlError>
           + Send
           + Sync
           + use<> {
        let calls = Arc::clone(calls);
        move |request| {
            let seen = calls
                .lock()
                .map(|mut seen| {
                    seen.push(request.request.request_id);
                    seen.len()
                })
                .unwrap_or_default();
            if seen > RETRY_CAP {
                Err(GuestControlError::Refused(GuestRefusal::Other))
            } else if seen <= unknown {
                Err(GuestControlError::Refused(GuestRefusal::UnknownAttempt))
            } else {
                Ok(AuthenticatedCancellation::from_response_for_test(
                    granted.clone(),
                    TerminalEvidenceCheck::Unverified,
                ))
            }
        }
    }

    #[test]
    fn a_cancellation_is_repeated_with_a_fresh_identity_until_the_attempt_is_known() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let fake = granting(ended.spy1.clone()).cancelling(counting(
            &calls,
            2,
            answer(
                SandboxCancellationResult::CancelledAndCleaned,
                ended.digest,
                ended.attempt,
            ),
        ));
        let answered = cancel_by(
            Instant::now() + Duration::from_secs(30),
            &AtomicBool::new(false),
            &fake,
            case.provider(),
            (ended.attempt, GRANT),
        )?;
        assert_eq!(
            answered.response().result,
            SandboxCancellationResult::CancelledAndCleaned
        );
        let identities = calls.lock().map(|seen| seen.clone()).unwrap_or_default();
        assert_eq!(identities.len(), 3);
        assert!(identities[0] != identities[1] && identities[1] != identities[2]);
        Ok(())
    }

    #[test]
    fn a_cancellation_gives_up_at_its_deadline_and_never_repeats_another_refusal() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let never = granting(ended.spy1.clone()).cancelling(counting(
            &calls,
            usize::MAX,
            answer(
                SandboxCancellationResult::CancelledAndCleaned,
                ended.digest,
                ended.attempt,
            ),
        ));
        let unknown = format!(
            "the provider exchange could not be set up: {}",
            GuestControlError::Refused(GuestRefusal::UnknownAttempt)
        );
        let exchanged = AtomicBool::new(false);
        let given_up = |deadline| {
            cancel_by(
                deadline,
                &exchanged,
                &never,
                case.provider(),
                (ended.attempt, GRANT),
            )
        };
        assert_eq!(
            given_up(Instant::now())
                .err()
                .map(|error| error.to_string()),
            Some(unknown.clone())
        );
        assert_eq!(calls.lock().map(|seen| seen.len()).ok(), Some(1));
        assert_eq!(
            given_up(Instant::now() + Duration::from_millis(200))
                .err()
                .map(|error| error.to_string()),
            Some(unknown.clone())
        );
        assert!(calls.lock().map(|seen| seen.len()).unwrap_or_default() >= 3);
        let before = calls.lock().map(|seen| seen.len()).unwrap_or_default();
        exchanged.store(true, Ordering::Release);
        assert_eq!(
            given_up(Instant::now() + Duration::from_secs(30))
                .err()
                .map(|error| error.to_string()),
            Some(unknown)
        );
        assert_eq!(calls.lock().map(|seen| seen.len()).ok(), Some(before + 1));
        let other = granting(ended.spy1)
            .cancelling(|_| Err(GuestControlError::Refused(GuestRefusal::Other)));
        assert!(cancel_by(
            Instant::now() + Duration::from_secs(30),
            &AtomicBool::new(false),
            &other,
            case.provider(),
            (ended.attempt, GRANT)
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
            0,
            answer(
                SandboxCancellationResult::CancelledAndCleaned,
                [1; 32],
                ended.attempt,
            ),
        ));
        let failed = cancel_by(
            Instant::now(),
            &AtomicBool::new(false),
            &fake,
            case.provider(),
            (ended.attempt, [0; 32]),
        );
        assert!(failed.is_err());
        assert_eq!(calls.lock().map(|seen| seen.len()).ok(), Some(0));
        Ok(())
    }

    #[test]
    fn a_cancellation_before_the_release_waits_for_no_adapter() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (requests, spy1) = (Arc::clone(&calls), ended.spy1.clone());
        let fake = FakeExchange::running(move |_, granted| {
            granted(GRANT);
            (0..500).any(|_| {
                let answered = requests.lock().is_ok_and(|seen| seen.len() >= 2);
                if !answered {
                    std::thread::sleep(Duration::from_millis(10));
                }
                answered
            });
            Ok(execution(&spy1))
        })
        .cancelling(counting(
            &calls,
            1,
            answer(
                SandboxCancellationResult::CancelledAndCleaned,
                ended.digest,
                ended.attempt,
            ),
        ));
        let execution = execute_before_release(
            &fake,
            case.provider(),
            &case.grant,
            &case.job(),
            &mut Cursor::new(Vec::new()),
        )?;
        assert_eq!(execution.spy1_bytes(), ended.spy1);
        assert_eq!(calls.lock().map(|seen| seen.len()).ok(), Some(2));
        Ok(())
    }
}
