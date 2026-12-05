//! Cancel the exact running adapter witnessed by the guest selector.

use std::fmt::Display;
use std::io::Cursor;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use pos_reference::provider_transport::guest::{
    GuestCommitment, GuestExchange, GuestExecuteJob, GuestExecution,
};
use pos_reference::sandbox_provider_protocol::{
    AdmittedSandboxProvider, AuthenticatedCancellation, SandboxCancelResponse,
    SandboxCancellationResult, SandboxProviderResult, SandboxTerminalOutcome,
};

use super::{refused, released, ConformanceError};
use crate::{MainProcess, TransientServiceUnitName};
const CONTROL_WINDOW: Duration = Duration::from_secs(30);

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
        |_, attempt_id, agr1_digest| cancel(client, admitted, attempt_id, agr1_digest),
    )
    .and_then(|(execution, cancellation, attempt_id)| {
        check_cancelled(execution.spy1_bytes(), cancellation.response(), attempt_id)
            .map(|()| execution)
    })
}

fn cancel(
    client: &impl GuestExchange,
    admitted: &AdmittedSandboxProvider,
    attempt_id: [u8; 16],
    agr1_digest: [u8; 32],
) -> Result<AuthenticatedCancellation, ConformanceError> {
    let (request_id, nonce) = fixture_ids(attempt_id);
    submit(
        admitted.cancel_request(request_id, nonce, attempt_id, agr1_digest),
        |request, bytes| client.cancel(admitted, request, bytes, None, CONTROL_WINDOW),
    )
}

fn fixture_ids(attempt_id: [u8; 16]) -> ([u8; 16], [u8; 16]) {
    let identity = blake3::derive_key("PiglorOS.GuestCancellationFixture.v1", &attempt_id);
    (
        std::array::from_fn(|index| identity[index]),
        std::array::from_fn(|index| identity[index + 16]),
    )
}

fn submit<Request, Answer, Refusal: Display, Failure: Display>(
    request: Result<(Request, Vec<u8>), Refusal>,
    send: impl FnOnce(&Request, &[u8]) -> Result<Answer, Failure>,
) -> Result<Answer, ConformanceError> {
    request
        .map_err(refused)
        .and_then(|(request, bytes)| send(&request, &bytes).map_err(refused))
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
mod tests {
    use std::cell::Cell;
    use std::error::Error;

    use std::sync::{Arc, Mutex};

    use super::super::tests::fake_exchange::{execution, runtime_child, Case, FakeExchange};
    use super::*;
    use crate::RetainedResponse;
    use pos_reference::provider_transport::guest::{GuestControlError, GuestRefusal};
    use pos_reference::sandbox_provider_protocol::{SandboxCancelRequest, TerminalEvidenceCheck};

    type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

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
        let derived = blake3::derive_key("PiglorOS.GuestCancellationFixture.v1", &attempt);
        let (request_id, nonce) = fixture_ids(attempt);
        assert_eq!(request_id[..], derived[..16]);
        assert_eq!(nonce[..], derived[16..]);
        assert_ne!(fixture_ids([8; 16]), (request_id, nonce));
    }

    #[test]
    fn a_refused_request_is_never_sent_and_a_failed_send_is_refused() {
        let calls = Cell::new(0);
        let send = |request: &u8, bytes: &[u8]| {
            calls.set(calls.get() + 1);
            if bytes == b"send fails" {
                Err("transport down")
            } else {
                Ok((*request, bytes.len()))
            }
        };
        let no_request: Result<(u8, Vec<u8>), &str> = Err("no request");
        assert_eq!(
            submit(no_request, send)
                .err()
                .map(|error| error.to_string()),
            Some("the provider exchange could not be set up: no request".to_owned())
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(
            submit(Ok::<_, &str>((7, b"send fails".to_vec())), send)
                .err()
                .map(|error| error.to_string()),
            Some("the provider exchange could not be set up: transport down".to_owned())
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(
            submit(Ok::<_, &str>((7, b"bytes".to_vec())), send).ok(),
            Some((7, 5))
        );
        assert_eq!(calls.get(), 2);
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

    type Requests = Arc<Mutex<Vec<([u8; 16], [u8; 32])>>>;

    struct Cancelled {
        spy1: Vec<u8>,
        attempt: [u8; 16],
        digest: [u8; 32],
    }

    fn cancelled() -> TestResult<Cancelled> {
        let retained = RetainedResponse::withdrawn_for_test()?;
        let spy1 = retained.response().result.to_vec();
        let result = SandboxProviderResult::from_canonical_cbor(&spy1)?;
        Ok(Cancelled {
            attempt: result.attempt_id,
            digest: result.result_digest(),
            spy1,
        })
    }

    fn granting(spy1: Vec<u8>) -> FakeExchange {
        FakeExchange::running(move |_, granted| {
            granted(GRANT);
            Ok(execution(&spy1))
        })
    }

    fn answering(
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
}
