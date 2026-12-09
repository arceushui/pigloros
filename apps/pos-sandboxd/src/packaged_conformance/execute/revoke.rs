//! Revoke the provider while its attempt is running.

use std::io::Cursor;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use pos_reference::provider_admission::test_support::ProviderRevocation;
use pos_reference::provider_transport::guest::{
    GuestAcknowledgement, GuestExchange, GuestExecution, GuestRevocationError,
};
use pos_reference::sandbox_provider_protocol::{SandboxProviderResult, SandboxTerminalOutcome};
use pos_reference::selector::installation::authority::AdmittedSelectorProvider;
use pos_reference::selector::SelectorBoundaryError;

use super::released::Exchange;
use super::{refused, released, ConformanceError};
use crate::hex::lower_hex;
use crate::{MainProcess, TransientServiceUnitName};

const REVOCATION_WINDOW: Duration = Duration::from_secs(30);
const EXCHANGE_WINDOW: Duration = Duration::from_secs(5);
const RETRY_PAUSE: Duration = Duration::from_millis(100);

/// What binds a cancellation to the revocation that caused it.
pub(super) struct Revoked {
    agr1: [u8; 32],
    request_id: [u8; 16],
    rca1: [u8; 32],
}

impl Revoked {
    /// The report row that names the grant, the RCU1 request and the authenticated RCA1.
    pub(super) fn row(&self) -> String {
        format!(
            "revoke\t{}\t{}\t{}\tcancelled",
            lower_hex(&self.agr1),
            lower_hex(&self.request_id),
            lower_hex(&self.rca1)
        )
    }
}

/// Deliver the acknowledged successor revocation snapshot to the provider's control socket
/// while the released attempt runs, and send no cancellation.
///
/// The attempt can only end cancelled because the revocation cancelled it. The result is the
/// attempt's terminal execution and the grant, revocation request and acknowledgement that the
/// cancellation is bound to.
pub(super) fn execute(
    exchange: &Exchange<'_, impl GuestExchange + Sync>,
    admitted: &AdmittedSelectorProvider,
    input: &mut Cursor<Vec<u8>>,
    wait: impl FnOnce(&TransientServiceUnitName, &AtomicBool) -> Result<MainProcess, ConformanceError>
        + Send,
) -> Result<(GuestExecution, Revoked), ConformanceError> {
    let client = exchange.client;
    released::execute(exchange, input, wait, |_, attempt_id, agr1_digest, _| {
        revoke_provider(client, admitted, attempt_id).map(|(request_id, rca1)| Revoked {
            agr1: agr1_digest,
            request_id,
            rca1,
        })
    })
    .and_then(|(execution, revoked, attempt_id)| {
        bound(&execution, attempt_id).map(|()| (execution, revoked))
    })
}

fn revoke_provider(
    client: &impl GuestExchange,
    admitted: &AdmittedSelectorProvider,
    attempt_id: [u8; 16],
) -> Result<([u8; 16], [u8; 32]), ConformanceError> {
    let revocation = ProviderRevocation::of_provider(admitted, &[attempt_id]).map_err(refused)?;
    let acknowledged =
        revoke_until(client, (admitted, &revocation), REVOCATION_WINDOW).map_err(refused)?;
    if acknowledged.attempts == [attempt_id] {
        Ok((revocation.request_id(), acknowledged.digest))
    } else {
        Err(refused(
            "the acknowledgement does not report the running attempt cancelled",
        ))
    }
}

/// Send the one revocation until the provider acknowledges it or `window` passes.
///
/// The provider bounds a control exchange, and a live attempt takes longer than that to cancel
/// and clean up. The identical revocation is resent while the selector is unavailable, until it
/// is answered or the window passes. Every other failure is final, and no exchange or pause
/// outlasts the window.
fn revoke_until(
    client: &impl GuestExchange,
    (admitted, revocation): (&AdmittedSelectorProvider, &ProviderRevocation),
    window: Duration,
) -> Result<GuestAcknowledgement, GuestRevocationError> {
    let deadline = Instant::now() + window;
    loop {
        let timeout = remaining(deadline).min(EXCHANGE_WINDOW);
        let outcome = client.revoke(admitted.provider(), revocation, timeout);
        let pause = remaining(deadline).min(RETRY_PAUSE);
        if !selector_unavailable(&outcome) || pause.is_zero() {
            return outcome;
        }
        std::thread::sleep(pause);
    }
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

const fn selector_unavailable(
    outcome: &Result<GuestAcknowledgement, GuestRevocationError>,
) -> bool {
    matches!(
        outcome,
        Err(GuestRevocationError::Unreachable(
            SelectorBoundaryError::SelectorUnavailable
        ))
    )
}

fn bound(execution: &GuestExecution, attempt_id: [u8; 16]) -> Result<(), ConformanceError> {
    let result =
        SandboxProviderResult::from_canonical_cbor(execution.spy1_bytes()).map_err(refused)?;
    if (result.attempt_id, result.outcome) == (attempt_id, SandboxTerminalOutcome::Cancelled) {
        Ok(())
    } else {
        Err(refused(
            "the revocation did not end the running attempt cancelled",
        ))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::sync::{Arc, Mutex};

    use pos_reference::provider_transport::guest::GuestWaitError;
    use pos_reference::sandbox_provider_protocol::SandboxCancellationResult;

    use super::super::cancel::tests::{answering, cancelled, granting, Cancelled, TestResult};
    use super::super::tests::fake_exchange::{
        acknowledged, execution, runtime_child, Case, FakeExchange, RCA1_DIGEST,
    };
    use super::*;

    type Seen = Arc<Mutex<Vec<Vec<[u8; 16]>>>>;
    type Cancels = Arc<Mutex<Vec<([u8; 16], [u8; 32])>>>;

    fn revoking(
        ended: &Cancelled,
        outcome: Result<GuestAcknowledgement, GuestRevocationError>,
        (seen, cancels): (&Seen, &Cancels),
    ) -> FakeExchange {
        let seen = Arc::clone(seen);
        granting(ended.spy1.clone())
            .cancelling(answering(
                SandboxCancellationResult::CancelledAndCleaned,
                ended.digest,
                ended.attempt,
                cancels,
            ))
            .revoking(move |revocation, _| {
                seen.lock()
                    .map(|mut seen| seen.push(revocation.required_attempts().to_vec()))
                    .ok();
                outcome.clone()
            })
    }

    fn run(
        fake: &FakeExchange,
        case: &Case,
        pid: u32,
    ) -> Result<(GuestExecution, Revoked), ConformanceError> {
        execute(
            &case.exchange(fake),
            &case.selector,
            &mut Cursor::new(Vec::new()),
            |_: &TransientServiceUnitName, _: &AtomicBool| MainProcess::open(pid).map_err(refused),
        )
    }

    #[test]
    fn the_running_attempt_is_revoked_without_any_cancellation_request() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let (_child, pid) = runtime_child()?;
        let (seen, cancels) = (Seen::default(), Cancels::default());
        let fake = revoking(
            &ended,
            Ok(acknowledged(&[ended.attempt])),
            (&seen, &cancels),
        );
        let (execution, revoked) = run(&fake, &case, pid)?;
        assert_eq!(execution.spy1_bytes(), ended.spy1);
        let request = ProviderRevocation::of_provider(&case.selector, &[ended.attempt])
            .map_err(|error| error.to_string())?
            .request_id();
        assert_eq!(
            revoked.row(),
            format!(
                "revoke\t{}\t{}\t{}\tcancelled",
                lower_hex(&[0x5e; 32]),
                lower_hex(&request),
                lower_hex(&RCA1_DIGEST)
            )
        );
        assert_eq!(
            seen.lock().map(|seen| seen.clone()).ok(),
            Some(vec![vec![ended.attempt]])
        );
        assert_eq!(cancels.lock().map(|seen| seen.len()).ok(), Some(0));
        Ok(())
    }

    #[test]
    fn an_acknowledgement_of_another_attempt_set_or_none_fails_the_case() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let (_child, pid) = runtime_child()?;
        for (outcome, text) in [
            (
                Ok(acknowledged(&[])),
                "the acknowledgement does not report the running attempt cancelled".to_owned(),
            ),
            (
                Err(GuestRevocationError::Rejected),
                GuestRevocationError::Rejected.to_string(),
            ),
        ] {
            let (seen, cancels) = (Seen::default(), Cancels::default());
            let failed = run(&revoking(&ended, outcome, (&seen, &cancels)), &case, pid);
            assert_eq!(
                failed.err().map(|error| error.to_string()),
                Some(format!("the provider exchange could not be set up: {text}"))
            );
        }
        Ok(())
    }

    fn counting(
        sent: &Arc<Mutex<Vec<Duration>>>,
        answers: Vec<Result<GuestAcknowledgement, GuestRevocationError>>,
    ) -> FakeExchange {
        let (sent, answers) = (Arc::clone(sent), Mutex::new(answers));
        FakeExchange::running(|_, _| Err(GuestWaitError::Refused(None))).revoking(
            move |_, timeout| {
                sent.lock().map(|mut sent| sent.push(timeout)).ok();
                answers
                    .lock()
                    .map_or(Err(GuestRevocationError::Rejected), |mut answers| {
                        answers.remove(0)
                    })
            },
        )
    }

    fn unavailable() -> GuestRevocationError {
        GuestRevocationError::Unreachable(SelectorBoundaryError::SelectorUnavailable)
    }

    #[test]
    fn an_unavailable_selector_is_resent_until_acknowledged() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let revocation = ProviderRevocation::of_provider(&case.selector, &[ended.attempt])
            .map_err(|error| error.to_string())?;
        let sent = Arc::new(Mutex::new(Vec::new()));
        let fake = counting(
            &sent,
            vec![
                Err(unavailable()),
                Err(unavailable()),
                Ok(acknowledged(&[ended.attempt])),
            ],
        );
        let answered = revoke_until(&fake, (&case.selector, &revocation), Duration::from_mins(1));
        assert_eq!(answered, Ok(acknowledged(&[ended.attempt])));
        assert_eq!(sent.lock().map(|sent| sent.len()).ok(), Some(3));
        let timeouts = sent.lock().map(|sent| sent.clone()).unwrap_or_default();
        assert!(timeouts.iter().all(|timeout| *timeout == EXCHANGE_WINDOW));
        Ok(())
    }

    #[test]
    fn the_window_bounds_the_resends() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let revocation = ProviderRevocation::of_provider(&case.selector, &[ended.attempt])
            .map_err(|error| error.to_string())?;
        let sent = Arc::new(Mutex::new(Vec::new()));
        let fake = counting(&sent, vec![Err(unavailable()); 1000]);
        let started = Instant::now();
        let answered = revoke_until(
            &fake,
            (&case.selector, &revocation),
            Duration::from_millis(250),
        );
        assert_eq!(answered, Err(unavailable()));
        assert!(started.elapsed() < Duration::from_secs(2));
        let timeouts = sent.lock().map(|sent| sent.clone()).unwrap_or_default();
        assert!(timeouts.len() > 1);
        assert!(timeouts
            .iter()
            .all(|timeout| *timeout <= Duration::from_millis(250)));
        let fake = counting(&sent, vec![Err(unavailable())]);
        assert_eq!(
            revoke_until(&fake, (&case.selector, &revocation), Duration::ZERO),
            Err(unavailable())
        );
        Ok(())
    }

    #[test]
    fn every_other_failure_is_final_with_no_resend() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let revocation = ProviderRevocation::of_provider(&case.selector, &[ended.attempt])
            .map_err(|error| error.to_string())?;
        for failure in [
            GuestRevocationError::Rejected,
            GuestRevocationError::Unreachable(SelectorBoundaryError::ArtifactInvalid),
            GuestRevocationError::Unreachable(SelectorBoundaryError::Io),
        ] {
            let sent = Arc::new(Mutex::new(Vec::new()));
            let fake = counting(&sent, vec![Err(failure.clone())]);
            let answered =
                revoke_until(&fake, (&case.selector, &revocation), Duration::from_secs(5));
            assert_eq!(answered, Err(failure));
            assert_eq!(sent.lock().map(|sent| sent.len()).ok(), Some(1));
        }
        Ok(())
    }

    #[test]
    fn an_attempt_that_the_revocation_did_not_end_cancelled_fails_the_case() -> TestResult {
        let ended = cancelled()?;
        assert!(bound(&execution(&ended.spy1), ended.attempt).is_ok());
        assert!(bound(&execution(&ended.spy1), [9; 16]).is_err());
        assert!(bound(&execution(b"not an spy1"), ended.attempt).is_err());
        Ok(())
    }

    #[test]
    fn a_revocation_that_cannot_name_its_attempt_fails_before_the_exchange() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let (seen, cancels) = (Seen::default(), Cancels::default());
        let fake = revoking(
            &ended,
            Ok(acknowledged(&[ended.attempt])),
            (&seen, &cancels),
        );
        assert!(revoke_provider(&fake, &case.selector, [0; 16]).is_err());
        assert_eq!(seen.lock().map(|seen| seen.len()).ok(), Some(0));
        Ok(())
    }

    #[test]
    fn a_spx1_that_names_no_attempt_fails_the_case_before_any_revocation() -> TestResult {
        let ended = cancelled()?;
        let mut case = Case::new(ended.attempt)?;
        let (_child, pid) = runtime_child()?;
        let (seen, cancels) = (Seen::default(), Cancels::default());
        let fake = revoking(
            &ended,
            Ok(acknowledged(&[ended.attempt])),
            (&seen, &cancels),
        );
        case.spx1 = b"not an spx1".to_vec();
        assert!(run(&fake, &case, pid).is_err());
        assert_eq!(seen.lock().map(|seen| seen.len()).ok(), Some(0));
        Ok(())
    }
}
