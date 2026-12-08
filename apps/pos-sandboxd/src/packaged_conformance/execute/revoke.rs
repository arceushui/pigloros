//! Revoke the provider while its attempt is running.

use std::io::Cursor;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use pos_reference::provider_admission::test_support::ProviderRevocation;
use pos_reference::provider_transport::guest::{
    GuestCommitment, GuestExchange, GuestExecuteJob, GuestExecution,
};
use pos_reference::sandbox_provider_protocol::{SandboxProviderResult, SandboxTerminalOutcome};
use pos_reference::selector::installation::authority::AdmittedSelectorProvider;

use super::{refused, released, ConformanceError};
use crate::{MainProcess, TransientServiceUnitName};

const REVOCATION_WINDOW: Duration = Duration::from_secs(30);

/// Deliver the acknowledged successor revocation snapshot to the provider's control socket
/// while the released attempt runs, and send no cancellation.
///
/// The attempt can only end cancelled because the revocation cancelled it. The result is the
/// attempt's terminal execution and the digest of the grant that the cancellation is bound to.
pub(super) fn execute(
    client: &(impl GuestExchange + Sync),
    admitted: &AdmittedSelectorProvider,
    grant: &GuestCommitment,
    job: &GuestExecuteJob<'_>,
    input: &mut Cursor<Vec<u8>>,
    wait: impl FnOnce(&TransientServiceUnitName, &AtomicBool) -> Result<MainProcess, ConformanceError>
        + Send,
) -> Result<(GuestExecution, [u8; 32]), ConformanceError> {
    released::execute(
        client,
        admitted.provider(),
        grant,
        job,
        input,
        wait,
        |_, attempt_id, agr1_digest, _| {
            revoke_provider(client, admitted, attempt_id).map(|()| agr1_digest)
        },
    )
    .and_then(|(execution, agr1_digest, attempt_id)| {
        bound(&execution, attempt_id).map(|()| (execution, agr1_digest))
    })
}

fn revoke_provider(
    client: &impl GuestExchange,
    admitted: &AdmittedSelectorProvider,
    attempt_id: [u8; 16],
) -> Result<(), ConformanceError> {
    let revocation = ProviderRevocation::of_provider(admitted, &[attempt_id]).map_err(refused)?;
    let cancelled = client
        .revoke(admitted.provider(), &revocation, REVOCATION_WINDOW)
        .map_err(refused)?;
    if cancelled == [attempt_id] {
        Ok(())
    } else {
        Err(refused(
            "the acknowledgement does not report the running attempt cancelled",
        ))
    }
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

    use pos_reference::provider_transport::guest::GuestRevocationError;
    use pos_reference::sandbox_provider_protocol::SandboxCancellationResult;

    use super::super::cancel::tests::{answering, cancelled, granting, Cancelled, TestResult};
    use super::super::tests::fake_exchange::{execution, runtime_child, Case, FakeExchange};
    use super::*;

    type Seen = Arc<Mutex<Vec<Vec<[u8; 16]>>>>;
    type Cancels = Arc<Mutex<Vec<([u8; 16], [u8; 32])>>>;

    fn revoking(
        ended: &Cancelled,
        outcome: Result<Vec<[u8; 16]>, GuestRevocationError>,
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
            .revoking(move |revocation| {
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
    ) -> Result<(GuestExecution, [u8; 32]), ConformanceError> {
        execute(
            fake,
            &case.selector,
            &case.grant,
            &case.job(),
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
        let fake = revoking(&ended, Ok(vec![ended.attempt]), (&seen, &cancels));
        let (execution, agr1) = run(&fake, &case, pid)?;
        assert_eq!(execution.spy1_bytes(), ended.spy1);
        assert_eq!(agr1, [0x5e; 32]);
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
                Ok(Vec::new()),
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
        let fake = revoking(&ended, Ok(vec![ended.attempt]), (&seen, &cancels));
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
        let fake = revoking(&ended, Ok(vec![ended.attempt]), (&seen, &cancels));
        case.spx1 = b"not an spx1".to_vec();
        assert!(run(&fake, &case, pid).is_err());
        assert_eq!(seen.lock().map(|seen| seen.len()).ok(), Some(0));
        Ok(())
    }
}
