//! Revoke the provider after cancelling its running attempt.

use std::io::Cursor;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use pos_reference::provider_admission::test_support::ProviderRevocation;
use pos_reference::provider_transport::guest::{
    GuestCommitment, GuestExchange, GuestExecuteJob, GuestExecution,
};
use pos_reference::selector::installation::authority::AdmittedSelectorProvider;

use super::{cancel, refused, released, ConformanceError};
use crate::{MainProcess, TransientServiceUnitName};

const REVOCATION_WINDOW: Duration = Duration::from_secs(30);

/// Cancel the running attempt, as the selector does first when it revokes, then deliver the
/// acknowledged successor revocation snapshot to the provider's control socket.
///
/// The revocation follows the attempt's terminal records, because a revoked provider closes
/// every new execute connection.
pub(super) fn execute(
    client: &(impl GuestExchange + Sync),
    admitted: &AdmittedSelectorProvider,
    grant: &GuestCommitment,
    job: &GuestExecuteJob<'_>,
    input: &mut Cursor<Vec<u8>>,
    wait: impl FnOnce(&TransientServiceUnitName, &AtomicBool) -> Result<MainProcess, ConformanceError>
        + Send,
) -> Result<GuestExecution, ConformanceError> {
    let (attempt_id, _) = released::staged_unit(job.spx1)?;
    let execution = cancel::execute(client, admitted.provider(), grant, job, input, wait)?;
    revoke_provider(client, admitted, attempt_id).map(|()| execution)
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

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::sync::{Arc, Mutex};

    use pos_reference::provider_transport::guest::GuestRevocationError;
    use pos_reference::sandbox_provider_protocol::SandboxCancellationResult;

    use super::super::cancel::tests::{answering, cancelled, granting, Cancelled, TestResult};
    use super::super::tests::fake_exchange::{runtime_child, Case, FakeExchange};
    use super::*;

    type Seen = Arc<Mutex<Vec<Vec<[u8; 16]>>>>;

    fn revoking(
        ended: &Cancelled,
        outcome: Result<Vec<[u8; 16]>, GuestRevocationError>,
        seen: &Seen,
    ) -> FakeExchange {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(seen);
        granting(ended.spy1.clone())
            .cancelling(answering(
                SandboxCancellationResult::CancelledAndCleaned,
                ended.digest,
                ended.attempt,
                &requests,
            ))
            .revoking(move |revocation| {
                seen.lock()
                    .map(|mut seen| seen.push(revocation.required_attempts().to_vec()))
                    .ok();
                outcome.clone()
            })
    }

    fn run(fake: &FakeExchange, case: &Case, pid: u32) -> Result<GuestExecution, ConformanceError> {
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
    fn the_attempt_is_cancelled_and_then_the_provider_is_revoked_for_it() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let (_child, pid) = runtime_child()?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let fake = revoking(&ended, Ok(vec![ended.attempt]), &seen);
        let execution = run(&fake, &case, pid)?;
        assert_eq!(execution.spy1_bytes(), ended.spy1);
        assert_eq!(
            seen.lock().map(|seen| seen.clone()).ok(),
            Some(vec![vec![ended.attempt]])
        );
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
            let seen = Arc::new(Mutex::new(Vec::new()));
            let failed = run(&revoking(&ended, outcome, &seen), &case, pid);
            assert_eq!(
                failed.err().map(|error| error.to_string()),
                Some(format!("the provider exchange could not be set up: {text}"))
            );
        }
        Ok(())
    }

    #[test]
    fn a_provider_is_not_revoked_for_an_attempt_that_was_not_cancelled() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let (_child, pid) = runtime_child()?;
        let seen = Arc::new(Mutex::new(Vec::<()>::new()));
        let seen_by_fake = Arc::clone(&seen);
        let fake = granting(ended.spy1).revoking(move |_| {
            seen_by_fake.lock().map(|mut seen| seen.push(())).ok();
            Ok(Vec::new())
        });
        assert!(run(&fake, &case, pid).is_err());
        assert_eq!(seen.lock().map(|seen| seen.len()).ok(), Some(0));
        Ok(())
    }

    #[test]
    fn a_revocation_that_cannot_name_its_attempt_fails_before_the_exchange() -> TestResult {
        let ended = cancelled()?;
        let case = Case::new(ended.attempt)?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let fake = revoking(&ended, Ok(vec![ended.attempt]), &seen);
        assert!(revoke_provider(&fake, &case.selector, [0; 16]).is_err());
        assert_eq!(seen.lock().map(|seen| seen.len()).ok(), Some(0));
        Ok(())
    }

    #[test]
    fn a_spx1_that_names_no_attempt_fails_the_case_before_any_revocation() -> TestResult {
        let ended = cancelled()?;
        let mut case = Case::new(ended.attempt)?;
        let (_child, pid) = runtime_child()?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let fake = revoking(&ended, Ok(vec![ended.attempt]), &seen);
        case.spx1 = b"not an spx1".to_vec();
        assert!(run(&fake, &case, pid).is_err());
        assert_eq!(seen.lock().map(|seen| seen.len()).ok(), Some(0));
        Ok(())
    }
}
