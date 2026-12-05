//! Cause input EOF after authenticated admission in the dedicated guest case.

use std::cell::Cell;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use pos_reference::provider_transport::guest::{
    GuestCommitment, GuestExchange, GuestExecuteJob, GuestExecution, GuestInstantClock,
};
use pos_reference::sandbox_provider_protocol::AdmittedSandboxProvider;

use super::{refused, ConformanceError, EXECUTE_WINDOW};

struct WithheldInput<'a> {
    authenticated: &'a Cell<bool>,
    staged: Cursor<Vec<u8>>,
}

impl Read for WithheldInput<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.authenticated.get() {
            Ok(0)
        } else {
            self.staged.read(buffer)
        }
    }
}

impl Seek for WithheldInput<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.staged.seek(from)
    }
}

pub(super) fn execute(
    client: &impl GuestExchange,
    admitted: &AdmittedSandboxProvider,
    grant: &GuestCommitment,
    job: &GuestExecuteJob<'_>,
    input: Cursor<Vec<u8>>,
) -> Result<GuestExecution, ConformanceError> {
    withheld_after_grant(input, |input, granted| {
        client
            .execute_observing_grant(
                admitted,
                grant,
                job,
                input,
                (&GuestInstantClock::start(), EXECUTE_WINDOW),
                granted,
            )
            .map_err(refused)
    })
}

fn withheld_after_grant<T>(
    input: Cursor<Vec<u8>>,
    exchange: impl FnOnce(&mut WithheldInput<'_>, &mut dyn FnMut([u8; 32])) -> T,
) -> T {
    let authenticated = Cell::new(false);
    let mut input = WithheldInput {
        authenticated: &authenticated,
        staged: input,
    };
    exchange(&mut input, &mut |_| authenticated.set(true))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::super::tests::fake_exchange::{execution, Case, FakeExchange, TestResult};
    use super::*;

    #[test]
    fn withholding_input_after_admission_leaves_the_staged_stream_intact() -> io::Result<()> {
        let authenticated = Cell::new(false);
        let mut input = WithheldInput {
            authenticated: &authenticated,
            staged: Cursor::new(b"input".to_vec()),
        };
        let mut bytes = Vec::new();
        input.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"input");
        authenticated.set(true);
        input.seek(SeekFrom::Start(0))?;
        assert_eq!(input.read(&mut [0; 5])?, 0);
        assert_eq!(input.staged.position(), 0);
        Ok(())
    }

    #[test]
    fn the_input_is_served_until_the_grant_is_authenticated_and_then_ends() -> io::Result<()> {
        let outcome =
            withheld_after_grant(Cursor::new(b"staged input".to_vec()), |input, granted| {
                let mut before = [0; 6];
                input.read_exact(&mut before)?;
                granted([9; 32]);
                let mut after = [0; 6];
                let ended = input.read(&mut after)?;
                input.seek(SeekFrom::Start(0))?;
                let mut again = [0; 6];
                let still_ended = input.read(&mut again)?;
                Ok::<_, io::Error>((before, ended, after, still_ended, input.staged.position()))
            })?;
        assert_eq!(outcome, (*b"staged", 0, [0; 6], 0, 0));
        Ok(())
    }

    #[test]
    fn an_exchange_that_never_authenticates_reads_all_of_its_input() -> io::Result<()> {
        let bytes = withheld_after_grant(Cursor::new(b"all of it".to_vec()), |input, _| {
            let mut bytes = Vec::new();
            input.read_to_end(&mut bytes).map(|_| bytes)
        })?;
        assert_eq!(bytes, b"all of it");
        Ok(())
    }

    #[test]
    fn the_exchange_loses_its_input_once_the_grant_is_authenticated() -> TestResult {
        let case = Case::new([0x41; 16])?;
        let seen = Arc::new(Mutex::new(None));
        let recorded = Arc::clone(&seen);
        let fake = FakeExchange::running(move |input, granted| {
            let mut before = [0; 4];
            input.read_exact(&mut before).ok();
            granted([1; 32]);
            let mut after = [0; 4];
            let ended = input.read(&mut after).ok();
            recorded
                .lock()
                .map(|mut seen| *seen = Some((before, ended)))
                .ok();
            Ok(execution(b"result"))
        });
        let executed = execute(
            &fake,
            case.provider(),
            &case.grant,
            &case.job(),
            Cursor::new(b"staged".to_vec()),
        )?;
        assert_eq!(executed.spy1_bytes(), b"result");
        assert_eq!(
            seen.lock().map(|seen| *seen).ok().flatten(),
            Some((*b"stag", Some(0)))
        );
        Ok(())
    }

    #[test]
    fn a_failed_exchange_is_refused() -> TestResult {
        let case = Case::new([0x41; 16])?;
        let fake = FakeExchange::running(|_, _| {
            Err(pos_reference::provider_transport::guest::GuestWaitError::Refused(None))
        });
        let failed = execute(
            &fake,
            case.provider(),
            &case.grant,
            &case.job(),
            Cursor::new(Vec::new()),
        );
        assert_eq!(
            failed.err().map(|error| error.to_string()),
            Some(
                "the provider exchange could not be set up: provider refused the execute: None"
                    .to_owned()
            )
        );
        Ok(())
    }
}
