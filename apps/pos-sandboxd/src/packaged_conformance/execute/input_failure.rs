//! Cause input EOF after authenticated admission in the dedicated guest case.

use std::cell::Cell;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use pos_reference::provider_transport::guest::{
    GuestCommitment, GuestExecuteJob, GuestExecution, GuestInstantClock, GuestProviderClient,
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
    client: &GuestProviderClient,
    admitted: &AdmittedSandboxProvider,
    grant: &GuestCommitment,
    job: &GuestExecuteJob<'_>,
    input: Cursor<Vec<u8>>,
) -> Result<GuestExecution, ConformanceError> {
    let authenticated = Cell::new(false);
    let mut input = WithheldInput {
        authenticated: &authenticated,
        staged: input,
    };
    client
        .execute_observing_grant(
            admitted,
            grant,
            job,
            &mut input,
            (&GuestInstantClock::start(), EXECUTE_WINDOW),
            |_| authenticated.set(true),
        )
        .map_err(refused)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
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
}
