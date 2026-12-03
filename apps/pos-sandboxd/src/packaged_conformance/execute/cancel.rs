//! Cancel the exact running adapter witnessed by the guest selector.

use std::io::Cursor;
use std::time::Duration;

use pos_reference::provider_transport::guest::{
    GuestCommitment, GuestExecuteJob, GuestExecution, GuestProviderClient,
};
use pos_reference::sandbox_provider_protocol::{
    AdmittedSandboxProvider, AuthenticatedCancellation, SandboxCancellationResult,
    SandboxProviderResult, SandboxTerminalOutcome,
};

use super::{refused, released, ConformanceError};
const CONTROL_WINDOW: Duration = Duration::from_secs(30);

pub(super) fn execute(
    client: &GuestProviderClient,
    admitted: &AdmittedSandboxProvider,
    grant: &GuestCommitment,
    job: &GuestExecuteJob<'_>,
    input: &mut Cursor<Vec<u8>>,
) -> Result<GuestExecution, ConformanceError> {
    let (execution, cancellation, attempt_id) = released::execute(
        client,
        admitted,
        grant,
        job,
        input,
        |_, attempt_id, agr1_digest| cancel(client, admitted, attempt_id, agr1_digest),
    )?;
    check_cancelled(&execution, &cancellation, attempt_id)?;
    Ok(execution)
}

fn cancel(
    client: &GuestProviderClient,
    admitted: &AdmittedSandboxProvider,
    attempt_id: [u8; 16],
    agr1_digest: [u8; 32],
) -> Result<AuthenticatedCancellation, ConformanceError> {
    let identity = blake3::derive_key("PiglorOS.GuestCancellationFixture.v1", &attempt_id);
    let request_id = std::array::from_fn(|index| identity[index]);
    let nonce = std::array::from_fn(|index| identity[index + 16]);
    let (request, bytes) = admitted
        .cancel_request(request_id, nonce, attempt_id, agr1_digest)
        .map_err(refused)?;
    client
        .cancel(admitted, &request, &bytes, None, CONTROL_WINDOW)
        .map_err(refused)
}

fn check_cancelled(
    execution: &GuestExecution,
    cancellation: &AuthenticatedCancellation,
    attempt_id: [u8; 16],
) -> Result<(), ConformanceError> {
    let result =
        SandboxProviderResult::from_canonical_cbor(execution.spy1_bytes()).map_err(refused)?;
    let cancelled = cancellation.response();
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
