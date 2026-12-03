//! Witness the authenticated attempt's adapter after `ReleaseV1`.

use std::io::Cursor;
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use pos_reference::provider_transport::guest::{
    GuestCommitment, GuestExecuteJob, GuestExecution, GuestInstantClock, GuestProviderClient,
};
use pos_reference::sandbox_provider_protocol::{AdmittedSandboxProvider, SandboxExecuteRequest};

use super::{refused, ConformanceError, EXECUTE_WINDOW};
use crate::{
    MainProcess, SystemdTransientUnitTransport, TransientServiceUnitName, UnitIdentitySource,
};

const ADAPTER_PATH: &str = "/adapter";
const RELEASE_WINDOW: Duration = Duration::from_mins(2);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

pub(super) fn execute<T: Send>(
    client: &GuestProviderClient,
    admitted: &AdmittedSandboxProvider,
    grant: &GuestCommitment,
    job: &GuestExecuteJob<'_>,
    input: &mut Cursor<Vec<u8>>,
    effect: impl FnOnce(MainProcess, [u8; 16], [u8; 32]) -> Result<T, ConformanceError> + Send,
) -> Result<(GuestExecution, T, [u8; 16]), ConformanceError> {
    let staged = SandboxExecuteRequest::from_canonical_cbor(job.spx1).map_err(refused)?;
    let attempt_id = staged.attempt_id;
    let unit = TransientServiceUnitName::from_attempt_id(attempt_id).map_err(refused)?;
    let (notify, authenticated_grant) = sync_channel(1);
    std::thread::scope(|scope| {
        let worker = scope.spawn(move || {
            let agr1_digest = authenticated_grant
                .recv_timeout(EXECUTE_WINDOW.saturating_add(grant.watchdog))
                .map_err(refused)?;
            let process = wait_for_adapter(&unit)?;
            effect(process, attempt_id, agr1_digest)
        });
        let execution = client.execute_observing_grant(
            admitted,
            grant,
            job,
            input,
            (&GuestInstantClock::start(), EXECUTE_WINDOW),
            move |digest| {
                notify.try_send(digest).ok();
            },
        );
        let effected = worker
            .join()
            .map_err(|_| refused("the released adapter observer stopped unexpectedly"))??;
        Ok((execution.map_err(refused)?, effected, attempt_id))
    })
}

pub(super) fn wait_for_adapter(
    unit: &TransientServiceUnitName,
) -> Result<MainProcess, ConformanceError> {
    let runtime = crate::packaged_conformance::runtime()?;
    runtime.block_on(async {
        tokio::time::timeout(RELEASE_WINDOW, async {
            let transport = SystemdTransientUnitTransport::connect_system()
                .await
                .map_err(refused)?;
            loop {
                if let Some(process) = adapter_is_main_process(&transport, unit).await {
                    return Ok(process);
                }
                tokio::time::sleep(POLL_INTERVAL).await;
            }
        })
        .await
        .map_err(|_| refused("the released adapter did not appear in its attempt unit"))?
    })
}

/// Bracket the retained process descriptor by reads of the same unit invocation.
async fn adapter_is_main_process(
    transport: &SystemdTransientUnitTransport,
    unit: &TransientServiceUnitName,
) -> Option<MainProcess> {
    let invocation = transport.invocation_id(unit).await.ok()?;
    let pid = transport.main_pid(unit).await.ok()?;
    let process = MainProcess::open(pid).ok()?;
    let executable = process.executable().ok()?;
    let image = crate::launcher::process_identity::descriptor_identity(executable)?;
    let adapter = process.adapter(ADAPTER_PATH).ok()?;
    if image != adapter || invocation == [0; 16] || !process.catches_termination().ok()? {
        return None;
    }
    let same_pid = transport.main_pid(unit).await.ok()? == pid;
    let same_invocation = transport.invocation_id(unit).await.ok()? == invocation;
    (same_pid && same_invocation).then_some(process)
}
