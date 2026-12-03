//! Interrupt the exact staged runtime after observing a released adapter.

use std::io::{self, Cursor};
use std::os::unix::fs::MetadataExt as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

use pos_reference::provider_transport::guest::{
    GuestCommitment, GuestExecuteError, GuestExecuteJob, GuestInstantClock, GuestProviderClient,
    GuestWaitError,
};
use pos_reference::sandbox_provider_protocol::{AdmittedSandboxProvider, SandboxExecuteRequest};
use zbus::proxy::CacheProperties;
use zbus::OwnedObjectPath;
use zbus_systemd::systemd1::{ManagerProxy, ServiceProxy, UnitProxy};

use super::{refused, released, ConformanceError, EXECUTE_WINDOW};
use crate::{MainProcess, SystemdTransientUnitTransport, TransientServiceUnitName};

const RUNTIME_UNIT: &str = "piglor-sandbox-runtime.service";
const MANAGER_WINDOW: Duration = Duration::from_secs(5);

pub(super) fn execute(
    client: &GuestProviderClient,
    admitted: &AdmittedSandboxProvider,
    grant: &GuestCommitment,
    job: &GuestExecuteJob<'_>,
    input: &mut Cursor<Vec<u8>>,
    provider_pid: u32,
) -> Result<[String; 3], ConformanceError> {
    let request = SandboxExecuteRequest::from_canonical_cbor(job.spx1).map_err(refused)?;
    let unit = TransientServiceUnitName::from_attempt_id(request.attempt_id).map_err(refused)?;
    let (notify, authenticated_grant) = sync_channel(1);
    let finished = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let target = scope
            .spawn(|| RuntimeTarget::anchor(provider_pid, admitted.manifest().binary_digest))
            .join()
            .map_err(|_| refused("the runtime anchor stopped unexpectedly"))??;
        let exchange_finished = &finished;
        let worker = scope.spawn(move || {
            let agr1_digest = authenticated_grant
                .recv_timeout(EXECUTE_WINDOW.saturating_add(grant.watchdog))
                .map_err(refused)?;
            released::wait_for_adapter(&unit)?;
            let interrupted_at = target.interrupt(exchange_finished)?;
            Ok::<_, ConformanceError>((agr1_digest, interrupted_at))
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
        let ended_at = Instant::now();
        finished.store(true, Ordering::Release);
        let (agr1_digest, interrupted_at) = worker
            .join()
            .map_err(|_| refused("the runtime observer stopped unexpectedly"))??;
        let Err(GuestWaitError::Execute(GuestExecuteError::TerminalUnavailable {
            agr1_digest: unavailable,
        })) = execution
        else {
            return Err(refused(
                "the interrupted runtime did not close the authorized exchange",
            ));
        };
        if unavailable != agr1_digest || ended_at < interrupted_at {
            return Err(refused(
                "terminal became unavailable outside the interrupted exchange",
            ));
        }
        Ok([
            "execute\tprovider-died".to_owned(),
            format!("attempt\t{}", crate::lower_hex(&request.attempt_id)),
            format!("agr1\t{}", crate::lower_hex(&agr1_digest)),
        ])
    })
}

struct RuntimeTarget {
    process: MainProcess,
    identity: ManagerIdentity,
    executable: (u64, u64),
}

impl RuntimeTarget {
    fn anchor(pid: u32, expected_digest: [u8; 32]) -> Result<Self, ConformanceError> {
        let identity = observe_runtime()?;
        if identity.pid != pid {
            return Err(refused("the staged runtime unit has a different MainPID"));
        }
        let process = MainProcess::open(pid).map_err(refused)?;
        let mut executable = process.executable().map_err(refused)?;
        let metadata = executable.metadata()?;
        let mut digest = blake3::Hasher::new();
        io::copy(&mut executable, &mut digest)?;
        if digest.finalize().as_bytes() != &expected_digest || observe_runtime()? != identity {
            return Err(refused(
                "the runtime does not match its authenticated installation",
            ));
        }
        Ok(Self {
            process,
            identity,
            executable: (metadata.dev(), metadata.ino()),
        })
    }

    fn interrupt(self, exchange_finished: &AtomicBool) -> Result<Instant, ConformanceError> {
        let executable = self.process.executable().map_err(refused)?.metadata()?;
        if self.executable != (executable.dev(), executable.ino())
            || observe_runtime()? != self.identity
        {
            return Err(refused("the staged runtime changed before interruption"));
        }
        let interrupted_at = Instant::now();
        if exchange_finished.load(Ordering::Acquire) {
            return Err(refused(
                "the exchange ended before the runtime was interrupted",
            ));
        }
        self.process.signal_qualification_kill().map_err(refused)?;
        Ok(interrupted_at)
    }
}

#[derive(PartialEq, Eq)]
struct ManagerIdentity {
    path: OwnedObjectPath,
    pid: u32,
    invocation: Vec<u8>,
}

fn observe_runtime() -> Result<ManagerIdentity, ConformanceError> {
    crate::packaged_conformance::runtime()?.block_on(async {
        tokio::time::timeout(MANAGER_WINDOW, read_runtime())
            .await
            .map_err(refused)?
    })
}

async fn read_runtime() -> Result<ManagerIdentity, ConformanceError> {
    let transport = SystemdTransientUnitTransport::connect_system()
        .await
        .map_err(refused)?;
    let connection = transport.connection();
    let manager = ManagerProxy::new(connection).await.map_err(refused)?;
    let name = RUNTIME_UNIT.to_owned();
    let path = manager.get_unit(name.clone()).await.map_err(refused)?;
    let unit = UnitProxy::builder(connection)
        .path(path.clone())
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .map_err(refused)?;
    let service = ServiceProxy::builder(connection)
        .path(path.clone())
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .map_err(refused)?;
    let invocation = unit.invocation_id().await.map_err(refused)?;
    let pid = service.main_pid().await.map_err(refused)?;
    if pid == 0
        || invocation.len() != 16
        || invocation == [0; 16]
        || unit.active_state().await.map_err(refused)? != "active"
        || service.main_pid().await.map_err(refused)? != pid
        || unit.invocation_id().await.map_err(refused)? != invocation
        || manager.get_unit(name).await.map_err(refused)? != path
    {
        return Err(refused(
            "the staged runtime service is not the same active invocation",
        ));
    }
    Ok(ManagerIdentity {
        path,
        pid,
        invocation,
    })
}
