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
            released::wait_for_adapter(&unit, exchange_finished)?;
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
            format!("attempt\t{}", crate::hex::lower_hex(&request.attempt_id)),
            format!("agr1\t{}", crate::hex::lower_hex(&agr1_digest)),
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
        identity.require_pid(pid)?;
        let process = MainProcess::open(pid).map_err(refused)?;
        let executable = installed_executable(&process, expected_digest)?;
        let target = Self {
            process,
            identity,
            executable,
        };
        target.confirm_current().map(|()| target)
    }

    fn confirm_current(&self) -> Result<(), ConformanceError> {
        let executable = self.process.executable().map_err(refused)?.metadata()?;
        let identity = observe_runtime()?;
        if ((executable.dev(), executable.ino()), &identity) == (self.executable, &self.identity) {
            Ok(())
        } else {
            Err(refused("the staged runtime changed before interruption"))
        }
    }

    fn interrupt(self, exchange_finished: &AtomicBool) -> Result<Instant, ConformanceError> {
        self.confirm_current()?;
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

fn installed_executable(
    process: &MainProcess,
    expected_digest: [u8; 32],
) -> Result<(u64, u64), ConformanceError> {
    let mut executable = process.executable().map_err(refused)?;
    let metadata = executable.metadata()?;
    let mut digest = blake3::Hasher::new();
    io::copy(&mut executable, &mut digest)?;
    if digest.finalize().as_bytes() == &expected_digest {
        Ok((metadata.dev(), metadata.ino()))
    } else {
        Err(refused(
            "the runtime does not match its authenticated installation",
        ))
    }
}

#[derive(PartialEq, Eq)]
struct ManagerIdentity {
    path: OwnedObjectPath,
    pid: u32,
    invocation: [u8; 16],
}

impl ManagerIdentity {
    fn require_pid(&self, pid: u32) -> Result<(), ConformanceError> {
        if self.pid == pid {
            Ok(())
        } else {
            Err(refused("the staged runtime unit has a different MainPID"))
        }
    }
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
    let identity = read_manager_runtime(transport.connection()).await;
    identity
}

async fn read_manager_runtime(
    connection: &zbus::Connection,
) -> Result<ManagerIdentity, ConformanceError> {
    let manager = ManagerProxy::new(connection).await.map_err(refused)?;
    let path = manager
        .get_unit(RUNTIME_UNIT.to_owned())
        .await
        .map_err(refused)?;
    let proxies = RuntimeProxies::new(connection, &path).await?;
    let identity = proxies.stable_identity(&manager, path).await;
    identity
}

struct RuntimeProxies<'a> {
    unit: UnitProxy<'a>,
    service: ServiceProxy<'a>,
}

impl<'a> RuntimeProxies<'a> {
    async fn new(
        connection: &'a zbus::Connection,
        path: &OwnedObjectPath,
    ) -> Result<Self, ConformanceError> {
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
        Ok(Self { unit, service })
    }

    async fn sample(&self) -> Result<(u32, [u8; 16], String), ConformanceError> {
        let invocation = self.unit.invocation_id().await.map_err(refused)?;
        let invocation = invocation
            .try_into()
            .map_err(|_| refused("malformed runtime invocation ID"))?;
        let pid = self.service.main_pid().await.map_err(refused)?;
        let active = self.unit.active_state().await.map_err(refused)?;
        Ok((pid, invocation, active))
    }

    async fn stable_identity(
        &self,
        manager: &ManagerProxy<'_>,
        path: OwnedObjectPath,
    ) -> Result<ManagerIdentity, ConformanceError> {
        let first = self.sample().await?;
        let last = self.sample().await?;
        let current_path = manager
            .get_unit(RUNTIME_UNIT.to_owned())
            .await
            .map_err(refused)?;
        if (&first, &path) != (&last, &current_path) {
            return Err(refused("the staged runtime service changed invocation"));
        }
        let (pid, invocation, active) = first;
        require_active_invocation(pid, invocation, &active).map(|()| ManagerIdentity {
            path,
            pid,
            invocation,
        })
    }
}

fn require_active_invocation(
    pid: u32,
    invocation: [u8; 16],
    active: &str,
) -> Result<(), ConformanceError> {
    if pid != 0 && invocation != [0; 16] && active == "active" {
        Ok(())
    } else {
        Err(refused(
            "the staged runtime service has no active invocation",
        ))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::test_fixtures::{peer_connections, TestResult};
    use std::sync::Mutex;

    const PATH: &str = "/org/freedesktop/systemd1/unit/qualified";

    struct Manager {
        path: OwnedObjectPath,
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
    impl Manager {
        fn get_unit(&self, name: &str) -> zbus::fdo::Result<OwnedObjectPath> {
            if name == RUNTIME_UNIT {
                Ok(self.path.clone())
            } else {
                Err(zbus::fdo::Error::UnknownObject(name.to_owned()))
            }
        }
    }

    struct Unit {
        invocations: Mutex<std::array::IntoIter<Vec<u8>, 2>>,
        active: &'static str,
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
    impl Unit {
        #[zbus(property, name = "InvocationID")]
        fn invocation_id(&self) -> zbus::fdo::Result<Vec<u8>> {
            self.invocations
                .lock()
                .map_err(|_| zbus::fdo::Error::Failed("fixture identity lock poisoned".to_owned()))?
                .next()
                .ok_or_else(|| {
                    zbus::fdo::Error::Failed("fixture has no more invocations".to_owned())
                })
        }

        #[zbus(property)]
        fn active_state(&self) -> &str {
            self.active
        }
    }

    struct Service {
        pid: u32,
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Service")]
    impl Service {
        #[zbus(property, name = "MainPID")]
        fn main_pid(&self) -> u32 {
            self.pid
        }
    }

    async fn observed(
        first: Vec<u8>,
        last: Vec<u8>,
        pid: u32,
        active: &'static str,
    ) -> TestResult<Result<ManagerIdentity, ConformanceError>> {
        let manager = Manager {
            path: OwnedObjectPath::try_from(PATH)?,
        };
        let unit = Unit {
            invocations: Mutex::new([first, last].into_iter()),
            active,
        };
        let (_server, connection) = peer_connections(|server| {
            server
                .serve_at("/org/freedesktop/systemd1", manager)
                .serve_at(PATH, unit)
                .serve_at(PATH, Service { pid })
        })
        .await?;
        let identity = read_manager_runtime(&connection).await;
        Ok(identity)
    }

    #[tokio::test]
    async fn the_runtime_target_requires_the_same_active_invocation() -> TestResult {
        let valid = vec![0x22; 16];
        let stable = observed(valid.clone(), valid.clone(), 42, "active").await??;
        assert_eq!(stable.pid, 42);
        assert_eq!(stable.invocation, [0x22; 16]);
        assert!(stable.require_pid(42).is_ok());
        assert!(stable.require_pid(43).is_err());

        for (first, last, pid, state) in [
            (valid.clone(), vec![0x33; 16], 42, "active"),
            (vec![1], valid.clone(), 42, "active"),
            (vec![0; 16], vec![0; 16], 42, "active"),
            (valid.clone(), valid.clone(), 0, "active"),
            (valid.clone(), valid, 42, "deactivating"),
        ] {
            assert!(observed(first, last, pid, state).await?.is_err());
        }
        Ok(())
    }
}
