//! Interrupt the exact staged runtime after observing a released adapter.

use std::fs::File;
use std::future::Future;
use std::io::{self, Cursor};
use std::os::unix::fs::MetadataExt as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver};
use std::time::{Duration, Instant};

use pos_reference::provider_transport::guest::{
    GuestCommitment, GuestExchange, GuestExecuteError, GuestExecuteJob, GuestInstantClock,
    GuestWaitError,
};
use pos_reference::sandbox_provider_protocol::{AdmittedSandboxProvider, SandboxExecuteRequest};
use zbus::proxy::CacheProperties;
use zbus::OwnedObjectPath;
use zbus_systemd::systemd1::{ManagerProxy, ServiceProxy, UnitProxy};

use super::{refused, ConformanceError, EXECUTE_WINDOW};
use crate::{MainProcess, SystemdTransientUnitTransport, TransientServiceUnitName};

const RUNTIME_UNIT: &str = "piglor-sandbox-runtime.service";
const MANAGER_WINDOW: Duration = Duration::from_secs(5);

pub(super) fn execute<Adapter>(
    client: &impl GuestExchange,
    admitted: &AdmittedSandboxProvider,
    grant: &GuestCommitment,
    job: &GuestExecuteJob<'_>,
    input: &mut Cursor<Vec<u8>>,
    (provider_pid, binary_digest): (u32, [u8; 32]),
    observe: impl Fn() -> Result<ManagerIdentity, ConformanceError> + Send,
    wait: impl FnOnce(&TransientServiceUnitName, &AtomicBool) -> Result<Adapter, ConformanceError>
        + Send,
) -> Result<[String; 3], ConformanceError> {
    SandboxExecuteRequest::from_canonical_cbor(job.spx1)
        .map_err(refused)
        .and_then(|request| {
            interrupt_exchange(
                request.attempt_id,
                EXECUTE_WINDOW.saturating_add(grant.watchdog),
                || RuntimeTarget::anchor(provider_pid, binary_digest, observe),
                RuntimeTarget::interrupt,
                wait,
                |granted| {
                    client.execute_observing_grant(
                        admitted,
                        grant,
                        job,
                        input,
                        (&GuestInstantClock::start(), EXECUTE_WINDOW),
                        granted,
                    )
                },
            )
        })
}

fn interrupt_exchange<Target: Send, Adapter, Execution>(
    attempt_id: [u8; 16],
    patience: Duration,
    anchor: impl FnOnce() -> Result<Target, ConformanceError> + Send,
    interrupt: impl FnOnce(Target, &AtomicBool) -> Result<Instant, ConformanceError> + Send,
    wait: impl FnOnce(&TransientServiceUnitName, &AtomicBool) -> Result<Adapter, ConformanceError>
        + Send,
    exchange: impl FnOnce(&mut dyn FnMut([u8; 32])) -> Result<Execution, GuestWaitError>,
) -> Result<[String; 3], ConformanceError> {
    let unit = TransientServiceUnitName::from_attempt_id(attempt_id).map_err(refused)?;
    let (notify, authenticated_grant) = sync_channel(1);
    let finished = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let target = scope
            .spawn(anchor)
            .join()
            .map_err(|_| refused("the runtime anchor stopped unexpectedly"))??;
        let exchange_finished = &finished;
        let worker = scope.spawn(move || {
            observe_release(
                &authenticated_grant,
                patience,
                || wait(&unit, exchange_finished),
                || interrupt(target, exchange_finished),
            )
        });
        let execution = exchange(&mut move |digest| {
            notify.try_send(digest).ok();
        });
        let ended_at = Instant::now();
        finished.store(true, Ordering::Release);
        let (agr1_digest, interrupted_at) = worker
            .join()
            .map_err(|_| refused("the runtime observer stopped unexpectedly"))??;
        require_unavailable(execution.err(), agr1_digest, (interrupted_at, ended_at))
            .map(|()| report_lines(attempt_id, agr1_digest))
    })
}

fn observe_release<Adapter>(
    authenticated_grant: &Receiver<[u8; 32]>,
    patience: Duration,
    wait: impl FnOnce() -> Result<Adapter, ConformanceError>,
    interrupt: impl FnOnce() -> Result<Instant, ConformanceError>,
) -> Result<([u8; 32], Instant), ConformanceError> {
    let agr1_digest = authenticated_grant
        .recv_timeout(patience)
        .map_err(refused)?;
    wait()
        .and_then(|_| interrupt())
        .map(|interrupted_at| (agr1_digest, interrupted_at))
}

fn require_unavailable(
    execution: Option<GuestWaitError>,
    agr1_digest: [u8; 32],
    (interrupted_at, ended_at): (Instant, Instant),
) -> Result<(), ConformanceError> {
    let Some(GuestWaitError::Execute(GuestExecuteError::TerminalUnavailable {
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
    Ok(())
}

fn report_lines(attempt_id: [u8; 16], agr1_digest: [u8; 32]) -> [String; 3] {
    [
        "execute\tprovider-died".to_owned(),
        format!("attempt\t{}", crate::hex::lower_hex(&attempt_id)),
        format!("agr1\t{}", crate::hex::lower_hex(&agr1_digest)),
    ]
}

struct RuntimeTarget<Observe> {
    process: MainProcess,
    identity: ManagerIdentity,
    executable: (u64, u64),
    observe: Observe,
}

impl<Observe: Fn() -> Result<ManagerIdentity, ConformanceError>> RuntimeTarget<Observe> {
    fn anchor(
        pid: u32,
        expected_digest: [u8; 32],
        observe: Observe,
    ) -> Result<Self, ConformanceError> {
        let identity = observe()?;
        identity.require_pid(pid)?;
        let process = MainProcess::open(pid).map_err(refused)?;
        let executable = installed_executable(&process, expected_digest)?;
        let target = Self {
            process,
            identity,
            executable,
            observe,
        };
        target.confirm_current().map(|()| target)
    }

    fn confirm_current(&self) -> Result<(), ConformanceError> {
        let executable = self
            .process
            .executable()
            .map_err(refused)
            .and_then(|file| file_identity(&file))?;
        let identity = (self.observe)()?;
        if (executable, &identity) == (self.executable, &self.identity) {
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
        self.process
            .signal_qualification_kill()
            .map_err(refused)
            .map(|()| interrupted_at)
    }
}

fn file_identity(file: &File) -> Result<(u64, u64), ConformanceError> {
    file.metadata()
        .map(|metadata| (metadata.dev(), metadata.ino()))
        .map_err(ConformanceError::Io)
}

fn installed_executable(
    process: &MainProcess,
    expected_digest: [u8; 32],
) -> Result<(u64, u64), ConformanceError> {
    let (identity, digest) = process
        .executable()
        .map_err(refused)
        .and_then(|mut executable| {
            file_identity(&executable).and_then(|identity| {
                let mut digest = blake3::Hasher::new();
                io::copy(&mut executable, &mut digest)
                    .map_err(ConformanceError::Io)
                    .map(|_| (identity, *digest.finalize().as_bytes()))
            })
        })?;
    if digest == expected_digest {
        Ok(identity)
    } else {
        Err(refused(
            "the runtime does not match its authenticated installation",
        ))
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct ManagerIdentity {
    path: OwnedObjectPath,
    pid: u32,
    invocation: [u8; 16],
}

impl ManagerIdentity {
    #[cfg(test)]
    pub(super) fn for_test(pid: u32, invocation: u8) -> Result<Self, String> {
        OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/qualified")
            .map_err(|error| error.to_string())
            .map(|path| Self {
                path,
                pid,
                invocation: [invocation; 16],
            })
    }

    fn require_pid(&self, pid: u32) -> Result<(), ConformanceError> {
        if self.pid == pid {
            Ok(())
        } else {
            Err(refused("the staged runtime unit has a different MainPID"))
        }
    }
}

pub(super) fn observe_runtime() -> Result<ManagerIdentity, ConformanceError> {
    observe_within(MANAGER_WINDOW, read_runtime())
}

fn observe_within(
    window: Duration,
    read: impl Future<Output = Result<ManagerIdentity, ConformanceError>>,
) -> Result<ManagerIdentity, ConformanceError> {
    crate::packaged_conformance::runtime().and_then(|runtime| {
        runtime.block_on(async {
            tokio::time::timeout(window, read)
                .await
                .map_err(refused)
                .and_then(std::convert::identity)
        })
    })
}

async fn read_runtime() -> Result<ManagerIdentity, ConformanceError> {
    read_over(
        SystemdTransientUnitTransport::connect_system()
            .await
            .map_err(refused),
        SystemdTransientUnitTransport::connection,
    )
    .await
}

async fn read_over<Transport>(
    transport: Result<Transport, ConformanceError>,
    connection: impl for<'a> Fn(&'a Transport) -> &'a zbus::Connection,
) -> Result<ManagerIdentity, ConformanceError> {
    let transport = transport?;
    let identity = read_manager_runtime(connection(&transport)).await;
    identity
}

async fn read_manager_runtime(
    connection: &zbus::Connection,
) -> Result<ManagerIdentity, ConformanceError> {
    let manager = ManagerProxy::new(connection).await.map_err(refused);
    let identity = and_then_async(manager, |manager| read_unit(connection, manager)).await;
    identity
}

async fn read_unit(
    connection: &zbus::Connection,
    manager: ManagerProxy<'_>,
) -> Result<ManagerIdentity, ConformanceError> {
    let path = manager
        .get_unit(RUNTIME_UNIT.to_owned())
        .await
        .map_err(refused);
    let identity = and_then_async(path, |path| read_proxies(connection, &manager, path)).await;
    identity
}

async fn read_proxies(
    connection: &zbus::Connection,
    manager: &ManagerProxy<'_>,
    path: OwnedObjectPath,
) -> Result<ManagerIdentity, ConformanceError> {
    let proxies = RuntimeProxies::new(connection, &path).await;
    let identity = and_then_async(proxies, |proxies| async move {
        proxies.stable_identity(manager, path).await
    })
    .await;
    identity
}

async fn and_then_async<Value, Next: Future<Output = Result<Answer, ConformanceError>>, Answer>(
    first: Result<Value, ConformanceError>,
    next: impl FnOnce(Value) -> Next,
) -> Result<Answer, ConformanceError> {
    match first {
        Ok(value) => next(value).await,
        Err(error) => Err(error),
    }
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
            .map_err(refused);
        let service = ServiceProxy::builder(connection)
            .path(path.clone())
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(refused);
        unit.and_then(|unit| service.map(|service| Self { unit, service }))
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
    use super::super::released;
    use super::super::tests::fake_exchange::{ends, execution, runtime_child, Case, FakeExchange};
    use super::*;
    use crate::test_fixtures::{peer_connections, TestResult};
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::os::unix::process::ExitStatusExt as _;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc::RecvTimeoutError;
    use std::sync::{Arc, Mutex};

    const PATH: &str = "/org/freedesktop/systemd1/unit/qualified";
    const ATTEMPT: [u8; 16] = [0x21; 16];
    const GRANT: [u8; 32] = [0x7e; 32];

    struct Manager {
        path: OwnedObjectPath,
        lookups: AtomicUsize,
        allowed: usize,
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
    impl Manager {
        fn get_unit(&self, name: &str) -> zbus::fdo::Result<OwnedObjectPath> {
            if name == RUNTIME_UNIT && self.lookups.fetch_add(1, Ordering::AcqRel) < self.allowed {
                Ok(self.path.clone())
            } else {
                Err(zbus::fdo::Error::UnknownObject(name.to_owned()))
            }
        }
    }

    struct Unit {
        invocations: Mutex<VecDeque<Vec<u8>>>,
        active: Option<&'static str>,
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
    impl Unit {
        #[zbus(property, name = "InvocationID")]
        fn invocation_id(&self) -> zbus::fdo::Result<Vec<u8>> {
            self.invocations
                .lock()
                .map_err(|_| zbus::fdo::Error::Failed("fixture identity lock poisoned".to_owned()))?
                .pop_front()
                .ok_or_else(|| {
                    zbus::fdo::Error::Failed("fixture has no more invocations".to_owned())
                })
        }

        #[zbus(property)]
        fn active_state(&self) -> zbus::fdo::Result<String> {
            self.active
                .map(str::to_owned)
                .ok_or_else(|| zbus::fdo::Error::Failed("fixture has no active state".to_owned()))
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

    fn itself(connection: &zbus::Connection) -> &zbus::Connection {
        connection
    }

    /// What the served manager, unit and service answer.
    struct Served {
        invocations: Vec<Vec<u8>>,
        pid: u32,
        active: Option<&'static str>,
        service: bool,
        lookups: usize,
    }

    impl Served {
        fn stable(pid: u32) -> Self {
            Self {
                invocations: vec![vec![0x22; 16]; 2],
                pid,
                active: Some("active"),
                service: true,
                lookups: 2,
            }
        }
    }

    async fn observed(served: Served) -> TestResult<Result<ManagerIdentity, ConformanceError>> {
        let manager = Manager {
            path: OwnedObjectPath::try_from(PATH)?,
            lookups: AtomicUsize::new(0),
            allowed: served.lookups,
        };
        let unit = Unit {
            invocations: Mutex::new(served.invocations.into()),
            active: served.active,
        };
        let (_server, connection) = peer_connections(|server| {
            let manager_and_unit = server
                .serve_at("/org/freedesktop/systemd1", manager)
                .serve_at(PATH, unit);
            if served.service {
                manager_and_unit.serve_at(PATH, Service { pid: served.pid })
            } else {
                manager_and_unit
            }
        })
        .await?;
        let identity = read_over(Ok(connection), itself).await;
        Ok(identity)
    }

    #[tokio::test]
    async fn the_runtime_target_requires_the_same_active_invocation() -> TestResult {
        let stable = observed(Served::stable(42)).await??;
        assert_eq!(stable.pid, 42);
        assert_eq!(stable.invocation, [0x22; 16]);
        assert!(stable.require_pid(42).is_ok());
        assert!(stable.require_pid(43).is_err());

        let valid = vec![0x22; 16];
        for (invocations, pid, state) in [
            (vec![valid.clone(), vec![0x33; 16]], 42, "active"),
            (vec![vec![1], valid.clone()], 42, "active"),
            (vec![vec![0; 16], vec![0; 16]], 42, "active"),
            (vec![valid.clone(), valid.clone()], 0, "active"),
            (vec![valid.clone(), valid], 42, "deactivating"),
        ] {
            let served = Served {
                invocations,
                active: Some(state),
                ..Served::stable(pid)
            };
            assert!(observed(served).await?.is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn every_step_of_the_manager_read_that_fails_is_the_failed_observation() -> TestResult {
        let broken = [
            Served {
                lookups: 0,
                ..Served::stable(42)
            },
            Served {
                lookups: 1,
                ..Served::stable(42)
            },
            Served {
                invocations: Vec::new(),
                ..Served::stable(42)
            },
            Served {
                invocations: vec![vec![0x22; 16]],
                ..Served::stable(42)
            },
            Served {
                service: false,
                ..Served::stable(42)
            },
            Served {
                active: None,
                ..Served::stable(42)
            },
        ];
        for served in broken {
            let failed = failure(observed(served).await?);
            assert!(
                failed.starts_with(&refusal("")) && failed.len() > refusal("").len(),
                "{failed}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_chained_step_runs_only_after_the_step_before_it_succeeded() {
        let ran = Cell::new(false);
        let skipped = and_then_async(Err::<u8, _>(refused("first")), |_| async {
            ran.set(true);
            Ok(1_u8)
        })
        .await;
        assert_eq!(failure(skipped), refusal("first"));
        assert!(!ran.get());
        let chained = and_then_async(Ok(2_u8), |value| async move { Ok(value + 1) }).await;
        assert_eq!(chained.ok(), Some(3));
    }

    #[tokio::test]
    async fn a_failed_connection_is_the_failed_observation() {
        let failure = read_over::<zbus::Connection>(Err(refused("no bus")), itself)
            .await
            .err()
            .map(|error| error.to_string());
        assert_eq!(failure, Some(refusal("no bus")));
    }

    fn refusal(text: &str) -> String {
        format!("the provider exchange could not be set up: {text}")
    }

    fn failure<T>(result: Result<T, ConformanceError>) -> String {
        result
            .err()
            .map_or_else(|| "succeeded".to_owned(), |error| error.to_string())
    }

    fn identity_of(pid: u32, invocation: u8) -> TestResult<ManagerIdentity> {
        Ok(ManagerIdentity {
            path: OwnedObjectPath::try_from(PATH)?,
            pid,
            invocation: [invocation; 16],
        })
    }

    #[test]
    fn the_observation_ends_with_the_read_or_its_window() -> TestResult {
        let read = observe_within(Duration::from_secs(5), async {
            identity_of(7, 1).map_err(refused)
        })?;
        assert_eq!((read.pid, read.invocation), (7, [1; 16]));
        let refused_read = observe_within(Duration::from_secs(5), async {
            Err(refused("manager down"))
        });
        assert_eq!(failure(refused_read), refusal("manager down"));
        let unfinished = observe_within(Duration::from_millis(20), std::future::pending());
        assert_eq!(failure(unfinished), refusal("deadline has elapsed"));
        Ok(())
    }

    #[test]
    fn a_host_without_the_staged_runtime_has_no_identity() {
        assert!(observe_runtime().is_err());
    }

    #[test]
    fn the_report_rows_name_the_attempt_and_the_grant() {
        assert_eq!(
            report_lines([0x1f; 16], [0xab; 32]),
            [
                "execute\tprovider-died".to_owned(),
                format!("attempt\t{}", "1f".repeat(16)),
                format!("agr1\t{}", "ab".repeat(32)),
            ]
        );
    }

    fn unavailable(agr1_digest: [u8; 32]) -> GuestWaitError {
        GuestWaitError::Execute(GuestExecuteError::TerminalUnavailable { agr1_digest })
    }

    #[test]
    fn only_a_terminal_that_became_unavailable_inside_the_interruption_is_accepted() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let outside = refusal("terminal became unavailable outside the interrupted exchange");
        let open = refusal("the interrupted runtime did not close the authorized exchange");
        assert!(require_unavailable(Some(unavailable(GRANT)), GRANT, (now, later)).is_ok());
        assert!(require_unavailable(Some(unavailable(GRANT)), GRANT, (now, now)).is_ok());
        assert_eq!(
            failure(require_unavailable(
                Some(unavailable(GRANT)),
                GRANT,
                (later, now)
            )),
            outside
        );
        assert_eq!(
            failure(require_unavailable(
                Some(unavailable([1; 32])),
                GRANT,
                (now, later)
            )),
            outside
        );
        for other in [
            None,
            Some(GuestWaitError::Execute(GuestExecuteError::BeforeAdmission)),
            Some(GuestWaitError::Execute(
                GuestExecuteError::EvidenceInvalid { agr1_digest: GRANT },
            )),
            Some(GuestWaitError::Refused(None)),
        ] {
            assert_eq!(
                failure(require_unavailable(other, GRANT, (now, later))),
                open
            );
        }
    }

    #[test]
    fn the_release_is_awaited_only_after_the_grant_and_the_interruption_follows_it() {
        let observe = |grant: Option<[u8; 32]>, adapter: bool, interrupts: bool| {
            let (notify, receiver) = sync_channel(1);
            if let Some(digest) = grant {
                notify.send(digest).ok();
            }
            let calls = Cell::new((0, 0));
            let at = Instant::now();
            let outcome = observe_release(
                &receiver,
                Duration::from_millis(20),
                || {
                    calls.set((calls.get().0 + 1, calls.get().1));
                    if adapter {
                        Ok(())
                    } else {
                        Err(refused("no adapter"))
                    }
                },
                || {
                    calls.set((calls.get().0, calls.get().1 + 1));
                    if interrupts {
                        Ok(at)
                    } else {
                        Err(refused("not interrupted"))
                    }
                },
            );
            (outcome, calls.get(), at, notify)
        };
        let (outcome, calls, at, _held) = observe(Some(GRANT), true, true);
        assert_eq!(outcome.ok(), Some((GRANT, at)));
        assert_eq!(calls, (1, 1));
        let (outcome, calls, _, _held) = observe(Some(GRANT), false, true);
        assert_eq!(failure(outcome), refusal("no adapter"));
        assert_eq!(calls, (1, 0));
        let (outcome, calls, _, _held) = observe(Some(GRANT), true, false);
        assert_eq!(failure(outcome), refusal("not interrupted"));
        assert_eq!(calls, (1, 1));
        let (outcome, calls, _, _held) = observe(None, true, true);
        assert_eq!(
            failure(outcome),
            refusal(&RecvTimeoutError::Timeout.to_string())
        );
        assert_eq!(calls, (0, 0));
    }

    #[test]
    fn a_closed_grant_channel_is_not_a_timeout() {
        let (notify, receiver) = sync_channel::<[u8; 32]>(1);
        drop(notify);
        let outcome = observe_release(
            &receiver,
            Duration::from_secs(5),
            || Ok(()),
            || Ok(Instant::now()),
        );
        assert_eq!(
            failure(outcome),
            refusal(&RecvTimeoutError::Disconnected.to_string())
        );
    }

    fn exchange_ending_with(
        digest: [u8; 32],
        released: Receiver<bool>,
    ) -> impl FnOnce(&mut dyn FnMut([u8; 32])) -> Result<(), GuestWaitError> {
        move |granted| {
            granted(digest);
            let before_exchange_ended = released.recv_timeout(Duration::from_secs(5)).ok();
            assert_eq!(before_exchange_ended, Some(false));
            Err(unavailable(digest))
        }
    }

    #[test]
    fn an_interrupted_exchange_reports_its_attempt_and_grant() -> TestResult {
        let (done, released) = sync_channel(1);
        let (units, waited) = sync_channel(1);
        let rows = interrupt_exchange(
            ATTEMPT,
            Duration::from_secs(5),
            || Ok(()),
            move |(), finished: &AtomicBool| {
                let at = Instant::now();
                done.send(finished.load(Ordering::Acquire)).ok();
                Ok(at)
            },
            move |unit: &TransientServiceUnitName, _: &AtomicBool| {
                units.send(unit.clone()).ok();
                Ok(())
            },
            exchange_ending_with(GRANT, released),
        )?;
        assert_eq!(rows, report_lines(ATTEMPT, GRANT));
        assert_eq!(
            waited.try_recv().ok(),
            TransientServiceUnitName::from_attempt_id(ATTEMPT).ok()
        );
        Ok(())
    }

    #[test]
    fn an_exchange_that_ended_other_than_by_the_interruption_is_refused() {
        let (done, released) = sync_channel(1);
        let outcome = interrupt_exchange(
            ATTEMPT,
            Duration::from_secs(5),
            || Ok(()),
            move |(), _: &AtomicBool| {
                done.send(false).ok();
                Ok(Instant::now())
            },
            |_: &TransientServiceUnitName, _: &AtomicBool| Ok(()),
            move |granted| {
                granted(GRANT);
                released.recv_timeout(Duration::from_secs(5)).ok();
                Ok::<_, GuestWaitError>(())
            },
        );
        assert_eq!(
            failure(outcome),
            refusal("the interrupted runtime did not close the authorized exchange")
        );
    }

    #[test]
    fn an_exchange_that_is_not_authorized_is_never_interrupted() {
        let calls = Mutex::new(Vec::new());
        let note = |what: &'static str| {
            calls.lock().map(|mut calls| calls.push(what)).ok();
        };
        let outcome = interrupt_exchange(
            ATTEMPT,
            Duration::from_secs(5),
            || Ok(()),
            |(), _: &AtomicBool| {
                note("interrupt");
                Ok(Instant::now())
            },
            |_: &TransientServiceUnitName, _: &AtomicBool| {
                note("wait");
                Ok(())
            },
            |_| {
                note("exchange");
                Err::<(), _>(GuestWaitError::Execute(GuestExecuteError::BeforeAdmission))
            },
        );
        assert_eq!(
            failure(outcome),
            refusal(&RecvTimeoutError::Disconnected.to_string())
        );
        assert_eq!(
            calls.lock().map(|calls| calls.clone()).ok(),
            Some(vec!["exchange"])
        );
    }

    #[test]
    fn an_exchange_that_outlasts_the_patience_for_its_grant_is_refused() {
        let outcome = interrupt_exchange(
            ATTEMPT,
            Duration::from_millis(20),
            || Ok(()),
            |(), _: &AtomicBool| Ok(Instant::now()),
            |_: &TransientServiceUnitName, _: &AtomicBool| Ok(()),
            |granted| {
                std::thread::sleep(Duration::from_millis(300));
                granted(GRANT);
                Err::<(), _>(unavailable(GRANT))
            },
        );
        assert_eq!(
            failure(outcome),
            refusal(&RecvTimeoutError::Timeout.to_string())
        );
    }

    #[test]
    fn an_anchor_that_fails_or_stops_ends_the_exchange_before_it_starts() {
        let exchanged = Cell::new(false);
        let exchange = |_: &mut dyn FnMut([u8; 32])| {
            exchanged.set(true);
            Ok::<_, GuestWaitError>(())
        };
        let failed = interrupt_exchange::<(), (), ()>(
            ATTEMPT,
            Duration::from_secs(5),
            || Err(refused("no anchor")),
            |(), _: &AtomicBool| Ok(Instant::now()),
            |_: &TransientServiceUnitName, _: &AtomicBool| Ok(()),
            exchange,
        );
        assert_eq!(failure(failed), refusal("no anchor"));
        let stopped = interrupt_exchange::<(), (), ()>(
            ATTEMPT,
            Duration::from_secs(5),
            || std::panic::resume_unwind(Box::new("the anchor panicked")),
            |(), _: &AtomicBool| Ok(Instant::now()),
            |_: &TransientServiceUnitName, _: &AtomicBool| Ok(()),
            |_| Ok(()),
        );
        assert_eq!(
            failure(stopped),
            refusal("the runtime anchor stopped unexpectedly")
        );
        let unnamed = interrupt_exchange::<(), (), ()>(
            [0; 16],
            Duration::from_secs(5),
            || Err(refused("anchored")),
            |(), _: &AtomicBool| Ok(Instant::now()),
            |_: &TransientServiceUnitName, _: &AtomicBool| Ok(()),
            |_| Ok(()),
        );
        assert_eq!(
            failure(unnamed),
            refusal(&crate::TransientServiceUnitNameError::ZeroAttemptId.to_string())
        );
        assert!(!exchanged.get());
    }

    #[test]
    fn an_observer_that_stops_ends_the_exchange() {
        let stopped = interrupt_exchange(
            ATTEMPT,
            Duration::from_secs(5),
            || Ok(()),
            |(), _: &AtomicBool| -> Result<Instant, ConformanceError> {
                std::panic::resume_unwind(Box::new("the observer panicked"))
            },
            |_: &TransientServiceUnitName, _: &AtomicBool| Ok(()),
            |granted| {
                granted(GRANT);
                Err::<(), _>(unavailable(GRANT))
            },
        );
        assert_eq!(
            failure(stopped),
            refusal("the runtime observer stopped unexpectedly")
        );
    }

    fn installed_digest(pid: u32) -> TestResult<[u8; 32]> {
        Ok(*blake3::hash(&std::fs::read(format!("/proc/{pid}/exe"))?).as_bytes())
    }

    fn observing(pid: u32) -> impl Fn() -> Result<ManagerIdentity, ConformanceError> {
        move || identity_of(pid, 5).map_err(refused)
    }

    #[test]
    fn the_runtime_is_anchored_to_the_installed_executable_and_the_reported_process() -> TestResult
    {
        let (child, pid) = runtime_child()?;
        let digest = installed_digest(pid)?;
        let target = RuntimeTarget::anchor(pid, digest, observing(pid))?;
        let metadata = std::fs::metadata(format!("/proc/{pid}/exe"))?;
        assert_eq!(
            target.executable,
            (
                std::os::unix::fs::MetadataExt::dev(&metadata),
                std::os::unix::fs::MetadataExt::ino(&metadata)
            )
        );
        assert_eq!(target.identity.pid, pid);
        assert!(target.confirm_current().is_ok());
        drop(child);
        Ok(())
    }

    #[test]
    fn an_anchor_is_refused_unless_everything_it_binds_agrees() -> TestResult {
        let (child, pid) = runtime_child()?;
        let digest = installed_digest(pid)?;
        assert_eq!(
            failure(RuntimeTarget::anchor(pid, digest, || Err(refused(
                "no manager"
            )))),
            refusal("no manager")
        );
        assert_eq!(
            failure(RuntimeTarget::anchor(pid, digest, observing(pid + 1))),
            refusal("the staged runtime unit has a different MainPID")
        );
        assert_eq!(
            failure(RuntimeTarget::anchor(pid, [0; 32], observing(pid))),
            refusal("the runtime does not match its authenticated installation")
        );
        let reads = Cell::new(0_u8);
        let changing = || {
            reads.set(reads.get() + 1);
            identity_of(pid, reads.get()).map_err(refused)
        };
        assert_eq!(
            failure(RuntimeTarget::anchor(pid, digest, changing)),
            refusal("the staged runtime changed before interruption")
        );
        assert_eq!(reads.get(), 2);
        let (gone, vanished) = runtime_child()?;
        drop(gone);
        assert!(RuntimeTarget::anchor(vanished, digest, observing(vanished)).is_err());
        drop(child);
        Ok(())
    }

    #[test]
    fn a_runtime_that_changed_or_exited_is_no_longer_current() -> TestResult {
        let (mut child, pid) = runtime_child()?;
        let digest = installed_digest(pid)?;
        let mut target = RuntimeTarget::anchor(pid, digest, observing(pid))?;
        target.executable.1 += 1;
        assert_eq!(
            failure(target.confirm_current()),
            refusal("the staged runtime changed before interruption")
        );
        target.executable.1 -= 1;
        assert!(target.confirm_current().is_ok());
        child.0.kill()?;
        child.0.wait()?;
        assert!(target.confirm_current().is_err());
        Ok(())
    }

    #[test]
    fn an_anchor_is_refused_when_the_manager_fails_while_confirming_the_process() -> TestResult {
        let (child, pid) = runtime_child()?;
        let digest = installed_digest(pid)?;
        let reads = Cell::new(0_u8);
        let failing = || {
            reads.set(reads.get() + 1);
            if reads.get() == 1 {
                identity_of(pid, 5).map_err(refused)
            } else {
                Err(refused("manager gone"))
            }
        };
        assert_eq!(
            failure(RuntimeTarget::anchor(pid, digest, failing)),
            refusal("manager gone")
        );
        assert_eq!(reads.get(), 2);
        drop(child);
        Ok(())
    }

    #[test]
    fn an_executable_that_cannot_be_read_does_not_match_its_installation() -> TestResult {
        let (mut child, pid) = runtime_child()?;
        let process = MainProcess::open(pid).map_err(refused)?;
        child.0.kill()?;
        child.0.wait()?;
        assert!(installed_executable(&process, [0; 32]).is_err());
        Ok(())
    }

    #[test]
    fn the_interruption_kills_the_confirmed_process_unless_the_exchange_already_ended() -> TestResult
    {
        let (mut child, pid) = runtime_child()?;
        let digest = installed_digest(pid)?;
        let ended = AtomicBool::new(true);
        let target = RuntimeTarget::anchor(pid, digest, observing(pid))?;
        assert_eq!(
            failure(target.interrupt(&ended)),
            refusal("the exchange ended before the runtime was interrupted")
        );
        assert!(child.0.try_wait()?.is_none());

        let target = RuntimeTarget::anchor(pid, digest, observing(pid))?;
        let before = Instant::now();
        let interrupted_at = target.interrupt(&AtomicBool::new(false))?;
        assert!(interrupted_at >= before && interrupted_at <= Instant::now());
        assert_eq!(
            child.0.wait()?.signal(),
            Some(rustix::process::Signal::KILL.as_raw())
        );
        Ok(())
    }

    #[test]
    fn a_runtime_that_changed_is_not_interrupted() -> TestResult {
        let (child, pid) = runtime_child()?;
        let digest = installed_digest(pid)?;
        let reads = Cell::new(0_u8);
        let changing = || {
            reads.set(reads.get() + 1);
            identity_of(pid, if reads.get() < 3 { 5 } else { 6 }).map_err(refused)
        };
        let target = RuntimeTarget::anchor(pid, digest, changing)?;
        assert_eq!(
            failure(target.interrupt(&AtomicBool::new(false))),
            refusal("the staged runtime changed before interruption")
        );
        drop(child);
        Ok(())
    }

    #[test]
    fn the_staged_runtime_is_killed_after_its_release_and_the_exchange_reports_it() -> TestResult {
        let case = Case::new(ATTEMPT)?;
        let (child, pid) = runtime_child()?;
        let digest = installed_digest(pid)?;
        let child = Arc::new(Mutex::new(child));
        let watched = Arc::clone(&child);
        let fake = FakeExchange::running(move |_, granted| {
            granted(GRANT);
            assert!(ends(&watched));
            Err(unavailable(GRANT))
        });
        let rows = execute(
            &fake,
            case.provider(),
            &case.grant,
            &case.job(),
            &mut Cursor::new(Vec::new()),
            (pid, digest),
            observing(pid),
            |_: &TransientServiceUnitName, _: &AtomicBool| Ok(()),
        )?;
        assert_eq!(rows, report_lines(ATTEMPT, GRANT));
        let status = child
            .lock()
            .map(|mut child| child.0.wait())
            .ok()
            .transpose()?;
        assert_eq!(
            status.and_then(|status| status.signal()),
            Some(rustix::process::Signal::KILL.as_raw())
        );
        Ok(())
    }

    #[test]
    fn a_request_that_is_not_an_spx1_is_never_exchanged() -> TestResult {
        let case = Case::new(ATTEMPT)?;
        let exchanged = Arc::new(AtomicBool::new(false));
        let witness = Arc::clone(&exchanged);
        let fake = FakeExchange::running(move |_, _| {
            witness.store(true, Ordering::Release);
            Ok(execution(b"unused"))
        });
        let job = GuestExecuteJob {
            evaluation: &case.evaluation,
            spx1: b"not an spx1",
        };
        let failed = execute(
            &fake,
            case.provider(),
            &case.grant,
            &job,
            &mut Cursor::new(Vec::new()),
            (1, [0; 32]),
            || Err(refused("unused")),
            |_: &TransientServiceUnitName, _: &AtomicBool| Ok(()),
        );
        assert!(failed.is_err());
        assert!(!exchanged.load(Ordering::Acquire));
        Ok(())
    }

    #[test]
    fn a_host_without_the_staged_runtime_stops_before_the_exchange() -> TestResult {
        let case = Case::new(ATTEMPT)?;
        let fake = FakeExchange::running(|_, _| Ok(execution(b"unused")));
        let failed = execute(
            &fake,
            case.provider(),
            &case.grant,
            &case.job(),
            &mut Cursor::new(Vec::new()),
            (std::process::id(), case.provider().manifest().binary_digest),
            observe_runtime,
            released::wait_for_adapter,
        );
        assert!(failed.is_err());
        Ok(())
    }
}
