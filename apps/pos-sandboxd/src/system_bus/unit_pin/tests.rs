//! The pin, the activation anchor and the terminal reads over one fake
//! manager connection (ADR-069 R9 §4.6.5 to §4.6.7).

use std::collections::VecDeque;
use std::error::Error;
use std::fs;
use std::sync::{Arc, Mutex};

use zbus::{fdo, OwnedObjectPath};

use super::*;
use crate::system_bus::test_support::peer_connections;
use crate::system_bus::SystemdStartJob;
use crate::{
    AttemptLimitEventCounter, CgroupRoot, StopPostObservation, SystemdManagerReadback,
    SystemdManagerReadbackOnlyProperty, SystemdServiceResult,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const UNIT_PATH: &str = "/org/freedesktop/systemd1/unit/attempt";
const ACTIVATED_US: u64 = 1_234_567;
const INVOCATION: [u8; 16] = [0x21; 16];

#[derive(Debug, Default)]
struct Bus {
    /// `RefUnit` and `UnrefUnit` calls, in order.
    calls: Vec<String>,
    refuse_ref: bool,
    /// How long a `RefUnit` reply is held back.
    ref_delay: Duration,
    refuse_unref: bool,
    /// How long an `UnrefUnit` reply is held back.
    unref_delay: Duration,
    /// Successive `ActiveState` reads; the last one repeats.
    states: VecDeque<String>,
    activated_us: u64,
    invocation: [u8; 16],
    result: &'static str,
    result_delay: Duration,
    /// `ExecMainCode` and `ExecMainStatus`.
    main_exit: (i32, i32),
    /// How often the service's `Result` was read.
    result_reads: usize,
    /// The unit's `SubState`.
    sub_state: &'static str,
    /// The service's `ControlPID`.
    control_pid: u32,
    /// The unit's `ActiveExitTimestampMonotonic`.
    exited_us: u64,
    /// The property whose reads fail.
    unreadable: Unreadable,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Unreadable {
    #[default]
    Nothing,
    SubState,
    ControlPid,
}

impl Bus {
    /// `value`, unless the bus makes `property` unreadable.
    fn readable<T: ToOwned + ?Sized>(
        &self,
        property: Unreadable,
        value: &T,
    ) -> fdo::Result<T::Owned> {
        if self.unreadable == property {
            Err(failed("unreadable"))
        } else {
            Ok(value.to_owned())
        }
    }
}

type Shared = Arc<Mutex<Bus>>;

fn failed(error: impl std::fmt::Display) -> fdo::Error {
    fdo::Error::Failed(error.to_string())
}

struct Manager(Shared);

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl Manager {
    async fn ref_unit(&self, name: &str) -> fdo::Result<()> {
        let (refused, delay) = {
            let mut bus = self.0.lock().map_err(failed)?;
            bus.calls.push(format!("ref {name}"));
            (bus.refuse_ref, bus.ref_delay)
        };
        tokio::time::sleep(delay).await;
        if refused {
            Err(fdo::Error::AccessDenied("ref refused".to_owned()))
        } else {
            Ok(())
        }
    }

    fn get_unit(&self, name: &str) -> fdo::Result<OwnedObjectPath> {
        self.0
            .lock()
            .map_err(failed)?
            .calls
            .push(format!("get {name}"));
        OwnedObjectPath::try_from(UNIT_PATH).map_err(failed)
    }

    async fn unref_unit(&self, name: &str) -> fdo::Result<()> {
        let (refused, delay) = {
            let mut bus = self.0.lock().map_err(failed)?;
            bus.calls.push(format!("unref {name}"));
            (bus.refuse_unref, bus.unref_delay)
        };
        tokio::time::sleep(delay).await;
        if refused {
            Err(fdo::Error::Failed("not referenced".to_owned()))
        } else {
            Ok(())
        }
    }
}

struct Unit(Shared);

#[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
impl Unit {
    #[zbus(property, name = "ActiveState")]
    fn active_state(&self) -> fdo::Result<String> {
        let mut bus = self.0.lock().map_err(failed)?;
        let state = if bus.states.len() > 1 {
            bus.states.pop_front()
        } else {
            bus.states.front().cloned()
        };
        state.ok_or_else(|| failed("no ActiveState"))
    }

    #[zbus(property, name = "InvocationID")]
    fn invocation_id(&self) -> fdo::Result<Vec<u8>> {
        Ok(self.0.lock().map_err(failed)?.invocation.to_vec())
    }

    #[zbus(property, name = "SubState")]
    fn sub_state(&self) -> fdo::Result<String> {
        let bus = self.0.lock().map_err(failed)?;
        bus.readable(Unreadable::SubState, bus.sub_state)
    }

    #[zbus(property, name = "ActiveEnterTimestampMonotonic")]
    fn active_enter_timestamp_monotonic(&self) -> fdo::Result<u64> {
        Ok(self.0.lock().map_err(failed)?.activated_us)
    }

    #[zbus(property, name = "ActiveExitTimestampMonotonic")]
    fn active_exit_timestamp_monotonic(&self) -> fdo::Result<u64> {
        Ok(self.0.lock().map_err(failed)?.exited_us)
    }
}

/// The unit's service: it exited with the bus's recorded main exit.
struct Service(Shared);

#[zbus::interface(name = "org.freedesktop.systemd1.Service")]
impl Service {
    #[zbus(property, name = "Result")]
    async fn result(&self) -> fdo::Result<String> {
        let (result, delay) = {
            let mut bus = self.0.lock().map_err(failed)?;
            bus.result_reads += 1;
            (bus.result, bus.result_delay)
        };
        tokio::time::sleep(delay).await;
        Ok(result.to_owned())
    }

    #[zbus(property, name = "ExecMainCode")]
    fn exec_main_code(&self) -> fdo::Result<i32> {
        Ok(self.0.lock().map_err(failed)?.main_exit.0)
    }

    #[zbus(property, name = "ExecMainStatus")]
    fn exec_main_status(&self) -> fdo::Result<i32> {
        Ok(self.0.lock().map_err(failed)?.main_exit.1)
    }

    #[zbus(property, name = "ControlPID")]
    fn control_pid(&self) -> fdo::Result<u32> {
        let bus = self.0.lock().map_err(failed)?;
        bus.readable(Unreadable::ControlPid, &bus.control_pid)
    }
}

/// A fake manager peer, its transport, and a bound cgroup whose sources are
/// all present.
struct Fixture {
    bus: Shared,
    _server: zbus::Connection,
    transport: SystemdTransientUnitTransport,
    started: SystemdVerifiedStart,
    cgroup: BoundAttemptCgroup,
    directory: std::path::PathBuf,
    _root: tempfile::TempDir,
}

const CGROUP_SOURCES: [(&str, &[u8]); 9] = [
    ("cgroup.kill", b"0"),
    ("memory.events.local", b"low 0\nmax 0\noom_kill 0\n"),
    ("memory.swap.events", b"max 0\nfail 0\n"),
    ("pids.events.local", b"max 0\n"),
    (
        "cpu.stat",
        b"usage_usec 9\nnr_throttled 0\nthrottled_usec 0\n",
    ),
    ("memory.max", b"max\n"),
    ("memory.swap.max", b"0\n"),
    ("pids.max", b"64\n"),
    ("cpu.max", b"50000 100000\n"),
];

/// The attempt's unit; the fake manager serves it at [`UNIT_PATH`].
fn unit_name() -> TestResult<TransientServiceUnitName> {
    Ok(TransientServiceUnitName::from_attempt_id([0x40; 16])?)
}

/// A temporary cgroup directory holding every source, and its path.
fn cgroup_directory() -> TestResult<(tempfile::TempDir, std::path::PathBuf)> {
    let root = tempfile::tempdir()?;
    let directory = root.path().join("attempt");
    fs::create_dir(&directory)?;
    std::iter::once(("cgroup.events", b"populated 0\n".as_slice()))
        .chain(CGROUP_SOURCES)
        .try_for_each(|(name, bytes)| fs::write(directory.join(name), bytes))?;
    Ok((root, directory))
}

/// The attempt cgroup bound beneath `root`.
fn bound(root: &tempfile::TempDir) -> TestResult<BoundAttemptCgroup> {
    let path = OwnedObjectPath::try_from(UNIT_PATH)?;
    let root = CgroupRoot::for_test(fs::File::open(root.path())?);
    Ok(
        BoundAttemptCgroup::open(root, unit_name()?, path, "/attempt".to_owned())?
            .invoked(INVOCATION),
    )
}

/// The verified start of the attempt's unit.
fn verified_start() -> TestResult<SystemdVerifiedStart> {
    let job = OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/7")?;
    Ok(SystemdVerifiedStart {
        unit_name: unit_name()?,
        job: SystemdStartJob(job),
        unit_path: OwnedObjectPath::try_from(UNIT_PATH)?,
        requested_readback: Vec::new(),
        manager_readback: SystemdManagerReadback::new(
            SystemdManagerReadbackOnlyProperty::RootImagePolicy,
            "",
        ),
        requested: Vec::new(),
    })
}

impl Fixture {
    async fn new(states: &[&str]) -> TestResult<Self> {
        let (root, directory) = cgroup_directory()?;
        let cgroup = bound(&root)?;
        let bus = Arc::new(Mutex::new(Bus {
            states: states.iter().map(|state| (*state).to_owned()).collect(),
            activated_us: ACTIVATED_US,
            invocation: INVOCATION,
            result: "success",
            main_exit: (1, 0),
            sub_state: "running",
            ..Bus::default()
        }));
        let (server, client) = peer_connections(|server| {
            server
                .serve_at("/org/freedesktop/systemd1", Manager(Arc::clone(&bus)))
                .serve_at(UNIT_PATH, Unit(Arc::clone(&bus)))
                .serve_at(UNIT_PATH, Service(Arc::clone(&bus)))
        })
        .await?;
        Ok(Self {
            bus,
            _server: server,
            transport: SystemdTransientUnitTransport { connection: client },
            started: verified_start()?,
            cgroup,
            directory,
            _root: root,
        })
    }

    fn calls(&self) -> TestResult<Vec<String>> {
        Ok(self.bus.lock().map_err(|_| "poisoned")?.calls.clone())
    }

    /// The calls once a release spawned on drop has had time to arrive.
    async fn settled_calls(&self) -> TestResult<Vec<String>> {
        tokio::time::sleep(10 * SETTLE_POLL).await;
        self.calls()
    }

    /// Once at least `count` calls arrived, or after five seconds.
    async fn reached(&self, count: usize) -> TestResult {
        tokio::time::timeout(Duration::from_secs(5), async {
            while self.calls()?.len() < count {
                tokio::time::sleep(SETTLE_POLL).await;
            }
            TestResult::Ok(())
        })
        .await?
    }

    /// The calls once at least `count` arrived, then settled.
    async fn calls_after(&self, count: usize) -> TestResult<Vec<String>> {
        self.reached(count).await?;
        self.settled_calls().await
    }

    fn set(&self, change: impl FnOnce(&mut Bus)) -> TestResult {
        change(&mut *self.bus.lock().map_err(|_| "poisoned")?);
        Ok(())
    }

    const fn unit(&self) -> &TransientServiceUnitName {
        &self.started.unit_name
    }

    async fn conclude(&self, started: Option<&SystemdVerifiedStart>) -> TerminalResources {
        let settle_by = Instant::now() + Duration::from_millis(200);
        self.transport
            .conclude(
                self.unit(),
                started.map(|started| (started, INVOCATION)),
                &self.cgroup,
                None,
                settle_by,
            )
            .await
    }
}

fn named(call: &str, unit: &TransientServiceUnitName) -> String {
    format!("{call} {}", unit.as_str())
}

#[tokio::test]
async fn the_unit_is_referenced_before_its_cgroup_is_bound() -> TestResult {
    let fixture = Fixture::new(&["inactive"]).await?;
    let bound = fixture
        .transport
        .pinned(fixture.unit(), async { Ok(7) })
        .await?;
    assert_eq!(bound, 7);
    assert_eq!(
        fixture.settled_calls().await?,
        [named("ref", fixture.unit())]
    );
    Ok(())
}

#[tokio::test]
async fn a_failed_bind_releases_the_reference_it_took() -> TestResult {
    let fixture = Fixture::new(&["inactive"]).await?;
    let bound = fixture
        .transport
        .pinned(fixture.unit(), async {
            Err::<(), _>(SystemdTransientUnitTransportError::CgroupUnitMismatch)
        })
        .await;
    assert!(matches!(
        bound,
        Err(SystemdTransientUnitTransportError::CgroupUnitMismatch)
    ));
    assert_eq!(
        fixture.settled_calls().await?,
        [named("ref", fixture.unit()), named("unref", fixture.unit())]
    );
    Ok(())
}

#[tokio::test]
async fn a_refused_reference_binds_nothing() -> TestResult {
    let fixture = Fixture::new(&["inactive"]).await?;
    fixture.set(|bus| bus.refuse_ref = true)?;
    let bound = fixture
        .transport
        .pinned(fixture.unit(), async {
            Err::<(), _>(SystemdTransientUnitTransportError::CgroupUnitMismatch)
        })
        .await;
    assert!(matches!(
        bound,
        Err(SystemdTransientUnitTransportError::UnitRef(_))
    ));
    assert_eq!(
        fixture.settled_calls().await?,
        [named("ref", fixture.unit())]
    );
    Ok(())
}

#[tokio::test]
async fn a_bind_cut_off_mid_way_releases_its_reference() -> TestResult {
    let fixture = Fixture::new(&["inactive"]).await?;
    let bind = std::future::pending::<TransportResult<()>>();
    let cut = tokio::time::timeout(
        Duration::from_millis(50),
        fixture.transport.pinned(fixture.unit(), bind),
    )
    .await;
    assert!(cut.is_err());
    // The release runs on a task over the same connection, exactly once.
    assert_eq!(
        fixture.calls_after(2).await?,
        [named("ref", fixture.unit()), named("unref", fixture.unit())]
    );
    Ok(())
}

#[tokio::test]
async fn a_reference_cut_off_before_its_reply_is_released() -> TestResult {
    let fixture = Fixture::new(&["inactive"]).await?;
    fixture.set(|bus| bus.ref_delay = Duration::from_secs(1))?;
    // Cut off once the manager holds the request, before its reply.
    tokio::select! {
        _ = fixture.transport.pinned(fixture.unit(), async { Ok(()) }) => {
            return Err("the reference was answered before it was cut off".into());
        }
        reached = fixture.reached(1) => reached?,
    }
    assert_eq!(
        fixture.calls_after(2).await?,
        [named("ref", fixture.unit()), named("unref", fixture.unit())]
    );
    Ok(())
}

#[tokio::test]
async fn a_release_cut_off_before_its_reply_is_sent_once() -> TestResult {
    let fixture = Fixture::new(&["inactive"]).await?;
    fixture.set(|bus| bus.unref_delay = Duration::from_secs(1))?;
    let (failing, failed) = tokio::sync::oneshot::channel();
    let bind = async move {
        failing.send(()).ok();
        Err::<(), _>(SystemdTransientUnitTransportError::CgroupUnitMismatch)
    };
    // Cut off at the first wait after the failed bind: the release.
    tokio::select! {
        biased;
        _ = fixture.transport.pinned(fixture.unit(), bind) => {
            return Err("the release was answered before it was cut off".into());
        }
        bound = tokio::time::timeout(Duration::from_secs(5), failed) => bound??,
    }
    assert_eq!(
        fixture.calls_after(2).await?,
        [named("ref", fixture.unit()), named("unref", fixture.unit())]
    );
    Ok(())
}

#[tokio::test]
async fn a_completed_bind_leaves_no_release_behind() -> TestResult {
    let fixture = Fixture::new(&["inactive"]).await?;
    let (pinned, unpinned) = (named("ref", fixture.unit()), named("unref", fixture.unit()));
    fixture
        .transport
        .pinned(fixture.unit(), async { Ok(()) })
        .await?;
    // A bound pin is kept: no release follows it.
    assert_eq!(
        fixture.settled_calls().await?,
        std::slice::from_ref(&pinned)
    );
    let failed = fixture
        .transport
        .pinned(fixture.unit(), async {
            Err::<(), _>(SystemdTransientUnitTransportError::CgroupUnitMismatch)
        })
        .await;
    assert!(failed.is_err());
    // A failed bind is released exactly once.
    assert_eq!(
        fixture.settled_calls().await?,
        [pinned.clone(), pinned, unpinned]
    );
    Ok(())
}

#[tokio::test]
async fn an_unbuildable_manager_proxy_neither_pins_nor_unpins() -> TestResult {
    let fixture = Fixture::new(&["inactive"]).await?;
    let unit = fixture.unit();
    assert!(matches!(
        pin_with(Err(zbus::Error::InvalidReply), unit).await,
        Err(SystemdTransientUnitTransportError::Proxy(_))
    ));
    assert!(matches!(
        unpin_with(Err(zbus::Error::InvalidReply), unit).await,
        Err(SystemdTransientUnitTransportError::Proxy(_))
    ));
    assert!(fixture.calls()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn the_release_evidence_is_the_activation_and_the_cgroup_before_release() -> TestResult {
    let fixture = Fixture::new(&["active"]).await?;
    let (activated, resources) = fixture
        .transport
        .release_resources(&fixture.started, &fixture.cgroup)
        .await?;
    assert_eq!(activated, ACTIVATED_US * NANOSECONDS_PER_MICROSECOND);
    assert_eq!(resources.activated_monotonic_ns(), activated);
    assert_eq!(
        resources
            .baseline()
            .counter(AttemptLimitEventCounter::PidsMax),
        0
    );
    assert_eq!(
        resources.effective().cgroup_identity(),
        resources.baseline().cgroup_identity()
    );
    Ok(())
}

#[tokio::test]
async fn the_execute_port_reads_the_same_evidence_through_the_bound_cgroup() -> TestResult {
    use crate::{UnitCgroup, UnitHost};

    let fixture = Fixture::new(&["active"]).await?;
    let (activated, resources) =
        UnitHost::release_evidence(&fixture.transport, &fixture.started, &fixture.cgroup).await?;
    assert_eq!(activated, resources.activated_monotonic_ns());
    // The kernel observation reads `cgroup.procs` through this descriptor.
    let held = rustix::fs::fstat(UnitCgroup::directory(&fixture.cgroup))?;
    let (device, inode) = UnitCgroup::identity(&fixture.cgroup);
    assert_eq!((held.st_dev, held.st_ino), (device, inode));
    Ok(())
}

#[tokio::test]
async fn an_unset_activation_is_missing_evidence() -> TestResult {
    let fixture = Fixture::new(&["active"]).await?;
    fixture.set(|bus| bus.activated_us = 0)?;
    let read = fixture
        .transport
        .release_resources(&fixture.started, &fixture.cgroup)
        .await;
    assert!(matches!(
        read,
        Err(SystemdTransientUnitTransportError::ActivationUnset)
    ));
    fixture.set(|bus| bus.activated_us = u64::MAX)?;
    let read = fixture
        .transport
        .release_resources(&fixture.started, &fixture.cgroup)
        .await;
    assert!(matches!(
        read,
        Err(SystemdTransientUnitTransportError::ActivationUnset)
    ));
    Ok(())
}

#[tokio::test]
async fn an_unreadable_activation_is_missing_evidence() -> TestResult {
    let mut fixture = Fixture::new(&["active"]).await?;
    fixture.started.unit_path = OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/gone")?;
    let read = fixture
        .transport
        .release_resources(&fixture.started, &fixture.cgroup)
        .await;
    assert!(matches!(
        read,
        Err(SystemdTransientUnitTransportError::PropertyReadback {
            property: "ActiveEnterTimestampMonotonic",
            ..
        })
    ));
    assert!(matches!(
        activated_with(Err(zbus::Error::InvalidReply)).await,
        Err(SystemdTransientUnitTransportError::ServiceProxy(_))
    ));
    Ok(())
}

#[tokio::test]
async fn unreadable_cgroup_sources_are_missing_evidence() -> TestResult {
    let fixture = Fixture::new(&["active"]).await?;
    fs::remove_file(fixture.directory.join("memory.max"))?;
    let read = fixture
        .transport
        .release_resources(&fixture.started, &fixture.cgroup)
        .await;
    assert!(matches!(
        read,
        Err(SystemdTransientUnitTransportError::EffectiveLimits(_))
    ));
    fs::remove_file(fixture.directory.join("pids.events.local"))?;
    let read = fixture
        .transport
        .release_resources(&fixture.started, &fixture.cgroup)
        .await;
    assert!(matches!(
        read,
        Err(SystemdTransientUnitTransportError::CgroupKernel(_))
    ));
    Ok(())
}

#[tokio::test]
async fn an_exited_unit_is_measured_read_and_then_unpinned() -> TestResult {
    let fixture = Fixture::new(&["inactive"]).await?;
    let work = fs::File::open("/dev/shm")?;
    let settle_by = Instant::now() + Duration::from_millis(200);
    let terminal = fixture
        .transport
        .conclude(
            fixture.unit(),
            Some((&fixture.started, INVOCATION)),
            &fixture.cgroup,
            Some(work),
            settle_by,
        )
        .await;
    let snapshot = terminal.terminal().as_ref().map_err(ToString::to_string)?;
    assert_eq!(snapshot.counter(AttemptLimitEventCounter::MemoryOomKill), 0);
    assert!(matches!(terminal.work_after(), Some(Ok(_))));
    let service = terminal.service().as_ref().map_err(ToString::to_string)?;
    assert_eq!(service.result(), SystemdServiceResult::Success);
    // A settled unit is read once, never polled to the deadline.
    assert_eq!(fixture.bus.lock().map_err(|_| "poisoned")?.result_reads, 1);
    assert!(terminal.unpinned().is_ok());
    assert_eq!(
        fixture.calls()?,
        [named("get", fixture.unit()), named("unref", fixture.unit())]
    );
    Ok(())
}

#[tokio::test]
async fn a_unit_held_in_stop_post_is_read_at_once() -> TestResult {
    let fixture = Fixture::new(&["deactivating"]).await?;
    fixture.set(|bus| bus.sub_state = "stop-post")?;
    let terminal = fixture.conclude(Some(&fixture.started)).await;
    assert!(terminal.service().is_ok());
    assert_eq!(fixture.bus.lock().map_err(|_| "poisoned")?.result_reads, 1);
    Ok(())
}

/// The held unit's cgroup lists the control process alone.
fn hold_cgroup(fixture: &Fixture, procs: &[u8]) -> TestResult {
    fs::write(fixture.directory.join("cgroup.procs"), procs)?;
    fs::write(
        fixture.directory.join("cgroup.stat"),
        b"nr_descendants 0\nnr_dying_descendants 0\n",
    )?;
    Ok(())
}

/// A fixture whose unit is held in its stop-post helper, changed by `change`.
async fn held(change: impl FnOnce(&mut Bus)) -> TestResult<Fixture> {
    let fixture = Fixture::new(&["deactivating"]).await?;
    fixture.set(|bus| {
        bus.sub_state = "stop-post";
        bus.control_pid = 77;
        change(bus);
    })?;
    Ok(fixture)
}

fn stop_post_of(terminal: &TerminalResources) -> TestResult<StopPostObservation> {
    let service = terminal.service().as_ref().map_err(ToString::to_string)?;
    Ok(service.stop_post().ok_or("no stop-post observation")?)
}

#[tokio::test]
async fn a_held_unit_is_captured_with_its_control_process_alone() -> TestResult {
    let fixture = held(|bus| bus.exited_us = 5).await?;
    hold_cgroup(&fixture, b"77\n")?;
    let settle_by = Instant::now() + Duration::from_millis(200);
    let work = Some(fs::File::open("/dev/shm")?);
    let started = Some((&fixture.started, INVOCATION));
    let concluded =
        fixture
            .transport
            .conclude(fixture.unit(), started, &fixture.cgroup, work, settle_by);
    let terminal = concluded.await;
    assert!(terminal.terminal().is_ok());
    assert!(matches!(terminal.work_after(), Some(Ok(_))));
    let stop_post = stop_post_of(&terminal)?;
    assert_eq!(stop_post.control_pid.get(), 77);
    assert_eq!(stop_post.active_exit_ns.get(), 5_000);
    Ok(())
}

#[tokio::test]
async fn a_held_unit_with_another_process_has_no_terminal_snapshot() -> TestResult {
    let fixture = Fixture::new(&["deactivating"]).await?;
    fixture.set(|bus| {
        bus.sub_state = "stop-post";
        bus.control_pid = 77;
    })?;
    hold_cgroup(&fixture, b"77\n78\n")?;
    let terminal = fixture.conclude(Some(&fixture.started)).await;
    assert!(matches!(
        terminal.terminal(),
        Err(crate::AttemptCgroupError::ControlProcessNotAlone)
    ));
    Ok(())
}

async fn control_pid_of(fixture: &Fixture) -> Option<std::num::NonZeroU32> {
    fixture.transport.control_pid(fixture.unit()).await
}

#[tokio::test]
async fn the_control_process_is_read_while_the_unit_is_held() -> TestResult {
    let fixture = held(|_| {}).await?;
    assert_eq!(
        control_pid_of(&fixture).await,
        std::num::NonZeroU32::new(77)
    );
    let host = crate::UnitHost::control_pid(&fixture.transport, fixture.unit()).await;
    assert_eq!(host, std::num::NonZeroU32::new(77));
    Ok(())
}

#[tokio::test]
async fn no_control_process_is_read_when_the_helper_has_none() -> TestResult {
    let fixture = held(|bus| bus.control_pid = 0).await?;
    assert_eq!(control_pid_of(&fixture).await, None);
    Ok(())
}

#[tokio::test]
async fn no_control_process_is_read_unless_the_unit_is_held() -> TestResult {
    let fixture = held(|bus| bus.sub_state = "running").await?;
    assert_eq!(control_pid_of(&fixture).await, None);
    Ok(())
}

#[tokio::test]
async fn no_control_process_is_read_from_an_unserved_unit() -> TestResult {
    let fixture = Fixture::new(&[]).await?;
    assert_eq!(control_pid_of(&fixture).await, None);
    Ok(())
}

#[tokio::test]
async fn an_unreadable_sub_state_leaves_no_control_process() -> TestResult {
    let fixture = held(|bus| bus.unreadable = Unreadable::SubState).await?;
    assert_eq!(control_pid_of(&fixture).await, None);
    Ok(())
}

#[tokio::test]
async fn an_unreadable_control_process_is_none() -> TestResult {
    let fixture = held(|bus| bus.unreadable = Unreadable::ControlPid).await?;
    assert_eq!(control_pid_of(&fixture).await, None);
    Ok(())
}

/// A manager that never answers leaves the control process unreadable once the bound passes.
#[tokio::test]
async fn a_silent_manager_leaves_the_control_process_unreadable() -> TestResult {
    let unit = TransientServiceUnitName::from_attempt_id([1; 16])?;
    let (_server, client) = peer_connections(|server| server).await?;
    let unserved = SystemdTransientUnitTransport { connection: client };
    let started = Instant::now();
    let read = tokio::time::timeout(
        Duration::from_secs(5),
        unserved.control_pid_within(&unit, Duration::from_millis(50)),
    )
    .await?;
    assert_eq!(read, None);
    assert!(started.elapsed() >= Duration::from_millis(50));
    Ok(())
}

/// A manager that never answers the release fails it once the bound passes.
#[tokio::test]
async fn a_silent_manager_fails_the_release_of_the_pin() -> TestResult {
    let unit = TransientServiceUnitName::from_attempt_id([1; 16])?;
    let (_server, client) = peer_connections(|server| server).await?;
    let unserved = SystemdTransientUnitTransport { connection: client };
    let started = Instant::now();
    let released = tokio::time::timeout(
        Duration::from_secs(5),
        unserved.unpin_within(&unit, Duration::from_millis(50)),
    )
    .await?;
    assert!(started.elapsed() >= Duration::from_millis(50));
    assert!(matches!(
        released,
        Err(SystemdTransientUnitTransportError::UnitUnref(_))
    ));
    Ok(())
}

#[tokio::test]
async fn an_unavailable_proxy_observes_nothing() -> TestResult {
    let fixture = Fixture::new(&["deactivating"]).await?;
    let refused = || zbus::Error::Failure("no proxy".to_owned());
    assert!(unit_path(Err(refused()), "unit".to_owned()).await.is_none());
    assert!(running_observation(Err(refused()), 1).await.is_none());
    let service = ServiceProxy::builder(&fixture.transport.connection)
        .path(OwnedObjectPath::try_from(UNIT_PATH)?)
        .cache_properties(CacheProperties::No)
        .build()
        .await;
    assert!(held_control_pid(Err(refused()), service).await.is_none());
    let state = UnitProxy::builder(&fixture.transport.connection)
        .path(OwnedObjectPath::try_from(UNIT_PATH)?)
        .cache_properties(CacheProperties::No)
        .build()
        .await;
    assert!(held_control_pid(state, Err(refused())).await.is_none());
    Ok(())
}

async fn running_at_release(fixture: &Fixture) -> TestResult<Option<RunningObservation>> {
    let released = fixture
        .transport
        .release_resources(&fixture.started, &fixture.cgroup)
        .await?;
    Ok(released.1.running())
}

#[tokio::test]
async fn a_running_unit_is_observed_at_the_release() -> TestResult {
    let fixture = Fixture::new(&["active"]).await?;
    fixture.set(|bus| bus.sub_state = "running")?;
    let running = running_at_release(&fixture).await?;
    let running = running.ok_or("no running observation")?;
    assert!(running.started_at_ns <= running.checked_at_ns);
    Ok(())
}

async fn assert_no_timeout_witness(fixture: &Fixture) {
    assert!(matches!(
        fixture
            .transport
            .release_resources(&fixture.started, &fixture.cgroup)
            .await,
        Err(SystemdTransientUnitTransportError::NoRunningTimeoutWitness)
    ));
}

#[tokio::test]
async fn a_unit_that_is_not_running_is_not_observed_running() -> TestResult {
    let fixture = Fixture::new(&["active"]).await?;
    fixture.set(|bus| bus.sub_state = "")?;
    assert_eq!(
        fixture.transport.observe_running(&fixture.started).await,
        None
    );
    assert_no_timeout_witness(&fixture).await;
    Ok(())
}

#[tokio::test]
async fn an_unreadable_sub_state_is_not_observed_running() -> TestResult {
    let fixture = Fixture::new(&["active"]).await?;
    fixture.set(|bus| {
        bus.sub_state = "running";
        bus.unreadable = Unreadable::SubState;
    })?;
    assert_eq!(
        fixture.transport.observe_running(&fixture.started).await,
        None
    );
    assert!(matches!(
        fixture
            .transport
            .release_resources(&fixture.started, &fixture.cgroup)
            .await,
        Err(SystemdTransientUnitTransportError::RunningTimeout(_))
    ));
    Ok(())
}

#[tokio::test]
async fn an_unserved_unit_is_not_observed_running() -> TestResult {
    let fixture = Fixture::new(&[]).await?;
    assert_eq!(
        fixture.transport.observe_running(&fixture.started).await,
        None
    );
    assert!(matches!(
        fixture
            .transport
            .release_resources(&fixture.started, &fixture.cgroup)
            .await,
        Err(SystemdTransientUnitTransportError::RunningTimeout(_))
    ));
    Ok(())
}

#[tokio::test]
async fn a_unit_that_settles_late_is_read_once_settled() -> TestResult {
    let fixture = Fixture::new(&["deactivating", "deactivating", "inactive"]).await?;
    let terminal = fixture.conclude(Some(&fixture.started)).await;
    assert!(terminal.service().is_ok());
    Ok(())
}

#[tokio::test]
async fn a_unit_that_never_settles_has_no_result() -> TestResult {
    let fixture = Fixture::new(&["deactivating"]).await?;
    let began = Instant::now();
    let terminal = fixture.conclude(Some(&fixture.started)).await;
    // The wait ends at its deadline (200 ms), leaving the rest of the stop
    // budget to the teardown.
    let waited = began.elapsed();
    assert!(waited >= Duration::from_millis(200));
    assert!(waited < Duration::from_millis(200) + 30 * SETTLE_POLL);
    assert!(matches!(
        terminal.service(),
        Err(TerminalServiceError::SettleDeadline)
    ));
    // The pin is released all the same, so the teardown can see it unloaded.
    assert!(terminal.unpinned().is_ok());
    Ok(())
}

#[tokio::test]
async fn a_pending_service_read_cannot_consume_the_teardown_window() -> TestResult {
    let fixture = Fixture::new(&["inactive"]).await?;
    fixture.set(|bus| bus.result_delay = Duration::from_secs(5))?;
    let terminal = tokio::time::timeout(
        Duration::from_secs(2),
        fixture.conclude(Some(&fixture.started)),
    )
    .await?;
    assert_eq!(fixture.bus.lock().map_err(|_| "poisoned")?.result_reads, 1);
    assert!(matches!(
        terminal.service(),
        Err(TerminalServiceError::SettleDeadline)
    ));
    assert!(terminal.unpinned().is_ok());
    assert_eq!(
        fixture.calls()?,
        [named("get", fixture.unit()), named("unref", fixture.unit())]
    );
    Ok(())
}

#[test]
fn a_result_received_at_the_deadline_is_too_late() {
    let completed_at = Instant::now();
    let read = || Some(Err(SystemdUnitResultError::InvocationMismatch));
    assert!(matches!(
        accept_settled_result(read(), completed_at, completed_at),
        Err(TerminalServiceError::SettleDeadline)
    ));
    assert!(matches!(
        accept_settled_result(read(), completed_at, completed_at + Duration::from_nanos(1)),
        Err(TerminalServiceError::Read(
            SystemdUnitResultError::InvocationMismatch
        ))
    ));
}

#[tokio::test]
async fn a_failure_before_a_verified_start_has_no_result_to_read() -> TestResult {
    let fixture = Fixture::new(&["inactive"]).await?;
    fixture.set(|bus| bus.refuse_unref = true)?;
    let terminal = fixture.conclude(None).await;
    assert!(matches!(
        terminal.service(),
        Err(TerminalServiceError::Unstarted)
    ));
    assert!(terminal.work_after().is_none());
    assert!(matches!(
        terminal.unpinned(),
        Err(SystemdTransientUnitTransportError::UnitUnref(_))
    ));
    Ok(())
}

/// R9 §4.6.7: the pin lives with the connection that took it. Once that
/// connection is lost, a successful unit may already be collected, so its
/// result is missing evidence; nothing reads it over another connection.
#[tokio::test]
async fn a_lost_connection_leaves_the_result_missing() -> TestResult {
    let fixture = Fixture::new(&["inactive"]).await?;
    fixture.transport.connection.clone().close().await?;
    let terminal = fixture.conclude(Some(&fixture.started)).await;
    assert!(matches!(
        terminal.service(),
        Err(TerminalServiceError::Read(_))
    ));
    assert!(terminal.unpinned().is_err());
    // The kernel counters do not depend on the connection.
    assert!(terminal.terminal().is_ok());
    Ok(())
}
