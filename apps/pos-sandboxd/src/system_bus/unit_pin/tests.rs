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
    AttemptLimitEventCounter, CgroupRoot, SystemdManagerReadback,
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
    /// `ExecMainCode` and `ExecMainStatus`.
    main_exit: (i32, i32),
    /// How often the service's `Result` was read.
    result_reads: usize,
    /// The unit's `SubState`.
    sub_state: &'static str,
    /// The read that fails: `"lookup"` for `GetUnit`, `"sub_state"` for the `SubState` property.
    refuse: Option<&'static str>,
    /// The attempt cgroup's `cgroup.kill`, and what it held when the pin was released and when the
    /// service result was read: the kill that ends the hold must come after both.
    kill_file: Option<std::path::PathBuf>,
    kill_at_unref: Vec<u8>,
    kill_at_result: Vec<u8>,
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
        let mut bus = self.0.lock().map_err(failed)?;
        bus.calls.push(format!("get {name}"));
        if bus.refuse == Some("lookup") {
            Err(fdo::Error::Failed("no such unit".to_owned()))
        } else {
            OwnedObjectPath::try_from(UNIT_PATH).map_err(failed)
        }
    }

    async fn unref_unit(&self, name: &str) -> fdo::Result<()> {
        let (refused, delay) = {
            let mut bus = self.0.lock().map_err(failed)?;
            bus.calls.push(format!("unref {name}"));
            bus.kill_at_unref = bus
                .kill_file
                .as_ref()
                .and_then(|file| fs::read(file).ok())
                .unwrap_or_default();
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
        if bus.refuse == Some("sub_state") {
            Err(failed("no SubState"))
        } else {
            Ok(bus.sub_state.to_owned())
        }
    }

    #[zbus(property, name = "ActiveEnterTimestampMonotonic")]
    fn active_enter_timestamp_monotonic(&self) -> fdo::Result<u64> {
        Ok(self.0.lock().map_err(failed)?.activated_us)
    }
}

/// The unit's service: it exited with the bus's recorded main exit.
struct Service(Shared);

#[zbus::interface(name = "org.freedesktop.systemd1.Service")]
impl Service {
    #[zbus(property, name = "Result")]
    fn result(&self) -> fdo::Result<String> {
        let mut bus = self.0.lock().map_err(failed)?;
        bus.result_reads += 1;
        bus.kill_at_result = bus
            .kill_file
            .as_ref()
            .and_then(|file| fs::read(file).ok())
            .unwrap_or_default();
        Ok(bus.result.to_owned())
    }

    #[zbus(property, name = "ExecMainCode")]
    fn exec_main_code(&self) -> fdo::Result<i32> {
        Ok(self.0.lock().map_err(failed)?.main_exit.0)
    }

    #[zbus(property, name = "ExecMainStatus")]
    fn exec_main_status(&self) -> fdo::Result<i32> {
        Ok(self.0.lock().map_err(failed)?.main_exit.1)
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
    Ok(BoundAttemptCgroup::open(
        root,
        unit_name()?,
        path,
        "/attempt".to_owned(),
    )?)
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
            kill_file: Some(directory.join("cgroup.kill")),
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
    assert_eq!(fixture.calls()?, [named("unref", fixture.unit())]);
    Ok(())
}

/// The counters, the result and the pin are taken while the `ExecStopPost=` hold keeps the cgroup,
/// and only then is the hold ended: the kill is the last thing `conclude` does, so neither the
/// result read nor the release of the pin saw it.
#[tokio::test]
async fn the_hold_is_ended_after_the_terminal_evidence_was_read() -> TestResult {
    let fixture = Fixture::new(&["deactivating"]).await?;
    fixture.set(|bus| bus.sub_state = "stop-post")?;
    assert_eq!(fs::read(fixture.directory.join("cgroup.kill"))?, b"0");
    let terminal = fixture.conclude(Some(&fixture.started)).await;
    assert!(terminal.terminal().is_ok());
    assert!(terminal.service().is_ok());
    assert!(terminal.unpinned().is_ok());
    assert_eq!(fs::read(fixture.directory.join("cgroup.kill"))?, b"1");
    let bus = fixture.bus.lock().map_err(|_| "poisoned")?;
    assert_eq!(bus.kill_at_result, b"0");
    assert_eq!(bus.kill_at_unref, b"0");
    drop(bus);
    assert_eq!(fixture.calls()?, [named("unref", fixture.unit())]);
    Ok(())
}

/// Only a unit that is `deactivating` holds anything: a finished unit has no hold, a unit still in
/// its main phase is not ended here, and a read that failed says nothing about the unit, so the
/// hold is ended.
#[tokio::test]
async fn the_hold_is_ended_only_for_a_unit_that_may_still_hold() -> TestResult {
    for (states, sub_state, refuse, killed) in [
        (&["inactive"][..], "dead", None, false),
        (&["failed"][..], "failed", None, false),
        (&["active"][..], "running", None, false),
        (&["deactivating"][..], "stop-post", None, true),
        (&["deactivating"][..], "final-sigterm", None, true),
        (&["deactivating"][..], "stop-post", Some("sub_state"), true),
    ] {
        let fixture = Fixture::new(states).await?;
        fixture.set(|bus| {
            bus.sub_state = sub_state;
            bus.refuse = refuse;
        })?;
        fixture.conclude(Some(&fixture.started)).await;
        let expected: &[u8] = if killed { b"1" } else { b"0" };
        assert_eq!(
            fs::read(fixture.directory.join("cgroup.kill"))?,
            expected,
            "{states:?} {sub_state} {refuse:?}"
        );
    }
    Ok(())
}

/// A unit that moves from `deactivating` to `inactive` between the two snapshots of one read is
/// read again, not reported as a changed state.
#[tokio::test]
async fn a_unit_that_finishes_between_the_two_snapshots_is_read_again() -> TestResult {
    let fixture = Fixture::new(&["deactivating", "inactive"]).await?;
    fixture.set(|bus| bus.sub_state = "stop-post")?;
    let terminal = fixture.conclude(Some(&fixture.started)).await;
    assert!(terminal.service().is_ok());
    Ok(())
}

/// A cgroup that cannot be killed (already gone, or without its control file) changes nothing in
/// the evidence: the terminal cleanup stops the unit and escalates by itself.
#[tokio::test]
async fn a_hold_that_cannot_be_ended_leaves_the_evidence_as_read() -> TestResult {
    let fixture = Fixture::new(&["deactivating"]).await?;
    fixture.set(|bus| bus.sub_state = "stop-post")?;
    fs::remove_file(fixture.directory.join("cgroup.kill"))?;
    let terminal = fixture.conclude(Some(&fixture.started)).await;
    assert!(terminal.terminal().is_ok());
    assert!(terminal.service().is_ok());
    assert!(terminal.unpinned().is_ok());
    Ok(())
}

#[tokio::test]
async fn the_main_phase_has_ended_from_stop_post_on() -> TestResult {
    let fixture = Fixture::new(&["deactivating"]).await?;
    for (sub_state, ended) in [
        ("start", false),
        ("running", false),
        ("stop", false),
        ("stop-sigterm", false),
        ("stop-sigkill", false),
        ("stop-post", true),
        ("final-sigterm", true),
        ("final-sigkill", true),
        ("final-watchdog", true),
        ("failed", true),
        ("dead", true),
        ("", false),
    ] {
        fixture.set(|bus| bus.sub_state = sub_state)?;
        let read = fixture.transport.main_phase_ended(fixture.unit()).await?;
        assert_eq!(read, ended, "{sub_state}");
    }
    Ok(())
}

/// The host port answers with the unit's main phase, not a fixed value.
#[tokio::test]
async fn the_host_port_reports_the_main_phase_of_the_unit() -> TestResult {
    let fixture = Fixture::new(&["deactivating"]).await?;
    for (sub_state, ended) in [("running", false), ("stop-post", true)] {
        fixture.set(|bus| bus.sub_state = sub_state)?;
        let reported =
            crate::UnitHost::main_ended(&fixture.transport, fixture.unit().clone()).await?;
        assert_eq!(reported, ended, "{sub_state}");
    }
    Ok(())
}

#[tokio::test]
async fn a_unit_that_cannot_be_looked_up_or_read_has_no_main_phase_answer() -> TestResult {
    let fixture = Fixture::new(&["deactivating"]).await?;
    fixture.set(|bus| bus.refuse = Some("lookup"))?;
    assert!(matches!(
        fixture.transport.main_phase_ended(fixture.unit()).await,
        Err(SystemdTransientUnitTransportError::UnitLookup(_))
    ));
    fixture.set(|bus| bus.refuse = Some("sub_state"))?;
    assert!(matches!(
        fixture.transport.main_phase_ended(fixture.unit()).await,
        Err(SystemdTransientUnitTransportError::PropertyReadback {
            property: "SubState",
            ..
        })
    ));
    Ok(())
}

#[tokio::test]
async fn main_phase_proxy_errors_keep_their_transport_context() -> TestResult {
    let unit = unit_name()?;
    assert!(matches!(
        unit_path_with_proxy(Err(zbus::Error::InvalidReply), &unit).await,
        Err(SystemdTransientUnitTransportError::Proxy(_))
    ));
    assert!(matches!(
        sub_state_with_proxy(Err(zbus::Error::InvalidReply)).await,
        Err(SystemdTransientUnitTransportError::ServiceProxy(_))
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
        Err(TerminalServiceError::Read(
            SystemdUnitResultError::NotSettled { .. }
        ))
    ));
    // The pin is released all the same, so the teardown can see it unloaded.
    assert!(terminal.unpinned().is_ok());
    Ok(())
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
