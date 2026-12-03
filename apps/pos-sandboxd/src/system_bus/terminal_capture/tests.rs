use super::*;
use crate::test_fixtures::{
    authority, peer_connections, TestResult, ATTEMPT, RUNTIME_KEY_ID, RUNTIME_SEED,
};
use crate::{
    AdmittedRuntimeKey, AttemptLimitEventSource, CgroupRoot, KeyFileRuntimeSigner, ObservedUnit,
    TransientServiceUnitName,
};
use pos_reference::sandbox_provider_protocol::{
    AttemptEvidenceProfile, ExecutionReleaseFields, SandboxExecutionMode,
};
use std::io::Write as _;
use std::os::unix::{fs::MetadataExt as _, process::ExitStatusExt as _};
use std::path::Path;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::Notify;
use zbus::{fdo, OwnedObjectPath};

const UNIT: &str = "/org/freedesktop/systemd1/unit/capture";
const ACTIVATED_MICROS: u64 = 1_234_567;
pub(crate) const INVOCATION: [u8; 16] = [0x20; 16];

#[derive(Default)]
struct Manager {
    escalation: Arc<Escalation>,
    subscribed: Arc<AtomicBool>,
    stopped: Arc<Notify>,
    stop_calls: Arc<AtomicUsize>,
    unpin_calls: Arc<AtomicUsize>,
}

#[derive(Default)]
struct Escalation {
    requested: Notify,
    acknowledge: Notify,
}

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl Manager {
    fn subscribe(&self) {
        self.subscribed.store(true, Ordering::Release);
    }

    fn stop_unit(&self, name: &str, mode: &str) -> fdo::Result<OwnedObjectPath> {
        require_attempt(name)?;
        if mode != "replace" {
            return Err(fdo::Error::InvalidArgs(mode.to_owned()));
        }
        self.stop_calls.fetch_add(1, Ordering::AcqRel);
        self.stopped.notify_one();
        OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/1")
            .map_err(|error| fdo::Error::Failed(error.to_string()))
    }

    fn unref_unit(&self, name: &str) -> fdo::Result<()> {
        require_attempt(name)?;
        self.unpin_calls.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    async fn kill_unit(&self, name: &str, whom: &str, signal: i32) -> fdo::Result<()> {
        require_attempt(name)?;
        if whom != "all" || signal != rustix::process::Signal::KILL.as_raw() {
            return Err(fdo::Error::InvalidArgs(format!("{whom}: {signal}")));
        }
        self.escalation.requested.notify_one();
        self.escalation.acknowledge.notified().await;
        Ok(())
    }
}

fn require_attempt(name: &str) -> fdo::Result<()> {
    if TransientServiceUnitName::from_attempt_id(ATTEMPT).is_ok_and(|unit| unit.as_str() == name) {
        Ok(())
    } else {
        Err(fdo::Error::InvalidArgs(name.to_owned()))
    }
}

#[derive(Clone)]
struct Phase {
    settled: Arc<AtomicBool>,
    active_exit: Option<Arc<AtomicU64>>,
}

impl Phase {
    fn active_exit(&self) -> Option<u64> {
        self.active_exit
            .as_ref()
            .map(|micros| micros.load(Ordering::Acquire))
    }

    fn state(&self) -> (&'static str, &'static str) {
        match (self.settled.load(Ordering::Acquire), self.active_exit()) {
            (true, Some(_)) => ("failed", "failed"),
            (true, None) => ("inactive", "dead"),
            (false, Some(0)) => ("active", "running"),
            (false, _) => ("deactivating", "stop-post"),
        }
    }
}

struct Unit {
    phase: Phase,
    settled_invocation: [u8; 16],
    activated_micros: u64,
}

#[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
impl Unit {
    #[zbus(property, name = "InvocationID")]
    fn invocation_id(&self) -> Vec<u8> {
        if self.phase.settled.load(Ordering::Acquire) {
            self.settled_invocation.to_vec()
        } else {
            INVOCATION.to_vec()
        }
    }

    #[zbus(property, name = "ActiveState")]
    fn active_state(&self) -> &str {
        self.phase.state().0
    }

    #[zbus(property, name = "SubState")]
    fn sub_state(&self) -> &str {
        self.phase.state().1
    }

    #[zbus(property, name = "ActiveExitTimestampMonotonic")]
    fn active_exit(&self) -> u64 {
        self.phase.active_exit().unwrap_or_default()
    }

    #[zbus(property, name = "ActiveEnterTimestampMonotonic")]
    fn activated_at(&self) -> u64 {
        self.activated_micros
    }
}

struct Service {
    pid: u32,
    phase: Phase,
    settings: TimeoutSettings,
}

struct TimeoutSettings {
    service_type: &'static str,
    exit_type: &'static str,
    notify_access: &'static str,
    restart: &'static str,
    stop_failure_mode: &'static str,
    stop_usec: u64,
    watchdog_usec: u64,
    exec_reload: Vec<CommandReadback>,
}

impl Service {
    fn timed_out(&self) -> bool {
        self.phase.active_exit().is_some_and(|micros| micros != 0)
    }
}
type CommandReadback = (String, Vec<String>, bool, u64, u64, u64, u64, u32, i32, i32);

#[zbus::interface(name = "org.freedesktop.systemd1.Service")]
impl Service {
    #[zbus(property, name = "ControlPID")]
    fn control_pid(&self) -> u32 {
        self.pid
    }

    #[zbus(property, name = "Result")]
    fn result(&self) -> &str {
        if self.timed_out() {
            "timeout"
        } else {
            "success"
        }
    }

    #[zbus(property, name = "ExecMainCode")]
    fn exec_main_code(&self) -> i32 {
        if self.timed_out() {
            2
        } else {
            1
        }
    }

    #[zbus(property, name = "ExecMainStatus")]
    fn exec_main_status(&self) -> i32 {
        if self.timed_out() {
            15
        } else {
            0
        }
    }

    #[zbus(property, name = "ExecStopPost")]
    fn exec_stop_post(&self) -> Vec<CommandReadback> {
        let path = "/.pigloros/release-launcher".to_owned();
        vec![(
            path.clone(),
            vec![path, "terminal-hold".to_owned()],
            true,
            0,
            0,
            0,
            0,
            self.pid,
            0,
            0,
        )]
    }

    #[zbus(property, name = "TimeoutStopUSec")]
    fn timeout_stop_usec(&self) -> u64 {
        self.settings.stop_usec
    }

    #[zbus(property, name = "Type")]
    fn service_type(&self) -> &str {
        self.settings.service_type
    }

    #[zbus(property, name = "ExitType")]
    fn exit_type(&self) -> &str {
        self.settings.exit_type
    }

    #[zbus(property, name = "NotifyAccess")]
    fn notify_access(&self) -> &str {
        self.settings.notify_access
    }

    #[zbus(property, name = "Restart")]
    fn restart(&self) -> &str {
        self.settings.restart
    }

    #[zbus(property, name = "TimeoutStopFailureMode")]
    fn timeout_stop_failure_mode(&self) -> &str {
        self.settings.stop_failure_mode
    }

    #[zbus(property, name = "WatchdogUSec")]
    fn watchdog_usec(&self) -> u64 {
        self.settings.watchdog_usec
    }

    #[zbus(property, name = "ExecReload")]
    fn exec_reload(&self) -> Vec<CommandReadback> {
        self.settings.exec_reload.clone()
    }
}

struct Sleeper(Child);

impl Drop for Sleeper {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

fn cgroup_fixture(
    root: &Path,
    pid: u32,
    started: &SystemdVerifiedStart,
) -> TestResult<BoundAttemptCgroup> {
    let path = root.join("attempt");
    std::fs::create_dir(&path)?;
    for (name, bytes) in [
        ("cgroup.events", "populated 1\n"),
        ("cgroup.kill", "0"),
        ("cgroup.stat", "nr_descendants 0\n"),
        ("memory.events.local", "max 0\noom_kill 0\n"),
        ("memory.swap.events", "max 0\n"),
        ("pids.events.local", "max 0\n"),
        ("cpu.stat", "nr_throttled 0\nthrottled_usec 0\n"),
        ("memory.max", "max\n"),
        ("memory.swap.max", "max\n"),
        ("pids.max", "max\n"),
        ("cpu.max", "max 100000\n"),
    ] {
        std::fs::write(path.join(name), bytes)?;
    }
    std::fs::write(path.join("cgroup.procs"), format!("{pid}\n"))?;
    Ok(BoundAttemptCgroup::open(
        CgroupRoot::for_test(File::open(root)?),
        started.unit_name().clone(),
        OwnedObjectPath::try_from(UNIT)?,
        "/attempt".to_owned(),
    )?)
}

fn released(observed: ObservedUnit) -> TestResult<ReleaseOutcome> {
    let koe1 = observed.observation().fixture_evidence()?;
    let key = ed25519_dalek::SigningKey::from_bytes(&RUNTIME_SEED);
    let public = key.verifying_key();
    let admitted = AdmittedRuntimeKey::new(RUNTIME_KEY_ID, &public);
    let signer = KeyFileRuntimeSigner::from_signing_key(key, RUNTIME_KEY_ID.to_owned());
    let authority = authority();
    let ready = [0x88; 32];
    let release = crate::issue_release(
        &signer,
        admitted,
        ExecutionReleaseFields {
            attempt_id: ATTEMPT,
            nonce: [0x61; 32],
            ready1_digest: ready,
            trs1_digest: authority.trs1_digest,
            rvs1_digest: authority.rvs1_digest,
            apt1_digest: authority.apt1_digest,
            trust_epoch: authority.trust_epoch,
            revocation_epoch: authority.revocation_epoch,
            policy_epoch: authority.policy_epoch,
            expected_readback_digest: [0x62; 32],
            observed_readback_digest: koe1.digest(),
            deadline_monotonic_ns: u64::MAX,
            runtime_attestation_key_id: RUNTIME_KEY_ID.to_owned(),
        },
    )?;
    Ok(ReleaseOutcome::new(
        Some(ready),
        Some((observed, koe1)),
        Some(release),
    ))
}

pub(crate) struct TerminalFixture {
    pub(crate) manager: SystemdTransientUnitTransport,
    pub(crate) started: SystemdVerifiedStart,
    pub(crate) cgroup: BoundAttemptCgroup,
    pub(crate) attempt: AdmittedAttempt,
    pub(crate) release: ReleaseOutcome,
    pub(crate) processes: FixtureProcesses,
}

pub(crate) struct FixtureProcesses {
    _server: zbus::Connection,
    root: tempfile::TempDir,
    helper: Sleeper,
    payload: Sleeper,
    escalation: Arc<Escalation>,
    phase: Phase,
    stopped: Arc<Notify>,
    stop_calls: Arc<AtomicUsize>,
    unpin_calls: Arc<AtomicUsize>,
}

impl FixtureProcesses {
    fn exit_payload(&mut self) -> std::io::Result<()> {
        self.payload.0.kill()?;
        self.payload.0.wait()?;
        if let Some(exit) = &self.phase.active_exit {
            let elapsed = crate::launcher::clock::monotonic_ns()?;
            exit.store(elapsed / 1_000, Ordering::Release);
        }
        Ok(())
    }

    fn cgroup_file(&self, file: &str) -> std::path::PathBuf {
        self.root.path().join("attempt").join(file)
    }

    pub(crate) async fn finish_after_retirement(
        &mut self,
        await_stop: bool,
        limit: Duration,
    ) -> std::io::Result<()> {
        tokio::time::timeout(limit, async {
            if await_stop {
                self.stopped.notified().await;
            }
            self.exit_payload()?;
            let status = loop {
                if let Some(status) = self.helper.0.try_wait()? {
                    break status;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            };
            assert_eq!(
                status.signal(),
                Some(rustix::process::Signal::KILL.as_raw())
            );
            // A post-retirement read would get this changed count. Only now is
            // the cgroup empty and the same unit free to report a settled state.
            std::fs::write(self.cgroup_file("pids.events.local"), b"max 1\n")?;
            std::fs::OpenOptions::new()
                .write(true)
                .open(self.cgroup_file("cgroup.events"))?
                .write_all(b"populated 0\n")?;
            self.phase.settled.store(true, Ordering::Release);
            Ok::<_, std::io::Error>(())
        })
        .await
        .map_err(std::io::Error::other)?
    }

    pub(crate) fn stop_calls(&self) -> usize {
        self.stop_calls.load(Ordering::Acquire)
    }

    pub(crate) fn unpinned(&self) -> bool {
        self.unpin_calls() != 0
    }

    pub(crate) fn unpin_calls(&self) -> usize {
        self.unpin_calls.load(Ordering::Acquire)
    }

    pub(crate) fn settle_for_custody(&self) {
        self.phase.settled.store(true, Ordering::Release);
    }

    pub(crate) async fn observe_fallback(&mut self, limit: Duration) -> std::io::Result<Instant> {
        tokio::time::timeout(limit, async {
            self.stopped.notified().await;
            let stop_seen = Instant::now();
            let membership = format!("{}\n{}\n", self.helper.0.id(), std::process::id());
            std::fs::write(self.cgroup_file("cgroup.procs"), membership)?;
            self.exit_payload()?;

            self.escalation.requested.notified().await;
            assert!(self.helper.0.try_wait()?.is_none());
            assert_eq!(std::fs::read(self.cgroup_file("cgroup.kill"))?, b"0");
            self.escalation.acknowledge.notify_one();

            while std::fs::read(self.cgroup_file("cgroup.kill"))? != b"1" {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            assert!(self.helper.0.try_wait()?.is_none());
            Ok(stop_seen)
        })
        .await
        .map_err(std::io::Error::other)?
    }
}

pub(crate) async fn terminal_fixture(
    settled_invocation: [u8; 16],
    runtime_timeout: bool,
) -> TestResult<TerminalFixture> {
    let helper = Sleeper(Command::new("sleep").arg("90").spawn()?);
    let pid = helper.0.id();
    let peer = Manager::default();
    let escalation = Arc::clone(&peer.escalation);
    let subscribed = Arc::clone(&peer.subscribed);
    let stopped = Arc::clone(&peer.stopped);
    let stop_calls = Arc::clone(&peer.stop_calls);
    let unpin_calls = Arc::clone(&peer.unpin_calls);
    let phase = Phase {
        settled: Arc::new(AtomicBool::new(false)),
        active_exit: runtime_timeout.then(|| Arc::new(AtomicU64::new(0))),
    };
    let unit = Unit {
        activated_micros: ACTIVATED_MICROS,
        phase: phase.clone(),
        settled_invocation,
    };
    let service = Service {
        pid,
        phase: phase.clone(),
        settings: TimeoutSettings {
            service_type: "exec",
            exit_type: "main",
            notify_access: "none",
            restart: "no",
            stop_failure_mode: "terminate",
            stop_usec: 60_000_000,
            watchdog_usec: 0,
            exec_reload: Vec::new(),
        },
    };
    let (server, connection) = peer_connections(|server| {
        server
            .serve_at("/org/freedesktop/systemd1", peer)
            .serve_at(UNIT, unit)
            .serve_at(UNIT, service)
    })
    .await?;
    let manager = SystemdTransientUnitTransport::from_connection(connection).await?;
    assert!(subscribed.load(Ordering::Acquire));
    let started =
        SystemdVerifiedStart::for_test(TransientServiceUnitName::from_attempt_id(ATTEMPT)?, UNIT)?;
    let root = tempfile::tempdir()?;
    let cgroup = cgroup_fixture(root.path(), pid, &started)?.invoked(INVOCATION);
    let metadata = std::fs::metadata(format!("/proc/{pid}/exe"))?;
    let launcher = LauncherFacts {
        path: String::new(),
        digest: [0; 32],
        length: metadata.len(),
        identity: (metadata.dev(), metadata.ino()),
    };
    let attempt = AdmittedAttempt::for_test(ATTEMPT, authority(), SandboxExecutionMode::AirGapped)?
        .with_launcher(launcher);
    let payload = Sleeper(Command::new("sleep").arg("90").spawn()?);
    let release = released(ObservedUnit::terminal_fixture(
        INVOCATION,
        payload.0.id(),
        cgroup.identity(),
    )?)?;
    Ok(TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        processes: FixtureProcesses {
            _server: server,
            root,
            helper,
            payload,
            escalation,
            phase,
            stopped,
            stop_calls,
            unpin_calls,
        },
    })
}

#[tokio::test]
async fn a_qualified_start_requires_a_running_witness_before_release() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        processes,
        ..
    } = terminal_fixture([0x22; 16], true).await?;
    let started = started.with_profile_for_test(AttemptEvidenceProfile::SystemdTerminalHold);
    let unbound_root = tempfile::tempdir()?;
    let unbound = cgroup_fixture(unbound_root.path(), processes.helper.0.id(), &started)?;
    assert!(matches!(
        crate::UnitHost::release_evidence(&manager, &started, &unbound).await,
        Err(crate::SystemdTransientUnitTransportError::InvocationIdMalformed)
    ));
    let before = crate::launcher::clock::monotonic_ns()?;
    let (activated, resources) =
        crate::UnitHost::release_evidence(&manager, &started, &cgroup).await?;
    let after = crate::launcher::clock::monotonic_ns()?;
    let running = resources.running().ok_or("missing running witness")?;
    assert_eq!(activated, ACTIVATED_MICROS * 1_000);
    assert_eq!(resources.activated_monotonic_ns(), activated);
    assert!(before <= running.started_at.get());
    assert!(running.started_at <= running.checked_at);
    assert!(running.checked_at.get() <= after);
    assert_eq!(
        resources.baseline().cgroup_identity(),
        resources.effective().cgroup_identity()
    );
    let exit = processes
        .phase
        .active_exit
        .as_ref()
        .ok_or("missing runtime phase")?;
    exit.store(1, Ordering::Release);
    assert!(matches!(
        crate::UnitHost::release_evidence(&manager, &started, &cgroup).await,
        Err(crate::SystemdTransientUnitTransportError::NoRunningTimeoutWitness)
    ));
    processes.phase.settled.store(true, Ordering::Release);
    assert!(matches!(
        crate::UnitHost::release_evidence(&manager, &started, &cgroup).await,
        Err(crate::SystemdTransientUnitTransportError::RunningTimeout(
            SystemdUnitResultError::InvocationMismatch
        ))
    ));
    Ok(())
}

#[tokio::test]
async fn the_verified_helper_is_retired_and_emptiness_requires_another_observation() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(INVOCATION, false).await?;
    let cutoff = Instant::now() + Duration::from_secs(10);
    let lease = || manager.terminal_helper(&started, &cgroup, &attempt, &release, cutoff);
    assert!(
        lease().await?.is_none(),
        "the payload still holds its pidfd"
    );
    processes.exit_payload()?;
    let pid = processes.helper.0.id();
    let membership = processes.cgroup_file("cgroup.procs");
    let helper = lease().await?.ok_or("the helper was not observed")?;
    std::fs::write(&membership, format!("{pid}\n{}\n", std::process::id()))?;
    assert!(matches!(
        helper.capture(cutoff).await,
        Err(TerminalCaptureError::Cgroup(
            AttemptCgroupError::ControlProcessNotAlone
        ))
    ));
    assert!(processes.helper.0.try_wait()?.is_none());
    std::fs::write(membership, format!("{pid}\n"))?;
    let helper = lease()
        .await?
        .ok_or("the helper was not observed after the recheck")?;
    let retired = helper.capture(cutoff).await?.retire(cutoff).await?;
    assert_eq!(
        retired
            .terminal
            .raw(AttemptLimitEventSource::PidsEventsLocal),
        b"max 0\n"
    );
    assert!(!processes.helper.0.wait()?.success());
    assert!(matches!(
        prove_empty(&cgroup, Instant::now() + Duration::from_millis(30)).await,
        Err(TerminalCaptureError::Deadline)
    ));
    std::fs::write(processes.cgroup_file("cgroup.events"), b"populated 0\n")?;
    prove_empty(&cgroup, cutoff).await?;
    Ok(())
}
