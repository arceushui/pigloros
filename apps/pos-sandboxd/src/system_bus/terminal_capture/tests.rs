use super::*;
use crate::test_fixtures::{
    authority, peer_connections, TestResult, ATTEMPT, RUNTIME_KEY_ID, RUNTIME_SEED,
};
use crate::{
    AdmittedRuntimeKey, AttemptLimitEventSource, CgroupRoot, KeyFileRuntimeSigner, ObservedUnit,
    TransientServiceUnitName,
};
use pos_reference::sandbox_provider_protocol::{ExecutionReleaseFields, SandboxExecutionMode};
use std::io::Write as _;
use std::os::unix::{fs::MetadataExt as _, process::ExitStatusExt as _};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::Notify;
use zbus::{fdo, OwnedObjectPath};

const UNIT: &str = "/org/freedesktop/systemd1/unit/capture";
const ACTIVATED_MICROS: u64 = 1_234_567;
const CUTOFF: Duration = Duration::from_secs(10);
pub(crate) const INVOCATION: [u8; 16] = [0x20; 16];
pub(crate) const EXIT_CODE: u8 = 1;
pub(crate) const SIGNALLED: u8 = 2;

pub(crate) fn require_held(state: TerminalHelperState) -> TestResult<VerifiedTerminalHelper> {
    match state {
        TerminalHelperState::Held(helper) => Ok(helper),
        TerminalHelperState::Pending => Err("the stop-post helper is still pending".into()),
        TerminalHelperState::Ended => Err("the stop-post helper has ended".into()),
    }
}

#[derive(Default)]
struct Manager {
    unit_path: &'static str,
    escalation: Arc<Escalation>,
    subscribed: Arc<AtomicBool>,
    main_kill_attempted: Arc<Notify>,
    main_kill_acknowledged: Arc<Notify>,
    main_kill_failed: Arc<Notify>,
    main_kill_calls: Arc<AtomicUsize>,
    fail_main_kill: Arc<AtomicBool>,
    lose_cgroup_kill_control: Arc<std::sync::Mutex<Option<CgroupKillLoss>>>,
    stall_main_kill: Arc<AtomicBool>,
    stall_stop: Arc<AtomicBool>,
    stopped: Arc<Notify>,
    stop_calls: Arc<AtomicUsize>,
    unpin_calls: Arc<AtomicUsize>,
    fail_unpin: Arc<AtomicBool>,
}

impl Manager {
    fn with_unit_path(unit_path: &'static str) -> Self {
        Self {
            unit_path,
            ..Self::default()
        }
    }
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

    fn get_unit(&self, name: &str) -> fdo::Result<OwnedObjectPath> {
        require_attempt(name)?;
        OwnedObjectPath::try_from(self.unit_path)
            .map_err(|error| fdo::Error::Failed(error.to_string()))
    }

    async fn stop_unit(&self, name: &str, mode: &str) -> fdo::Result<OwnedObjectPath> {
        require_attempt(name)?;
        if mode != "replace" {
            return Err(fdo::Error::InvalidArgs(mode.to_owned()));
        }
        self.stop_calls.fetch_add(1, Ordering::AcqRel);
        self.stopped.notify_one();
        if self.stall_stop.load(Ordering::Acquire) {
            std::future::pending::<()>().await;
        }
        OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/1")
            .map_err(|error| fdo::Error::Failed(error.to_string()))
    }

    fn unref_unit(&self, name: &str) -> fdo::Result<()> {
        require_attempt(name)?;
        self.unpin_calls.fetch_add(1, Ordering::AcqRel);
        if self.fail_unpin.load(Ordering::Acquire) {
            return Err(fdo::Error::Failed("injected unpin failure".to_owned()));
        }
        Ok(())
    }

    async fn kill_unit(&self, name: &str, whom: &str, signal: i32) -> fdo::Result<()> {
        require_attempt(name)?;
        if signal != rustix::process::Signal::KILL.as_raw() {
            return Err(fdo::Error::InvalidArgs(format!("{whom}: {signal}")));
        }
        match whom {
            "main" => {
                self.main_kill_calls.fetch_add(1, Ordering::AcqRel);
                self.main_kill_attempted.notify_one();
                if self.stall_main_kill.load(Ordering::Acquire) {
                    std::future::pending::<()>().await;
                }
                if self.fail_main_kill.load(Ordering::Acquire) {
                    if let Some(loss) = self
                        .lose_cgroup_kill_control
                        .lock()
                        .ok()
                        .and_then(|mut loss| loss.take())
                    {
                        loss.control_pid.store(0, Ordering::Release);
                        std::fs::remove_file(loss.control)
                            .map_err(|error| fdo::Error::Failed(error.to_string()))?;
                    }
                    self.main_kill_failed.notify_one();
                    Err(fdo::Error::Failed("injected main kill failure".to_owned()))
                } else {
                    self.main_kill_acknowledged.notify_one();
                    Ok(())
                }
            }
            "all" => {
                self.escalation.requested.notify_one();
                self.escalation.acknowledge.notified().await;
                Ok(())
            }
            _ => Err(fdo::Error::InvalidArgs(whom.to_owned())),
        }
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
    timeout_after_settle: Arc<AtomicBool>,
    exit_kind: Arc<AtomicU8>,
}

impl Phase {
    fn new(runtime_timeout: bool) -> Self {
        Self {
            settled: Arc::new(AtomicBool::new(false)),
            active_exit: runtime_timeout.then(|| Arc::new(AtomicU64::new(0))),
            timeout_after_settle: Arc::new(AtomicBool::new(false)),
            exit_kind: Arc::new(AtomicU8::new(0)),
        }
    }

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
    control_pid: Arc<AtomicU32>,
    control_pid_reads: Arc<AtomicUsize>,
    control_pid_gate: Arc<ControlPidGate>,
    result_gate: Arc<SettledResultGate>,
    phase: Phase,
    settings: TimeoutSettings,
}

pub(crate) struct SettledResultGate {
    hold: AtomicBool,
    entered: Notify,
    released: Notify,
}

#[derive(Default)]
pub(crate) struct ControlPidGate {
    hold: AtomicBool,
    entered: Notify,
    released: Notify,
}

impl ControlPidGate {
    async fn wait_while_held(&self) {
        if self.hold.load(Ordering::Acquire) {
            self.entered.notify_one();
            self.released.notified().await;
        }
    }

    pub(crate) fn hold(&self) {
        self.hold.store(true, Ordering::Release);
    }

    pub(crate) async fn wait_until_entered(&self, limit: Duration) -> std::io::Result<()> {
        tokio::time::timeout(limit, self.entered.notified())
            .await
            .map_err(std::io::Error::other)?;
        Ok(())
    }

    pub(crate) fn release(&self) {
        self.hold.store(false, Ordering::Release);
        self.released.notify_one();
    }
}

impl SettledResultGate {
    fn new() -> Self {
        Self {
            hold: AtomicBool::new(false),
            entered: Notify::new(),
            released: Notify::new(),
        }
    }

    pub(crate) async fn wait_until_entered(&self, limit: Duration) -> std::io::Result<()> {
        tokio::time::timeout(limit, self.entered.notified())
            .await
            .map_err(std::io::Error::other)?;
        Ok(())
    }

    pub(crate) fn release(&self) {
        self.hold.store(false, Ordering::Release);
        self.released.notify_one();
    }
}

/// On the injected main-kill failure the cgroup loses its kill control and no
/// process is held, so the next cgroup kill is a whole-cgroup kill that fails.
struct CgroupKillLoss {
    control: std::path::PathBuf,
    control_pid: Arc<AtomicU32>,
}

struct TimeoutSettings {
    stop_usec: u64,
}

impl TimeoutSettings {
    const fn default_stop() -> Self {
        Self {
            stop_usec: 60_000_000,
        }
    }
}

impl Service {
    fn timed_out(&self) -> bool {
        self.phase.active_exit().is_some_and(|micros| micros != 0)
            || (self.phase.settled.load(Ordering::Acquire)
                && self.phase.timeout_after_settle.load(Ordering::Acquire))
    }
}
// Keep the fixture's D-Bus tuple independent so a client-side readback type
// change cannot also change the mock server's property signature.
type CommandReadback = (String, Vec<String>, bool, u64, u64, u64, u64, u32, i32, i32);

#[zbus::interface(name = "org.freedesktop.systemd1.Service")]
impl Service {
    #[zbus(property, name = "ControlPID")]
    async fn control_pid(&self) -> u32 {
        self.control_pid_reads.fetch_add(1, Ordering::AcqRel);
        self.control_pid_gate.wait_while_held().await;
        self.control_pid.load(Ordering::Acquire)
    }

    #[zbus(property, name = "Result")]
    async fn result(&self) -> String {
        if self.phase.settled.load(Ordering::Acquire)
            && self.result_gate.hold.load(Ordering::Acquire)
        {
            self.result_gate.entered.notify_one();
            self.result_gate.released.notified().await;
        }
        if self.timed_out() {
            "timeout".to_owned()
        } else {
            let result = match self.phase.exit_kind.load(Ordering::Acquire) {
                EXIT_CODE => "exit-code",
                SIGNALLED => "signal",
                _ => "success",
            };
            result.to_owned()
        }
    }

    #[zbus(property, name = "ExecMainCode")]
    fn exec_main_code(&self) -> i32 {
        if self.timed_out() || self.phase.exit_kind.load(Ordering::Acquire) == SIGNALLED {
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
            match self.phase.exit_kind.load(Ordering::Acquire) {
                EXIT_CODE => 1,
                SIGNALLED => 9,
                _ => 0,
            }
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
            self.control_pid.load(Ordering::Acquire),
            0,
            0,
        )]
    }

    #[zbus(property, name = "TimeoutStopUSec")]
    fn timeout_stop_usec(&self) -> u64 {
        self.settings.stop_usec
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
    helper_exec_gate: Option<std::process::ChildStdin>,
    helper_executable_identity: (u64, u64),
    control_pid: Arc<AtomicU32>,
    control_pid_reads: Arc<AtomicUsize>,
    control_pid_gate: Arc<ControlPidGate>,
    result_gate: Arc<SettledResultGate>,
    payload: Sleeper,
    escalation: Arc<Escalation>,
    main_kill_attempted: Arc<Notify>,
    main_kill_acknowledged: Arc<Notify>,
    main_kill_failed: Arc<Notify>,
    main_kill_calls: Arc<AtomicUsize>,
    fail_main_kill: Arc<AtomicBool>,
    lose_cgroup_kill_control: Arc<std::sync::Mutex<Option<CgroupKillLoss>>>,
    stall_main_kill: Arc<AtomicBool>,
    stall_stop: Arc<AtomicBool>,
    phase: Phase,
    stopped: Arc<Notify>,
    stop_calls: Arc<AtomicUsize>,
    unpin_calls: Arc<AtomicUsize>,
    fail_unpin: Arc<AtomicBool>,
    keep_populated: bool,
}

impl FixtureProcesses {
    pub(crate) fn exit_payload(&mut self) -> std::io::Result<()> {
        self.payload.0.kill()?;
        self.payload.0.wait()?;
        if let Some(exit) = &self.phase.active_exit {
            let elapsed = crate::launcher::clock::monotonic_ns()?;
            exit.store(elapsed / 1_000, Ordering::Release);
        }
        Ok(())
    }

    pub(crate) fn cgroup_file(&self, file: &str) -> std::path::PathBuf {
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
            if let Some(mut gate) = self.helper_exec_gate.take() {
                tokio::time::sleep(Duration::from_millis(50)).await;
                gate.write_all(b"exec\n")?;
            }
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
            self.control_pid.store(0, Ordering::Release);
            // A post-retirement read would get this changed count. Only now is
            // the cgroup empty and the same unit free to report a settled state.
            std::fs::write(self.cgroup_file("pids.events.local"), b"max 1\n")?;
            if !self.keep_populated {
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(self.cgroup_file("cgroup.events"))?
                    .write_all(b"populated 0\n")?;
                std::fs::write(self.cgroup_file("cgroup.procs"), b"")?;
            }
            self.phase.settled.store(true, Ordering::Release);
            Ok::<_, std::io::Error>(())
        })
        .await
        .map_err(std::io::Error::other)?
    }

    pub(crate) async fn finish_after_main_kill(&mut self, limit: Duration) -> std::io::Result<()> {
        tokio::time::timeout(limit, self.main_kill_acknowledged.notified())
            .await
            .map_err(std::io::Error::other)?;
        self.finish_after_retirement(false, limit).await
    }

    pub(crate) async fn wait_for_stop_call(&self, limit: Duration) -> std::io::Result<()> {
        tokio::time::timeout(limit, self.stopped.notified())
            .await
            .map_err(std::io::Error::other)?;
        Ok(())
    }

    pub(crate) async fn wait_for_main_kill_attempt(&self, limit: Duration) -> std::io::Result<()> {
        tokio::time::timeout(limit, self.main_kill_attempted.notified())
            .await
            .map_err(std::io::Error::other)?;
        Ok(())
    }

    pub(crate) async fn wait_for_abort_kill(&self, limit: Duration) -> std::io::Result<()> {
        tokio::time::timeout(limit, self.escalation.requested.notified())
            .await
            .map_err(std::io::Error::other)?;
        Ok(())
    }

    pub(crate) async fn await_failed_kill_fallback(&self, limit: Duration) -> std::io::Result<()> {
        tokio::time::timeout(limit, async {
            self.main_kill_attempted.notified().await;
            self.main_kill_failed.notified().await;
            self.stopped.notified().await;
        })
        .await
        .map_err(std::io::Error::other)
    }

    pub(crate) fn helper_is_running(&mut self) -> std::io::Result<bool> {
        self.helper.0.try_wait().map(|status| status.is_none())
    }

    pub(crate) fn fail_unpin(&self) {
        self.fail_unpin.store(true, Ordering::Release);
    }

    pub(crate) fn keep_cgroup_populated(&mut self) {
        self.keep_populated = true;
    }

    pub(crate) fn lose_cgroup_kill_control_when_main_kill_fails(&self) {
        if let Ok(mut control) = self.lose_cgroup_kill_control.lock() {
            *control = Some(CgroupKillLoss {
                control: self.cgroup_file("cgroup.kill"),
                control_pid: Arc::clone(&self.control_pid),
            });
        }
    }

    pub(crate) fn fail_main_kill(&self) {
        self.fail_main_kill.store(true, Ordering::Release);
    }

    pub(crate) fn stall_main_kill(&self) {
        self.stall_main_kill.store(true, Ordering::Release);
    }

    pub(crate) fn stall_stop(&self) {
        self.stall_stop.store(true, Ordering::Release);
    }

    pub(crate) fn exit_with(&self, kind: u8) {
        self.phase.exit_kind.store(kind, Ordering::Release);
    }

    pub(crate) fn main_kill_calls(&self) -> usize {
        self.main_kill_calls.load(Ordering::Acquire)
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
        self.control_pid.store(0, Ordering::Release);
        self.phase.settled.store(true, Ordering::Release);
    }

    pub(crate) fn finish_before_helper_observation(&mut self) -> std::io::Result<()> {
        self.exit_payload()?;
        self.helper.0.kill()?;
        assert_eq!(
            self.helper.0.wait()?.signal(),
            Some(rustix::process::Signal::KILL.as_raw())
        );
        self.control_pid.store(0, Ordering::Release);
        self.phase.settled.store(true, Ordering::Release);
        std::fs::write(self.cgroup_file("pids.events.local"), b"max 1\n")?;
        std::fs::write(self.cgroup_file("cgroup.procs"), b"")?;
        std::fs::write(self.cgroup_file("cgroup.events"), b"populated 0\n")
    }

    pub(crate) fn timeout_after_settle(&self) {
        self.phase
            .timeout_after_settle
            .store(true, Ordering::Release);
    }

    pub(crate) fn hide_stop_post_helper(&self) {
        self.control_pid.store(0, Ordering::Release);
    }

    pub(crate) fn control_pid_gate(&self) -> Arc<ControlPidGate> {
        Arc::clone(&self.control_pid_gate)
    }

    pub(crate) fn settled_result_gate(&self) -> Arc<SettledResultGate> {
        Arc::clone(&self.result_gate)
    }

    pub(crate) fn hold_settled_result(&self) {
        self.result_gate.hold.store(true, Ordering::Release);
    }

    pub(crate) fn cgroup_kill_requested(&self) -> std::io::Result<bool> {
        match std::fs::read(self.cgroup_file("cgroup.kill")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            read => read.map(|bytes| bytes == b"1"),
        }
    }

    pub(crate) fn cgroup_empty(&self) -> std::io::Result<bool> {
        let events = std::fs::read(self.cgroup_file("cgroup.events"))?;
        let processes = std::fs::read(self.cgroup_file("cgroup.procs"))?;
        Ok(events == b"populated 0\n" && processes.is_empty())
    }

    pub(crate) async fn acknowledge_escalation(&self, limit: Duration) -> std::io::Result<()> {
        tokio::time::timeout(limit, self.escalation.requested.notified())
            .await
            .map_err(std::io::Error::other)?;
        self.escalation.acknowledge.notify_one();
        Ok(())
    }

    pub(crate) async fn observe_fallback(
        &mut self,
        limit: Duration,
        wait_for_stop: bool,
        start_helper_during_kill: bool,
        unreadable_counters: bool,
    ) -> std::io::Result<Instant> {
        tokio::time::timeout(limit, async {
            if wait_for_stop {
                self.stopped.notified().await;
            }
            let stop_seen = Instant::now();
            let membership = if self.helper_exec_gate.is_some() && start_helper_during_kill {
                format!("{}\n", std::process::id())
            } else {
                format!("{}\n{}\n", self.helper.0.id(), std::process::id())
            };
            std::fs::write(self.cgroup_file("cgroup.procs"), membership)?;
            self.exit_payload()?;
            if unreadable_counters {
                std::fs::remove_file(self.cgroup_file("pids.events.local"))?;
            }

            self.escalation.requested.notified().await;
            assert!(self.helper.0.try_wait()?.is_none());
            assert_eq!(std::fs::read(self.cgroup_file("cgroup.kill"))?, b"0");
            if start_helper_during_kill {
                let Some(mut gate) = self.helper_exec_gate.take() else {
                    return Err(std::io::Error::other("the delayed helper had no exec gate"));
                };
                self.control_pid
                    .store(self.helper.0.id(), Ordering::Release);
                std::fs::write(
                    self.cgroup_file("cgroup.procs"),
                    format!("{}\n{}\n", self.helper.0.id(), std::process::id()),
                )?;
                gate.write_all(b"exec\n")?;
                let executable_deadline = Instant::now() + Duration::from_secs(1);
                loop {
                    assert_eq!(std::fs::read(self.cgroup_file("cgroup.kill"))?, b"0");
                    let executable =
                        std::fs::metadata(format!("/proc/{}/exe", self.helper.0.id()))?;
                    if (executable.dev(), executable.ino()) == self.helper_executable_identity {
                        break;
                    }
                    if Instant::now() >= executable_deadline {
                        return Err(std::io::Error::other(
                            "helper did not exec the admitted launcher before cgroup.kill",
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
            self.escalation.acknowledge.notify_one();

            while std::fs::read(self.cgroup_file("cgroup.kill"))? != b"1" {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            self.helper.0.kill()?;
            assert_eq!(
                self.helper.0.wait()?.signal(),
                Some(rustix::process::Signal::KILL.as_raw())
            );
            std::fs::write(self.cgroup_file("cgroup.procs"), b"")?;
            std::fs::write(self.cgroup_file("cgroup.events"), b"populated 0\n")?;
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
    terminal_fixture_with_delayed_helper_exec(settled_invocation, runtime_timeout, false).await
}

pub(crate) async fn terminal_fixture_without_payload_pidfd(
    settled_invocation: [u8; 16],
) -> TestResult<TerminalFixture> {
    let mut fixture = terminal_fixture(settled_invocation, false).await?;
    let pid = fixture.processes.payload.0.id();
    fixture.release = released(ObservedUnit::terminal_fixture_without_main_pidfd(
        settled_invocation,
        pid,
        fixture.cgroup.identity(),
    )?)?;
    Ok(fixture)
}

pub(crate) async fn terminal_fixture_with_delayed_helper_exec(
    settled_invocation: [u8; 16],
    runtime_timeout: bool,
    delay_exec: bool,
) -> TestResult<TerminalFixture> {
    let (helper, helper_exec_gate, executable_metadata) = helper_process(delay_exec)?;
    let helper_executable_identity = (executable_metadata.dev(), executable_metadata.ino());
    let pid = helper.0.id();
    let control_pid = Arc::new(AtomicU32::new(pid));
    let control_pid_reads = Arc::new(AtomicUsize::new(0));
    let control_pid_gate = Arc::new(ControlPidGate::default());
    let result_gate = Arc::new(SettledResultGate::new());
    let peer = Manager::with_unit_path(UNIT);
    let escalation = Arc::clone(&peer.escalation);
    let subscribed = Arc::clone(&peer.subscribed);
    let main_kill_attempted = Arc::clone(&peer.main_kill_attempted);
    let main_kill_acknowledged = Arc::clone(&peer.main_kill_acknowledged);
    let main_kill_failed = Arc::clone(&peer.main_kill_failed);
    let main_kill_calls = Arc::clone(&peer.main_kill_calls);
    let fail_main_kill = Arc::clone(&peer.fail_main_kill);
    let lose_cgroup_kill_control = Arc::clone(&peer.lose_cgroup_kill_control);
    let stall_main_kill = Arc::clone(&peer.stall_main_kill);
    let stall_stop = Arc::clone(&peer.stall_stop);
    let stopped = Arc::clone(&peer.stopped);
    let stop_calls = Arc::clone(&peer.stop_calls);
    let unpin_calls = Arc::clone(&peer.unpin_calls);
    let fail_unpin = Arc::clone(&peer.fail_unpin);
    let phase = Phase::new(runtime_timeout);
    let unit = Unit {
        activated_micros: ACTIVATED_MICROS,
        phase: phase.clone(),
        settled_invocation,
    };
    let service = Service {
        control_pid: Arc::clone(&control_pid),
        control_pid_reads: Arc::clone(&control_pid_reads),
        control_pid_gate: Arc::clone(&control_pid_gate),
        result_gate: Arc::clone(&result_gate),
        phase: phase.clone(),
        settings: TimeoutSettings::default_stop(),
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
    let launcher = LauncherFacts {
        path: String::new(),
        digest: [0; 32],
        length: executable_metadata.len(),
        identity: (executable_metadata.dev(), executable_metadata.ino()),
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
            helper_exec_gate,
            helper_executable_identity,
            control_pid,
            control_pid_reads,
            control_pid_gate,
            result_gate,
            payload,
            escalation,
            main_kill_attempted,
            main_kill_acknowledged,
            main_kill_failed,
            main_kill_calls,
            fail_main_kill,
            lose_cgroup_kill_control,
            stall_main_kill,
            stall_stop,
            phase,
            stopped,
            stop_calls,
            unpin_calls,
            fail_unpin,
            keep_populated: false,
        },
    })
}

fn helper_process(
    delay_exec: bool,
) -> TestResult<(Sleeper, Option<std::process::ChildStdin>, std::fs::Metadata)> {
    if delay_exec {
        let executable = executable_path("sleep").ok_or("sleep is not on PATH")?;
        let mut child = Command::new("sh")
            .args(["-c", "read -r _; exec \"$1\" 90", "terminal-helper"])
            .arg(&executable)
            .stdin(Stdio::piped())
            .spawn()?;
        let gate = child.stdin.take().ok_or("helper stdin was not piped")?;
        Ok((Sleeper(child), Some(gate), std::fs::metadata(executable)?))
    } else {
        let (helper, metadata) = spawn_sleep()?;
        Ok((Sleeper(helper), None, metadata))
    }
}

fn executable_path(name: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|path| path.is_file())
}

/// Spawn `sleep 90` and return it, with the metadata of its executable, once
/// `/proc/<pid>/exe` names that executable.
///
/// `spawn` can return while `/proc/<pid>/exe` still names this test binary,
/// because `exec` releases the parent before the child has its new address
/// space. Facts read from that link too early describe the wrong file.
pub(crate) fn spawn_sleep() -> std::io::Result<(Child, std::fs::Metadata)> {
    let executable = executable_path("sleep").ok_or(std::io::ErrorKind::NotFound)?;
    let metadata = std::fs::metadata(&executable)?;
    let mut child = Command::new(&executable).arg("90").spawn()?;
    if !wait_for_executable(&mut child, &metadata) {
        child.kill().ok();
        child.wait().ok();
        return Err(std::io::Error::other("sleep was not seen to exec"));
    }
    Ok((child, metadata))
}

/// Wait up to 10 s, or until `child` exits, for `/proc/<pid>/exe` to name the
/// file of `executable`.
fn wait_for_executable(child: &mut Child, executable: &std::fs::Metadata) -> bool {
    let link = format!("/proc/{}/exe", child.id());
    let expected = (executable.dev(), executable.ino());
    let named = || std::fs::metadata(&link).is_ok_and(|seen| (seen.dev(), seen.ino()) == expected);
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
        if named() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    named()
}

#[tokio::test]
async fn terminal_capture_waits_for_the_control_pid_to_exec_the_admitted_launcher() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture_with_delayed_helper_exec(INVOCATION, false, true).await?;
    processes.exit_payload()?;
    let mut gate = processes
        .helper_exec_gate
        .take()
        .ok_or("the delayed helper had no exec gate")?;
    let control_pid_reads = Arc::clone(&processes.control_pid_reads);
    let cutoff = Instant::now() + CUTOFF;
    let (helper, gate_result) = tokio::join!(
        manager.terminal_helper(&started, &cgroup, &attempt, &release, cutoff),
        async {
            while control_pid_reads.load(Ordering::Acquire) == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            gate.write_all(b"exec\n")
        }
    );
    gate_result?;
    let helper = require_held(helper?)?;
    helper.capture(cutoff).await?.retire(cutoff).await?;
    assert_eq!(
        processes.helper.0.wait()?.signal(),
        Some(rustix::process::Signal::KILL.as_raw())
    );
    Ok(())
}

#[tokio::test]
async fn a_successful_payload_with_a_helper_that_never_execs_times_out_closed() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture_with_delayed_helper_exec(INVOCATION, false, true).await?;
    processes.exit_payload()?;
    let cutoff = Instant::now() + Duration::from_millis(100);
    let observed = manager
        .terminal_helper(&started, &cgroup, &attempt, &release, cutoff)
        .await;
    match observed {
        Err(TerminalCaptureError::Deadline) | Ok(TerminalHelperState::Pending) => {
            assert!(processes.control_pid_reads.load(Ordering::Acquire) > 0);
        }
        Err(error) => return Err(format!("unexpected helper failure: {error}").into()),
        Ok(TerminalHelperState::Held(_)) => {
            return Err("a helper that never execs cannot be admitted for capture".into());
        }
        Ok(TerminalHelperState::Ended) => {
            return Err("a live helper cannot be reported as ended".into());
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_foreign_control_pid_cannot_name_a_process_outside_the_original_cgroup() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(INVOCATION, false).await?;
    let foreign = Sleeper(Command::new("sleep").arg("90").spawn()?);
    processes
        .control_pid
        .store(foreign.0.id(), Ordering::Release);
    processes.exit_payload()?;
    assert_not_alone(&manager, &started, &cgroup, &attempt, &release).await;
    Ok(())
}

#[tokio::test]
async fn a_descendant_cgroup_forfeits_terminal_capture() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(INVOCATION, false).await?;
    processes.exit_payload()?;
    std::fs::write(processes.cgroup_file("cgroup.stat"), b"nr_descendants 1\n")?;
    assert_not_alone(&manager, &started, &cgroup, &attempt, &release).await;
    Ok(())
}

async fn assert_not_alone(
    manager: &SystemdTransientUnitTransport,
    started: &SystemdVerifiedStart,
    cgroup: &BoundAttemptCgroup,
    attempt: &AdmittedAttempt,
    release: &ReleaseOutcome,
) {
    let began = Instant::now();
    let observed = manager
        .terminal_helper(started, cgroup, attempt, release, began + CUTOFF)
        .await;
    assert!(
        matches!(
            observed,
            Err(TerminalCaptureError::Cgroup(
                crate::AttemptCgroupError::ControlProcessNotAlone
            ))
        ),
        "after {:?}: {:?}",
        began.elapsed(),
        observed
            .as_ref()
            .map(|state| matches!(state, TerminalHelperState::Held(_)))
            .map_err(ToString::to_string)
    );
}

#[tokio::test]
async fn unreadable_terminal_counters_forfeit_the_capture() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(INVOCATION, false).await?;
    processes.exit_payload()?;
    let cutoff = Instant::now() + CUTOFF;
    let helper = require_held(
        manager
            .terminal_helper(&started, &cgroup, &attempt, &release, cutoff)
            .await?,
    )?;
    std::fs::remove_file(processes.cgroup_file("pids.events.local"))?;
    assert!(matches!(
        helper.capture(cutoff).await,
        Err(TerminalCaptureError::Cgroup(
            crate::AttemptCgroupError::CgroupSourceOpen {
                property: "pids.events.local",
                ..
            }
        ))
    ));
    Ok(())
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
    let running = resources
        .runtime_timeout()
        .ok_or("missing running witness")?;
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
    let cutoff = Instant::now() + CUTOFF;
    let lease = || manager.terminal_helper(&started, &cgroup, &attempt, &release, cutoff);
    assert!(matches!(lease().await?, TerminalHelperState::Pending));
    processes.exit_payload()?;
    let pid = processes.helper.0.id();
    let membership = processes.cgroup_file("cgroup.procs");
    let helper = require_held(lease().await?)?;
    std::fs::write(&membership, format!("{pid}\n{}\n", std::process::id()))?;
    assert!(matches!(
        helper.capture(cutoff).await,
        Err(TerminalCaptureError::Cgroup(
            AttemptCgroupError::ControlProcessNotAlone
        ))
    ));
    assert!(processes.helper.0.try_wait()?.is_none());
    std::fs::write(membership, format!("{pid}\n"))?;
    let helper = require_held(lease().await?)?;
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

#[tokio::test]
async fn the_helper_lease_requires_the_released_invocation_cgroup_and_unit() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        processes,
    } = terminal_fixture(INVOCATION, false).await?;
    let cutoff = Instant::now() + CUTOFF;
    let cgroup = cgroup.invoked([0x44; 16]);
    assert!(matches!(
        manager
            .terminal_helper(&started, &cgroup, &attempt, &release, cutoff)
            .await,
        Err(TerminalCaptureError::ReleasedInvocation)
    ));
    let other_root = tempfile::tempdir()?;
    let other_cgroup =
        cgroup_fixture(other_root.path(), processes.helper.0.id(), &started)?.invoked(INVOCATION);
    assert!(matches!(
        manager
            .terminal_helper(&started, &other_cgroup, &attempt, &release, cutoff)
            .await,
        Err(TerminalCaptureError::ReleasedInvocation)
    ));
    let other_unit = SystemdVerifiedStart::for_test(
        TransientServiceUnitName::from_attempt_id([0x42; 16])?,
        UNIT,
    )?;
    let cgroup = cgroup.invoked(INVOCATION);
    assert!(matches!(
        manager
            .terminal_helper(&other_unit, &cgroup, &attempt, &release, cutoff)
            .await,
        Err(TerminalCaptureError::ReleasedInvocation)
    ));
    assert!(matches!(
        manager
            .terminal_helper(&started, &cgroup, &attempt, &release, cutoff)
            .await?,
        TerminalHelperState::Pending
    ));
    Ok(())
}

struct Leased {
    helper: VerifiedTerminalHelper,
    processes: FixtureProcesses,
    cgroup: BoundAttemptCgroup,
    cutoff: Instant,
}

async fn leased() -> TestResult<Leased> {
    leased_settling(INVOCATION).await
}

async fn leased_settling(settled_invocation: [u8; 16]) -> TestResult<Leased> {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(settled_invocation, false).await?;
    processes.exit_payload()?;
    let cutoff = Instant::now() + CUTOFF;
    let helper = require_held(
        manager
            .terminal_helper(&started, &cgroup, &attempt, &release, cutoff)
            .await?,
    )?;
    Ok(Leased {
        helper,
        processes,
        cgroup,
        cutoff,
    })
}

fn same_owner_as_init() -> bool {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata("/proc/1").map_or(true, |init| {
        init.uid() == rustix::process::getuid().as_raw()
    })
}

#[tokio::test]
async fn kernel_reads_report_a_panicking_reader_and_a_passed_deadline() {
    let later = Instant::now() + CUTOFF;
    assert!(matches!(
        kernel_read(later, || -> Result<(), TerminalCaptureError> {
            assert!(std::hint::black_box(false), "injected reader panic");
            Ok(())
        })
        .await,
        Err(TerminalCaptureError::Observer(_))
    ));
    assert!(matches!(
        kernel_read(Instant::now(), || Ok(1)).await,
        Err(TerminalCaptureError::Deadline)
    ));
    assert!(matches!(kernel_read(later, || Ok(1)).await, Ok(1)));
}

#[test]
fn the_check_time_needs_a_readable_nonzero_clock() {
    assert!(matches!(
        checked_from(Err(std::io::Error::other("no clock"))),
        Err(TerminalCaptureError::Clock(_))
    ));
    assert!(matches!(
        checked_from(Ok(0)),
        Err(TerminalCaptureError::Clock(_))
    ));
    assert_eq!(checked_from(Ok(5)).ok().map(NonZeroU64::get), Some(5));
}

#[test]
fn a_helper_lease_needs_a_duplicable_work_handle() -> TestResult {
    let file = File::open("/dev/null")?;
    assert!(matches!(
        retain_work(Some(&file), |_| Err(std::io::Error::other("no dup"))),
        Err(TerminalCaptureError::RetainWork(_))
    ));
    assert!(matches!(
        retain_work(Some(&file), File::try_clone),
        Ok(Some(_))
    ));
    assert!(matches!(retain_work(None, File::try_clone), Ok(None)));
    Ok(())
}

#[tokio::test]
async fn a_changed_or_unreadable_stop_post_forfeits_the_recheck() -> TestResult {
    let leased = leased_settling([0x55; 16]).await?;
    let Leased {
        helper,
        processes,
        cutoff,
        ..
    } = &leased;
    helper.recheck(*cutoff).await?;
    assert!(matches!(
        helper.recheck(Instant::now()).await,
        Err(TerminalCaptureError::Deadline)
    ));
    processes
        .control_pid
        .store(std::process::id(), Ordering::Release);
    assert!(matches!(
        helper.recheck(*cutoff).await,
        Err(TerminalCaptureError::Changed)
    ));
    processes
        .control_pid
        .store(processes.helper.0.id(), Ordering::Release);
    processes.settle_for_custody();
    assert!(matches!(
        helper.recheck(*cutoff).await,
        Err(TerminalCaptureError::Manager(_))
    ));
    Ok(())
}

#[tokio::test]
async fn the_kernel_checks_refuse_a_foreign_cgroup_member_a_wrong_executable_and_bad_work(
) -> TestResult {
    let Leased {
        helper,
        processes,
        cutoff,
        ..
    } = leased().await?;
    let observation = helper.observation;
    helper.kernel.check(observation)?;
    let membership = processes.cgroup_file("cgroup.procs");
    let original = std::fs::read(&membership)?;
    std::fs::write(
        &membership,
        format!("{}\n{}\n", processes.helper.0.id(), std::process::id()),
    )?;
    assert!(matches!(
        helper.kernel.check(observation),
        Err(TerminalCaptureError::Cgroup(
            AttemptCgroupError::ControlProcessNotAlone
        ))
    ));
    std::fs::write(&membership, original)?;
    let mut kernel = Arc::try_unwrap(helper.kernel).map_err(|_| "the kernel was shared")?;
    let identity = kernel.launcher.identity;
    kernel.launcher.identity.1 += 1;
    assert!(matches!(
        kernel.check(observation),
        Err(TerminalCaptureError::Process(
            KernelObservationError::Executable
        ))
    ));
    let kernel = Arc::new(kernel);
    assert!(matches!(
        read_terminal_events(Arc::clone(&kernel), observation, cutoff).await,
        Err(TerminalCaptureError::Process(
            KernelObservationError::Executable
        ))
    ));
    let mut kernel = Arc::try_unwrap(kernel).map_err(|_| "the kernel was shared")?;
    kernel.launcher.identity = identity;
    kernel.work = Some(File::open("/dev/null")?);
    assert!(matches!(
        read_terminal_events(Arc::new(kernel), observation, cutoff).await,
        Err(TerminalCaptureError::Process(_))
    ));
    Ok(())
}

#[tokio::test]
async fn a_snapshot_is_retired_only_before_its_deadline_and_only_if_the_signal_lands() -> TestResult
{
    let Leased {
        helper,
        mut processes,
        cutoff,
        ..
    } = leased().await?;
    let snapshot = helper.capture(cutoff).await?;
    assert!(matches!(
        snapshot.retire(Instant::now()).await,
        Err(TerminalCaptureError::Deadline)
    ));
    assert!(processes.helper.0.try_wait()?.is_none());

    let Leased {
        helper,
        processes: _other,
        cutoff,
        ..
    } = leased().await?;
    let mut snapshot = helper.capture(cutoff).await?;
    if !same_owner_as_init() {
        Arc::get_mut(&mut snapshot.kernel)
            .ok_or("the kernel was shared")?
            .helper = MainProcess::open(1)?;
        assert!(matches!(
            snapshot.retire(cutoff).await,
            Err(TerminalCaptureError::Process(
                KernelObservationError::ControlSignal(_)
            ))
        ));
    }
    processes.helper.0.kill()?;
    Ok(())
}

#[tokio::test]
async fn emptiness_proofs_surface_retention_and_cgroup_read_failures() -> TestResult {
    let Leased {
        helper,
        processes,
        cgroup,
        cutoff,
    } = leased().await?;
    assert!(matches!(
        prove_retained_empty(
            Err(TerminalCaptureError::Cgroup(
                AttemptCgroupError::ControlProcessNotAlone
            )),
            cutoff
        )
        .await,
        Err(TerminalCaptureError::Cgroup(
            AttemptCgroupError::ControlProcessNotAlone
        ))
    ));
    let observation = helper.observation;
    let launcher = helper.kernel.launcher.clone();
    for (retained, work) in [
        (Err(TerminalCaptureError::Deadline), Ok(None)),
        (
            Ok(cgroup.retain_for_observation()?),
            Err(TerminalCaptureError::RetainWork(std::io::Error::other(
                "no dup",
            ))),
        ),
    ] {
        assert!(
            open_retained(retained, work, launcher.clone(), observation, cutoff)
                .await
                .is_err()
        );
    }
    std::fs::write(processes.cgroup_file("cgroup.events"), b"nonsense\n")?;
    assert!(matches!(
        prove_empty(&cgroup, Instant::now() + CUTOFF).await,
        Err(TerminalCaptureError::Cgroup(_))
    ));
    Ok(())
}

#[tokio::test]
async fn a_released_invocation_needs_a_representable_cgroup_device() -> TestResult {
    let TerminalFixture {
        started,
        cgroup,
        attempt,
        release,
        mut processes,
        ..
    } = terminal_fixture(INVOCATION, false).await?;
    let released = release
        .released_observation()
        .ok_or("the release was not observed")?;
    assert!(matches!(
        same_invocation(released, &cgroup, (u64::MAX, 0), &started, &attempt),
        Err(TerminalCaptureError::Process(
            KernelObservationError::Device
        ))
    ));
    assert!(same_invocation(
        released,
        &cgroup,
        cgroup.identity(),
        &started,
        &attempt
    )?);
    processes.exit_payload()?;
    Ok(())
}

#[tokio::test]
async fn the_stop_post_read_is_bounded_and_only_a_missing_control_pid_means_no_helper() -> TestResult
{
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture([0x55; 16], false).await?;
    processes.exit_payload()?;
    assert!(matches!(
        manager
            .terminal_helper(&started, &cgroup, &attempt, &release, Instant::now())
            .await,
        Err(TerminalCaptureError::Deadline)
    ));
    let cutoff = Instant::now() + CUTOFF;
    processes.settle_for_custody();
    assert!(matches!(
        manager
            .terminal_helper(&started, &cgroup, &attempt, &release, cutoff)
            .await,
        Err(TerminalCaptureError::Manager(_))
    ));
    Ok(())
}

#[tokio::test]
async fn a_unit_settled_before_the_helper_lease_has_no_helper() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(INVOCATION, false).await?;
    processes.exit_payload()?;
    processes.settle_for_custody();
    let cutoff = Instant::now() + CUTOFF;
    assert!(matches!(
        manager
            .terminal_helper(&started, &cgroup, &attempt, &release, cutoff)
            .await?,
        TerminalHelperState::Ended
    ));
    Ok(())
}

#[tokio::test]
async fn a_capture_forfeits_when_the_stop_post_changed_after_the_terminal_reads() -> TestResult {
    let Leased {
        helper,
        processes,
        cutoff,
        ..
    } = leased().await?;
    processes
        .control_pid
        .store(std::process::id(), Ordering::Release);
    assert!(matches!(
        helper.capture(cutoff).await,
        Err(TerminalCaptureError::Changed)
    ));
    Ok(())
}

#[tokio::test]
async fn a_release_needs_an_observed_unit_and_a_representable_cgroup_device() -> TestResult {
    let TerminalFixture {
        started,
        cgroup,
        attempt,
        release,
        mut processes,
        ..
    } = terminal_fixture(INVOCATION, false).await?;
    let unobserved = ReleaseOutcome::new(None, None, None);
    assert!(matches!(
        verify_release(&started, &cgroup, &attempt, cgroup.identity(), &unobserved),
        Err(TerminalCaptureError::ReleasedInvocation)
    ));
    assert!(matches!(
        verify_release(&started, &cgroup, &attempt, (u64::MAX, 0), &release),
        Err(TerminalCaptureError::Process(
            KernelObservationError::Device
        ))
    ));
    assert_eq!(
        verify_release(&started, &cgroup, &attempt, cgroup.identity(), &release)?.1,
        INVOCATION
    );
    processes.exit_payload()?;
    Ok(())
}
