use std::{
    fs::File,
    future::Future,
    io::Write,
    net::SocketAddr,
    os::{
        fd::{AsFd, OwnedFd as StdOwnedFd},
        unix::net::UnixStream,
    },
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};

use pos_reference::sandbox_provider_protocol::{
    LocalNetworkTermination, NetworkCapability, NetworkCaptureStore, NetworkExchangePlan,
    NetworkExchangeReply, NetworkExchangeRequest, SandboxExecutionMode,
};
use zbus::OwnedFd;

use super::*;
use crate::test_fixtures::{
    authority, capability, capture_store, grant_authority, plan, remote, LoopbackConnector,
    TestResult, ATTEMPT, OTHER, REQUEST, RESPONSE,
};
use crate::ActivatedRootDirectory;
use crate::{
    EstablishedNetwork, LocalProxyBindError, SystemdTransientUnitValue, TransientServiceUnitName,
};

mod adapter;
mod cancellation;
mod ownership;

const HOST_SERVICE: &str = "piglor-host-service-v1";
const RELEASE: &str = "piglor-release-v1";
const WORK: &str = "size=4096,nosuid,nodev,noexec";
const GENEROUS_WATCHDOG_MS: u64 = 30_000;

#[derive(Debug, thiserror::Error)]
#[error("injected failure")]
struct Injected;

impl crate::SetupError for Injected {
    fn setup_class(&self) -> crate::SetupClass {
        crate::SetupClass::Creation
    }

    fn removal(&self) -> Option<crate::NetworkRemovalFailure> {
        None
    }
}

type Log = Arc<Mutex<Vec<String>>>;

fn record(log: &Log, entry: &str) {
    if let Ok(mut log) = log.lock() {
        log.push(entry.to_owned());
    }
}

fn recorded(log: &Log) -> Vec<String> {
    log.lock().map(|log| log.clone()).unwrap_or_default()
}

/// What the fake host saw in the compiled request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Observed {
    root: String,
    descriptors: Vec<String>,
    families: (bool, Vec<String>),
    work: Vec<(String, String)>,
    kill_signal: Option<i32>,
}

enum AdapterScript {
    /// Do nothing with FD 3.
    None,
    /// Send one planned NXQ1, read its reply, then close.
    Exchange(NetworkExchangePlan),
    /// Hold FD 3 open and silent until the test ends.
    Silent,
    /// Send a zero-length frame, then hold FD 3 open.
    ProtocolViolation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    Start,
    /// The verified start is no valid RQE1.
    RequestedConfiguration,
    Bind,
    Evidence,
    /// The baseline snapshot's `observed-at` could not be read.
    UntimedEvidence,
    HangEvidence,
    Kill,
    ReadCgroup,
    /// The cgroup's second emptiness poll fails.
    ReadCgroupAfterFirst,
    KillCgroup,
    HangStart,
    HangBind,
    HangKill,
    HangStop,
    HangControlPid,
    /// A kill or stop is acknowledged, but the unit's tasks linger.
    Lingering,
    /// A task keeps the attempt cgroup populated after the adapter is done, until a kill or stop.
    CgroupRemainsPopulated,
    /// A task the unit's stop pass missed keeps the cgroup populated until it is reaped.
    Straggler,
    /// A child of the main process: only the unit's own stop pass, which kills every process
    /// but the main one when `KillSignal` is `SIGKILL`, ends it.
    Child,
}

type ExecCommands = Vec<(String, Vec<String>, bool)>;

type Reply = Arc<Mutex<Option<Result<Vec<u8>, String>>>>;

struct FakeHost {
    log: Log,
    faults: Vec<Fault>,
    observed: Arc<Mutex<Observed>>,
    exec_start: Arc<Mutex<ExecCommands>>,
    adapter: AdapterScript,
    adapter_reply: Reply,
    held: Arc<Mutex<Vec<UnixStream>>>,
    empty_after: usize,
    polls: Arc<AtomicUsize>,
    cgroup_kills: Arc<AtomicUsize>,
    killed: Arc<AtomicBool>,
    /// The `ActiveEnterTimestampMonotonic` reported, in nanoseconds; `None`
    /// reports the time of the read.
    activated: Option<u64>,
    /// The adapter's use of its standard streams; `None` closes them at once.
    stdio: Option<adapter::StdioScript>,
    /// Set once the stdio adapter finished; until then the cgroup is busy.
    adapter_done: Arc<AtomicBool>,
    /// Set once an acknowledged kill or a stop ended the unit's tasks: the
    /// cgroup is then empty, however many polls it had to see otherwise.
    host_ended: Arc<AtomicBool>,
    /// The stop-post control process the manager reports, if any.
    hold: Option<NonZeroU32>,
    /// Set once the stragglers of a held cgroup were killed.
    reaped: Arc<AtomicBool>,
    /// The main process was killed.
    main_ended: Arc<AtomicBool>,
    /// A kill of every process also ended the stop-post helper.
    helper_ended: Arc<AtomicBool>,
    /// The unit's stop pass killed every process but the main one.
    stop_pass: Arc<AtomicBool>,
    /// What the stdio adapter observed.
    stdio_report: Arc<Mutex<adapter::StdioReport>>,
    /// The releases the barrier made, seen by the stdio adapter.
    released: Arc<Mutex<Vec<(String, Instant)>>>,
    /// Descriptors held as systemd holds its duplicates of the unit ends.
    systemd_held: Arc<Mutex<Vec<StdOwnedFd>>>,
    /// A duplicate of each stdout write end a never-finishing stdio adapter
    /// keeps open, which the kill watches.
    adapter_stdout: Arc<Mutex<Vec<StdOwnedFd>>>,
}

const NANOSECONDS_PER_SECOND: i128 = 1_000_000_000;

/// `CLOCK_MONOTONIC` now, in nanoseconds.
fn monotonic_now_ns() -> u64 {
    let now = clock_gettime(ClockId::Monotonic);
    u64::try_from(i128::from(now.tv_sec) * NANOSECONDS_PER_SECOND + i128::from(now.tv_nsec))
        .unwrap_or_default()
}

impl FakeHost {
    fn new(log: &Log) -> Self {
        Self {
            log: Arc::clone(log),
            faults: Vec::new(),
            observed: Arc::default(),
            exec_start: Arc::default(),
            adapter: AdapterScript::None,
            adapter_reply: Arc::default(),
            held: Arc::default(),
            empty_after: 0,
            polls: Arc::default(),
            cgroup_kills: Arc::default(),
            killed: Arc::default(),
            activated: None,
            stdio: None,
            adapter_done: Arc::default(),
            host_ended: Arc::default(),
            hold: None,
            reaped: Arc::default(),
            main_ended: Arc::default(),
            helper_ended: Arc::default(),
            stop_pass: Arc::default(),
            stdio_report: Arc::default(),
            released: Arc::default(),
            systemd_held: Arc::default(),
            adapter_stdout: Arc::default(),
        }
    }

    fn observe(&self, request: &TransientUnitRequest) -> Option<StdOwnedFd> {
        let mut observed = Observed::default();
        for property in request.requested_properties() {
            absorb(&mut observed, property.value());
        }
        observed.kill_signal = request
            .requested_properties()
            .iter()
            .find(|property| property.name() == "KillSignal")
            .and_then(|property| match property.value() {
                SystemdTransientUnitValue::Static(crate::SystemdHardeningValue::I32(signal)) => {
                    Some(*signal)
                }
                _other => None,
            });
        observed.descriptors = extra_descriptors(request)
            .iter()
            .map(|(_, name)| name.clone())
            .collect();
        if let Ok(mut slot) = self.observed.lock() {
            *slot = observed;
        }
        if let Ok(mut slot) = self.exec_start.lock() {
            *slot = exec_start_of(request);
        }
        extra_descriptors(request)
            .iter()
            .find(|(_, name)| name == HOST_SERVICE)
            .and_then(|(descriptor, _)| descriptor.as_fd().try_clone_to_owned().ok())
    }

    fn hold(&self, stream: UnixStream) {
        if let Ok(mut held) = self.held.lock() {
            held.push(stream);
        }
    }

    fn drive(&self, adapter_end: StdOwnedFd) {
        let mut stream = UnixStream::from(adapter_end);
        match &self.adapter {
            AdapterScript::None => {}
            AdapterScript::Silent => self.hold(stream),
            AdapterScript::ProtocolViolation => {
                stream.write_all(&[0, 0, 0, 0]).ok();
                self.hold(stream);
            }
            AdapterScript::Exchange(plan) => {
                let plan = plan.clone();
                let reply = Arc::clone(&self.adapter_reply);
                thread::spawn(move || {
                    let outcome = NetworkExchangeRequest::new(&plan, REQUEST)
                        .map_err(|error| error.to_string())
                        .and_then(|request| {
                            request
                                .write_to(&mut stream)
                                .map_err(|error| error.to_string())
                        })
                        .and_then(|()| {
                            NetworkExchangeReply::read_from(&mut stream, ATTEMPT, &plan)
                                .map_err(|error| error.to_string())
                        })
                        .and_then(|reply| {
                            reply
                                .response_bytes()
                                .map(<[u8]>::to_vec)
                                .ok_or_else(|| "the reply was not captured".to_owned())
                        });
                    if let Ok(mut slot) = reply.lock() {
                        *slot = Some(outcome);
                    }
                });
            }
        }
    }

    fn faulty(&self, fault: Fault) -> bool {
        self.faults.contains(&fault)
    }

    /// An acknowledged kill or a stop ends the unit's tasks, unless they
    /// linger.
    fn end_tasks(&self) {
        if !self.faulty(Fault::Lingering) {
            self.host_ended.store(true, Ordering::SeqCst);
            self.stop_pass.store(true, Ordering::SeqCst);
        }
    }

    /// A SIGKILL of every process (`all`) or of the main process only.
    fn send_kill(&self, all: bool) -> impl Future<Output = Result<(), Injected>> + Send + use<> {
        record(&self.log, if all { "kill" } else { "kill_main" });
        self.killed.store(true, Ordering::SeqCst);
        let outcome = if self.faulty(Fault::Kill) {
            Err(Injected)
        } else {
            if all {
                self.helper_ended.store(true, Ordering::SeqCst);
                self.end_tasks();
            } else {
                self.end_main();
            }
            Ok(())
        };
        let hang = self.faulty(Fault::HangKill);
        let stdout = Arc::clone(&self.adapter_stdout);
        async move {
            output_read(&stdout).await;
            hang_if(hang).await;
            outcome
        }
    }

    /// The kill ended the main process; the unit's stop pass then ends the other processes when
    /// the unit asks for `SIGKILL`.
    fn end_main(&self) {
        if !self.faulty(Fault::Lingering) {
            self.main_ended.store(true, Ordering::SeqCst);
            if self.observed().kill_signal == Some(9) {
                self.stop_pass.store(true, Ordering::SeqCst);
            }
        }
    }

    fn observed(&self) -> Observed {
        self.observed
            .lock()
            .map(|observed| observed.clone())
            .unwrap_or_default()
    }
}

fn absorb(observed: &mut Observed, value: &SystemdTransientUnitValue) {
    match value {
        SystemdTransientUnitValue::RootDirectory(root) => observed.root.clone_from(root),
        SystemdTransientUnitValue::RestrictAddressFamilies(families) => {
            observed.families.clone_from(families);
        }
        SystemdTransientUnitValue::TemporaryFileSystem(work) => observed.work.clone_from(work),
        _other => {}
    }
}

fn exec_start_of(request: &TransientUnitRequest) -> ExecCommands {
    request
        .requested_properties()
        .iter()
        .find_map(|property| match property.value() {
            SystemdTransientUnitValue::ExecCommands(commands) => Some(commands.clone()),
            _other => None,
        })
        .unwrap_or_default()
}

fn extra_descriptors(request: &TransientUnitRequest) -> &[(OwnedFd, String)] {
    request
        .requested_properties()
        .iter()
        .find_map(|property| match property.value() {
            SystemdTransientUnitValue::ExtraFileDescriptors(descriptors) => {
                Some(descriptors.as_slice())
            }
            _other => None,
        })
        .unwrap_or_default()
}

#[derive(Debug)]
struct FakeCgroup {
    directory: File,
    log: Log,
    polls: Arc<AtomicUsize>,
    kills: Arc<AtomicUsize>,
    empty_after: usize,
    first_read_finishes_at: Option<Instant>,
    read_failure: CgroupReadFailure,
    fail_kill: bool,
    /// A task keeps the cgroup populated until a kill or stop ends the unit's tasks.
    remains_populated: bool,
    /// No unit task remains once the stdio adapter finished.
    adapter_done: Arc<AtomicBool>,
    /// No unit task remains once a kill or stop ended them.
    host_ended: Arc<AtomicBool>,
    /// The task that remains beyond the main process and the helper.
    remaining: Remaining,
    reaped: Arc<AtomicBool>,
    main_ended: Arc<AtomicBool>,
    stop_pass: Arc<AtomicBool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Remaining {
    Nothing,
    /// A task the stop pass missed, until it is reaped.
    Straggler,
    /// A child of the main process, until the unit's stop pass.
    Child,
}

#[derive(Clone, Copy, Debug)]
enum CgroupReadFailure {
    Never,
    FirstRead,
    AfterFirst,
}

impl FakeCgroup {
    /// Whether no unit task remains at poll `polls`: the adapter finished and
    /// enough polls passed, or a kill or stop ended the tasks.
    fn tasks_gone(&self, polls: usize) -> bool {
        let finished = polls > self.empty_after && self.adapter_done.load(Ordering::SeqCst);
        let child_left =
            self.remaining == Remaining::Child && !self.stop_pass.load(Ordering::SeqCst);
        let ended = (finished && !self.remains_populated)
            || self.host_ended.load(Ordering::SeqCst)
            || self.main_ended.load(Ordering::SeqCst);
        ended && !child_left
    }

    /// Whether a task other than the held helper remains.
    fn others_remain(&self, held: Option<NonZeroU32>) -> bool {
        self.remaining == Remaining::Straggler
            && held.is_some()
            && !self.reaped.load(Ordering::SeqCst)
    }
}

impl UnitCgroup for FakeCgroup {
    type Error = Injected;

    fn is_empty_except(&mut self, held: Option<NonZeroU32>) -> Result<bool, Injected> {
        if let Some(deadline) = self.first_read_finishes_at.take() {
            let before_read = Instant::now();
            assert!(
                before_read < deadline,
                "the read must start before the cutoff"
            );
            thread::sleep(deadline.duration_since(before_read));
        }
        let polls = self.polls.fetch_add(1, Ordering::SeqCst) + 1;
        let failed = match self.read_failure {
            CgroupReadFailure::Never => false,
            CgroupReadFailure::FirstRead => polls == 1,
            CgroupReadFailure::AfterFirst => polls > 1,
        };
        if failed {
            Err(Injected)
        } else {
            Ok(!self.others_remain(held) && self.tasks_gone(polls))
        }
    }

    fn kill_except(&mut self, held: Option<NonZeroU32>) -> Result<(), Injected> {
        record(&self.log, "cgroup_kill");
        if held.is_some() {
            self.reaped.store(true, Ordering::SeqCst);
        }
        self.kills.fetch_add(1, Ordering::SeqCst);
        if self.fail_kill {
            Err(Injected)
        } else {
            Ok(())
        }
    }

    fn identity(&self) -> (u64, u64) {
        FAKE_CGROUP
    }

    fn directory(&self) -> BorrowedFd<'_> {
        self.directory.as_fd()
    }
}

/// The fake's RQE1 records the unit name in its root directory. An
/// empty name represents a start with no valid RQE1.
impl RequestedConfiguration for String {
    fn requested_configuration_evidence(
        &self,
        attempt_id: [u8; 16],
        agr1_digest: [u8; 32],
    ) -> Result<
        pos_reference::sandbox_provider_protocol::RequestedConfigurationEvidence,
        pos_reference::sandbox_provider_protocol::SandboxProviderProtocolError,
    > {
        use pos_reference::sandbox_provider_protocol::{
            DbusProperty, DbusValue, RequestedConfigurationEvidence,
            RequestedConfigurationEvidenceFields, RequestedConfigurationStatus,
            SandboxProviderProtocolError,
        };
        if self.is_empty() {
            return Err(SandboxProviderProtocolError::FieldOutOfBounds);
        }
        let launcher = "/.pigloros/release-launcher";
        let mut requested = vec![
            DbusProperty {
                name: "Type".to_owned(),
                value: DbusValue::String("exec".to_owned()),
            },
            DbusProperty {
                name: "KillSignal".to_owned(),
                value: DbusValue::I32(9),
            },
            DbusProperty {
                name: "ExecStopPost".to_owned(),
                value: DbusValue::Commands(vec![(
                    launcher.to_owned(),
                    vec![launcher.to_owned(), "terminal-hold".to_owned()],
                    true,
                )]),
            },
            DbusProperty {
                name: "RootDirectory".to_owned(),
                value: DbusValue::String(format!("/attempts/{self}")),
            },
            DbusProperty {
                name: "TimeoutStopUSec".to_owned(),
                value: DbusValue::U64(60_000_000),
            },
            DbusProperty {
                name: "SystemCallErrorNumber".to_owned(),
                value: DbusValue::I32(1),
            },
        ];
        requested.sort_by(|left, right| {
            (left.name.len(), &left.name).cmp(&(right.name.len(), &right.name))
        });
        let mut readback = requested.clone();
        readback.push(DbusProperty {
            name: "RootImagePolicy".to_owned(),
            value: DbusValue::String(Self::new()),
        });
        readback.sort_by(|left, right| {
            (left.name.len(), &left.name).cmp(&(right.name.len(), &right.name))
        });
        RequestedConfigurationEvidence::new(&RequestedConfigurationEvidenceFields {
            attempt_id,
            agr1_digest,
            status: RequestedConfigurationStatus::Verified,
            requested: Some(requested),
            readback: Some(readback),
        })
    }
}

/// The device and inode every fake cgroup reports.
const FAKE_CGROUP: (u64, u64) = (0x63, 0x67);

impl FakeHost {
    /// The fake's verified start: its unit name, or empty, which is the
    /// fake's invalid RQE1.
    fn started(&self, unit_name: &TransientServiceUnitName) -> String {
        if self.faulty(Fault::RequestedConfiguration) {
            String::new()
        } else {
            unit_name.as_str().to_owned()
        }
    }
}

impl UnitHost for FakeHost {
    type Started = String;
    type Cgroup = FakeCgroup;
    type Error = Injected;
    type Killer = FakeKiller;
    type Evidence = u64;

    fn killer(&self) -> FakeKiller {
        FakeKiller {
            log: Arc::clone(&self.log),
        }
    }

    /// The fake's failed start job.
    fn start_failure(_error: &Injected) -> crate::StartFailure {
        crate::StartFailure {
            job: Some(pos_reference::sandbox_provider_protocol::StartJobResult::Failed),
            readback: None,
        }
    }

    fn start(
        &self,
        unit_name: TransientServiceUnitName,
        request: TransientUnitRequest,
    ) -> impl Future<Output = Result<String, Injected>> + Send {
        record(&self.log, "start");
        self.run_stdio(&request);
        let adapter_end = self.observe(&request);
        let outcome = if self.faulty(Fault::Start) {
            Err(Injected)
        } else {
            if let Some(adapter_end) = adapter_end {
                self.drive(adapter_end);
            }
            Ok(self.started(&unit_name))
        };
        let hang = self.faulty(Fault::HangStart);
        async move {
            hang_if(hang).await;
            outcome
        }
    }

    fn bind_cgroup(
        &self,
        _started: &String,
    ) -> impl Future<Output = Result<FakeCgroup, Injected>> + Send {
        record(&self.log, "bind_cgroup");
        let outcome = if self.faulty(Fault::Bind) {
            Err(Injected)
        } else {
            File::open("/")
                .map_err(|_| Injected)
                .map(|directory| FakeCgroup {
                    directory,
                    log: Arc::clone(&self.log),
                    polls: Arc::clone(&self.polls),
                    kills: Arc::clone(&self.cgroup_kills),
                    empty_after: self.empty_after,
                    first_read_finishes_at: None,
                    read_failure: if self.faulty(Fault::ReadCgroup) {
                        CgroupReadFailure::FirstRead
                    } else if self.faulty(Fault::ReadCgroupAfterFirst) {
                        CgroupReadFailure::AfterFirst
                    } else {
                        CgroupReadFailure::Never
                    },
                    fail_kill: self.faulty(Fault::KillCgroup),
                    remains_populated: self.faulty(Fault::CgroupRemainsPopulated),
                    adapter_done: Arc::clone(&self.adapter_done),
                    host_ended: Arc::clone(&self.host_ended),
                    remaining: if self.faulty(Fault::Straggler) {
                        Remaining::Straggler
                    } else if self.faulty(Fault::Child) {
                        Remaining::Child
                    } else {
                        Remaining::Nothing
                    },
                    reaped: Arc::clone(&self.reaped),
                    main_ended: Arc::clone(&self.main_ended),
                    stop_pass: Arc::clone(&self.stop_pass),
                })
        };
        let hang = self.faulty(Fault::HangBind);
        async move {
            hang_if(hang).await;
            outcome
        }
    }

    fn release_evidence(
        &self,
        _started: &String,
        _cgroup: &FakeCgroup,
    ) -> impl Future<Output = Result<(u64, u64), Injected>> + Send {
        let activated = self.activated.unwrap_or_else(monotonic_now_ns);
        let outcome = if self.faulty(Fault::Evidence) {
            Err(Injected)
        } else if self.faulty(Fault::UntimedEvidence) {
            Ok((activated, 0))
        } else {
            // The evidence is the activation it was read with.
            Ok((activated, activated))
        };
        let hang = self.faulty(Fault::HangEvidence);
        async move {
            hang_if(hang).await;
            outcome
        }
    }

    /// The fake's evidence is the activation it was read with; zero stands
    /// for an unreadable baseline `observed-at`.
    fn evidence_timed(evidence: &u64) -> bool {
        *evidence != 0
    }

    fn stop(
        &self,
        _unit_name: TransientServiceUnitName,
    ) -> impl Future<Output = Result<(), Injected>> + Send {
        record(&self.log, "stop");
        self.end_tasks();
        let hang = self.faulty(Fault::HangStop);
        async move {
            hang_if(hang).await;
            Ok(())
        }
    }

    fn control_pid(
        &self,
        _unit_name: &TransientServiceUnitName,
    ) -> impl Future<Output = Option<NonZeroU32>> + Send {
        let hang = self.faulty(Fault::HangControlPid);
        let hold = self.hold;
        async move {
            tokio::task::yield_now().await;
            hang_if(hang).await;
            hold
        }
    }

    fn kill(
        &self,
        _unit_name: TransientServiceUnitName,
    ) -> impl Future<Output = Result<(), Injected>> + Send {
        self.send_kill(true)
    }

    fn kill_main(
        &self,
        _unit_name: TransientServiceUnitName,
    ) -> impl Future<Output = Result<(), Injected>> + Send {
        self.send_kill(false)
    }
}

/// Until the provider read every byte the stdio adapters queued on `stdout`.
///
/// A kill answers only then, so the ending it leads to never overtakes the
/// capture's first read, however late the supervision was first polled. Each
/// yield lets the runtime poll its I/O driver, which reports the channel
/// readable to the capture. The wait is bounded by the termination call (at
/// least `MIN_TERMINATION_CALL`, 1 s), acknowledged kills included: the
/// capture's read needs one driver turn on an idle runtime, so a capture
/// still unread after a whole termination call is a real fault, and the kill
/// then counts as unanswered and the test fails on its ending.
async fn output_read(stdout: &Mutex<Vec<StdOwnedFd>>) {
    while queued(stdout) > 0 {
        tokio::task::yield_now().await;
    }
}

/// The bytes queued on every channel in `stdout`.
fn queued(stdout: &Mutex<Vec<StdOwnedFd>>) -> u64 {
    stdout
        .lock()
        .map(|held| {
            held.iter()
                .filter_map(|end| rustix::io::ioctl_fionread(end).ok())
                .sum()
        })
        .unwrap_or_default()
}

/// Never finishes when `hang` is set.
async fn hang_if(hang: bool) {
    if hang {
        std::future::pending::<()>().await;
    }
}

/// The kill handle an execution that was dropped falls back on.
struct FakeKiller {
    log: Log,
}

impl UnitKiller for FakeKiller {
    async fn kill(self, _unit_name: TransientServiceUnitName) {
        record(&self.log, "guard_kill");
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BarrierFault {
    None,
    Take,
    Invocation,
    Release,
    Hang,
}

struct FakeBarrier {
    log: Log,
    released: Arc<Mutex<Vec<(String, Instant)>>>,
    /// The RQE1 digest each release was handed.
    requested: Arc<Mutex<Vec<[u8; 32]>>>,
    fault: BarrierFault,
    /// Requested as the release completes, so supervision sees it first.
    cancel_on_release: Option<Arc<AttemptCancel>>,
}

impl FakeBarrier {
    /// Record the RQE1 digest a release was handed.
    fn hand(&self, attempt: &ActiveAttempt) {
        if let Ok(mut requested) = self.requested.lock() {
            requested.push(attempt.requested_configuration_evidence());
        }
    }

    fn new(log: &Log) -> Self {
        Self {
            log: Arc::clone(log),
            released: Arc::default(),
            requested: Arc::default(),
            fault: BarrierFault::None,
            cancel_on_release: None,
        }
    }
}

impl LaunchBarrier for FakeBarrier {
    type Error = Injected;
    type Evidence = usize;

    fn prepare(
        &mut self,
        _attempt: &AdmittedAttempt,
    ) -> Result<(LauncherInvocation, OwnedFd), Injected> {
        if self.fault == BarrierFault::Invocation {
            return Err(Injected);
        }
        let invocation = crate::test_fixtures::invocation().map_err(|_| Injected)?;
        record(&self.log, "take_unit_end");
        if self.fault == BarrierFault::Take {
            return Err(Injected);
        }
        File::open("/dev/null")
            .map(|file| (invocation, OwnedFd::from(StdOwnedFd::from(file))))
            .map_err(|_| Injected)
    }

    fn release(
        &mut self,
        attempt: &ActiveAttempt,
        cgroup: CgroupView<'_>,
        network: Option<&(dyn crate::NetworkReadback + Sync)>,
    ) -> impl Future<Output = Result<(), Injected>> + Send {
        // A Local attempt hands the barrier its network to read back.
        if let Some(network) = network {
            record(&self.log, "readback");
            assert!(network.readback(std::time::Instant::now()).is_err());
        }
        record(&self.log, "release");
        assert_eq!(cgroup.identity(), FAKE_CGROUP);
        self.hand(attempt);
        if let Ok(mut released) = self.released.lock() {
            released.push((attempt.unit_name().as_str().to_owned(), attempt.deadline()));
        }
        let outcome = if self.fault == BarrierFault::Release {
            Err(Injected)
        } else {
            Ok(())
        };
        let hang = self.fault == BarrierFault::Hang;
        released(hang, self.cancel_on_release.clone(), outcome)
    }

    fn evidence(&mut self) -> usize {
        self.attempts()
    }
}

impl FakeBarrier {
    /// How many releases were attempted: the barrier's evidence.
    fn attempts(&self) -> usize {
        self.released
            .lock()
            .map(|released| released.len())
            .unwrap_or_default()
    }
}

/// A release that never ends when `hang`, and otherwise requests `cancel`
/// as it completes.
async fn released(
    hang: bool,
    cancel: Option<Arc<AttemptCancel>>,
    outcome: Result<(), Injected>,
) -> Result<(), Injected> {
    if hang {
        std::future::pending::<()>().await;
    }
    if let Some(cancel) = cancel {
        cancel.cancel(pos_reference::sandbox_provider_protocol::CancelSource::CancelRequest);
    }
    outcome
}

struct LoopbackNetwork;

impl LocalNetworkPort for LoopbackNetwork {
    type Connector = LoopbackConnector;
    type Error = Injected;

    fn establish(
        &self,
        attempt_id: [u8; 16],
        _endpoints: &[SocketAddr],
    ) -> Result<EstablishedNetwork<LoopbackConnector>, Injected> {
        Ok(EstablishedNetwork::new(attempt_id, LoopbackConnector))
    }
}

/// A port whose namespace belongs to another attempt.
struct ForeignNetwork;

impl LocalNetworkPort for ForeignNetwork {
    type Connector = LoopbackConnector;
    type Error = Injected;

    fn establish(
        &self,
        _attempt_id: [u8; 16],
        _endpoints: &[SocketAddr],
    ) -> Result<EstablishedNetwork<LoopbackConnector>, Injected> {
        Ok(EstablishedNetwork::new(OTHER, LoopbackConnector))
    }
}

/// A port that cannot establish a namespace.
struct BrokenNetwork;

impl LocalNetworkPort for BrokenNetwork {
    type Connector = LoopbackConnector;
    type Error = Injected;

    fn establish(
        &self,
        _attempt_id: [u8; 16],
        _endpoints: &[SocketAddr],
    ) -> Result<EstablishedNetwork<LoopbackConnector>, Injected> {
        Err(Injected)
    }
}

/// A connector whose drop is the namespace teardown the port contract asks for.
struct TornDownConnector {
    torn_down: Arc<AtomicUsize>,
    removal_fails: bool,
}

impl Drop for TornDownConnector {
    fn drop(&mut self) {
        self.torn_down.fetch_add(1, Ordering::SeqCst);
    }
}

impl crate::NetworkReadback for TornDownConnector {
    fn readback(
        &self,
        _deadline: std::time::Instant,
    ) -> Result<pos_reference::sandbox_provider_protocol::LocalNetworkReadback, crate::ReadbackError>
    {
        Err(crate::ReadbackError::Transport)
    }
}

impl crate::RemoveNetwork for TornDownConnector {
    fn remove(&mut self) -> Result<(), crate::NetworkRemovalFailure> {
        if self.removal_fails {
            Err(crate::NetworkRemovalFailure::new("the kernel refused"))
        } else {
            Ok(())
        }
    }
}

impl pos_reference::sandbox_provider_protocol::NetworkEndpointConnector for TornDownConnector {
    fn connect(
        &mut self,
        _endpoint: SocketAddr,
        _timeout: Duration,
    ) -> std::io::Result<std::net::TcpStream> {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }
}

struct TornDownNetwork {
    torn_down: Arc<AtomicUsize>,
    removal_fails: bool,
    /// The attempt the namespace is made for, when it is not the requested one.
    claims: Option<[u8; 16]>,
}

impl TornDownNetwork {
    /// A network that counts its teardowns, and whose removal fails when
    /// `removal_fails`.
    fn new(torn_down: &Arc<AtomicUsize>, removal_fails: bool) -> Self {
        Self {
            torn_down: Arc::clone(torn_down),
            removal_fails,
            claims: None,
        }
    }

    /// [`Self::new`], with a namespace that belongs to another attempt.
    fn foreign(torn_down: &Arc<AtomicUsize>, removal_fails: bool) -> Self {
        Self {
            claims: Some(OTHER),
            ..Self::new(torn_down, removal_fails)
        }
    }
}

impl LocalNetworkPort for TornDownNetwork {
    type Connector = TornDownConnector;
    type Error = Injected;

    fn establish(
        &self,
        attempt_id: [u8; 16],
        _endpoints: &[SocketAddr],
    ) -> Result<EstablishedNetwork<TornDownConnector>, Injected> {
        Ok(EstablishedNetwork::new(
            self.claims.unwrap_or(attempt_id),
            TornDownConnector {
                torn_down: Arc::clone(&self.torn_down),
                removal_fails: self.removal_fails,
            },
        ))
    }
}

type Outcome =
    Result<AttemptExecution<String, FakeCgroup, u64>, ExecuteFailure<FakeCgroup, u64, String>>;

fn root_for(
    log: &Log,
    attempt: &AdmittedAttempt,
) -> impl FnOnce() -> Result<CheckedRoot, ImageActivationError> + Send + use<> {
    let log = Arc::clone(log);
    let attempt = attempt.clone();
    move || {
        record(&log, "recheck");
        Ok(crate::test_fixtures::checked_root(&attempt))
    }
}

fn root_path(attempt_id: [u8; 16]) -> String {
    TransientServiceUnitName::from_attempt_id(attempt_id)
        .map(|name| {
            ActivatedRootDirectory::for_attempt(name.attempt_component())
                .as_str()
                .to_owned()
        })
        .unwrap_or_default()
}

fn names(entries: &[&str]) -> Vec<String> {
    entries.iter().map(|entry| (*entry).to_owned()).collect()
}

fn failure<T>(
    result: Result<T, ExecuteFailure<FakeCgroup, u64, String>>,
) -> TestResult<ExecuteFailure<FakeCgroup, u64, String>> {
    result
        .err()
        .ok_or_else(|| "the execution unexpectedly succeeded".into())
}

/// The fake ports and the capture store of one execution.
struct Scenario {
    log: Log,
    host: FakeHost,
    barrier: FakeBarrier,
    store: Arc<NetworkCaptureStore>,
    cancel: AttemptCancel,
    _root: Option<tempfile::TempDir>,
}

impl Scenario {
    fn new() -> TestResult<Self> {
        let (root, store) = capture_store()?;
        Ok(Self::holding(&store, Some(root)))
    }

    fn sharing(store: &Arc<NetworkCaptureStore>) -> Self {
        Self::holding(store, None)
    }

    fn holding(store: &Arc<NetworkCaptureStore>, root: Option<tempfile::TempDir>) -> Self {
        let log = Log::default();
        Self {
            host: FakeHost::new(&log),
            barrier: FakeBarrier::new(&log),
            log,
            store: Arc::clone(store),
            cancel: AttemptCancel::new(),
            _root: root,
        }
    }

    fn entries(&self) -> Vec<String> {
        recorded(&self.log)
    }

    fn job(
        &self,
        attempt_id: [u8; 16],
        mode: SandboxExecutionMode,
        plan: ModePlan,
        watchdog_ms: u64,
    ) -> TestResult<ExecuteJob> {
        Ok(ExecuteJob {
            attempt: AdmittedAttempt::for_test(attempt_id, authority(), mode)?
                .allowing(planned_capabilities(&plan))
                .with_limits(crate::test_fixtures::execution_limits(watchdog_ms)),
            mode: plan,
            capture_store: Arc::clone(&self.store),
            cancel: self.cancel.signal(),
        })
    }

    async fn run_on<N: LocalNetworkPort + Sync>(
        &mut self,
        network: &N,
        job: ExecuteJob,
        recheck: impl FnOnce() -> Result<CheckedRoot, ImageActivationError> + Send,
    ) -> Outcome {
        Box::pin(execute(
            &self.host,
            &mut self.barrier,
            network,
            job,
            recheck,
        ))
        .await
    }

    async fn run_as(
        &mut self,
        attempt_id: [u8; 16],
        mode: SandboxExecutionMode,
        plan: ModePlan,
    ) -> TestResult<Outcome> {
        let job = self.job(attempt_id, mode, plan, GENEROUS_WATCHDOG_MS)?;
        let recheck = root_for(&self.log, &job.attempt);
        Ok(self.run_on(&LoopbackNetwork, job, recheck).await)
    }

    async fn run(&mut self, mode: SandboxExecutionMode, plan: ModePlan) -> TestResult<Outcome> {
        self.run_as(ATTEMPT, mode, plan).await
    }

    async fn run_watched(
        &mut self,
        mode: SandboxExecutionMode,
        plan: ModePlan,
        watchdog_ms: u64,
    ) -> TestResult<Outcome> {
        let job = self.job(ATTEMPT, mode, plan, watchdog_ms)?;
        let recheck = root_for(&self.log, &job.attempt);
        Ok(self.run_on(&LoopbackNetwork, job, recheck).await)
    }

    async fn air_gapped(&mut self) -> TestResult<Outcome> {
        self.run(SandboxExecutionMode::AirGapped, ModePlan::AirGapped)
            .await
    }

    async fn fails(&mut self) -> TestResult<ExecuteFailure<FakeCgroup, u64, String>> {
        let outcome = self.air_gapped().await?;
        failure(outcome)
    }

    fn cgroup_kills(&self) -> usize {
        self.host.cgroup_kills.load(Ordering::SeqCst)
    }
}

/// The endpoints a Local plan exchanges with, which the launch policy allows.
fn planned_capabilities(plan: &ModePlan) -> Vec<NetworkCapability> {
    match plan {
        ModePlan::Local { admission } => admission
            .exchanges()
            .map(|(_, capability)| capability.clone())
            .collect(),
        ModePlan::AirGapped | ModePlan::Fork | ModePlan::Replay { .. } => Vec::new(),
    }
}

fn local_plan(address: SocketAddr) -> TestResult<(NetworkExchangePlan, ModePlan)> {
    let plan = plan()?;
    let admission = crate::test_fixtures::admission(
        ATTEMPT,
        grant_authority(),
        [4, 5, 6],
        vec![(plan.clone(), capability(address))],
    );
    let mode = ModePlan::Local {
        admission: Box::new(admission),
    };
    Ok((plan, mode))
}

const UNUSED_ENDPOINT: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 9);

/// A finished Local attempt with its remote and adapter observations.
struct LocalRun {
    scenario: Scenario,
    execution: AttemptExecution<String, FakeCgroup, u64>,
    plan: NetworkExchangePlan,
    remote: thread::JoinHandle<std::io::Result<Vec<u8>>>,
}

type LocalSetup = (
    thread::JoinHandle<std::io::Result<Vec<u8>>>,
    NetworkExchangePlan,
    ModePlan,
);

fn local_setup() -> TestResult<LocalSetup> {
    let (address, remote) = remote()?;
    let (plan, mode) = local_plan(address)?;
    Ok((remote, plan, mode))
}

impl LocalRun {
    async fn start() -> TestResult<Self> {
        let (remote, plan, mode) = local_setup()?;
        let mut scenario = Scenario::new()?;
        scenario.host.adapter = AdapterScript::Exchange(plan.clone());
        let outcome = scenario.run(SandboxExecutionMode::Local, mode).await?;
        Ok(Self {
            execution: outcome?,
            scenario,
            plan,
            remote,
        })
    }

    fn remote_request(self) -> TestResult<Vec<u8>> {
        Ok(self.remote.join().map_err(|_| "remote thread")??)
    }

    fn adapter_reply(&self) -> TestResult<Option<Result<Vec<u8>, String>>> {
        let reply = self.scenario.host.adapter_reply.lock();
        Ok(reply.map_err(|error| error.to_string())?.clone())
    }
}

#[tokio::test]
async fn a_local_attempt_serves_fd3_once_released_and_reports_its_transcripts() -> TestResult {
    let run = LocalRun::start().await?;
    // The recheck sits last before the start, and nothing is served before
    // the launcher releases the adapter.
    assert_eq!(
        run.scenario.entries(),
        [
            "take_unit_end",
            "recheck",
            "start",
            "bind_cgroup",
            "readback",
            "release"
        ]
    );
    assert_eq!(
        run.scenario.host.observed(),
        Observed {
            root: root_path(ATTEMPT),
            descriptors: names(&[HOST_SERVICE, RELEASE]),
            families: (true, names(&["AF_UNIX"])),
            work: vec![("/work".to_owned(), WORK.to_owned())],
            kill_signal: Some(9),
        }
    );
    assert_eq!(run.execution.attempt_id, ATTEMPT);
    assert_eq!(run.execution.ending, AttemptEnding::CgroupEmpty);
    assert_eq!(run.execution.network.termination(), None);
    assert_eq!(run.execution.network.transcript_digests().len(), 1);
    assert_eq!(run.adapter_reply()?, Some(Ok(RESPONSE.to_vec())));
    assert_eq!(run.remote_request()?, REQUEST.to_vec());
    Ok(())
}

#[test]
fn the_barrier_sees_the_active_attempt() -> TestResult {
    // The barrier is given the attempt's unit and a live deadline.
    let log = Log::default();
    let mut barrier = FakeBarrier::new(&log);
    let active = crate::test_fixtures::active()?;
    let released = Arc::clone(&barrier.released);
    let handed = Arc::clone(&barrier.requested);
    assert_eq!(active.attempt_id(), ATTEMPT);
    let directory = File::open("/")?;
    let _release = barrier.release(
        &active,
        CgroupView::new(directory.as_fd(), FAKE_CGROUP),
        None,
    );
    let seen = released.lock().map_err(|error| error.to_string())?.clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].0,
        TransientServiceUnitName::from_attempt_id(ATTEMPT)?.as_str()
    );
    assert!(seen[0].1 > Instant::now());
    let requested = handed.lock().map_err(|error| error.to_string())?.clone();
    assert_eq!(requested, vec![crate::test_fixtures::RQE1_DIGEST]);
    Ok(())
}

#[tokio::test]
async fn the_barrier_is_handed_the_verified_start_as_rqe1() -> TestResult {
    let mut scenario = Scenario::new()?;
    // Whatever the run's end, its release was handed the start's RQE1.
    let _outcome = scenario
        .run(SandboxExecutionMode::AirGapped, ModePlan::AirGapped)
        .await?;
    let expected = TransientServiceUnitName::from_attempt_id(ATTEMPT)
        .map_err(|error| error.to_string())
        .and_then(|unit| {
            unit.as_str()
                .to_owned()
                .requested_configuration_evidence(ATTEMPT, crate::test_fixtures::GRANT_DIGEST)
                .map_err(|error| error.to_string())
        })?
        .digest();
    let requested = scenario
        .barrier
        .requested
        .lock()
        .map(|requested| requested.clone())
        .map_err(|error| error.to_string())?;
    assert_eq!(requested, vec![expected]);
    Ok(())
}

#[tokio::test]
async fn a_retained_capture_replays_offline_into_a_later_attempt() -> TestResult {
    let run = LocalRun::start().await?;
    let digests = run.execution.network.transcript_digests();
    let mut replay = Scenario::sharing(&run.scenario.store);
    let replay_attempt = [0x43; 16];
    let exchanges = vec![ReplayRequest {
        attempt_id: ATTEMPT,
        plan: run.plan.clone(),
        transcript_digest: digests[0],
    }];
    let outcome = replay
        .run_as(
            replay_attempt,
            SandboxExecutionMode::Replay,
            ModePlan::Replay { exchanges },
        )
        .await?;
    let replayed = outcome?;
    assert_eq!(replayed.network.transcript_digests(), digests);
    assert_eq!(replayed.network.termination(), None);
    assert_eq!(
        replay.host.observed(),
        Observed {
            root: root_path(replay_attempt),
            descriptors: names(&[RELEASE]),
            families: (true, Vec::new()),
            work: vec![("/work".to_owned(), WORK.to_owned())],
            kill_signal: Some(9),
        }
    );
    Ok(())
}

#[tokio::test]
async fn air_gapped_and_fork_attempts_get_only_the_release_descriptor() -> TestResult {
    for (mode, plan) in [
        (SandboxExecutionMode::AirGapped, ModePlan::AirGapped),
        (SandboxExecutionMode::Fork, ModePlan::Fork),
    ] {
        let mut scenario = Scenario::new()?;
        let execution = scenario.run(mode, plan).await??;
        assert_eq!(execution.ending, AttemptEnding::CgroupEmpty);
        assert!(matches!(execution.network, NetworkEvidence::None));
        assert!(execution.network.transcript_digests().is_empty());
        assert_eq!(execution.network.termination(), None);
        assert_eq!(scenario.host.observed().descriptors, names(&[RELEASE]));
        assert_eq!(scenario.host.observed().families, (true, Vec::new()));
    }
    Ok(())
}

/// The Replay plan the daemon port derives for empty plans (#1488-a): no
/// exchange to resolve, so the attempt gets only the release descriptor
/// (no host-service descriptor) and records no transcript.
#[tokio::test]
async fn a_replay_with_no_exchanges_is_evidence_only() -> TestResult {
    let mut scenario = Scenario::new()?;
    let execution = scenario
        .run(
            SandboxExecutionMode::Replay,
            ModePlan::Replay {
                exchanges: Vec::new(),
            },
        )
        .await??;
    assert_eq!(execution.ending, AttemptEnding::CgroupEmpty);
    assert!(matches!(execution.network, NetworkEvidence::Replay(_)));
    assert!(execution.network.transcript_digests().is_empty());
    assert_eq!(execution.network.termination(), None);
    assert_eq!(scenario.host.observed().descriptors, names(&[RELEASE]));
    assert_eq!(scenario.host.observed().families, (true, Vec::new()));
    Ok(())
}

#[tokio::test]
async fn the_unit_runs_the_launcher_in_launch_barrier_mode() -> TestResult {
    let mut scenario = Scenario::new()?;
    scenario.air_gapped().await??;
    let commands = scenario
        .host
        .exec_start
        .lock()
        .map_err(|error| error.to_string())?
        .clone();
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].1[1], "launch-barrier");
    Ok(())
}

#[tokio::test]
async fn nothing_starts_when_the_plan_is_not_the_admitted_mode() -> TestResult {
    let mut scenario = Scenario::new()?;
    let outcome = scenario
        .run(SandboxExecutionMode::Local, ModePlan::AirGapped)
        .await?;
    let failed = failure(outcome)?;
    assert!(matches!(failed.error, ExecuteError::ModeMismatch));
    assert_eq!(failed.unit, UnitState::NotStarted);
    assert!(scenario.entries().is_empty());
    Ok(())
}

#[tokio::test]
async fn an_unavailable_replay_capture_stops_before_the_launcher() -> TestResult {
    let mut scenario = Scenario::new()?;
    let exchanges = vec![ReplayRequest {
        attempt_id: ATTEMPT,
        plan: plan()?,
        transcript_digest: [0x77; 32],
    }];
    let outcome = scenario
        .run(SandboxExecutionMode::Replay, ModePlan::Replay { exchanges })
        .await?;
    let failed = failure(outcome)?;
    assert!(matches!(failed.error, ExecuteError::ReplayUnavailable(_)));
    assert_eq!(failed.unit, UnitState::NotStarted);
    assert!(scenario.entries().is_empty());
    Ok(())
}

#[tokio::test]
async fn the_barrier_must_hand_over_its_end_before_the_root_is_rechecked() -> TestResult {
    let mut scenario = Scenario::new()?;
    scenario.barrier.fault = BarrierFault::Take;
    let failed = scenario.fails().await?;
    assert!(matches!(failed.error, ExecuteError::Barrier(_)));
    assert_eq!(failed.unit, UnitState::NotStarted);
    assert_eq!(scenario.entries(), ["take_unit_end"]);
    Ok(())
}

#[tokio::test]
async fn an_unencodable_launch_never_reaches_the_recheck() -> TestResult {
    let mut scenario = Scenario::new()?;
    scenario.barrier.fault = BarrierFault::Invocation;
    let failed = scenario.fails().await?;
    assert!(matches!(failed.error, ExecuteError::Barrier(_)));
    assert_eq!(failed.unit, UnitState::NotStarted);
    Ok(())
}

async fn recheck_failure(
    substitute: impl FnOnce(&AdmittedAttempt) -> Result<CheckedRoot, ImageActivationError>,
) -> TestResult<(Scenario, ExecuteFailure<FakeCgroup, u64, String>)> {
    let mut scenario = Scenario::new()?;
    let job = scenario.job(
        ATTEMPT,
        SandboxExecutionMode::AirGapped,
        ModePlan::AirGapped,
        GENEROUS_WATCHDOG_MS,
    )?;
    assert!(crate::test_fixtures::checked_root(&job.attempt).matches_attempt(&job.attempt));
    let root = substitute(&job.attempt);
    let outcome = scenario.run_on(&LoopbackNetwork, job, || root).await;
    let failed = failure(outcome)?;
    Ok((scenario, failed))
}

#[tokio::test]
async fn a_failed_root_recheck_never_starts_the_unit() -> TestResult {
    let (scenario, failed) =
        recheck_failure(|_| Err(ImageActivationError::EvidenceMismatch)).await?;
    assert!(matches!(
        failed.error,
        ExecuteError::Recheck(ImageActivationError::EvidenceMismatch)
    ));
    assert_eq!(failed.unit, UnitState::NotStarted);
    assert!(!scenario.entries().iter().any(|entry| entry == "start"));
    Ok(())
}

#[tokio::test]
async fn a_root_of_another_attempt_owner_never_starts_the_unit() -> TestResult {
    let other = AdmittedAttempt::for_test(OTHER, authority(), SandboxExecutionMode::AirGapped)?;
    let (scenario, failed) =
        recheck_failure(|_| Ok(crate::test_fixtures::checked_root(&other))).await?;
    assert!(matches!(failed.error, ExecuteError::RootIdentity));
    assert_eq!(failed.unit, UnitState::NotStarted);
    assert!(!scenario.entries().iter().any(|entry| entry == "start"));
    Ok(())
}

#[tokio::test]
async fn a_recheck_with_the_same_attempt_id_but_different_authority_never_starts() -> TestResult {
    let (scenario, failed) = recheck_failure(|attempt| {
        let mut changed = attempt.authority();
        changed.policy_epoch += 1;
        let other = attempt.clone().with_authority(changed);
        Ok(crate::test_fixtures::checked_root(&other))
    })
    .await?;
    assert!(matches!(failed.error, ExecuteError::RootIdentity));
    assert_eq!(failed.unit, UnitState::NotStarted);
    assert!(!scenario.entries().iter().any(|entry| entry == "start"));
    Ok(())
}

#[tokio::test]
async fn unenforceable_admitted_limits_fail_before_any_launch_side_effect() -> TestResult {
    let mut scenario = Scenario::new()?;
    let mut job = scenario.job(
        ATTEMPT,
        SandboxExecutionMode::AirGapped,
        ModePlan::AirGapped,
        GENEROUS_WATCHDOG_MS,
    )?;
    let mut limits = crate::test_fixtures::execution_limits(GENEROUS_WATCHDOG_MS);
    limits[0].value = 0;
    job.attempt = job.attempt.with_limits(limits);
    let recheck = root_for(&scenario.log, &job.attempt);
    let failed = failure(scenario.run_on(&LoopbackNetwork, job, recheck).await)?;
    assert!(matches!(failed.error, ExecuteError::Limits(_)));
    assert_eq!(failed.unit, UnitState::NotStarted);
    assert!(scenario.entries().is_empty());
    assert_eq!(scenario.cgroup_kills(), 0);
    Ok(())
}

#[tokio::test]
async fn the_same_ids_and_authority_cannot_substitute_limits_or_readback_policy() -> TestResult {
    for vary_limits in [true, false] {
        let (scenario, failed) = recheck_failure(|attempt| {
            let other = if vary_limits {
                let mut limits = crate::test_fixtures::execution_limits(GENEROUS_WATCHDOG_MS);
                limits[9].value += 1;
                attempt.clone().with_limits(limits)
            } else {
                attempt.clone().with_readback([0x79; 32])
            };
            Ok(crate::test_fixtures::checked_root(&other))
        })
        .await?;
        assert!(matches!(failed.error, ExecuteError::RootIdentity));
        assert_eq!(failed.unit, UnitState::NotStarted);
        assert!(!scenario.entries().iter().any(|entry| entry == "start"));
    }
    Ok(())
}

/// Run an Air-Gapped attempt whose host fails with `faults`.
async fn faulted(
    faults: &[Fault],
) -> TestResult<(Scenario, ExecuteFailure<FakeCgroup, u64, String>)> {
    let mut scenario = Scenario::new()?;
    scenario.host.faults.extend_from_slice(faults);
    let failed = scenario.fails().await?;
    Ok((scenario, failed))
}

#[tokio::test]
async fn a_unit_that_fails_to_start_is_killed() -> TestResult {
    let (scenario, failed) = faulted(&[Fault::Start]).await?;
    // The requested properties and the host's observation travel with the
    // failure (TME1 `start-job-result`, RQE1 status 3).
    let start = failed
        .error
        .unverified_start()
        .ok_or("no unverified start")?;
    assert!(!start.requested().is_empty());
    assert_eq!(
        start.observed().job,
        Some(pos_reference::sandbox_provider_protocol::StartJobResult::Failed)
    );
    assert!(start.observed().readback.is_none());
    assert!(std::error::Error::source(start).is_some());
    assert_eq!(failed.unit, UnitState::Killed);
    assert!(scenario.entries().ends_with(&names(&["kill", "stop"])));
    assert_eq!(scenario.cgroup_kills(), 0);
    assert!(failed.cgroup.is_none());
    // Its terminal records: progress 1, the failed job, and an RQE1 of the
    // submitted properties whose readback could not be obtained (code 10).
    let ended = crate::EndedAttempt::for_test(
        [0x5a; 16],
        crate::test_fixtures::attempt_admission([0x6b; 32]),
        None,
        crate::AttemptProgress::Failed {
            error: failed.error,
            unit: failed.unit,
            started: failed.started,
            evidence: None,
        },
        (Ok(None), Some(10)),
    );
    let records = ended.records()?;
    let fields = records.termination().fields();
    assert_eq!(
        fields.progress,
        pos_reference::sandbox_provider_protocol::AttemptProgressCode::StartedNotReleased
    );
    assert_eq!(
        fields.start_job,
        Some(pos_reference::sandbox_provider_protocol::StartJobResult::Failed)
    );
    let requested = records.requested().fields();
    assert_eq!(
        requested.status,
        pos_reference::sandbox_provider_protocol::RequestedConfigurationStatus::ReadbackUnavailable
    );
    assert!(requested
        .requested
        .as_ref()
        .is_some_and(|requested| !requested.is_empty()));
    assert!(requested.readback.is_none());
    assert_eq!(
        records.classification().code(),
        Some(pos_reference::sandbox_provider_protocol::TerminalCode::ProtocolFailure)
    );
    Ok(())
}

#[tokio::test]
async fn an_unacknowledged_kill_after_a_failed_start_leaves_the_unit_unknown() -> TestResult {
    let (_scenario, failed) = faulted(&[Fault::Start, Fault::Kill]).await?;
    assert!(failed.error.unverified_start().is_some());
    assert_eq!(failed.unit, UnitState::Unknown);
    Ok(())
}

#[tokio::test]
async fn an_unacknowledged_kill_after_a_started_unit_is_reported_as_running() -> TestResult {
    let (_scenario, failed) = faulted(&[Fault::Bind, Fault::Kill]).await?;
    assert!(matches!(failed.error, ExecuteError::Cgroup(_)));
    assert_eq!(failed.unit, UnitState::KillFailed);
    // The unit may still run, but no cgroup was bound to hand over.
    assert!(failed.cgroup.is_none());
    Ok(())
}

#[tokio::test]
async fn a_unit_whose_cgroup_cannot_be_bound_is_killed_before_release() -> TestResult {
    let (scenario, failed) = faulted(&[Fault::Bind]).await?;
    assert!(matches!(failed.error, ExecuteError::Cgroup(_)));
    assert_eq!(failed.unit, UnitState::Killed);
    assert!(!scenario.entries().iter().any(|entry| entry == "release"));
    assert_eq!(scenario.cgroup_kills(), 0);
    // No cgroup was bound, so none can be handed to terminal cleanup.
    assert!(failed.cgroup.is_none());
    Ok(())
}

#[tokio::test]
async fn a_barrier_that_never_answers_is_cut_off_at_the_deadline() -> TestResult {
    let mut scenario = Scenario::new()?;
    scenario.barrier.fault = BarrierFault::Hang;
    let started = Instant::now();
    let run = scenario.run_watched(SandboxExecutionMode::AirGapped, ModePlan::AirGapped, 100);
    let outcome = tokio::time::timeout(Duration::from_secs(10), run).await??;
    let failed = failure(outcome)?;
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert!(matches!(failed.error, ExecuteError::ReleaseTimeout));
    assert_eq!(failed.unit, UnitState::Killed);
    assert_eq!(scenario.cgroup_kills(), 1);
    // The bound cgroup that was killed is retained for the emptiness proof.
    assert!(failed
        .cgroup
        .is_some_and(|retained| Arc::ptr_eq(&retained.kills, &scenario.host.cgroup_kills)));
    Ok(())
}

fn release_fault(refuse_release: bool) -> BarrierFault {
    if refuse_release {
        BarrierFault::Release
    } else {
        BarrierFault::None
    }
}

/// Run an Air-Gapped attempt under a 100 ms watchdog with `faults`, optionally
/// refusing the release so that the termination calls run.
async fn timed_out(
    faults: &[Fault],
    refuse_release: bool,
) -> TestResult<(Scenario, ExecuteFailure<FakeCgroup, u64, String>)> {
    let mut scenario = Scenario::new()?;
    scenario.host.faults.extend_from_slice(faults);
    scenario.barrier.fault = release_fault(refuse_release);
    let run = scenario.run_watched(SandboxExecutionMode::AirGapped, ModePlan::AirGapped, 100);
    let outcome = tokio::time::timeout(Duration::from_secs(10), run).await??;
    Ok((scenario, failure(outcome)?))
}

#[tokio::test]
async fn a_start_that_never_answers_is_cut_off_and_the_unit_killed() -> TestResult {
    let (scenario, failed) = timed_out(&[Fault::HangStart], false).await?;
    // No start-job result was observed: missing evidence (owner reading G1,
    // Redmine #443 journal 22723).
    let start = failed
        .error
        .unverified_start()
        .ok_or("no unverified start")?;
    assert_eq!(start.observed(), &crate::StartFailure::default());
    assert_eq!(failed.unit, UnitState::Killed);
    assert!(failed.started.is_none());
    assert!(scenario
        .entries()
        .ends_with(&names(&["start", "kill", "stop"])));
    Ok(())
}

#[tokio::test]
async fn a_cgroup_bind_that_never_answers_is_cut_off_and_the_unit_killed() -> TestResult {
    let (_scenario, failed) = timed_out(&[Fault::HangBind], false).await?;
    assert!(matches!(failed.error, ExecuteError::HostTimeout));
    assert_eq!(failed.unit, UnitState::Killed);
    // The start completed, so it is known; no cgroup was bound.
    assert!(failed.started.is_some());
    assert!(failed.cgroup.is_none());
    Ok(())
}

#[tokio::test]
async fn a_kill_that_never_answers_is_reported_as_unacknowledged() -> TestResult {
    let started = Instant::now();
    let (_scenario, failed) = timed_out(&[Fault::HangKill], true).await?;
    assert_eq!(failed.unit, UnitState::KillFailed);
    // An unacknowledged kill still returns the bound cgroup for teardown.
    assert!(failed.cgroup.is_some());
    assert!(started.elapsed() >= Duration::from_millis(100));
    Ok(())
}

#[tokio::test]
async fn a_stop_that_never_answers_does_not_hold_the_failure() -> TestResult {
    let (scenario, failed) = timed_out(&[Fault::HangStop], true).await?;
    assert_eq!(failed.unit, UnitState::Killed);
    // The cgroup kill came before the stalled stop, so the stop cannot delay it.
    assert!(scenario
        .entries()
        .ends_with(&names(&["kill", "cgroup_kill", "stop"])));
    assert_eq!(scenario.cgroup_kills(), 1);
    Ok(())
}

/// Wait until `entry` is logged, for at most five seconds.
async fn logged(log: &Log, entry: &str) -> bool {
    for _ in 0..500 {
        if recorded(log).iter().any(|logged| logged == entry) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

#[tokio::test]
async fn a_dropped_execution_kills_the_submitted_unit() -> TestResult {
    let mut scenario = Scenario::new()?;
    scenario.barrier.fault = BarrierFault::Hang;
    let log = Arc::clone(&scenario.log);
    {
        let run = scenario.run(SandboxExecutionMode::AirGapped, ModePlan::AirGapped);
        let mut run = std::pin::pin!(run);
        // The caller gives up while the barrier is still waiting: poll the
        // execution until it reached the barrier, then drop it unfinished.
        for _ in 0..50 {
            let done = std::future::poll_fn(|context| {
                std::task::Poll::Ready(run.as_mut().poll(context).is_ready())
            })
            .await;
            assert!(!done);
            tokio::task::yield_now().await;
        }
    }
    assert!(logged(&log, "guard_kill").await);
    Ok(())
}

/// Let every task the current-thread runtime has queued run.
async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

fn guard_kills(scenario: &Scenario) -> bool {
    scenario.entries().iter().any(|entry| entry == "guard_kill")
}

#[tokio::test]
async fn a_finished_execution_leaves_nothing_for_the_guard() -> TestResult {
    let mut scenario = Scenario::new()?;
    scenario.air_gapped().await??;
    settle().await;
    assert!(!guard_kills(&scenario));
    Ok(())
}

#[tokio::test]
async fn a_refused_execution_leaves_nothing_for_the_guard() -> TestResult {
    let mut refused = Scenario::new()?;
    refused.barrier.fault = BarrierFault::Release;
    refused.fails().await?;
    settle().await;
    assert!(!guard_kills(&refused));
    Ok(())
}

#[test]
fn a_guard_dropped_outside_a_runtime_spawns_nothing() -> TestResult {
    let log = Log::default();
    let mut guard = SubmissionGuard::new();
    guard.arm(
        FakeKiller {
            log: Arc::clone(&log),
        },
        TransientServiceUnitName::from_attempt_id(ATTEMPT)?,
        Duration::from_secs(1),
    );
    drop(guard);
    assert!(recorded(&log).is_empty());
    Ok(())
}

#[tokio::test]
async fn a_refused_release_kills_the_unit_and_its_cgroup() -> TestResult {
    let mut scenario = Scenario::new()?;
    scenario.barrier.fault = BarrierFault::Release;
    let failed = scenario.fails().await?;
    assert!(matches!(failed.error, ExecuteError::Barrier(_)));
    assert_eq!(failed.unit, UnitState::Killed);
    assert!(failed.cgroup.is_some());
    assert_eq!(
        scenario.entries(),
        [
            "take_unit_end",
            "recheck",
            "start",
            "bind_cgroup",
            "release",
            "kill",
            "cgroup_kill",
            "stop"
        ]
    );
    assert_eq!(scenario.cgroup_kills(), 1);
    Ok(())
}

/// Run a Local attempt whose admission names `admission_attempt`, on `network`.
async fn local_failure<N: LocalNetworkPort + Sync>(
    network: &N,
    admission_attempt: [u8; 16],
) -> TestResult<(Scenario, ExecuteFailure<FakeCgroup, u64, String>)> {
    let plan = plan()?;
    let admission = crate::test_fixtures::admission(
        admission_attempt,
        grant_authority(),
        [4, 5, 6],
        vec![(plan, capability(UNUSED_ENDPOINT))],
    );
    let mode = ModePlan::Local {
        admission: Box::new(admission),
    };
    let mut scenario = Scenario::new()?;
    let job = scenario.job(
        ATTEMPT,
        SandboxExecutionMode::Local,
        mode,
        GENEROUS_WATCHDOG_MS,
    )?;
    let recheck = root_for(&scenario.log, &job.attempt);
    let outcome = scenario.run_on(network, job, recheck).await;
    Ok((scenario, failure(outcome)?))
}

#[tokio::test]
async fn an_admission_of_another_attempt_never_submits_a_unit() -> TestResult {
    let (scenario, failed) = local_failure(&LoopbackNetwork, OTHER).await?;
    assert!(matches!(
        failed.error,
        ExecuteError::Bind(LocalProxyBindError::Attempt)
    ));
    assert_eq!(failed.unit, UnitState::NotStarted);
    assert!(scenario.entries().is_empty());
    Ok(())
}

#[tokio::test]
async fn a_namespace_of_another_attempt_never_submits_a_unit() -> TestResult {
    let (scenario, failed) = local_failure(&ForeignNetwork, ATTEMPT).await?;
    assert!(matches!(
        failed.error,
        ExecuteError::Bind(LocalProxyBindError::Namespace)
    ));
    assert_eq!(failed.unit, UnitState::NotStarted);
    assert!(scenario.entries().is_empty());
    Ok(())
}

#[tokio::test]
async fn a_network_that_cannot_be_established_never_submits_a_unit() -> TestResult {
    let (scenario, failed) = local_failure(&BrokenNetwork, ATTEMPT).await?;
    assert!(matches!(failed.error, ExecuteError::Network(_)));
    assert_eq!(
        failed.error.launch_failure(),
        Some(pos_reference::sandbox_provider_protocol::LaunchFailure::NetworkSetupFailed)
    );
    assert_eq!(failed.unit, UnitState::NotStarted);
    assert!(scenario.entries().is_empty());
    Ok(())
}

/// Run a Local attempt on a network that counts its teardowns, with `fault`
/// injected into the barrier, and return how many namespaces were torn down.
async fn teardowns(
    configure: impl FnOnce(&mut Scenario),
    network_attempt: [u8; 16],
) -> TestResult<(usize, ExecuteFailure<FakeCgroup, u64, String>)> {
    teardowns_removing(configure, network_attempt, false).await
}

/// [`teardowns`] on a network whose removal fails when `removal_fails`.
async fn teardowns_removing(
    configure: impl FnOnce(&mut Scenario),
    network_attempt: [u8; 16],
    removal_fails: bool,
) -> TestResult<(usize, ExecuteFailure<FakeCgroup, u64, String>)> {
    let torn_down = Arc::new(AtomicUsize::new(0));
    let network = TornDownNetwork::new(&torn_down, removal_fails);
    let (_, mode) = local_plan(UNUSED_ENDPOINT)?;
    let mut scenario = Scenario::new()?;
    configure(&mut scenario);
    let job = scenario.job(
        network_attempt,
        SandboxExecutionMode::Local,
        mode,
        GENEROUS_WATCHDOG_MS,
    )?;
    let recheck = root_for(&scenario.log, &job.attempt);
    let outcome = scenario.run_on(&network, job, recheck).await;
    Ok((torn_down.load(Ordering::SeqCst), failure(outcome)?))
}

#[tokio::test]
async fn the_namespace_is_torn_down_when_the_unit_end_cannot_be_taken() -> TestResult {
    let (torn_down, failed) = teardowns(
        |scenario| scenario.barrier.fault = BarrierFault::Take,
        ATTEMPT,
    )
    .await?;
    assert!(matches!(failed.error, ExecuteError::Barrier(_)));
    assert_eq!(failed.unit, UnitState::NotStarted);
    assert_eq!(torn_down, 1);
    Ok(())
}

#[tokio::test]
async fn the_namespace_is_torn_down_when_the_recheck_fails() -> TestResult {
    for removal_fails in [false, true] {
        let torn_down = Arc::new(AtomicUsize::new(0));
        let network = TornDownNetwork::new(&torn_down, removal_fails);
        let (_, mode) = local_plan(UNUSED_ENDPOINT)?;
        let mut scenario = Scenario::new()?;
        let job = scenario.job(
            ATTEMPT,
            SandboxExecutionMode::Local,
            mode,
            GENEROUS_WATCHDOG_MS,
        )?;
        let outcome = scenario
            .run_on(&network, job, || {
                Err(ImageActivationError::EvidenceMismatch)
            })
            .await;
        let failed = failure(outcome)?;
        assert!(matches!(
            failed.error,
            ExecuteError::Recheck(ImageActivationError::EvidenceMismatch)
        ));
        assert_eq!(torn_down.load(Ordering::SeqCst), 1);
        // The removal that failed is reported beside the launch failure.
        assert_eq!(failed.network_removal.is_some(), removal_fails);
    }
    Ok(())
}

#[tokio::test]
async fn the_namespace_is_torn_down_when_the_release_is_refused() -> TestResult {
    let (torn_down, failed) = teardowns(
        |scenario| scenario.barrier.fault = BarrierFault::Release,
        ATTEMPT,
    )
    .await?;
    assert!(matches!(failed.error, ExecuteError::Barrier(_)));
    assert_eq!(failed.unit, UnitState::Killed);
    assert_eq!(torn_down, 1);
    Ok(())
}

/// ADR-069 R14 N7: whichever way a Local attempt fails before its end, a
/// network whose removal failed is reported with the execution, never
/// swallowed; a removal that worked reports nothing. The endings that serve
/// the proxy are in `adapter`.
#[tokio::test]
async fn a_failed_network_removal_is_reported_by_every_failure_before_the_end() -> TestResult {
    type Case = (&'static str, fn(&mut Scenario));
    let cases: [Case; 5] = [
        ("barrier take", |scenario| {
            scenario.barrier.fault = BarrierFault::Take;
        }),
        ("release refused", |scenario| {
            scenario.barrier.fault = BarrierFault::Release;
        }),
        ("cgroup unreadable", |scenario| {
            scenario.host.faults.push(Fault::ReadCgroup);
        }),
        ("start failure", |scenario| {
            scenario.host.faults.push(Fault::Start);
        }),
        ("cgroup bind failure", |scenario| {
            scenario.host.faults.push(Fault::Bind);
        }),
    ];
    for (name, configure) in cases {
        for removal_fails in [false, true] {
            let (torn_down, failed) = teardowns_removing(configure, ATTEMPT, removal_fails).await?;
            assert_eq!(torn_down, 1, "{name}");
            assert_eq!(failed.network_removal.is_some(), removal_fails, "{name}");
        }
    }
    Ok(())
}

/// The admission, namespace and channel checks refuse before any unit
/// exists; the network they drop is still removed and reported.
#[tokio::test]
async fn a_failed_removal_is_reported_when_the_local_binding_is_refused() -> TestResult {
    for removal_fails in [false, true] {
        let torn_down = Arc::new(AtomicUsize::new(0));
        let (_, other_attempt) =
            local_failure(&TornDownNetwork::new(&torn_down, removal_fails), OTHER).await?;
        assert!(matches!(
            other_attempt.error,
            ExecuteError::Bind(LocalProxyBindError::Attempt)
        ));
        assert_eq!(other_attempt.network_removal.is_some(), removal_fails);
        let (_, foreign) = local_failure(
            &TornDownNetwork::foreign(&torn_down, removal_fails),
            ATTEMPT,
        )
        .await?;
        assert!(matches!(
            foreign.error,
            ExecuteError::Bind(LocalProxyBindError::Namespace)
        ));
        assert_eq!(foreign.network_removal.is_some(), removal_fails);
        assert_eq!(torn_down.load(Ordering::SeqCst), 2);
    }
    Ok(())
}

#[tokio::test]
async fn a_failed_removal_after_a_normal_end_is_reported() -> TestResult {
    for removal_fails in [false, true] {
        let torn_down = Arc::new(AtomicUsize::new(0));
        let network = TornDownNetwork::new(&torn_down, removal_fails);
        let (_, mode) = local_plan(UNUSED_ENDPOINT)?;
        let mut scenario = Scenario::new()?;
        let job = scenario.job(
            ATTEMPT,
            SandboxExecutionMode::Local,
            mode,
            GENEROUS_WATCHDOG_MS,
        )?;
        let recheck = root_for(&scenario.log, &job.attempt);
        let execution = scenario.run_on(&network, job, recheck).await;
        let execution = execution.map_err(|failed| failed.error)?;
        assert_eq!(torn_down.load(Ordering::SeqCst), 1);
        assert_eq!(execution.network_removal.is_some(), removal_fails);
    }
    Ok(())
}

/// A port whose setup failed after it began installing, and whose removal
/// failed too.
struct UnremovedNetwork;

#[derive(Debug, thiserror::Error)]
#[error("injected failure with a failed removal")]
struct InjectedUnremoved;

impl crate::SetupError for InjectedUnremoved {
    fn setup_class(&self) -> crate::SetupClass {
        crate::SetupClass::Creation
    }

    fn removal(&self) -> Option<crate::NetworkRemovalFailure> {
        Some(crate::NetworkRemovalFailure::new("the kernel refused"))
    }
}

impl LocalNetworkPort for UnremovedNetwork {
    type Connector = LoopbackConnector;
    type Error = InjectedUnremoved;

    fn establish(
        &self,
        _attempt_id: [u8; 16],
        _endpoints: &[SocketAddr],
    ) -> Result<EstablishedNetwork<LoopbackConnector>, InjectedUnremoved> {
        Err(InjectedUnremoved)
    }
}

#[tokio::test]
async fn a_setup_that_could_not_be_removed_is_reported_beside_its_launch_failure() -> TestResult {
    let (_, mode) = local_plan(UNUSED_ENDPOINT)?;
    let mut scenario = Scenario::new()?;
    let job = scenario.job(
        ATTEMPT,
        SandboxExecutionMode::Local,
        mode,
        GENEROUS_WATCHDOG_MS,
    )?;
    let recheck = root_for(&scenario.log, &job.attempt);
    let failed = failure(scenario.run_on(&UnremovedNetwork, job, recheck).await)?;
    assert!(matches!(failed.error, ExecuteError::Network(_)));
    assert_eq!(
        failed.error.launch_failure(),
        Some(pos_reference::sandbox_provider_protocol::LaunchFailure::NetworkSetupFailed)
    );
    assert!(failed.network_removal.is_some());
    Ok(())
}

#[tokio::test]
async fn an_unreadable_cgroup_terminates_the_unit() -> TestResult {
    let (scenario, failed) = faulted(&[Fault::ReadCgroup]).await?;
    assert!(matches!(failed.error, ExecuteError::Cgroup(_)));
    assert_eq!(failed.unit, UnitState::Killed);
    assert!(scenario
        .entries()
        .ends_with(&names(&["release", "kill", "cgroup_kill", "stop"])));
    Ok(())
}

/// Run an Air-Gapped attempt whose cgroup never empties, under `faults`.
async fn expired(
    faults: &[Fault],
) -> TestResult<(Scenario, AttemptExecution<String, FakeCgroup, u64>)> {
    let mut scenario = Scenario::new()?;
    scenario.host.empty_after = usize::MAX;
    scenario.host.faults.extend_from_slice(faults);
    // A watchdog that does not fire would wait forever: bound the wait.
    let run = scenario.run_watched(SandboxExecutionMode::AirGapped, ModePlan::AirGapped, 100);
    let outcome = tokio::time::timeout(Duration::from_secs(10), run).await??;
    Ok((scenario, outcome?))
}

/// A populated cgroup cannot produce the `CgroupEmpty` ending; the watchdog must end it instead.
#[tokio::test]
async fn a_populated_cgroup_cannot_end_as_empty() -> TestResult {
    let (scenario, execution) = expired(&[Fault::CgroupRemainsPopulated]).await?;
    assert_eq!(execution.ending, AttemptEnding::WatchdogKilled);
    assert!(scenario.entries().contains(&"kill_main".to_owned()));
    assert!(!scenario.entries().contains(&"kill".to_owned()));
    Ok(())
}

#[tokio::test]
async fn a_populated_read_that_crosses_the_cutoff_does_not_wait_again() -> TestResult {
    let scenario = Scenario::new()?;
    let mut cgroup = scenario.host.bind_cgroup(&String::new()).await?;
    cgroup.remains_populated = true;
    let cutoff = Instant::now() + Duration::from_millis(250);
    cgroup.first_read_finishes_at = Some(cutoff);

    let unit = TransientServiceUnitName::from_attempt_id(ATTEMPT)?;
    let empty = tokio::time::timeout(
        Duration::from_secs(5),
        wait_cgroup_empty(&scenario.host, &unit, &mut cgroup, cutoff, false),
    )
    .await??;
    assert!(!empty);
    assert_eq!(cgroup.polls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn a_failed_second_cgroup_read_is_reported() -> TestResult {
    let (_, failed) =
        faulted(&[Fault::CgroupRemainsPopulated, Fault::ReadCgroupAfterFirst]).await?;
    assert!(matches!(failed.error, ExecuteError::Cgroup(_)));
    Ok(())
}

/// A unit that reports its main phase not ended (the fake's default answer) and whose cgroup never
/// empties is ended by the watchdog alone: the hold changes nothing for a payload that does not
/// exit.
#[tokio::test]
async fn the_watchdog_kills_an_attempt_that_never_empties() -> TestResult {
    let started = Instant::now();
    let (scenario, execution) = expired(&[]).await?;
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert_eq!(execution.ending, AttemptEnding::WatchdogKilled);
    assert!(scenario
        .entries()
        .ends_with(&names(&["release", "kill_main"])));
    assert!(!scenario.host.helper_ended.load(Ordering::SeqCst));
    assert_eq!(scenario.cgroup_kills(), 0);
    Ok(())
}

#[tokio::test]
async fn a_failed_cgroup_kill_does_not_change_the_unacknowledged_kill_outcome() -> TestResult {
    let (scenario, execution) = expired(&[Fault::Kill, Fault::KillCgroup]).await?;
    assert_eq!(execution.ending, AttemptEnding::WatchdogKillFailed);
    assert_eq!(scenario.cgroup_kills(), 1);
    Ok(())
}

#[tokio::test]
async fn the_watchdog_reaps_every_process_but_the_stop_post_helper() -> TestResult {
    let mut scenario = Scenario::new()?;
    scenario.host.hold = NonZeroU32::new(7);
    scenario.host.empty_after = usize::MAX;
    scenario.host.faults.push(Fault::Straggler);
    let run = scenario.run_watched(SandboxExecutionMode::AirGapped, ModePlan::AirGapped, 100);
    let execution = tokio::time::timeout(Duration::from_secs(10), run).await???;
    assert_eq!(execution.ending, AttemptEnding::WatchdogKilled);
    assert_eq!(scenario.cgroup_kills(), 1);
    Ok(())
}

/// The kill signals the main process only: a child that survives it is ended by the unit's own
/// stop pass, which the unit's `KillSignal` of `SIGKILL` makes immediate. With no helper holding
/// the unit nothing is reaped, so the cgroup is empty afterwards only because of that pass.
#[tokio::test]
async fn the_units_stop_pass_ends_the_children_of_a_killed_main_process() -> TestResult {
    let mut scenario = Scenario::new()?;
    scenario.host.empty_after = usize::MAX;
    scenario.host.faults.push(Fault::Child);
    let run = scenario.run_watched(SandboxExecutionMode::AirGapped, ModePlan::AirGapped, 100);
    let mut execution = tokio::time::timeout(Duration::from_secs(10), run).await???;
    assert_eq!(execution.ending, AttemptEnding::WatchdogKilled);
    assert_eq!(scenario.host.observed().kill_signal, Some(9));
    assert_eq!(scenario.cgroup_kills(), 0);
    assert!(execution.cgroup.is_empty_except(None)?);
    Ok(())
}

/// A host that never answers the control process read leaves it unreadable at the deadline.
#[tokio::test]
async fn a_silent_host_leaves_the_control_process_unreadable() -> TestResult {
    let scenario = Scenario::new()?;
    let unit = TransientServiceUnitName::from_attempt_id([9; 16])?;
    let mut host = scenario.host;
    host.hold = NonZeroU32::new(7);
    host.faults.push(Fault::HangControlPid);
    let deadline = Instant::now() + Duration::from_millis(50);
    let read =
        tokio::time::timeout(Duration::from_secs(5), held_process(&host, &unit, deadline)).await?;
    assert_eq!(read, None);
    host.faults.clear();
    assert_eq!(
        held_process(&host, &unit, Instant::now() + Duration::from_secs(1)).await,
        NonZeroU32::new(7)
    );
    Ok(())
}

/// The last poll of the cgroup reads the control process even when the deadline has passed.
#[tokio::test]
async fn the_last_cgroup_poll_still_reads_the_control_process() -> TestResult {
    let scenario = Scenario::new()?;
    let unit = TransientServiceUnitName::from_attempt_id([9; 16])?;
    let mut host = scenario.host;
    host.hold = NonZeroU32::new(7);
    host.faults.push(Fault::Straggler);
    let mut cgroup = host.bind_cgroup(&String::new()).await?;
    let emptied = tokio::time::timeout(
        Duration::from_secs(5),
        wait_cgroup_empty(&host, &unit, &mut cgroup, Instant::now(), true),
    )
    .await??;
    assert!(!emptied);
    assert_eq!(host.cgroup_kills.load(Ordering::SeqCst), 1);
    Ok(())
}

/// An unacknowledged kill cleans up around the stop-post helper.
#[tokio::test]
async fn an_unacknowledged_kill_spares_the_stop_post_helper() -> TestResult {
    let scenario = Scenario::new()?;
    let unit = TransientServiceUnitName::from_attempt_id([9; 16])?;
    let mut host = scenario.host;
    host.hold = NonZeroU32::new(7);
    host.faults.push(Fault::Kill);
    let mut cgroup = host.bind_cgroup(&String::new()).await?;
    assert!(!kill_attempt(&host, &unit, &mut cgroup, Duration::from_secs(1)).await);
    assert!(host.reaped.load(Ordering::SeqCst));
    assert!(!host.helper_ended.load(Ordering::SeqCst));
    assert!(recorded(&host.log).contains(&"kill_main".to_owned()));
    assert!(recorded(&host.log).contains(&"stop".to_owned()));
    Ok(())
}

#[tokio::test]
async fn an_unacknowledged_kill_is_reported_not_hidden() -> TestResult {
    let (_scenario, execution) = expired(&[Fault::Kill]).await?;
    assert_eq!(execution.ending, AttemptEnding::WatchdogKillFailed);
    Ok(())
}

#[tokio::test]
async fn the_watchdog_closes_a_silent_fd3_and_kills_the_unit() -> TestResult {
    let (_, mode) = local_plan(UNUSED_ENDPOINT)?;
    let mut scenario = Scenario::new()?;
    scenario.host.adapter = AdapterScript::Silent;
    let execution = scenario
        .run_watched(SandboxExecutionMode::Local, mode, 150)
        .await??;
    assert_eq!(execution.ending, AttemptEnding::WatchdogKilled);
    assert!(matches!(
        &execution.network,
        NetworkEvidence::Local(served) if served.watchdog_expired
    ));
    assert!(execution.network.transcript_digests().is_empty());
    assert!(scenario
        .entries()
        .ends_with(&names(&["release", "kill_main"])));
    assert!(!scenario.host.helper_ended.load(Ordering::SeqCst));
    Ok(())
}

/// The kill of every process ends the stop-post helper too.
#[tokio::test]
async fn the_kill_of_every_process_ends_the_stop_post_helper() -> TestResult {
    let scenario = Scenario::new()?;
    let unit = TransientServiceUnitName::from_attempt_id([9; 16])?;
    let mut host = scenario.host;
    host.hold = NonZeroU32::new(7);
    assert!(kill_everything(&host, &unit, None, Duration::from_secs(1)).await);
    assert!(host.helper_ended.load(Ordering::SeqCst));
    assert!(!recorded(&host.log).contains(&"kill_main".to_owned()));
    Ok(())
}

/// An unacknowledged Local watchdog kill cleans up around the stop-post helper.
#[tokio::test]
async fn an_unacknowledged_local_watchdog_kill_spares_the_stop_post_helper() -> TestResult {
    let (_, mode) = local_plan(UNUSED_ENDPOINT)?;
    let mut scenario = Scenario::new()?;
    scenario.host.adapter = AdapterScript::Silent;
    scenario.host.hold = NonZeroU32::new(7);
    scenario.host.faults.push(Fault::Kill);
    let execution = scenario
        .run_watched(SandboxExecutionMode::Local, mode, 150)
        .await??;
    assert_eq!(execution.ending, AttemptEnding::WatchdogKillFailed);
    assert_eq!(scenario.cgroup_kills(), 1);
    assert!(scenario.host.reaped.load(Ordering::SeqCst));
    assert!(!scenario.host.helper_ended.load(Ordering::SeqCst));
    assert!(scenario.entries().contains(&"kill_main".to_owned()));
    assert!(scenario.entries().contains(&"stop".to_owned()));
    Ok(())
}

struct PanickingNetwork {
    removal_fails: bool,
}

struct PanickingConnector {
    removal_fails: bool,
}

impl crate::RemoveNetwork for PanickingConnector {
    fn remove(&mut self) -> Result<(), crate::NetworkRemovalFailure> {
        if self.removal_fails {
            Err(crate::NetworkRemovalFailure::new("the kernel refused"))
        } else {
            Ok(())
        }
    }
}

impl crate::NetworkReadback for PanickingConnector {
    fn readback(
        &self,
        _deadline: std::time::Instant,
    ) -> Result<pos_reference::sandbox_provider_protocol::LocalNetworkReadback, crate::ReadbackError>
    {
        Err(crate::ReadbackError::Transport)
    }
}

impl pos_reference::sandbox_provider_protocol::NetworkEndpointConnector for PanickingConnector {
    fn connect(
        &mut self,
        _endpoint: std::net::SocketAddr,
        _timeout: Duration,
    ) -> std::io::Result<std::net::TcpStream> {
        std::panic::resume_unwind(Box::new("the connector failed"))
    }
}

impl LocalNetworkPort for PanickingNetwork {
    type Connector = PanickingConnector;
    type Error = Injected;

    fn establish(
        &self,
        attempt_id: [u8; 16],
        _endpoints: &[SocketAddr],
    ) -> Result<EstablishedNetwork<PanickingConnector>, Injected> {
        Ok(EstablishedNetwork::new(
            attempt_id,
            PanickingConnector {
                removal_fails: self.removal_fails,
            },
        ))
    }
}

async fn protocol_violation(
    faults: &[Fault],
) -> TestResult<(Scenario, AttemptExecution<String, FakeCgroup, u64>)> {
    let (_, mode) = local_plan(UNUSED_ENDPOINT)?;
    let mut scenario = Scenario::new()?;
    scenario.host.adapter = AdapterScript::ProtocolViolation;
    scenario.host.faults.extend_from_slice(faults);
    let execution = scenario.run(SandboxExecutionMode::Local, mode).await??;
    Ok((scenario, execution))
}

#[tokio::test]
async fn a_protocol_violation_on_fd3_kills_the_unit_and_keeps_the_evidence() -> TestResult {
    let (scenario, execution) = protocol_violation(&[]).await?;
    assert_eq!(execution.ending, AttemptEnding::ProtocolFailureKilled);
    assert_eq!(
        execution.network.termination(),
        Some(LocalNetworkTermination::ProtocolFailure)
    );
    assert!(execution.network.transcript_digests().is_empty());
    assert!(scenario
        .entries()
        .ends_with(&names(&["release", "kill_main"])));
    assert!(!scenario.host.helper_ended.load(Ordering::SeqCst));
    assert_eq!(scenario.cgroup_kills(), 0);
    Ok(())
}

#[tokio::test]
async fn an_unacknowledged_kill_after_a_protocol_violation_is_reported() -> TestResult {
    let (_scenario, execution) = protocol_violation(&[Fault::Kill]).await?;
    assert_eq!(execution.ending, AttemptEnding::ProtocolFailureKillFailed);
    assert_eq!(
        execution.network.termination(),
        Some(LocalNetworkTermination::ProtocolFailure)
    );
    Ok(())
}

/// Connects only once the unit kill was issued, like a connector that hangs.
struct KillAwareConnector {
    killed: Arc<AtomicBool>,
    saw_kill: Arc<AtomicBool>,
}

impl crate::NetworkReadback for KillAwareConnector {
    fn readback(
        &self,
        _deadline: std::time::Instant,
    ) -> Result<pos_reference::sandbox_provider_protocol::LocalNetworkReadback, crate::ReadbackError>
    {
        Err(crate::ReadbackError::Transport)
    }
}

impl crate::RemoveNetwork for KillAwareConnector {
    fn remove(&mut self) -> Result<(), crate::NetworkRemovalFailure> {
        Ok(())
    }
}

impl pos_reference::sandbox_provider_protocol::NetworkEndpointConnector for KillAwareConnector {
    fn connect(
        &mut self,
        _endpoint: std::net::SocketAddr,
        _timeout: Duration,
    ) -> std::io::Result<std::net::TcpStream> {
        for _ in 0..1_000 {
            if self.killed.load(Ordering::SeqCst) {
                self.saw_kill.store(true, Ordering::SeqCst);
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        Err(std::io::ErrorKind::ConnectionRefused.into())
    }
}

struct KillAwareNetwork {
    killed: Arc<AtomicBool>,
    saw_kill: Arc<AtomicBool>,
}

impl LocalNetworkPort for KillAwareNetwork {
    type Connector = KillAwareConnector;
    type Error = Injected;

    fn establish(
        &self,
        attempt_id: [u8; 16],
        _endpoints: &[SocketAddr],
    ) -> Result<EstablishedNetwork<KillAwareConnector>, Injected> {
        Ok(EstablishedNetwork::new(
            attempt_id,
            KillAwareConnector {
                killed: Arc::clone(&self.killed),
                saw_kill: Arc::clone(&self.saw_kill),
            },
        ))
    }
}

#[tokio::test]
async fn the_unit_is_killed_while_a_slow_connector_is_still_being_joined() -> TestResult {
    let (plan, mode) = local_plan(UNUSED_ENDPOINT)?;
    let mut scenario = Scenario::new()?;
    scenario.host.adapter = AdapterScript::Exchange(plan);
    let network = KillAwareNetwork {
        killed: Arc::clone(&scenario.host.killed),
        saw_kill: Arc::default(),
    };
    let job = scenario.job(ATTEMPT, SandboxExecutionMode::Local, mode, 200)?;
    let recheck = root_for(&scenario.log, &job.attempt);
    let started = Instant::now();
    let execution = scenario
        .run_on(&network, job, recheck)
        .await
        .map_err(|failed| failed.error)?;
    // A kill that waited for the join would never have been seen by the
    // connector, which gives up after five seconds.
    assert!(network.saw_kill.load(Ordering::SeqCst));
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_eq!(execution.ending, AttemptEnding::WatchdogKilled);
    assert_eq!(scenario.cgroup_kills(), 0);
    Ok(())
}

/// A proxy task that panics drops its connector while it unwinds; a removal
/// that fails then is still reported with the failure.
#[tokio::test]
async fn a_failed_proxy_task_terminates_the_unit() -> TestResult {
    for removal_fails in [false, true] {
        let (plan, mode) = local_plan(UNUSED_ENDPOINT)?;
        let mut scenario = Scenario::new()?;
        scenario.host.adapter = AdapterScript::Exchange(plan);
        let job = scenario.job(
            ATTEMPT,
            SandboxExecutionMode::Local,
            mode,
            GENEROUS_WATCHDOG_MS,
        )?;
        let recheck = root_for(&scenario.log, &job.attempt);
        let network = PanickingNetwork { removal_fails };
        let outcome = scenario.run_on(&network, job, recheck).await;
        let failed = failure(outcome)?;
        assert!(matches!(failed.error, ExecuteError::Serve(_)));
        assert_eq!(failed.unit, UnitState::Killed);
        assert_eq!(scenario.cgroup_kills(), 1);
        assert!(failed.cgroup.is_some());
        assert_eq!(failed.network_removal.is_some(), removal_fails);
    }
    Ok(())
}

#[test]
fn the_failure_names_its_cause_and_the_unit_state() {
    let failure = ExecuteFailure::<FakeCgroup> {
        network_removal: None,
        error: ExecuteError::ModeMismatch,
        unit: UnitState::KillFailed,
        cgroup: None,
        evidence: None,
        started: None,
    };
    assert_eq!(
        failure.to_string(),
        "execution failed with the unit KillFailed"
    );
    assert!(std::error::Error::source(&failure).is_some());
}

#[test]
fn a_namespace_reaches_each_distinct_admitted_endpoint_once() -> TestResult {
    let endpoint = |address: Vec<u8>, destination_port| NetworkCapability {
        address,
        destination_port,
        ..capability(SocketAddr::from(([127, 0, 0, 1], 1)))
    };
    let ipv6 = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let admission = crate::test_fixtures::admission(
        ATTEMPT,
        grant_authority(),
        [4, 5, 6],
        vec![
            (plan()?, endpoint(ipv6.to_vec(), 8443)),
            (plan()?, endpoint(vec![192, 0, 2, 10], 443)),
            (plan()?, endpoint(vec![192, 0, 2, 10], 443)),
            // The same endpoint as an IPv4-mapped IPv6 address.
            (
                plan()?,
                endpoint(
                    vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 10],
                    443,
                ),
            ),
        ],
    );
    assert_eq!(
        admission.planned_endpoints(),
        [
            SocketAddr::from(([192, 0, 2, 10], 443)),
            SocketAddr::from((ipv6, 8443)),
        ]
    );
    Ok(())
}

/// The release-side evidence of ADR-069 R9 §4.6.5 and §4.6.6: what the host
/// read after binding the cgroup, the watchdog deadline `D` anchored on the
/// unit's activation, and the broker's escalation at `D + G`.
mod release_evidence {
    use super::*;

    #[tokio::test]
    async fn an_execution_carries_the_evidence_read_before_its_release() -> TestResult {
        let mut scenario = Scenario::new()?;
        scenario.host.activated = Some(monotonic_now_ns());
        let execution = scenario.air_gapped().await??;
        assert_eq!(Some(execution.evidence), scenario.host.activated);
        // The barrier's own evidence stays with the barrier for its owner.
        assert_eq!(scenario.barrier.evidence(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_release_keeps_the_evidence_read_before_it() -> TestResult {
        let mut scenario = Scenario::new()?;
        scenario.host.activated = Some(monotonic_now_ns());
        scenario.barrier.fault = BarrierFault::Release;
        let failed = scenario.fails().await?;
        assert!(matches!(failed.error, ExecuteError::Barrier(_)));
        assert_eq!(failed.evidence, scenario.host.activated);
        assert!(failed.cgroup.is_some());
        // The verified start travels with the failure, for the result read.
        assert_eq!(
            failed.started.as_deref(),
            Some(TransientServiceUnitName::from_attempt_id(ATTEMPT)?.as_str())
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_supervision_failure_keeps_the_evidence_read_before_the_release() -> TestResult {
        let mut scenario = Scenario::new()?;
        scenario.host.faults.push(Fault::ReadCgroup);
        let failed = scenario.fails().await?;
        assert!(matches!(failed.error, ExecuteError::Cgroup(_)));
        assert!(failed.evidence.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn unreadable_evidence_kills_the_unit_before_any_release() -> TestResult {
        let mut scenario = Scenario::new()?;
        scenario.host.faults.push(Fault::Evidence);
        let failed = scenario.fails().await?;
        assert!(matches!(failed.error, ExecuteError::Evidence(_)));
        assert_eq!(failed.unit, UnitState::Killed);
        assert!(failed.cgroup.is_some());
        assert!(failed.evidence.is_none());
        assert!(failed.started.is_some());
        assert!(!scenario.entries().iter().any(|entry| entry == "release"));
        Ok(())
    }

    /// R9 Amendment 1 change F: a pre-release time the clock could not
    /// report sends no `ReleaseV1`; the unit is killed and its cgroup and
    /// evidence kept for the terminal cleanup.
    #[tokio::test]
    async fn an_untimed_baseline_snapshot_sends_no_release() -> TestResult {
        let mut scenario = Scenario::new()?;
        scenario.host.faults.push(Fault::UntimedEvidence);
        let failed = scenario.fails().await?;
        assert_untimed_release(&scenario, &failed);
        assert_eq!(failed.evidence, Some(0));
        Ok(())
    }

    #[tokio::test]
    async fn an_untimed_input_transfer_sends_no_release() -> TestResult {
        let mut scenario = Scenario::new()?;
        let mut job = scenario.job(
            ATTEMPT,
            SandboxExecutionMode::AirGapped,
            ModePlan::AirGapped,
            GENEROUS_WATCHDOG_MS,
        )?;
        job.attempt = job.attempt.without_input_record();
        let recheck = root_for(&scenario.log, &job.attempt);
        let failed = failure(scenario.run_on(&LoopbackNetwork, job, recheck).await)?;
        assert_untimed_release(&scenario, &failed);
        assert!(failed.evidence.is_some_and(|evidence| evidence != 0));
        Ok(())
    }

    fn assert_untimed_release(
        scenario: &Scenario,
        failed: &ExecuteFailure<FakeCgroup, u64, String>,
    ) {
        assert!(matches!(failed.error, ExecuteError::UnreadableClock));
        assert_eq!(failed.unit, UnitState::Killed);
        assert!(failed.cgroup.is_some());
        assert!(failed.started.is_some());
        assert!(!scenario.entries().iter().any(|entry| entry == "release"));
        assert_eq!(failed.error.launch_failure(), None);
    }

    #[tokio::test]
    async fn evidence_that_never_arrives_is_cut_off_and_the_unit_killed() -> TestResult {
        let (scenario, failed) = timed_out(&[Fault::HangEvidence], false).await?;
        assert!(matches!(failed.error, ExecuteError::HostTimeout));
        assert_eq!(failed.unit, UnitState::Killed);
        assert!(!scenario.entries().iter().any(|entry| entry == "release"));
        Ok(())
    }

    #[tokio::test]
    async fn a_start_that_is_no_valid_rqe1_releases_nothing() -> TestResult {
        let mut scenario = Scenario::new()?;
        scenario.host.faults.push(Fault::RequestedConfiguration);
        let failed = scenario.fails().await?;
        assert!(matches!(
            failed.error,
            ExecuteError::RequestedConfiguration(_)
        ));
        assert_eq!(failed.unit, UnitState::Killed);
        assert!(failed.started.is_some());
        assert!(!scenario.entries().iter().any(|entry| entry == "release"));
        Ok(())
    }

    #[tokio::test]
    async fn an_unrepresentable_watchdog_deadline_releases_nothing() -> TestResult {
        let mut scenario = Scenario::new()?;
        scenario.host.activated = Some(u64::MAX);
        let failed = scenario.fails().await?;
        assert!(matches!(failed.error, ExecuteError::Activation));
        assert_eq!(failed.unit, UnitState::Killed);
        assert!(!scenario.entries().iter().any(|entry| entry == "release"));
        Ok(())
    }

    /// The deadline the barrier was given.
    fn release_deadline(scenario: &Scenario) -> TestResult<Instant> {
        let released = scenario.barrier.released.lock().map_err(|_| "poisoned")?;
        Ok(released.first().ok_or("no release")?.1)
    }

    #[tokio::test]
    async fn the_release_deadline_is_the_activation_plus_the_watchdog() -> TestResult {
        // Activated ten seconds ago under a thirty-second watchdog: twenty
        // seconds remain, however late the provider read the activation.
        let mut scenario = Scenario::new()?;
        let ten_seconds = 10 * NANOSECONDS_PER_SECOND;
        scenario.host.activated =
            Some(monotonic_now_ns().saturating_sub(u64::try_from(ten_seconds).unwrap_or_default()));
        scenario.air_gapped().await??;
        let left = release_deadline(&scenario)?.saturating_duration_since(Instant::now());
        assert!(left <= Duration::from_secs(20));
        assert!(left > Duration::from_secs(15));
        Ok(())
    }

    #[tokio::test]
    async fn a_watchdog_deadline_already_past_reaches_the_barrier_as_past() -> TestResult {
        // Activated a minute ago under a thirty-second watchdog: systemd has
        // stopped the unit already. The barrier is handed that past deadline,
        // which the production barrier refuses before receiving ReadyV1.
        let mut scenario = Scenario::new()?;
        let minute = 60 * NANOSECONDS_PER_SECOND;
        scenario.host.activated =
            Some(monotonic_now_ns().saturating_sub(u64::try_from(minute).unwrap_or_default()));
        scenario.air_gapped().await??;
        assert!(release_deadline(&scenario)? <= Instant::now());
        Ok(())
    }

    #[tokio::test]
    async fn a_later_activation_moves_the_release_deadline_with_it() -> TestResult {
        let mut scenario = Scenario::new()?;
        let hour = 3_600 * NANOSECONDS_PER_SECOND;
        scenario.host.activated =
            Some(monotonic_now_ns() + u64::try_from(hour).unwrap_or_default());
        scenario.air_gapped().await??;
        let left = release_deadline(&scenario)?.saturating_duration_since(Instant::now());
        assert!(left > Duration::from_hours(1));
        Ok(())
    }

    #[tokio::test]
    async fn the_broker_kills_only_a_grace_after_the_watchdog_deadline() -> TestResult {
        let mut scenario = Scenario::new()?;
        scenario.host.empty_after = usize::MAX;
        let started = Instant::now();
        let run = scenario.run_watched(SandboxExecutionMode::AirGapped, ModePlan::AirGapped, 100);
        let execution = tokio::time::timeout(Duration::from_secs(10), run).await???;
        // systemd's RuntimeMaxUSec stops the unit at D; the broker waits G.
        assert!(started.elapsed() >= Duration::from_millis(100) + ESCALATION_GRACE);
        assert_eq!(execution.ending, AttemptEnding::WatchdogKilled);
        Ok(())
    }
}
