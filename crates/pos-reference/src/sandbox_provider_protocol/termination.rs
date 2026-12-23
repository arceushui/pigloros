use std::num::NonZeroU64;

use super::SandboxTerminalOutcome;

pub const WATCHDOG_GRACE_NS: u64 = 1_000_000_000;

pub const STOP_TIMEOUT_NS: u64 = 60_000_000_000;

/// Largest watchdog duration (ms) whose expiry fits inside `STOP_TIMEOUT_NS`
/// with one grace period for escalation and one for post-kill teardown.
pub const MAX_WATCHDOG_MS: u64 = (STOP_TIMEOUT_NS - 2 * WATCHDOG_GRACE_NS - 1) / 1_000_000;

const SIGXFSZ: u8 = 25;

#[must_use]
pub const fn attempt_watchdog_deadline(
    activated_monotonic_ns: u64,
    watchdog_ns: u64,
) -> Option<NonZeroU64> {
    match activated_monotonic_ns.checked_add(watchdog_ns) {
        Some(deadline) if activated_monotonic_ns != 0 => NonZeroU64::new(deadline),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum TerminalCode {
    Cancelled = 1,
    CleanupFailed = 2,
    OomKilled = 3,
    MemoryLimit = 4,
    TaskLimit = 5,
    Watchdog = 6,
    FileOrOutputLimit = 7,
    ProcessCrash = 8,
    IpcFailure = 9,
    ProtocolFailure = 10,
}

impl TerminalCode {
    const ALL: [Self; 10] = [
        Self::Cancelled,
        Self::CleanupFailed,
        Self::OomKilled,
        Self::MemoryLimit,
        Self::TaskLimit,
        Self::Watchdog,
        Self::FileOrOutputLimit,
        Self::ProcessCrash,
        Self::IpcFailure,
        Self::ProtocolFailure,
    ];

    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    const fn position(self) -> usize {
        self as usize - 1
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum AttemptProgressCode {
    NotStarted = 0,
    StartedNotReleased = 1,
    Released = 2,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum LaunchFailure {
    RootNotActivated = 0,
    PreStartRecheckFailed = 1,
    UnitRefFailed = 2,
    OutputReservationRefused = 3,
    StdioChannelFailed = 4,
    AdmissionClosed = 5,
    NetworkSetupFailed = 6,
    ReplayUnavailable = 7,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum StartJobResult {
    Done = 0,
    Canceled = 1,
    Timeout = 2,
    Failed = 3,
    Dependency = 4,
    Skipped = 5,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum Contradiction {
    IdentityChanged = 0,
    TimeReversed = 1,
    CounterDecreased = 2,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum ServiceResultCode {
    Success = 0,
    Resources = 1,
    Protocol = 2,
    Timeout = 3,
    ExitCode = 4,
    Signal = 5,
    CoreDump = 6,
    Watchdog = 7,
    StartLimitHit = 8,
    OomKill = 9,
    ExecCondition = 10,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum MainExitCode {
    NotExited = 0,
    Exited = 1,
    Killed = 2,
    Dumped = 3,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ServiceFacts {
    pub result: ServiceResultCode,
    pub exec_main_code: MainExitCode,
    pub exec_main_status: u8,
}

impl ServiceFacts {
    pub const CLEAN: Self = Self {
        result: ServiceResultCode::Success,
        exec_main_code: MainExitCode::Exited,
        exec_main_status: 0,
    };

    const fn signaled(self) -> bool {
        matches!(
            self.exec_main_code,
            MainExitCode::Killed | MainExitCode::Dumped
        )
    }

    const fn failed_before_exec(self) -> bool {
        !matches!(
            self.result,
            ServiceResultCode::Success
                | ServiceResultCode::Timeout
                | ServiceResultCode::Watchdog
                | ServiceResultCode::OomKill
        ) && matches!(self.exec_main_code, MainExitCode::NotExited)
    }

    const fn crashed(self) -> bool {
        self.signaled()
            || (matches!(self.exec_main_code, MainExitCode::Exited) && self.exec_main_status != 0)
    }

    const fn file_size_exceeded(self) -> bool {
        self.signaled() && self.exec_main_status == SIGXFSZ
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum EndingCode {
    CgroupEmpty = 0,
    WatchdogKilled = 1,
    WatchdogKillFailed = 2,
    ProtocolFailureKilled = 3,
    ProtocolFailureKillFailed = 4,
    Cancelled = 5,
    CancelledWatchdogKilled = 6,
    CancelledWatchdogKillFailed = 7,
}

impl EndingCode {
    const fn broker_killed(self) -> bool {
        matches!(
            self,
            Self::WatchdogKilled
                | Self::WatchdogKillFailed
                | Self::CancelledWatchdogKilled
                | Self::CancelledWatchdogKillFailed
        )
    }

    const fn protocol_failure(self) -> bool {
        matches!(
            self,
            Self::ProtocolFailureKilled | Self::ProtocolFailureKillFailed
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum BarrierFailure {
    ReadyUnavailable = 0,
    ReadyFraming = 1,
    ReadyPidMismatch = 2,
    ReadyMalformed = 3,
    ReadyMismatch = 4,
    RecheckAuthority = 5,
    RecheckObservationUnavailable = 6,
    RecheckObservationChanged = 7,
    RecheckIdentityUnreadable = 8,
    RecheckExecutableUnreadable = 9,
    RecheckExpired = 10,
    RecheckUnitChanged = 11,
    ReleaseSend = 12,
}

impl BarrierFailure {
    const fn channel_fault(self) -> bool {
        matches!(
            self,
            Self::ReadyUnavailable
                | Self::RecheckObservationUnavailable
                | Self::RecheckIdentityUnreadable
                | Self::RecheckExecutableUnreadable
                | Self::ReleaseSend
        )
    }

    const fn content_fault(self) -> bool {
        matches!(
            self,
            Self::ReadyFraming
                | Self::ReadyPidMismatch
                | Self::ReadyMalformed
                | Self::ReadyMismatch
                | Self::RecheckAuthority
                | Self::RecheckExpired
        )
    }

    const fn identity_changed(self) -> bool {
        matches!(
            self,
            Self::RecheckObservationChanged | Self::RecheckUnitChanged
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum LocalNetworkTerminationCode {
    RemoteUnavailable = 0,
    DigestMismatch = 1,
    ProtocolFailure = 2,
    CaptureFailure = 3,
    ChannelFailure = 4,
}

impl LocalNetworkTerminationCode {
    const fn channel_fault(self) -> bool {
        matches!(
            self,
            Self::RemoteUnavailable | Self::CaptureFailure | Self::ChannelFailure
        )
    }
}

#[cfg(target_os = "linux")]
impl From<super::LocalNetworkTermination> for LocalNetworkTerminationCode {
    fn from(termination: super::LocalNetworkTermination) -> Self {
        match termination {
            super::LocalNetworkTermination::RemoteUnavailable => Self::RemoteUnavailable,
            super::LocalNetworkTermination::DigestMismatch => Self::DigestMismatch,
            super::LocalNetworkTermination::ProtocolFailure => Self::ProtocolFailure,
            super::LocalNetworkTermination::CaptureFailure => Self::CaptureFailure,
            super::LocalNetworkTermination::ChannelFailure => Self::ChannelFailure,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum CancelSource {
    CancelRequest = 0,
    Revocation = 1,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum CleanupResult {
    Proved = 0,
    NotProved = 1,
    NothingCommitted = 2,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum RequestedConfigurationStatus {
    Verified = 0,
    NotRequested = 1,
    Mismatch = 2,
    ReadbackUnavailable = 3,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CgroupIdentity {
    pub major: u32,
    pub minor: u32,
    pub inode: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct UnitIdentity {
    pub invocation_id: [u8; 16],
    pub cgroup: CgroupIdentity,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CgroupCounters {
    pub oom_kill: u64,
    pub memory_max: u64,
    pub swap_max: u64,
    pub pids_max: u64,
    pub nr_throttled: u64,
    pub throttled_usec: u64,
}

impl CgroupCounters {
    const fn any_decreased(&self, later: &Self) -> bool {
        self.oom_kill > later.oom_kill
            || self.memory_max > later.memory_max
            || self.swap_max > later.swap_max
            || self.pids_max > later.pids_max
            || self.nr_throttled > later.nr_throttled
            || self.throttled_usec > later.throttled_usec
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CgroupSnapshot {
    pub cgroup: CgroupIdentity,
    pub observed_at: u64,
    pub counters: CgroupCounters,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct WorkMountFacts {
    pub mount_id: u64,
    pub capacity_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct WorkStatfsFacts {
    pub mount: WorkMountFacts,
    pub available_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum KernelObservationFacts {
    Observed {
        invocation_id: [u8; 16],
        cgroup: CgroupIdentity,
        work: Option<WorkMountFacts>,
    },
    NotReached,
    ObservationFailed,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TerminationFacts {
    pub progress: AttemptProgressCode,
    pub launch_failure: Option<LaunchFailure>,
    pub start_job: Option<StartJobResult>,
    pub unit: Option<UnitIdentity>,
    pub baseline: Option<CgroupSnapshot>,
    pub terminal: Option<CgroupSnapshot>,
    pub service: Option<ServiceFacts>,
    pub ending: Option<EndingCode>,
    pub barrier_failure: Option<BarrierFailure>,
    pub input_complete: bool,
    pub adapter_input_complete: Option<bool>,
    pub output_capture: Option<OutputCaptureFacts>,
    pub output_transfer_complete: Option<bool>,
    pub local_network_termination: Option<LocalNetworkTerminationCode>,
    pub work_after: Option<WorkStatfsFacts>,
    pub watchdog_deadline: Option<NonZeroU64>,
    pub cancel_source: Option<CancelSource>,
    pub cleanup: CleanupResult,
    pub requested: RequestedConfigurationStatus,
    pub observed: KernelObservationFacts,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct OutputCaptureFacts {
    pub ceiling_reached: bool,
    pub complete_frame: bool,
}

impl TerminationFacts {
    #[must_use]
    pub fn classify(&self) -> TerminalClassification {
        let contradiction = self.contradiction();
        let candidates = self.candidates(contradiction.is_some());
        let code = if contradiction.is_some() {
            Some(TerminalCode::CleanupFailed)
        } else {
            candidates
                .lowest()
                .or_else(|| (!self.completed()).then_some(TerminalCode::CleanupFailed))
        };
        TerminalClassification {
            contradiction,
            candidates,
            code,
        }
    }

    fn contradiction(&self) -> Option<Contradiction> {
        let snapshots = self.baseline.zip(self.terminal);
        if self.identity_changed() {
            Some(Contradiction::IdentityChanged)
        } else if snapshots
            .is_some_and(|(baseline, terminal)| baseline.observed_at > terminal.observed_at)
        {
            Some(Contradiction::TimeReversed)
        } else if snapshots
            .is_some_and(|(baseline, terminal)| baseline.counters.any_decreased(&terminal.counters))
        {
            Some(Contradiction::CounterDecreased)
        } else {
            None
        }
    }

    fn identity_changed(&self) -> bool {
        self.cgroups_disagree()
            || self.observation_disagrees()
            || self
                .barrier_failure
                .is_some_and(BarrierFailure::identity_changed)
    }

    fn cgroups_disagree(&self) -> bool {
        let mut present = [
            self.unit.map(|unit| unit.cgroup),
            self.baseline.map(|snapshot| snapshot.cgroup),
            self.terminal.map(|snapshot| snapshot.cgroup),
        ]
        .into_iter()
        .flatten();
        present
            .next()
            .is_some_and(|first| present.any(|other| other != first))
    }

    fn observation_disagrees(&self) -> bool {
        match self.observed {
            KernelObservationFacts::Observed {
                invocation_id,
                cgroup,
                work,
            } => {
                self.unit.is_some_and(|unit| {
                    unit.invocation_id != invocation_id || unit.cgroup != cgroup
                }) || work
                    .zip(self.work_after)
                    .is_some_and(|(observed, after)| observed != after.mount)
            }
            KernelObservationFacts::NotReached | KernelObservationFacts::ObservationFailed => false,
        }
    }

    fn service_result(&self) -> Option<ServiceResultCode> {
        self.service.map(|service| service.result)
    }

    fn timed_out(&self) -> bool {
        matches!(self.service_result(), Some(ServiceResultCode::Timeout))
    }

    fn watchdog_agreement(&self) -> Option<bool> {
        self.terminal
            .zip(self.watchdog_deadline)
            .map(|(terminal, deadline)| {
                terminal.observed_at.saturating_add(WATCHDOG_GRACE_NS) >= deadline.get()
            })
    }

    fn watchdog_reached(&self) -> bool {
        self.watchdog_agreement() == Some(true)
    }

    fn enforcement_disagrees(&self) -> bool {
        let timed_out = self.timed_out();
        (self.ending.is_some_and(EndingCode::broker_killed) && !timed_out)
            || (timed_out && self.watchdog_agreement() == Some(false))
    }

    const fn missing_evidence(&self) -> bool {
        self.unit_evidence_missing()
            || self.released_evidence_missing()
            || (!matches!(self.progress, AttemptProgressCode::NotStarted)
                && self.start_job.is_none())
            || (self.unit.is_none()
                && matches!(self.observed, KernelObservationFacts::Observed { .. }))
            || self.work_presence_differs()
    }

    const fn released_evidence_missing(&self) -> bool {
        matches!(self.progress, AttemptProgressCode::Released)
            && (self.unit.is_none()
                || self.service.is_none()
                || self.ending.is_none()
                || self.output_capture.is_none()
                || self.adapter_input_complete.is_none())
    }

    const fn unit_evidence_missing(&self) -> bool {
        let started = matches!(self.start_job, Some(StartJobResult::Done));
        let bound = self.unit.is_some();
        (bound
            && (self.baseline.is_none()
                || self.terminal.is_none()
                || (started && self.watchdog_deadline.is_none())))
            || (!bound && (self.baseline.is_some() || self.terminal.is_some()))
    }

    const fn work_presence_differs(&self) -> bool {
        match self.observed {
            KernelObservationFacts::Observed { work, .. } => {
                work.is_some() != self.work_after.is_some()
            }
            KernelObservationFacts::NotReached | KernelObservationFacts::ObservationFailed => false,
        }
    }

    fn cleanup_failed(&self) -> bool {
        matches!(self.cleanup, CleanupResult::NotProved)
            || matches!(
                self.launch_failure,
                Some(LaunchFailure::UnitRefFailed | LaunchFailure::AdmissionClosed)
            )
            || matches!(self.service_result(), Some(ServiceResultCode::Watchdog))
            || self.enforcement_disagrees()
            || self.missing_evidence()
    }

    fn increased(&self, contradicted: bool, read: fn(&CgroupCounters) -> u64) -> bool {
        !contradicted
            && self
                .baseline
                .zip(self.terminal)
                .is_some_and(|(baseline, terminal)| {
                    read(&terminal.counters) > read(&baseline.counters)
                })
    }

    fn oom_killed(&self, contradicted: bool) -> bool {
        matches!(self.service_result(), Some(ServiceResultCode::OomKill))
            || self.increased(contradicted, |counters| counters.oom_kill)
    }

    fn memory_limited(&self, contradicted: bool) -> bool {
        self.increased(contradicted, |counters| counters.memory_max)
            || self.increased(contradicted, |counters| counters.swap_max)
    }

    fn file_or_output_limited(&self) -> bool {
        self.service.is_some_and(ServiceFacts::file_size_exceeded)
            || self
                .output_capture
                .is_some_and(|capture| capture.ceiling_reached)
    }

    fn ipc_failed(&self) -> bool {
        self.launch_channel_failed()
            || self
                .local_network_termination
                .is_some_and(LocalNetworkTerminationCode::channel_fault)
    }

    fn launch_channel_failed(&self) -> bool {
        matches!(
            self.launch_failure,
            Some(LaunchFailure::StdioChannelFailed | LaunchFailure::NetworkSetupFailed)
        ) || self
            .barrier_failure
            .is_some_and(BarrierFailure::channel_fault)
    }

    fn protocol_failed(&self) -> bool {
        self.barrier_failure
            .is_some_and(BarrierFailure::content_fault)
            || matches!(
                self.launch_failure,
                Some(
                    LaunchFailure::RootNotActivated
                        | LaunchFailure::PreStartRecheckFailed
                        | LaunchFailure::OutputReservationRefused
                        | LaunchFailure::ReplayUnavailable
                )
            )
            || self
                .start_job
                .is_some_and(|job| job != StartJobResult::Done)
            || matches!(
                self.requested,
                RequestedConfigurationStatus::Mismatch
                    | RequestedConfigurationStatus::ReadbackUnavailable
            )
            || self.service.is_some_and(ServiceFacts::failed_before_exec)
            || self.transfer_failed()
    }

    fn transfer_failed(&self) -> bool {
        self.transfer_incomplete()
            || self.ending.is_some_and(EndingCode::protocol_failure)
            || matches!(
                self.local_network_termination,
                Some(
                    LocalNetworkTerminationCode::DigestMismatch
                        | LocalNetworkTerminationCode::ProtocolFailure
                )
            )
            || (matches!(self.progress, AttemptProgressCode::Released)
                && self
                    .output_capture
                    .is_some_and(|capture| !(capture.complete_frame || capture.ceiling_reached)))
    }

    fn transfer_incomplete(&self) -> bool {
        !self.input_complete
            || self.adapter_input_complete == Some(false)
            || self.output_transfer_complete == Some(false)
    }

    fn candidates(&self, contradicted: bool) -> TerminalCandidates {
        TerminalCandidates([
            self.cancel_source.is_some(),
            contradicted || self.cleanup_failed(),
            self.oom_killed(contradicted),
            self.memory_limited(contradicted),
            self.increased(contradicted, |counters| counters.pids_max),
            self.timed_out() && self.watchdog_reached(),
            self.file_or_output_limited(),
            self.service.is_some_and(ServiceFacts::crashed),
            self.ipc_failed(),
            self.protocol_failed(),
        ])
    }

    fn completed(&self) -> bool {
        matches!(self.progress, AttemptProgressCode::Released)
            && self.service == Some(ServiceFacts::CLEAN)
            && matches!(self.requested, RequestedConfigurationStatus::Verified)
            && matches!(self.observed, KernelObservationFacts::Observed { .. })
            && matches!(self.cleanup, CleanupResult::Proved)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TerminalCandidates([bool; 10]);

impl TerminalCandidates {
    #[must_use]
    pub const fn contains(self, code: TerminalCode) -> bool {
        self.0[code.position()]
    }

    fn lowest(self) -> Option<TerminalCode> {
        TerminalCode::ALL
            .into_iter()
            .find(|code| self.contains(*code))
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TerminalClassification {
    contradiction: Option<Contradiction>,
    candidates: TerminalCandidates,
    code: Option<TerminalCode>,
}

impl TerminalClassification {
    #[must_use]
    pub const fn contradiction(&self) -> Option<Contradiction> {
        self.contradiction
    }

    #[must_use]
    pub const fn candidates(&self) -> TerminalCandidates {
        self.candidates
    }

    #[must_use]
    pub const fn code(&self) -> Option<TerminalCode> {
        self.code
    }

    #[must_use]
    pub const fn quarantined(&self) -> bool {
        matches!(self.code, Some(TerminalCode::CleanupFailed))
            || self.candidates.contains(TerminalCode::CleanupFailed)
    }

    #[must_use]
    pub const fn outcome(&self) -> SandboxTerminalOutcome {
        match self.code {
            None => SandboxTerminalOutcome::Completed,
            Some(TerminalCode::Cancelled) => SandboxTerminalOutcome::Cancelled,
            Some(_) => SandboxTerminalOutcome::UnavailableAfterAdmission,
        }
    }
}
