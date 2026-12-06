//! The typed resource evidence one attempt carries to its lifecycle
//! (ADR-069 R9 §4.3, §4.4 and §4.6).
//!
//! Evidence is collected in three phases, each before the next transition can
//! erase it:
//!
//! * [`ReleaseResources`]: after the cgroup is bound and before `ReleaseV1`,
//!   the unit's activation time (the anchor of the watchdog deadline `D`),
//!   the cgroup's baseline counters and its effective kernel limits;
//! * [`ReleaseOutcome`]: what the launcher barrier established: the accepted
//!   `ReadyV1`, the frozen KOE1 kernel observation, and the `ReleaseV1` sent;
//! * [`TerminalResources`]: after the payload exited and before teardown,
//!   the terminal counters, `/work` usage, the unit's result and the release
//!   of its pin.
//!
//! The requested configuration (RQE1's inputs) is the verified start itself.
//! Nothing here is encoded, digested or signed, and nothing classifies the
//! attempt: the record encoders and the classifier read these typed values.

use std::fs::File;
use std::num::NonZeroU64;

use pos_reference::sandbox_provider_protocol::{
    BarrierFailure, ExecutionRelease, KernelObservationEvidence,
};

use crate::{
    AttemptCgroupError, AttemptLimitEventSnapshot, EffectiveCgroupLimits, KernelObservation,
    KernelObservationError, ObservedUnit, SystemdTransientUnitTransportError,
    SystemdUnitResultError, SystemdUnitResultObservation, WorkUsage,
};

/// The manager's `running` observation of a unit that has not exited.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunningObservation {
    /// Monotonic nanoseconds immediately before the observation began.
    pub started_at_ns: NonZeroU64,
    /// Monotonic nanoseconds after its last read.
    pub checked_at_ns: NonZeroU64,
}

/// The pre-release evidence of one bound unit.
#[derive(Debug)]
pub struct ReleaseResources {
    activated_monotonic_ns: u64,
    baseline: AttemptLimitEventSnapshot,
    effective: EffectiveCgroupLimits,
    running: Option<RunningObservation>,
    runtime_timeout: Option<crate::RunningTimeoutWitness>,
}

impl ReleaseResources {
    pub(crate) const fn new(
        activated_monotonic_ns: u64,
        baseline: AttemptLimitEventSnapshot,
        effective: EffectiveCgroupLimits,
        running: Option<RunningObservation>,
    ) -> Self {
        Self {
            activated_monotonic_ns,
            baseline,
            effective,
            running,
            runtime_timeout: None,
        }
    }

    /// The `running` observation taken before the release.
    #[must_use]
    pub const fn running(&self) -> Option<RunningObservation> {
        self.running
    }

    /// The unit's `ActiveEnterTimestampMonotonic` in `CLOCK_MONOTONIC`
    /// nanoseconds; `D` is this plus the ELM1 watchdog.
    #[must_use]
    pub const fn activated_monotonic_ns(&self) -> u64 {
        self.activated_monotonic_ns
    }

    /// The limit-event counters captured before release (TME1 `baseline`).
    #[must_use]
    pub const fn baseline(&self) -> &AttemptLimitEventSnapshot {
        &self.baseline
    }

    /// The effective kernel limits of the bound cgroup.
    #[must_use]
    pub const fn effective(&self) -> &EffectiveCgroupLimits {
        &self.effective
    }

    pub(crate) const fn with_runtime_timeout(
        mut self,
        running: Option<crate::RunningTimeoutWitness>,
    ) -> Self {
        self.runtime_timeout = running;
        self
    }

    pub(crate) const fn runtime_timeout(&self) -> Option<crate::RunningTimeoutWitness> {
        self.runtime_timeout
    }
}

/// What the launcher barrier established, whether it released or not.
#[derive(Debug)]
pub struct ReleaseOutcome {
    ready1_digest: Option<[u8; 32]>,
    observed: Option<(ObservedUnit, KernelObservationEvidence)>,
    release: Option<ExecutionRelease>,
    failure: Option<BarrierFailure>,
    ready: Option<pos_reference::sandbox_provider_protocol::LauncherReady>,
}

impl ReleaseOutcome {
    pub(crate) fn released_observation(&self) -> Option<&ObservedUnit> {
        self.release
            .as_ref()
            .and(self.observed.as_ref())
            .map(|(observed, _)| observed)
    }

    pub(crate) const fn new(
        ready1_digest: Option<[u8; 32]>,
        observed: Option<(ObservedUnit, KernelObservationEvidence)>,
        release: Option<ExecutionRelease>,
    ) -> Self {
        Self {
            ready1_digest,
            observed,
            release,
            failure: None,
            ready: None,
        }
    }

    pub(crate) const fn with_ready(
        mut self,
        ready: Option<pos_reference::sandbox_provider_protocol::LauncherReady>,
    ) -> Self {
        self.ready = ready;
        self
    }

    pub(crate) const fn ready(
        &self,
    ) -> Option<&pos_reference::sandbox_provider_protocol::LauncherReady> {
        self.ready.as_ref()
    }

    /// This outcome, refused for `failure`.
    #[must_use]
    pub(crate) const fn refused(mut self, failure: Option<BarrierFailure>) -> Self {
        self.failure = failure;
        self
    }

    /// TME1 `barrier-failure`: why the barrier refused the release, when it
    /// names one (ADR-069 R9 §4.6.1).
    #[must_use]
    pub const fn barrier_failure(&self) -> Option<BarrierFailure> {
        self.failure
    }

    /// The digest of the accepted `ReadyV1`; `None` when none was accepted.
    #[must_use]
    pub const fn ready1_digest(&self) -> Option<[u8; 32]> {
        self.ready1_digest
    }

    /// The kernel observation frozen after `ReadyV1`; `None` when none was
    /// made (KOE1 status 1 or 2).
    #[must_use]
    pub fn observation(&self) -> Option<&KernelObservation> {
        self.observed
            .as_ref()
            .map(|(observed, _)| observed.observation())
    }

    /// The status-0 KOE1 frozen with the observation (ADR-069 R9 §4.4).
    #[must_use]
    pub fn kernel_observation_evidence(&self) -> Option<&KernelObservationEvidence> {
        self.observed.as_ref().map(|(_, evidence)| evidence)
    }

    /// The `/work` handle the frozen observation opened, kept for the
    /// terminal `work-after` reading.
    #[must_use]
    pub fn work(&self) -> Option<&File> {
        self.observed
            .as_ref()
            .and_then(|(observed, _)| observed.work())
    }

    /// Take the `/work` handle for the terminal `work-after` reading, which
    /// closes it before `StopUnit` (ADR-069 R15 §3.6 item 3, N9).
    pub(crate) fn take_work(&mut self) -> Option<File> {
        self.observed
            .as_mut()
            .and_then(|(observed, _)| observed.take_work())
    }

    /// The `ReleaseV1` sent; its `observed_readback_digest` is the KOE1
    /// self-digest. `None` when the release was denied or never reached.
    #[must_use]
    pub const fn release(&self) -> Option<&ExecutionRelease> {
        self.release.as_ref()
    }
}

/// Why the unit's terminal result is missing.
#[derive(Debug, thiserror::Error)]
pub enum TerminalServiceError {
    /// The execution failed before a verified start reached the lifecycle,
    /// or no `InvocationID` was recorded when its cgroup was bound, so no
    /// exact unit invocation is known to read.
    #[error("no verified start is known for the unit")]
    Unstarted,
    /// The result did not settle within the observation deadline.
    #[error("the systemd result observation deadline expired")]
    SettleDeadline,
    /// The result could not be read over the retained connection; the pin
    /// may be gone with it, so it is never read again elsewhere.
    #[error(transparent)]
    Read(#[from] SystemdUnitResultError),
}

/// The terminal evidence read after exit and before teardown.
#[derive(Debug)]
pub struct TerminalResources {
    terminal: Result<AttemptLimitEventSnapshot, AttemptCgroupError>,
    work_after: Option<Result<WorkUsage, KernelObservationError>>,
    service: Result<SystemdUnitResultObservation, TerminalServiceError>,
    unpinned: Result<(), SystemdTransientUnitTransportError>,
    runtime_timeout: Option<pos_reference::sandbox_provider_protocol::RuntimeTimeoutProof>,
}

impl TerminalResources {
    pub(crate) const fn new(
        terminal: Result<AttemptLimitEventSnapshot, AttemptCgroupError>,
        work_after: Option<Result<WorkUsage, KernelObservationError>>,
        service: Result<SystemdUnitResultObservation, TerminalServiceError>,
        unpinned: Result<(), SystemdTransientUnitTransportError>,
    ) -> Self {
        Self {
            terminal,
            work_after,
            service,
            unpinned,
            runtime_timeout: None,
        }
    }

    /// The limit-event counters after exit (TME1 `terminal`).
    #[must_use = "the terminal counters decide the attempt's limit events"]
    pub const fn terminal(&self) -> &Result<AttemptLimitEventSnapshot, AttemptCgroupError> {
        &self.terminal
    }

    /// `/work` after exit (TME1 `work-after`); `None` when no `/work` mount
    /// was observed.
    #[must_use]
    pub const fn work_after(&self) -> Option<&Result<WorkUsage, KernelObservationError>> {
        self.work_after.as_ref()
    }

    /// The unit's `Result`, `ExecMainCode` and `ExecMainStatus` (TME1
    /// `service`).
    #[must_use = "a missing service result is evidence in itself"]
    pub const fn service(&self) -> &Result<SystemdUnitResultObservation, TerminalServiceError> {
        &self.service
    }

    /// Whether `UnrefUnit` released the unit's pin. A failure leaves the unit
    /// loaded, which the teardown's absence wait then reports.
    #[must_use = "an unreleased pin keeps the unit loaded through teardown"]
    pub const fn unpinned(&self) -> &Result<(), SystemdTransientUnitTransportError> {
        &self.unpinned
    }

    pub(crate) const fn with_timeout_proof(
        mut self,
        proof: Option<pos_reference::sandbox_provider_protocol::RuntimeTimeoutProof>,
    ) -> Self {
        self.runtime_timeout = proof;
        self
    }

    pub(crate) const fn timeout_proof(
        &self,
    ) -> Option<pos_reference::sandbox_provider_protocol::RuntimeTimeoutProof> {
        self.runtime_timeout
    }
}

/// The resource evidence of one attempt that reached its unit start.
///
/// It is boxed: it travels inside every execution result.
#[derive(Debug)]
pub struct ResourceEvidence(Box<Phases>);

#[derive(Debug)]
struct Phases {
    resources: Option<ReleaseResources>,
    release: ReleaseOutcome,
    unit: Option<BoundUnit>,
    terminal: Option<TerminalResources>,
    terminal_deadlines: Option<crate::AttemptCleanupDeadlines>,
}

/// The unit whose cgroup was bound: its `InvocationID` and the cgroup
/// directory's `st_dev` and inode (TME1 `unit`, ADR-069 R9 §4.6.3).
pub type BoundUnit = ([u8; 16], (u64, u64));

impl ResourceEvidence {
    pub(crate) fn new(resources: Option<ReleaseResources>, release: ReleaseOutcome) -> Self {
        Self(Box::new(Phases {
            resources,
            release,
            unit: None,
            terminal: None,
            terminal_deadlines: None,
        }))
    }

    pub(crate) fn record_terminal_deadlines(&mut self, deadlines: crate::AttemptCleanupDeadlines) {
        self.0.terminal_deadlines = Some(deadlines);
    }

    pub(crate) const fn terminal_deadlines(&self) -> Option<crate::AttemptCleanupDeadlines> {
        self.0.terminal_deadlines
    }

    /// The unit whose cgroup the execution bound; `None` when none was
    /// bound.
    #[must_use]
    pub const fn unit(&self) -> Option<BoundUnit> {
        self.0.unit
    }

    /// The pre-release evidence; `None` when the execution failed before it
    /// was read.
    #[must_use]
    pub const fn resources(&self) -> Option<&ReleaseResources> {
        self.0.resources.as_ref()
    }

    /// What the launcher barrier established.
    #[must_use]
    pub const fn release(&self) -> &ReleaseOutcome {
        &self.0.release
    }

    /// Take the `/work` handle of the release, for the terminal reading
    /// that closes it.
    pub(crate) fn take_work(&mut self) -> Option<File> {
        self.0.release.take_work()
    }

    /// The terminal evidence; `None` when no cgroup was bound, so nothing
    /// was pinned or measured.
    #[must_use]
    pub const fn terminal(&self) -> Option<&TerminalResources> {
        self.0.terminal.as_ref()
    }

    /// Record the bound `unit` and the terminal evidence before teardown.
    /// They are read once: a later record is dropped and never replaces the
    /// first.
    pub(crate) fn conclude(&mut self, unit: Option<BoundUnit>, terminal: TerminalResources) {
        if self.0.terminal.is_none() {
            self.0.unit = unit;
            self.0.terminal = Some(terminal);
        }
    }
}
