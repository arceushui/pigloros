//! Typed terminal-result readback of the exact systemd attempt service object.

use std::collections::HashMap;
use std::num::{NonZeroU32, NonZeroU64};

use futures_util::TryFutureExt as _;
use rustix::process::Signal;
use rustix::time::{clock_gettime, ClockId};
use zbus::{
    fdo::{self, PropertiesProxy},
    names::InterfaceName,
    OwnedVariant,
};

use super::{
    requested_commands, ExecCommandReadback, SystemdTransientUnitTransport, SystemdVerifiedStart,
    TransientServiceUnitName,
};
use crate::terminal_capture::StopPostState;
use crate::TransientUnitRequest;

#[cfg(target_os = "linux")]
mod runtime_timeout;

const SYSTEMD_DESTINATION: &str = "org.freedesktop.systemd1";
const UNIT_INTERFACE: &str = "org.freedesktop.systemd1.Unit";
const SERVICE_INTERFACE: &str = "org.freedesktop.systemd1.Service";
/// The `ActiveState` values in which systemd has finished with a unit run.
const SETTLED_STATES: [&str; 2] = ["inactive", "failed"];

/// `ExecMainCode` when systemd recorded no main exit, and the `waitid`
/// `si_code` values it reports for a recorded one.
const CLD_NONE: i32 = 0;
const CLD_EXITED: i32 = 1;
const CLD_KILLED: i32 = 2;
const CLD_DUMPED: i32 = 3;
/// The highest Linux signal number, including real-time signals.
const MAX_SIGNAL: u8 = 64;
/// The signals systemd v260.2's `is_clean_exit` treats as a clean main exit
/// of a non-oneshot service (`EXIT_CLEAN_DAEMON`), such as this `Type=exec`
/// attempt unit, when no `SuccessExitStatus=` is set.
const DAEMON_CLEAN_SIGNALS: [Signal; 4] = [Signal::HUP, Signal::INT, Signal::PIPE, Signal::TERM];

/// One systemd service `Result` value, total over systemd v260.2's
/// `service_result_table` and in its numeric order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub enum SystemdServiceResult {
    /// `success`.
    Success,
    /// `resources`: systemd's catch-all for an unexpected setup error.
    Resources,
    /// `protocol`.
    Protocol,
    /// `timeout`, including the `RuntimeMaxSec` attempt watchdog.
    Timeout,
    /// `exit-code`.
    ExitCode,
    /// `signal`.
    Signal,
    /// `core-dump`.
    CoreDump,
    /// `watchdog`.
    Watchdog,
    /// `start-limit-hit`.
    StartLimitHit,
    /// `oom-kill`, by the kernel or systemd-oomd.
    OomKill,
    /// `exec-condition`: an `ExecCondition=` command skipped the unit.
    ExecCondition,
}

const SERVICE_RESULTS: [(&str, SystemdServiceResult); 11] = [
    ("success", SystemdServiceResult::Success),
    ("resources", SystemdServiceResult::Resources),
    ("protocol", SystemdServiceResult::Protocol),
    ("timeout", SystemdServiceResult::Timeout),
    ("exit-code", SystemdServiceResult::ExitCode),
    ("signal", SystemdServiceResult::Signal),
    ("core-dump", SystemdServiceResult::CoreDump),
    ("watchdog", SystemdServiceResult::Watchdog),
    ("start-limit-hit", SystemdServiceResult::StartLimitHit),
    ("oom-kill", SystemdServiceResult::OomKill),
    ("exec-condition", SystemdServiceResult::ExecCondition),
];

impl SystemdServiceResult {
    fn parse(value: &str) -> Option<Self> {
        SERVICE_RESULTS
            .iter()
            .find(|(name, _)| *name == value)
            .map(|&(_, result)| result)
    }

    /// Return the exact systemd `Result` string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        SERVICE_RESULTS[self as usize].0
    }
}

/// How the unit's main process ended, from `ExecMainCode` and `ExecMainStatus`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemdMainExit {
    /// Code and status zero: systemd recorded no main exit.
    NotRecorded,
    /// `CLD_EXITED` with its exit status.
    Exited { status: u8 },
    /// `CLD_KILLED` with the terminating signal number.
    Killed { signal: u8 },
    /// `CLD_DUMPED` with the terminating signal number.
    Dumped { signal: u8 },
}

impl SystemdMainExit {
    fn decode(code: i32, status: i32) -> Result<Self, SystemdUnitResultError> {
        let decoded = match code {
            CLD_NONE => (status == 0).then_some(Self::NotRecorded),
            CLD_EXITED => u8::try_from(status)
                .ok()
                .map(|status| Self::Exited { status }),
            CLD_KILLED => signal_number(status).map(|signal| Self::Killed { signal }),
            CLD_DUMPED => signal_number(status).map(|signal| Self::Dumped { signal }),
            _ => return Err(SystemdUnitResultError::UnknownExecMainCode(code)),
        };
        decoded.ok_or(SystemdUnitResultError::InvalidExecMainStatus { code, status })
    }
}

fn signal_number(status: i32) -> Option<u8> {
    u8::try_from(status)
        .ok()
        .filter(|signal| (1..=MAX_SIGNAL).contains(signal))
}

/// The classification of one consistent service result.
///
/// Every systemd `Result` has a variant. The ones that describe the main
/// exit themselves (`success`, `exit-code`, `signal`, `core-dump`) must agree
/// with it, using systemd's own clean-exit rule. All others carry the main
/// exit systemd recorded, if any.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemdUnitOutcome {
    /// `success` with main exit status zero.
    Success,
    /// `success` after `SIGHUP`, `SIGINT`, `SIGPIPE` or `SIGTERM`, which
    /// systemd counts as a clean exit for a non-oneshot service.
    ///
    /// The unit's `KillSignal` is `SIGKILL`, so a stop the daemon requests, such
    /// as a cancel or a shutdown, kills the main process and reads back as a
    /// `signal` result, not as this outcome, and so does the daemon's own
    /// deadline kill. Callers still apply their own cancel precedence first.
    CleanSignal { signal: u8 },
    /// `exit-code` with a nonzero main exit status.
    ExitCode { status: u8 },
    /// `signal` or `core-dump` with a signal other than `SIGXFSZ`.
    Signal { signal: u8, core_dumped: bool },
    /// `signal` or `core-dump` naming `SIGXFSZ`.
    ///
    /// This is only a hint that the file-size ceiling was reached: a payload
    /// can raise `SIGXFSZ` itself. Classifying it as the ceiling needs kernel
    /// or `/work` evidence.
    FileSizeLimit { core_dumped: bool },
    /// `timeout`.
    Timeout { main: SystemdMainExit },
    /// `oom-kill`.
    OomKill { main: SystemdMainExit },
    /// `resources`.
    Resources { main: SystemdMainExit },
    /// `protocol`.
    Protocol { main: SystemdMainExit },
    /// `watchdog`.
    Watchdog { main: SystemdMainExit },
    /// `start-limit-hit`.
    StartLimitHit { main: SystemdMainExit },
    /// `exec-condition`.
    ExecCondition { main: SystemdMainExit },
}

impl SystemdUnitOutcome {
    fn combine(result: SystemdServiceResult, main: SystemdMainExit) -> Option<Self> {
        match (result, main) {
            (SystemdServiceResult::Success, SystemdMainExit::Exited { status: 0 }) => {
                Some(Self::Success)
            }
            (SystemdServiceResult::Success, SystemdMainExit::Killed { signal })
                if is_daemon_clean_signal(signal) =>
            {
                Some(Self::CleanSignal { signal })
            }
            (SystemdServiceResult::ExitCode, SystemdMainExit::Exited { status }) if status != 0 => {
                Some(Self::ExitCode { status })
            }
            (SystemdServiceResult::Signal, SystemdMainExit::Killed { signal }) => {
                Some(Self::signaled(signal, false))
            }
            (SystemdServiceResult::CoreDump, SystemdMainExit::Dumped { signal }) => {
                Some(Self::signaled(signal, true))
            }
            (SystemdServiceResult::Timeout, main) => Some(Self::Timeout { main }),
            (SystemdServiceResult::OomKill, main) => Some(Self::OomKill { main }),
            (SystemdServiceResult::Resources, main) => Some(Self::Resources { main }),
            (SystemdServiceResult::Protocol, main) => Some(Self::Protocol { main }),
            (SystemdServiceResult::Watchdog, main) => Some(Self::Watchdog { main }),
            (SystemdServiceResult::StartLimitHit, main) => Some(Self::StartLimitHit { main }),
            (SystemdServiceResult::ExecCondition, main) => Some(Self::ExecCondition { main }),
            _ => None,
        }
    }

    fn signaled(signal: u8, core_dumped: bool) -> Self {
        if i32::from(signal) == Signal::XFSZ.as_raw() {
            Self::FileSizeLimit { core_dumped }
        } else {
            Self::Signal {
                signal,
                core_dumped,
            }
        }
    }
}

fn is_daemon_clean_signal(signal: u8) -> bool {
    DAEMON_CLEAN_SIGNALS
        .iter()
        .any(|clean| clean.as_raw() == i32::from(signal))
}

/// Failure to obtain one closed, consistent service result.
#[derive(Debug, thiserror::Error)]
pub enum SystemdUnitResultError {
    /// The typed properties proxy could not be constructed.
    #[error("failed to construct the systemd unit properties proxy")]
    Proxy(#[source] zbus::Error),
    /// One property snapshot could not be read, or one property in it was
    /// missing or had the wrong type.
    #[error("failed to read systemd unit property {property}")]
    PropertyRead {
        property: &'static str,
        #[source]
        source: Box<zbus::Error>,
    },
    /// The unit had not settled, so its result could still change.
    ///
    /// The first snapshot's `InvocationID` is validated before this check.
    /// The attempt's invocation is checked once both snapshots agree.
    #[error("systemd unit is {active_state:?}, expected inactive or failed")]
    NotSettled { active_state: String },
    /// The unit's active state, substate or invocation changed while the result was read.
    #[error("systemd unit state changed while its result was read")]
    StateChanged,
    /// The unit's `InvocationID` is not exactly 16 bytes, or is all zero.
    ///
    /// This takes precedence over `NotSettled`, `StateChanged` and
    /// `InvocationMismatch`.
    #[error("systemd returned a malformed InvocationID")]
    InvocationIdMalformed,
    /// The unit is running a different invocation than the attempt started.
    #[error("systemd unit InvocationID differs from the attempt's invocation")]
    InvocationMismatch,
    /// The stop-post state reported no control process.
    #[error("systemd stop-post has no control process")]
    MissingStopPostControlPid,
    /// The observed command or the stop timeout differs from the terminal-hold profile.
    #[error("systemd's stop-post command or timeout differs from the terminal-hold profile")]
    StopPostConfigurationMismatch,
    /// The clock could not supply a monotonic timestamp for the observation.
    #[error("the manager observation time could not be represented")]
    TimeoutClock(#[source] std::io::Error),
    /// systemd reported a `Result` outside its `service_result_table`.
    #[error("systemd returned unknown service Result {0:?}")]
    UnknownResult(String),
    /// systemd reported an `ExecMainCode` that is neither zero nor a terminal `si_code`.
    #[error("systemd returned unknown ExecMainCode {0}")]
    UnknownExecMainCode(i32),
    /// The `ExecMainStatus` is out of range for its `ExecMainCode`.
    #[error("ExecMainStatus {status} is invalid for ExecMainCode {code}")]
    InvalidExecMainStatus { code: i32, status: i32 },
    /// The service `Result` contradicts the recorded main exit.
    #[error("service Result {result:?} contradicts main exit {main:?}")]
    Inconsistent {
        result: SystemdServiceResult,
        main: SystemdMainExit,
    },
}

/// The settled `ActiveState` and `InvocationID` around one result snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
struct UnitState {
    active_state: String,
    sub_state: String,
    invocation_id: [u8; 16],
    /// `ActiveExitTimestampMonotonic` in nanoseconds; not part of the run's identity.
    exited_ns: u64,
}

impl UnitState {
    /// Whether `after` is the same run in the same unit state.
    fn same_run(&self, after: &Self) -> bool {
        self.active_state == after.active_state
            && self.sub_state == after.sub_state
            && self.invocation_id == after.invocation_id
    }

    /// Whether the unit is held in `ExecStopPost`, after its main process exited.
    fn held(&self) -> bool {
        self.active_state == "deactivating" && self.sub_state == "stop-post"
    }

    /// Whether the state is settled or the unit is held in its stop-post helper.
    fn settled(&self) -> bool {
        self.held() || SETTLED_STATES.contains(&self.active_state.as_str())
    }

    /// Require a settled state, or the terminal hold that follows the main exit, before
    /// querying the service result: the manager has recorded the result by then.
    fn require_settled(self) -> Result<Self, SystemdUnitResultError> {
        if !self.settled() {
            return Err(SystemdUnitResultError::NotSettled {
                active_state: self.active_state,
            });
        }
        Ok(self)
    }

    /// Require both snapshots to describe the same state and invocation.
    ///
    /// `InvocationMismatch` is reported only when both snapshots carry the
    /// same ID. An ID that changes between them is `StateChanged`.
    fn confirm(
        self,
        after: &Self,
        invocation_id: [u8; 16],
    ) -> Result<Self, SystemdUnitResultError> {
        if !self.same_run(after) {
            return Err(SystemdUnitResultError::StateChanged);
        }
        if self.invocation_id != invocation_id {
            return Err(SystemdUnitResultError::InvocationMismatch);
        }
        Ok(self)
    }
}

/// One exactly 16-byte, nonzero systemd `InvocationID`.
fn invocation_id(raw: &[u8]) -> Result<[u8; 16], SystemdUnitResultError> {
    <[u8; 16]>::try_from(raw)
        .ok()
        .filter(|id| *id != [0; 16])
        .ok_or(SystemdUnitResultError::InvocationIdMalformed)
}

/// The manager's observation of a unit held in its stop-post helper.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StopPostObservation {
    /// The stop-post control process in the host namespace.
    pub control_pid: NonZeroU32,
    /// `ActiveExitTimestampMonotonic` in nanoseconds.
    pub active_exit_ns: NonZeroU64,
    /// Monotonic nanoseconds after the last read of the observation.
    pub checked_at_ns: NonZeroU64,
}

/// The terminal result read from the exact verified attempt unit object.
///
/// This classifies systemd's record only; kernel limit-event evidence and
/// outcome precedence are decided by the caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemdUnitResultObservation {
    unit_name: TransientServiceUnitName,
    unit_path: String,
    state: UnitState,
    result: SystemdServiceResult,
    main: SystemdMainExit,
    outcome: SystemdUnitOutcome,
    stop_post: Option<StopPostObservation>,
}

impl SystemdUnitResultObservation {
    fn decode(
        started: &SystemdVerifiedStart,
        state: UnitState,
        result: &str,
        code: i32,
        status: i32,
    ) -> Result<Self, SystemdUnitResultError> {
        let (result, main) = service_facts(result, code, status)?;
        SystemdUnitOutcome::combine(result, main)
            .map(|outcome| Self {
                unit_name: started.unit_name.clone(),
                unit_path: started.unit_path.as_str().to_owned(),
                state,
                result,
                main,
                outcome,
                stop_post: None,
            })
            .ok_or(SystemdUnitResultError::Inconsistent { result, main })
    }

    /// This observation as read while held in `ExecStopPost` with `stop_post`.
    #[cfg(test)]
    pub(crate) const fn held_for_test(mut self, stop_post: StopPostObservation) -> Self {
        self.stop_post = Some(stop_post);
        self
    }

    /// A settled `failed` unit of `started` with invocation `[0x11; 16]`
    /// that reported `result`, `code` and `status`, for the terminal
    /// records' tests.
    #[cfg(test)]
    pub(crate) fn for_test(
        started: &SystemdVerifiedStart,
        result: &str,
        code: i32,
        status: i32,
    ) -> Result<Self, SystemdUnitResultError> {
        let state = UnitState {
            active_state: "failed".to_owned(),
            sub_state: "failed".to_owned(),
            invocation_id: [0x11; 16],
            exited_ns: 0,
        };
        Self::decode(started, state, result, code, status)
    }

    /// Return the exact transient service-unit name.
    #[must_use]
    pub const fn unit_name(&self) -> &TransientServiceUnitName {
        &self.unit_name
    }

    /// Return the exact unit object path the properties were read from.
    #[must_use]
    pub fn unit_path(&self) -> &str {
        &self.unit_path
    }

    /// Return the observed `ActiveState`: `inactive` or `failed`.
    #[must_use]
    pub fn active_state(&self) -> &str {
        &self.state.active_state
    }

    /// Return the attempt's `InvocationID`, unchanged across the snapshot.
    #[must_use]
    pub const fn invocation_id(&self) -> [u8; 16] {
        self.state.invocation_id
    }

    /// Return the systemd `Result` value.
    #[must_use]
    pub const fn result(&self) -> SystemdServiceResult {
        self.result
    }

    /// Return the decoded `ExecMainCode` and `ExecMainStatus`.
    #[must_use]
    pub const fn main_exit(&self) -> SystemdMainExit {
        self.main
    }

    /// The stop-post observation of a unit read while held in its terminal hold.
    #[must_use]
    pub const fn stop_post(&self) -> Option<StopPostObservation> {
        self.stop_post
    }

    /// Return the consistent classification of the result.
    #[must_use]
    pub const fn outcome(&self) -> SystemdUnitOutcome {
        self.outcome
    }
}

/// The manager's report of the control process and main exit during stop-post.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SystemdStopPostObservation {
    /// The control process in the manager's PID namespace.
    pub control_pid: NonZeroU32,
    /// The service result before the control process was retired.
    pub result: SystemdServiceResult,
    /// The recorded exit of the main process.
    pub main_exit: SystemdMainExit,
    /// The active-exit time, present for a timeout reported during stop-post.
    pub active_exit: Option<std::num::NonZeroU64>,
}

type PropertySnapshot = HashMap<String, OwnedVariant>;

impl SystemdTransientUnitTransport {
    /// Read the settled result of the started unit as one snapshot.
    ///
    /// One `GetAll` of the `Service` interface returns `Result`,
    /// `ExecMainCode` and `ExecMainStatus` together. The unit's state is read
    /// before and after it, with one `Get` each for `ActiveState`, `SubState`,
    /// `InvocationID` and `ActiveExitTimestampMonotonic`, not as one atomic
    /// read. Both reads must report the same settled unit state (`ActiveState`
    /// and `SubState`) and `InvocationID`, and that `InvocationID` must equal
    /// `invocation_id`, the attempt's invocation captured at start. A reused
    /// unit path therefore cannot substitute a later run, or a unit that never
    /// ran. Every read targets the exact object path verified at start, never
    /// a name lookup, and nothing is cached. The first unit state must be
    /// settled (inactive, failed, or held in stop-post) before the `Service`
    /// read is attempted.
    ///
    /// Like the rest of this transport, the proxy addresses the well-known
    /// name `org.freedesktop.systemd1`. It assumes the transport's bus
    /// connection only lets the real manager own that name; this method does
    /// not pin the owner's unique name.
    ///
    /// # Errors
    /// Rejects a proxy or snapshot failure, a missing or wrongly typed
    /// property, an unsettled or changing unit, a malformed or different
    /// `InvocationID`, an unknown `Result` or `ExecMainCode`, an out-of-range
    /// status, or a `Result` that contradicts the main exit.
    ///
    /// A malformed `InvocationID` is detected while each snapshot is read, so
    /// it wins over `NotSettled`: an unsettled unit with a zero ID reports
    /// `InvocationIdMalformed`, and `NotSettled` does not imply a valid ID.
    /// `InvocationMismatch` needs the same ID in both snapshots; an ID that
    /// changes between them is `StateChanged`.
    pub async fn read_unit_result(
        &self,
        started: &SystemdVerifiedStart,
        invocation_id: [u8; 16],
    ) -> Result<SystemdUnitResultObservation, SystemdUnitResultError> {
        read_with_proxy(
            self.attempt_properties(started).await,
            started,
            invocation_id,
        )
        .await
    }

    /// The same service snapshot must match the terminal-hold command and stop timeout.
    /// The manager's PID is a lookup key for the separate process and cgroup checks.
    ///
    /// # Errors
    /// Rejects unreadable or changing state, a different invocation, invalid service facts,
    /// or a changed stop-post configuration.
    pub(crate) async fn read_stop_post_state(
        &self,
        started: &SystemdVerifiedStart,
        invocation_id: [u8; 16],
    ) -> Result<StopPostState, SystemdUnitResultError> {
        self.attempt_properties(started)
            .map_err(SystemdUnitResultError::Proxy)
            .and_then(|properties| async move {
                read_stop_post_state_with_proxy(&properties, invocation_id).await
            })
            .await
    }

    async fn attempt_properties(
        &self,
        started: &SystemdVerifiedStart,
    ) -> zbus::Result<PropertiesProxy<'_>> {
        PropertiesProxy::builder(&self.connection)
            .destination(SYSTEMD_DESTINATION)
            .path(started.unit_path.clone())
            .build()
            .await
    }
}

async fn read_stop_post_state_with_proxy(
    properties: &PropertiesProxy<'_>,
    invocation: [u8; 16],
) -> Result<StopPostState, SystemdUnitResultError> {
    let before = read_unit_state(properties).await?;
    if before.invocation_id != invocation {
        return Err(SystemdUnitResultError::InvocationMismatch);
    }
    if SETTLED_STATES.contains(&before.active_state.as_str()) {
        return read_ended_stop_post_state(properties, before).await;
    }
    if !before.held() {
        return Ok(StopPostState::Pending);
    }
    let service = snapshot(properties, SERVICE_INTERFACE).await;
    let after = unit_snapshot(properties)
        .await
        .and_then(split_unit_snapshot);
    let (service, (after_state, after)) =
        service.and_then(|service| after.map(|after| (service, after)))?;
    if before.same_run(&after_state) {
        match stop_post_observation(service, after) {
            Ok(observation) => Ok(StopPostState::Observed(observation)),
            Err(SystemdUnitResultError::MissingStopPostControlPid) => Ok(StopPostState::Pending),
            Err(error) => Err(error),
        }
    } else {
        Err(SystemdUnitResultError::StateChanged)
    }
}

async fn read_ended_stop_post_state(
    properties: &PropertiesProxy<'_>,
    before: UnitState,
) -> Result<StopPostState, SystemdUnitResultError> {
    read_unit_state(properties).await.and_then(|after| {
        if before.same_run(&after) {
            Ok(StopPostState::Ended)
        } else {
            Err(SystemdUnitResultError::StateChanged)
        }
    })
}

fn stop_post_observation(
    mut service: PropertySnapshot,
    unit: PropertySnapshot,
) -> Result<SystemdStopPostObservation, SystemdUnitResultError> {
    let control_pid = NonZeroU32::new(take(&mut service, "ControlPID")?)
        .ok_or(SystemdUnitResultError::MissingStopPostControlPid)?;
    let (result, code, status) = service_fields(&mut service)?;
    let (result, main_exit) = service_facts(&result, code, status)?;
    verify_stop_post_configuration(&mut service)?;
    Ok(SystemdStopPostObservation {
        control_pid,
        result,
        main_exit,
        active_exit: stop_post_active_exit(result, unit)?,
    })
}

fn verify_stop_post_configuration(
    service: &mut PropertySnapshot,
) -> Result<(), SystemdUnitResultError> {
    let commands: Vec<ExecCommandReadback> = take(service, "ExecStopPost")?;
    let timeout: u64 = take(service, "TimeoutStopUSec")?;
    if requested_commands(commands) != [TransientUnitRequest::terminal_hold_command()]
        || timeout != pos_reference::sandbox_provider_protocol::TERMINAL_STOP_TIMEOUT_USEC
    {
        return Err(SystemdUnitResultError::StopPostConfigurationMismatch);
    }
    Ok(())
}

fn stop_post_active_exit(
    result: SystemdServiceResult,
    mut unit: PropertySnapshot,
) -> Result<Option<std::num::NonZeroU64>, SystemdUnitResultError> {
    if result != SystemdServiceResult::Timeout {
        return Ok(None);
    }
    let micros: u64 = take(&mut unit, "ActiveExitTimestampMonotonic")?;
    micros
        .checked_mul(1_000)
        .and_then(std::num::NonZeroU64::new)
        .map(Some)
        .ok_or_else(|| SystemdUnitResultError::TimeoutClock(std::io::ErrorKind::InvalidData.into()))
}

async fn read_with_proxy(
    properties: zbus::Result<PropertiesProxy<'_>>,
    started: &SystemdVerifiedStart,
    invocation_id: [u8; 16],
) -> Result<SystemdUnitResultObservation, SystemdUnitResultError> {
    let properties = properties.map_err(SystemdUnitResultError::Proxy)?;
    let before = read_unit_state(&properties)
        .await
        .and_then(UnitState::require_settled)?;
    let service = snapshot(&properties, SERVICE_INTERFACE).await?;
    let after = read_unit_state(&properties).await?;
    let state = before.confirm(&after, invocation_id)?;
    let checked_ns = monotonic_ns();
    decode_service_snapshot(service, started, state, checked_ns)
}

/// `CLOCK_MONOTONIC` in nanoseconds.
pub(super) fn monotonic_ns() -> u64 {
    let now = clock_gettime(ClockId::Monotonic);
    u64::try_from(now.tv_sec)
        .unwrap_or(0)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::try_from(now.tv_nsec).unwrap_or(0))
}

fn decode_service_snapshot(
    mut service: PropertySnapshot,
    started: &SystemdVerifiedStart,
    state: UnitState,
    checked_ns: u64,
) -> Result<SystemdUnitResultObservation, SystemdUnitResultError> {
    let (result, code, status) = service_fields(&mut service)?;
    let control_pid = service
        .remove("ControlPID")
        .and_then(|value| u32::try_from(value).ok());
    let stop_post = control_pid
        .and_then(NonZeroU32::new)
        .zip(NonZeroU64::new(state.exited_ns))
        .zip(NonZeroU64::new(checked_ns))
        .filter(|_| state.held())
        .map(
            |((control_pid, active_exit_ns), checked_at_ns)| StopPostObservation {
                control_pid,
                active_exit_ns,
                checked_at_ns,
            },
        );
    SystemdUnitResultObservation::decode(started, state, &result, code, status).map(|observation| {
        SystemdUnitResultObservation {
            stop_post,
            ..observation
        }
    })
}

fn service_fields(
    service: &mut PropertySnapshot,
) -> Result<(String, i32, i32), SystemdUnitResultError> {
    Ok((
        take(service, "Result")?,
        take(service, "ExecMainCode")?,
        take(service, "ExecMainStatus")?,
    ))
}

fn service_facts(
    result: &str,
    code: i32,
    status: i32,
) -> Result<(SystemdServiceResult, SystemdMainExit), SystemdUnitResultError> {
    let result = SystemdServiceResult::parse(result)
        .ok_or_else(|| SystemdUnitResultError::UnknownResult(result.to_owned()))?;
    SystemdMainExit::decode(code, status).map(|main| (result, main))
}

async fn read_unit_state(
    properties: &PropertiesProxy<'_>,
) -> Result<UnitState, SystemdUnitResultError> {
    unit_state_of(unit_snapshot(properties).await?)
}

/// The `Unit` properties the state checks use: every one of them and no
/// other.
const UNIT_STATE_PROPERTIES: [&str; 4] = [
    "ActiveState",
    "SubState",
    "InvocationID",
    "ActiveExitTimestampMonotonic",
];

/// The unit's state properties, each read with its own `Get`, all four
/// sent together, in this order, on the one connection. A `GetAll` of the
/// `Unit` interface would make systemd build every unit property, which under
/// load cost the settled-result read most of its time.
///
/// The four reads are not one atomic snapshot. The checks do not need one:
/// they compare `ActiveState`, `SubState` and `InvocationID` read before and
/// after the `Service` snapshot, and every read of the second set happens
/// after every read of the first. Within one run, the settled and held states
/// only move forward and never repeat. Across runs they can repeat, but a new
/// run has a new `InvocationID`, and each set reads `InvocationID` after
/// `ActiveState` and `SubState`: equal `InvocationID`s in both sets put every
/// state read in between into the same run. So when both sets agree, the
/// three values held throughout, and a read torn by a transition is
/// unsettled or differs from the other set. `ActiveExitTimestampMonotonic` is not
/// compared: it is sent after `ActiveState`, and systemd answers one
/// connection's calls in order, so it is read no earlier than that state.
///
/// A property the object does not serve is absent from the snapshot, as from
/// a `GetAll`. A missing object or interface is a failed read of the `Unit`
/// interface, and any other failure a failed read of that property; the
/// first failure in property order is reported.
async fn unit_snapshot(
    properties: &PropertiesProxy<'_>,
) -> Result<PropertySnapshot, SystemdUnitResultError> {
    let read = |property: &'static str| async move {
        let interface = InterfaceName::from_static_str_unchecked(UNIT_INTERFACE);
        match properties.get(interface, property).await {
            Ok(value) => Ok(Some((property.to_owned(), value))),
            Err(fdo::Error::UnknownProperty(_)) => Ok(None),
            Err(error @ (fdo::Error::UnknownObject(_) | fdo::Error::UnknownInterface(_))) => {
                Err(property_error(UNIT_INTERFACE)(error.into()))
            }
            Err(error) => Err(property_error(property)(error.into())),
        }
    };
    let [active, sub, invocation, exited] = UNIT_STATE_PROPERTIES;
    // Biased, so the calls are sent in property order; boxed, because four
    // reads in flight would otherwise grow every future that awaits a unit
    // state.
    let reads: [_; 4] = Box::pin(async {
        tokio::join!(biased; read(active), read(sub), read(invocation), read(exited))
    })
    .await
    .into();
    reads.into_iter().filter_map(Result::transpose).collect()
}

/// The state of one unit snapshot.
fn unit_state_of(unit: PropertySnapshot) -> Result<UnitState, SystemdUnitResultError> {
    split_unit_snapshot(unit).map(|(state, _)| state)
}

fn split_unit_snapshot(
    mut unit: PropertySnapshot,
) -> Result<(UnitState, PropertySnapshot), SystemdUnitResultError> {
    let exited_ns = unit
        .get("ActiveExitTimestampMonotonic")
        .cloned()
        .and_then(|value| u64::try_from(value).ok())
        .map_or(0, |microseconds| microseconds.saturating_mul(1_000));
    let active_state = take(&mut unit, "ActiveState")?;
    let raw: Vec<u8> = take(&mut unit, "InvocationID")?;
    let invocation_id = invocation_id(&raw)?;
    let state = UnitState {
        active_state,
        sub_state: take(&mut unit, "SubState")?,
        invocation_id,
        exited_ns,
    };
    Ok((state, unit))
}

async fn snapshot(
    properties: &PropertiesProxy<'_>,
    interface: &'static str,
) -> Result<PropertySnapshot, SystemdUnitResultError> {
    properties
        .get_all(InterfaceName::from_static_str_unchecked(interface))
        .await
        .map_err(|error| property_error(interface)(error.into()))
}

fn take<T>(
    snapshot: &mut PropertySnapshot,
    property: &'static str,
) -> Result<T, SystemdUnitResultError>
where
    T: TryFrom<OwnedVariant, Error = zbus::Error>,
{
    snapshot
        .remove(property)
        .ok_or(zbus::Error::MissingField)
        .and_then(T::try_from)
        .map_err(property_error(property))
}

fn property_error(property: &'static str) -> impl FnOnce(zbus::Error) -> SystemdUnitResultError {
    move |source| SystemdUnitResultError::PropertyRead {
        property,
        source: Box::new(source),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::error::Error;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use zbus::{fdo, object_server::Interface, OwnedObjectPath};

    use crate::system_bus::test_support::peer_connections;
    use crate::system_bus::SystemdStartJob;
    use crate::{SystemdManagerReadback, SystemdManagerReadbackOnlyProperty};

    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;
    type Read = Result<SystemdUnitResultObservation, SystemdUnitResultError>;
    /// Builds the outcome of a `Result` that carries the recorded main exit.
    type Recorded = fn(SystemdMainExit) -> SystemdUnitOutcome;

    const UNIT_PATH: &str =
        "/org/freedesktop/systemd1/unit/pigloros_2dattempt_2d40404040404040404040404040404040_2eservice";
    const INVOCATION: [u8; 16] = [0x11; 16];

    #[test]
    fn the_monotonic_clock_advances_with_real_time() {
        let before = monotonic_ns();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let after = monotonic_ns();
        assert!(after - before >= 5_000_000);
    }

    fn failed() -> Vec<(String, Vec<u8>)> {
        vec![("failed".to_owned(), INVOCATION.to_vec())]
    }

    /// Serves `ActiveState` and `InvocationID`; the n-th read of each sees
    /// the n-th state, and the last state repeats. It also serves
    /// `UnitFileState`, a property no state check uses, and counts its reads.
    struct UnitFixture {
        states: Vec<(String, Vec<u8>)>,
        unused_reads: Arc<AtomicUsize>,
        state_reads: AtomicUsize,
        invocation_reads: AtomicUsize,
        sub_state_reads: AtomicUsize,
        sub_states: Vec<&'static str>,
        failing: Option<&'static str>,
        also_failing: Option<&'static str>,
        active_exit: u64,
    }

    impl UnitFixture {
        fn new(states: Vec<(String, Vec<u8>)>) -> Self {
            Self {
                sub_states: vec!["dead"; states.len()],
                states,
                unused_reads: Arc::default(),
                state_reads: AtomicUsize::new(0),
                invocation_reads: AtomicUsize::new(0),
                sub_state_reads: AtomicUsize::new(0),
                failing: None,
                also_failing: None,
                active_exit: 123_456,
            }
        }

        /// The same unit, reporting `exited_us` as its `ActiveExitTimestampMonotonic`.
        fn with_exit(mut self, exited_us: u64) -> Self {
            self.active_exit = exited_us;
            self
        }

        /// The same unit, reporting `sub_state` as its `SubState`.
        fn with_sub_state(mut self, sub_state: &'static str) -> Self {
            self.sub_states.fill(sub_state);
            self
        }

        /// The unit states returned by successive unit snapshots.
        fn with_sub_states(mut self, sub_states: &[&'static str]) -> Self {
            self.sub_states = sub_states.to_vec();
            self
        }

        fn state(&self, reads: &AtomicUsize) -> &(String, Vec<u8>) {
            let read = reads.fetch_add(1, Ordering::SeqCst);
            &self.states[read.min(self.states.len() - 1)]
        }

        fn check(&self, property: &str) -> fdo::Result<()> {
            if self.failing == Some(property) || self.also_failing == Some(property) {
                Err(fdo::Error::Failed(format!("test {property} read failure")))
            } else {
                Ok(())
            }
        }
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
    impl UnitFixture {
        #[zbus(property, name = "ActiveState")]
        fn active_state(&self) -> fdo::Result<String> {
            self.check("ActiveState")
                .map(|()| self.state(&self.state_reads).0.clone())
        }

        #[zbus(property, name = "InvocationID")]
        fn invocation_id(&self) -> fdo::Result<Vec<u8>> {
            self.check("InvocationID")
                .map(|()| self.state(&self.invocation_reads).1.clone())
        }

        #[zbus(property, name = "ActiveExitTimestampMonotonic")]
        fn active_exit_timestamp_monotonic(&self) -> fdo::Result<u64> {
            self.check("ActiveExitTimestampMonotonic")
                .map(|()| self.active_exit)
        }

        #[zbus(property, name = "UnitFileState")]
        fn unit_file_state(&self) -> String {
            self.unused_reads.fetch_add(1, Ordering::SeqCst);
            "transient".to_owned()
        }

        #[zbus(property, name = "SubState")]
        fn sub_state(&self) -> fdo::Result<String> {
            self.check("SubState").map(|()| {
                let read = self.sub_state_reads.fetch_add(1, Ordering::SeqCst);
                self.sub_states[read.min(self.sub_states.len() - 1)].to_owned()
            })
        }
    }

    struct ServiceFixture {
        result: String,
        code: i32,
        status: i32,
        control_pid: u32,
        stop_post: Vec<ExecCommandReadback>,
        stop_timeout: u64,
        failing: Option<&'static str>,
    }

    impl ServiceFixture {
        fn new(result: &str, code: i32, status: i32) -> Self {
            Self {
                result: result.to_owned(),
                code,
                status,
                control_pid: 0,
                stop_post: Vec::new(),
                stop_timeout: 0,
                failing: None,
            }
        }

        /// The same service, reporting `control_pid` as its `ControlPID`.
        fn with_control_pid(mut self, control_pid: u32) -> Self {
            self.control_pid = control_pid;
            self
        }

        fn read<T>(&self, property: &str, value: T) -> fdo::Result<T> {
            if self.failing == Some(property) {
                Err(fdo::Error::Failed(format!("test {property} read failure")))
            } else {
                Ok(value)
            }
        }
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Service")]
    impl ServiceFixture {
        #[zbus(property, name = "ControlPID")]
        fn control_pid(&self) -> fdo::Result<u32> {
            self.read("ControlPID", self.control_pid)
        }

        #[zbus(property, name = "ExecStopPost")]
        fn exec_stop_post(&self) -> fdo::Result<Vec<ExecCommandReadback>> {
            self.read("ExecStopPost", self.stop_post.clone())
        }

        #[zbus(property, name = "TimeoutStopUSec")]
        fn timeout_stop_usec(&self) -> fdo::Result<u64> {
            self.read("TimeoutStopUSec", self.stop_timeout)
        }

        #[zbus(property, name = "Result")]
        fn result(&self) -> fdo::Result<String> {
            self.read("Result", self.result.clone())
        }

        #[zbus(property, name = "ExecMainCode")]
        fn exec_main_code(&self) -> fdo::Result<i32> {
            self.read("ExecMainCode", self.code)
        }

        #[zbus(property, name = "ExecMainStatus")]
        fn exec_main_status(&self) -> fdo::Result<i32> {
            self.read("ExecMainStatus", self.status)
        }
    }

    /// Serves `Result` typed `ay`.
    struct WrongService(String);

    #[zbus::interface(name = "org.freedesktop.systemd1.Service")]
    impl WrongService {
        #[zbus(property, name = "Result")]
        fn result(&self) -> Vec<u8> {
            self.0.clone().into_bytes()
        }
    }

    /// Serves a correct `Result` and a `ExecMainCode` typed `s`.
    struct WrongCodeService(String);

    #[zbus::interface(name = "org.freedesktop.systemd1.Service")]
    impl WrongCodeService {
        #[zbus(property, name = "Result")]
        fn result(&self) -> String {
            self.0.clone()
        }

        #[zbus(property, name = "ExecMainCode")]
        fn exec_main_code(&self) -> String {
            self.0.clone()
        }
    }

    /// Serves `ExecMainStatus` typed `s` next to correct values.
    struct WrongStatusService(ServiceFixture);

    #[zbus::interface(name = "org.freedesktop.systemd1.Service")]
    impl WrongStatusService {
        #[zbus(property, name = "Result")]
        fn result(&self) -> String {
            self.0.result.clone()
        }

        #[zbus(property, name = "ExecMainCode")]
        fn exec_main_code(&self) -> fdo::Result<i32> {
            self.0.read("ExecMainCode", self.0.code)
        }

        #[zbus(property, name = "ExecMainStatus")]
        fn exec_main_status(&self) -> String {
            self.0.result.clone()
        }
    }

    /// Serves `ActiveState` typed `ay`.
    struct WrongStateUnit(Vec<u8>);

    #[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
    impl WrongStateUnit {
        #[zbus(property, name = "ActiveState")]
        fn active_state(&self) -> Vec<u8> {
            self.0.clone()
        }

        #[zbus(property, name = "InvocationID")]
        fn invocation_id(&self) -> Vec<u8> {
            self.0.clone()
        }
    }

    /// Serves `InvocationID` typed `s`.
    struct WrongInvocationUnit(String);

    #[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
    impl WrongInvocationUnit {
        #[zbus(property, name = "ActiveState")]
        fn active_state(&self) -> String {
            self.0.clone()
        }

        #[zbus(property, name = "InvocationID")]
        fn invocation_id(&self) -> String {
            self.0.clone()
        }
    }

    fn started() -> TestResult<SystemdVerifiedStart> {
        Ok(SystemdVerifiedStart {
            unit_name: TransientServiceUnitName::from_attempt_id([0x40; 16])?,
            job: SystemdStartJob(OwnedObjectPath::try_from(
                "/org/freedesktop/systemd1/job/7",
            )?),
            unit_path: OwnedObjectPath::try_from(UNIT_PATH)?,
            requested_readback: Vec::new(),
            manager_readback: SystemdManagerReadback::new(
                SystemdManagerReadbackOnlyProperty::RootImagePolicy,
                "",
            ),
            requested: Vec::new(),
        })
    }

    async fn read_from(unit: impl Interface, service: Option<impl Interface>) -> TestResult<Read> {
        let (_server, client) = peer_connections(|server| {
            service
                .into_iter()
                .fold(server.serve_at(UNIT_PATH, unit), |server, service| {
                    server.serve_at(UNIT_PATH, service)
                })
        })
        .await?;
        let transport = SystemdTransientUnitTransport { connection: client };
        let started = started()?;
        let observed = transport.read_unit_result(&started, INVOCATION).await;
        Ok(observed)
    }

    async fn read(result: &str, code: i32, status: i32) -> TestResult<Read> {
        read_from(
            UnitFixture::new(failed()),
            Some(ServiceFixture::new(result, code, status)),
        )
        .await
    }

    async fn read_stop_post_from(
        unit: UnitFixture,
        service: Option<ServiceFixture>,
    ) -> TestResult<Result<StopPostState, SystemdUnitResultError>> {
        let (_server, client) = peer_connections(|server| {
            service
                .into_iter()
                .fold(server.serve_at(UNIT_PATH, unit), |server, service| {
                    server.serve_at(UNIT_PATH, service)
                })
        })
        .await?;
        let transport = SystemdTransientUnitTransport { connection: client };
        let started = started()?;
        let observed = transport.read_stop_post_state(&started, INVOCATION).await;
        Ok(observed)
    }

    fn stopping() -> UnitFixture {
        UnitFixture::new(vec![("deactivating".to_owned(), INVOCATION.to_vec())])
            .with_sub_state("stop-post")
    }

    fn exited_service() -> ServiceFixture {
        let launcher = "/.pigloros/release-launcher".to_owned();
        ServiceFixture {
            control_pid: 42,
            stop_post: vec![(
                launcher.clone(),
                vec![launcher, "terminal-hold".to_owned()],
                true,
                1,
                2,
                3,
                4,
                42,
                0,
                0,
            )],
            stop_timeout: 60_000_000,
            ..ServiceFixture::new("success", CLD_EXITED, 0)
        }
    }

    #[tokio::test]
    async fn a_stop_post_report_is_bound_to_the_started_invocation() -> TestResult {
        let StopPostState::Observed(observed) =
            read_stop_post_from(stopping(), Some(exited_service())).await??
        else {
            return Err("missing stop-post report".into());
        };
        assert_eq!(observed.control_pid.get(), 42);
        assert_eq!(observed.result, SystemdServiceResult::Success);
        assert_eq!(observed.main_exit, SystemdMainExit::Exited { status: 0 });

        for (active, substate) in [("active", "stop-post"), ("deactivating", "stop-sigterm")] {
            let unit = UnitFixture::new(vec![(active.to_owned(), INVOCATION.to_vec())])
                .with_sub_state(substate);
            assert_eq!(
                read_stop_post_from(unit, None).await??,
                StopPostState::Pending
            );
        }

        let wrong = UnitFixture::new(vec![("deactivating".to_owned(), vec![7; 16])])
            .with_sub_state("stop-post");
        assert!(matches!(
            read_stop_post_from(wrong, None).await?,
            Err(SystemdUnitResultError::InvocationMismatch)
        ));

        let mut changing = stopping().with_sub_states(&["stop-post", "dead"]);
        changing.states.push(changing.states[0].clone());
        assert!(matches!(
            read_stop_post_from(changing, Some(exited_service())).await?,
            Err(SystemdUnitResultError::StateChanged)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn stop_post_rejects_unreadable_state_and_service_fields() -> TestResult {
        let mut malformed = stopping();
        malformed.states[0].1.fill(0);
        assert!(matches!(
            read_stop_post_from(malformed, None).await?,
            Err(SystemdUnitResultError::InvocationIdMalformed)
        ));
        let mut changed = stopping().with_sub_states(&["stop-post", "stop-post"]);
        changed
            .states
            .push(("deactivating".to_owned(), vec![0; 16]));
        assert!(matches!(
            read_stop_post_from(changed, Some(exited_service())).await?,
            Err(SystemdUnitResultError::InvocationIdMalformed)
        ));
        assert!(matches!(
            read_stop_post_from(stopping(), None).await?,
            Err(SystemdUnitResultError::PropertyRead { .. })
        ));
        for property in ["ControlPID", "Result", "ExecStopPost", "TimeoutStopUSec"] {
            let mut service = exited_service();
            service.failing = Some(property);
            assert!(matches!(
                read_stop_post_from(stopping(), Some(service)).await?,
                Err(SystemdUnitResultError::PropertyRead { property: name, .. }) if name == property
            ));
        }
        let mut service = exited_service();
        service.control_pid = 0;
        assert_eq!(
            read_stop_post_from(stopping(), Some(service)).await??,
            StopPostState::Pending
        );
        let mut service = exited_service();
        service.result = "unknown".to_owned();
        assert!(matches!(
            read_stop_post_from(stopping(), Some(service)).await?,
            Err(SystemdUnitResultError::UnknownResult(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn settled_units_are_ended_without_reading_control_pid() -> TestResult {
        for active_state in ["inactive", "failed"] {
            let unit = UnitFixture::new(vec![(active_state.to_owned(), INVOCATION.to_vec())]);
            let mut service = ServiceFixture::new("success", CLD_EXITED, 0);
            service.failing = Some("ControlPID");
            assert_eq!(
                read_stop_post_from(unit, Some(service)).await??,
                StopPostState::Ended
            );
        }

        let changing = UnitFixture::new(vec![
            ("inactive".to_owned(), INVOCATION.to_vec()),
            ("failed".to_owned(), INVOCATION.to_vec()),
        ]);
        assert!(matches!(
            read_stop_post_from(changing, None).await?,
            Err(SystemdUnitResultError::StateChanged)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn stop_post_rejects_a_different_command_or_stop_timeout() -> TestResult {
        let mut wrong_command = exited_service();
        wrong_command.stop_post[0].1.push("extra".to_owned());
        let mut wrong_timeout = exited_service();
        wrong_timeout.stop_timeout -= 1;
        for service in [wrong_command, wrong_timeout] {
            assert!(matches!(
                read_stop_post_from(stopping(), Some(service)).await?,
                Err(SystemdUnitResultError::StopPostConfigurationMismatch)
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_stop_post_timeout_needs_the_pinned_settings_and_a_real_active_exit() -> TestResult {
        let timed_out = || ServiceFixture {
            result: "timeout".to_owned(),
            ..exited_service()
        };
        let StopPostState::Observed(observation) =
            read_stop_post_from(stopping(), Some(timed_out())).await??
        else {
            return Err("missing stop-post report".into());
        };
        assert_eq!(
            observation.active_exit.map(std::num::NonZeroU64::get),
            Some(123_456_000)
        );
        for active_exit in [0, u64::MAX] {
            let unit = UnitFixture {
                active_exit,
                ..stopping()
            };
            assert!(matches!(
                read_stop_post_from(unit, Some(timed_out())).await?,
                Err(SystemdUnitResultError::TimeoutClock(_))
            ));
        }
        Ok(())
    }

    /// A unit that serves no `ActiveExitTimestampMonotonic`.
    struct NoExitUnit(UnitFixture);

    #[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
    impl NoExitUnit {
        #[zbus(property, name = "ActiveState")]
        fn active_state(&self) -> String {
            self.0.state(&self.0.state_reads).0.clone()
        }

        #[zbus(property, name = "InvocationID")]
        fn invocation_id(&self) -> Vec<u8> {
            self.0.state(&self.0.invocation_reads).1.clone()
        }

        #[zbus(property, name = "SubState")]
        fn sub_state(&self) -> String {
            let read = self.0.sub_state_reads.fetch_add(1, Ordering::SeqCst);
            self.0.sub_states[read.min(self.0.sub_states.len() - 1)].to_owned()
        }
    }

    #[tokio::test]
    async fn a_stop_post_timeout_needs_the_active_exit_property() -> TestResult {
        let service = ServiceFixture {
            result: "timeout".to_owned(),
            ..exited_service()
        };
        let (_server, client) = peer_connections(|server| {
            server
                .serve_at(UNIT_PATH, NoExitUnit(stopping()))
                .serve_at(UNIT_PATH, service)
        })
        .await?;
        let transport = SystemdTransientUnitTransport { connection: client };
        let observed = transport
            .read_stop_post_state(&started()?, INVOCATION)
            .await;
        assert!(matches!(
            observed,
            Err(SystemdUnitResultError::PropertyRead {
                property: "ActiveExitTimestampMonotonic",
                ..
            })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn a_stop_post_read_needs_the_service_interface_after_the_unit_state() -> TestResult {
        let (_server, client) =
            peer_connections(|server| server.serve_at(UNIT_PATH, stopping())).await?;
        let transport = SystemdTransientUnitTransport { connection: client };
        assert!(transport
            .read_stop_post_state(&started()?, INVOCATION)
            .await
            .is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    async fn read_running_witness(
        unit: UnitFixture,
    ) -> TestResult<Result<Option<crate::RunningTimeoutWitness>, SystemdUnitResultError>> {
        let (_server, client) = peer_connections(|server| server.serve_at(UNIT_PATH, unit)).await?;
        let transport = SystemdTransientUnitTransport { connection: client };
        let started = started()?;
        let witness = transport
            .read_running_timeout_witness(&started, INVOCATION)
            .await;
        Ok(witness)
    }

    #[cfg(target_os = "linux")]
    fn running() -> UnitFixture {
        UnitFixture::new(vec![("active".to_owned(), INVOCATION.to_vec())]).with_sub_state("running")
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn running_witness_uses_unit_state_without_reading_service_defaults() -> TestResult {
        let proof = read_running_witness(running())
            .await??
            .ok_or("no running proof returned")?;
        assert!(proof.started_at <= proof.checked_at);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_running_witness_must_bracket_one_running_invocation() -> TestResult {
        let foreign = ("active".to_owned(), vec![0x22; 16]);
        let expected = ("active".to_owned(), INVOCATION.to_vec());
        for states in [vec![foreign.clone()], vec![expected.clone(), foreign]] {
            let unit = UnitFixture::new(states).with_sub_state("running");
            assert!(matches!(
                read_running_witness(unit).await?,
                Err(SystemdUnitResultError::InvocationMismatch)
            ));
        }
        let invalid = UnitFixture::new(vec![expected.clone(), ("active".to_owned(), Vec::new())])
            .with_sub_state("running");
        assert!(matches!(
            read_running_witness(invalid).await?,
            Err(SystemdUnitResultError::InvocationIdMalformed)
        ));
        let changed = UnitFixture::new(vec![expected]).with_sub_states(&["running", "stop-post"]);
        assert!(matches!(
            read_running_witness(changed).await?,
            Err(SystemdUnitResultError::StateChanged)
        ));
        for unit in [stopping(), running().with_sub_state("reloading")] {
            assert!(read_running_witness(unit).await??.is_none());
        }
        let broken_unit = UnitFixture {
            failing: Some("ActiveState"),
            ..running()
        };
        assert!(matches!(
            read_running_witness(broken_unit).await?,
            Err(SystemdUnitResultError::PropertyRead {
                property: "ActiveState",
                ..
            })
        ));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    async fn witness_with(
        unit: UnitFixture,
        clock: impl Fn() -> std::io::Result<u64>,
    ) -> TestResult<Result<Option<crate::RunningTimeoutWitness>, SystemdUnitResultError>> {
        let (_server, client) = peer_connections(|server| server.serve_at(UNIT_PATH, unit)).await?;
        let transport = SystemdTransientUnitTransport { connection: client };
        let properties = transport.attempt_properties(&started()?).await;
        let witness = runtime_timeout::running_witness(properties, INVOCATION, clock).await;
        Ok(witness)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_running_witness_records_the_clock_before_and_after_the_readings() -> TestResult {
        let ticks = std::sync::atomic::AtomicU64::new(4);
        let witness = witness_with(running(), || Ok(ticks.fetch_add(5, Ordering::SeqCst)))
            .await??
            .ok_or("no running proof returned")?;
        assert_eq!(witness.started_at.get(), 4);
        assert_eq!(witness.checked_at.get(), 9);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_running_witness_needs_a_usable_clock_and_proxy() -> TestResult {
        let unusable = || Err(std::io::Error::other("no clock"));
        assert!(matches!(
            witness_with(running(), unusable).await?,
            Err(SystemdUnitResultError::TimeoutClock(_))
        ));
        assert!(matches!(
            witness_with(running(), || Ok(0)).await?,
            Err(SystemdUnitResultError::TimeoutClock(_))
        ));
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let second_fails = || match calls.fetch_add(1, Ordering::SeqCst) {
            0 => Ok(1),
            _ => Err(std::io::Error::other("no clock")),
        };
        assert!(matches!(
            witness_with(running(), second_fails).await?,
            Err(SystemdUnitResultError::TimeoutClock(_))
        ));
        let missing = Err(zbus::Error::Failure("no proxy".to_owned()));
        assert!(matches!(
            runtime_timeout::running_witness(missing, INVOCATION, || Ok(1)).await,
            Err(SystemdUnitResultError::Proxy(_))
        ));
        Ok(())
    }

    fn assert_property(read: &Read, expected: &str) {
        assert!(
            matches!(read, Err(SystemdUnitResultError::PropertyRead { property, .. }) if *property == expected),
            "{expected}: {read:?}"
        );
    }

    const fn signaled(signal: u8, core_dumped: bool) -> SystemdUnitOutcome {
        SystemdUnitOutcome::Signal {
            signal,
            core_dumped,
        }
    }

    const fn file_size(core_dumped: bool) -> SystemdUnitOutcome {
        SystemdUnitOutcome::FileSizeLimit { core_dumped }
    }

    const fn main_of(code: i32, status: u8) -> SystemdMainExit {
        match code {
            CLD_NONE => SystemdMainExit::NotRecorded,
            CLD_EXITED => SystemdMainExit::Exited { status },
            CLD_KILLED => SystemdMainExit::Killed { signal: status },
            _ => SystemdMainExit::Dumped { signal: status },
        }
    }

    #[test]
    fn every_service_result_round_trips_in_systemd_table_order() {
        assert_eq!(SERVICE_RESULTS.len(), 11);
        for (index, (name, result)) in SERVICE_RESULTS.into_iter().enumerate() {
            assert_eq!(result as usize, index);
            assert_eq!(result.as_str(), name);
            assert_eq!(SystemdServiceResult::parse(result.as_str()), Some(result));
        }
        let names = SERVICE_RESULTS.map(|(name, _)| name);
        assert_eq!(
            names,
            [
                "success",
                "resources",
                "protocol",
                "timeout",
                "exit-code",
                "signal",
                "core-dump",
                "watchdog",
                "start-limit-hit",
                "oom-kill",
                "exec-condition",
            ]
        );
    }

    #[tokio::test]
    async fn every_consistent_result_and_main_exit_is_classified() -> TestResult {
        let exit_code = |status| SystemdUnitOutcome::ExitCode { status };
        let clean = |signal| SystemdUnitOutcome::CleanSignal { signal };
        let mut cases = vec![
            ("success", CLD_EXITED, 0, SystemdUnitOutcome::Success),
            ("success", CLD_KILLED, 1, clean(1)),
            ("success", CLD_KILLED, 2, clean(2)),
            ("success", CLD_KILLED, 13, clean(13)),
            ("success", CLD_KILLED, 15, clean(15)),
            ("exit-code", CLD_EXITED, 1, exit_code(1)),
            ("exit-code", CLD_EXITED, 255, exit_code(255)),
            ("signal", CLD_KILLED, 1, signaled(1, false)),
            ("signal", CLD_KILLED, 9, signaled(9, false)),
            ("signal", CLD_KILLED, 24, signaled(24, false)),
            ("signal", CLD_KILLED, 25, file_size(false)),
            ("signal", CLD_KILLED, 26, signaled(26, false)),
            ("signal", CLD_KILLED, 64, signaled(64, false)),
            ("core-dump", CLD_DUMPED, 6, signaled(6, true)),
            ("core-dump", CLD_DUMPED, 25, file_size(true)),
        ];
        let recorded: [(&str, Recorded); 7] = [
            ("timeout", |main| SystemdUnitOutcome::Timeout { main }),
            ("oom-kill", |main| SystemdUnitOutcome::OomKill { main }),
            ("resources", |main| SystemdUnitOutcome::Resources { main }),
            ("protocol", |main| SystemdUnitOutcome::Protocol { main }),
            ("watchdog", |main| SystemdUnitOutcome::Watchdog { main }),
            ("start-limit-hit", |main| {
                SystemdUnitOutcome::StartLimitHit { main }
            }),
            ("exec-condition", |main| SystemdUnitOutcome::ExecCondition {
                main,
            }),
        ];
        for (result, outcome) in recorded {
            for (code, status) in [
                (CLD_NONE, 0),
                (CLD_EXITED, 0),
                (CLD_EXITED, 3),
                (CLD_KILLED, 9),
                (CLD_DUMPED, 6),
            ] {
                cases.push((
                    result,
                    code,
                    i32::from(status),
                    outcome(main_of(code, status)),
                ));
            }
        }
        for (result, code, status, outcome) in cases {
            let observed = read(result, code, status).await??;
            assert_eq!(observed.outcome(), outcome, "{result} {code} {status}");
            assert_eq!(observed.result().as_str(), result);
            assert_eq!(observed.main_exit(), main_of(code, u8::try_from(status)?));
            assert_eq!(
                observed.unit_name(),
                &TransientServiceUnitName::from_attempt_id([0x40; 16])?
            );
            assert_eq!(observed.unit_path(), UNIT_PATH);
            assert_eq!(observed.active_state(), "failed");
            assert_eq!(observed.invocation_id(), INVOCATION);
        }
        Ok(())
    }

    #[tokio::test]
    async fn every_contradictory_result_and_main_exit_is_refused() -> TestResult {
        let cases = [
            ("success", CLD_NONE, 0),
            ("success", CLD_EXITED, 1),
            ("success", CLD_KILLED, 3),
            ("success", CLD_KILLED, 9),
            ("success", CLD_KILLED, 14),
            ("success", CLD_KILLED, 16),
            ("success", CLD_KILLED, 25),
            ("success", CLD_DUMPED, 15),
            ("success", CLD_DUMPED, 6),
            ("exit-code", CLD_NONE, 0),
            ("exit-code", CLD_EXITED, 0),
            ("exit-code", CLD_KILLED, 9),
            ("exit-code", CLD_DUMPED, 6),
            ("signal", CLD_NONE, 0),
            ("signal", CLD_EXITED, 0),
            ("signal", CLD_EXITED, 25),
            ("signal", CLD_DUMPED, 6),
            ("core-dump", CLD_NONE, 0),
            ("core-dump", CLD_EXITED, 0),
            ("core-dump", CLD_KILLED, 9),
        ];
        for (result, code, status) in cases {
            let observed = read(result, code, status).await?;
            assert!(
                matches!(
                    observed,
                    Err(SystemdUnitResultError::Inconsistent { result: parsed, .. })
                        if parsed.as_str() == result
                ),
                "{result} {code} {status}: {observed:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn unknown_results_codes_and_statuses_are_typed_errors() -> TestResult {
        for result in [
            "",
            "Success",
            "skip-condition",
            "oom",
            "exec_condition",
            "success ",
        ] {
            assert!(matches!(
                read(result, CLD_EXITED, 0).await?,
                Err(SystemdUnitResultError::UnknownResult(value)) if value == result
            ));
        }
        for code in [4, 5, 6, -1, i32::MAX] {
            assert!(matches!(
                read("success", code, 0).await?,
                Err(SystemdUnitResultError::UnknownExecMainCode(value)) if value == code
            ));
        }
        for (code, status) in [
            (CLD_NONE, 1),
            (CLD_NONE, -1),
            (CLD_EXITED, -1),
            (CLD_EXITED, 256),
            (CLD_KILLED, 0),
            (CLD_KILLED, 65),
            (CLD_KILLED, -9),
            (CLD_DUMPED, 0),
            (CLD_DUMPED, 65),
        ] {
            assert!(matches!(
                read("timeout", code, status).await?,
                Err(SystemdUnitResultError::InvalidExecMainStatus { code: c, status: s })
                    if c == code && s == status
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_unsettled_unit_is_refused() -> TestResult {
        for state in [
            "active",
            "activating",
            "deactivating",
            "reloading",
            "maintenance",
            "",
        ] {
            let unit = UnitFixture::new(vec![(state.to_owned(), INVOCATION.to_vec())]);
            let observed =
                read_from(unit, Some(ServiceFixture::new("success", CLD_EXITED, 0))).await?;
            assert!(
                matches!(
                    &observed,
                    Err(SystemdUnitResultError::NotSettled { active_state }) if active_state == state
                ),
                "{state}: {observed:?}"
            );
        }
        let unit = UnitFixture::new(vec![("inactive".to_owned(), INVOCATION.to_vec())]);
        let observed =
            read_from(unit, Some(ServiceFixture::new("success", CLD_EXITED, 0))).await??;
        assert_eq!(observed.active_state(), "inactive");
        assert_eq!(observed.invocation_id(), INVOCATION);
        Ok(())
    }

    async fn held_read(exited_us: u64, control_pid: u32) -> TestResult<Read> {
        let unit = UnitFixture::new(vec![("deactivating".to_owned(), INVOCATION.to_vec())])
            .with_sub_state("stop-post")
            .with_exit(exited_us);
        let service = ServiceFixture::new("success", CLD_EXITED, 0).with_control_pid(control_pid);
        read_from(unit, Some(service)).await
    }

    #[tokio::test]
    async fn a_held_unit_reports_its_stop_post_observation() -> TestResult {
        let observed = held_read(5, 77).await??;
        let stop_post = observed.stop_post().ok_or("no stop-post observation")?;
        assert_eq!(stop_post.control_pid.get(), 77);
        assert_eq!(stop_post.active_exit_ns.get(), 5_000);
        assert!(stop_post.checked_at_ns.get() > 0);
        Ok(())
    }

    #[tokio::test]
    async fn a_held_unit_lacking_a_control_process_or_an_exit_time_has_no_stop_post() -> TestResult
    {
        assert_eq!(held_read(5, 0).await??.stop_post(), None);
        assert_eq!(held_read(0, 77).await??.stop_post(), None);
        Ok(())
    }

    #[tokio::test]
    async fn a_settled_unit_has_no_stop_post() -> TestResult {
        let observed = read("success", CLD_EXITED, 0).await??;
        assert_eq!(observed.stop_post(), None);
        Ok(())
    }

    #[tokio::test]
    async fn a_unit_held_in_stop_post_supplies_its_recorded_result() -> TestResult {
        let unit = UnitFixture::new(vec![("deactivating".to_owned(), INVOCATION.to_vec())])
            .with_sub_state("stop-post");
        let observed =
            read_from(unit, Some(ServiceFixture::new("success", CLD_EXITED, 0))).await??;
        assert_eq!(observed.active_state(), "deactivating");
        assert_eq!(observed.invocation_id(), INVOCATION);
        Ok(())
    }

    #[tokio::test]
    async fn a_deactivating_unit_cannot_supply_a_settled_result() -> TestResult {
        for (state, sub_state) in [
            ("deactivating", "final-sigterm"),
            ("deactivating", "final-sigkill"),
            ("deactivating", "final-watchdog"),
            ("deactivating", "stop"),
            ("deactivating", "stop-sigterm"),
            ("deactivating", "stop-sigkill"),
            ("deactivating", "dead"),
            ("deactivating", ""),
            ("active", "running"),
            ("active", "stop-post"),
            ("activating", "stop-post"),
            ("reloading", "final-sigterm"),
        ] {
            let unit = UnitFixture::new(vec![(state.to_owned(), INVOCATION.to_vec())])
                .with_sub_state(sub_state);
            let observed = read_from(unit, None::<ServiceFixture>).await?;
            assert!(
                matches!(&observed, Err(SystemdUnitResultError::NotSettled { .. })),
                "{state} {sub_state}: {observed:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_malformed_invocation_id_wins_over_an_unsettled_state() -> TestResult {
        for (state, raw) in [("activating", vec![0; 16]), ("active", Vec::new())] {
            let unit = UnitFixture::new(vec![(state.to_owned(), raw)]);
            let observed =
                read_from(unit, Some(ServiceFixture::new("success", CLD_EXITED, 0))).await?;
            assert!(
                matches!(observed, Err(SystemdUnitResultError::InvocationIdMalformed)),
                "{state}: {observed:?}"
            );
        }
        let unit = UnitFixture::new(vec![
            ("failed".to_owned(), vec![0x33; 16]),
            ("failed".to_owned(), vec![0x22; 16]),
        ]);
        let observed = read_from(unit, Some(ServiceFixture::new("success", CLD_EXITED, 0))).await?;
        assert!(
            matches!(observed, Err(SystemdUnitResultError::StateChanged)),
            "{observed:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_result_is_bound_to_the_attempts_exact_invocation() -> TestResult {
        let malformed = [
            Vec::new(),
            vec![0; 16],
            vec![0x11; 15],
            vec![0x11; 17],
            vec![0x11; 32],
        ];
        let mut one_bit = [0; 16];
        one_bit[15] = 1;
        assert_eq!(invocation_id(&one_bit)?, one_bit);
        for raw in malformed {
            for states in [
                vec![("failed".to_owned(), raw.clone())],
                vec![
                    ("failed".to_owned(), INVOCATION.to_vec()),
                    ("failed".to_owned(), raw.clone()),
                ],
            ] {
                let unit = UnitFixture::new(states);
                let observed =
                    read_from(unit, Some(ServiceFixture::new("success", CLD_EXITED, 0))).await?;
                assert!(
                    matches!(observed, Err(SystemdUnitResultError::InvocationIdMalformed)),
                    "{raw:?}: {observed:?}"
                );
            }
        }
        for other in [vec![0x22; 16], one_bit.to_vec()] {
            let unit = UnitFixture::new(vec![("failed".to_owned(), other.clone())]);
            let observed =
                read_from(unit, Some(ServiceFixture::new("success", CLD_EXITED, 0))).await?;
            assert!(
                matches!(observed, Err(SystemdUnitResultError::InvocationMismatch)),
                "{other:?}: {observed:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_unit_that_changes_around_the_snapshot_is_refused() -> TestResult {
        let settled = ("failed".to_owned(), INVOCATION.to_vec());
        for after in [
            ("active".to_owned(), INVOCATION.to_vec()),
            ("inactive".to_owned(), INVOCATION.to_vec()),
            ("failed".to_owned(), vec![0x22; 16]),
        ] {
            let unit = UnitFixture::new(vec![settled.clone(), after.clone()]);
            let observed =
                read_from(unit, Some(ServiceFixture::new("success", CLD_EXITED, 0))).await?;
            assert!(
                matches!(observed, Err(SystemdUnitResultError::StateChanged)),
                "{after:?}: {observed:?}"
            );
        }
        let unit = UnitFixture::new(vec![
            ("inactive".to_owned(), INVOCATION.to_vec()),
            ("inactive".to_owned(), INVOCATION.to_vec()),
        ])
        .with_sub_states(&["dead", "dead-resources-pinned"]);
        let observed = read_from(unit, Some(ServiceFixture::new("success", CLD_EXITED, 0))).await?;
        assert!(matches!(
            observed,
            Err(SystemdUnitResultError::StateChanged)
        ));
        let unit = UnitFixture::new(vec![("active".to_owned(), INVOCATION.to_vec()), settled]);
        let observed = read_from(unit, Some(ServiceFixture::new("success", CLD_EXITED, 0))).await?;
        assert!(matches!(
            observed,
            Err(SystemdUnitResultError::NotSettled { .. })
        ));
        Ok(())
    }

    /// The state checks ask systemd for their own `Unit` properties only, so
    /// it computes no other: a `GetAll` would read `UnitFileState` too.
    #[tokio::test]
    async fn the_result_read_asks_for_no_other_unit_property() -> TestResult {
        let unit = UnitFixture::new(failed());
        let unused_reads = Arc::clone(&unit.unused_reads);
        let observed = read_from(unit, Some(ServiceFixture::new("success", CLD_EXITED, 0))).await?;
        assert!(observed.is_ok(), "{observed:?}");
        assert_eq!(unused_reads.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[tokio::test]
    async fn missing_properties_and_snapshots_are_typed_errors() -> TestResult {
        for property in ["Result", "ExecMainCode", "ExecMainStatus"] {
            let mut service = ServiceFixture::new("success", CLD_EXITED, 0);
            service.failing = Some(property);
            let observed = read_from(UnitFixture::new(failed()), Some(service)).await?;
            assert_property(&observed, property);
        }
        for property in ["ActiveState", "InvocationID", "SubState"] {
            let mut unit = UnitFixture::new(failed());
            unit.failing = Some(property);
            let observed =
                read_from(unit, Some(ServiceFixture::new("success", CLD_EXITED, 0))).await?;
            assert_property(&observed, property);
        }
        let no_service = read_from(UnitFixture::new(failed()), None::<ServiceFixture>).await?;
        assert_property(&no_service, SERVICE_INTERFACE);
        Ok(())
    }

    #[tokio::test]
    async fn wrongly_typed_properties_are_typed_errors() -> TestResult {
        let observed = read_from(
            UnitFixture::new(failed()),
            Some(WrongService("success".to_owned())),
        )
        .await?;
        assert_property(&observed, "Result");
        let observed = read_from(
            UnitFixture::new(failed()),
            Some(WrongCodeService("success".to_owned())),
        )
        .await?;
        assert_property(&observed, "ExecMainCode");
        let service = WrongStatusService(ServiceFixture::new("success", CLD_EXITED, 0));
        let observed = read_from(UnitFixture::new(failed()), Some(service)).await?;
        assert_property(&observed, "ExecMainStatus");
        let service = || Some(ServiceFixture::new("success", CLD_EXITED, 0));
        let observed = read_from(WrongStateUnit(b"failed".to_vec()), service()).await?;
        assert_property(&observed, "ActiveState");
        let observed = read_from(WrongInvocationUnit("failed".to_owned()), service()).await?;
        assert_property(&observed, "InvocationID");
        Ok(())
    }

    /// An object without the `Unit` interface is a failed read of that
    /// interface, not of one of its properties.
    #[tokio::test]
    async fn an_object_without_the_unit_interface_is_an_interface_read_failure() -> TestResult {
        let observed = read_from(
            ServiceFixture::new("success", CLD_EXITED, 0),
            None::<ServiceFixture>,
        )
        .await?;
        assert_property(&observed, UNIT_INTERFACE);
        Ok(())
    }

    /// Of several failed property reads, the first in property order is
    /// reported.
    #[tokio::test]
    async fn the_first_failed_property_in_order_is_reported() -> TestResult {
        for (failing, also_failing, reported) in [
            ("InvocationID", "SubState", "SubState"),
            ("SubState", "ActiveState", "ActiveState"),
            (
                "ActiveExitTimestampMonotonic",
                "InvocationID",
                "InvocationID",
            ),
        ] {
            let mut unit = UnitFixture::new(failed());
            unit.failing = Some(failing);
            unit.also_failing = Some(also_failing);
            let observed =
                read_from(unit, Some(ServiceFixture::new("success", CLD_EXITED, 0))).await?;
            assert_property(&observed, reported);
        }
        Ok(())
    }

    #[tokio::test]
    async fn another_unit_object_is_never_read() -> TestResult {
        let (_server, client) = peer_connections(|server| {
            server
                .serve_at(UNIT_PATH, UnitFixture::new(failed()))
                .serve_at(UNIT_PATH, ServiceFixture::new("success", CLD_EXITED, 0))
        })
        .await?;
        let transport = SystemdTransientUnitTransport { connection: client };
        let mut other = started()?;
        other.unit_path = OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/other")?;
        assert_property(
            &transport.read_unit_result(&other, INVOCATION).await,
            UNIT_INTERFACE,
        );
        let started = started()?;
        assert!(transport
            .read_unit_result(&started, INVOCATION)
            .await
            .is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn a_proxy_construction_failure_is_classified() -> TestResult {
        let failed = Err(zbus::Error::InvalidField);
        assert!(matches!(
            read_with_proxy(failed, &started()?, INVOCATION).await,
            Err(SystemdUnitResultError::Proxy(zbus::Error::InvalidField))
        ));
        Ok(())
    }
}
