use std::num::{NonZeroU32, NonZeroU64};

use ciborium::value::Value;

use super::{service, service_value, TerminationEvidenceFields};
use crate::sandbox_provider_protocol::codec::{
    array, bool_value, bytes_value, id16, text, text_value, uint, uint_value,
};
use crate::sandbox_provider_protocol::evidence::{consistent, u32_in, Result};
use crate::sandbox_provider_protocol::{
    SandboxProviderProtocolError, ServiceFacts, STOP_TIMEOUT_NS, WATCHDOG_GRACE_NS,
};

/// The manager observations that distinguish a runtime timeout from a stop timeout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeTimeoutProof {
    /// The invocation observed in both reads.
    pub invocation_id: [u8; 16],
    /// Monotonic nanoseconds immediately before the running observation began.
    pub running_started_at: NonZeroU64,
    /// Monotonic nanoseconds after the last read of the running observation.
    pub running_checked_at: NonZeroU64,
    /// Monotonic nanoseconds after the last read of the stop-post observation.
    pub stop_post_checked_at: NonZeroU64,
    /// The verified stop-post control process ID in the host namespace.
    pub control_pid: NonZeroU32,
    /// The manager's result and main exit status before the helper retired.
    pub stop_post_service: ServiceFacts,
    /// The invocation's active-exit timestamp in monotonic nanoseconds.
    pub active_exit: NonZeroU64,
}

impl RuntimeTimeoutProof {
    pub(super) fn value(self) -> Value {
        Value::Array(vec![
            bytes_value(&self.invocation_id),
            Value::Array(vec![
                uint_value(self.running_started_at.get()),
                uint_value(self.running_checked_at.get()),
                text_value("running"),
                uint_value(0),
            ]),
            Value::Array(vec![
                uint_value(self.stop_post_checked_at.get()),
                text_value("stop-post"),
                uint_value(u64::from(self.control_pid.get())),
                service_value(self.stop_post_service),
            ]),
            uint_value(self.active_exit.get()),
            profile(),
        ])
    }

    pub(super) fn decode(value: &Value) -> Result<Self> {
        let [invocation, running, stop_post, active_exit, settings] = array::<5>(value)?;
        let [started, running_checked, running_state, running_result] = array::<4>(running)?;
        let [stop_post_checked, stop_post_state, control_pid, stop_post_service] =
            array::<4>(stop_post)?;
        let state_matches = state_matches(running_state, running_result, stop_post_state)?;
        let settings_match = profile_matches(settings)?;
        let proof = Self {
            invocation_id: id16(invocation)?,
            running_started_at: monotonic(started)?,
            running_checked_at: monotonic(running_checked)?,
            stop_post_checked_at: monotonic(stop_post_checked)?,
            control_pid: NonZeroU32::new(u32_in(control_pid, 0..=u32::MAX)?)
                .ok_or(SandboxProviderProtocolError::FieldOutOfBounds)?,
            stop_post_service: service(stop_post_service)?,
            active_exit: monotonic(active_exit)?,
        };
        consistent(state_matches && settings_match).map(|()| proof)
    }

    pub(super) fn matches(self, fields: &TerminationEvidenceFields) -> bool {
        let start = self.running_started_at.get();
        let running = self.running_checked_at.get();
        let checked = self.stop_post_checked_at.get();
        let exit = self.active_exit.get();
        checked
            .checked_sub(start)
            .is_some_and(|elapsed| elapsed < STOP_TIMEOUT_NS)
            && fields
                .unit
                .is_some_and(|unit| unit.invocation_id == self.invocation_id)
            && fields.service == Some(self.stop_post_service)
            && fields.terminal.as_ref().is_some_and(|terminal| {
                start <= running
                    && running <= terminal.observed_at
                    && terminal.observed_at <= checked
                    && start <= exit
                    && exit <= terminal.observed_at
            })
            && fields.watchdog_deadline != 0
            && exit
                .checked_add(WATCHDOG_GRACE_NS)
                .is_some_and(|edge| edge >= fields.watchdog_deadline)
    }
}

fn monotonic(value: &Value) -> Result<NonZeroU64> {
    NonZeroU64::new(uint(value)?).ok_or(SandboxProviderProtocolError::FieldOutOfBounds)
}

fn state_matches(running: &Value, result: &Value, stop_post: &Value) -> Result<bool> {
    Ok((text(running)?, uint(result)?, text(stop_post)?) == ("running", 0, "stop-post"))
}

const REQUIRED_PROFILE: (&str, &str, &str, &str, u64, &str, bool, bool) = (
    super::super::TERMINAL_HOLD_SERVICE_TYPE,
    "main",
    "none",
    "no",
    0,
    "terminate",
    false,
    false,
);

/// The effective service settings required for the timer ordering inference.
fn profile() -> Value {
    let (
        service_type,
        exit_type,
        notify_access,
        restart,
        runtime_randomized_extra_usec,
        stop_failure_mode,
        default_flag_one,
        default_flag_two,
    ) = REQUIRED_PROFILE;
    Value::Array(vec![
        text_value(service_type),
        text_value(exit_type),
        text_value(notify_access),
        text_value(restart),
        uint_value(runtime_randomized_extra_usec),
        text_value(stop_failure_mode),
        Value::Bool(default_flag_one),
        Value::Bool(default_flag_two),
    ])
}

fn profile_matches(value: &Value) -> Result<bool> {
    let [service_type, exit_type, notify_access, restart, runtime_randomized_extra_usec, stop_failure_mode, default_flag_one, default_flag_two] =
        array::<8>(value)?;
    let observed = (
        text(service_type)?,
        text(exit_type)?,
        text(notify_access)?,
        text(restart)?,
        uint(runtime_randomized_extra_usec)?,
        text(stop_failure_mode)?,
        bool_value(default_flag_one)?,
        bool_value(default_flag_two)?,
    );
    Ok(observed == REQUIRED_PROFILE)
}
