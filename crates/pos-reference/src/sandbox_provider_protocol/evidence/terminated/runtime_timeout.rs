use std::num::{NonZeroU32, NonZeroU64};

use ciborium::value::Value;

use super::{service, service_value, TerminationEvidenceFields};
use crate::sandbox_provider_protocol::codec::{
    array, bytes_value, id16, text_value, uint, uint_value,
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
        consistent(
            *running_state == text_value("running")
                && *running_result == uint_value(0)
                && *stop_post_state == text_value("stop-post")
                && *settings == profile(),
        )?;
        Ok(Self {
            invocation_id: id16(invocation)?,
            running_started_at: monotonic(started)?,
            running_checked_at: monotonic(running_checked)?,
            stop_post_checked_at: monotonic(stop_post_checked)?,
            control_pid: NonZeroU32::new(u32_in(control_pid, 0..=u32::MAX)?)
                .ok_or(SandboxProviderProtocolError::FieldOutOfBounds)?,
            stop_post_service: service(stop_post_service)?,
            active_exit: monotonic(active_exit)?,
        })
    }

    pub(super) fn matches(self, fields: &TerminationEvidenceFields) -> bool {
        let start = self.running_started_at.get();
        let running = self.running_checked_at.get();
        let checked = self.stop_post_checked_at.get();
        let exit = self.active_exit.get();
        checked <= fields.cleanup.finished_at
            && checked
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

/// The effective service settings required for the timer ordering inference.
fn profile() -> Value {
    Value::Array(vec![
        text_value(super::super::TERMINAL_HOLD_SERVICE_TYPE),
        text_value("main"),
        text_value("none"),
        text_value("no"),
        uint_value(0),
        text_value("terminate"),
        Value::Bool(false),
        Value::Bool(false),
    ])
}
