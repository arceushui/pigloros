//! Manager observations for the running-phase timer proof in TME2.

use std::num::NonZeroU64;

use super::{
    read_unit_state, snapshot, take, verify_stop_post_configuration, ExecCommandReadback,
    PropertySnapshot, SystemdTransientUnitTransport, SystemdUnitResultError, SystemdVerifiedStart,
    SERVICE_INTERFACE,
};
use crate::RunningTimeoutWitness;

impl SystemdTransientUnitTransport {
    /// Read running state and the effective timeout profile on the connection
    /// that holds the original attempt's unit reference.
    pub(crate) async fn read_running_timeout_witness(
        &self,
        started: &SystemdVerifiedStart,
        invocation: [u8; 16],
    ) -> Result<Option<RunningTimeoutWitness>, SystemdUnitResultError> {
        let proxy = self
            .attempt_properties(started)
            .await
            .map_err(SystemdUnitResultError::Proxy)?;
        let started_at = witness_time()?;
        let before = read_unit_state(&proxy).await?;
        if before.invocation_id != invocation {
            return Err(SystemdUnitResultError::InvocationMismatch);
        }
        if before.active_state != "active" || before.sub_state != "running" {
            return Ok(None);
        }
        let mut service = snapshot(&proxy, SERVICE_INTERFACE).await?;
        let after = read_unit_state(&proxy).await?;
        let checked_at = witness_time()?;
        if after.invocation_id != invocation {
            return Err(SystemdUnitResultError::InvocationMismatch);
        }
        if before != after {
            return Err(SystemdUnitResultError::StateChanged);
        }
        verify_stop_post_configuration(&mut service)?;
        verify_timeout_profile(&mut service)?;
        let result: String = take(&mut service, "Result")?;
        if result != "success" {
            return Ok(None);
        }
        Ok(Some(RunningTimeoutWitness {
            started_at,
            checked_at,
        }))
    }
}

pub(super) fn verify_timeout_profile(
    service: &mut PropertySnapshot,
) -> Result<(), SystemdUnitResultError> {
    verify_service_kind(service)?;
    let reload: Vec<ExecCommandReadback> = take(service, "ExecReload")?;
    if reload.is_empty() {
        Ok(())
    } else {
        Err(SystemdUnitResultError::TimeoutConfigurationMismatch)
    }
}

fn verify_service_kind(service: &mut PropertySnapshot) -> Result<(), SystemdUnitResultError> {
    const KIND: [(&str, &str); 5] = [
        ("Type", "exec"),
        ("ExitType", "main"),
        ("NotifyAccess", "none"),
        ("Restart", "no"),
        ("TimeoutStopFailureMode", "terminate"),
    ];
    for (property, expected) in KIND {
        let value: String = take(service, property)?;
        if value != expected {
            return Err(SystemdUnitResultError::TimeoutConfigurationMismatch);
        }
    }
    let watchdog: u64 = take(service, "WatchdogUSec")?;
    if watchdog == 0 {
        Ok(())
    } else {
        Err(SystemdUnitResultError::TimeoutConfigurationMismatch)
    }
}

fn witness_time() -> Result<NonZeroU64, SystemdUnitResultError> {
    crate::launcher::clock::monotonic_ns()
        .and_then(|now| NonZeroU64::new(now).ok_or_else(|| std::io::ErrorKind::InvalidData.into()))
        .map_err(SystemdUnitResultError::TimeoutClock)
}
