//! Manager observations for the running-phase timer proof in TME2.

use std::io;
use std::num::NonZeroU64;

use zbus::fdo::PropertiesProxy;

use super::{
    read_unit_state, SystemdTransientUnitTransport, SystemdUnitResultError, SystemdVerifiedStart,
};
use crate::RunningTimeoutWitness;

impl SystemdTransientUnitTransport {
    /// Read the running state on the connection that holds the original
    /// attempt's unit reference. Admission verifies submitted settings; the
    /// remaining timeout settings are systemd defaults assumed by TME2.
    pub(crate) async fn read_running_timeout_witness(
        &self,
        started: &SystemdVerifiedStart,
        invocation: [u8; 16],
    ) -> Result<Option<RunningTimeoutWitness>, SystemdUnitResultError> {
        running_witness(
            self.attempt_properties(started).await,
            invocation,
            crate::launcher::clock::monotonic_ns,
        )
        .await
    }
}

pub(super) async fn running_witness(
    properties: zbus::Result<PropertiesProxy<'_>>,
    invocation: [u8; 16],
    clock: impl Fn() -> io::Result<u64>,
) -> Result<Option<RunningTimeoutWitness>, SystemdUnitResultError> {
    let proxy = properties.map_err(SystemdUnitResultError::Proxy)?;
    let started_at = witness_time(&clock)?;
    let before = read_unit_state(&proxy).await?;
    if before.invocation_id != invocation {
        return Err(SystemdUnitResultError::InvocationMismatch);
    }
    if before.active_state != "active" || before.sub_state != "running" {
        return Ok(None);
    }
    let after = read_unit_state(&proxy).await?;
    let checked_at = witness_time(&clock)?;
    if after.invocation_id != invocation {
        return Err(SystemdUnitResultError::InvocationMismatch);
    }
    if before != after {
        return Err(SystemdUnitResultError::StateChanged);
    }
    Ok(Some(RunningTimeoutWitness {
        started_at,
        checked_at,
    }))
}

fn witness_time(
    clock: &impl Fn() -> io::Result<u64>,
) -> Result<NonZeroU64, SystemdUnitResultError> {
    clock()
        .and_then(|now| NonZeroU64::new(now).ok_or_else(|| io::ErrorKind::InvalidData.into()))
        .map_err(SystemdUnitResultError::TimeoutClock)
}
