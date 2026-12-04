//! Manager observations for the running-phase timer proof in TME2.

use std::num::NonZeroU64;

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
        let after = read_unit_state(&proxy).await?;
        let checked_at = witness_time()?;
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
}

fn witness_time() -> Result<NonZeroU64, SystemdUnitResultError> {
    crate::launcher::clock::monotonic_ns()
        .and_then(|now| NonZeroU64::new(now).ok_or_else(|| std::io::ErrorKind::InvalidData.into()))
        .map_err(SystemdUnitResultError::TimeoutClock)
}
