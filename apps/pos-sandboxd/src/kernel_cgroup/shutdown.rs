//! Bounded, unit-first process shutdown of an already bound attempt cgroup.

use std::{future::Future, time::Duration};

use rustix::io::Errno;
use tokio::time::{sleep, timeout, timeout_at, Instant};

use super::{
    AttemptCgroupEmptyBasis, AttemptCgroupEmptyObservation, AttemptCgroupError, BoundAttemptCgroup,
};
use crate::{CancelSignal, TransientServiceUnitName, UnitHost};

const EMPTY_POLL: Duration = Duration::from_millis(10);

/// Absolute phase deadlines supplied by the trusted lifecycle controller.
///
/// These carry no default grace period and do not change the attempt's execution
/// limits. The controller must reserve time after the unit kill call for kernel
/// escalation and independent observation, within its overall cleanup budget.
#[derive(Clone, Copy, Debug)]
pub struct AttemptShutdownDeadlines {
    grace: Instant,
    unit_kill: Instant,
    overall: Instant,
}

impl AttemptShutdownDeadlines {
    pub(crate) const fn overall(self) -> Instant {
        self.overall
    }

    /// When the stop and its grace must have ended.
    pub(crate) const fn grace(self) -> Instant {
        self.grace
    }

    /// The same phases, each `by` later.
    pub(crate) fn shifted(self, by: Duration) -> Self {
        Self {
            grace: self.grace + by,
            unit_kill: self.unit_kill + by,
            overall: self.overall + by,
        }
    }

    /// Bound stop plus grace, the unit SIGKILL call, and final observation.
    ///
    /// # Errors
    /// Rejects deadlines that are not strictly increasing.
    pub fn new(
        grace: Instant,
        unit_kill: Instant,
        overall: Instant,
    ) -> Result<Self, AttemptShutdownError> {
        if grace >= unit_kill || unit_kill >= overall {
            return Err(AttemptShutdownError::InvalidDeadlines);
        }
        Ok(Self {
            grace,
            unit_kill,
            overall,
        })
    }
}

/// Failure to obtain process-emptiness evidence within a shutdown budget.
#[derive(Debug, thiserror::Error)]
pub enum AttemptShutdownError {
    /// A phase would leave no time for the following phase.
    #[error("attempt shutdown deadlines must be strictly increasing")]
    InvalidDeadlines,
    /// No timely process-emptiness observation was obtained.
    #[error("attempt process-shutdown deadline elapsed")]
    DeadlineElapsed,
    /// The exact retained cgroup could not be observed or escalated safely.
    #[error(transparent)]
    Cgroup(#[from] AttemptCgroupError),
}

impl BoundAttemptCgroup {
    /// Stop the bound unit, allow bounded grace, then escalate if necessary.
    ///
    /// The target unit comes only from this retained binding. The lifecycle
    /// controller must exclusively own that attempt identity throughout the
    /// operation. Stop/kill acknowledgements (including errors and timeouts)
    /// never establish emptiness: only the retained kernel observation can.
    /// A stalled manager kill cannot consume the reserved kernel-observation
    /// budget. Within that budget, escalation requests unit-wide SIGKILL before
    /// descriptor-bound `cgroup.kill`, without addressing individual PIDs.
    /// While the cgroup stays populated after that escalation, both kills are
    /// repeated every poll until the overall deadline.
    /// If scheduling misses the unit-kill cutoff, kernel killing is still
    /// requested as a fail-safe, but the operation returns a deadline failure.
    /// Later emptiness cannot repair a missed phase or overall deadline.
    ///
    /// A genuinely deleted original cgroup needs no further process signalling, but the unit is
    /// still asked to stop: a unit can stay loaded and `active` after its cgroup is gone, and
    /// cleanup could then neither reset nor prove it absent.
    /// Success proves only process emptiness at the observation time. It does
    /// not prove unit absence, prevent a later unit start, authorize unmount or
    /// intent deletion, reopen admission, or constitute terminal evidence.
    ///
    /// # Errors
    /// Rejects an expired grace budget before any command, an identity/read/kill
    /// failure, or lack of independent emptiness evidence before the deadline.
    pub async fn stop_processes<H: UnitHost + Sync>(
        &mut self,
        host: &H,
        deadlines: AttemptShutdownDeadlines,
    ) -> Result<AttemptCgroupEmptyObservation, AttemptShutdownError> {
        self.stop_processes_inner(host, deadlines, None).await
    }

    pub(crate) async fn stop_processes_with_cancel<H: UnitHost + Sync>(
        &mut self,
        host: &H,
        deadlines: AttemptShutdownDeadlines,
        cancel: &CancelSignal,
    ) -> Result<AttemptCgroupEmptyObservation, AttemptShutdownError> {
        self.stop_processes_inner(host, deadlines, Some(cancel))
            .await
    }

    async fn stop_processes_inner<H: UnitHost + Sync>(
        &mut self,
        host: &H,
        deadlines: AttemptShutdownDeadlines,
        cancel: Option<&CancelSignal>,
    ) -> Result<AttemptCgroupEmptyObservation, AttemptShutdownError> {
        if Instant::now() >= deadlines.grace {
            return Err(AttemptShutdownError::DeadlineElapsed);
        }
        match self.observe_before(deadlines.overall) {
            Ok(empty) if empty.basis() == AttemptCgroupEmptyBasis::Deleted => {
                // The processes are gone, but the unit may still be loaded and `active`: it must be
                // stopped for its failed state to be reset and its absence proved. No kill is
                // addressed to the deleted cgroup.
                let stop = host.stop(self.identity.unit_name.clone());
                host_call(cancel, deadlines.grace, stop).await?;
                return Ok(empty);
            }
            Ok(_) | Err(AttemptShutdownError::Cgroup(AttemptCgroupError::StillPopulated)) => {}
            Err(error) => return Err(error),
        }

        let unit_name = self.identity.unit_name.clone();
        let stop = host.stop(unit_name.clone());
        host_call(cancel, deadlines.grace, stop).await?;
        match self.wait_empty_before(deadlines.grace, cancel).await {
            Err(AttemptShutdownError::DeadlineElapsed) => {}
            result => return result,
        }

        let unit_kill_started = Instant::now() < deadlines.unit_kill;
        if unit_kill_started {
            let kill = host.kill(unit_name.clone());
            host_call(cancel, deadlines.unit_kill, kill).await?;
        }
        ensure_not_cancelled(cancel)?;
        let killed = self.kill_all();
        if !unit_kill_started {
            return Err(AttemptShutdownError::DeadlineElapsed);
        }
        match killed {
            Ok(()) => {
                self.wait_empty_killing(host, &unit_name, deadlines.overall, cancel)
                    .await
            }
            // A manager kill may have removed the original cgroup. A missing
            // pathname alone is insufficient; retain the exact deletion check.
            Err(AttemptCgroupError::KillTargetMissing) => self.observe_before(deadlines.overall),
            Err(AttemptCgroupError::KillOpen(Errno::NOENT)) => {
                self.observe_deleted_after_missing_control(deadlines.overall)
            }
            Err(error) => Err(AttemptShutdownError::Cgroup(error)),
        }
    }

    fn observe_deleted_after_missing_control(
        &mut self,
        deadline: Instant,
    ) -> Result<AttemptCgroupEmptyObservation, AttemptShutdownError> {
        // Deletion may race the identity check and control-file open. Preserve
        // the command failure unless timely original-inode deletion is proven.
        match self.observe_before(deadline) {
            Ok(empty) if empty.basis() == AttemptCgroupEmptyBasis::Deleted => Ok(empty),
            Err(AttemptShutdownError::DeadlineElapsed) => {
                Err(AttemptShutdownError::DeadlineElapsed)
            }
            _ => Err(AttemptShutdownError::Cgroup(AttemptCgroupError::KillOpen(
                Errno::NOENT,
            ))),
        }
    }

    fn observe_before(
        &mut self,
        deadline: Instant,
    ) -> Result<AttemptCgroupEmptyObservation, AttemptShutdownError> {
        let observed = self.observe_empty().map_err(AttemptShutdownError::Cgroup);
        // Synchronous kernel reads must also finish within the original budget.
        if Instant::now() >= deadline {
            return Err(AttemptShutdownError::DeadlineElapsed);
        }
        observed
    }

    /// Wait for emptiness until `deadline`, killing again on every poll while
    /// the cgroup is populated: a stop-post helper that the manager starts
    /// only after the first kill removed the main process is killed too.
    async fn wait_empty_killing<H: UnitHost + Sync>(
        &mut self,
        host: &H,
        unit_name: &TransientServiceUnitName,
        deadline: Instant,
        cancel: Option<&CancelSignal>,
    ) -> Result<AttemptCgroupEmptyObservation, AttemptShutdownError> {
        loop {
            match self.killing_step(host, unit_name, deadline, cancel).await {
                Err(AttemptShutdownError::Cgroup(AttemptCgroupError::StillPopulated)) => {}
                result => return result,
            }
            let _wake = timeout_at(deadline, sleep(EMPTY_POLL)).await;
        }
    }

    /// One observation; while the cgroup is populated, kill again and report
    /// it still populated.
    async fn killing_step<H: UnitHost + Sync>(
        &mut self,
        host: &H,
        unit_name: &TransientServiceUnitName,
        deadline: Instant,
        cancel: Option<&CancelSignal>,
    ) -> Result<AttemptCgroupEmptyObservation, AttemptShutdownError> {
        match self.observe_unless_cancelled(deadline, cancel) {
            Err(AttemptShutdownError::Cgroup(AttemptCgroupError::StillPopulated)) => host_call(
                cancel,
                deadline,
                timeout(EMPTY_POLL, host.kill(unit_name.clone())),
            )
            .await
            .and_then(|()| match self.kill_all() {
                Err(error) if !kill_target_vanished(&error) => {
                    Err(AttemptShutdownError::Cgroup(error))
                }
                _ => Err(AttemptShutdownError::Cgroup(
                    AttemptCgroupError::StillPopulated,
                )),
            }),
            result => result,
        }
    }

    fn observe_unless_cancelled(
        &mut self,
        deadline: Instant,
        cancel: Option<&CancelSignal>,
    ) -> Result<AttemptCgroupEmptyObservation, AttemptShutdownError> {
        ensure_not_cancelled(cancel).and_then(|()| self.observe_before(deadline))
    }

    async fn wait_empty_before(
        &mut self,
        deadline: Instant,
        cancel: Option<&CancelSignal>,
    ) -> Result<AttemptCgroupEmptyObservation, AttemptShutdownError> {
        loop {
            match self.observe_unless_cancelled(deadline, cancel) {
                Err(AttemptShutdownError::Cgroup(AttemptCgroupError::StillPopulated)) => {}
                result => return result,
            }
            // Either timer wakes the probe; its original deadline still gates
            // the next observation, including when the poll ends late.
            let _wake = timeout_at(deadline, sleep(EMPTY_POLL)).await;
        }
    }
}

const fn kill_target_vanished(error: &AttemptCgroupError) -> bool {
    matches!(
        error,
        AttemptCgroupError::KillTargetMissing | AttemptCgroupError::KillOpen(Errno::NOENT)
    )
}

async fn host_call<F: Future>(
    cancel: Option<&CancelSignal>,
    deadline: Instant,
    call: F,
) -> Result<(), AttemptShutdownError> {
    drop(await_unless_cancelled(cancel, timeout_at(deadline, call)).await?);
    ensure_not_cancelled(cancel)
}

async fn await_unless_cancelled<F: Future>(
    cancel: Option<&CancelSignal>,
    future: F,
) -> Result<F::Output, AttemptShutdownError> {
    match cancel {
        Some(cancel) => cancel
            .await_unless_requested(future)
            .await
            .map_err(|()| AttemptShutdownError::DeadlineElapsed),
        None => Ok(future.await),
    }
}

fn ensure_not_cancelled(cancel: Option<&CancelSignal>) -> Result<(), AttemptShutdownError> {
    if cancel.is_some_and(CancelSignal::is_requested) {
        Err(AttemptShutdownError::DeadlineElapsed)
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
