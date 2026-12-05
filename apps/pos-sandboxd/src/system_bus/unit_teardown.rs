//! Unit-first shutdown, failed-state release and independent absence observations.

use std::{pin::pin, time::Duration};

use futures_util::future::{select, Either, OptionFuture};
use tokio::time::{sleep, timeout_at, Instant};

use zbus::{proxy::CacheProperties, OwnedObjectPath};
use zbus_systemd::systemd1::{ServiceProxy, UnitProxy};

use super::{
    unit_absence::{wait_with_proxy, NO_SUCH_UNIT},
    ManagerProxy, SystemdAttemptUnitAbsenceObservation, SystemdAttemptUnitObservation,
    SystemdTransientUnitTransport, SystemdTransientUnitTransportError, TransientServiceUnitName,
};
use crate::{
    AttemptCgroupEmptyObservation, AttemptCgroupError, AttemptShutdownDeadlines,
    AttemptShutdownError, BoundAttemptCgroup, CgroupRoot,
};

/// Fresh observations of an unloaded unit and its retained process-empty cgroup.
///
/// The lifecycle controller must exclusively own the attempt throughout teardown.
/// These observations do not fence a later start or establish namespace, mount,
/// device, directory or durable-intent absence. Alone they authorize no unmount,
/// cleanup success or admission reopening; they are the unit step consumed by
/// [`crate::PreparedAttemptDirectory::finish_terminal_cleanup`].
#[derive(Debug, Eq, PartialEq)]
pub struct SystemdAttemptUnitTeardownObservation {
    unit_absence: SystemdAttemptUnitAbsenceObservation,
    cgroup_empty: AttemptCgroupEmptyObservation,
}

impl SystemdAttemptUnitTeardownObservation {
    /// Return the exact-name manager absence observed after process shutdown.
    #[must_use]
    pub const fn unit_absence(&self) -> &SystemdAttemptUnitAbsenceObservation {
        &self.unit_absence
    }

    /// Return the retained cgroup observation refreshed after manager absence.
    #[must_use]
    pub const fn cgroup_empty(&self) -> &AttemptCgroupEmptyObservation {
        &self.cgroup_empty
    }
}

/// Failure to obtain both unit and process observations within the original budget.
#[derive(Debug, thiserror::Error)]
pub enum SystemdAttemptUnitTeardownError {
    /// Process shutdown leaves no reserved time for manager absence observation.
    #[error("attempt process shutdown must end before the unit teardown deadline")]
    InvalidDeadlines,
    /// The final absolute deadline elapsed before both observations were accepted.
    #[error("attempt unit teardown deadline elapsed")]
    DeadlineElapsed,
    /// The retained cgroup could not be safely shut down or observed.
    #[error(transparent)]
    Shutdown(#[from] AttemptShutdownError),
    /// The exact-name systemd absence operation failed.
    #[error(transparent)]
    Transport(#[from] SystemdTransientUnitTransportError),
    /// The manager rejected clearing this exact unit's failed state.
    #[error("failed to reset the exact attempt unit's failed state")]
    ResetFailed(#[source] zbus::Error),
}

impl SystemdTransientUnitTransport {
    /// Stop the retained attempt's processes and observe its unit unloaded.
    ///
    /// The unit name comes only from `cgroup`. Process shutdown uses the existing
    /// stop/grace/escalation path, whose overall deadline must precede `deadline`.
    /// Only after process emptiness does the operation send `ResetFailedUnit` to
    /// that name, allowing a failed transient service to be garbage collected.
    /// A successful reset or its exact `NoSuchUnit` error is only a command
    /// observation: a fresh `GetUnit` must independently prove absence. Finally,
    /// the retained cgroup identity and emptiness are checked again.
    ///
    /// The controller must retain exclusive attempt ownership and capture all
    /// required terminal systemd state before calling: unloading loses that state.
    /// One absolute final deadline covers every phase, including the final kernel
    /// read and acceptance check. Dropping this future does not complete teardown;
    /// the controller must retain ownership and reconcile the interrupted attempt.
    ///
    /// # Errors
    /// Rejects invalid or expired budgets, unsafe process observations, reset
    /// failures other than the exact missing-unit error, and failure to obtain
    /// fresh unit and cgroup observations strictly before the final deadline.
    pub async fn stop_attempt_unit(
        &self,
        cgroup: &mut BoundAttemptCgroup,
        shutdown: AttemptShutdownDeadlines,
        deadline: Instant,
    ) -> Result<SystemdAttemptUnitTeardownObservation, SystemdAttemptUnitTeardownError> {
        diag_mark("stop_attempt_unit entered", deadline);
        if shutdown.overall() >= deadline {
            return Err(SystemdAttemptUnitTeardownError::InvalidDeadlines);
        }
        if Instant::now() >= deadline {
            return Err(SystemdAttemptUnitTeardownError::DeadlineElapsed);
        }
        let observed = timeout_at(deadline, async {
            match cgroup.stop_processes(self, shutdown).await {
                Err(error) => Err(SystemdAttemptUnitTeardownError::Shutdown(error)),
                Ok(stopped) => {
                    let name = stopped.unit_name().clone();
                    remove_with_proxy(ManagerProxy::new(&self.connection).await, name, deadline)
                        .await
                        .and_then(|unit_absence| {
                            cgroup
                                .observe_empty()
                                .map(|cgroup_empty| SystemdAttemptUnitTeardownObservation {
                                    unit_absence,
                                    cgroup_empty,
                                })
                                .map_err(AttemptShutdownError::Cgroup)
                                .map_err(SystemdAttemptUnitTeardownError::Shutdown)
                        })
                }
            }
        })
        .await
        .unwrap_or(Err(SystemdAttemptUnitTeardownError::DeadlineElapsed));
        diag_mark(
            &format!(
                "stop_attempt_unit observed err={:?}",
                observed.as_ref().err()
            ),
            deadline,
        );
        if Instant::now() >= deadline {
            return Err(SystemdAttemptUnitTeardownError::DeadlineElapsed);
        }
        observed
    }
}

/// How often a unit being stopped is checked for a holding stop-post helper.
const HELD_POLL: Duration = Duration::from_millis(25);

impl SystemdTransientUnitTransport {
    /// Stop a listed attempt unit that no start of this runtime bound.
    ///
    /// Restart reconciliation calls this for a previous runtime's unit whose
    /// name and `AttemptId` match a committed intent. Its cgroup is bound from
    /// the listed object path exactly as for a verified start: the manager's
    /// unit-to-cgroup mapping is checked in both directions around the kernel
    /// open. The unit is then stopped, emptied and removed as by
    /// [`Self::stop_attempt_unit`] with the same deadlines.
    ///
    /// A unit held in `stop-post` by the terminal helper, which no live provider
    /// is left to retire, is killed through the manager and its cgroup as soon as
    /// it is seen held, before or while the unit is being stopped.
    /// A unit stopped and removed is reported in one line on standard error.
    ///
    /// An empty `ControlGroup` cannot be bound for cgroup cleanup. This path
    /// accepts only `inactive` or `failed` units, clears a failed state with
    /// `ResetFailedUnit`, and requires a fresh `GetUnit` to observe the unit
    /// absent. It verifies the unit is still the listed object and rereads its
    /// `ControlGroup` after checking its state.
    ///
    /// # Errors
    /// A unit, cgroup or binding that cannot be verified, including a unit
    /// without a cgroup in any other state, is a
    /// [`SystemdAttemptUnitTeardownError::Transport`] failure; nothing is
    /// stopped. Teardown failures are returned as they occur.
    pub(crate) async fn stop_listed_unit(
        &self,
        unit: &SystemdAttemptUnitObservation,
        shutdown: AttemptShutdownDeadlines,
        deadline: Instant,
    ) -> Result<(), SystemdAttemptUnitTeardownError> {
        let stopped = self
            .stop_listed_with_root(
                unit.unit_name(),
                unit.unit_object_path(),
                CgroupRoot::system(),
                (shutdown, deadline),
            )
            .await;
        stopped
    }

    pub(super) async fn stop_listed_with_root(
        &self,
        unit_name: &TransientServiceUnitName,
        unit_path: &OwnedObjectPath,
        root: Result<CgroupRoot, AttemptCgroupError>,
        (shutdown, deadline): (AttemptShutdownDeadlines, Instant),
    ) -> Result<(), SystemdAttemptUnitTeardownError> {
        diag_mark("listing", deadline);
        let listed = self.listed_control_group(unit_path).await;
        diag_mark("listed", deadline);
        match listed {
            Ok(cgroup) if cgroup.is_empty() => {
                return self.remove_cgroupless(unit_name, unit_path, deadline).await;
            }
            Ok(_) => {}
            Err(error) => return Err(SystemdAttemptUnitTeardownError::Transport(error)),
        }
        let bound = match root {
            Ok(root) => self.bind_unit_cgroup(unit_name, unit_path, root).await,
            Err(error) => Err(error.into()),
        };
        let mut cgroup = match bound {
            Ok(cgroup) => cgroup,
            Err(error) => return Err(SystemdAttemptUnitTeardownError::Transport(error)),
        };
        diag_mark("bound", deadline);
        let retained = cgroup.retain_for_observation().ok();
        let stop = pin!(self.stop_attempt_unit(&mut cgroup, shutdown, deadline));
        let retire = pin!(OptionFuture::from(retained.as_ref().map(|held| {
            self.retire_when_held(unit_name, unit_path, held, shutdown)
        })));
        let stopped = match select(retire, stop).await {
            Either::Left((_, stop)) => stop.await,
            Either::Right((stopped, _)) => stopped,
        }
        .map(drop);
        if let Err(error) = &stopped {
            crate::report(&format!("diag stop failed {error:?}"));
            diag_dump(unit_name.as_str());
        }
        report_stopped(&mut std::io::stderr(), unit_name, &stopped);
        stopped
    }

    /// Poll the unit while it is being stopped and retire it as soon as a
    /// stop-post helper holds it: the stop is issued first, so the helper only
    /// appears once the main process has died, and the grace wait must not
    /// outlast the hold.
    async fn retire_when_held(
        &self,
        unit_name: &TransientServiceUnitName,
        unit_path: &OwnedObjectPath,
        cgroup: &BoundAttemptCgroup,
        shutdown: AttemptShutdownDeadlines,
    ) {
        while self
            .retire_held_unit(unit_name, unit_path, cgroup, shutdown)
            .await
            .is_none()
        {
            sleep(HELD_POLL).await;
        }
    }

    /// Kill a previous runtime's unit that a stop-post helper still holds: no live
    /// provider remains to retire the helper, and a stop leaves it running.
    ///
    /// Returns `None` for a unit that is not held, otherwise whether both the
    /// manager's kill and the cgroup kill were acknowledged. Either failure is
    /// logged and left to the stop that follows, which fails closed.
    pub(super) async fn retire_held_unit(
        &self,
        unit_name: &TransientServiceUnitName,
        unit_path: &OwnedObjectPath,
        cgroup: &BoundAttemptCgroup,
        shutdown: AttemptShutdownDeadlines,
    ) -> Option<bool> {
        if !self.held_in_stop_post(unit_path).await {
            return None;
        }
        let killed = timeout_at(shutdown.grace(), self.force_kill(unit_name.clone()))
            .await
            .is_ok_and(|result| result.is_ok());
        let retired = cgroup.kill_all().is_ok() && killed;
        crate::report(&format!(
            "{} held attempt unit {}",
            if retired {
                "retired"
            } else {
                "could not retire"
            },
            unit_name.as_str()
        ));
        Some(retired)
    }

    async fn held_in_stop_post(&self, unit_path: &OwnedObjectPath) -> bool {
        let unit = UnitProxy::builder(&self.connection)
            .path(unit_path.clone())
            .cache_properties(CacheProperties::No)
            .build()
            .await;
        OptionFuture::from(unit.ok().map(|unit| async move {
            matches!(
                (
                    unit.active_state().await.as_deref(),
                    unit.sub_state().await.as_deref()
                ),
                (Ok("deactivating"), Ok("stop-post"))
            )
        }))
        .await
        .unwrap_or(false)
    }
}

/// Write the line that records a surviving attempt unit stopped and removed;
/// nothing after a failed stop.
fn report_stopped<E>(
    sink: &mut impl std::io::Write,
    unit_name: &TransientServiceUnitName,
    stopped: &Result<(), E>,
) {
    if stopped.is_ok() {
        writeln!(
            sink,
            "stopped surviving attempt unit {}",
            unit_name.as_str()
        )
        .ok();
    }
}

impl SystemdTransientUnitTransport {
    /// The listed object's `ControlGroup`, read fresh from the manager.
    pub(super) async fn listed_control_group(
        &self,
        unit_path: &OwnedObjectPath,
    ) -> Result<String, SystemdTransientUnitTransportError> {
        let service = ServiceProxy::builder(&self.connection)
            .path(unit_path.clone())
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(SystemdTransientUnitTransportError::ServiceProxy)?;
        let cgroup = service.control_group().await;
        cgroup.map_err(SystemdTransientUnitTransportError::CgroupReadback)
    }

    /// Remove a listed unit without a cgroup when it is inactive or failed:
    /// reset a failed unit, then observe it absent.
    async fn remove_cgroupless(
        &self,
        unit_name: &TransientServiceUnitName,
        unit_path: &OwnedObjectPath,
        deadline: Instant,
    ) -> Result<(), SystemdAttemptUnitTeardownError> {
        let failed = self.cgroupless_failed(unit_name, unit_path).await;
        let proxy = ManagerProxy::new(&self.connection).await;
        let removed = match failed {
            Ok(true) => remove_with_proxy(proxy, unit_name.clone(), deadline).await,
            Ok(false) => wait_with_proxy(proxy, unit_name.clone())
                .await
                .map_err(SystemdAttemptUnitTeardownError::Transport),
            Err(error) => Err(SystemdAttemptUnitTeardownError::Transport(error)),
        };
        removed.map(drop)
    }

    /// Whether the listed unit without a cgroup is failed (`true`) or
    /// inactive (`false`); any other state, another object or a cgroup that
    /// appeared is refused.
    async fn cgroupless_failed(
        &self,
        unit_name: &TransientServiceUnitName,
        unit_path: &OwnedObjectPath,
    ) -> Result<bool, SystemdTransientUnitTransportError> {
        let current = self.unit_path_of(unit_name).await?;
        if current != *unit_path {
            return Err(SystemdTransientUnitTransportError::CgroupUnitMismatch);
        }
        let unit = UnitProxy::builder(&self.connection)
            .path(unit_path.clone())
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(SystemdTransientUnitTransportError::ServiceProxy)?;
        let state = unit.active_state().await.map_err(|source| {
            SystemdTransientUnitTransportError::PropertyReadback {
                property: "ActiveState",
                source: Box::new(source),
            }
        })?;
        let failed = match state.as_str() {
            "failed" => true,
            "inactive" => false,
            _ => return Err(SystemdTransientUnitTransportError::CgrouplessUnitActive),
        };
        // A unit that started meanwhile has a cgroup again.
        let cgroup = self.listed_control_group(unit_path).await?;
        cgroup
            .is_empty()
            .then_some(failed)
            .ok_or(SystemdTransientUnitTransportError::CgroupUnitMismatch)
    }
}

async fn remove_with_proxy(
    proxy: Result<ManagerProxy<'_>, zbus::Error>,
    name: TransientServiceUnitName,
    deadline: Instant,
) -> Result<SystemdAttemptUnitAbsenceObservation, SystemdAttemptUnitTeardownError> {
    let proxy = match proxy {
        Ok(proxy) => proxy,
        Err(error) => {
            return Err(SystemdAttemptUnitTeardownError::Transport(
                SystemdTransientUnitTransportError::Proxy(error),
            ));
        }
    };
    let reset = match proxy.reset_failed_unit(name.as_str().to_owned()).await {
        Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == NO_SUCH_UNIT => Ok(()),
        result => result,
    };
    if let Err(error) = reset {
        return Err(SystemdAttemptUnitTeardownError::ResetFailed(error));
    }
    if Instant::now() >= deadline {
        return Err(SystemdAttemptUnitTeardownError::DeadlineElapsed);
    }
    let observed = wait_with_proxy(Ok(proxy), name).await.map_err(Into::into);
    observed
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
#[cfg(test)]
pub use tests::cases::{
    Fixture as TeardownFixture, ManagerCalls as TeardownManagerCalls, Reset as TeardownReset,
    Stop as TeardownStop,
};

fn diag_dump(unit: &str) {
    let path = format!("/sys/fs/cgroup/system.slice/{unit}");
    for name in ["cgroup.procs", "cgroup.events", "cgroup.type"] {
        crate::report(&format!(
            "diag {name}: {:?}",
            std::fs::read_to_string(format!("{path}/{name}"))
        ));
    }
    if let Ok(procs) = std::fs::read_to_string(format!("{path}/cgroup.procs")) {
        for pid in procs.lines() {
            for file in ["comm", "stat", "wchan", "cmdline"] {
                crate::report(&format!(
                    "diag pid {pid} {file}: {:?}",
                    std::fs::read(format!("/proc/{pid}/{file}"))
                        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                ));
            }
            crate::report(&format!(
                "diag pid {pid} status: {:?}",
                std::fs::read_to_string(format!("/proc/{pid}/status")).map(|text| text
                    .lines()
                    .filter(|line| line.starts_with("State")
                        || line.starts_with("Sig")
                        || line.starts_with("PPid"))
                    .collect::<Vec<_>>()
                    .join("|"))
            ));
        }
    }
    for args in [
        vec![
            "show",
            unit,
            "-p",
            "ActiveState,SubState,ControlPID,MainPID,Result,ExecStopPost,KillMode,NRestarts",
        ],
        vec!["list-jobs"],
    ] {
        crate::report(&format!(
            "diag systemctl {args:?}: {:?}",
            std::process::Command::new("/run/current-system/sw/bin/systemctl")
                .args(&args)
                .output()
                .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        ));
    }
}

pub(super) fn diag_mark(label: &str, deadline: Instant) {
    crate::report(&format!(
        "diag mark {label} remaining_ms={:?}",
        deadline
            .checked_duration_since(Instant::now())
            .map(|left| left.as_millis())
    ));
}
