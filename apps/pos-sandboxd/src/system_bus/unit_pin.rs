//! The attempt unit's pin and the evidence read around its release and exit
//! (ADR-069 R9 §4.6.6, §4.6.7 and the watchdog anchor of §4.6.5).
//!
//! With systemd's default garbage collection a successful transient service
//! is unloaded once unreferenced, taking its `Result`, `ExecMainCode` and
//! `ExecMainStatus` with it. The provider therefore references the unit with
//! `RefUnit` before its cgroup is bound, reads the result after exit, and
//! releases it with `UnrefUnit` before teardown. All three calls, and the
//! activation-time read, go over the transport's single retained
//! connection: systemd tracks the reference by that client's bus name, so a
//! lost connection drops the pin and the result is then missing evidence,
//! never read again elsewhere.

use std::fs::File;
use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;
use zbus::{proxy::CacheProperties, OwnedObjectPath};
use zbus_systemd::systemd1::{ManagerProxy, UnitProxy};

use super::unit_result::past_main_phase;
use super::{
    SystemdTransientUnitTransport, SystemdTransientUnitTransportError, SystemdUnitResultError,
    SystemdUnitResultObservation, SystemdVerifiedStart, TransientServiceUnitName,
};
use crate::{
    BoundAttemptCgroup, ReleaseResources, TerminalResources, TerminalServiceError, WorkUsage,
};

const NANOSECONDS_PER_MICROSECOND: u64 = 1_000;
/// How often an unsettled unit's result is read again.
const SETTLE_POLL: Duration = Duration::from_millis(10);

type TransportResult<T> = Result<T, SystemdTransientUnitTransportError>;

impl SystemdTransientUnitTransport {
    /// Reference the unit, then run `bind`. A failed `bind` releases the
    /// reference again, best effort: nothing will read the unit's result. So
    /// does a reference or a `bind` that is cut off or dropped: `RefUnit`
    /// may have been sent with its reply never awaited, and releasing a unit
    /// that was not referenced is harmless. Every release runs once, on a
    /// task over the same connection, so cutting off the wait for it neither
    /// leaks the pin nor repeats the release.
    pub(crate) async fn pinned<T>(
        &self,
        unit: &TransientServiceUnitName,
        bind: impl Future<Output = TransportResult<T>>,
    ) -> TransportResult<T> {
        let mut guard = PinGuard(Some((self.connection.clone(), unit.clone())));
        if let Err(refused) = pin_with(ManagerProxy::new(&self.connection).await, unit).await {
            guard.disarm();
            return Err(refused);
        }
        let bound = bind.await;
        let release = if bound.is_err() {
            guard.release()
        } else {
            None
        };
        if let Some(release) = release {
            release.await.ok();
        }
        guard.disarm();
        bound
    }

    /// Release the unit's reference.
    pub(crate) async fn unpin(&self, unit: &TransientServiceUnitName) -> TransportResult<()> {
        unpin_with(ManagerProxy::new(&self.connection).await, unit).await
    }

    /// The unit's activation time, then the bound cgroup's baseline counters
    /// and effective kernel limits.
    pub(crate) async fn release_resources(
        &self,
        started: &SystemdVerifiedStart,
        cgroup: &BoundAttemptCgroup,
    ) -> TransportResult<(u64, ReleaseResources)> {
        let unit = UnitProxy::builder(&self.connection)
            .path(started.unit_path.clone())
            .cache_properties(CacheProperties::No)
            .build()
            .await;
        let activated = activated_with(unit).await?;
        let baseline = cgroup.capture_limit_events()?;
        let effective = cgroup.read_effective_limits()?;
        Ok((
            activated,
            ReleaseResources::new(activated, baseline, effective),
        ))
    }

    /// Whether the unit's main phase has ended: its `SubState` is `stop-post` or a later one.
    ///
    /// The unit is looked up by name through the manager, so a unit that is gone is an error and
    /// not an answer.
    pub(crate) async fn main_phase_ended(
        &self,
        unit: &TransientServiceUnitName,
    ) -> TransportResult<bool> {
        // The proxies are built on every call and not reused: it polls every 10 ms like the cgroup
        // observation, its measured cost is unknown, and reuse needs a cache on the transport,
        // whose struct literal many tests build by hand.
        let path = unit_path_with_proxy(ManagerProxy::new(&self.connection).await, unit).await?;
        let proxy = UnitProxy::builder(&self.connection)
            .path(path)
            .cache_properties(CacheProperties::No)
            .build()
            .await;
        let state = sub_state_with_proxy(proxy).await?;
        Ok(past_main_phase(&state))
    }

    /// The terminal evidence of the exited `unit`, before teardown: its
    /// cgroup counters, its `/work` usage, its settled result and the release
    /// of its pin, in that order; then the `ExecStopPost=` hold is ended.
    ///
    /// `started` is the verified start and the `InvocationID` the frozen
    /// kernel observation recorded, which the result must belong to. It is
    /// `None` when either is unknown; the result is then missing. An
    /// unsettled result is read again until `settle_by`.
    pub(crate) async fn conclude(
        &self,
        unit: &TransientServiceUnitName,
        started: Option<(&SystemdVerifiedStart, [u8; 16])>,
        cgroup: &BoundAttemptCgroup,
        work: Option<File>,
        settle_by: Instant,
    ) -> TerminalResources {
        let terminal = cgroup.capture_limit_events();
        // The `/work` handle is consumed by `work-after` and closed here,
        // before the result read, the unpin and the later `StopUnit`
        // (ADR-069 R15 §3.6 item 3, N9).
        let work_after = work.map(|work| WorkUsage::observe(&work));
        let service = self.settled_result(started, settle_by).await;
        let unpinned = self.unpin(unit).await;
        // Everything the hold kept the cgroup for was read. Ending it lets systemd finish the
        // unit now and not at the hold's own bound. A cgroup that is already gone, or a kill that
        // fails, changes nothing here: the terminal cleanup stops the unit and escalates itself.
        end_hold(cgroup, &service);
        TerminalResources::new(terminal, work_after, service, unpinned)
    }

    /// The unit's result once it settled, or the last failure at `settle_by`.
    ///
    /// A result that is not settled yet, or whose state changed between its two snapshots (the
    /// unit moved from `deactivating` to `inactive`), is read again.
    async fn settled_result(
        &self,
        started: Option<(&SystemdVerifiedStart, [u8; 16])>,
        settle_by: Instant,
    ) -> Result<SystemdUnitResultObservation, TerminalServiceError> {
        let Some((started, invocation)) = started else {
            return Err(TerminalServiceError::Unstarted);
        };
        let mut read = self.read_unit_result(started, invocation).await;
        while matches!(
            read,
            Err(SystemdUnitResultError::NotSettled { .. } | SystemdUnitResultError::StateChanged)
        ) && !settle_by
            .saturating_duration_since(Instant::now())
            .is_zero()
        {
            tokio::time::sleep(SETTLE_POLL).await;
            read = self.read_unit_result(started, invocation).await;
        }
        read.map_err(TerminalServiceError::from)
    }
}

/// Resolve the unit path from the manager at the D-Bus boundary.
async fn unit_path_with_proxy(
    proxy: zbus::Result<ManagerProxy<'_>>,
    unit: &TransientServiceUnitName,
) -> TransportResult<OwnedObjectPath> {
    proxy
        .map_err(SystemdTransientUnitTransportError::Proxy)?
        .get_unit(unit.as_str().to_owned())
        .await
        .map_err(SystemdTransientUnitTransportError::UnitLookup)
}

/// Read the unit's `SubState` while preserving its transport error category.
async fn sub_state_with_proxy(proxy: zbus::Result<UnitProxy<'_>>) -> TransportResult<String> {
    proxy
        .map_err(SystemdTransientUnitTransportError::ServiceProxy)?
        .sub_state()
        .await
        .map_err(
            |source| SystemdTransientUnitTransportError::PropertyReadback {
                property: "SubState",
                source: Box::new(source),
            },
        )
}

/// End the `ExecStopPost=` hold of `cgroup` when the result read says it may still run.
fn end_hold(
    cgroup: &BoundAttemptCgroup,
    service: &Result<SystemdUnitResultObservation, TerminalServiceError>,
) {
    if hold_may_run(service) {
        cgroup.kill_all().ok();
    }
}

/// Whether the `ExecStopPost=` hold may still run, given the unit's result read: the unit is
/// `deactivating`, or the read failed in a way that says nothing about the unit. A unit that is
/// `inactive` or `failed` holds nothing, and a unit still in its main phase is not ended here.
fn hold_may_run(service: &Result<SystemdUnitResultObservation, TerminalServiceError>) -> bool {
    match service {
        Ok(observed) => observed.active_state() == "deactivating",
        Err(TerminalServiceError::Read(SystemdUnitResultError::NotSettled { .. })) => false,
        Err(_) => true,
    }
}

/// A reference whose request or `bind` has not finished; dropped armed, it
/// is released by a task on the connection that took it.
struct PinGuard(Option<(zbus::Connection, TransientServiceUnitName)>);

impl PinGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }

    /// Release the reference now, once, from a task that outlives whoever
    /// awaits it.
    fn release(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        match (self.0.take(), tokio::runtime::Handle::try_current()) {
            (Some((connection, unit)), Ok(runtime)) => Some(runtime.spawn(async move {
                unpin_with(ManagerProxy::new(&connection).await, &unit)
                    .await
                    .ok();
            })),
            _ => None,
        }
    }
}

impl Drop for PinGuard {
    fn drop(&mut self) {
        drop(self.release());
    }
}

async fn pin_with(
    proxy: zbus::Result<ManagerProxy<'_>>,
    unit: &TransientServiceUnitName,
) -> TransportResult<()> {
    let proxy = proxy.map_err(SystemdTransientUnitTransportError::Proxy)?;
    // Bound to a local so the call's temporaries drop before `proxy` (the
    // tail-expression drop order that Rust 2024 changes).
    let referenced = proxy
        .ref_unit(unit.as_str().to_owned())
        .await
        .map_err(SystemdTransientUnitTransportError::UnitRef);
    referenced
}

async fn unpin_with(
    proxy: zbus::Result<ManagerProxy<'_>>,
    unit: &TransientServiceUnitName,
) -> TransportResult<()> {
    let proxy = proxy.map_err(SystemdTransientUnitTransportError::Proxy)?;
    // Bound to a local for the same drop order as `pin_with`.
    let released = proxy
        .unref_unit(unit.as_str().to_owned())
        .await
        .map_err(SystemdTransientUnitTransportError::UnitUnref);
    released
}

/// `ActiveEnterTimestampMonotonic` in nanoseconds; zero is no activation.
async fn activated_with(unit: zbus::Result<UnitProxy<'_>>) -> TransportResult<u64> {
    let unit = unit.map_err(SystemdTransientUnitTransportError::ServiceProxy)?;
    let microseconds = unit
        .active_enter_timestamp_monotonic()
        .await
        .map_err(
            |source| SystemdTransientUnitTransportError::PropertyReadback {
                property: "ActiveEnterTimestampMonotonic",
                source: Box::new(source),
            },
        )?;
    microseconds
        .checked_mul(NANOSECONDS_PER_MICROSECOND)
        .filter(|&nanoseconds| nanoseconds != 0)
        .ok_or(SystemdTransientUnitTransportError::ActivationUnset)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
