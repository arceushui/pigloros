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
use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;

use tokio::time::Instant;
use zbus::proxy::CacheProperties;
use zbus::OwnedObjectPath;
use zbus_systemd::systemd1::{ManagerProxy, ServiceProxy, UnitProxy};

use super::unit_result::monotonic_ns;
use super::{
    SystemdTransientUnitTransport, SystemdTransientUnitTransportError, SystemdUnitResultError,
    SystemdUnitResultObservation, SystemdVerifiedStart, TransientServiceUnitName,
};
use crate::{
    BoundAttemptCgroup, ReleaseResources, RunningObservation, TerminalResources,
    TerminalServiceError, WorkUsage,
};

const NANOSECONDS_PER_MICROSECOND: u64 = 1_000;
/// How often an unsettled unit's result is read again.
const SETTLE_POLL: Duration = Duration::from_millis(10);
/// How long the manager has to answer the reads of the held unit's control process; a caller
/// under a shorter bound cuts the read off first.
const CONTROL_PID_READ_BOUND: Duration = Duration::from_secs(2);
/// How long the manager has to answer the release of the unit's reference.
const UNPIN_BOUND: Duration = Duration::from_secs(1);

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

    /// Release the unit's reference, which fails when the manager does not answer within `bound`.
    async fn unpin_within(
        &self,
        unit: &TransientServiceUnitName,
        bound: Duration,
    ) -> TransportResult<()> {
        tokio::time::timeout(bound, self.unpin(unit))
            .await
            .unwrap_or_else(|_elapsed| {
                Err(SystemdTransientUnitTransportError::UnitUnref(
                    zbus::Error::Failure("the manager did not answer".to_owned()),
                ))
            })
    }

    /// The unit's activation time, then the bound cgroup's baseline counters
    /// and effective kernel limits.
    pub(crate) async fn release_resources(
        &self,
        started: &SystemdVerifiedStart,
        cgroup: &BoundAttemptCgroup,
    ) -> TransportResult<(u64, ReleaseResources)> {
        let (activated, runtime_timeout) = self.activation_and_timeout(started, cgroup).await?;
        let running = self.observe_running(started).await;
        let baseline = cgroup.capture_limit_events()?;
        let effective = cgroup.read_effective_limits()?;
        Ok((
            activated,
            ReleaseResources::new(activated, baseline, effective, running)
                .with_runtime_timeout(Some(runtime_timeout)),
        ))
    }

    async fn activation_and_timeout(
        &self,
        started: &SystemdVerifiedStart,
        cgroup: &BoundAttemptCgroup,
    ) -> TransportResult<(u64, crate::RunningTimeoutWitness)> {
        let unit = UnitProxy::builder(&self.connection)
            .path(started.unit_path.clone())
            .cache_properties(CacheProperties::No)
            .build()
            .await;
        let activated = activated_with(unit).await?;
        let invocation = cgroup
            .invocation_id()
            .ok_or(SystemdTransientUnitTransportError::InvocationIdMalformed)?;
        let running = self
            .read_running_timeout_witness(started, invocation)
            .await
            .map_err(SystemdTransientUnitTransportError::RunningTimeout)?
            .ok_or(SystemdTransientUnitTransportError::NoRunningTimeoutWitness)?;
        Ok((activated, running))
    }

    /// The unit's `active` and `running` state with the monotonic times around the reads.
    async fn observe_running(&self, started: &SystemdVerifiedStart) -> Option<RunningObservation> {
        let began = monotonic_ns();
        let unit = UnitProxy::builder(&self.connection)
            .path(started.unit_path.clone())
            .cache_properties(CacheProperties::No)
            .build()
            .await;
        running_observation(unit, began).await
    }

    /// The control process of the unit's `ExecStopPost` helper while the unit is held in it.
    pub(crate) async fn control_pid(&self, unit: &TransientServiceUnitName) -> Option<NonZeroU32> {
        self.control_pid_within(unit, CONTROL_PID_READ_BOUND).await
    }

    /// The control process read, unreadable when the manager does not answer within `bound`.
    async fn control_pid_within(
        &self,
        unit: &TransientServiceUnitName,
        bound: Duration,
    ) -> Option<NonZeroU32> {
        tokio::time::timeout(bound, self.read_control_pid(unit))
            .await
            .ok()
            .flatten()
    }

    async fn read_control_pid(&self, unit: &TransientServiceUnitName) -> Option<NonZeroU32> {
        let manager = ManagerProxy::new(&self.connection).await;
        let path = unit_path(manager, unit.as_str().to_owned()).await?;
        let state = UnitProxy::builder(&self.connection)
            .path(path.clone())
            .cache_properties(CacheProperties::No)
            .build()
            .await;
        let service = ServiceProxy::builder(&self.connection)
            .path(path)
            .cache_properties(CacheProperties::No)
            .build()
            .await;
        held_control_pid(state, service).await
    }

    /// The terminal evidence of the exited `unit`, before teardown: its
    /// cgroup counters, its `/work` usage, its settled result and the release
    /// of its pin, in that order.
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
        let held = self.control_pid(unit).await;
        let mut work = work;
        let mut work_after = None;
        // The `/work` handle is consumed by `work-after` and closed here,
        // before the result read, the unpin and the later `StopUnit`
        // (ADR-069 R15 §3.6 item 3, N9).
        let mut read_work = || work.take().map(|work| WorkUsage::observe(&work));
        let terminal = held.map_or_else(
            || cgroup.capture_limit_events(),
            |control_pid| {
                cgroup
                    .capture_terminal_events(control_pid, || work_after = read_work())
                    .map(|(snapshot, ())| snapshot)
            },
        );
        let work_after = work_after.or_else(read_work);
        let service = self.settled_result(started, settle_by).await;
        let unpinned = self.unpin_within(unit, UNPIN_BOUND).await;
        TerminalResources::new(terminal, work_after, service, unpinned)
    }

    /// Read the settled result before `settle_by`, including time spent on the bus.
    pub(crate) async fn settled_result(
        &self,
        started: Option<(&SystemdVerifiedStart, [u8; 16])>,
        settle_by: Instant,
    ) -> Result<SystemdUnitResultObservation, TerminalServiceError> {
        let Some((started, invocation)) = started else {
            return Err(TerminalServiceError::Unstarted);
        };
        let read =
            tokio::time::timeout_at(settle_by, self.read_until_settled(started, invocation)).await;
        accept_settled_result(read.ok(), Instant::now(), settle_by)
    }

    async fn read_until_settled(
        &self,
        started: &SystemdVerifiedStart,
        invocation: [u8; 16],
    ) -> Result<SystemdUnitResultObservation, SystemdUnitResultError> {
        #[cfg(feature = "test-support")]
        crate::lag_probe::start();
        #[cfg(feature = "test-support")]
        let mut reads = SettledReads::new(started.unit_name().as_str());
        loop {
            #[cfg(feature = "test-support")]
            let read_began = Instant::now();
            let read = self.read_unit_result(started, invocation).await;
            let unsettled = matches!(
                read,
                Err(SystemdUnitResultError::NotSettled { .. }
                    | SystemdUnitResultError::StateChanged)
            );
            #[cfg(feature = "test-support")]
            reads.read(read_began.elapsed(), unsettled);
            if !unsettled {
                return read;
            }
            tokio::time::sleep(SETTLE_POLL).await;
        }
    }
}

/// Test-support: the settled-result reads of one unit, reported once when
/// the read loop ends or is cancelled by its deadline.
#[cfg(feature = "test-support")]
struct SettledReads {
    unit: String,
    began: Instant,
    reads: u32,
    slowest: Duration,
    last_unsettled: Option<Duration>,
}

#[cfg(feature = "test-support")]
impl SettledReads {
    fn new(unit: &str) -> Self {
        Self {
            unit: unit.to_owned(),
            began: Instant::now(),
            reads: 0,
            slowest: Duration::ZERO,
            last_unsettled: None,
        }
    }

    fn read(&mut self, took: Duration, unsettled: bool) {
        self.reads += 1;
        self.slowest = self.slowest.max(took);
        if unsettled {
            self.last_unsettled = Some(self.began.elapsed());
        }
    }
}

#[cfg(feature = "test-support")]
impl Drop for SettledReads {
    fn drop(&mut self) {
        crate::report(&format!(
            "terminal-capture timing: unit {} settled reads {} over {:?} slowest {:?} \
             last unsettled at {:?}",
            self.unit,
            self.reads,
            self.began.elapsed(),
            self.slowest,
            self.last_unsettled
        ));
    }
}

fn accept_settled_result(
    read: Option<Result<SystemdUnitResultObservation, SystemdUnitResultError>>,
    completed_at: Instant,
    settle_by: Instant,
) -> Result<SystemdUnitResultObservation, TerminalServiceError> {
    read.filter(|_| completed_at < settle_by)
        .ok_or(TerminalServiceError::SettleDeadline)?
        .map_err(TerminalServiceError::from)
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

/// The object path of `name`, when the manager is available and has the unit loaded.
async fn unit_path(
    manager: zbus::Result<ManagerProxy<'_>>,
    name: String,
) -> Option<OwnedObjectPath> {
    match manager {
        Ok(manager) => manager.get_unit(name).await.ok(),
        Err(_) => None,
    }
}

/// The `active` and `running` observation of `unit`, begun at `began`.
async fn running_observation(
    unit: zbus::Result<UnitProxy<'_>>,
    began: u64,
) -> Option<RunningObservation> {
    let Ok(unit) = unit else {
        return None;
    };
    let running = matches!(
        (
            unit.active_state().await.as_deref(),
            unit.sub_state().await.as_deref()
        ),
        (Ok("active"), Ok("running"))
    );
    let checked = monotonic_ns();
    running
        .then(|| NonZeroU64::new(began).zip(NonZeroU64::new(checked)))
        .flatten()
        .map(|(started_at_ns, checked_at_ns)| RunningObservation {
            started_at_ns,
            checked_at_ns,
        })
}

/// The control process of a unit held in `stop-post`.
async fn held_control_pid(
    state: zbus::Result<UnitProxy<'_>>,
    service: zbus::Result<ServiceProxy<'_>>,
) -> Option<NonZeroU32> {
    let (Ok(state), Ok(service)) = (state, service) else {
        return None;
    };
    let held = matches!(
        (
            state.active_state().await.as_deref(),
            state.sub_state().await.as_deref()
        ),
        (Ok("deactivating"), Ok("stop-post"))
    );
    if !held {
        return None;
    }
    let read = service.control_pid().await;
    read.ok().and_then(NonZeroU32::new)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
