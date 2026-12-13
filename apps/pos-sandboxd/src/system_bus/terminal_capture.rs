//! Read-only observations that bracket the original cgroup's terminal snapshot.

use std::fs::File;
use std::future::Future;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::future::ready;
use futures_util::TryFutureExt as _;
use pos_reference::sandbox_provider_protocol::WATCHDOG_GRACE_NS;
use tokio::time::timeout_at;

use crate::{
    AdmittedAttempt, AttemptCgroupError, AttemptCleanupDeadlines, AttemptLimitEventSnapshot,
    BoundAttemptCgroup, CleanupBudget, KernelIdentity, KernelObservationError, LauncherFacts,
    MainProcess, ObservedUnit, ReleaseOutcome, SystemdStopPostObservation,
    SystemdTransientUnitTransport, SystemdUnitResultError, SystemdVerifiedStart, UnitCgroup,
    WorkUsage,
};

const HELPER_EXEC_POLL: Duration = Duration::from_millis(10);
const TERMINAL_CAPTURE_BUDGET: Duration = Duration::from_nanos(WATCHDOG_GRACE_NS);
/// The minimum time the service result gets after the earlier settle steps.
const RESULT_RESERVE: Duration = Duration::from_millis(500);
/// The minimum time the unpin gets after the service result.
const UNPIN_RESERVE: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StopPostState {
    Pending,
    Observed(SystemdStopPostObservation),
    Ended,
}

/// The cleanup schedule starts at the first post-release stop request,
/// enforcement expiry while awaiting the helper, or capture handoff. The
/// lifecycle keeps it until teardown.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TerminalDeadlines {
    anchor: Instant,
    cleanup: AttemptCleanupDeadlines,
    terminal_ceiling: Instant,
}

impl TerminalDeadlines {
    pub(crate) fn bounded(anchor: Instant, budget: CleanupBudget, ceiling: Instant) -> Self {
        Self {
            anchor,
            cleanup: budget.deadlines(anchor.into()),
            terminal_ceiling: ceiling,
        }
    }

    pub(crate) fn helper_cutoff(self) -> Option<Instant> {
        let cutoff = self.latest_terminal_time();
        let grace = self.cleanup.shutdown().grace().into_std();
        [
            cutoff.saturating_duration_since(self.anchor),
            grace.saturating_duration_since(cutoff),
        ]
        .into_iter()
        .all(|gap| !gap.is_zero())
        .then_some(cutoff)
    }

    pub(crate) fn capture_cutoff(self, started: Instant) -> Option<Instant> {
        let budget_cutoff = started
            .checked_add(TERMINAL_CAPTURE_BUDGET)
            .unwrap_or(started);
        let cutoff = budget_cutoff.min(self.latest_terminal_time());
        (started < cutoff && cutoff < self.cleanup.shutdown().grace().into_std()).then_some(cutoff)
    }

    pub(crate) fn handoff_cutoff(self, start: Instant, earlier: Instant) -> Instant {
        self.half_grace_after(start)
            .min(earlier)
            .min(self.terminal_ceiling)
    }

    /// The end point of the service result: `settle_by`, or the reserve after
    /// `now` when the earlier steps left less, never past the midpoint between
    /// `settle_by` and the earlier of the terminal ceiling and the shutdown
    /// grace, so the abort that follows a failure keeps part of the window.
    pub(crate) fn result_cutoff(self, settle_by: Instant, now: Instant) -> Instant {
        self.extended_end(settle_by, (settle_by, now), RESULT_RESERVE)
    }

    /// The end point of the unpin after the result: `result_by`, or the
    /// reserve after `now`, under the same cap as the result, so near the cap
    /// it can get less than the reserve.
    pub(crate) fn unpin_cutoff(
        self,
        settle_by: Instant,
        (result_by, now): (Instant, Instant),
    ) -> Instant {
        self.extended_end(settle_by, (result_by, now), UNPIN_RESERVE)
    }

    fn extended_end(
        self,
        settle_by: Instant,
        (floor, now): (Instant, Instant),
        reserve: Duration,
    ) -> Instant {
        let hard = self
            .terminal_ceiling
            .min(self.cleanup.shutdown().grace().into_std());
        let cap = settle_by + hard.saturating_duration_since(settle_by) / 2;
        floor.max(now + reserve).min(cap)
    }

    pub(crate) fn abort_cutoff(self, start: Instant, earlier: Instant) -> Instant {
        self.half_grace_after(start).min(earlier)
    }

    pub(crate) const fn cleanup(self) -> AttemptCleanupDeadlines {
        self.cleanup
    }

    fn half_grace_after(self, start: Instant) -> Instant {
        start
            + self
                .cleanup
                .shutdown()
                .grace()
                .into_std()
                .saturating_duration_since(start)
                / 2
    }

    fn latest_terminal_time(self) -> Instant {
        self.half_grace_after(self.anchor)
            .min(self.terminal_ceiling)
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum TerminalCaptureError {
    #[error("terminal capture is missing the released invocation or its original cgroup")]
    ReleasedInvocation,
    #[error("the stop-post helper, state or service result changed during terminal capture")]
    Changed,
    #[error("terminal capture reached its deadline")]
    Deadline,
    #[error("the terminal capture observer stopped unexpectedly")]
    Observer(#[source] tokio::task::JoinError),
    #[error("the retained /work handle could not be duplicated")]
    RetainWork(#[source] std::io::Error),
    #[error("the terminal capture time could not be represented")]
    Clock(#[source] std::io::Error),
    #[error("the Local proxy failed before terminal capture took custody")]
    ProxyFailed,
    #[error("the main process kill was not acknowledged")]
    MainKillUnacknowledged,
    #[error("the released timeout has no complete manager proof")]
    TimeoutProof,
    #[error(transparent)]
    Local(#[from] crate::ServeError),
    #[error(transparent)]
    Settled(#[from] crate::TerminalServiceError),
    #[error(transparent)]
    Unpin(#[from] crate::SystemdTransientUnitTransportError),
    #[error(transparent)]
    Manager(#[from] SystemdUnitResultError),
    #[error(transparent)]
    Process(#[from] KernelObservationError),
    #[error(transparent)]
    Cgroup(#[from] AttemptCgroupError),
}

pub(crate) struct VerifiedTerminalHelper {
    manager: SystemdTransientUnitTransport,
    started: SystemdVerifiedStart,
    invocation: [u8; 16],
    observation: SystemdStopPostObservation,
    kernel: Arc<TerminalKernel>,
}

pub(crate) enum TerminalHelperState {
    Pending,
    Held(VerifiedTerminalHelper),
    Ended,
}

struct TerminalKernel {
    launcher: LauncherFacts,
    helper: MainProcess,
    cgroup: BoundAttemptCgroup,
    work: Option<File>,
}

impl VerifiedTerminalHelper {
    pub(crate) async fn capture(
        self,
        cutoff: Instant,
    ) -> Result<TerminalSnapshot, TerminalCaptureError> {
        let observation = self.observation;
        let (terminal, work_after) =
            read_terminal_events(Arc::clone(&self.kernel), observation, cutoff).await?;
        self.recheck(cutoff).await?;
        let checked_at = checked_from(crate::launcher::clock::monotonic_ns());
        let kernel = self.kernel;
        let verified = Arc::clone(&kernel);
        let checked = kernel_read(cutoff, move || verified.check(observation)).await;
        checked.and(checked_at).map(|checked_at| TerminalSnapshot {
            terminal,
            work_after,
            observation,
            checked_at,
            kernel,
        })
    }

    async fn recheck(&self, cutoff: Instant) -> Result<(), TerminalCaptureError> {
        let observed = by(
            cutoff,
            self.manager
                .read_stop_post_state(&self.started, self.invocation),
        )
        .await??;
        if observed == StopPostState::Observed(self.observation) {
            Ok(())
        } else {
            Err(TerminalCaptureError::Changed)
        }
    }
}

impl TerminalKernel {
    fn check(&self, observation: SystemdStopPostObservation) -> Result<(), TerminalCaptureError> {
        self.cgroup.require_sole_process(observation.control_pid)?;
        self.helper.verify_helper_executable(&self.launcher)?;
        Ok(())
    }
}

/// The readings may be used only after the lifecycle observes helper retirement.
pub(crate) struct TerminalSnapshot {
    terminal: AttemptLimitEventSnapshot,
    work_after: Option<WorkUsage>,
    observation: SystemdStopPostObservation,
    checked_at: NonZeroU64,
    kernel: Arc<TerminalKernel>,
}

impl TerminalSnapshot {
    /// Retire only the process proved by the final observation. This method
    /// signals synchronously so a discarded observer can never signal a helper.
    pub(crate) async fn retire(
        self,
        cutoff: Instant,
    ) -> Result<RetiredTerminalSnapshot, TerminalCaptureError> {
        if Instant::now() >= cutoff {
            return Err(TerminalCaptureError::Deadline);
        }
        self.kernel.helper.retire_helper()?;
        let waited = by(cutoff, async {
            self.kernel
                .helper
                .wait_for_helper_exit()
                .await
                .map(|()| Instant::now())
        })
        .await;
        waited
            .and_then(|retired_at| retired_at.map_err(Into::into))
            .map(|retired_at| RetiredTerminalSnapshot {
                terminal: self.terminal,
                work_after: self.work_after,
                basis: TerminalCaptureBasis::StopPost(self.observation),
                checked_at: self.checked_at,
                retired_at,
            })
    }
}

pub(crate) struct RetiredTerminalSnapshot {
    pub(crate) terminal: AttemptLimitEventSnapshot,
    pub(crate) work_after: Option<WorkUsage>,
    pub(crate) basis: TerminalCaptureBasis,
    pub(crate) checked_at: NonZeroU64,
    pub(crate) retired_at: Instant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TerminalCaptureBasis {
    StopPost(SystemdStopPostObservation),
    PopulatedZero,
}

impl TerminalCaptureBasis {
    pub(crate) const fn stop_post(self) -> Option<SystemdStopPostObservation> {
        match self {
            Self::StopPost(observation) => Some(observation),
            Self::PopulatedZero => None,
        }
    }
}

pub(crate) async fn prove_empty(
    original: &BoundAttemptCgroup,
    cutoff: Instant,
) -> Result<(), TerminalCaptureError> {
    prove_retained_empty(
        original.retain_for_observation().map_err(Into::into),
        cutoff,
    )
    .await
}

pub(crate) async fn capture_plain_terminal(
    cgroup: &BoundAttemptCgroup,
    work: Option<&File>,
    deadlines: TerminalDeadlines,
) -> Result<(RetiredTerminalSnapshot, Instant), TerminalCaptureError> {
    let cutoff = deadlines
        .capture_cutoff(Instant::now())
        .ok_or(TerminalCaptureError::Deadline);
    ready(cutoff)
        .and_then(|cutoff| observe_plain_terminal(cgroup, work, cutoff))
        .await
}

async fn observe_plain_terminal(
    cgroup: &BoundAttemptCgroup,
    work: Option<&File>,
    cutoff: Instant,
) -> Result<(RetiredTerminalSnapshot, Instant), TerminalCaptureError> {
    let prepared = cgroup
        .retain_for_observation()
        .map_err(TerminalCaptureError::from)
        .and_then(|retained| retain_work(work, File::try_clone).map(|work| (retained, work)));
    prove_empty(cgroup, cutoff)
        .and_then(|()| ready(prepared))
        .and_then(|(retained, work)| {
            kernel_read(cutoff, move || observe_plain(retained, work.as_ref()))
        })
        .await
        .and_then(|(terminal, work_after)| {
            checked_from(crate::launcher::clock::monotonic_ns()).map(|checked_at| {
                (
                    RetiredTerminalSnapshot {
                        terminal,
                        work_after,
                        basis: TerminalCaptureBasis::PopulatedZero,
                        checked_at,
                        retired_at: Instant::now(),
                    },
                    cutoff,
                )
            })
        })
}

fn observe_plain(
    mut cgroup: BoundAttemptCgroup,
    work: Option<&File>,
) -> Result<(AttemptLimitEventSnapshot, Option<WorkUsage>), TerminalCaptureError> {
    cgroup
        .observe_empty()
        .map_err(TerminalCaptureError::from)
        .and_then(|_| {
            cgroup
                .capture_limit_events()
                .map_err(TerminalCaptureError::from)
        })
        .and_then(|terminal| {
            work.map(WorkUsage::observe)
                .transpose()
                .map_err(TerminalCaptureError::from)
                .map(|work_after| (terminal, work_after))
        })
        .and_then(|observed| {
            cgroup
                .observe_empty()
                .map_err(TerminalCaptureError::from)
                .map(|_| observed)
        })
}

async fn prove_retained_empty(
    retained: Result<BoundAttemptCgroup, TerminalCaptureError>,
    cutoff: Instant,
) -> Result<(), TerminalCaptureError> {
    by(cutoff, poll_empty(retained?, cutoff)).await?
}

async fn poll_empty(
    mut cgroup: BoundAttemptCgroup,
    cutoff: Instant,
) -> Result<(), TerminalCaptureError> {
    loop {
        let (observed, empty) = kernel_read(cutoff, move || {
            let empty = cgroup.is_empty_except(None)?;
            Ok((cgroup, empty))
        })
        .await?;
        if empty {
            return Ok(());
        }
        cgroup = observed;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn read_terminal_events(
    kernel: Arc<TerminalKernel>,
    observation: SystemdStopPostObservation,
    cutoff: Instant,
) -> Result<(AttemptLimitEventSnapshot, Option<WorkUsage>), TerminalCaptureError> {
    kernel_read(cutoff, move || {
        kernel.helper.verify_helper_executable(&kernel.launcher)?;
        let (terminal, work_after) = kernel
            .cgroup
            .capture_terminal_events(observation.control_pid, || {
                kernel.work.as_ref().map(WorkUsage::observe).transpose()
            })?;
        Ok((terminal, work_after?))
    })
    .await
}

fn checked_from(clock: std::io::Result<u64>) -> Result<NonZeroU64, TerminalCaptureError> {
    clock
        .and_then(|time| {
            NonZeroU64::new(time).ok_or_else(|| std::io::ErrorKind::InvalidData.into())
        })
        .map_err(TerminalCaptureError::Clock)
}

impl SystemdTransientUnitTransport {
    /// Observe payload exit and prove the configured stop-post helper is the
    /// sole live process of this released invocation's original cgroup.
    pub(crate) async fn terminal_helper(
        &self,
        started: &SystemdVerifiedStart,
        cgroup: &BoundAttemptCgroup,
        attempt: &AdmittedAttempt,
        release: &ReleaseOutcome,
        cutoff: Instant,
    ) -> Result<TerminalHelperState, TerminalCaptureError> {
        match self
            .observe_exited_stop_post(started, cgroup, attempt, release, cutoff)
            .await?
        {
            Ok(found) => {
                self.hold_helper(started, cgroup, attempt, found, cutoff)
                    .await
            }
            Err(state) => Ok(state),
        }
    }

    async fn observe_exited_stop_post<'a>(
        &self,
        started: &SystemdVerifiedStart,
        cgroup: &BoundAttemptCgroup,
        attempt: &AdmittedAttempt,
        release: &'a ReleaseOutcome,
        cutoff: Instant,
    ) -> Result<Result<ExitedStopPost<'a>, TerminalHelperState>, TerminalCaptureError> {
        let (released, invocation) =
            verify_release(started, cgroup, attempt, cgroup.identity(), release)?;
        if !released.main_has_exited()? {
            return Ok(Err(TerminalHelperState::Pending));
        }
        let observed = by(cutoff, self.read_stop_post_state(started, invocation)).await??;
        Ok(match observed {
            StopPostState::Pending => Err(TerminalHelperState::Pending),
            StopPostState::Ended => Err(TerminalHelperState::Ended),
            StopPostState::Observed(observation) => Ok((released, invocation, observation)),
        })
    }

    async fn hold_helper(
        &self,
        started: &SystemdVerifiedStart,
        cgroup: &BoundAttemptCgroup,
        attempt: &AdmittedAttempt,
        (released, invocation, observation): ExitedStopPost<'_>,
        cutoff: Instant,
    ) -> Result<TerminalHelperState, TerminalCaptureError> {
        let kernel = open_helper_kernel(cgroup, released, attempt, observation, cutoff).await?;
        let verified = VerifiedTerminalHelper {
            manager: self.clone(),
            started: started.clone(),
            invocation,
            observation,
            kernel,
        };
        let rechecked = verified.recheck(cutoff).await;
        rechecked.map(|()| TerminalHelperState::Held(verified))
    }
}

type ExitedStopPost<'a> = (&'a ObservedUnit, [u8; 16], SystemdStopPostObservation);

fn verify_release<'a>(
    started: &SystemdVerifiedStart,
    cgroup: &BoundAttemptCgroup,
    attempt: &AdmittedAttempt,
    identity: (u64, u64),
    release: &'a ReleaseOutcome,
) -> Result<(&'a ObservedUnit, [u8; 16]), TerminalCaptureError> {
    let released = release
        .released_observation()
        .ok_or(TerminalCaptureError::ReleasedInvocation)?;
    let invocation = released.observation().invocation_id();
    if same_invocation(released, cgroup, identity, started, attempt)? {
        Ok((released, invocation))
    } else {
        Err(TerminalCaptureError::ReleasedInvocation)
    }
}

fn same_invocation(
    released: &ObservedUnit,
    cgroup: &BoundAttemptCgroup,
    (device, inode): (u64, u64),
    started: &SystemdVerifiedStart,
    attempt: &AdmittedAttempt,
) -> Result<bool, TerminalCaptureError> {
    let original = released.observation();
    Ok(Some(original.invocation_id()) == cgroup.invocation_id()
        && original.cgroup() == KernelIdentity::of(device, inode)?
        && started.unit_name() == attempt.unit_name())
}

async fn open_helper_kernel(
    cgroup: &BoundAttemptCgroup,
    released: &ObservedUnit,
    attempt: &AdmittedAttempt,
    observation: SystemdStopPostObservation,
    cutoff: Instant,
) -> Result<Arc<TerminalKernel>, TerminalCaptureError> {
    loop {
        let opened = open_helper_once(cgroup, released, attempt, observation, cutoff).await;
        match opened {
            Err(TerminalCaptureError::Process(KernelObservationError::Executable)) => {
                by(cutoff, tokio::time::sleep(HELPER_EXEC_POLL)).await?;
            }
            other => return other,
        }
    }
}

async fn open_helper_once(
    cgroup: &BoundAttemptCgroup,
    released: &ObservedUnit,
    attempt: &AdmittedAttempt,
    observation: SystemdStopPostObservation,
    cutoff: Instant,
) -> Result<Arc<TerminalKernel>, TerminalCaptureError> {
    open_retained(
        cgroup.retain_for_observation().map_err(Into::into),
        retain_work(released.work(), File::try_clone),
        attempt.launcher().clone(),
        observation,
        cutoff,
    )
    .await
}

fn retain_work(
    work: Option<&File>,
    clone: impl Fn(&File) -> std::io::Result<File>,
) -> Result<Option<File>, TerminalCaptureError> {
    work.map(clone)
        .transpose()
        .map_err(TerminalCaptureError::RetainWork)
}

async fn open_retained(
    cgroup: Result<BoundAttemptCgroup, TerminalCaptureError>,
    work: Result<Option<File>, TerminalCaptureError>,
    launcher: LauncherFacts,
    observation: SystemdStopPostObservation,
    cutoff: Instant,
) -> Result<Arc<TerminalKernel>, TerminalCaptureError> {
    let (cgroup, work) = (cgroup?, work?);
    kernel_read(cutoff, move || {
        let helper = MainProcess::open_terminal_helper(observation.control_pid, &launcher)?;
        cgroup.require_sole_process(observation.control_pid)?;
        Ok(Arc::new(TerminalKernel {
            launcher,
            helper,
            cgroup,
            work,
        }))
    })
    .await
}

async fn kernel_read<T: Send + 'static>(
    cutoff: Instant,
    read: impl FnOnce() -> Result<T, TerminalCaptureError> + Send + 'static,
) -> Result<T, TerminalCaptureError> {
    by(cutoff, tokio::task::spawn_blocking(read))
        .await?
        .map_err(TerminalCaptureError::Observer)?
}

fn before(now: Instant, cutoff: Instant) -> bool {
    now < cutoff
}

pub(crate) async fn by<T>(
    cutoff: Instant,
    future: impl Future<Output = T>,
) -> Result<T, TerminalCaptureError> {
    let value = timeout_at(cutoff.into(), future)
        .await
        .map_err(|_| TerminalCaptureError::Deadline)?;
    if before(Instant::now(), cutoff) {
        Ok(value)
    } else {
        Err(TerminalCaptureError::Deadline)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "terminal_capture/tests.rs"]
pub mod custody_tests;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use std::future::{pending, ready};
    use std::time::Duration;

    #[test]
    fn a_deadline_is_met_only_strictly_before_the_cutoff() {
        let earlier = Instant::now() + Duration::from_secs(1);
        let cutoff = earlier + Duration::from_nanos(1);
        let later = cutoff + Duration::from_nanos(1);
        assert!(before(earlier, cutoff));
        assert!(!before(cutoff, cutoff));
        assert!(!before(later, cutoff));
    }

    #[test]
    fn a_capture_cannot_start_when_its_cutoff_reaches_the_grace() -> crate::test_fixtures::TestResult
    {
        let at = Duration::from_nanos;
        let budget = CleanupBudget::new(at(0), at(1), at(2), at(3), at(4))?;
        let started = Instant::now();
        let anchor = started + Duration::from_millis(1);
        let deadlines = TerminalDeadlines::bounded(anchor, budget, anchor + Duration::from_secs(9));
        assert_eq!(deadlines.helper_cutoff(), None);
        assert_eq!(deadlines.capture_cutoff(started), None);
        Ok(())
    }

    #[test]
    fn the_result_and_unpin_cutoffs_extend_a_spent_window_within_the_cap(
    ) -> crate::test_fixtures::TestResult {
        let ms = Duration::from_millis;
        let budget = CleanupBudget::new(ms(4_000), ms(4_250), ms(4_500), ms(4_750), ms(5_000))?;
        let now = Instant::now();
        let deadlines = TerminalDeadlines::bounded(now, budget, now + ms(9_000));
        let settle_by = now + ms(1_000);
        let late = |at| deadlines.result_cutoff(settle_by, now + ms(at));
        assert_eq!(late(0), settle_by);
        assert_eq!(late(499), settle_by);
        assert_eq!(late(500), settle_by);
        assert_eq!(late(501), now + ms(1_001));
        assert_eq!(late(1_000), now + ms(1_500));
        assert_eq!(late(2_000), now + ms(2_500));
        assert_eq!(late(2_001), now + ms(2_500));
        let at_hard = now + ms(4_000);
        assert_eq!(deadlines.result_cutoff(at_hard, now + ms(3_900)), at_hard);
        let past_hard = at_hard + Duration::from_nanos(1);
        assert_eq!(deadlines.result_cutoff(past_hard, now), past_hard);
        let ceiling = TerminalDeadlines::bounded(now, budget, now + ms(100));
        assert_eq!(ceiling.result_cutoff(now, now), now + ms(50));
        let unpin =
            |result_by, at| deadlines.unpin_cutoff(settle_by, (now + ms(result_by), now + ms(at)));
        assert_eq!(unpin(1_400, 1_000), now + ms(1_400));
        assert_eq!(unpin(1_000, 1_150), now + ms(1_400));
        assert_eq!(unpin(1_000, 1_100), now + ms(1_350));
        assert_eq!(unpin(2_000, 2_400), now + ms(2_500));
        Ok(())
    }

    #[test]
    fn helper_and_capture_deadlines_respect_grace_and_absolute_ceiling(
    ) -> crate::test_fixtures::TestResult {
        let at = Duration::from_nanos;
        let budget = CleanupBudget::new(at(81), at(90), at(110), at(120), at(150))?;
        let anchor = Instant::now() + Duration::from_secs(1);
        let deadlines = TerminalDeadlines::bounded(anchor, budget, anchor + at(200));
        let grace_cutoff = anchor + at(40);
        assert_eq!(deadlines.helper_cutoff(), Some(grace_cutoff));
        assert_eq!(deadlines.capture_cutoff(anchor), Some(grace_cutoff));

        let milliseconds = Duration::from_millis;
        let qualified_budget = CleanupBudget::new(
            milliseconds(4_000),
            milliseconds(4_250),
            milliseconds(4_500),
            milliseconds(4_750),
            milliseconds(5_000),
        )?;
        let qualified_deadlines =
            TerminalDeadlines::bounded(anchor, qualified_budget, anchor + Duration::from_secs(9));
        assert_eq!(
            qualified_deadlines.helper_cutoff(),
            Some(anchor + Duration::from_secs(2))
        );
        assert_eq!(
            qualified_deadlines.capture_cutoff(anchor + Duration::from_millis(500)),
            Some(anchor + Duration::from_millis(1_500))
        );

        let runtime_deadlines =
            TerminalDeadlines::bounded(anchor, qualified_budget, anchor + Duration::from_secs(1));
        assert_eq!(
            runtime_deadlines.helper_cutoff(),
            Some(anchor + Duration::from_secs(1))
        );
        assert_eq!(
            runtime_deadlines.capture_cutoff(anchor + Duration::from_millis(25)),
            Some(anchor + Duration::from_secs(1))
        );
        assert_eq!(
            runtime_deadlines.capture_cutoff(anchor + Duration::from_millis(950)),
            Some(anchor + Duration::from_secs(1))
        );
        assert_eq!(
            runtime_deadlines.capture_cutoff(anchor + Duration::from_secs(1)),
            None
        );
        assert_eq!(
            runtime_deadlines.handoff_cutoff(
                anchor + Duration::from_millis(950),
                anchor + Duration::from_secs(2),
            ),
            anchor + Duration::from_secs(1)
        );
        assert_eq!(
            deadlines.handoff_cutoff(anchor + at(39), anchor + at(81)),
            anchor + at(60)
        );
        assert_eq!(
            deadlines.handoff_cutoff(anchor + at(39), anchor + at(50)),
            anchor + at(50)
        );
        assert_eq!(
            runtime_deadlines.abort_cutoff(
                anchor + Duration::from_millis(950),
                anchor + Duration::from_secs(3),
            ),
            anchor + Duration::from_millis(2_475)
        );
        assert_eq!(
            runtime_deadlines.abort_cutoff(
                anchor + Duration::from_millis(950),
                anchor + Duration::from_secs(1)
            ),
            anchor + Duration::from_secs(1)
        );
        assert_eq!(
            deadlines.cleanup().shutdown().grace().into_std(),
            anchor + at(81)
        );
        Ok(())
    }

    #[tokio::test]
    async fn evidence_must_arrive_strictly_before_the_capture_cutoff() {
        let future = Instant::now() + Duration::from_secs(1);
        assert!(matches!(by(future, ready(42)).await, Ok(42)));
        let present = Instant::now();
        assert!(matches!(
            by(present, ready(42)).await,
            Err(TerminalCaptureError::Deadline)
        ));
        assert!(matches!(
            by(present, pending::<()>()).await,
            Err(TerminalCaptureError::Deadline)
        ));
    }
}
