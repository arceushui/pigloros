//! Cancellation of one execution (ADR-069 §4 `cancel` and §8).

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod cases {

    use super::super::*;

    /// Run `scenario` in `mode` under `watchdog_ms`, requesting cancellation once
    /// the launcher release was logged.
    async fn cancelled_after_release(
        scenario: &mut Scenario,
        mode: SandboxExecutionMode,
        plan: ModePlan,
        watchdog_ms: u64,
    ) -> TestResult<Outcome> {
        let job = scenario.job(ATTEMPT, mode, plan, watchdog_ms)?;
        let cancel = std::mem::take(&mut scenario.cancel);
        let log = Arc::clone(&scenario.log);
        let recheck = root_for(&scenario.log, &job.attempt);
        let canceller = async move {
            let released = logged(&log, "release").await;
            cancel.cancel(pos_reference::sandbox_provider_protocol::CancelSource::CancelRequest);
            released
        };
        let run = scenario.run_on(&LoopbackNetwork, job, recheck);
        let (outcome, released) = tokio::join!(run, canceller);
        assert!(released);
        Ok(outcome)
    }

    #[test]
    fn the_first_cancellation_source_is_kept() {
        use pos_reference::sandbox_provider_protocol::CancelSource;
        let cancel = AttemptCancel::new();
        let signal = cancel.signal();
        assert_eq!(cancel.source(), None);
        assert!(cancel.source().is_none());
        assert!(!signal.is_requested());
        cancel.cancel(CancelSource::Revocation);
        cancel.cancel(CancelSource::CancelRequest);
        assert_eq!(cancel.source(), Some(CancelSource::Revocation));
        assert!(cancel.source().is_some());
        assert!(signal.is_requested());
        let other = AttemptCancel::default();
        other.cancel(CancelSource::CancelRequest);
        other.cancel(CancelSource::Revocation);
        assert_eq!(other.source(), Some(CancelSource::CancelRequest));
    }

    #[tokio::test]
    async fn a_future_is_awaited_unless_cancellation_was_already_requested() {
        use pos_reference::sandbox_provider_protocol::CancelSource;
        let cancel = AttemptCancel::new();
        let signal = cancel.signal();
        assert_eq!(signal.await_unless_requested(async { 7 }).await, Ok(7));
        assert_eq!(
            signal
                .await_unless_cancelled_before_start(async { 8 })
                .await,
            Some(8)
        );
        let pending = signal.await_unless_cancelled_before_start(async {
            tokio::task::yield_now().await;
            10
        });
        assert_eq!(pending.await, Some(10));
        cancel.cancel(CancelSource::CancelRequest);
        assert_eq!(signal.await_unless_requested(async { 7 }).await, Err(()));
        assert_eq!(
            signal
                .await_unless_cancelled_before_start(async { 8 })
                .await,
            None
        );
    }

    #[tokio::test]
    async fn a_cancellation_before_the_release_kills_the_unit_and_keeps_its_cgroup() -> TestResult {
        let mut scenario = Scenario::new()?;
        scenario
            .cancel
            .cancel(pos_reference::sandbox_provider_protocol::CancelSource::CancelRequest);
        assert!(scenario.cancel.source().is_some());
        let failed = scenario.fails().await?;
        assert!(matches!(failed.error, ExecuteError::Cancelled));
        assert_eq!(failed.unit, UnitState::Killed);
        assert!(failed
            .cgroup
            .is_some_and(|retained| Arc::ptr_eq(&retained.kills, &scenario.host.cgroup_kills)));
        assert!(scenario
            .entries()
            .ends_with(&names(&["release", "kill", "cgroup_kill", "stop"])));
        Ok(())
    }

    #[tokio::test]
    async fn a_barrier_that_hangs_is_abandoned_when_the_attempt_is_cancelled() -> TestResult {
        let mut scenario = Scenario::new()?;
        scenario.barrier.fault = BarrierFault::Hang;
        let outcome = cancelled_after_release(
            &mut scenario,
            SandboxExecutionMode::AirGapped,
            ModePlan::AirGapped,
            GENEROUS_WATCHDOG_MS,
        );
        let failed = failure(tokio::time::timeout(Duration::from_secs(10), outcome).await??)?;
        assert!(matches!(failed.error, ExecuteError::Cancelled));
        assert_eq!(failed.unit, UnitState::Killed);
        Ok(())
    }

    #[tokio::test]
    async fn a_dropped_cancel_handle_never_cancels() -> TestResult {
        let mut scenario = Scenario::new()?;
        let job = scenario.job(
            ATTEMPT,
            SandboxExecutionMode::AirGapped,
            ModePlan::AirGapped,
            GENEROUS_WATCHDOG_MS,
        )?;
        scenario.cancel = AttemptCancel::default();
        let recheck = root_for(&scenario.log, &job.attempt);
        let released = scenario.run_on(&LoopbackNetwork, job, recheck).await?;
        assert_eq!(released.active.attempt_id(), ATTEMPT);
        assert!(scenario.cancel.source().is_none());
        Ok(())
    }
}
