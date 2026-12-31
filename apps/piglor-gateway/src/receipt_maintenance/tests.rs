//! The receipt-maintenance supervisor: every budget boundary of a pass on a
//! paused clock, the readiness latch, and the installed worker on a real
//! Gateway.

use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc, Mutex,
    },
};

use pos_runtime::ErasureExecutionHostV1;

use super::*;
use crate::telemetry::tests::{capture, fixed, receipt_series};

const MS: Duration = Duration::from_millis(1);
const BUDGETS: PassBudgetsV1 = PassBudgetsV1::RELEASE;

/// One scripted purge call: how long it takes and how it ends.
#[derive(Clone, Copy)]
struct Step {
    takes: Duration,
    ends: Result<bool, bool>,
}

const fn done(takes: Duration) -> Step {
    Step {
        takes,
        ends: Ok(false),
    }
}

const fn more(takes: Duration) -> Step {
    Step {
        takes,
        ends: Ok(true),
    }
}

const fn failed() -> Step {
    Step {
        takes: Duration::ZERO,
        ends: Err(false),
    }
}

/// A call that fails for good, as a closed or unhealthy executor does.
const fn terminated() -> Step {
    Step {
        takes: Duration::ZERO,
        ends: Err(true),
    }
}

/// A port that plays its script, then purges nothing.
#[derive(Clone, Default)]
struct ScriptedPort {
    script: Arc<Mutex<VecDeque<Step>>>,
    calls: Arc<AtomicU32>,
}

impl ScriptedPort {
    fn of(steps: impl IntoIterator<Item = Step>) -> Self {
        let port = Self::default();
        port.push(steps);
        port
    }

    fn push(&self, steps: impl IntoIterator<Item = Step>) {
        if let Ok(mut script) = self.script.lock() {
            script.extend(steps);
        }
    }

    fn calls(&self) -> u32 {
        self.calls.load(Ordering::Acquire)
    }
}

impl ReceiptPurgeV1 for ScriptedPort {
    async fn purge(&self, _limit: NonZeroUsize) -> Result<PurgeOutcome, StoreExecutorError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let step = self
            .script
            .lock()
            .ok()
            .and_then(|mut script| script.pop_front())
            .unwrap_or_else(|| done(Duration::ZERO));
        sleep(step.takes).await;
        step.ends
            .map(|more_may_remain| PurgeOutcome {
                removed: 1,
                more_may_remain,
            })
            .map_err(|terminal| {
                if terminal {
                    StoreExecutorError::Unhealthy
                } else {
                    StoreExecutorError::Saturated
                }
            })
    }
}

async fn pass_of(port: &ScriptedPort) -> PassReportV1 {
    run_pass(port, Instant::now(), BUDGETS).await
}

#[tokio::test(start_paused = true)]
async fn a_pass_deletes_batches_until_none_remain() {
    let port = ScriptedPort::of([more(MS), more(MS), done(MS)]);
    let report = pass_of(&port).await;
    assert_eq!(report.failure, None);
    assert_eq!((report.batches, report.removed, report.attempts), (3, 3, 3));
    assert!(!report.more_may_remain);
}

#[tokio::test(start_paused = true)]
async fn a_pass_starts_inside_its_jitter_budget_or_fails() {
    let port = ScriptedPort::of([]);
    let inside = scheduled_late(BUDGETS.jitter).await;
    let report = run_pass(&port, inside, BUDGETS).await;
    assert_eq!(report.failure, None);
    let past = scheduled_late(BUDGETS.jitter + MS).await;
    let report = run_pass(&port, past, BUDGETS).await;
    assert_eq!(report.failure, Some(PassFailureV1::Jitter));
    assert_eq!(report.batches, 1);
}

#[tokio::test(start_paused = true)]
async fn a_batch_gets_the_store_inside_its_lock_wait_budget_or_fails() {
    let inside = ScriptedPort::of([done(Duration::from_millis(299_999))]);
    assert_eq!(pass_of(&inside).await.failure, None);
    let past = ScriptedPort::of([done(BUDGETS.lock_wait + MS)]);
    let report = pass_of(&past).await;
    assert_eq!(report.failure, Some(PassFailureV1::LockWait));
    assert_eq!(report.batches, 0);
}

#[tokio::test(start_paused = true)]
async fn the_batches_drain_inside_their_budget_or_fail() {
    let minute = Duration::from_mins(1);
    let inside = ScriptedPort::of([more(minute * 4), more(minute * 4), done(minute * 2)]);
    assert_eq!(pass_of(&inside).await.failure, None);
    let past = ScriptedPort::of([more(minute * 4), more(minute * 4), done(minute * 2 + MS)]);
    let report = pass_of(&past).await;
    assert_eq!(report.failure, Some(PassFailureV1::Drain));
    assert_eq!(report.batches, 3);
}

#[tokio::test(start_paused = true)]
async fn failed_batches_retry_with_backoff_inside_their_budget() {
    let port = ScriptedPort::of([failed(), failed(), failed(), done(MS)]);
    let started = Instant::now();
    let report = pass_of(&port).await;
    assert_eq!(report.failure, None);
    assert_eq!((report.batches, report.attempts), (1, 4));
    assert_eq!(started.elapsed(), Duration::from_secs(1 + 2 + 4) + MS);
}

#[tokio::test(start_paused = true)]
async fn failed_calls_count_toward_the_retry_budget() {
    let slow = Step {
        takes: Duration::from_mins(4),
        ends: Err(false),
    };
    let port = ScriptedPort::of([slow, slow, slow]);
    let report = pass_of(&port).await;
    assert_eq!(report.failure, Some(PassFailureV1::Retry));
    assert_eq!(report.attempts, 3);
}

#[tokio::test(start_paused = true)]
async fn a_batch_gives_up_after_its_attempt_bound() {
    let wide = PassBudgetsV1 {
        retry: Duration::from_hours(2),
        ..BUDGETS
    };
    let port = ScriptedPort::of(std::iter::repeat_n(failed(), 40));
    let report = run_pass(&port, Instant::now(), wide).await;
    assert_eq!(report.failure, Some(PassFailureV1::Retry));
    assert_eq!((report.batches, report.attempts), (0, MAX_BATCH_ATTEMPTS));
}

#[tokio::test(start_paused = true)]
async fn the_retry_budget_ends_a_pass_that_keeps_failing() {
    let port = ScriptedPort::of(std::iter::repeat_n(failed(), 40));
    let report = pass_of(&port).await;
    assert_eq!(report.failure, Some(PassFailureV1::Retry));
    assert_eq!((report.batches, report.attempts), (0, 10));
    let tight = PassBudgetsV1 {
        retry: Duration::from_secs(1 + 2 + 4),
        ..BUDGETS
    };
    let inside = ScriptedPort::of([failed(), failed(), failed(), done(MS)]);
    assert_eq!(run_pass(&inside, Instant::now(), tight).await.failure, None);
    let tighter = PassBudgetsV1 {
        retry: Duration::from_secs(1 + 2 + 3),
        ..BUDGETS
    };
    let past = ScriptedPort::of([failed(), failed(), failed(), done(MS)]);
    let report = run_pass(&past, Instant::now(), tighter).await;
    assert_eq!(report.failure, Some(PassFailureV1::Retry));
}

#[test]
fn the_budgets_fit_the_hour_after_a_logical_expiry() {
    let total = BUDGETS.jitter + BUDGETS.lock_wait + BUDGETS.drain + BUDGETS.retry;
    assert_eq!(RECEIPT_PURGE_INTERVAL + total, Duration::from_hours(1));
}

/// A supervisor over `port`, ready or latched as its passes decide, that
/// ends after `passes` ports.
fn supervised(
    port: &ScriptedPort,
    readiness: &ActionAdmissionReadinessV1,
    passes: u32,
) -> JoinHandle<()> {
    supervised_to(port, readiness, passes, TelemetryV1::default())
}

/// [`supervised`] logging to `telemetry`.
fn supervised_to(
    port: &ScriptedPort,
    readiness: &ActionAdmissionReadinessV1,
    passes: u32,
    telemetry: TelemetryV1,
) -> JoinHandle<()> {
    let port = port.clone();
    let remaining = AtomicU32::new(passes);
    let source = move || {
        let left = remaining.load(Ordering::Acquire);
        remaining.store(left.saturating_sub(1), Ordering::Release);
        (left > 0).then(|| port.clone())
    };
    tokio::spawn(supervise(
        source,
        readiness.clone(),
        (RECEIPT_PURGE_INTERVAL, BUDGETS),
        telemetry,
    ))
}

#[tokio::test(start_paused = true)]
async fn a_failed_pass_latches_admission_and_a_later_success_releases_it() {
    let readiness = ActionAdmissionReadinessV1::default();
    readiness.set_ready(false);
    let port = ScriptedPort::of([done(MS)]);
    let task = supervised(&port, &readiness, 3);
    sleep(MS * 2).await;
    assert!(readiness.admission_ready());
    port.push(std::iter::repeat_n(failed(), 10));
    sleep(Duration::from_mins(40)).await;
    assert!(!readiness.admission_ready());
    port.push([done(MS)]);
    sleep(Duration::from_mins(21)).await;
    assert!(readiness.admission_ready());
    assert!(task.await.is_ok());
    assert_eq!(port.calls(), 12);
}

#[tokio::test(start_paused = true)]
async fn the_startup_pass_holds_admission_until_it_succeeds() {
    let readiness = ActionAdmissionReadinessV1::default();
    readiness.set_ready(false);
    let port = ScriptedPort::of([done(Duration::from_mins(2))]);
    let task = supervised(&port, &readiness, 1);
    sleep(Duration::from_mins(1)).await;
    assert!(!readiness.admission_ready());
    assert!(task.await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_supervisor_that_ends_latches_admission() {
    let readiness = ActionAdmissionReadinessV1::default();
    let port = ScriptedPort::of([done(MS)]);
    let task = supervised(&port, &readiness, 1);
    sleep(MS * 2).await;
    assert!(readiness.admission_ready());
    assert!(task.await.is_ok());
    assert!(!readiness.admission_ready());
}

#[tokio::test(start_paused = true)]
async fn a_terminal_failure_ends_the_pass_without_waiting() {
    let port = ScriptedPort::of([terminated(), done(MS)]);
    let started = Instant::now();
    let report = pass_of(&port).await;
    assert_eq!(report.failure, Some(PassFailureV1::Retry));
    assert_eq!((report.attempts, started.elapsed()), (1, Duration::ZERO));
}

#[test]
fn each_status_names_its_state_and_phase() {
    let report = PassReportV1 {
        batches: 2,
        removed: 5,
        more_may_remain: false,
        attempts: 3,
        failure: None,
    };
    let status = SupervisorStatusV1::new();
    assert_eq!(status.phase(), PassPhaseV1::Startup);
    assert_eq!(status.state, WorkerStateV1::StartupCatchUp);
    let next = status.after(&report);
    assert_eq!(next.phase(), PassPhaseV1::Periodic);
    assert_eq!(next.state, WorkerStateV1::Ready);
    let failure = PassReportV1 {
        failure: Some(PassFailureV1::LockWait),
        ..report
    };
    let retrying = next.after(&failure);
    assert_eq!(retrying.phase(), PassPhaseV1::Periodic);
    assert_eq!(retrying.state, WorkerStateV1::Retrying);
    let unfinished = status.after(&failure);
    assert_eq!(unfinished.phase(), PassPhaseV1::Startup);
    assert_eq!(unfinished.state, WorkerStateV1::StartupCatchUp);
}

/// A Gateway over an empty in-memory host.
fn memory_gateway() -> Result<Gateway, String> {
    let host = ErasureExecutionHostV1::open_verified_empty(
        pos_store::StoreConfig::Memory,
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .map_err(|error| format!("{error:?}"))?;
    let mut gateway =
        Gateway::new_with_erasure_host(host, None).map_err(|error| error.to_string())?;
    gateway.store.lift_deadlines_for_test();
    Ok(gateway)
}

/// Wait until `gateway` admits actions, for at most five seconds.
async fn wait_ready(gateway: &Gateway) -> bool {
    for _ in 0..500 {
        if gateway.action_readiness.admission_ready() {
            return true;
        }
        sleep(Duration::from_millis(10)).await;
    }
    false
}

#[tokio::test]
async fn the_installed_worker_releases_a_gateway_after_its_first_pass() -> Result<(), String> {
    let gateway = memory_gateway()?;
    let held = hold_action_admission(&gateway);
    assert!(!gateway.action_readiness.admission_ready());
    let running = spawn_receipt_maintenance(&gateway, held);
    assert!(wait_ready(&gateway).await);
    running.stop().await;
    let shut = gateway.shutdown().await;
    drop(gateway);
    shut.map_err(|error| error.to_string())
}

#[tokio::test]
async fn the_worker_ends_with_its_executor() -> Result<(), String> {
    let gateway = memory_gateway()?;
    gateway
        .shutdown()
        .await
        .map_err(|error| error.to_string())?;
    let held = hold_action_admission(&gateway);
    let running = spawn_receipt_maintenance(&gateway, held);
    sleep(Duration::from_millis(50)).await;
    assert!(running.task.as_ref().is_some_and(JoinHandle::is_finished));
    assert!(!gateway.action_readiness.admission_ready());
    running.stop().await;
    drop(gateway);
    Ok(())
}

/// Give the token up without spawning.
fn discard(ReceiptMaintenanceHeldV1 { .. }: ReceiptMaintenanceHeldV1) {}

/// Shut `gateway` down and drop it.
async fn finish(gateway: Gateway) -> Result<(), String> {
    let shut = gateway.shutdown().await;
    drop(gateway);
    shut.map_err(|error| error.to_string())
}

#[tokio::test]
async fn a_token_of_another_gateway_runs_no_worker() -> Result<(), String> {
    let (first, second) = (memory_gateway()?, memory_gateway()?);
    let refused = spawn_receipt_maintenance(&second, hold_action_admission(&first));
    assert!(refused.task.is_none());
    assert!(!first.action_readiness.admission_ready());
    assert!(second.action_readiness.admission_ready());
    refused.stop().await;
    let running = spawn_receipt_maintenance(&second, hold_action_admission(&second));
    assert!(running.task.is_some());
    running.stop().await;
    finish(first).await?;
    finish(second).await
}

#[tokio::test]
async fn a_gateway_and_its_clones_run_one_worker() -> Result<(), String> {
    let gateway = memory_gateway()?;
    let first = spawn_receipt_maintenance(&gateway, hold_action_admission(&gateway));
    let clone = gateway.clone();
    let second = spawn_receipt_maintenance(&clone, hold_action_admission(&clone));
    assert!(first.task.is_some() && second.task.is_none());
    assert!(wait_ready(&gateway).await);
    discard(hold_action_admission(&clone));
    assert!(gateway.action_readiness.admission_ready());
    second.stop().await;
    first.stop().await;
    drop(clone);
    finish(gateway).await
}

/// The token of `old`, which is shut down and dropped.
async fn retire(old: Gateway) -> Result<ReceiptMaintenanceHeldV1, String> {
    let stale = hold_action_admission(&old);
    finish(old).await?;
    Ok(stale)
}

#[tokio::test]
async fn a_token_of_a_dropped_gateway_is_refused_by_a_new_one() -> Result<(), String> {
    let stale = retire(memory_gateway()?).await?;
    let new = memory_gateway()?;
    let refused = spawn_receipt_maintenance(&new, stale);
    assert!(refused.task.is_none());
    assert!(new.action_readiness.admission_ready());
    refused.stop().await;
    finish(new).await
}

#[tokio::test]
async fn a_discarded_token_leaves_admission_held_and_the_gateway_unclaimed() -> Result<(), String> {
    let gateway = memory_gateway()?;
    discard(hold_action_admission(&gateway));
    assert!(!gateway.action_readiness.admission_ready());
    let running = spawn_receipt_maintenance(&gateway, hold_action_admission(&gateway));
    assert!(wait_ready(&gateway).await);
    running.stop().await;
    finish(gateway).await
}

/// The instant a pass was scheduled `by` ago, on the paused clock.
async fn scheduled_late(by: Duration) -> Instant {
    let scheduled = Instant::now();
    sleep(by).await;
    scheduled
}

#[tokio::test(start_paused = true)]
async fn a_pass_using_every_budget_still_finishes_and_one_more_tick_does_not() {
    let minute = Duration::from_mins(1);
    let steps = |last: Duration| {
        let mut steps = vec![more(minute * 4)];
        steps.extend(std::iter::repeat_n(failed(), 9));
        steps.extend([more(minute * 4), done(last)]);
        steps
    };
    let inside = ScriptedPort::of(steps(minute * 2));
    let late = scheduled_late(BUDGETS.jitter).await;
    let report = run_pass(&inside, late, BUDGETS).await;
    assert_eq!(
        (report.failure, report.batches, report.attempts),
        (None, 3, 12)
    );
    let past = ScriptedPort::of(steps(minute * 2 + MS));
    let late = scheduled_late(BUDGETS.jitter).await;
    let report = run_pass(&past, late, BUDGETS).await;
    assert_eq!(report.failure, Some(PassFailureV1::Drain));
}

#[tokio::test(start_paused = true)]
async fn a_second_failed_pass_is_still_the_startup_catch_up() {
    let readiness = ActionAdmissionReadinessV1::default();
    readiness.set_ready(false);
    let port = ScriptedPort::of(std::iter::repeat_n(failed(), 20));
    let task = supervised(&port, &readiness, 2);
    sleep(Duration::from_mins(50)).await;
    assert!(!readiness.admission_ready());
    assert!(task.await.is_ok());
}

#[test]
fn a_failing_pass_after_a_success_is_periodic_and_retrying() {
    let report = PassReportV1::default();
    let failure = PassReportV1 {
        failure: Some(PassFailureV1::Drain),
        ..report
    };
    let first = SupervisorStatusV1::new().after(&failure);
    let second = first.after(&failure);
    assert_eq!(
        (first.phase(), second.phase()),
        (PassPhaseV1::Startup, PassPhaseV1::Startup)
    );
    assert_eq!(second.state, WorkerStateV1::StartupCatchUp);
    let ready = second.after(&report);
    let later = ready.after(&failure);
    assert_eq!(
        (ready.phase(), later.phase()),
        (PassPhaseV1::Periodic, PassPhaseV1::Periodic)
    );
    assert_eq!(later.state, WorkerStateV1::Retrying);
}

#[test]
fn a_hold_before_a_claim_latches_and_one_after_it_does_not() {
    let readiness = ActionAdmissionReadinessV1::default();
    assert!(readiness.admission_ready());
    readiness.hold();
    assert!(!readiness.admission_ready());
    assert!(readiness.claim());
    assert!(!readiness.claim());
    readiness.set_ready(true);
    assert!(readiness.admission_ready());
    readiness.hold();
    assert!(readiness.admission_ready());
    readiness.set_ready(false);
    assert!(!readiness.admission_ready());
    let clone = readiness.clone();
    assert_eq!(readiness.family(), clone.family());
    clone.set_ready(true);
    assert!(readiness.admission_ready());
    assert_ne!(
        readiness.family(),
        ActionAdmissionReadinessV1::default().family()
    );
}

/// A supervised pass is counted in the metrics and writes no line of its
/// own; the supervisor that ends afterwards releases admission no more.
#[tokio::test(start_paused = true)]
async fn a_supervised_pass_is_counted_and_logs_no_line() {
    let telemetry = fixed(|_| Duration::from_secs(150));
    let mut lines = capture(&telemetry);
    let readiness = ActionAdmissionReadinessV1::default();
    let port = ScriptedPort::of([done(MS)]);
    let task = supervised_to(&port, &readiness, 1, telemetry.clone());
    sleep(Duration::from_mins(1)).await;
    let passed = receipt_series(&telemetry);
    assert_eq!(passed[1], "state{state=\"ready\"} 1");
    assert_eq!(passed[15], "ready 1");
    assert!(task.await.is_ok());
    assert!(lines.take().is_empty());
    assert_eq!(
        receipt_series(&telemetry),
        [
            "state{state=\"startup_catch_up\"} 0",
            "state{state=\"ready\"} 0",
            "state{state=\"retrying\"} 0",
            "state{state=\"stopping\"} 0",
            "state{state=\"stopped\"} 1",
            "phase{phase=\"startup\"} 1",
            "phase{phase=\"periodic\"} 0",
            "error{class=\"jitter\"} 0",
            "error{class=\"lock-wait\"} 0",
            "error{class=\"drain\"} 0",
            "error{class=\"retry\"} 0",
            "attempts_total 1",
            "batches_total 1",
            "removed_rows_total 1",
            "more_may_remain 0",
            "ready 0",
            "last_success_age_seconds 120",
        ]
    );
}

/// The supervisor shows its worker as catching up before its first pass
/// ends.
#[tokio::test(start_paused = true)]
async fn the_worker_is_shown_catching_up_before_its_first_pass_ends() {
    let telemetry = TelemetryV1::default();
    let readiness = ActionAdmissionReadinessV1::default();
    let port = ScriptedPort::of([done(Duration::from_mins(2))]);
    let task = supervised_to(&port, &readiness, 1, telemetry.clone());
    sleep(Duration::from_mins(1)).await;
    let shown = receipt_series(&telemetry);
    assert_eq!(shown[0], "state{state=\"startup_catch_up\"} 1");
    assert_eq!(shown[5], "phase{phase=\"startup\"} 1");
    assert!(task.await.is_ok());
}

/// Keeps the receipt series of its telemetry as they are when it is dropped.
struct SeriesOnDrop(TelemetryV1, Arc<Mutex<Vec<String>>>);

impl Drop for SeriesOnDrop {
    fn drop(&mut self) {
        if let Ok(mut seen) = self.1.lock() {
            *seen = receipt_series(&self.0);
        }
    }
}

#[tokio::test]
async fn a_worker_is_shown_stopping_while_aborted_and_stopped_after() {
    let telemetry = TelemetryV1::default();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let guard = SeriesOnDrop(telemetry.clone(), Arc::clone(&seen));
    let task = tokio::spawn(async move {
        std::future::pending::<()>().await;
        drop(guard);
    });
    handle(Some(task), telemetry.clone()).stop().await;
    let during = seen.lock().map(|seen| seen.clone()).unwrap_or_default();
    assert!(during.contains(&"state{state=\"stopping\"} 1".to_owned()));
    let after = receipt_series(&telemetry);
    assert!(after.contains(&"state{state=\"stopped\"} 1".to_owned()));
}

/// A failed pass changes the task state once, and the next good pass again.
#[tokio::test(start_paused = true)]
async fn a_changed_pass_outcome_logs_the_task_state() {
    let telemetry = TelemetryV1::default();
    let mut lines = capture(&telemetry);
    let readiness = ActionAdmissionReadinessV1::default();
    let port = ScriptedPort::of([terminated(), terminated(), done(MS)]);
    let task = supervised_to(&port, &readiness, 3, telemetry);
    assert!(task.await.is_ok());
    let states: Vec<String> = lines
        .take()
        .into_iter()
        .filter(|line| line.contains("event=task"))
        .collect();
    let task_line = "piglor-gateway v=1 event=task task=receipt-maintenance state=";
    assert_eq!(
        states,
        [
            format!("{task_line}failed count=0\n"),
            format!("{task_line}ok count=1\n"),
        ]
    );
}

/// Raises its flag when dropped.
struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// The handle of `task`, logging to `telemetry`.
fn handle(task: Option<JoinHandle<()>>, telemetry: TelemetryV1) -> ReceiptMaintenanceTaskV1 {
    ReceiptMaintenanceTaskV1 { task, telemetry }
}

/// A worker that runs until aborted, and the flag its abort raises.
fn guarded_worker() -> (ReceiptMaintenanceTaskV1, Arc<AtomicBool>) {
    let flag = Arc::new(AtomicBool::new(false));
    let guard = DropFlag(Arc::clone(&flag));
    let task = tokio::spawn(async move {
        std::future::pending::<()>().await;
        drop(guard);
    });
    (handle(Some(task), TelemetryV1::default()), flag)
}

#[tokio::test]
async fn stopping_a_worker_aborts_it_and_logs_it() {
    let (worker, aborted) = guarded_worker();
    let mut lines = capture(&worker.telemetry);
    worker.stop().await;
    assert!(aborted.load(Ordering::Acquire));
    let expected = "piglor-gateway v=1 event=task task=receipt-maintenance state=stopped count=0\n";
    assert_eq!(lines.take(), [expected]);
}

#[tokio::test]
async fn a_panicked_worker_is_logged_as_panicked() {
    let task = tokio::spawn(async {
        std::panic::resume_unwind(Box::new("worker failed"));
    });
    while !task.is_finished() {
        tokio::task::yield_now().await;
    }
    let telemetry = TelemetryV1::default();
    let mut lines = capture(&telemetry);
    handle(Some(task), telemetry).stop().await;
    let expected =
        "piglor-gateway v=1 event=task task=receipt-maintenance state=panicked count=0\n";
    assert_eq!(lines.take(), [expected]);
}

#[tokio::test]
async fn stopping_without_a_worker_logs_nothing() {
    let telemetry = TelemetryV1::default();
    let mut lines = capture(&telemetry);
    handle(None, telemetry).stop().await;
    assert!(lines.take().is_empty());
}

#[tokio::test]
async fn dropping_a_worker_handle_aborts_the_worker() {
    let (worker, aborted) = guarded_worker();
    drop(worker);
    let wait = async {
        while !aborted.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    };
    assert!(timeout(Duration::from_secs(5), wait).await.is_ok());
}

#[test]
fn repeated_holds_and_changes_keep_the_latch_and_the_claim() {
    let readiness = ActionAdmissionReadinessV1::default();
    readiness.hold();
    readiness.hold();
    assert!(!readiness.admission_ready());
    readiness.set_ready(false);
    assert!(!readiness.admission_ready());
    readiness.set_ready(true);
    readiness.set_ready(true);
    assert!(readiness.admission_ready());
    readiness.hold();
    readiness.hold();
    assert!(!readiness.admission_ready());
    assert!(readiness.claim());
    assert!(!readiness.claim());
    assert!(!readiness.claim());
    assert!(!readiness.admission_ready());
    readiness.set_ready(true);
    assert!(readiness.admission_ready());
    assert!(!readiness.claim());
}
