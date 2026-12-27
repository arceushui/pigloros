//! The HTTP layer, the sinks and the exact values of the metrics, with the
//! support other test modules read queued lines and counts through.

use std::{
    fs,
    io::{self, Write},
    path::Path,
    sync::{
        atomic::Ordering,
        mpsc::{self, Receiver, Sender},
        Arc, Mutex, PoisonError,
    },
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::any,
    Router,
};
use piglor_ledger::LedgerView;
use pos_store::{open_store, StoreConfig};
use tower::ServiceExt;

use super::{
    layer::observe,
    metrics::time_bucket,
    sinks::{spawn_thread, start, write_once, SinkSetupV1, SpawnV1},
    *,
};
use crate::{
    problem::{ProblemCodeV1, ProblemV1},
    router, AppState, Gateway, LedgerWriteMode,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The lines queued for a telemetry, read without a writer thread.
pub(crate) struct Lines {
    entries: Receiver<EntryV1>,
    requests: u64,
}

impl Lines {
    /// The lines queued since the last call, as the writer would write them.
    pub(crate) fn take(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        for entry in self.entries.try_iter() {
            if let EntryV1::Line(line) = entry {
                lines.push(line.text(&mut self.requests));
            }
        }
        lines
    }
}

/// Queue the lines of `telemetry` where the returned value reads them.
pub(crate) fn capture(telemetry: &TelemetryV1) -> Lines {
    let (queue, entries) = mpsc::sync_channel(1_024);
    telemetry.attach(queue);
    Lines {
        entries,
        requests: 0,
    }
}

/// A telemetry with a fixed digest key whose every timed span lasts what
/// `elapsed` says.
pub(crate) fn fixed(elapsed: fn(Instant) -> Duration) -> TelemetryV1 {
    TelemetryV1(Arc::new(InnerV1 {
        key: [7; 32],
        elapsed,
        ..InnerV1::default()
    }))
}

/// The series of `telemetry` as written at the Unix epoch.
pub(crate) fn series(telemetry: &TelemetryV1) -> String {
    telemetry.0.metrics.render(0)
}

/// The committing writes of `gateway` timed so far.
pub(crate) fn commits(gateway: &Gateway) -> u64 {
    let buckets = &gateway.telemetry.0.metrics.commit;
    buckets
        .iter()
        .map(|bucket| bucket.load(Ordering::Relaxed))
        .sum()
}

/// The committing writes one new write to each POST route makes.
pub(crate) const COMMITS_PER_POST: &[(&str, u64)] = &[
    ("/v1/ledger/predictions", 0),
    ("/v1/timelines", 1),
    ("/v1/timelines/{timeline_id}/actions", 1),
    ("/v1/timelines/{timeline_id}/signals", 1),
    ("/v1/scenario-rooms", 1),
    ("/v1/scenario-rooms/{room_id}/revisions", 1),
    ("/v1/me/consent-revocations", 1),
    ("/v1/me/erasures", 1),
    ("/v1/me/exports", 1),
    ("/v1/preferences", 1),
    ("/v1/option-specs", 1),
    ("/v1/decision-previews", 1),
    ("/v1/decision-previews/{preview_id}/actions", 1),
    ("/v1/decision-previews/{preview_id}/forks", 1),
    ("/v1/decision-previews/{preview_id}/ensembles", 1),
    ("/v1/bridges/owntracks", 1),
];

/// Check that `gateway` timed, since `before`, the writes a POST to `route`
/// makes.
pub(crate) fn assert_commits(gateway: &Gateway, route: &str, before: u64) {
    let expected = COMMITS_PER_POST
        .iter()
        .find(|(name, _)| *name == route)
        .map(|(_, writes)| *writes);
    assert_eq!(Some(commits(gateway) - before), expected, "{route}");
}

fn gateway_with(telemetry: &TelemetryV1) -> TestResult<Gateway> {
    let mut gateway = Gateway::new(open_store(StoreConfig::Memory)?);
    gateway.telemetry = telemetry.clone();
    Ok(gateway)
}

fn app_of(gateway: Gateway) -> Router {
    router(AppState {
        gateway,
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    })
}

fn respond(status: StatusCode, code: Option<ProblemCodeV1>) -> Response {
    code.map_or_else(
        || status.into_response(),
        |code| ProblemV1::new(code, status, "detail text").into_response(),
    )
}

/// An app whose `route` and fallback answer `status` and `code`, under the
/// layer of `gateway`.
fn answering(
    gateway: Gateway,
    route: &str,
    (status, code): (StatusCode, Option<ProblemCodeV1>),
) -> Router {
    Router::new()
        .route(
            route,
            any(move || std::future::ready(respond(status, code))),
        )
        .fallback(move || std::future::ready(respond(status, code)))
        .layer(middleware::from_fn_with_state(gateway, observe))
}

async fn ask(app: &Router, method: &str, uri: &str) -> TestResult<StatusCode> {
    let request = Request::builder()
        .header("host", "localhost")
        .method(method)
        .uri(uri)
        .body(Body::empty())?;
    Ok(app.clone().oneshot(request).await?.status())
}

async fn create_timeline(app: &Router) -> TestResult<StatusCode> {
    let request = Request::builder()
        .header("host", "localhost")
        .header("content-type", "application/json")
        .method("POST")
        .uri("/v1/timelines")
        .body(Body::from(r#"{"name":"line"}"#))?;
    Ok(app.clone().oneshot(request).await?.status())
}

const EVENTS: &str = "/v1/timelines/{timeline_id}/events";
const EVENTS_URI: &str = "/v1/timelines/01JC0GATEWAYW90B0DY0000001/events";

#[tokio::test]
async fn a_request_line_holds_only_the_fixed_fields() -> TestResult {
    let telemetry = fixed(|_| Duration::from_millis(7));
    let mut lines = capture(&telemetry);
    let conflict = (
        StatusCode::CONFLICT,
        Some(ProblemCodeV1::IncompatibleProfile),
    );
    let refusing = answering(gateway_with(&telemetry)?, EVENTS, conflict);
    let uri = format!("{EVENTS_URI}?password=query-secret");
    ask(&refusing, "POST", &uri).await?;
    let failing = answering(
        gateway_with(&telemetry)?,
        EVENTS,
        (StatusCode::INTERNAL_SERVER_ERROR, None),
    );
    ask(&failing, "PUT", EVENTS_URI).await?;
    let missing = answering(
        gateway_with(&telemetry)?,
        EVENTS,
        (StatusCode::NOT_FOUND, None),
    );
    ask(&missing, "GET", "/v1/path-secret").await?;
    // The digest is the Python blake3 keyed hash of the identifier's bytes.
    let digest = "df23c6376c5265c8";
    let line = "piglor-gateway v=1 event=request";
    assert_eq!(
        lines.take(),
        [
            format!(
                "{line} req=1 method=POST route={EVENTS} status=409 \
                 code=incompatible-profile took=le_10ms res={digest}\n"
            ),
            format!(
                "{line} req=2 method=other route={EVENTS} status=500 code=none \
                 took=le_10ms res={digest}\n"
            ),
            format!(
                "{line} req=3 method=GET route=other status=404 code=none \
                 took=le_10ms res=none\n"
            ),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn reads_health_and_accepted_locations_leave_no_line_and_no_gap() -> TestResult {
    let telemetry = fixed(|_| Duration::ZERO);
    let mut lines = capture(&telemetry);
    let created = (StatusCode::CREATED, None);
    let writes = answering(gateway_with(&telemetry)?, "/v1/timelines", created);
    let location = answering(
        gateway_with(&telemetry)?,
        "/v1/bridges/owntracks",
        (StatusCode::OK, None),
    );
    let read = answering(
        gateway_with(&telemetry)?,
        "/v1/session",
        (StatusCode::OK, None),
    );
    let health = answering(
        gateway_with(&telemetry)?,
        "/health",
        (StatusCode::SERVICE_UNAVAILABLE, None),
    );
    ask(&writes, "POST", "/v1/timelines").await?;
    ask(&location, "POST", "/v1/bridges/owntracks").await?;
    ask(&read, "GET", "/v1/session").await?;
    ask(&health, "GET", "/health").await?;
    ask(&writes, "POST", "/v1/timelines").await?;
    let line = "piglor-gateway v=1 event=request";
    let rest = "method=POST route=/v1/timelines status=201 code=none took=le_5ms res=none\n";
    assert_eq!(
        lines.take(),
        [
            format!("{line} req=1 {rest}"),
            format!("{line} req=2 {rest}")
        ]
    );
    assert!(series(&telemetry).contains("piglor_unavailable_total{reason=\"temporary\"} 0"));
    Ok(())
}

#[tokio::test]
async fn a_refused_location_is_logged() -> TestResult {
    let telemetry = fixed(|_| Duration::ZERO);
    let mut lines = capture(&telemetry);
    let busy = (StatusCode::TOO_MANY_REQUESTS, None);
    let location = answering(gateway_with(&telemetry)?, "/v1/bridges/owntracks", busy);
    ask(&location, "POST", "/v1/bridges/owntracks").await?;
    assert_eq!(lines.take().len(), 1);
    Ok(())
}

#[tokio::test]
async fn an_admission_is_a_post_answered_with_success() -> TestResult {
    let telemetry = fixed(|_| Duration::from_millis(7));
    let created = answering(
        gateway_with(&telemetry)?,
        "/v1/timelines",
        (StatusCode::CREATED, None),
    );
    ask(&created, "POST", "/v1/timelines").await?;
    ask(&created, "GET", "/v1/timelines").await?;
    let refused = answering(
        gateway_with(&telemetry)?,
        "/v1/timelines",
        (StatusCode::BAD_REQUEST, None),
    );
    ask(&refused, "POST", "/v1/timelines").await?;
    let text = series(&telemetry);
    assert!(text.contains("piglor_admission_seconds_bucket{le=\"0.005\"} 0\n"));
    assert!(text.contains("piglor_admission_seconds_bucket{le=\"0.01\"} 1\n"));
    assert!(text.contains("piglor_admission_seconds_count 1\n"));
    Ok(())
}

#[tokio::test]
async fn a_commit_is_timed_into_its_bucket() {
    let telemetry = fixed(|_| Duration::from_millis(60));
    assert_eq!(telemetry.commit(std::future::ready(3)).await, 3);
    let text = series(&telemetry);
    assert!(text.contains("piglor_commit_seconds_bucket{le=\"0.05\"} 0\n"));
    assert!(text.contains("piglor_commit_seconds_bucket{le=\"0.1\"} 1\n"));
    assert!(text.contains("piglor_commit_seconds_count 1\n"));
}

#[test]
fn a_time_falls_in_the_first_bucket_it_does_not_pass() {
    assert_eq!(time_bucket(Duration::from_millis(5)), 0);
    assert_eq!(time_bucket(Duration::from_micros(5_001)), 1);
    assert_eq!(time_bucket(Duration::from_secs(5)), 6);
    assert_eq!(time_bucket(Duration::from_secs(6)), 7);
}

#[tokio::test]
async fn an_append_conflict_counts_on_a_post_alone() -> TestResult {
    let telemetry = fixed(|_| Duration::ZERO);
    let stale = (StatusCode::CONFLICT, Some(ProblemCodeV1::AppendConflict));
    let app = answering(gateway_with(&telemetry)?, EVENTS, stale);
    ask(&app, "POST", EVENTS_URI).await?;
    ask(&app, "GET", EVENTS_URI).await?;
    assert!(series(&telemetry).contains("piglor_append_conflicts_total 1\n"));
    Ok(())
}

/// `gateway`, shut down when `closed`.
async fn shut_if(closed: bool, gateway: Gateway) -> TestResult<Gateway> {
    if closed {
        gateway.shutdown().await?;
    }
    Ok(gateway)
}

#[tokio::test]
async fn each_unavailable_answer_is_counted_under_its_reason() -> TestResult {
    let telemetry = fixed(|_| Duration::ZERO);
    for (closed, status, code) in [
        (
            false,
            StatusCode::SERVICE_UNAVAILABLE,
            Some(ProblemCodeV1::ErasureAdmissionsClosed),
        ),
        (
            false,
            StatusCode::CONFLICT,
            Some(ProblemCodeV1::IncompatibleProfile),
        ),
        (false, StatusCode::GATEWAY_TIMEOUT, None),
        (false, StatusCode::TOO_MANY_REQUESTS, None),
        (false, StatusCode::SERVICE_UNAVAILABLE, None),
        (true, StatusCode::SERVICE_UNAVAILABLE, None),
        (false, StatusCode::INTERNAL_SERVER_ERROR, None),
    ] {
        let answer = (status, code);
        let app = answering(
            shut_if(closed, gateway_with(&telemetry)?).await?,
            "/v1/session",
            answer,
        );
        ask(&app, "GET", "/v1/session").await?;
    }
    let text = series(&telemetry);
    for reason in [
        "erasures-closed",
        "not-installed",
        "too-late",
        "busy",
        "store-down",
        "temporary",
    ] {
        let expected = format!("piglor_unavailable_total{{reason=\"{reason}\"}} 1\n");
        assert!(text.contains(&expected), "{expected}{text}");
    }
    Ok(())
}

#[test]
fn the_series_start_at_zero_and_have_no_sum() {
    let text = series(&TelemetryV1::default());
    assert!(text.starts_with(
        "# TYPE piglor_written_timestamp_seconds gauge\n\
         piglor_written_timestamp_seconds 0\n\
         # TYPE piglor_admission_seconds histogram\n\
         piglor_admission_seconds_bucket{le=\"0.005\"} 0\n"
    ));
    assert!(!text.contains("_sum"));
    let values = text.lines().filter(|line| !line.starts_with('#'));
    assert!(values.clone().all(|line| line.ends_with(" 0")), "{text}");
    // Three histograms of 9, 9 and 8 lines, 12 labelled counters, three
    // plain counters and the time of writing.
    assert_eq!(values.count(), 42);
}

#[test]
fn a_projection_lag_falls_in_its_bucket() {
    let telemetry = TelemetryV1::default();
    for events in [0, 1, 7, 10_001] {
        telemetry.projection_lag(events);
    }
    let text = series(&telemetry);
    for (bound, count) in [("0", 1), ("1", 2), ("10", 3), ("10000", 3), ("+Inf", 4)] {
        let expected = format!("piglor_projection_lag_events_bucket{{le=\"{bound}\"}} {count}\n");
        assert!(text.contains(&expected), "{expected}{text}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn claims_and_member_results_are_counted_by_state() {
    let telemetry = TelemetryV1::default();
    for state in [
        MemberStateV1::Complete,
        MemberStateV1::Incomplete,
        MemberStateV1::Failed,
    ] {
        telemetry.fork_claim(state);
    }
    for state in [
        MemberStateV1::Complete,
        MemberStateV1::Complete,
        MemberStateV1::Failed,
    ] {
        telemetry.evaluator_result(state);
    }
    let text = series(&telemetry);
    for (name, state, count) in [
        ("fork_claims", "complete", 1),
        ("fork_claims", "incomplete", 1),
        ("fork_claims", "failed", 1),
        ("evaluator_results", "complete", 2),
        ("evaluator_results", "incomplete", 0),
        ("evaluator_results", "failed", 1),
    ] {
        let expected = format!("piglor_{name}_total{{state=\"{state}\"}} {count}\n");
        assert!(text.contains(&expected), "{expected}{text}");
    }
}

#[test]
fn a_task_line_is_written_only_when_its_state_changes() {
    let telemetry = TelemetryV1::default();
    let mut lines = capture(&telemetry);
    telemetry.task(TaskV1::Shutdown, TaskStateV1::Ok, 0);
    telemetry.task(TaskV1::ReceiptMaintenance, TaskStateV1::Failed, 1);
    telemetry.task(TaskV1::ReceiptMaintenance, TaskStateV1::Failed, 2);
    telemetry.task(TaskV1::ErasureDriver, TaskStateV1::Deferred, 3);
    telemetry.task(TaskV1::CounterfactualWorker, TaskStateV1::Stopped, 0);
    telemetry.task(TaskV1::MetricsFile, TaskStateV1::Panicked, 0);
    telemetry.task(TaskV1::ReceiptMaintenance, TaskStateV1::Ok, 4);
    let line = "piglor-gateway v=1 event=task task=";
    assert_eq!(
        lines.take(),
        [
            format!("{line}receipt-maintenance state=failed count=1\n"),
            format!("{line}erasure-driver state=deferred count=3\n"),
            format!("{line}counterfactual-worker state=stopped count=0\n"),
            format!("{line}metrics-file state=panicked count=0\n"),
            format!("{line}receipt-maintenance state=ok count=4\n"),
        ]
    );
}

#[test]
fn a_line_is_dropped_only_by_a_queue_that_cannot_take_it() {
    let telemetry = TelemetryV1::default();
    telemetry.task(TaskV1::Shutdown, TaskStateV1::Failed, 0);
    let dropped = "piglor_log_lines_dropped_total 0\n";
    assert!(series(&telemetry).contains(dropped));
    let (queue, entries) = mpsc::sync_channel(1);
    telemetry.attach(queue);
    telemetry.task(TaskV1::MetricsFile, TaskStateV1::Failed, 0);
    telemetry.task(TaskV1::ErasureDriver, TaskStateV1::Failed, 0);
    drop(entries);
    telemetry.task(TaskV1::CounterfactualWorker, TaskStateV1::Failed, 0);
    assert!(series(&telemetry).contains("piglor_log_lines_dropped_total 2\n"));
}

/// A writer whose bytes the test reads back.
#[derive(Clone, Default)]
pub(crate) struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl SharedBuf {
    /// What was written so far.
    pub(crate) fn text(&self) -> String {
        let bytes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl Write for SharedBuf {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A writer that waits in its first write until `release` disconnects.
struct Stuck {
    entered: Sender<()>,
    release: Receiver<()>,
}

impl Write for Stuck {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.entered.send(()).ok();
        self.release.recv().ok();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A writer that takes nothing.
struct Broken;

impl Write for Broken {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("broken"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Sinks writing `log` and the metrics file `file`, once a minute.
pub(super) fn setup(
    log: io::Result<Box<dyn Write + Send>>,
    file: &Path,
    (queue, spawn): (usize, SpawnV1),
) -> SinkSetupV1 {
    SinkSetupV1 {
        log,
        file: file.to_path_buf(),
        queue,
        every: Duration::from_mins(1),
        spawn,
    }
}

#[tokio::test]
async fn a_stuck_log_writer_delays_no_request_and_drops_the_overflow() -> TestResult {
    let directory = tempfile::tempdir()?;
    let (entered, written) = mpsc::channel();
    let (release, held) = mpsc::channel::<()>();
    let stuck = Stuck {
        entered,
        release: held,
    };
    let telemetry = TelemetryV1::default();
    let file = directory.path().join("metrics");
    let sinks = start(
        &telemetry,
        setup(Ok(Box::new(stuck)), &file, (2, spawn_thread)),
    );
    let app = app_of(gateway_with(&telemetry)?);
    assert_eq!(create_timeline(&app).await?, StatusCode::CREATED);
    written.recv_timeout(Duration::from_secs(30))?;
    for _ in 0..9 {
        assert_eq!(create_timeline(&app).await?, StatusCode::CREATED);
    }
    assert!(series(&telemetry).contains("piglor_log_lines_dropped_total 7\n"));
    // The stop gives up on the stuck writer and the full queue.
    let stopping = Instant::now();
    sinks.stop();
    assert!(stopping.elapsed() < Duration::from_secs(20));
    drop(release);
    Ok(())
}

fn no_thread(_work: Box<dyn FnOnce() + Send>) -> io::Result<()> {
    Err(io::Error::other("no thread"))
}

#[tokio::test]
async fn a_failing_sink_changes_no_answer() -> TestResult {
    let directory = tempfile::tempdir()?;
    let missing = directory.path().join("missing").join("metrics");
    let spawn: SpawnV1 = spawn_thread;
    for (log, spawn, write_failures) in [
        (Ok(Box::new(Broken) as Box<dyn Write + Send>), spawn, 2),
        (
            Ok(Box::new(SharedBuf::default()) as Box<dyn Write + Send>),
            no_thread as SpawnV1,
            0,
        ),
        (Err(io::Error::other("no duplicate")), spawn, 2),
    ] {
        let telemetry = TelemetryV1::default();
        let sinks = start(&telemetry, setup(log, &missing, (8, spawn)));
        let app = app_of(gateway_with(&telemetry)?);
        assert_eq!(create_timeline(&app).await?, StatusCode::CREATED);
        sinks.stop();
        let text = series(&telemetry);
        let failures = format!("piglor_metrics_write_failures_total {write_failures}\n");
        assert!(text.contains(&failures), "{text}");
        assert!(
            !text.contains("piglor_log_lines_dropped_total 0\n"),
            "{text}"
        );
    }
    Ok(())
}

#[test]
fn a_failed_metrics_write_is_counted_logged_once_and_retried() -> TestResult {
    let directory = tempfile::tempdir()?;
    let parent = directory.path().join("run");
    let file = parent.join("gateway.metrics.v1");
    let telemetry = TelemetryV1::default();
    let mut lines = capture(&telemetry);
    write_once(&telemetry, &file);
    write_once(&telemetry, &file);
    fs::create_dir(&parent)?;
    write_once(&telemetry, &file);
    let written = fs::read_to_string(&file)?;
    assert!(written.contains("piglor_metrics_write_failures_total 2\n"));
    let line = "piglor-gateway v=1 event=task task=metrics-file state=";
    assert_eq!(
        lines.take(),
        [
            format!("{line}failed count=0\n"),
            format!("{line}ok count=0\n")
        ]
    );
    // A new file replaced the old name, which leaves no second file.
    assert_eq!(fs::read_dir(&parent)?.count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(fs::metadata(&file)?.permissions().mode() & 0o777, 0o600);
    }
    Ok(())
}

/// Wait for `file` to exist.
fn await_file(file: &Path) -> bool {
    let waiting = Instant::now();
    while !file.exists() && waiting.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(5));
    }
    file.exists()
}

#[test]
fn the_metrics_are_written_each_interval_and_the_queued_lines_at_the_stop() -> TestResult {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("metrics");
    let log = SharedBuf::default();
    let telemetry = TelemetryV1::default();
    let mut served = setup(Ok(Box::new(log.clone())), &file, (8, spawn_thread));
    served.every = Duration::from_millis(10);
    let sinks = start(&telemetry, served);
    assert!(await_file(&file));
    fs::remove_file(&file)?;
    assert!(await_file(&file));
    telemetry.task(TaskV1::Shutdown, TaskStateV1::Failed, 0);
    sinks.stop();
    assert_eq!(
        log.text(),
        "piglor-gateway v=1 event=task task=shutdown state=failed count=0\n"
    );
    let written = fs::read_to_string(&file)?;
    assert!(!written.contains("piglor_written_timestamp_seconds 0\n"));
    Ok(())
}

#[tokio::test]
async fn a_served_gateway_writes_standard_error_and_the_runtime_file() -> TestResult {
    let served = SinkSetupV1::served();
    assert!(served.log.is_ok());
    assert_eq!(served.file, Path::new("/run/pigloros/gateway.metrics.v1"));
    assert_eq!(
        (served.queue, served.every),
        (1_024, Duration::from_mins(1))
    );
    let gateway = Gateway::new(open_store(StoreConfig::Memory)?);
    start_sinks(&gateway).stop();
    Ok(())
}

/// Set in the child process of the panic test.
const PANIC_CHILD: &str = "PIGLOR_TELEMETRY_PANIC_CHILD";

#[test]
fn a_panic_writes_only_the_fixed_line() -> TestResult {
    let child = std::env::var_os(PANIC_CHILD).is_some();
    if child {
        install_panic_hook();
    }
    assert!(!child, "panic-canary");
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "telemetry::tests::a_panic_writes_only_the_fixed_line",
            "--exact",
            "--nocapture",
        ])
        .env(PANIC_CHILD, "1")
        .output()?;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr, "piglor-gateway v=1 event=panic\n");
    Ok(())
}
