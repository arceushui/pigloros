//! The line queue, the two writer threads and the panic hook.

use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender},
        OnceLock,
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use super::{layer::RequestLineV1, metrics::add, TaskStateV1, TaskV1, TelemetryV1};
use crate::Gateway;

/// The lines that may wait for the log writer.
const QUEUE_LINES: usize = 1_024;
/// The time between two writes of the metrics file.
const WRITE_EVERY: Duration = Duration::from_mins(1);
/// The longest a stop waits for one writer thread.
const STOP_WAIT: Duration = Duration::from_secs(1);
/// Where the served Gateway writes its metrics.
const METRICS_FILE: &str = "/run/pigloros/gateway.metrics.v1";
/// The whole line a panic writes.
const PANIC_LINE: &str = "piglor-gateway v=1 event=panic\n";
/// Where the panic hook queues its line, once sinks run.
static PANIC_SINK: OnceLock<TelemetryV1> = OnceLock::new();

/// Start a thread running `work`.
pub(super) type SpawnV1 = fn(Box<dyn FnOnce() + Send>) -> io::Result<()>;

/// What the log writer is given.
pub(super) enum EntryV1 {
    Line(LineV1),
    /// Every line queued before this one is written; end.
    Stop,
}

/// One line.
pub(super) enum LineV1 {
    Request(RequestLineV1),
    Task {
        task: TaskV1,
        state: TaskStateV1,
        count: u64,
    },
    Panic,
}

impl LineV1 {
    /// The line with its newline; a request line takes the next of
    /// `requests`, so their numbers have no gaps.
    pub(super) fn text(&self, requests: &mut u64) -> String {
        match self {
            Self::Request(line) => {
                *requests += 1;
                line.text(*requests)
            }
            Self::Task { task, state, count } => format!(
                "piglor-gateway v=1 event=task task={} state={} count={count}\n",
                task.name(),
                state.name(),
            ),
            Self::Panic => PANIC_LINE.to_owned(),
        }
    }
}

/// Where the sinks write.
pub(super) struct SinkSetupV1 {
    pub(super) log: io::Result<Box<dyn Write + Send>>,
    pub(super) file: PathBuf,
    pub(super) queue: usize,
    pub(super) every: Duration,
    pub(super) spawn: SpawnV1,
}

impl SinkSetupV1 {
    /// The sinks of a served Gateway.
    pub(super) fn served() -> Self {
        Self {
            log: stderr_copy(),
            file: PathBuf::from(METRICS_FILE),
            queue: QUEUE_LINES,
            every: WRITE_EVERY,
            spawn: spawn_thread,
        }
    }
}

/// The writer of standard error.
///
/// On Unix it is a duplicate, so a stuck write holds no lock that another
/// writer of standard error needs.
fn stderr_copy() -> io::Result<Box<dyn Write + Send>> {
    #[cfg(unix)]
    let copy = std::os::fd::AsFd::as_fd(&io::stderr())
        .try_clone_to_owned()
        .map(fs::File::from);
    #[cfg(not(unix))]
    let copy = io::Result::Ok(io::stderr());
    copy.map(|copy| -> Box<dyn Write + Send> { Box::new(copy) })
}

pub(super) fn spawn_thread(work: Box<dyn FnOnce() + Send>) -> io::Result<()> {
    thread::Builder::new()
        .name("gateway-telemetry".to_owned())
        .spawn(work)
        .map(drop)
}

/// The running log writer and metrics writer of one served Gateway.
///
/// Dropping it writes the metrics a last time and the queued lines, waiting at
/// most one second for each, so a panic that ends the process loses neither.
#[must_use]
pub struct SinksV1 {
    lines: SyncSender<EntryV1>,
    /// Disconnects once the log writer ends.
    lines_done: Receiver<()>,
    /// Dropping it ends the metrics writer.
    metrics_stop: Sender<()>,
    /// Disconnects once the metrics writer ends.
    metrics_done: Receiver<()>,
    spawn: SpawnV1,
}

/// Write the lines and the metrics of `gateway` from now on.
///
/// A writer that cannot start is left out: the Gateway serves without it.
pub fn start_sinks(gateway: &Gateway) -> SinksV1 {
    start(&gateway.telemetry, SinkSetupV1::served())
}

/// [`start_sinks`] writing where `setup` says.
pub(super) fn start(telemetry: &TelemetryV1, setup: SinkSetupV1) -> SinksV1 {
    let (lines, entries) = mpsc::sync_channel(setup.queue);
    let (lines_running, lines_done) = mpsc::channel::<()>();
    let (metrics_stop, stop) = mpsc::channel::<()>();
    let (metrics_running, metrics_done) = mpsc::channel::<()>();
    telemetry.attach(lines.clone());
    let writer = telemetry.clone();
    if let Ok(mut out) = setup.log {
        (setup.spawn)(Box::new(move || {
            write_lines(&entries, &mut out, &writer);
            drop(lines_running);
        }))
        .ok();
    }
    PANIC_SINK.set(telemetry.clone()).ok();
    let (reader, file, every) = (telemetry.clone(), setup.file, setup.every);
    (setup.spawn)(Box::new(move || {
        write_metrics(&reader, &file, &stop, every);
        drop(metrics_running);
    }))
    .ok();
    SinksV1 {
        lines,
        lines_done,
        metrics_stop,
        metrics_done,
        spawn: setup.spawn,
    }
}

impl Drop for SinksV1 {
    fn drop(&mut self) {
        // The replaced sender is dropped, which ends the metrics writer.
        self.metrics_stop = mpsc::channel().0;
        self.metrics_done.recv_timeout(STOP_WAIT).ok();
        let lines = self.lines.clone();
        // Queuing the stop may wait on a full queue, so a thread does it.
        (self.spawn)(Box::new(move || {
            lines.send(EntryV1::Stop).ok();
        }))
        .ok();
        self.lines_done.recv_timeout(STOP_WAIT).ok();
    }
}

/// Write each queued line to `out` until the stop entry.
fn write_lines(entries: &Receiver<EntryV1>, out: &mut impl Write, telemetry: &TelemetryV1) {
    let mut requests = 0;
    while let Ok(EntryV1::Line(line)) = entries.recv() {
        if out.write_all(line.text(&mut requests).as_bytes()).is_err() {
            add(&telemetry.0.metrics.lines_dropped);
        }
    }
}

/// Write the metrics now, every `every` and once more when `stop` ends.
fn write_metrics(telemetry: &TelemetryV1, file: &Path, stop: &Receiver<()>, every: Duration) {
    write_once(telemetry, file);
    while stop.recv_timeout(every) == Err(RecvTimeoutError::Timeout) {
        write_once(telemetry, file);
    }
    write_once(telemetry, file);
}

/// Write the metrics file once; a failure is counted and logged.
pub(super) fn write_once(telemetry: &TelemetryV1, file: &Path) {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH);
    let written_at = since_epoch.unwrap_or_default().as_secs();
    let text = telemetry.0.metrics.render(written_at, telemetry.0.elapsed);
    let state = if replace(file, text.as_bytes()).is_ok() {
        TaskStateV1::Ok
    } else {
        add(&telemetry.0.metrics.write_failures);
        TaskStateV1::Failed
    };
    telemetry.task(TaskV1::MetricsFile, state, 0);
}

/// Replace `path` by a file of mode 0600 holding `bytes`: a new file, then
/// a rename.
fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let new = path.with_extension("new");
    fs::remove_file(&new).ok();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(&new)
        .and_then(|mut file| file.write_all(bytes))
        .and_then(|()| fs::rename(&new, path))
}

/// Replace the panic report by one fixed line, so no panic message reaches
/// standard error.
///
/// Once sinks run the line is only queued, so a stuck log delays no panicking
/// thread; before that, and without a log writer, it is written directly.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|_| {
        if !PANIC_SINK.get().is_some_and(TelemetryV1::queue_panic) {
            io::stderr().write_all(PANIC_LINE.as_bytes()).ok();
        }
    }));
}
