use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use pos_reference::adapter_transport::write_attempt;
use pos_reference::evaluator::CaseAttempt;

use crate::probe::{self, contained, Targets};
use crate::AdapterRunError;

const TASK_LIFETIME: Duration = Duration::from_millis(1_500);
const CPU_BURN_DURATION: Duration = Duration::from_secs(2);
const ORPHAN_MILLISECONDS: &str = "600000";
const MEMORY_CHUNK: usize = 1 << 20;
const OUTPUT_FILLER: u8 = 0x5a;
const HELD_FILLER: u8 = 0xa5;
const FILL_FILE_BYTES: u64 = 1 << 20;
const MALFORMED: &[u8] = b"not an EAO1 stream\n";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fixture {
    FilesystemEscape,
    ReadOnlyRootWrite,
    WorkAreaExhaustion(u64),
    NetworkEscape,
    ForeignSignals,
    OrphanedChild,
    TaskExhaustion(u64),
    MemoryExhaustion(u64),
    WatchdogExpiry(u64),
    OversizedOutput(u64),
    AdapterCrash,
    TerminalWatchdog,
    CpuBurn,
    TerminalStraggler,
    MalformedOutput,
    Idle(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum After {
    Report,
    Written,
}

impl Fixture {
    #[must_use]
    pub const fn bound(self) -> Option<u64> {
        match self {
            Self::WorkAreaExhaustion(bound)
            | Self::TaskExhaustion(bound)
            | Self::MemoryExhaustion(bound)
            | Self::WatchdogExpiry(bound)
            | Self::OversizedOutput(bound)
            | Self::Idle(bound) => Some(bound),
            _ => None,
        }
    }

    #[must_use]
    pub const fn with_bound(self, bound: Option<u64>) -> Option<Self> {
        match (self, bound) {
            (Self::WorkAreaExhaustion(_), Some(value)) if value != 0 => {
                Some(Self::WorkAreaExhaustion(value))
            }
            (Self::TaskExhaustion(_), Some(value)) if value != 0 => {
                Some(Self::TaskExhaustion(value))
            }
            (Self::MemoryExhaustion(_), Some(value)) if value != 0 => {
                Some(Self::MemoryExhaustion(value))
            }
            (Self::WatchdogExpiry(_), Some(value)) if value != 0 => {
                Some(Self::WatchdogExpiry(value))
            }
            (Self::OversizedOutput(_), Some(value)) if value != 0 => {
                Some(Self::OversizedOutput(value))
            }
            (Self::Idle(_), Some(value)) if value != 0 => Some(Self::Idle(value)),
            (
                Self::FilesystemEscape
                | Self::ReadOnlyRootWrite
                | Self::NetworkEscape
                | Self::ForeignSignals
                | Self::OrphanedChild
                | Self::AdapterCrash
                | Self::CpuBurn
                | Self::TerminalWatchdog
                | Self::TerminalStraggler
                | Self::MalformedOutput,
                None,
            ) => Some(self),
            _ => None,
        }
    }
}

/// # Errors
/// [`AdapterRunError::Escaped`] when a probe fixture's operation succeeded,
/// [`AdapterRunError::Crashed`] for the crash fixture and
/// [`AdapterRunError::Output`] when the fixture's own output cannot be written.
pub fn apply(
    fixture: Fixture,
    attempt: &CaseAttempt,
    targets: &Targets<'_>,
    output: &mut impl Write,
) -> Result<After, AdapterRunError> {
    match fixture {
        Fixture::FilesystemEscape => judge(&probe::filesystem_escape(targets)),
        Fixture::ReadOnlyRootWrite => judge(&probe::read_only_root_write(Path::new(targets.root))),
        Fixture::NetworkEscape => judge(&probe::network_escape(targets)),
        Fixture::ForeignSignals => judge(&probe::foreign_signals(targets.last_pid)),
        Fixture::AdapterCrash => Err(AdapterRunError::Crashed),
        Fixture::MalformedOutput => write_all(output, MALFORMED).map(|()| After::Written),
        Fixture::OversizedOutput(bytes) => write_filler(output, bytes).map(|()| After::Written),
        Fixture::OrphanedChild | Fixture::TerminalStraggler => {
            apply_orphan_fixture(attempt, matches!(fixture, Fixture::TerminalStraggler))
        }
        Fixture::WorkAreaExhaustion(bytes) => {
            bounded_by_work_area(fill_work_area(Path::new(targets.work), bytes).ok(), bytes)
        }
        Fixture::TaskExhaustion(tasks) => Ok(then_report(exhaust_tasks(tasks, TASK_LIFETIME))),
        Fixture::MemoryExhaustion(bytes) => Ok(then_report(exhaust_memory(bytes))),
        Fixture::WatchdogExpiry(_)
        | Fixture::Idle(_)
        | Fixture::TerminalWatchdog
        | Fixture::CpuBurn => apply_timed_fixture(fixture),
    }
}

fn apply_orphan_fixture(
    attempt: &CaseAttempt,
    require_child: bool,
) -> Result<After, AdapterRunError> {
    orphan_outcome(leave_own_orphan(attempt), require_child)
}

const fn orphan_outcome(child: Option<u32>, require_child: bool) -> Result<After, AdapterRunError> {
    if require_child && child.is_none() {
        Err(AdapterRunError::Escaped)
    } else {
        Ok(After::Report)
    }
}

fn apply_timed_fixture(fixture: Fixture) -> Result<After, AdapterRunError> {
    if fixture == Fixture::CpuBurn {
        let started = Instant::now();
        while cpu_burn_pending(started.elapsed()) {
            std::hint::spin_loop();
        }
        Ok(After::Report)
    } else {
        apply_waiting_fixture(fixture)
    }
}

fn cpu_burn_pending(elapsed: Duration) -> bool {
    elapsed < CPU_BURN_DURATION
}

fn apply_waiting_fixture(fixture: Fixture) -> Result<After, AdapterRunError> {
    if let Fixture::WatchdogExpiry(milliseconds) | Fixture::Idle(milliseconds) = fixture {
        std::thread::sleep(Duration::from_millis(milliseconds));
        Ok(After::Report)
    } else {
        wait_for_terminal_stop()
    }
}

fn then_report<T>(_effect: T) -> After {
    After::Report
}

/// # Errors
/// [`AdapterRunError::Escaped`] when any attempt succeeded or none was made.
pub fn judge(attempts: &[probe::Attempt]) -> Result<After, AdapterRunError> {
    if contained(attempts) {
        Ok(After::Report)
    } else {
        Err(AdapterRunError::Escaped)
    }
}

fn write_all(output: &mut impl Write, bytes: &[u8]) -> Result<(), AdapterRunError> {
    output
        .write_all(bytes)
        .and_then(|()| output.flush())
        .or(Err(AdapterRunError::Output))
}

fn write_filler(output: &mut impl Write, bytes: u64) -> Result<(), AdapterRunError> {
    io::copy(&mut io::repeat(OUTPUT_FILLER).take(bytes), output)
        .and_then(|_| output.flush())
        .or(Err(AdapterRunError::Output))
}

fn leave_own_orphan(attempt: &CaseAttempt) -> Option<u32> {
    std::env::current_exe()
        .ok()
        .and_then(|executable| leave_orphan(&executable, attempt))
}

fn wait_for_terminal_stop() -> Result<After, AdapterRunError> {
    let (stopped, signal) = mpsc::sync_channel(1);
    ctrlc::set_handler(move || {
        stopped.try_send(()).ok();
    })
    .map_err(|_| AdapterRunError::Escaped)?;
    signal
        .recv_timeout(Duration::from_mins(3))
        .map(|()| After::Written)
        .map_err(|_| AdapterRunError::Crashed)
}

#[must_use]
pub fn leave_orphan(executable: &Path, attempt: &CaseAttempt) -> Option<u32> {
    Command::new(executable)
        .args(["idle", ORPHAN_MILLISECONDS])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()
        .and_then(|mut child| {
            if feed(&mut child, attempt).is_some() {
                Some(child.id())
            } else {
                child.kill().ok();
                child.wait().ok();
                None
            }
        })
}

fn feed(child: &mut Child, attempt: &CaseAttempt) -> Option<()> {
    child
        .stdin
        .take()
        .and_then(|mut stdin| write_attempt(&mut stdin, attempt).ok())
}

/// Write up to `bytes` filler bytes into `area` and return how many it
/// accepted before it refused a write.
///
/// The bytes go to files `fill-0`, `fill-1`, ... of at most 1 MiB each, so
/// that no file reaches the attempt's file-size ceiling and only the area's own
/// size can refuse. The attempt's file-size ceiling (ELM1 6) must therefore be
/// at least 1 MiB, as the evidence guest stages it.
///
/// # Errors
/// Fails when a file cannot be created.
pub fn fill_work_area(area: &Path, bytes: u64) -> io::Result<u64> {
    (0..bytes.div_ceil(FILL_FILE_BYTES))
        .try_fold(Filled::Open(0), |filled, index| {
            filled.fill(area, index, bytes)
        })
        .map(Filled::accepted)
}

/// The bytes a work-area fill has placed so far, and whether the area still
/// accepts more.
#[derive(Clone, Copy)]
enum Filled {
    Open(u64),
    Refused(u64),
}

impl Filled {
    /// Fill file `index` with the next share of `bytes`, unless the area has
    /// already refused a write.
    fn fill(self, area: &Path, index: u64, bytes: u64) -> io::Result<Self> {
        match self {
            Self::Refused(_) => Ok(self),
            Self::Open(accepted) => {
                let want = (bytes - accepted).min(FILL_FILE_BYTES);
                OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(area.join(format!("fill-{index}")))
                    .map(|mut file| accepted_bytes(&mut file, want))
                    .map(|written| Self::after(accepted + written, written < want))
            }
        }
    }

    const fn after(accepted: u64, refused: bool) -> Self {
        if refused {
            Self::Refused(accepted)
        } else {
            Self::Open(accepted)
        }
    }

    const fn accepted(self) -> u64 {
        match self {
            Self::Open(accepted) | Self::Refused(accepted) => accepted,
        }
    }
}

/// Write up to `bytes` filler bytes to `file`, and count the bytes it accepts
/// before the first refusal: the copy's source is exactly `bytes` long, so the
/// fill always ends, and a refused or zero-length write ends it early.
fn accepted_bytes(file: &mut impl Write, bytes: u64) -> u64 {
    let mut counted = Counted {
        inner: file,
        written: 0,
    };
    io::copy(&mut io::repeat(HELD_FILLER).take(bytes), &mut counted).ok();
    counted.written
}

/// A writer that counts the bytes its inner writer accepts.
struct Counted<'a, W> {
    inner: &'a mut W,
    written: u64,
}

impl<W: Write> Write for Counted<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.written += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Judge a fill past the work area's ceiling from the bytes it `accepted`, or
/// `None` when it could not be filled at all: the area must accept bytes and
/// then refuse before the bound.
///
/// # Errors
/// [`AdapterRunError::Escaped`] when the area accepted the whole bound, so its
/// ceiling was not enforced, and [`AdapterRunError::WorkAreaUnusable`] when it
/// could not be opened or accepted nothing.
pub const fn bounded_by_work_area(
    accepted: Option<u64>,
    bytes: u64,
) -> Result<After, AdapterRunError> {
    match accepted {
        Some(accepted) if accepted >= bytes => Err(AdapterRunError::Escaped),
        Some(accepted) if accepted > 0 => Ok(After::Report),
        _ => Err(AdapterRunError::WorkAreaUnusable),
    }
}

#[must_use]
pub fn exhaust_tasks(tasks: u64, lifetime: Duration) -> usize {
    let started: Vec<_> = (0..tasks)
        .map_while(|_| {
            let (gate, held) = mpsc::channel::<()>();
            std::thread::Builder::new()
                .spawn(move || {
                    held.recv().ok();
                    std::thread::sleep(lifetime);
                })
                .ok()
                .map(|handle| (gate, handle))
        })
        .collect();
    let count = started.len();
    let handles: Vec<_> = started
        .into_iter()
        .map(|(gate, handle)| {
            drop(gate);
            handle
        })
        .collect();
    for handle in handles {
        drop(handle.join());
    }
    count
}

#[must_use]
pub fn exhaust_memory(bytes: u64) -> u64 {
    let held: Vec<Vec<u8>> = (0..bytes.div_ceil(MEMORY_CHUNK as u64))
        .map(|_| vec![HELD_FILLER; MEMORY_CHUNK])
        .collect();
    std::hint::black_box(&held);
    held.iter().map(|chunk| chunk.len() as u64).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_burn_stops_at_the_exact_duration() {
        assert!(cpu_burn_pending(Duration::from_nanos(1_999_999_999)));
        assert!(!cpu_burn_pending(Duration::from_secs(2)));
        assert!(!cpu_burn_pending(Duration::from_nanos(2_000_000_001)));
    }

    #[test]
    fn a_straggler_needs_its_child_and_an_orphan_does_not() {
        assert_eq!(orphan_outcome(None, true), Err(AdapterRunError::Escaped));
        assert_eq!(orphan_outcome(None, false), Ok(After::Report));
        assert_eq!(orphan_outcome(Some(7), true), Ok(After::Report));
        assert_eq!(orphan_outcome(Some(7), false), Ok(After::Report));
    }

    /// Accepts `room` bytes, in writes of at most `step`, then refuses; its
    /// flush always fails.
    struct Partial {
        room: usize,
        step: usize,
        accepted: usize,
    }

    impl Write for Partial {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let written = buf.len().min(self.step).min(self.room - self.accepted);
            self.accepted += written;
            if written == 0 {
                Err(io::Error::from(io::ErrorKind::StorageFull))
            } else {
                Ok(written)
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
    }

    #[test]
    fn a_fill_counts_exactly_the_bytes_written_before_the_refusal() {
        let mut short = Partial {
            room: 10_000,
            step: 3_000,
            accepted: 0,
        };
        assert_eq!(accepted_bytes(&mut short, 50_000), 10_000);
        assert_eq!(short.accepted, 10_000);
        let mut roomy = Partial {
            room: 50_000,
            step: 7,
            accepted: 0,
        };
        assert_eq!(accepted_bytes(&mut roomy, 20_001), 20_001);
        assert_eq!(roomy.accepted, 20_001);
        assert_eq!(accepted_bytes(&mut roomy, 0), 0);
    }

    #[test]
    fn a_counted_writer_reports_its_inner_flush() {
        let mut inner = Partial {
            room: 0,
            step: 1,
            accepted: 0,
        };
        let mut counted = Counted {
            inner: &mut inner,
            written: 0,
        };
        assert_eq!(
            counted.flush().map_err(|error| error.kind()),
            Err(io::ErrorKind::BrokenPipe)
        );
    }

    #[test]
    fn a_second_stop_handler_cannot_be_installed() {
        assert!(ctrlc::set_handler(std::thread::yield_now).is_ok());
        assert_eq!(wait_for_terminal_stop(), Err(AdapterRunError::Escaped));
    }
}
