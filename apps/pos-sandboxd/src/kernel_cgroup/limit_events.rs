//! Bounded, descriptor-bound operating-limit event observations.

use std::collections::BTreeMap;
use std::fs::{File, Metadata};
use std::io::Read;
use std::num::NonZeroU32;

use rustix::fs::{openat2, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::pidfd_open;
use rustix::process::pidfd_send_signal;
use rustix::process::Pid;
use rustix::process::PidfdFlags;
use rustix::process::Signal;
use rustix::time::{clock_gettime, ClockId};

use super::{
    AttemptCgroupError, BoundAttemptCgroup, BoundCgroupIdentity, BoundCgroupPath, RESOLVE_CHILD,
};

const MAX_SOURCE_BYTES: u64 = 4096;

/// One exact cgroup v2 source of per-attempt operating-limit event evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub enum AttemptLimitEventSource {
    /// Non-hierarchical memory events for the bound cgroup.
    MemoryEventsLocal,
    /// Swap-limit events for the bound cgroup.
    MemorySwapEvents,
    /// Non-hierarchical task-limit events for the bound cgroup.
    PidsEventsLocal,
    /// CPU usage and throttling telemetry for the bound cgroup.
    CpuStat,
}

impl AttemptLimitEventSource {
    const fn index(self) -> usize {
        self as usize
    }

    /// Return the exact kernel filename associated with this raw evidence source.
    #[must_use]
    pub const fn file_name(self) -> &'static str {
        SOURCE_SPECS[self.index()].file_name
    }
}

/// A counter from the exact bound cgroup; CPU throttling is telemetry only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub enum AttemptLimitEventCounter {
    /// Processes killed by an out-of-memory killer.
    MemoryOomKill,
    /// Times memory use approached the configured maximum.
    MemoryMax,
    /// Times swap allocation failed at the maximum.
    SwapMax,
    /// Times task creation hit the process ceiling.
    PidsMax,
    /// CPU bandwidth periods in which throttling occurred.
    CpuNrThrottled,
    /// Total CPU bandwidth throttling time in microseconds.
    CpuThrottledUsec,
}

#[derive(Clone, Copy)]
struct SourceSpec {
    source: AttemptLimitEventSource,
    file_name: &'static str,
    required_counters: &'static [AttemptLimitEventCounter],
}

const SOURCE_SPECS: [SourceSpec; 4] = [
    SourceSpec {
        source: AttemptLimitEventSource::MemoryEventsLocal,
        file_name: "memory.events.local",
        required_counters: &[
            AttemptLimitEventCounter::MemoryOomKill,
            AttemptLimitEventCounter::MemoryMax,
        ],
    },
    SourceSpec {
        source: AttemptLimitEventSource::MemorySwapEvents,
        file_name: "memory.swap.events",
        required_counters: &[AttemptLimitEventCounter::SwapMax],
    },
    SourceSpec {
        source: AttemptLimitEventSource::PidsEventsLocal,
        file_name: "pids.events.local",
        required_counters: &[AttemptLimitEventCounter::PidsMax],
    },
    SourceSpec {
        source: AttemptLimitEventSource::CpuStat,
        file_name: "cpu.stat",
        required_counters: &[
            AttemptLimitEventCounter::CpuNrThrottled,
            AttemptLimitEventCounter::CpuThrottledUsec,
        ],
    },
];

#[derive(Clone, Copy)]
struct CounterSpec {
    counter: AttemptLimitEventCounter,
    key: &'static str,
}

const COUNTER_SPECS: [CounterSpec; 6] = [
    CounterSpec {
        counter: AttemptLimitEventCounter::MemoryOomKill,
        key: "oom_kill",
    },
    CounterSpec {
        counter: AttemptLimitEventCounter::MemoryMax,
        key: "max",
    },
    CounterSpec {
        counter: AttemptLimitEventCounter::SwapMax,
        key: "max",
    },
    CounterSpec {
        counter: AttemptLimitEventCounter::PidsMax,
        key: "max",
    },
    CounterSpec {
        counter: AttemptLimitEventCounter::CpuNrThrottled,
        key: "nr_throttled",
    },
    CounterSpec {
        counter: AttemptLimitEventCounter::CpuThrottledUsec,
        key: "throttled_usec",
    },
];

impl AttemptLimitEventCounter {
    const fn index(self) -> usize {
        self as usize
    }

    const fn key(self) -> &'static str {
        COUNTER_SPECS[self.index()].key
    }
}

/// One complete bounded set of raw operating-limit event sources.
///
/// This is a read-only snapshot, not a claim of resource exhaustion or cleanup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptLimitEventSnapshot {
    identity: BoundCgroupIdentity,
    raw: [Vec<u8>; SOURCE_SPECS.len()],
    counters: [u64; COUNTER_SPECS.len()],
    monotonic_seconds: i64,
    monotonic_nanoseconds: i64,
}

impl AttemptLimitEventSnapshot {
    /// The snapshot of the cgroup `identity` with the four sources `raw`,
    /// captured at `observed` seconds and nanoseconds, for the terminal
    /// records' tests. Its parsed counters are unused there and zero.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn for_test(
        identity: (u64, u64),
        raw: [Vec<u8>; 4],
        (monotonic_seconds, monotonic_nanoseconds): (i64, i64),
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Self {
            identity: super::BoundCgroupIdentity::for_test(identity)?,
            raw,
            counters: [0; COUNTER_SPECS.len()],
            monotonic_seconds,
            monotonic_nanoseconds,
        })
    }

    /// Return the exact deterministic unit name.
    #[must_use]
    pub const fn unit_name(&self) -> &crate::TransientServiceUnitName {
        &self.identity.unit_name
    }

    /// Return the verified systemd unit object path.
    #[must_use]
    pub fn unit_path(&self) -> &str {
        self.identity.unit_path.as_str()
    }

    /// Return the manager-reported cgroup path.
    #[must_use]
    pub fn control_group(&self) -> &str {
        &self.identity.control_group
    }

    /// Return the device and inode of the retained cgroup directory.
    #[must_use]
    pub const fn cgroup_identity(&self) -> (u64, u64) {
        (self.identity.device, self.identity.inode)
    }

    /// Return the exact bounded source bytes for later signed evidence.
    #[must_use]
    pub fn raw(&self, source: AttemptLimitEventSource) -> &[u8] {
        &self.raw[source.index()]
    }

    /// Return one absolute kernel event counter without assigning an outcome.
    #[must_use]
    pub const fn counter(&self, counter: AttemptLimitEventCounter) -> u64 {
        self.counters[counter.index()]
    }

    /// Return the `CLOCK_MONOTONIC` capture time as seconds and nanoseconds.
    #[must_use]
    pub const fn observed_monotonic(&self) -> (i64, i64) {
        (self.monotonic_seconds, self.monotonic_nanoseconds)
    }

    /// The capture time in `CLOCK_MONOTONIC` nanoseconds (ADR-069 R9 §4.1);
    /// `None` for a negative component or a sum above `u64::MAX`, which is
    /// an unreadable time: a provider fault (R9 Amendment 1 change F).
    pub(crate) fn observed_at_ns(&self) -> Option<u64> {
        u64::try_from(self.monotonic_seconds)
            .ok()
            .zip(u64::try_from(self.monotonic_nanoseconds).ok())
            .and_then(|(seconds, nanoseconds)| {
                seconds
                    .checked_mul(1_000_000_000)
                    .and_then(|whole| whole.checked_add(nanoseconds))
            })
    }

    /// Compare two snapshots of one bound cgroup using checked counter deltas.
    ///
    /// The caller must capture the baseline before releasing the launcher and
    /// the terminal snapshot after payload exit but before cgroup removal.
    /// This comparison does not classify a terminal outcome.
    ///
    /// # Errors
    /// Rejects changed identity, reversed observation time, or any decreased
    /// required counter.
    pub fn delta_to(self, terminal: Self) -> Result<AttemptLimitEventDelta, AttemptCgroupError> {
        if self.identity != terminal.identity {
            return Err(AttemptCgroupError::LimitEventIdentityMismatch);
        }
        if self.observed_monotonic() > terminal.observed_monotonic() {
            return Err(AttemptCgroupError::LimitEventTimeReversed);
        }
        let mut increases = [0; COUNTER_SPECS.len()];
        for spec in COUNTER_SPECS {
            let counter = spec.counter;
            let index = counter.index();
            increases[index] = terminal.counters[index]
                .checked_sub(self.counters[index])
                .ok_or(AttemptCgroupError::LimitEventCounterDecreased { counter })?;
        }
        Ok(AttemptLimitEventDelta {
            baseline: self,
            terminal,
            increases,
        })
    }
}

/// Checked counter increases with both immutable raw-source snapshots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptLimitEventDelta {
    baseline: AttemptLimitEventSnapshot,
    terminal: AttemptLimitEventSnapshot,
    increases: [u64; COUNTER_SPECS.len()],
}

impl AttemptLimitEventDelta {
    /// Return the pre-release baseline and its raw evidence.
    #[must_use]
    pub const fn baseline(&self) -> &AttemptLimitEventSnapshot {
        &self.baseline
    }

    /// Return the post-exit terminal snapshot and its raw evidence.
    #[must_use]
    pub const fn terminal(&self) -> &AttemptLimitEventSnapshot {
        &self.terminal
    }

    /// Return a checked increase; CPU throttling alone is telemetry.
    #[must_use]
    pub const fn increase(&self, counter: AttemptLimitEventCounter) -> u64 {
        self.increases[counter.index()]
    }
}

impl BoundAttemptCgroup {
    /// Capture all required operating-limit event sources from the exact bound cgroup.
    ///
    /// This method never writes cgroup controllers or interprets event counters
    /// as a terminal result. The caller owns capture ordering around release
    /// and exit, and must keep the cgroup alive through the terminal capture.
    ///
    /// # Errors
    /// Rejects identity replacement or any missing, unsafe, unreadable,
    /// oversized, malformed, or incomplete source.
    pub fn capture_limit_events(&self) -> Result<AttemptLimitEventSnapshot, AttemptCgroupError> {
        self.capture_limit_events_with_verifier(Self::verify_limit_event_identity)
    }

    /// Read the terminal counters and the retained work mount while the verified
    /// control process occupies the original cgroup alone.
    ///
    /// The caller identifies the control process from the manager; the membership checks
    /// before and after the reads prove it alone in the cgroup.
    ///
    /// # Errors
    /// Rejects an unreadable source, a changed cgroup identity, another process,
    /// or a descendant cgroup at either membership check.
    pub fn capture_terminal_events<T>(
        &self,
        control_pid: NonZeroU32,
        read_work: impl FnOnce() -> T,
    ) -> Result<(AttemptLimitEventSnapshot, T), AttemptCgroupError> {
        self.require_sole_process(control_pid)?;
        let terminal = self.capture_limit_events()?;
        let work = read_work();
        self.require_sole_process(control_pid)?;
        Ok((terminal, work))
    }

    pub(crate) fn require_sole_process(
        &self,
        control_pid: NonZeroU32,
    ) -> Result<(), AttemptCgroupError> {
        let processes = self.listed_processes()?;
        let descendants = self.descendant_count()?;
        if descendants != 0 || processes.as_slice() != [control_pid.get()] {
            return Err(AttemptCgroupError::ControlProcessNotAlone);
        }
        self.verify_limit_event_identity()
    }

    /// The process IDs `cgroup.procs` lists for the bound cgroup.
    fn listed_processes(&self) -> Result<Vec<u32>, AttemptCgroupError> {
        const PROCS: &str = "cgroup.procs";
        self.verify_limit_event_identity()?;
        let raw = self.read_cgroup_source(PROCS)?;
        let processes = if raw.is_empty() {
            Some(Vec::new())
        } else if raw.ends_with(b"\n") {
            raw[..raw.len() - 1]
                .split(|byte| *byte == b'\n')
                .map(|line| {
                    if line.is_empty() || line[0] == b'0' {
                        return None;
                    }
                    line.iter().try_fold(0_u32, |process, byte| {
                        if byte.is_ascii_digit() {
                            process.checked_mul(10)?.checked_add(u32::from(byte - b'0'))
                        } else {
                            None
                        }
                    })
                })
                .collect()
        } else {
            None
        };
        processes.ok_or(AttemptCgroupError::CgroupSourceMalformed { property: PROCS })
    }

    /// How many descendant cgroups the bound cgroup has.
    fn descendant_count(&self) -> Result<u64, AttemptCgroupError> {
        const STAT: &str = "cgroup.stat";
        self.verify_limit_event_identity()?;
        let stat = self.read_cgroup_source(STAT)?;
        parse_flat_counters(&stat, STAT)?
            .get("nr_descendants")
            .copied()
            .ok_or(AttemptCgroupError::CgroupSourceMalformed { property: STAT })
    }

    /// Whether the bound cgroup has no descendant and lists no process other than `held`.
    pub(super) fn is_empty_except_process(
        &self,
        held: NonZeroU32,
    ) -> Result<bool, AttemptCgroupError> {
        let alone = self
            .listed_processes()?
            .iter()
            .all(|process| *process == held.get());
        Ok(alone && self.descendant_count()? == 0)
    }

    /// SIGKILL every listed process other than `held`. A pidfd is opened for each while it is
    /// listed, and only the processes still listed on the second read are signalled, so a
    /// recycled process ID is never hit.
    pub(super) fn kill_other_processes(&self, held: NonZeroU32) -> Result<(), AttemptCgroupError> {
        let opened: Vec<_> = self
            .listed_processes()?
            .into_iter()
            .filter(|process| *process != held.get())
            .filter_map(|process| {
                let pid = i32::try_from(process).ok().and_then(Pid::from_raw)?;
                Some((process, pidfd_open(pid, PidfdFlags::empty()).ok()?))
            })
            .collect();
        self.listed_processes().map(|listed| {
            opened
                .iter()
                .filter(|(process, _)| listed.contains(process))
                .for_each(|(_, pidfd)| {
                    pidfd_send_signal(pidfd, Signal::KILL).ok();
                });
        })
    }

    fn capture_limit_events_with_verifier(
        &self,
        mut verify: impl FnMut(&Self) -> Result<(), AttemptCgroupError>,
    ) -> Result<AttemptLimitEventSnapshot, AttemptCgroupError> {
        verify(self)?;
        let mut raw = std::array::from_fn(|_| Vec::new());
        let mut counters = [0; COUNTER_SPECS.len()];
        for spec in SOURCE_SPECS {
            let source = spec.source;
            let bytes = self.read_cgroup_source(source.file_name())?;
            let parsed = parse_flat_counters(&bytes, source.file_name())?;
            for &counter in spec.required_counters {
                let Some(&value) = parsed.get(counter.key()) else {
                    return Err(AttemptCgroupError::CgroupSourceMalformed {
                        property: source.file_name(),
                    });
                };
                counters[counter.index()] = value;
            }
            raw[source.index()] = bytes;
        }
        verify(self)?;
        let observed = clock_gettime(ClockId::Monotonic);
        Ok(AttemptLimitEventSnapshot {
            identity: self.identity.clone(),
            raw,
            counters,
            monotonic_seconds: observed.tv_sec,
            monotonic_nanoseconds: observed.tv_nsec,
        })
    }

    fn verify_limit_event_identity(&self) -> Result<(), AttemptCgroupError> {
        self.verify_limit_event_identity_with_metadata(File::metadata)
    }

    fn verify_limit_event_identity_with_metadata(
        &self,
        read_metadata: impl FnMut(&File) -> std::io::Result<Metadata>,
    ) -> Result<(), AttemptCgroupError> {
        match self.inspect_path_with_metadata(read_metadata)? {
            BoundCgroupPath::Present => Ok(()),
            BoundCgroupPath::Missing { .. } => Err(AttemptCgroupError::PathOpen(Errno::NOENT)),
        }
    }

    fn read_cgroup_source(&self, property: &'static str) -> Result<Vec<u8>, AttemptCgroupError> {
        let mut file = openat2(
            &self.directory,
            property,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            RESOLVE_CHILD,
        )
        .map(File::from)
        .map_err(|error| AttemptCgroupError::CgroupSourceOpen { property, error })?;
        let mut raw = Vec::new();
        (&mut file)
            .take(MAX_SOURCE_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|error| AttemptCgroupError::CgroupSourceRead { property, error })?;
        if raw.len() as u64 > MAX_SOURCE_BYTES {
            return Err(AttemptCgroupError::CgroupSourceTooLong { property });
        }
        Ok(raw)
    }
}

fn parse_flat_counters<'a>(
    raw: &'a [u8],
    property: &'static str,
) -> Result<BTreeMap<&'a str, u64>, AttemptCgroupError> {
    let malformed = || AttemptCgroupError::CgroupSourceMalformed { property };
    let text = std::str::from_utf8(raw).map_err(|_| malformed())?;
    if !raw.ends_with(b"\n") {
        return Err(malformed());
    }
    let mut counters = BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let (Some(key), Some(value), None) = (fields.next(), fields.next(), fields.next()) else {
            return Err(malformed());
        };
        if !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(malformed());
        }
        let value = value.parse().map_err(|_| malformed())?;
        if counters.insert(key, value).is_some() {
            return Err(malformed());
        }
    }
    Ok(counters)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::error::Error;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    use zbus::OwnedObjectPath;

    use crate::{CgroupRoot, TransientServiceUnitName};

    use super::*;

    fn sources() -> impl Iterator<Item = AttemptLimitEventSource> {
        SOURCE_SPECS.into_iter().map(|spec| spec.source)
    }

    fn counters() -> impl Iterator<Item = AttemptLimitEventCounter> {
        COUNTER_SPECS.into_iter().map(|spec| spec.counter)
    }

    fn source_bytes(source: AttemptLimitEventSource) -> &'static [u8] {
        match source {
            AttemptLimitEventSource::MemoryEventsLocal => {
                b"low 0\nmax 5\noom_kill 5\nfuture_counter 8\n"
            }
            AttemptLimitEventSource::MemorySwapEvents => b"max 5\nfail 0\n",
            AttemptLimitEventSource::PidsEventsLocal => b"max 5\n",
            AttemptLimitEventSource::CpuStat => b"usage_usec 9\nnr_throttled 5\nthrottled_usec 5\n",
        }
    }

    fn fixture(root: &Path) -> Result<(BoundAttemptCgroup, PathBuf), Box<dyn Error>> {
        let directory = root.join("system.slice/test.service");
        fs::create_dir_all(&directory)?;
        fs::write(directory.join("cgroup.events"), b"populated 1\n")?;
        for source in sources() {
            fs::write(directory.join(source.file_name()), source_bytes(source))?;
        }
        let bound = BoundAttemptCgroup::open(
            CgroupRoot::for_test(File::open(root)?),
            TransientServiceUnitName::from_attempt_id([1; 16])?,
            OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/test")?,
            "/system.slice/test.service".to_owned(),
        )?;
        Ok((bound, directory))
    }

    #[test]
    fn captures_exact_raw_sources_and_checked_terminal_increases() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let (bound, directory) = fixture(temporary.path())?;
        let baseline = bound.capture_limit_events()?;
        assert_eq!(
            baseline.unit_name(),
            &TransientServiceUnitName::from_attempt_id([1; 16])?
        );
        assert_eq!(baseline.unit_path(), "/org/freedesktop/systemd1/unit/test");
        assert_eq!(baseline.control_group(), "/system.slice/test.service");
        assert!(baseline.cgroup_identity().1 > 0);
        assert!(baseline.observed_monotonic().0 >= 0);
        for source in sources() {
            assert_eq!(baseline.raw(source), source_bytes(source));
        }
        for counter in counters() {
            assert_eq!(baseline.counter(counter), 5);
        }

        fs::write(
            directory.join("memory.events.local"),
            b"low 0\nmax 6\noom_kill 7\nfuture_counter 9\n",
        )?;
        fs::write(directory.join("memory.swap.events"), b"max 8\nfail 0\n")?;
        fs::write(directory.join("pids.events.local"), b"max 9\n")?;
        fs::write(
            directory.join("cpu.stat"),
            b"usage_usec 30\nnr_throttled 10\nthrottled_usec 12\n",
        )?;
        let terminal = bound.capture_limit_events()?;
        assert!(baseline.observed_monotonic() <= terminal.observed_monotonic());
        let delta = baseline.delta_to(terminal)?;
        assert_eq!(delta.increase(AttemptLimitEventCounter::MemoryOomKill), 2);
        assert_eq!(delta.increase(AttemptLimitEventCounter::MemoryMax), 1);
        assert_eq!(delta.increase(AttemptLimitEventCounter::SwapMax), 3);
        assert_eq!(delta.increase(AttemptLimitEventCounter::PidsMax), 4);
        assert_eq!(delta.increase(AttemptLimitEventCounter::CpuNrThrottled), 5);
        assert_eq!(
            delta.increase(AttemptLimitEventCounter::CpuThrottledUsec),
            7
        );
        assert_eq!(
            delta
                .baseline()
                .counter(AttemptLimitEventCounter::MemoryOomKill),
            5
        );
        assert_eq!(
            delta
                .terminal()
                .counter(AttemptLimitEventCounter::MemoryOomKill),
            7
        );
        assert_eq!(
            delta
                .terminal()
                .raw(AttemptLimitEventSource::MemoryEventsLocal),
            b"low 0\nmax 6\noom_kill 7\nfuture_counter 9\n"
        );
        Ok(())
    }

    #[test]
    fn terminal_capture_checks_membership_around_counters_and_work() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let (bound, directory) = fixture(temporary.path())?;
        let processes = directory.join("cgroup.procs");
        let stat = directory.join("cgroup.stat");
        let pid = NonZeroU32::new(42).ok_or("control PID")?;
        fs::write(&processes, b"42\n")?;
        fs::write(&stat, b"nr_descendants 0\nnr_dying_descendants 0\n")?;

        let (terminal, work) = bound.capture_terminal_events(pid, || 7)?;
        assert_eq!(work, 7);
        for source in sources() {
            assert_eq!(terminal.raw(source), source_bytes(source));
        }

        let result = bound.capture_terminal_events(pid, || fs::write(&processes, b"42\n43\n"));
        assert!(matches!(
            result,
            Err(AttemptCgroupError::ControlProcessNotAlone)
        ));
        assert_eq!(fs::read(&processes)?, b"42\n43\n");
        Ok(())
    }

    #[test]
    fn terminal_capture_needs_exact_membership_before_reading_work() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let (bound, directory) = fixture(temporary.path())?;
        let processes = directory.join("cgroup.procs");
        let stat = directory.join("cgroup.stat");
        let pid = NonZeroU32::new(42).ok_or("control PID")?;
        let reads = std::cell::Cell::new(0);
        let read_work = || reads.set(reads.get() + 1);
        for row in [b"".as_slice(), b"43\n", b"42\n42\n"] {
            fs::write(&processes, row)?;
            fs::write(&stat, b"nr_descendants 0\n")?;
            assert!(matches!(
                bound.capture_terminal_events(pid, read_work),
                Err(AttemptCgroupError::ControlProcessNotAlone)
            ));
        }
        for row in [
            b"+42\n".as_slice(),
            b"042\n",
            b"0\n",
            b"\n",
            b"42x\n",
            b"4294967296\n",
            b"9999999999\n",
        ] {
            fs::write(&processes, row)?;
            fs::write(&stat, b"nr_descendants 0\n")?;
            assert!(matches!(
                bound.capture_terminal_events(pid, read_work),
                Err(AttemptCgroupError::CgroupSourceMalformed {
                    property: "cgroup.procs"
                })
            ));
        }
        fs::write(&processes, b"42")?;
        fs::write(&stat, b"nr_descendants 0\n")?;
        assert!(matches!(
            bound.capture_terminal_events(pid, read_work),
            Err(AttemptCgroupError::CgroupSourceMalformed {
                property: "cgroup.procs"
            })
        ));
        fs::write(&processes, b"42\n")?;
        fs::write(&stat, b"nr_descendants 1\n")?;
        assert!(matches!(
            bound.capture_terminal_events(pid, read_work),
            Err(AttemptCgroupError::ControlProcessNotAlone)
        ));

        for row in [
            b"nr_dying_descendants 0\n".as_slice(),
            b"nr_descendants 0\nnr_descendants 0\n",
        ] {
            fs::write(&stat, row)?;
            assert!(matches!(
                bound.capture_terminal_events(pid, read_work),
                Err(AttemptCgroupError::CgroupSourceMalformed {
                    property: "cgroup.stat"
                })
            ));
        }
        assert_eq!(reads.get(), 0);
        Ok(())
    }

    #[test]
    fn terminal_capture_rejects_missing_sources_or_cgroup_before_reading_work(
    ) -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let (bound, directory) = fixture(temporary.path())?;
        let pid = NonZeroU32::new(42).ok_or("control PID")?;
        fs::write(directory.join("cgroup.stat"), b"nr_descendants 0\n")?;
        fs::write(directory.join("cgroup.procs"), b"42\n")?;
        let work_reads = std::cell::Cell::new(0);
        let read_work = || work_reads.set(work_reads.get() + 1);

        for property in ["cgroup.stat", "cgroup.procs", "pids.events.local"] {
            let path = directory.join(property);
            let bytes = fs::read(&path)?;
            fs::remove_file(&path)?;
            assert!(matches!(
                bound.capture_terminal_events(pid, read_work),
                Err(AttemptCgroupError::CgroupSourceOpen {
                    property: missing,
                    error: Errno::NOENT
                }) if missing == property
            ));
            fs::write(path, bytes)?;
        }

        fs::rename(&directory, directory.with_extension("retired"))?;
        assert!(matches!(
            bound.capture_terminal_events(pid, read_work),
            Err(AttemptCgroupError::PathOpen(Errno::NOENT))
        ));
        assert_eq!(work_reads.get(), 0);
        Ok(())
    }

    #[test]
    fn unchanged_and_cpu_throttling_only_snapshots_do_not_claim_exhaustion(
    ) -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let (bound, directory) = fixture(temporary.path())?;
        let baseline = bound.capture_limit_events()?;
        let unchanged = baseline.clone().delta_to(baseline.clone())?;
        for counter in counters() {
            assert_eq!(unchanged.increase(counter), 0);
        }
        fs::write(
            directory.join("cpu.stat"),
            b"usage_usec 30\nnr_throttled 6\nthrottled_usec 15\n",
        )?;
        let delta = baseline.delta_to(bound.capture_limit_events()?)?;
        for counter in [
            AttemptLimitEventCounter::MemoryOomKill,
            AttemptLimitEventCounter::MemoryMax,
            AttemptLimitEventCounter::SwapMax,
            AttemptLimitEventCounter::PidsMax,
        ] {
            assert_eq!(delta.increase(counter), 0);
        }
        assert_eq!(delta.increase(AttemptLimitEventCounter::CpuNrThrottled), 1);
        assert_eq!(
            delta.increase(AttemptLimitEventCounter::CpuThrottledUsec),
            10
        );
        Ok(())
    }

    #[test]
    fn all_sources_reject_missing_duplicate_malformed_and_overflowing_values(
    ) -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let (bound, directory) = fixture(temporary.path())?;
        let invalid: [&[u8]; 9] = [
            b"",
            b"\xff\n",
            b"unknown 1\n",
            b"foo 1",
            b"foo\n",
            b"foo 1 extra\n",
            b"foo +1\n",
            b"foo 18446744073709551616\n",
            b"foo 1\nfoo 2\n",
        ];
        for source in sources() {
            let path = directory.join(source.file_name());
            for bytes in invalid {
                fs::write(&path, bytes)?;
                assert!(matches!(
                    bound.capture_limit_events(),
                    Err(AttemptCgroupError::CgroupSourceMalformed { property })
                        if property == source.file_name()
                ));
            }
            fs::write(&path, source_bytes(source))?;
        }
        Ok(())
    }

    #[test]
    fn source_open_read_and_bound_errors_fail_closed() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let (bound, directory) = fixture(temporary.path())?;
        let outside = temporary.path().join("outside");
        fs::write(&outside, b"max 5\n")?;
        for source in sources() {
            let path = directory.join(source.file_name());
            fs::remove_file(&path)?;
            assert!(matches!(
                bound.capture_limit_events(),
                Err(AttemptCgroupError::CgroupSourceOpen { property, .. })
                    if property == source.file_name()
            ));
            symlink(&outside, &path)?;
            assert!(matches!(
                bound.capture_limit_events(),
                Err(AttemptCgroupError::CgroupSourceOpen { property, .. })
                    if property == source.file_name()
            ));
            fs::remove_file(&path)?;
            fs::write(&path, source_bytes(source))?;
        }

        let memory = directory.join("memory.events.local");
        fs::remove_file(&memory)?;
        fs::create_dir(&memory)?;
        assert!(matches!(
            bound.capture_limit_events(),
            Err(AttemptCgroupError::CgroupSourceRead {
                property: "memory.events.local",
                ..
            })
        ));
        fs::remove_dir(&memory)?;
        let limit = usize::try_from(MAX_SOURCE_BYTES)?;
        let mut maximum = b"max 5\noom_kill 5\n".to_vec();
        maximum.resize(limit - 3, b'x');
        maximum.extend_from_slice(b" 0\n");
        fs::write(&memory, &maximum)?;
        let snapshot = bound.capture_limit_events()?;
        assert_eq!(
            snapshot.raw(AttemptLimitEventSource::MemoryEventsLocal),
            maximum
        );
        maximum.push(b'\n');
        fs::write(&memory, maximum)?;
        assert!(matches!(
            bound.capture_limit_events(),
            Err(AttemptCgroupError::CgroupSourceTooLong {
                property: "memory.events.local"
            })
        ));
        Ok(())
    }

    #[test]
    fn bound_path_replacement_and_invalid_identity_reject_capture() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let (mut bound, directory) = fixture(temporary.path())?;
        let original_device = bound.identity.device;
        bound.identity.device = original_device.wrapping_add(1);
        assert!(matches!(
            bound.capture_limit_events(),
            Err(AttemptCgroupError::PathReused)
        ));
        bound.identity.device = original_device;
        bound.identity.control_group = "/".to_owned();
        assert!(matches!(
            bound.capture_limit_events(),
            Err(AttemptCgroupError::InvalidPath)
        ));
        bound.identity.control_group = "/system.slice/test.service".to_owned();
        let moved = directory.with_file_name("moved.service");
        fs::rename(&directory, &moved)?;
        fs::create_dir(&directory)?;
        assert!(matches!(
            bound.capture_limit_events(),
            Err(AttemptCgroupError::PathReused)
        ));
        fs::remove_dir(&directory)?;
        assert!(matches!(
            bound.capture_limit_events(),
            Err(AttemptCgroupError::PathOpen(_))
        ));
        Ok(())
    }

    #[test]
    fn identity_metadata_read_errors_fail_closed() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let (bound, _directory) = fixture(temporary.path())?;
        assert!(matches!(
            bound.verify_limit_event_identity_with_metadata(|_| Err(std::io::Error::other(
                "retained metadata read failed"
            ))),
            Err(AttemptCgroupError::Metadata(_))
        ));

        let mut reads = 0;
        assert!(matches!(
            bound.verify_limit_event_identity_with_metadata(|file| {
                reads += 1;
                if reads == 2 {
                    Err(std::io::Error::other("reopened metadata read failed"))
                } else {
                    file.metadata()
                }
            }),
            Err(AttemptCgroupError::Metadata(_))
        ));
        assert_eq!(reads, 2);
        Ok(())
    }

    #[test]
    fn identity_replacement_after_source_reads_rejects_capture() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let (bound, _directory) = fixture(temporary.path())?;
        let mut checks = 0;
        assert!(matches!(
            bound.capture_limit_events_with_verifier(|cgroup| {
                checks += 1;
                if checks == 2 {
                    Err(AttemptCgroupError::PathReused)
                } else {
                    cgroup.verify_limit_event_identity()
                }
            }),
            Err(AttemptCgroupError::PathReused)
        ));
        assert_eq!(checks, 2);
        Ok(())
    }

    #[test]
    fn snapshots_reject_foreign_identity_reversed_time_and_any_counter_decrease(
    ) -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let (bound, _directory) = fixture(temporary.path())?;
        let baseline = bound.capture_limit_events()?;
        let terminal = bound.capture_limit_events()?;
        let mut foreign = terminal.clone();
        foreign.identity.unit_name = TransientServiceUnitName::from_attempt_id([2; 16])?;
        assert!(matches!(
            baseline.clone().delta_to(foreign),
            Err(AttemptCgroupError::LimitEventIdentityMismatch)
        ));
        let mut foreign = terminal.clone();
        foreign.identity.unit_path =
            OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/other")?;
        assert!(matches!(
            baseline.clone().delta_to(foreign),
            Err(AttemptCgroupError::LimitEventIdentityMismatch)
        ));
        let mut foreign = terminal.clone();
        foreign.identity.control_group = "/system.slice/other.service".to_owned();
        assert!(matches!(
            baseline.clone().delta_to(foreign),
            Err(AttemptCgroupError::LimitEventIdentityMismatch)
        ));
        let mut foreign = terminal.clone();
        foreign.identity.device = foreign.identity.device.wrapping_add(1);
        assert!(matches!(
            baseline.clone().delta_to(foreign),
            Err(AttemptCgroupError::LimitEventIdentityMismatch)
        ));
        let mut foreign = terminal.clone();
        foreign.identity.inode = foreign.identity.inode.wrapping_add(1);
        assert!(matches!(
            baseline.clone().delta_to(foreign),
            Err(AttemptCgroupError::LimitEventIdentityMismatch)
        ));
        let mut reversed = terminal.clone();
        reversed.monotonic_seconds = baseline.monotonic_seconds - 1;
        assert!(matches!(
            baseline.clone().delta_to(reversed),
            Err(AttemptCgroupError::LimitEventTimeReversed)
        ));
        for counter in counters() {
            let mut decreased = terminal.clone();
            decreased.counters[counter.index()] = 4;
            assert!(matches!(
                baseline.clone().delta_to(decreased),
                Err(AttemptCgroupError::LimitEventCounterDecreased { .. })
            ));
        }
        Ok(())
    }
}
