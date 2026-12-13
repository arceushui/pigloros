//! CPU samples beside the `release timing:` lines of the QEMU evidence guest.
//!
//! Once started, one thread reads `/proc` every half second and reports one
//! `cpu sample:` line: the CPU ticks the whole system spent busy, idle and in
//! I/O wait over the period, the runnable and blocked task counts, the ticks
//! of this process's threads grouped by thread name, and the processes that
//! used the most ticks. The lines use the monotonic clock of the timing lines,
//! so a stalled step can be put beside what the CPUs were doing. A sample
//! reads only `/proc` and grants nothing.

use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

/// How long one sample spans.
const PERIOD: Duration = Duration::from_millis(500);
/// The most processes one line names.
const TOP: usize = 5;

/// The `/proc/stat` fields one line reports, in ticks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct System {
    busy: u64,
    idle: u64,
    iowait: u64,
    running: u64,
    blocked: u64,
}

/// Ticks summed by key, each with the label it is reported under.
type Groups = HashMap<String, (String, u64)>;

/// One reading of `/proc`.
#[derive(Debug, Default)]
pub(crate) struct Sample {
    system: System,
    /// This process's thread ticks, summed by thread name.
    threads: Groups,
    /// Every process's ticks by PID, labelled `name:pid`. A kernel worker
    /// renames itself, so the name is not part of the key.
    processes: Groups,
}

impl Sample {
    /// Read `proc`; whatever cannot be read counts as absent.
    pub(crate) fn read(proc: &Path) -> Self {
        let stat = std::fs::read_to_string(proc.join("stat")).unwrap_or_default();
        Self {
            system: system(&stat),
            threads: grouped(&proc.join("self/task"), |name, _| {
                (name.to_owned(), name.to_owned())
            }),
            processes: grouped(proc, |name, pid| (pid.to_owned(), format!("{name}:{pid}"))),
        }
    }

    /// The `cpu sample:` line from `self` to the later sample `after`,
    /// stamped `at`.
    pub(crate) fn line(&self, after: &Self, at: &str) -> String {
        let busy = after.system.busy.saturating_sub(self.system.busy);
        let idle = after.system.idle.saturating_sub(self.system.idle);
        let iowait = after.system.iowait.saturating_sub(self.system.iowait);
        format!(
            "cpu sample at {at}: busy {busy} idle {idle} iowait {iowait} running {} blocked {} \
             | threads {} | top {}",
            after.system.running,
            after.system.blocked,
            spent(&self.threads, &after.threads, usize::MAX),
            spent(&self.processes, &after.processes, TOP),
        )
    }
}

/// The ticks of `/proc/stat`'s `cpu` line, and its running and blocked counts.
fn system(stat: &str) -> System {
    let mut system = System::default();
    for line in stat.lines() {
        let mut fields = line.split_whitespace();
        let name = fields.next().unwrap_or_default();
        let values: Vec<u64> = fields.filter_map(|field| field.parse().ok()).collect();
        let value = |index: usize| values.get(index).copied().unwrap_or_default();
        match name {
            // user nice system idle iowait irq softirq steal
            "cpu" => {
                system.busy = [0, 1, 2, 5, 6, 7].into_iter().map(&value).sum();
                system.idle = value(3);
                system.iowait = value(4);
            }
            "procs_running" => system.running = value(0),
            "procs_blocked" => system.blocked = value(0),
            _ => {}
        }
    }
    system
}

/// The name and the user plus system ticks of one `stat` file's text.
fn ticks(stat: &str) -> Option<(&str, u64)> {
    let (head, tail) = stat.rsplit_once(')')?;
    let (_, name) = head.split_once('(')?;
    // After the name: state is field 0, utime field 11 and stime field 12.
    let fields: Vec<&str> = tail.split_whitespace().collect();
    let user: u64 = fields.get(11)?.parse().ok()?;
    let system: u64 = fields.get(12)?.parse().ok()?;
    Some((name, user + system))
}

/// The ticks of every numbered entry of `directory`, summed by the key that
/// `key` gives the entry's name and number, with the label it gives.
fn grouped(directory: &Path, key: impl Fn(&str, &str) -> (String, String)) -> Groups {
    let mut grouped = Groups::new();
    for entry in std::fs::read_dir(directory).into_iter().flatten().flatten() {
        let number = entry.file_name().to_string_lossy().into_owned();
        if !number.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let stat = std::fs::read_to_string(entry.path().join("stat")).unwrap_or_default();
        if let Some((name, spent)) = ticks(&stat) {
            let (key, label) = key(name, &number);
            let group = grouped.entry(key).or_insert((label, 0));
            group.1 += spent;
        }
    }
    grouped
}

/// The `most` groups of `after` that spent ticks since `before`, most first,
/// as `label=ticks`.
fn spent(before: &Groups, after: &Groups, most: usize) -> String {
    let mut spent: Vec<(&str, u64)> = after
        .iter()
        .map(|(key, (label, ticks))| {
            let earlier = before.get(key).map_or(0, |(_, ticks)| *ticks);
            (label.as_str(), ticks.saturating_sub(earlier))
        })
        .filter(|(_, ticks)| *ticks > 0)
        .collect();
    spent.sort_unstable_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(right.0)));
    spent
        .iter()
        .take(most)
        .map(|(key, ticks)| format!("{key}={ticks}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Sample `proc` every `period`, handing each line to `sink` until it
/// returns `false`.
pub(crate) fn sample_every(proc: &Path, period: Duration, mut sink: impl FnMut(String) -> bool) {
    let mut before = Sample::read(proc);
    loop {
        std::thread::sleep(period);
        let after = Sample::read(proc);
        if !sink(before.line(&after, &crate::monotonic_now())) {
            return;
        }
        before = after;
    }
}

/// Start the one sampling thread of this process, reporting on standard
/// error; later calls do nothing.
pub(crate) fn start() {
    static STARTED: OnceLock<bool> = OnceLock::new();
    STARTED.get_or_init(|| {
        std::thread::Builder::new()
            .name("cpu-sampler".to_owned())
            .spawn(|| {
                sample_every(Path::new("/proc"), PERIOD, |line| {
                    crate::report(&line);
                    true
                });
            })
            .is_ok()
    });
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
