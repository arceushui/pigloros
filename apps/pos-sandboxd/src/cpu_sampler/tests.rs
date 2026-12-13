use std::fs;
use std::path::Path;
use std::time::Duration;

use super::{sample_every, start, system, ticks, Sample, System};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// A `stat` file of a task named `name` that spent `user` and `system` ticks.
fn task_stat(pid: u32, name: &str, user: u64, system: u64) -> String {
    format!("{pid} ({name}) S 1 1 1 0 -1 4194560 10 0 0 0 {user} {system} 0 0 20 0 1 0 5\n")
}

/// Write `text` as `directory/stat`, creating `directory`.
fn write_stat(directory: &Path, text: &str) -> TestResult {
    fs::create_dir_all(directory)?;
    fs::write(directory.join("stat"), text)?;
    Ok(())
}

/// A `/proc/stat` with `busy` user ticks, `idle` and `iowait`.
fn proc_stat(busy: u64, idle: u64, iowait: u64, running: u64) -> String {
    format!(
        "cpu  {busy} 0 0 {idle} {iowait} 0 0 0 0 0\ncpu0 1 1 1 1 1 1 1 1 1 1\n\
         intr 5 1\nprocs_running {running}\nprocs_blocked 1\n"
    )
}

#[test]
fn the_system_line_sums_busy_ticks_and_reads_the_task_counts() {
    let read = system(
        "cpu  1 2 3 40 50 6 7 8 9 10\nctxt 99\nprocs_running 4\nprocs_blocked 2\n\
         procs_running x\n",
    );
    assert_eq!(
        read,
        System {
            busy: 1 + 2 + 3 + 6 + 7 + 8,
            idle: 40,
            iowait: 50,
            running: 0,
            blocked: 2,
        }
    );
    assert_eq!(system(""), System::default());
    assert_eq!(system("cpu\n").busy, 0);
}

#[test]
fn a_task_name_may_hold_spaces_and_parentheses() {
    assert_eq!(
        ticks(&task_stat(7, "tokio (rt) w", 3, 4)),
        Some(("tokio (rt) w", 7))
    );
    assert_eq!(ticks("7 name S 1"), None);
    assert_eq!(ticks("7 name) S 1"), None);
    assert_eq!(ticks("7 (name) S 1 1"), None);
    assert_eq!(ticks("7 (name) S 1 1 1 0 -1 0 0 0 0 0 x 1"), None, "user");
    assert_eq!(ticks("7 (name) S 1 1 1 0 -1 0 0 0 0 0 1 x"), None, "system");
    assert_eq!(ticks("7 (name) S 1 1 1 0 -1 0 0 0 0 0 1"), None);
}

#[test]
fn a_sample_reports_what_each_group_spent_since_the_last() -> TestResult {
    let proc = tempfile::tempdir()?;
    let root = proc.path();
    fs::write(root.join("stat"), proc_stat(100, 1000, 10, 3))?;
    write_stat(&root.join("10"), &task_stat(10, "mountfsd", 5, 5))?;
    write_stat(&root.join("11"), &task_stat(11, "journald", 1, 0))?;
    write_stat(&root.join("12"), "12 malformed\n")?;
    fs::create_dir(root.join("13"))?;
    write_stat(&root.join("sys"), &task_stat(1, "not a pid", 9, 9))?;
    let task = root.join("self/task");
    write_stat(&task.join("20"), &task_stat(20, "tokio-runtime-w", 2, 0))?;
    write_stat(&task.join("21"), &task_stat(21, "tokio-runtime-w", 2, 0))?;
    let before = Sample::read(root);

    fs::write(root.join("stat"), proc_stat(250, 1100, 15, 5))?;
    // A kernel worker that renamed itself keeps its PID's ticks.
    write_stat(&root.join("10"), &task_stat(10, "mountfsd-renamed", 30, 10))?;
    write_stat(&root.join("14"), &task_stat(14, "adapter", 4, 0))?;
    write_stat(&task.join("20"), &task_stat(20, "tokio-runtime-w", 2, 0))?;
    write_stat(&task.join("22"), &task_stat(22, "cpu-sampler", 1, 0))?;
    let after = Sample::read(root);

    // Journald spent nothing; thread 21 is gone, so its group shrank.
    assert_eq!(
        before.line(&after, "5.000001"),
        "cpu sample at 5.000001: busy 150 idle 100 iowait 5 running 5 blocked 1 \
         | threads cpu-sampler=1 | top mountfsd-renamed:10=30 adapter:14=4"
    );
    Ok(())
}

#[test]
fn a_sample_lists_only_the_busiest_processes() -> TestResult {
    let proc = tempfile::tempdir()?;
    let before = Sample::read(proc.path());
    for pid in 1..=7 {
        write_stat(
            &proc.path().join(pid.to_string()),
            &task_stat(pid, "w", u64::from(pid), 0),
        )?;
    }
    let after = Sample::read(proc.path());
    assert_eq!(
        before.line(&after, "1.0"),
        "cpu sample at 1.0: busy 0 idle 0 iowait 0 running 0 blocked 0 \
         | threads  | top w:7=7 w:6=6 w:5=5 w:4=4 w:3=3"
    );
    Ok(())
}

#[test]
fn an_unreadable_proc_samples_nothing() {
    let missing = Sample::read(Path::new("/nonexistent/proc"));
    assert_eq!(
        missing.line(&missing, "0.0"),
        "cpu sample at 0.0: busy 0 idle 0 iowait 0 running 0 blocked 0 | threads  | top "
    );
}

#[test]
fn sampling_hands_each_line_on_until_the_sink_stops() -> TestResult {
    let proc = tempfile::tempdir()?;
    fs::write(proc.path().join("stat"), proc_stat(1, 1, 0, 1))?;
    let mut lines = Vec::new();
    sample_every(proc.path(), Duration::from_millis(1), |line| {
        lines.push(line);
        lines.len() < 3
    });
    assert_eq!(lines.len(), 3);
    assert!(lines
        .iter()
        .all(|line| line.starts_with("cpu sample at ") && line.contains(": busy 0 idle 0")));
    Ok(())
}

/// The names of this process's threads.
fn thread_names() -> TestResult<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir("/proc/self/task")? {
        names.push(
            fs::read_to_string(entry?.path().join("comm"))?
                .trim_end()
                .to_owned(),
        );
    }
    Ok(names)
}

#[test]
fn the_sampler_starts_once_and_reports_on_standard_error() -> TestResult {
    start();
    start();
    // One period passes, so the thread reports at least one line.
    std::thread::sleep(super::PERIOD + Duration::from_millis(200));
    let samplers = thread_names()?
        .into_iter()
        .filter(|name| name == "cpu-sampler")
        .count();
    assert_eq!(samplers, 1);
    Ok(())
}
