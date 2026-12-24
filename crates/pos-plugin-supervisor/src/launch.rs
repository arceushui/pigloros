use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;

use pos_crypto::plugin_execution::DeterministicBudgetV1;
use pos_runtime::community_plugin_host::CommunityPluginModeV1;
use rustix::process::{prlimit, Pid, Resource, Rlimit};

#[cfg(not(asan_build))]
use crate::frame::{WorkerFrameLimitsV1, MIB};
use crate::ipc::MAX_WORKER_COMPONENT_BYTES_V1;

pub const FORWARDED_ENVIRONMENT: &[&str] = if cfg!(coverage) {
    &["LLVM_PROFILE_FILE"]
} else {
    &[]
};

pub const RUNTIME_ENVIRONMENT: &[&str] = if cfg!(coverage) {
    &["__LLVM_PROFILE_RT_INIT_ONCE"]
} else if cfg!(asan_build) {
    &["ASAN_OPTIONS"]
} else {
    &[]
};

// `AddressSanitizer` start-up reads `RLIMIT_CORE` and writes it back. `confine`
// runs at the same time, and a hard limit it lowers in between makes that write
// abort the worker. This turns the write off; `confine` still sets the limit.
const SANITIZER_SETTINGS: &[(&str, &str)] = if cfg!(asan_build) {
    &[("ASAN_OPTIONS", "disable_coredump=0")]
} else {
    &[]
};

#[cfg(not(asan_build))]
const WORKER_RUNTIME_DATA_BYTES: u64 = 512 * MIB as u64;
const CPU_MARGIN_SECONDS: u64 = 2;
const PROFILE_FILE_BYTES: u64 = if cfg!(coverage) { 1 << 30 } else { 0 };

pub(crate) const MODES: [CommunityPluginModeV1; 2] = [
    CommunityPluginModeV1::Local,
    CommunityPluginModeV1::AirGapped,
];

pub(crate) const fn mode_token(mode: CommunityPluginModeV1) -> &'static str {
    match mode {
        CommunityPluginModeV1::Local => "local",
        CommunityPluginModeV1::AirGapped => "air-gapped",
    }
}

pub(crate) fn mode_from_token(token: &str) -> Option<CommunityPluginModeV1> {
    MODES.into_iter().find(|mode| mode_token(*mode) == token)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerProgramV1 {
    path: PathBuf,
}

impl WorkerProgramV1 {
    #[must_use]
    pub fn new(path: PathBuf) -> Option<Self> {
        path.is_absolute().then_some(Self { path })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkerResourceCeilingsV1 {
    pub cpu_seconds: u64,
    /// `RLIMIT_DATA`, in bytes. Linux charges writable private mappings (including
    /// committed linear memory) against this ceiling without blocking Wasmtime's
    /// inaccessible guard-region reservations, which `RLIMIT_AS` would refuse.
    pub data_bytes: u64,
    pub file_size_bytes: u64,
    pub core_bytes: u64,
}

// `AddressSanitizer` shadow memory is charged against `RLIMIT_DATA`, so
// `asan_build` (set by `build.rs`) lifts only this ceiling (`u64::MAX` maps to
// `RLIM_INFINITY`). Supervisor and worker binaries must share the same build
// flags; every other ceiling remains enforced.
#[cfg(asan_build)]
const fn data_ceiling(_memory_bytes: u64) -> u64 {
    u64::MAX
}

#[cfg(not(asan_build))]
const fn data_ceiling(memory_bytes: u64) -> u64 {
    memory_bytes
        .saturating_add(2 * WorkerFrameLimitsV1::REQUEST_BYTES as u64)
        .saturating_add(WORKER_RUNTIME_DATA_BYTES)
}

impl WorkerResourceCeilingsV1 {
    #[must_use]
    pub const fn for_invocation(limits: &DeterministicBudgetV1, watchdog: Duration) -> Self {
        Self {
            cpu_seconds: watchdog.as_secs().saturating_add(CPU_MARGIN_SECONDS),
            data_bytes: data_ceiling(limits.memory_bytes),
            file_size_bytes: limits
                .memory_bytes
                .saturating_add(MAX_WORKER_COMPONENT_BYTES_V1 as u64)
                .saturating_add(PROFILE_FILE_BYTES),
            core_bytes: 0,
        }
    }

    const fn entries(&self) -> [(Resource, u64); 4] {
        [
            (Resource::Cpu, self.cpu_seconds),
            (Resource::Data, self.data_bytes),
            (Resource::Fsize, self.file_size_bytes),
            (Resource::Core, self.core_bytes),
        ]
    }
}

pub(crate) struct WorkerProcess {
    pub(crate) child: Child,
}

impl WorkerProcess {
    pub(crate) fn stop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

pub(crate) struct LaunchedWorker {
    pub(crate) process: WorkerProcess,
    pub(crate) stdin: ChildStdin,
    pub(crate) stdout: ChildStdout,
}

pub(crate) fn launch(
    program: &WorkerProgramV1,
    ceilings: &WorkerResourceCeilingsV1,
    mode: CommunityPluginModeV1,
) -> Option<LaunchedWorker> {
    close_fds::set_fds_cloexec_threadsafe(3, &[]);
    let mut process = WorkerProcess {
        child: command(program, mode).spawn().ok()?,
    };
    let pipes = process.child.stdin.take().zip(process.child.stdout.take());
    pipes
        .filter(|_| confine(&process.child, ceilings))
        .map(|(stdin, stdout)| LaunchedWorker {
            process,
            stdin,
            stdout,
        })
}

fn command(program: &WorkerProgramV1, mode: CommunityPluginModeV1) -> Command {
    let forwarded = FORWARDED_ENVIRONMENT
        .iter()
        .filter_map(|name| std::env::var_os(name).map(|value| (OsString::from(name), value)));
    let mut command = Command::new(program.path());
    command
        .arg(std::process::id().to_string())
        .arg(mode_token(mode))
        .env_clear()
        .envs(forwarded)
        .envs(SANITIZER_SETTINGS.iter().copied())
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
}

fn confine(child: &Child, ceilings: &WorkerResourceCeilingsV1) -> bool {
    let pid = Pid::from_child(child);
    ceilings.entries().into_iter().all(|(resource, value)| {
        let limit = Rlimit {
            current: Some(value),
            maximum: Some(value),
        };
        prlimit(Some(pid), resource, limit).is_ok()
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn only_absolute_programs_are_accepted() {
        assert_eq!(WorkerProgramV1::new(PathBuf::from("worker")), None);
        let program = WorkerProgramV1::new(PathBuf::from("/usr/bin/worker"));
        assert_eq!(
            program.as_ref().map(WorkerProgramV1::path),
            Some(Path::new("/usr/bin/worker"))
        );
    }

    #[test]
    fn ceilings_follow_the_watchdog_and_memory_budget() {
        let limits = DeterministicBudgetV1 {
            memory_bytes: 65_536,
            ..DeterministicBudgetV1::MINIMA
        };
        let ceilings =
            WorkerResourceCeilingsV1::for_invocation(&limits, Duration::from_millis(3_500));
        assert_eq!(ceilings.cpu_seconds, 5);
        let file_size = 65_536 + 33_554_432 + PROFILE_FILE_BYTES;
        assert_eq!(ceilings.file_size_bytes, file_size);
        assert_eq!(ceilings.core_bytes, 0);
        let entries = ceilings.entries();
        assert_eq!(
            entries.map(|(_, value)| value),
            [5, ceilings.data_bytes, file_size, 0]
        );
        assert_eq!(entries[0].0, Resource::Cpu);
        assert_eq!(entries[1].0, Resource::Data);
        assert_eq!(entries[2].0, Resource::Fsize);
        assert_eq!(entries[3].0, Resource::Core);
        let longest = WorkerResourceCeilingsV1::for_invocation(&limits, Duration::MAX);
        assert_eq!(longest.cpu_seconds, u64::MAX);
    }

    #[cfg(not(asan_build))]
    #[test]
    fn the_data_ceiling_is_memory_requests_and_runtime() {
        let limits = DeterministicBudgetV1 {
            memory_bytes: 65_536,
            ..DeterministicBudgetV1::MINIMA
        };
        let ceilings = WorkerResourceCeilingsV1::for_invocation(&limits, Duration::from_secs(1));
        let request = WorkerFrameLimitsV1::REQUEST_BYTES as u64;
        assert_eq!(ceilings.data_bytes, 65_536 + 2 * request + 512 * MIB as u64);
    }

    #[cfg(asan_build)]
    #[test]
    fn an_asan_build_lifts_only_the_data_ceiling() {
        let ceilings = WorkerResourceCeilingsV1::for_invocation(
            &DeterministicBudgetV1::MINIMA,
            Duration::from_secs(1),
        );
        assert_eq!(ceilings.data_bytes, u64::MAX);
        assert_eq!(ceilings.core_bytes, 0);
    }

    #[cfg(asan_build)]
    #[test]
    fn an_asan_worker_leaves_its_core_limit_to_the_supervisor() {
        let program = WorkerProgramV1 {
            path: PathBuf::from("/worker"),
        };
        let command = command(&program, CommunityPluginModeV1::Local);
        let environment: Vec<_> = command.get_envs().collect();
        let options = std::ffi::OsStr::new("disable_coredump=0");
        assert_eq!(
            environment,
            [(std::ffi::OsStr::new("ASAN_OPTIONS"), Some(options))]
        );
    }

    #[test]
    fn a_missing_program_does_not_launch() {
        let program = WorkerProgramV1::new(PathBuf::from("/nonexistent/pigloros-worker"));
        let ceilings = WorkerResourceCeilingsV1::for_invocation(
            &DeterministicBudgetV1::MINIMA,
            Duration::from_secs(1),
        );
        let mode = CommunityPluginModeV1::Local;
        let launched = program.and_then(|program| launch(&program, &ceilings, mode));
        assert!(launched.is_none());
    }

    #[test]
    fn modes_and_tokens_round_trip_and_nothing_else_is_a_token() {
        for mode in MODES {
            assert_eq!(mode_from_token(mode_token(mode)), Some(mode));
        }
        assert_eq!(mode_token(CommunityPluginModeV1::Local), "local");
        assert_eq!(mode_token(CommunityPluginModeV1::AirGapped), "air-gapped");
        let others = [
            "",
            "Local",
            "LOCAL",
            "airgapped",
            "air_gapped",
            "Air-Gapped",
        ];
        for other in others {
            assert_eq!(mode_from_token(other), None, "{other:?}");
        }
    }
}
