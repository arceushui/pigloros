#![forbid(unsafe_code)]

//! `pos-ni-air-gapped-subject`: unified Air-Gapped non-interference subject
//! covering all twelve canonical rows inside a Sandbox Provider attempt.
//!
//! All logic lives in `pos_experiment::non_interference_harness::air_gapped`;
//! this entry point wires standard streams, the work directory (the attempt's
//! `/work` tmpfs, or `PIGLOROS_NI_WORK_DIRECTORY` when set), and the
//! side-by-side worker binary (defaulting to `/pos-ni-g-ops-worker`, or
//! `PIGLOROS_NI_G_OPS_WORKER` when set) to it. It requires `test-support` and
//! Linux.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use std::path::PathBuf;

    use pos_experiment::non_interference_harness::g_ops::G_OPS_WORKER_ENV_V1;
    use pos_experiment::non_interference_harness::{
        serve_air_gapped_subject_v1, AIR_GAPPED_WORK_DIRECTORY_ENV_V1,
        DEFAULT_AIR_GAPPED_G_OPS_WORKER_V1, DEFAULT_AIR_GAPPED_WORK_DIRECTORY_V1,
    };

    let path_or = |variable: &str, default: &str| {
        std::env::var_os(variable).map_or_else(|| PathBuf::from(default), PathBuf::from)
    };
    let worker = path_or(G_OPS_WORKER_ENV_V1, DEFAULT_AIR_GAPPED_G_OPS_WORKER_V1);
    let directory = path_or(
        AIR_GAPPED_WORK_DIRECTORY_ENV_V1,
        DEFAULT_AIR_GAPPED_WORK_DIRECTORY_V1,
    );
    serve_air_gapped_subject_v1(
        std::io::stdin().lock(),
        std::io::stdout().lock(),
        &directory,
        &worker,
    )
    .map_or(std::process::ExitCode::FAILURE, |()| {
        std::process::ExitCode::SUCCESS
    })
}

#[cfg(not(target_os = "linux"))]
macro_rules! unsupported_platform_main {
    () => {
        fn main() -> std::process::ExitCode {
            std::process::ExitCode::FAILURE
        }
    };
}

#[cfg(not(target_os = "linux"))]
unsupported_platform_main!();
