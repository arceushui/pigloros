#![forbid(unsafe_code)]

//! `pos-ni-air-gapped-driver`: executes all 48 Air-Gapped non-interference
//! cases through the staged `pos-sandboxd` provider runtime, verifies and
//! publishes all 48 `NIA1` artifacts, and builds, verifies, and publishes the
//! host-signed `NIR1` over all 192 `NIA1`.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    pos_experiment::non_interference_harness::sandbox_driver::run_driver_main_v1(
        &args,
        std::io::stdin().lock(),
        &mut std::io::stdout().lock(),
        // Not locked: the matrix workers report on stderr from their own threads,
        // and would block for good behind a lock held across the whole run.
        &mut std::io::stderr(),
    )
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
