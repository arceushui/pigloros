#![forbid(unsafe_code)]

//! `pos-ni-air-gapped-driver`: executes all 48 Air-Gapped non-interference
//! cases through the staged `pos-sandboxd` provider runtime, verifies and
//! publishes all 48 `NIA1` artifacts, and builds, verifies, and publishes the
//! host-signed `NIR1` over all 192 `NIA1`.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use std::io::Write as _;

    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    match pos_experiment::non_interference_harness::sandbox_driver::run_driver_cli_v1(&args) {
        Ok(summary) => {
            drop(writeln!(
                std::io::stdout().lock(),
                "air_gapped_nia1={}\ttotal_nia1={}\tnir1={}",
                summary.air_gapped_nia1.len(),
                summary.total_nia1_count,
                summary.nir1_report_digest,
            ));
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            drop(writeln!(
                std::io::stderr().lock(),
                "pos-ni-air-gapped-driver: {error}"
            ));
            std::process::ExitCode::FAILURE
        }
    }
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
