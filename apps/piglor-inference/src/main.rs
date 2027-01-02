//! `piglor-inference`: see the library.

// The integration tests run this real entry point. Libtest has its own.
#[cfg(all(not(test), target_os = "linux"))]
fn main() -> std::process::ExitCode {
    piglor_inference::run_process()
}

/// The service needs Linux, as its key file and its socket do.
#[cfg(all(not(test), not(target_os = "linux")))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
