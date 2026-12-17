//! Owner application entry point.

#![cfg_attr(
    all(coverage_nightly, any(test, feature = "test-support")),
    feature(coverage_attribute)
)]

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod app;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod cmd;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod command;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod confirm;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod env;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod error;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod host;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod linux_env;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod session;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod subject;
#[cfg(target_os = "linux")]
#[cfg(any(test, feature = "test-support"))]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod test_support;

#[cfg(windows)]
pub use pos_owner_bridge_windows::owner_startup as run;

/// Run the one-shot owner command named by the process arguments.
#[cfg(all(target_os = "linux", feature = "test-support"))]
#[must_use]
pub fn linux_main() -> std::process::ExitCode {
    std::process::ExitCode::from(app::execute(
        &mut linux_env::LinuxEnv::from_process(),
        std::env::args_os().skip(1),
    ))
}

/// Refuse targets without the selected native owner surface.
///
/// # Errors
///
/// Always returns `Unavailable(PlatformUnsupported)` on targets without a
/// Windows or an activated Linux owner surface.
#[cfg(not(any(windows, all(target_os = "linux", feature = "test-support"))))]
pub const fn run() -> Result<(), pos_owner_bridge::BridgeError> {
    Err(pos_owner_bridge::BridgeError::Unavailable(
        pos_owner_bridge::UnavailableCode::PlatformUnsupported,
    ))
}
