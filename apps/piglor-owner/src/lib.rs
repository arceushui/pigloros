//! Owner application entry point.

#![cfg_attr(
    all(coverage_nightly, any(test, feature = "test-support")),
    feature(coverage_attribute)
)]

#[cfg(target_os = "linux")]
pub mod app;
#[cfg(target_os = "linux")]
pub mod cmd;
#[cfg(target_os = "linux")]
pub mod command;
#[cfg(target_os = "linux")]
pub mod confirm;
#[cfg(target_os = "linux")]
pub mod env;
#[cfg(target_os = "linux")]
pub mod error;
#[cfg(target_os = "linux")]
pub mod host;
#[cfg(target_os = "linux")]
pub mod linux_env;
#[cfg(target_os = "linux")]
pub mod session;
#[cfg(target_os = "linux")]
pub mod subject;
#[cfg(target_os = "linux")]
#[cfg(any(test, feature = "test-support"))]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod test_support;

#[cfg(windows)]
pub use pos_owner_bridge_windows::owner_startup as run;

/// Run the one-shot owner command named by the process arguments.
#[cfg(target_os = "linux")]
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
/// Windows or a Linux owner surface.
#[cfg(not(any(windows, target_os = "linux")))]
pub const fn run() -> Result<(), pos_owner_bridge::BridgeError> {
    Err(pos_owner_bridge::BridgeError::Unavailable(
        pos_owner_bridge::UnavailableCode::PlatformUnsupported,
    ))
}
