//! The host inference service.
//!
//! ```text
//! piglor-inference serve [--second-place <directory>]
//! piglor-inference provenance-keys <command>
//! ```
//!
//! It holds the provenance keys in a key file of its own, and listens on a
//! Unix socket for the Gateway, which asks for everything else. The other
//! command is for the operator, while the service is stopped. No answer, log
//! line or status holds a key. It calls no model yet.

#![forbid(unsafe_code)]
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

#[cfg(target_os = "linux")]
pub mod command;
#[cfg(target_os = "linux")]
pub mod credentials;
#[cfg(target_os = "linux")]
pub mod end;
#[cfg(target_os = "linux")]
pub mod hardening;
#[cfg(target_os = "linux")]
pub mod jobs;
#[cfg(target_os = "linux")]
pub mod operator;
#[cfg(target_os = "linux")]
pub mod service;
#[cfg(target_os = "linux")]
pub mod socket;
#[cfg(target_os = "linux")]
pub mod status;
#[cfg(target_os = "linux")]
pub mod wire;

/// Runs the command that this process was given, and says how it ended.
#[cfg(target_os = "linux")]
#[must_use]
pub fn run_process() -> std::process::ExitCode {
    use std::io::Write as _;

    let arguments: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let host = command::InferenceHostV1::from_environment();
    match arguments.split_first() {
        Some((name, rest)) if name == "provenance-keys" => operator::run(rest, &host),
        _ => {
            let error = command::serve(&arguments, &host);
            writeln!(std::io::stderr().lock(), "piglor-inference: {error}").ok();
            std::process::ExitCode::FAILURE
        }
    }
}
