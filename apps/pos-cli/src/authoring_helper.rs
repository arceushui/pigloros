//! Untrusted natural-language and document-to-Scenario authoring helper core.
//!
//! This module implements deterministic input sanitization, fail-closed
//! provider-secrets configuration and disclosure policy enforcement, durable
//! file-locked daily spend accounting, and closed `DraftBundleV1` validation.
//! It holds no Gateway mutating client code and never writes to any Timeline.

pub mod cli;
pub mod config;
pub mod gateway_client;
pub mod sanitize;
pub mod server;
pub mod spend_ledger;
pub mod transport;
pub mod validate;

#[cfg(all(test, unix))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod server_tests;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

use std::{error::Error, fmt};

/// Dispatch `pos authoring-helper <subcommand>`.
///
/// # Errors
/// Returns a usage string or a typed authoring helper error.
pub(crate) fn handle_cli(args: &[String]) -> Result<(), Box<dyn Error>> {
    cli::handle_cli(args)
}

/// Structured fail-closed error returned by the authoring helper core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuthoringError {
    code: &'static str,
    detail: String,
}

impl AuthoringError {
    pub(crate) fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    #[cfg(test)]
    pub(crate) const fn code(&self) -> &'static str {
        self.code
    }
}

impl fmt::Display for AuthoringError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.detail)
    }
}

impl Error for AuthoringError {}
