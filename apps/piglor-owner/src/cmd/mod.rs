//! The command registry: one module per command, one arm per module.

use crate::command::{Command, Request};
use crate::env::Env;
use crate::error::CliError;

pub mod enroll;
pub mod grant_consent;
pub mod read_field;
pub mod write_field;

/// Run the command of `request`.
///
/// # Errors
/// Returns the command's failure.
pub const fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    match request.command {
        Command::Enroll => enroll::run(env, request),
        Command::WriteField => write_field::run(env, request),
        Command::ReadField => read_field::run(env, request),
        Command::GrantConsent => grant_consent::run(env, request),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
