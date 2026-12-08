//! The `grant-consent` command.

use crate::command::Request;
use crate::env::Env;
use crate::error::CliError;

/// Run the command.
///
/// # Errors
/// Returns `NotImplemented` until the command is built.
pub const fn run<E: Env>(_env: &mut E, _request: &Request) -> Result<(), CliError> {
    Err(CliError::NotImplemented)
}
