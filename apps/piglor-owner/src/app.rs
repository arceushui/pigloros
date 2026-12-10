//! The one-shot dispatcher: parse, harden, run, and report the closed result.

use std::ffi::OsString;

use crate::cmd;
use crate::command::{parse, Invocation, HELP};
use crate::env::Env;

/// Run one invocation of the owner and return its exit status.
///
/// The process is hardened only for a command, so `--help` works wherever
/// hardening is refused.
///
/// On failure standard output stays empty and standard error gets the one
/// fixed `error:` line of the failure.
pub fn execute<E: Env>(env: &mut E, args: impl IntoIterator<Item = OsString>) -> u8 {
    let outcome = parse(args).and_then(|invocation| match invocation {
        Invocation::Help => env.write_stdout(HELP.as_bytes()),
        Invocation::Run(request) => env.harden().and_then(|()| cmd::run(env, &request)),
    });
    outcome.map_or_else(
        |error| {
            env.write_stderr(error.line().as_bytes());
            error.exit_code()
        },
        |()| 0,
    )
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
