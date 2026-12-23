//! The one-shot dispatcher: parse, find the terminal, harden, run, and report
//! the closed result.

use std::ffi::OsString;

use pos_owner_bridge::encryptor_lock::{nonce_ledger_support, HOST_TARGET_OS};

use crate::cmd;
use crate::command::{parse, Invocation, HELP};
use crate::env::Env;

// The platform half of the first startup step holds or the owner does not build.
const _: () = assert!(nonce_ledger_support(HOST_TARGET_OS).is_ok());

/// Run one invocation of the owner and return its exit status.
///
/// A command needs a terminal before anything else happens. The process is then
/// hardened. `--help` needs neither.
///
/// On failure standard output stays empty and standard error gets the one
/// fixed `error:` line of the failure.
pub fn execute<E: Env>(env: &mut E, args: impl IntoIterator<Item = OsString>) -> u8 {
    let outcome = parse(args).and_then(|invocation| match invocation {
        Invocation::Help => env.write_stdout(HELP.as_bytes()),
        Invocation::Run(request) => env
            .terminal()
            .map(drop)
            .and_then(|()| env.harden())
            .and_then(|()| cmd::run(env, &request)),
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
