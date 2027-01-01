//! Makes the CNR1 of one client in one mode from the transcripts its tests kept, over a
//! test-signed corpus. Built only with `test-support`: its reports are engineering evidence.
//!
//! `pos-reference-client-cnr1 <request.json> <output-directory>` writes the CNR1 with its
//! request, bundle and trust policy, prints one JSON line with each family's outcome and
//! exits 0. It exits 1 when it cannot make the report.

use std::env;
use std::ffi::OsString;
use std::io::{self, Write as _};
use std::process::ExitCode;

use pos_reference::selector_test_support::client_corpus::run;

fn main() -> ExitCode {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    let (code, line) = run(&arguments).map_or_else(
        |error| (ExitCode::FAILURE, format!("error {error}")),
        |line| (ExitCode::SUCCESS, line),
    );
    // The exit code already says whether there is a report.
    drop(writeln!(io::stdout(), "{line}"));
    code
}
