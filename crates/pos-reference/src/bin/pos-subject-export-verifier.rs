//! Check a saved Subject Export offline.

use std::env;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use pos_reference::subject_export::{verify_saved_subject_export, TrustedExportKey};

const USAGE: &str = "usage: pos-subject-export-verifier <saved-export-directory> \
                     <trusted-key BASE64URL-OWNER/ROLE-CODE/EPOCH=HEX>";
/// The export passed, but a member with bytes was not saved.
const INCOMPLETE: u8 = 3;

fn main() -> ExitCode {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    let (code, message) = check(&arguments);
    let written = writeln!(io::stdout(), "{message}");
    written.map_or(ExitCode::FAILURE, |()| ExitCode::from(code))
}

/// The exit code and the text of one check.
fn check(arguments: &[OsString]) -> (u8, String) {
    let parsed = match arguments {
        [directory, key] => key
            .to_str()
            .and_then(TrustedExportKey::parse)
            .map(|key| (PathBuf::from(directory), key)),
        _ => None,
    };
    let Some((directory, key)) = parsed else {
        return (2, USAGE.to_owned());
    };
    verify_saved_subject_export(&directory, &key).map_or_else(
        |error| (1, format!("check failed: {error}")),
        |report| {
            let code = if report.is_complete() { 0 } else { INCOMPLETE };
            (code, report.summary())
        },
    )
}
