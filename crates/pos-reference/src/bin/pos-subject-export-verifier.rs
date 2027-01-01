//! Check a saved Subject Export offline.

use std::collections::BTreeSet;
use std::env;
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use pos_reference::subject_export::{
    verify_saved_subject_export, verify_saved_subject_export_series, SubjectExportSeriesVerdict,
    TrustedExportKey,
};

const USAGE: &str = "usage: pos-subject-export-verifier <saved-export-directory> \
                     <trusted-key BASE64URL-OWNER/ROLE-CODE/EPOCH=HEX>\n       \
                     pos-subject-export-verifier --series <saved-volume-directory>... \
                     --trusted <trusted-key of each signing epoch>...";
const SERIES_FLAG: &str = "--series";
const TRUSTED_FLAG: &str = "--trusted";
/// The export passed, but a member or a volume is missing.
const INCOMPLETE: u8 = 3;

fn main() -> ExitCode {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    let (code, message) = check(&arguments);
    let written = writeln!(io::stdout(), "{message}");
    written.map_or(ExitCode::FAILURE, |()| ExitCode::from(code))
}

/// The exit code and the text of one check.
fn check(arguments: &[OsString]) -> (u8, String) {
    let checked = match arguments {
        [flag, rest @ ..] if flag == SERIES_FLAG => check_series(rest),
        _ => check_single(arguments),
    };
    checked.unwrap_or_else(|| (2, USAGE.to_owned()))
}

/// The check of `<directory> <key>`, `None` for other arguments.
fn check_single(arguments: &[OsString]) -> Option<(u8, String)> {
    match arguments {
        [directory, key] => trusted_key(key).map(|key| check_volume(Path::new(directory), &key)),
        _ => None,
    }
}

fn trusted_key(argument: &OsStr) -> Option<TrustedExportKey> {
    argument.to_str().and_then(TrustedExportKey::parse)
}

/// One key for each epoch, at least one.
fn trusted_keys(arguments: &[OsString]) -> Option<Vec<TrustedExportKey>> {
    let keys: Vec<TrustedExportKey> = arguments
        .iter()
        .map(|argument| trusted_key(argument))
        .collect::<Option<_>>()?;
    let epochs: BTreeSet<u64> = keys.iter().map(TrustedExportKey::epoch).collect();
    (!keys.is_empty() && epochs.len() == keys.len()).then_some(keys)
}

fn check_volume(directory: &Path, key: &TrustedExportKey) -> (u8, String) {
    verify_saved_subject_export(directory, key).map_or_else(
        |error| (1, format!("check failed: {error}")),
        |report| {
            let code = if report.is_complete() { 0 } else { INCOMPLETE };
            (code, report.summary())
        },
    )
}

/// The check of `<directory>... --trusted <key>...`, `None` for other
/// arguments.
fn check_series(arguments: &[OsString]) -> Option<(u8, String)> {
    let split = arguments
        .iter()
        .position(|argument| argument == TRUSTED_FLAG)?;
    let (directories, rest) = arguments.split_at(split);
    let keys = trusted_keys(&rest[1..])?;
    let directories: Vec<PathBuf> = directories.iter().map(PathBuf::from).collect();
    let paths: Vec<&Path> = directories.iter().map(PathBuf::as_path).collect();
    (!paths.is_empty()).then(|| {
        verify_saved_subject_export_series(&paths, &keys).map_or_else(
            |error| (1, format!("check failed: {error}")),
            |report| {
                let complete = report.verdict() != SubjectExportSeriesVerdict::NotComplete;
                let code = if complete { 0 } else { INCOMPLETE };
                (code, report.summary())
            },
        )
    })
}
