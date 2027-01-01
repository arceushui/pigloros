//! The file in which the running service says how it stands, for a status
//! command that can't take the key file's lock.
//!
//! The file is not a public contract. It holds no key, check code, recovery
//! key or path, and no id of a room or key.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use pos_core::WallTime;
use pos_resident_keys::{ResidentPlaceAnswerV1, ResidentStatusV1};

use crate::end::ConnectionEndV1;

const HEADER: &str = "PiglorOS.ProvenanceKeysStatus.v1";

/// What the service says of itself.
#[derive(Clone, Copy, Default)]
pub(crate) struct StandingV1 {
    /// Why the Gateway refused the last start, until one is finished.
    pub(crate) refusal: Option<ConnectionEndV1>,
    /// What else went wrong since the last start that was finished.
    pub(crate) trouble: Option<ConnectionEndV1>,
}

/// The status as lines of text. `keys` is there while a start is finished.
pub(crate) fn status_text(standing: StandingV1, keys: Option<&ResidentStatusV1>) -> String {
    let said =
        |end: Option<ConnectionEndV1>| end.map_or_else(|| "none".to_owned(), |end| end.to_string());
    let started = if keys.is_some() {
        "finished"
    } else {
        "not finished, so the key file is closed or not in use"
    };
    let mut lines = vec![
        format!("Start with the Gateway: {started}"),
        format!("Refused start: {}", said(standing.refusal)),
        format!("Trouble: {}", said(standing.trouble)),
    ];
    lines.extend(keys.into_iter().flat_map(key_lines));
    lines.join("\n")
}

fn key_lines(status: &ResidentStatusV1) -> [String; 5] {
    let ready: usize = status.ready.iter().map(|(_, count)| count).sum();
    [
        format!("Key file number: {}", status.file_number),
        status.confirmed_number.map_or_else(
            || "Confirmed copy: none".to_owned(),
            |number| format!("Confirmed copy: number {number}"),
        ),
        format!("Deletions not yet final: {}", status.deletions_not_final),
        format!("Ready keys: {ready}"),
        format!("Second place: {}", place_text(status.last_answer)),
    ]
}

const fn place_text(answer: Option<ResidentPlaceAnswerV1>) -> &'static str {
    match answer {
        None => "not looked at yet",
        Some(ResidentPlaceAnswerV1::Away) => "it can't be used",
        Some(ResidentPlaceAnswerV1::NotOurs) => "it holds a copy that this host may not replace",
        Some(ResidentPlaceAnswerV1::Empty { .. }) => "it held no copy at the last look",
        Some(ResidentPlaceAnswerV1::Confirmed { .. }) => {
            "it held the last confirmed copy at the last look"
        }
        Some(ResidentPlaceAnswerV1::Replaceable { .. }) => {
            "it held another copy, which may be replaced, at the last look"
        }
    }
}

/// Writes the status file: a new file with mode 0600, then a rename.
pub(crate) fn write_status_file(path: &Path, text: &str) -> io::Result<()> {
    let content = format!("{HEADER}\n{}\n{text}", WallTime::now().as_micros());
    let mut unfinished = OsString::from(path);
    unfinished.push(".new");
    // What a crash left there is removed; if it can't be, creating fails.
    fs::remove_file(&unfinished).ok();
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&unfinished)
        .and_then(|mut file| file.write_all(content.as_bytes()))
        .and_then(|()| fs::rename(&unfinished, path))
}
