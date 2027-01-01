//! The file in which the running service says how it stands, for a status
//! command that can't take the key file's lock.
//!
//! The file is not a public contract. It holds no key but the public checking
//! key, and no check code, recovery key, path or id of a room or key.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use pos_core::{ResidentHolderV1, WallTime};
use pos_crypto::resident::keys::ResidentCheckingKeyV1;
use pos_crypto::resident::text::ResidentSignerTextV1;
use pos_resident_keys::{
    resident_utc_text, ResidentNotOursHoldV1, ResidentPlaceAnswerV1, ResidentReceiptStateV1,
    ResidentRestoreNoteV1, ResidentStatusV1,
};

use crate::end::ConnectionEndV1;

/// What the status and the set-up of a backup say until a copy is proven.
pub(crate) const NO_PROVEN_BACKUP: &str = "No proven backup of the provenance key file. If the key file is lost, the records of rooms with model residents can't be checked any more.";

/// What the status says while a copy that isn't ours is at the second place.
pub(crate) const NOT_OURS_HOLD: &str = "Copy that isn't ours: deletions and new keys are held back, and rooms with model residents are closed.";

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

/// What the key file says for its operator. The second place is the last line.
pub(crate) fn key_lines(status: &ResidentStatusV1) -> Vec<String> {
    let ready: usize = status.ready.iter().map(|(_, count)| count).sum();
    let mut lines = vec![
        format!("Key file number: {}", status.file_number),
        status.confirmed_number.map_or_else(
            || "Confirmed copy: none".to_owned(),
            |number| format!("Confirmed copy: number {number}"),
        ),
        format!("Deletions not yet final: {}", status.deletions_not_final),
        receipt_line(status.receipt),
    ];
    lines.extend(backup_lines(status));
    lines.push(format!("Ready keys: {ready}"));
    if status.file_is_large {
        lines.push("Key file size: 16 MiB reached, so no key is made".to_owned());
    }
    if status.not_ours_hold == ResidentNotOursHoldV1::On {
        lines.push(NOT_OURS_HOLD.to_owned());
    }
    lines.push(restore_line(status.restore));
    lines.push(format!("Second place: {}", place_text(status.last_answer)));
    lines
}

fn receipt_line(receipt: ResidentReceiptStateV1) -> String {
    match receipt {
        ResidentReceiptStateV1::NoCopy => "Receipt: none, because no copy is confirmed".to_owned(),
        ResidentReceiptStateV1::AfterNextDeletion => {
            "Receipt: none until the next deletion; keep the one you have".to_owned()
        }
        // A receipt of a confirmed copy has its text.
        ResidentReceiptStateV1::Latest(receipt) => format!(
            "Receipt, to keep: {}\nIt replaces your earlier ones. If the one you hold is later, keep yours: this key file is old.",
            receipt.to_text().unwrap_or_default()
        ),
    }
}

/// The checking key, and a warning until a copy is confirmed and its check
/// code is entered.
fn backup_lines(status: &ResidentStatusV1) -> Vec<String> {
    let mut lines = vec![
        status.checking_key.map_or_else(
            || "Backup: none. Set one up with set-up-backup.".to_owned(),
            |checking_key| format!("Checking key: {}", checking_key_text(checking_key)),
        ),
        if status.check_code_entered {
            "Check code: entered".to_owned()
        } else {
            "Check code: not entered".to_owned()
        },
    ];
    if status.confirmed_number.is_none() || !status.check_code_entered {
        lines.push(NO_PROVEN_BACKUP.to_owned());
    }
    lines
}

/// The text of the service's checking key.
pub(crate) fn checking_key_text(checking_key: ResidentCheckingKeyV1) -> String {
    ResidentSignerTextV1 {
        holder: ResidentHolderV1::Inference,
        checking_key,
    }
    .to_text()
}

fn restore_line(restore: Option<ResidentRestoreNoteV1>) -> String {
    match restore {
        None => "Last restore: none".to_owned(),
        Some(ResidentRestoreNoteV1::Damaged) => "Last restore: its record is damaged".to_owned(),
        Some(ResidentRestoreNoteV1::Restored {
            time,
            number,
            without_receipt,
            change_recovery_key,
        }) => {
            let mut line = format!(
                "Last restore: {}, of copy number {number}",
                resident_utc_text(time)
            );
            if without_receipt {
                line.push_str(", without a receipt");
            }
            if change_recovery_key {
                line.push_str(". Change the recovery key with change-recovery-key.");
            }
            line
        }
    }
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

/// A status file as it was read.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct StatusFileV1 {
    pub(crate) written: WallTime,
    pub(crate) text: String,
}

/// Reads the status file, or none if there is none. Only the service can
/// write in its directory.
pub(crate) fn read_status_file(path: &Path) -> io::Result<Option<StatusFileV1>> {
    match fs::read_to_string(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        read => read.and_then(|content| {
            parse(&content)
                .map(Some)
                .ok_or_else(|| io::ErrorKind::InvalidData.into())
        }),
    }
}

fn parse(content: &str) -> Option<StatusFileV1> {
    let (written, text) = content
        .strip_prefix(HEADER)?
        .strip_prefix('\n')?
        .split_once('\n')?;
    written.parse().ok().map(|micros| StatusFileV1 {
        written: WallTime::from_micros(micros),
        text: text.to_owned(),
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
