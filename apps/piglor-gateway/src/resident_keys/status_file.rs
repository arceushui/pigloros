//! The words of the resident key status, and the file that the running Gateway
//! leaves them in for a `status` that can't take the key file's lock.
//!
//! The file is not a public contract: only this writer and reader use its
//! form. It holds no key, check code, recovery key or path, and no id of a
//! person, room or key.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

use pos_core::{ResidentHolderV1, ResidentRoleV1, WallTime};
use pos_crypto::resident::keys::ResidentCheckingKeyV1;
use pos_crypto::resident::text::ResidentSignerTextV1;
use pos_resident_keys::{
    ResidentNotOursHoldV1, ResidentPlaceAnswerV1, ResidentReceiptStateV1, ResidentRestoreNoteV1,
    ResidentStatusV1,
};

/// The status file of the running Gateway.
pub const RESIDENT_STATUS_FILE: &str = "/run/pigloros/resident-keys.status.v1";

/// The note of whether the resident key credential was bound to a TPM.
pub const RESIDENT_BINDING_NOTE: &str = "/etc/pigloros/resident-keys.credential";

/// What the status and the set-up of a backup say until a copy is proven.
pub(super) const NO_PROVEN_BACKUP: &str = "No proven backup of the key file. If the key file is lost, everything people did on this host becomes unreadable for good.";

const HEADER: &str = "PiglorOS.ResidentKeysStatus.v1";
const MAX_STATUS_BYTES: u64 = 65_536;

/// Whether the credential was bound to a TPM when it was made.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentTpmBindingV1 {
    Bound,
    NotBound,
    NotRecorded,
}

impl ResidentTpmBindingV1 {
    /// What the note at `path` says. Anything but its two forms is not
    /// recorded.
    #[must_use]
    pub fn read(path: &Path) -> Self {
        match fs::read(path).as_deref() {
            Ok(b"host+tpm2\n") => Self::Bound,
            Ok(b"host\n") => Self::NotBound,
            _ => Self::NotRecorded,
        }
    }

    const fn text(self) -> &'static str {
        match self {
            Self::Bound => "bound to a TPM when it was made",
            Self::NotBound => "not bound",
            Self::NotRecorded => "not recorded",
        }
    }
}

/// Why new erasure requests are refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentErasureRefusalV1 {
    OperatorClosed,
    TrustExpired,
}

/// Person keys that the key file refuses to delete for an erasure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentRefusedKeysV1 {
    pub count: usize,
    /// The time of the earliest of those erasures.
    pub since: WallTime,
    /// Whether the deletion log is full, rather than the file not written.
    pub log_full: bool,
    /// The erasure bundle's last moment, if it has one.
    pub bundle_until: Option<WallTime>,
}

/// What only the running Gateway knows, and when it says so.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentRunningStatusV1 {
    pub written: WallTime,
    pub erasures_to_repeat: usize,
    pub erasures_nobody_can_ask: usize,
    pub erasures_refused: Option<ResidentErasureRefusalV1>,
    pub keys_refused: Option<ResidentRefusedKeysV1>,
}

/// A status file as it was read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResidentStatusFileV1 {
    pub written: WallTime,
    pub text: String,
}

/// The status as lines of text. Without `running`, what only the running
/// Gateway knows is said to be unknown.
#[must_use]
pub fn resident_status_text(
    status: &ResidentStatusV1,
    binding: ResidentTpmBindingV1,
    running: Option<&ResidentRunningStatusV1>,
) -> String {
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
    lines.push(ready_line(&status.ready));
    lines.push(size_line(status.file_is_large).to_owned());
    lines.push(restore_line(status.restore));
    lines.push(format!("Credential binding: {}", binding.text()));
    match running {
        Some(running) => lines.extend(running_lines(status, running)),
        None => lines.push(
            "Second place, copy tries, erasures to repeat and refusals: unknown, only the running Gateway knows them."
                .to_owned(),
        ),
    }
    lines.join("\n")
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

/// The lines of the backup, with a warning until a copy is confirmed and its
/// check code is entered.
fn backup_lines(status: &ResidentStatusV1) -> Vec<String> {
    let mut lines = backup_state_lines(status.checking_key, status.check_code_entered);
    let proven = status.confirmed_number.is_some() && status.check_code_entered;
    lines.extend((!proven).then(|| NO_PROVEN_BACKUP.to_owned()));
    lines
}

fn backup_state_lines(checking_key: Option<ResidentCheckingKeyV1>, entered: bool) -> Vec<String> {
    let Some(checking_key) = checking_key else {
        return vec!["Backup: none. Set one up with set-up-backup.".to_owned()];
    };
    let signer = ResidentSignerTextV1 {
        holder: ResidentHolderV1::Gateway,
        checking_key,
    };
    let proof = if entered {
        "Check code: entered"
    } else {
        "Check code: not entered, so the backup isn't proven. Open the copy on the offline machine and enter its code with enter-check-code."
    };
    vec![
        format!("Checking key: {}", signer.to_text()),
        proof.to_owned(),
    ]
}

const fn role_name(role: ResidentRoleV1) -> &'static str {
    match role {
        ResidentRoleV1::Provenance => "provenance",
        ResidentRoleV1::RoomSpeech => "room speech",
        ResidentRoleV1::PersonSpeech => "person speech",
        ResidentRoleV1::Memory => "memory",
        ResidentRoleV1::PersonData => "person data",
    }
}

fn ready_line(ready: &[(ResidentRoleV1, usize)]) -> String {
    let roles: Vec<String> = ready
        .iter()
        .map(|(role, count)| format!("{} {count}", role_name(*role)))
        .collect();
    format!("Ready keys: {}", roles.join(", "))
}

const fn size_line(large: bool) -> &'static str {
    if large {
        "Key file size: 16 MiB reached, so no key is made"
    } else {
        "Key file size: under 16 MiB"
    }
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

const fn answer_text(answer: Option<ResidentPlaceAnswerV1>) -> &'static str {
    match answer {
        None => "none yet",
        Some(ResidentPlaceAnswerV1::Away) => "it can't be used",
        Some(ResidentPlaceAnswerV1::NotOurs) => "it holds a copy that this host may not replace",
        Some(ResidentPlaceAnswerV1::Empty { writable: true }) => "it holds no copy",
        Some(ResidentPlaceAnswerV1::Empty { writable: false }) => {
            "it holds no copy and can't be written to"
        }
        Some(ResidentPlaceAnswerV1::Confirmed { writable: true }) => {
            "it holds the last confirmed copy"
        }
        Some(ResidentPlaceAnswerV1::Confirmed { writable: false }) => {
            "it holds the last confirmed copy and can't be written to"
        }
        Some(ResidentPlaceAnswerV1::Replaceable { writable: true }) => {
            "it holds another copy, which may be replaced"
        }
        Some(ResidentPlaceAnswerV1::Replaceable { writable: false }) => {
            "it holds another copy and can't be written to"
        }
    }
}

const fn refusal_text(refusal: Option<ResidentErasureRefusalV1>) -> &'static str {
    match refusal {
        None => "accepted",
        Some(ResidentErasureRefusalV1::OperatorClosed) => {
            "refused, because the operator closed admissions. `erasure-admissions open` reopens them."
        }
        Some(ResidentErasureRefusalV1::TrustExpired) => {
            "refused, because trust admission expired. Advance the trust policy."
        }
    }
}

fn refused_keys_line(refused: Option<ResidentRefusedKeysV1>) -> String {
    let Some(refused) = refused else {
        return "Keys that an erasure can't delete: none".to_owned();
    };
    let (why, remedy) = if refused.log_full {
        (
            "the key file's deletion log is full",
            "They are deleted once old entries are dropped.",
        )
    } else {
        (
            "the key file can't be written",
            "Make it writable, and they are deleted; restart the Gateway if they stay.",
        )
    };
    let holds = refused.bundle_until.map_or_else(
        || "has no expiry".to_owned(),
        |until| format!("holds until {}", resident_utc_text(until)),
    );
    format!(
        "Keys that an erasure can't delete: {}, since {}, because {why}. {remedy} The erasure bundle can't be replaced meanwhile; the present one {holds}. Revoking the old signer key unblocks the bundle, but abandons these erasure requests: they never get a receipt.",
        refused.count,
        resident_utc_text(refused.since)
    )
}

fn running_lines(status: &ResidentStatusV1, running: &ResidentRunningStatusV1) -> [String; 8] {
    let named = if status.second_place_named {
        "named"
    } else {
        "not named"
    };
    let hold = match status.not_ours_hold {
        ResidentNotOursHoldV1::Off => "nothing held back",
        ResidentNotOursHoldV1::On => "deletions and new keys held back",
    };
    let next = status.next_copy_try.map_or_else(
        || "none".to_owned(),
        |time| {
            if time <= running.written {
                "due now".to_owned()
            } else {
                resident_utc_text(time)
            }
        },
    );
    let job = status.job_out_since.map_or_else(
        || "none".to_owned(),
        |time| format!("out since {}", resident_utc_text(time)),
    );
    [
        format!(
            "Second place: {named}; last look: {}",
            answer_text(status.last_answer)
        ),
        format!("Copy that isn't ours: {hold}"),
        format!("Next copy try: {next}"),
        format!("Copy job: {job}"),
        format!(
            "Erasures still to be repeated: {}",
            running.erasures_to_repeat
        ),
        format!(
            "Of those, nobody here can ask for: {}",
            running.erasures_nobody_can_ask
        ),
        format!(
            "New erasure requests: {}",
            refusal_text(running.erasures_refused)
        ),
        refused_keys_line(running.keys_refused),
    ]
}

/// A time as a UTC date and time of the Gregorian calendar.
pub(super) fn resident_utc_text(time: WallTime) -> String {
    let seconds = time.as_micros() / 1_000_000;
    let (days, second_of_day) = (seconds / 86_400, seconds % 86_400);
    // Days since 0000-03-01, in eras of 400 years that start in March.
    let shifted = days + 719_468;
    let (era, day_of_era) = (shifted / 146_097, shifted % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        second_of_day / 3600,
        second_of_day / 60 % 60,
        second_of_day % 60
    )
}

/// Writes the status file: a new file with mode 0600, then a rename.
///
/// # Errors
/// Returns the error of the file system.
pub fn write_resident_status_file(
    path: &Path,
    status: &ResidentStatusV1,
    binding: ResidentTpmBindingV1,
    running: &ResidentRunningStatusV1,
) -> io::Result<()> {
    let content = format!(
        "{HEADER}\n{}\n{}",
        running.written.as_micros(),
        resident_status_text(status, binding, Some(running))
    );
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

/// Reads the status file, or none if there is none.
///
/// # Errors
/// Returns an error for a file that can't be read, that isn't a private file
/// of this user, or that isn't of the form this module writes.
pub fn read_resident_status_file(path: &Path) -> io::Result<Option<ResidentStatusFileV1>> {
    let flags = rustix::fs::OFlags::NOFOLLOW.union(rustix::fs::OFlags::NONBLOCK);
    match OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)
    {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        opened => opened.and_then(private_content).and_then(|content| {
            parse(&content)
                .map(Some)
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
        }),
    }
}

/// The content of an open status file. One that isn't a private file of this
/// user is left unread, and so is of no form.
fn private_content(file: File) -> io::Result<String> {
    file.metadata().and_then(|metadata| {
        let private = metadata.is_file()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.mode() & 0o7777 == 0o600
            && metadata.nlink() == 1
            && metadata.len() <= MAX_STATUS_BYTES;
        let limit = if private { MAX_STATUS_BYTES } else { 0 };
        let mut content = String::new();
        file.take(limit)
            .read_to_string(&mut content)
            .map(|_| content)
    })
}

fn parse(content: &str) -> Option<ResidentStatusFileV1> {
    let (written, text) = content
        .strip_prefix(HEADER)?
        .strip_prefix('\n')?
        .split_once('\n')?;
    written.parse().ok().map(|micros| ResidentStatusFileV1 {
        written: WallTime::from_micros(micros),
        text: text.to_owned(),
    })
}
