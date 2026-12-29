//! The words of a status, the dates in it, and the status file.

use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt as _};

use pos_core::{ResidentHolderV1, ResidentRoleV1, WallTime};
use pos_crypto::resident::keys::ResidentSigningSeedV1;
use pos_crypto::resident::text::{ResidentReceiptTextV1, ResidentSignerTextV1};
use pos_resident_keys::{
    ResidentNotOursHoldV1, ResidentPlaceAnswerV1, ResidentReceiptStateV1, ResidentRestoreNoteV1,
    ResidentStatusV1,
};

use super::{private_directory, put, TestResult, NOW};
use crate::resident_keys::status_file::{
    read_resident_status_file, resident_status_text, resident_utc_text, write_resident_status_file,
    ResidentErasureRefusalV1, ResidentRefusedKeysV1, ResidentRunningStatusV1, ResidentStatusFileV1,
    ResidentTpmBindingV1,
};

const NOW_TEXT: &str = "2027-01-15 08:00:00 UTC";

/// The status of a key file with nothing in it but its number.
fn bare() -> ResidentStatusV1 {
    ResidentStatusV1 {
        file_number: 9,
        confirmed_number: None,
        ready: Vec::new(),
        deletions_not_final: 0,
        receipt: ResidentReceiptStateV1::NoCopy,
        file_is_large: false,
        checking_key: None,
        check_code_entered: false,
        second_place_named: false,
        last_answer: None,
        not_ours_hold: ResidentNotOursHoldV1::Off,
        next_copy_try: None,
        job_out_since: None,
        restore: None,
    }
}

fn running() -> ResidentRunningStatusV1 {
    ResidentRunningStatusV1 {
        written: WallTime::from_micros(NOW),
        erasures_to_repeat: 0,
        erasures_nobody_can_ask: 0,
        erasures_refused: None,
        keys_refused: None,
    }
}

/// The line of a status that starts with `start`.
fn line(
    status: &ResidentStatusV1,
    running: &ResidentRunningStatusV1,
    start: &str,
) -> TestResult<String> {
    resident_status_text(status, ResidentTpmBindingV1::NotBound, Some(running))
        .lines()
        .find(|line| line.starts_with(start))
        .map(str::to_owned)
        .ok_or_else(|| format!("no line {start}").into())
}

#[test]
fn a_status_with_everything_in_it() -> TestResult {
    let checking_key = ResidentSigningSeedV1::from_bytes([3; 32]).checking_key();
    let receipt = ResidentReceiptTextV1 {
        holder: ResidentHolderV1::Gateway,
        file_id: [4; 16],
        number: 8,
        time: WallTime::from_micros(NOW),
    };
    let status = ResidentStatusV1 {
        confirmed_number: Some(8),
        ready: vec![
            (ResidentRoleV1::Provenance, 1),
            (ResidentRoleV1::PersonData, 3),
        ],
        deletions_not_final: 2,
        receipt: ResidentReceiptStateV1::Latest(receipt),
        file_is_large: true,
        checking_key: Some(checking_key),
        check_code_entered: true,
        second_place_named: true,
        last_answer: Some(ResidentPlaceAnswerV1::Confirmed { writable: true }),
        not_ours_hold: ResidentNotOursHoldV1::On,
        next_copy_try: Some(WallTime::from_micros(NOW + 60_000_000)),
        job_out_since: Some(WallTime::from_micros(NOW)),
        restore: Some(ResidentRestoreNoteV1::Restored {
            time: WallTime::from_micros(NOW),
            number: 7,
            without_receipt: true,
            change_recovery_key: true,
        }),
        ..bare()
    };
    let running = ResidentRunningStatusV1 {
        erasures_to_repeat: 5,
        erasures_nobody_can_ask: 4,
        erasures_refused: Some(ResidentErasureRefusalV1::OperatorClosed),
        keys_refused: Some(ResidentRefusedKeysV1 {
            count: 6,
            since: WallTime::from_micros(NOW),
            log_full: true,
            bundle_until: Some(WallTime::from_micros(NOW + 60_000_000)),
        }),
        ..running()
    };
    let signer = ResidentSignerTextV1 {
        holder: ResidentHolderV1::Gateway,
        checking_key,
    }
    .to_text();
    let receipt = receipt.to_text()?;
    assert_eq!(
        resident_status_text(&status, ResidentTpmBindingV1::Bound, Some(&running)),
        format!(
            "Key file number: 9\nConfirmed copy: number 8\nDeletions not yet final: 2\nReceipt, to keep: {receipt}\nIt replaces your earlier ones. If the one you hold is later, keep yours: this key file is old.\nChecking key: {signer}\nCheck code: entered\nReady keys: provenance 1, person data 3\nKey file size: 16 MiB reached, so no key is made\nLast restore: {NOW_TEXT}, of copy number 7, without a receipt. Change the recovery key with change-recovery-key.\nCredential binding: bound to a TPM when it was made\nSecond place: named; last look: it holds the last confirmed copy\nCopy that isn't ours: deletions and new keys held back\nNext copy try: 2027-01-15 08:01:00 UTC\nCopy job: out since {NOW_TEXT}\nErasures still to be repeated: 5\nOf those, nobody here can ask for: 4\nNew erasure requests: refused, because the operator closed admissions. `erasure-admissions open` reopens them.\nKeys that an erasure can't delete: 6, since {NOW_TEXT}, because the key file's deletion log is full. They are deleted once old entries are dropped. The erasure bundle can't be replaced meanwhile; the present one holds until 2027-01-15 08:01:00 UTC. Revoking the old signer key unblocks the bundle, but abandons these erasure requests: they never get a receipt."
        )
    );
    Ok(())
}

#[test]
fn each_state_has_its_words() -> TestResult {
    let after = ResidentStatusV1 {
        receipt: ResidentReceiptStateV1::AfterNextDeletion,
        checking_key: Some(ResidentSigningSeedV1::from_bytes([3; 32]).checking_key()),
        ..bare()
    };
    assert_eq!(
        line(&after, &running(), "Receipt")?,
        "Receipt: none until the next deletion; keep the one you have"
    );
    assert_eq!(
        line(&after, &running(), "Check code")?,
        "Check code: not entered, so the backup isn't proven. Open the copy on the offline machine and enter its code with enter-check-code."
    );
    let damaged = ResidentStatusV1 {
        restore: Some(ResidentRestoreNoteV1::Damaged),
        ..bare()
    };
    assert_eq!(
        line(&damaged, &running(), "Last restore")?,
        "Last restore: its record is damaged"
    );
    let plain = ResidentStatusV1 {
        restore: Some(ResidentRestoreNoteV1::Restored {
            time: WallTime::from_micros(NOW),
            number: 7,
            without_receipt: false,
            change_recovery_key: false,
        }),
        ..bare()
    };
    assert_eq!(
        line(&plain, &running(), "Last restore")?,
        format!("Last restore: {NOW_TEXT}, of copy number 7")
    );
    // A time that has come is due.
    for micros in [0, NOW] {
        let due = ResidentStatusV1 {
            next_copy_try: Some(WallTime::from_micros(micros)),
            ..bare()
        };
        assert_eq!(
            line(&due, &running(), "Next copy try")?,
            "Next copy try: due now"
        );
    }
    assert_eq!(
        line(&bare(), &running(), "Keys that")?,
        "Keys that an erasure can't delete: none"
    );
    let stuck = ResidentRunningStatusV1 {
        keys_refused: Some(ResidentRefusedKeysV1 {
            count: 1,
            since: WallTime::from_micros(NOW),
            log_full: false,
            bundle_until: None,
        }),
        ..running()
    };
    assert_eq!(
        line(&bare(), &stuck, "Keys that")?,
        format!("Keys that an erasure can't delete: 1, since {NOW_TEXT}, because the key file can't be written. Make it writable, and they are deleted; restart the Gateway if they stay. The erasure bundle can't be replaced meanwhile; the present one has no expiry. Revoking the old signer key unblocks the bundle, but abandons these erasure requests: they never get a receipt.")
    );
    let expired = ResidentRunningStatusV1 {
        erasures_refused: Some(ResidentErasureRefusalV1::TrustExpired),
        ..running()
    };
    assert_eq!(
        line(&bare(), &expired, "New erasure requests")?,
        "New erasure requests: refused, because trust admission expired. Advance the trust policy."
    );
    Ok(())
}

#[test]
fn a_backup_that_is_not_proven_is_warned_about() {
    let checking_key = Some(ResidentSigningSeedV1::from_bytes([3; 32]).checking_key());
    for (checking_key, confirmed_number, check_code_entered, warned) in [
        (None, None, false, true),
        (checking_key, None, false, true),
        (checking_key, Some(8), false, true),
        (checking_key, None, true, true),
        (checking_key, Some(8), true, false),
    ] {
        let status = ResidentStatusV1 {
            checking_key,
            confirmed_number,
            check_code_entered,
            ..bare()
        };
        let text = resident_status_text(&status, ResidentTpmBindingV1::NotBound, None);
        let warning = "No proven backup of the key file. If the key file is lost, everything people did on this host becomes unreadable for good.";
        assert_eq!(text.lines().any(|line| line == warning), warned, "{text}");
    }
}

#[test]
fn each_answer_of_a_look_has_its_words() -> TestResult {
    for (answer, words) in [
        (ResidentPlaceAnswerV1::Away, "it can't be used"),
        (
            ResidentPlaceAnswerV1::NotOurs,
            "it holds a copy that this host may not replace",
        ),
        (
            ResidentPlaceAnswerV1::Empty { writable: true },
            "it holds no copy",
        ),
        (
            ResidentPlaceAnswerV1::Empty { writable: false },
            "it holds no copy and can't be written to",
        ),
        (
            ResidentPlaceAnswerV1::Confirmed { writable: false },
            "it holds the last confirmed copy and can't be written to",
        ),
        (
            ResidentPlaceAnswerV1::Replaceable { writable: true },
            "it holds another copy, which may be replaced",
        ),
        (
            ResidentPlaceAnswerV1::Replaceable { writable: false },
            "it holds another copy and can't be written to",
        ),
    ] {
        let looked = ResidentStatusV1 {
            last_answer: Some(answer),
            ..bare()
        };
        assert_eq!(
            line(&looked, &running(), "Second place")?,
            format!("Second place: not named; last look: {words}")
        );
    }
    Ok(())
}

#[test]
fn times_are_utc_dates() {
    for (seconds, text) in [
        (0, "1970-01-01 00:00:00 UTC"),
        (951_782_400, "2000-02-29 00:00:00 UTC"),
        (951_868_800, "2000-03-01 00:00:00 UTC"),
        (1_704_067_199, "2023-12-31 23:59:59 UTC"),
        (1_709_164_800, "2024-02-29 00:00:00 UTC"),
        (1_798_761_600, "2027-01-01 00:00:00 UTC"),
        (1_800_000_000, NOW_TEXT),
        // An hour, a minute and a second that differ.
        (1_800_003_723, "2027-01-15 09:02:03 UTC"),
        (4_107_542_400, "2100-03-01 00:00:00 UTC"),
    ] {
        assert_eq!(
            resident_utc_text(WallTime::from_micros(seconds * 1_000_000)),
            text
        );
    }
}

#[test]
fn the_note_says_whether_the_credential_was_bound_to_a_tpm() -> TestResult {
    let directory = private_directory()?;
    let note = directory.path().join("note");
    assert_eq!(
        ResidentTpmBindingV1::read(&note),
        ResidentTpmBindingV1::NotRecorded
    );
    for (content, binding) in [
        ("host\n", ResidentTpmBindingV1::NotBound),
        ("host+tpm2\n", ResidentTpmBindingV1::Bound),
        ("host", ResidentTpmBindingV1::NotRecorded),
        ("tpm2\n", ResidentTpmBindingV1::NotRecorded),
    ] {
        fs::write(&note, content)?;
        assert_eq!(ResidentTpmBindingV1::read(&note), binding, "{content:?}");
    }
    Ok(())
}

#[test]
fn a_written_status_file_is_private_and_read_back() -> TestResult {
    let directory = private_directory()?;
    let path = directory.path().join("status");
    assert_eq!(read_resident_status_file(&path)?, None);
    // What a crash left under the unfinished name is replaced.
    fs::write(directory.path().join("status.new"), "unfinished")?;
    write_resident_status_file(&path, &bare(), ResidentTpmBindingV1::NotBound, &running())?;
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o7777, 0o600);
    assert!(!directory.path().join("status.new").exists());
    assert_eq!(
        read_resident_status_file(&path)?,
        Some(ResidentStatusFileV1 {
            written: WallTime::from_micros(NOW),
            text: resident_status_text(&bare(), ResidentTpmBindingV1::NotBound, Some(&running())),
        })
    );
    let nowhere = directory.path().join("absent").join("status");
    assert!(write_resident_status_file(
        &nowhere,
        &bare(),
        ResidentTpmBindingV1::NotBound,
        &running()
    )
    .is_err());
    Ok(())
}

#[test]
fn a_status_file_of_another_kind_is_not_read() -> TestResult {
    const HEADER: &str = "PiglorOS.ResidentKeysStatus.v1\n";
    let directory = private_directory()?;
    let path = directory.path().join("status");
    let largest = format!("{HEADER}1\n{}", "x".repeat(65_536 - HEADER.len() - 2));
    put(&path, largest.as_bytes(), 0o600)?;
    assert!(read_resident_status_file(&path)?.is_some());

    let invalid = |path: &std::path::Path| {
        read_resident_status_file(path)
            .err()
            .map(|error| error.kind())
            == Some(io::ErrorKind::InvalidData)
    };
    for content in [
        format!("{largest}x"),
        "another\n1\ntext".to_owned(),
        "PiglorOS.ResidentKeysStatus.v11\ntext".to_owned(),
        format!("{HEADER}1"),
        format!("{HEADER}one\ntext"),
    ] {
        put(&path, content.as_bytes(), 0o600)?;
        assert!(invalid(&path), "{:?}", &content[..20]);
    }
    let good = format!("{HEADER}1\ntext");
    put(&path, good.as_bytes(), 0o644)?;
    assert!(invalid(&path));
    fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    let link = directory.path().join("link");
    symlink(&path, &link)?;
    assert!(read_resident_status_file(&link).is_err());
    fs::hard_link(&path, directory.path().join("second"))?;
    assert!(invalid(&path));

    let fifo = directory.path().join("fifo");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )?;
    assert!(invalid(&fifo));
    Ok(())
}
