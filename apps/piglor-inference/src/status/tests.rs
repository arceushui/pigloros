//! The words of a status, and the status file.

use std::error::Error;

use pos_crypto::resident::keys::ResidentSigningSeedV1;
use pos_crypto::resident::text::ResidentReceiptTextV1;
use pos_resident_keys::ResidentNotOursHoldV1;

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const NOW: WallTime = WallTime::from_micros(1_800_000_000_000_000);

/// The status of a key file with nothing in it but its number.
const fn bare() -> ResidentStatusV1 {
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

#[test]
fn a_key_file_without_a_backup_is_named_so() {
    assert_eq!(
        key_lines(&bare()),
        [
            "Key file number: 9",
            "Confirmed copy: none",
            "Deletions not yet final: 0",
            "Receipt: none, because no copy is confirmed",
            "Backup: none. Set one up with set-up-backup.",
            "Check code: not entered",
            NO_PROVEN_BACKUP,
            "Ready keys: 0",
            "Last restore: none",
            "Second place: not looked at yet",
        ]
    );
}

#[test]
fn a_proven_backup_shows_its_receipt_and_checking_key() -> TestResult {
    let receipt = ResidentReceiptTextV1 {
        holder: ResidentHolderV1::Inference,
        file_id: [3; 16],
        number: 8,
        time: NOW,
    };
    let checking_key = ResidentSigningSeedV1::from_bytes([3; 32]).checking_key();
    let status = ResidentStatusV1 {
        confirmed_number: Some(8),
        deletions_not_final: 2,
        receipt: ResidentReceiptStateV1::Latest(receipt),
        file_is_large: true,
        checking_key: Some(checking_key),
        check_code_entered: true,
        restore: Some(ResidentRestoreNoteV1::Restored {
            time: NOW,
            number: 7,
            without_receipt: true,
            change_recovery_key: true,
        }),
        ..bare()
    };
    let receipt = format!(
        "Receipt, to keep: {}\nIt replaces your earlier ones. If the one you hold is later, keep yours: this key file is old.",
        receipt.to_text()?
    );
    let signer = format!("Checking key: {}", checking_key_text(checking_key));
    assert!(signer.starts_with("Checking key: pgsigner1"));
    assert_eq!(
        key_lines(&status),
        [
            "Key file number: 9",
            "Confirmed copy: number 8",
            "Deletions not yet final: 2",
            &receipt,
            &signer,
            "Check code: entered",
            "Ready keys: 0",
            "Key file size: 16 MiB reached, so no key is made",
            "Last restore: 2027-01-15 08:00:00 UTC, of copy number 7, without a receipt. Change the recovery key with change-recovery-key.",
            "Second place: not looked at yet",
        ]
    );
    Ok(())
}

#[test]
fn a_backup_is_proven_only_with_both_a_copy_and_its_code() {
    for (confirmed_number, check_code_entered, proven) in [
        (None, false, false),
        (Some(1), false, false),
        (None, true, false),
        (Some(1), true, true),
    ] {
        let lines = key_lines(&ResidentStatusV1 {
            confirmed_number,
            check_code_entered,
            ..bare()
        });
        let warned = lines.iter().any(|line| line == NO_PROVEN_BACKUP);
        assert_eq!(warned, !proven);
    }
}

#[test]
fn a_restore_and_its_receipt_have_their_words() {
    let restored = |without_receipt, change_recovery_key| {
        Some(ResidentRestoreNoteV1::Restored {
            time: NOW,
            number: 7,
            without_receipt,
            change_recovery_key,
        })
    };
    for (restore, words) in [
        (
            Some(ResidentRestoreNoteV1::Damaged),
            "Last restore: its record is damaged",
        ),
        (
            restored(false, false),
            "Last restore: 2027-01-15 08:00:00 UTC, of copy number 7",
        ),
        (
            restored(false, true),
            "Last restore: 2027-01-15 08:00:00 UTC, of copy number 7. Change the recovery key with change-recovery-key.",
        ),
    ] {
        assert_eq!(restore_line(restore), words);
    }
    assert_eq!(
        receipt_line(ResidentReceiptStateV1::AfterNextDeletion),
        "Receipt: none until the next deletion; keep the one you have"
    );
}

#[test]
fn the_status_file_is_read_as_it_was_written() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("status");
    assert_eq!(read_status_file(&path)?, None);
    let before = WallTime::now();
    write_status_file(&path, "one\ntwo")?;
    let file = read_status_file(&path)?.ok_or("no status file")?;
    assert_eq!(file.text, "one\ntwo");
    assert!(before <= file.written && file.written <= WallTime::now());

    for content in [
        "",
        "PiglorOS.ProvenanceKeysStatus.v1",
        "PiglorOS.ProvenanceKeysStatus.v1\n7",
        "PiglorOS.ProvenanceKeysStatus.v1 7\ntext",
        "PiglorOS.ProvenanceKeysStatus.v1\nseven\ntext",
        "Another.v1\n7\ntext",
    ] {
        fs::write(&path, content)?;
        let kind = read_status_file(&path).err().map(|error| error.kind());
        assert_eq!(kind, Some(io::ErrorKind::InvalidData), "{content:?}");
    }
    assert!(read_status_file(directory.path()).is_err());
    Ok(())
}
