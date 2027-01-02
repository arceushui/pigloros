//! Confirming a database, starting again and restoring.

use std::num::NonZeroU64;

use pos_core::{ResidentDestructionReasonV1, ResidentNotedFileV1, ResidentRoleV1};
use pos_crypto::resident::channel::ResidentLostKeysV1;
use pos_crypto::resident::key_file::{ResidentDeletionV1, ResidentKeyEntryV1, ResidentLogEntryV1};
use pos_crypto::resident::keys::ResidentKeyV1;
use pos_resident_keys::{ResidentFinishedRestoreV1, ResidentFinishedV1};

use super::*;
use crate::operator::recovery::{finished_restore, restored_report};

const UNCHANGED: &str = "\nNothing was changed.";
const AFTER: &str = "The Gateway's database has to record the lost keys before the next start; the script does that.\nAfter starting both services, note the new receipt and back up the database.";
const NOT_WRITTEN: &str =
    "The key file couldn't be written. Check the disk and its free space, then run this again.";
const UNREADABLE_LOSS: &str = "The key file that is there can't be opened. If it is replaced, any keys of rooms without a backup that are only in it are lost, and their number isn't known. To accept that, run this again with unreadable: for a restore after the receipt, else at the end.";

pub(super) fn entry(key_id: [u8; 16]) -> TestResult<ResidentKeyEntryV1> {
    Ok(ResidentKeyEntryV1 {
        role: ResidentRoleV1::Provenance,
        key: ResidentKeyV1::new(key_id, [8; 32])?,
    })
}

fn unknown(count: usize) -> String {
    format!("The Gateway's database doesn't know {count} handed-out keys. If it is the right database, run this again with {count} at the end: those keys are then dropped.")
}

impl Fixture {
    /// Adds a handed-out key to the key file.
    fn hand_out(&self, key_id: u8) -> TestResult {
        let mut file = self.file(&KEY)?;
        file.shared.keys.push(entry([key_id; 16])?);
        file.host.handed_out.push([key_id; 16]);
        self.write_file(&KEY, &file)
    }

    fn key_ids(&self, key: &[u8; 32]) -> TestResult<Vec<[u8; 16]>> {
        let keys = self.file(key)?.shared.keys;
        Ok(keys.iter().map(|entry| entry.key.id()).collect())
    }

    /// What `restore` is given for this host, with `rest` after the checking
    /// key.
    fn restore_words(&self, signer: &str, rest: &[&str]) -> TestResult<Vec<String>> {
        let place = text(self.place.path())?;
        let words = [&["restore", &place, signer][..], rest].concat();
        Ok(words.into_iter().map(str::to_owned).collect())
    }

    /// The outcome of a restore with these lines typed.
    fn restore(&self, words: &[String], typed: &[&str]) -> Result<OutcomeV1> {
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        self.run(&words, typed)
    }

    /// The exit code and the words of a restore that is refused before the
    /// recovery key is asked for.
    fn refused_restore(&self, words: &[String]) -> TestResult<(u8, String)> {
        let error = self.restore(words, &[]).err().ok_or("not refused")?;
        Ok((error.exit_code(), error.to_string()))
    }
}

#[test]
fn confirming_destroys_the_unknown_keys_that_were_agreed() -> TestResult {
    let fixture = Fixture::switched_on()?;
    fixture.hand_out(7)?;
    fixture.hand_out(9)?;
    let facts = fixture.facts(vec![row(9)])?;
    let before = fs::read(fixture.key_path())?;
    assert_eq!(
        fixture.refused(&["confirm-database", &facts])?,
        (1, unknown(1))
    );
    assert_eq!(fs::read(fixture.key_path())?, before);
    let confirmed = "The database is confirmed: 1 handed-out keys that it doesn't know are destroyed.\nNext: start the inference service and the Gateway.";
    // Exactly as many as agreed, then fewer.
    assert_eq!(fixture.done(&["confirm-database", &facts, "1"])?, confirmed);
    assert_eq!(fixture.key_ids(&KEY)?, [[9; 16]]);
    fixture.hand_out(8)?;
    assert_eq!(fixture.done(&["confirm-database", &facts, "5"])?, confirmed);
    assert_eq!(fixture.key_ids(&KEY)?, [[9; 16]]);
    assert_eq!(
        fixture.refused(&["confirm-database", "/absent/facts"])?,
        (1, OperatorErrorV1::Facts.to_string())
    );
    Ok(())
}

/// The facts of a large town don't fit a systemd credential.
#[test]
fn facts_above_a_mebibyte_are_read() -> TestResult {
    let fixture = Fixture::switched_on()?;
    fixture.hand_out(9)?;
    let retentions = (1_u128..=40_000)
        .map(|room| {
            let room = EntityId::from_ulid(Ulid::from_bytes(room.to_be_bytes()));
            (room, NOW)
        })
        .collect();
    let facts = fixture.facts_of(&ResidentInferenceFactsV1 {
        keys: vec![row(9)],
        retentions,
        files: Vec::new(),
        highest_time: NOW,
    })?;
    assert!(fs::metadata(&facts)?.len() > 1_048_576);
    assert!(fixture
        .done(&["confirm-database", &facts])?
        .starts_with("The database is confirmed: 0 handed-out keys"));
    Ok(())
}

/// Only what the inference service's log can hold makes its store damaged.
#[test]
fn a_key_that_waits_without_a_reason_refuses_the_database() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let pending = ResidentKeyRowV1 {
        state: ResidentKeyStateV1::DestructionPending,
        ..row(9)
    };
    let facts = fixture.facts(vec![pending])?;
    let damaged = (
        1,
        "The Gateway's database is damaged: a provenance key waits to be destroyed and nothing says why. Put back a good copy of the database, then run this again.".to_owned(),
    );
    assert_eq!(fixture.refused(&["confirm-database", &facts])?, damaged);
    assert_eq!(fixture.refused(&["start-again", &facts])?, damaged);

    let room = pending.assignment.room().ok_or("no room")?;
    let ended = ResidentKeyRowV1 {
        reason: Some(ResidentDestructionReasonV1::RetentionEnding(room)),
        ..pending
    };
    let facts = fixture.facts_of(&ResidentInferenceFactsV1 {
        keys: vec![ended],
        retentions: vec![(room, NOW)],
        files: Vec::new(),
        highest_time: NOW,
    })?;
    fixture.done(&["confirm-database", &facts])?;
    Ok(())
}

#[test]
fn starting_again_keeps_the_assigned_keys_and_lists_the_lost_ones() -> TestResult {
    let fixture = Fixture::switched_on()?;
    fixture.hand_out(9)?;
    fixture.hand_out(7)?;
    let old = fixture.file(&KEY)?.shared.file_id;
    let facts = fixture.facts(vec![row(3), row(4), row(9)])?;
    let before = fs::read(fixture.key_path())?;
    assert_eq!(fixture.refused(&["start-again", &facts])?, (1, unknown(1)));
    assert_eq!(fs::read(fixture.key_path())?, before);

    let outcome = fixture.run(&["start-again", &facts, "1"], &[])?;
    let new = fixture.file(&KEY)?.shared.file_id;
    assert_ne!(new, old);
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(
        outcome.report,
        format!(
            "Started again: a new key file under the same file key.\nKey file: id {}, number 1.\nLost keys: 2.\n{AFTER}",
            file_id_text(new)
        )
    );
    let lost = ResidentLostKeysV1::from_bytes(&outcome.lost.ok_or("no list")?)?;
    assert_eq!(lost.key_ids, [[3; 16], [4; 16]]);
    assert_eq!(fixture.key_ids(&KEY)?, [[9; 16]]);

    // Until the database has recorded them, they are named again.
    let again = fixture.run(&["start-again", &facts], &[])?;
    let lost = ResidentLostKeysV1::from_bytes(&again.lost.ok_or("no list")?)?;
    assert_eq!(lost.key_ids, [[3; 16], [4; 16]]);
    Ok(())
}

#[test]
fn starting_again_keeps_the_backup() -> TestResult {
    let (fixture, pair) = Fixture::copied()?;
    let signer = fixture.signer(&KEY)?;
    let facts = fixture.facts(Vec::new())?;
    let report = fixture.done(&["start-again", &facts])?;
    assert!(
        report.contains(&format!(
            "\nLost keys: 0.\nChecking key: {signer}\nThe copy at the second place is of the old key file and isn't overwritten: remove it. No deletion is final until a new copy is confirmed.\n{AFTER}"
        )),
        "{report}"
    );
    let backup = fixture.file(&KEY)?.host.backup.ok_or("no backup")?;
    assert_eq!(backup.recovery_public_key, pair.public_key);
    Ok(())
}

#[test]
fn a_key_file_that_cannot_be_opened_needs_a_new_file_key() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let facts = fixture.facts(Vec::new())?;
    let command = ["start-again", facts.as_str()];
    let needs = (1, OperatorErrorV1::NeedsNewKey.to_string());
    fixture.credential(CREDENTIAL, &OTHER)?;
    assert_eq!(fixture.refused(&command)?, needs);
    fs::remove_file(fixture.key_path())?;
    assert_eq!(fixture.refused(&command)?, needs);
    fs::remove_file(fixture.credentials.path().join(CREDENTIAL))?;
    assert_eq!(
        fixture.refused(&command)?,
        (1, OperatorErrorV1::NoCredential.to_string())
    );
    Ok(())
}

#[test]
fn starting_again_without_the_old_file_writes_one_under_the_new_key() -> TestResult {
    let fixture = Fixture::switched_on()?;
    fs::remove_file(fixture.key_path())?;
    fixture.new_file_key()?;
    let facts = fixture.facts(vec![row(3)])?;
    let command = ["start-again-without-old-file", facts.as_str()];
    let outcome = fixture.run(&command, &[])?;
    let id = file_id_text(fixture.file(&NEW)?.shared.file_id);
    assert_eq!(
        outcome.report,
        format!("Started again: a new key file under the new file key.\nKey file: id {id}, number 1.\nLost keys: 1.\nIt has no backup. Set one up with set-up-backup if you want one.\n{IN_PLACE}\n{AFTER}")
    );
    let lost = ResidentLostKeysV1::from_bytes(&outcome.lost.ok_or("no list")?)?;
    assert_eq!(lost.key_ids, [[3; 16]]);

    // The script was stopped before it put the credential in place.
    let finished = fixture.run(&command, &[])?;
    assert_eq!((finished.exit_code, finished.lost), (81, None));
    assert!(
        finished.report.starts_with(&format!(
            "An earlier switch-on or starting again had written the key file under the new file key. It is on disk now.\nKey file: id {id}, number 1, written "
        )),
        "{}",
        finished.report
    );
    assert!(finished.report.ends_with(&format!(
        "\nIf the next start is refused for lost keys, start again once more, which records them.\n{IN_PLACE}"
    )));
    Ok(())
}

#[test]
fn starting_again_without_the_old_file_replaces_only_what_was_agreed() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let facts = fixture.facts(Vec::new())?;
    let pair = ResidentRecoveryPairV1::generate()?;
    let public_key = pair.public_key.to_text();
    let command = ["start-again-without-old-file", &facts, &public_key];
    let agreed = [&command[..], &["unreadable"]].concat();
    let file = fixture.file(&KEY)?;
    fixture.new_file_key()?;
    let before = fs::read(fixture.key_path())?;
    let opens = "The key file that is there opens with this host's credential. Use start-again.";
    for words in [&command[..], &agreed[..]] {
        assert_eq!(fixture.refused(words)?, (80, format!("{opens}{UNCHANGED}")));
    }
    assert_eq!(
        fixture.refused(&["start-again-without-old-file", "/absent/facts"])?,
        (80, format!("{}{UNCHANGED}", OperatorErrorV1::Facts))
    );
    assert_eq!(fs::read(fixture.key_path())?, before);

    fixture.write_file(&OTHER, &file)?;
    assert_eq!(
        fixture.refused(&command)?,
        (80, format!("{UNREADABLE_LOSS}{UNCHANGED}"))
    );
    let report = fixture.done(&agreed)?;
    let signer = fixture.signer(&NEW)?;
    assert!(
        report.contains(&format!("\nNew checking key: {signer}\nA copy at the second place isn't overwritten: remove it. Set the place up with add-second-place, start both services, and prove the new copy with open-copy and enter-check-code.\n{IN_PLACE}\n")),
        "{report}"
    );
    let backup = fixture.file(&NEW)?.host.backup.ok_or("no backup")?;
    assert_eq!(backup.recovery_public_key, pair.public_key);

    fs::remove_file(fixture.key_path())?;
    assert_eq!(
        fixture.refused(&agreed)?,
        (
            80,
            format!(
                "There is nothing to agree to: run this again without an agreement.{UNCHANGED}"
            )
        )
    );
    Ok(())
}

/// What a write left isn't known to be nothing, and a file that can't be
/// checked may be under the new key, so both credentials stay.
#[test]
fn an_unknown_outcome_isnt_a_refusal() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let facts = fixture.facts(Vec::new())?;
    let command = ["start-again-without-old-file", facts.as_str()];
    fixture.new_file_key()?;
    fs::set_permissions(fixture.key_path(), Permissions::from_mode(0o640))?;
    assert_eq!(fixture.refused(&command)?.0, 1);
    fs::remove_file(fixture.key_path())?;
    fs::create_dir(fixture.state.path().join("provenance-keys.v1.new"))?;
    assert_eq!(fixture.refused(&command)?, (1, NOT_WRITTEN.to_owned()));
    assert!(!fixture.key_path().exists());
    Ok(())
}

#[test]
fn a_restore_writes_the_key_file_and_a_second_run_finishes_it() -> TestResult {
    let (fixture, pair) = Fixture::copied()?;
    let old = fixture.file(&KEY)?;
    let signer = fixture.signer(&KEY)?;
    fixture.new_file_key()?;
    fs::remove_file(fixture.key_path())?;
    let noted = noted_text(ResidentNotedV1::Last {
        file_id: old.shared.file_id,
        number: old.shared.number,
    })?;
    let words = fixture.restore_words(&signer, &["none", &noted])?;

    let outcome = fixture.restore(&words, &[&pair.private_text])?;
    let new_signer = fixture.signer(&NEW)?;
    assert_ne!(new_signer, signer);
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(
        outcome.report,
        format!("The key file is restored from the copy at the second place, under the new file key.\nNew checking key: {new_signer}\nThe check code counts as not entered, so prove the copy again. Change the recovery key, which was typed on this host. Keep the old checking key until the next copy is confirmed, then destroy it. The old host has to stay switched off.\n{IN_PLACE}")
    );
    let restored = fixture.file(&NEW)?;
    assert_eq!(restored.shared.file_id, old.shared.file_id);
    assert!(restored.host.just_restored);

    // The script was stopped before it put the credential in place.
    let finished = fixture.restore(&words, &[])?;
    assert_eq!(finished.exit_code, 0);
    assert!(
        finished.report.starts_with("An earlier restore had written the key file under the new file key. It is on disk now.\nKey file: id "),
        "{}",
        finished.report
    );
    assert!(
        finished.report.ends_with(&format!(
            ", written 2027-01-15 08:00:00 UTC.\nChecking key: {new_signer}\n{IN_PLACE}\nIt was restored from the copy that you named, so your restore is done."
        )),
        "{}",
        finished.report
    );
    // Another command doesn't put the credential of a restore in place.
    let facts = fixture.switch_on_facts(READY)?;
    assert_eq!(
        fixture.refused(&["switch-on", &facts])?,
        (1, OperatorErrorV1::RestoreUnfinished.to_string())
    );
    Ok(())
}

#[test]
fn a_restore_is_refused_without_its_copy_key_or_terminal() -> TestResult {
    let (fixture, pair) = Fixture::copied()?;
    let signer = fixture.signer(&KEY)?;
    fixture.new_file_key()?;
    fs::remove_file(fixture.key_path())?;
    let noted = nothing_noted()?;
    let words = fixture.restore_words(&signer, &["none", &noted])?;
    let refused = |outcome: Result<OutcomeV1>| -> TestResult<(u8, String)> {
        let error = outcome.err().ok_or("not refused")?;
        Ok((error.exit_code(), error.to_string()))
    };

    let other = ResidentRecoveryPairV1::generate()?;
    let wrong = [other.private_text.as_str(), "nonsense", ""];
    assert_eq!(
        refused(fixture.restore(&words, &wrong))?,
        (
            80,
            format!("{}{UNCHANGED}", OperatorErrorV1::WrongRecoveryKey)
        )
    );
    // The terminal is gone after the first wrong key.
    assert_eq!(
        refused(fixture.restore(&words, &["nonsense"]))?,
        (
            80,
            format!("The terminal can't be used (gone). Run the command again.{UNCHANGED}")
        )
    );
    let arguments: Vec<OsString> = words.iter().map(OsString::from).collect();
    assert_eq!(
        refused(execute(&arguments, &fixture.host(), None, NOW))?,
        (80, format!("{}{UNCHANGED}", OperatorErrorV1::NoTerminal))
    );

    let stranger = signer_text(&ResidentSigningSeedV1::from_bytes([3; 32]));
    let strange = fixture.restore_words(&stranger, &["none", &noted])?;
    let (code, said) = fixture.refused_restore(&strange)?;
    assert_eq!(code, 80);
    assert!(
        said.starts_with("The copy there can't be opened ("),
        "{said}"
    );

    fs::create_dir(fixture.state.path().join("provenance-keys.v1.restored.new"))?;
    assert_eq!(
        refused(fixture.restore(&words, &[&pair.private_text]))?,
        (1, NOT_WRITTEN.to_owned())
    );
    fs::remove_file(fixture.place.path().join("provenance-keys.v1.copy"))?;
    let (code, said) = fixture.refused_restore(&words)?;
    assert_eq!(code, 80);
    assert!(
        said.starts_with("No copy can be read at that directory."),
        "{said}"
    );
    assert!(!fixture.key_path().exists());
    Ok(())
}

#[test]
fn a_restore_is_checked_against_what_the_database_notes() -> TestResult {
    let (fixture, _) = Fixture::copied()?;
    let signer = fixture.signer(&KEY)?;
    let shared = fixture.file(&KEY)?.shared;
    fixture.new_file_key()?;
    fs::remove_file(fixture.key_path())?;
    let file_id = shared.file_id;
    let number = shared.number + 1;
    let later = noted_text(ResidentNotedV1::Last { file_id, number })?;
    let another = noted_text(ResidentNotedV1::Last {
        file_id: [6; 16],
        number: 0,
    })?;
    let earlier = noted_text(ResidentNotedV1::Earlier { file_id, number: 1 })?;
    for (noted, words) in [
        (
            vec![later.as_str()],
            "The Gateway's database notes a later copy of this key file than the one there. Give the latest copy.",
        ),
        (
            vec![earlier.as_str(), another.as_str()],
            "The Gateway's database noted another key file last. If this is the copy you mean, give its receipt.",
        ),
    ] {
        let rest = [&["none"][..], &noted[..]].concat();
        let restore = fixture.restore_words(&signer, &rest)?;
        assert_eq!(
            fixture.refused_restore(&restore)?,
            (80, format!("{words}{UNCHANGED}"))
        );
    }
    Ok(())
}

#[test]
fn a_restore_loses_only_what_was_agreed() -> TestResult {
    let (fixture, pair) = Fixture::copied()?;
    let signer = fixture.signer(&KEY)?;
    let mut older = fixture.file(&KEY)?;
    older.shared.number = 1;
    older.host.kept_out_keys.push(entry([5; 16])?);
    fixture.write_file(&KEY, &older)?;
    fixture.new_file_key()?;
    let noted = nothing_noted()?;
    let words = fixture.restore_words(&signer, &["none", &noted])?;
    assert_eq!(
        fixture.refused_restore(&words)?,
        (
            80,
            format!("The key file that is there has 1 keys of rooms without a backup, which would be lost. To accept that, run this again with 1 after the receipt.{UNCHANGED}")
        )
    );
    let agreed = fixture.restore_words(&signer, &["none", "1", &noted])?;
    let report = fixture.restore(&agreed, &[&pair.private_text])?.report;
    assert!(
        report.contains("\n1 keys of rooms without a backup were lost with the replaced file.\n"),
        "{report}"
    );

    let restored = fixture.file(&NEW)?;
    fixture.write_file(&OTHER, &restored)?;
    assert_eq!(
        fixture.refused_restore(&words)?,
        (80, format!("{UNREADABLE_LOSS}{UNCHANGED}"))
    );
    let agreed = fixture.restore_words(&signer, &["none", "unreadable", &noted])?;
    let report = fixture.restore(&agreed, &[&pair.private_text])?.report;
    assert!(
        report.contains(
            "\nKeys of rooms without a backup that were only in the replaced file are lost.\n"
        ),
        "{report}"
    );
    Ok(())
}

const fn run_of(restore: Option<ResidentFinishedRestoreV1>) -> ResidentFinishedV1 {
    ResidentFinishedV1 {
        file_id: [0x11; 16],
        number: 4,
        time: None,
        checking_key: None,
        restore,
    }
}

#[test]
fn a_finished_restore_is_done_only_for_the_named_copy() {
    let file = format!(
        "had written the key file under the new file key. It is on disk now.\nKey file: id {}, number 4, written at an unknown time.\n",
        "11".repeat(16)
    );
    for (named_copy, place_marked, words, exit_code) in [
        (
            Some(true),
            true,
            "It was restored from the copy that you named, so your restore is done.",
            0,
        ),
        (
            Some(false),
            true,
            "The copy that you named isn't the one that it was restored from, so your restore wasn't made. Run it again.",
            81,
        ),
        (
            None,
            false,
            "The copy that you named can't be read, so it couldn't be compared. Run the restore again.\nThe second place has no mark. Set it up with add-second-place.",
            81,
        ),
    ] {
        let run = run_of(Some(ResidentFinishedRestoreV1 {
            named_copy,
            place_marked,
        }));
        assert_eq!(
            finished_restore(&run),
            OutcomeV1::with_code(
                format!("An earlier restore {file}{IN_PLACE}\n{words}"),
                exit_code
            )
        );
    }
    assert_eq!(
        finished_restore(&run_of(None)),
        OutcomeV1::with_code(
            format!("An earlier switch-on or starting again {file}If the next start is refused for lost keys, start again once more, which records them.\n{IN_PLACE}"),
            81
        )
    );
}

#[test]
fn a_restore_says_that_the_second_place_has_no_mark() {
    let restored = pos_resident_keys::ResidentRestoredV1 {
        checking_key: ResidentSigningSeedV1::from_bytes([3; 32]).checking_key(),
        place_marked: false,
    };
    let report = restored_report(&restored, ResidentRestoreCheckV1::default()).report;
    assert!(
        report.contains(
            "\nThe second place has no mark. Set it up with add-second-place.\nThe check code"
        ),
        "{report}"
    );
}

/// A database that is too old for the file's log refuses both commands.
#[test]
fn a_database_that_is_too_old_is_refused() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let mut file = fixture.file(&KEY)?;
    let file_id = file.shared.file_id;
    file.shared.number = 6;
    file.shared.dropped_through = 4;
    file.shared.log.push(ResidentLogEntryV1 {
        number: 6,
        time: NOW,
        deletion: ResidentDeletionV1::RetentionEnded {
            room: EntityId::from_ulid(Ulid::from_bytes([7; 16])),
            key_ids: vec![[7; 16]],
        },
    });
    fixture.write_file(&KEY, &file)?;
    let too_old = (
        1,
        "The Gateway's database is too old to know what to delete. Put back a newer database, then run this again.".to_owned(),
    );
    let facts = fixture.facts(Vec::new())?;
    assert_eq!(fixture.refused(&["confirm-database", &facts])?, too_old);
    assert_eq!(fixture.refused(&["start-again", &facts])?, too_old);
    let noted = fixture.facts_of(&ResidentInferenceFactsV1 {
        keys: Vec::new(),
        retentions: Vec::new(),
        files: vec![ResidentNotedFileV1 {
            file_id,
            number: NonZeroU64::new(4),
        }],
        highest_time: NOW,
    })?;
    fixture.done(&["confirm-database", &noted])?;
    Ok(())
}
