//! The record of a restore: when it is written, named, removed and shown.

use pos_crypto::resident::key_file::ResidentReceiptNoteV1;
use pos_crypto::resident::restore_record::ResidentRestoreRecordV1;

use super::copy::put;
use super::restore::{date, record_path, unfinished_record_path, Town, FILE_TIME, NEW_KEY};
use super::*;
use crate::{ResidentNewFileV1, ResidentRestoreCheckV1, ResidentRestoreNoteV1, ResidentRestoreV1};

/// A restore that stops once the key file is written, before its record has
/// its name.
fn stopped_between_the_renames(town: &Town, given: &ResidentRestoreV1<'_>) -> TestResult {
    let key = recovery_key(7)?;
    let hooks = [
        crash_at(Step::DirectorySynced),
        files::no_hook(),
        files::no_hook(),
    ];
    let crashed = catch_unwind(AssertUnwindSafe(|| {
        ResidentKeyHolder::restore_with(
            town.config(),
            &key,
            given,
            ResidentRestoreCheckV1::default(),
            days(3),
            getrandom::fill,
            hooks,
        )
        .map(drop)
    }));
    assert!(crashed.is_err());
    Ok(())
}

/// The note of a restore of the town's copy.
fn shown(town: &Town, without_receipt: bool, change_recovery_key: bool) -> ResidentRestoreNoteV1 {
    ResidentRestoreNoteV1::Restored {
        time: days(3),
        number: town.number,
        without_receipt,
        change_recovery_key,
    }
}

/// A record that belongs to the town's key file once it is just restored.
fn crafted(town: &Town) -> ResidentRestoreRecordV1 {
    ResidentRestoreRecordV1 {
        holder: ResidentHolderV1::Gateway,
        file_id: town.file_id,
        number: town.number,
        time: days(3),
        recovery_key_id: [1; 32],
        receipt: None,
    }
}

/// Starts a restored file against the town's store.
fn started(town: &Town) -> std::result::Result<ResidentKeyHolder, Box<dyn std::error::Error>> {
    let mut holder = town.open(NEW_KEY)?;
    let store = town.store();
    holder.destroy_unknown(&store)?;
    host_starts(&mut holder, &store, None)?;
    Ok(holder)
}

#[test]
fn a_restore_leaves_a_record_that_the_status_shows() -> TestResult {
    for without_receipt in [false, true] {
        let town = Town::new()?;
        assert_eq!(town.open(FILE_KEY)?.status().restore, None);
        town.lose_the_file()?;
        let mut given = town.given();
        if without_receipt {
            given.receipt = None;
        }
        town.restore(&given)??;

        let record = ResidentRestoreRecordV1::from_bytes(&fs::read(record_path(&town))?)?;
        let receipt = (!without_receipt).then_some(ResidentReceiptNoteV1 {
            number: town.receipt.number,
            time: town.receipt.time,
        });
        let expected = ResidentRestoreRecordV1 {
            recovery_key_id: recovery()?.id(),
            receipt,
            ..crafted(&town)
        };
        assert_eq!(record, expected);
        let mode = fs::metadata(record_path(&town))?.permissions().mode();
        assert_eq!(mode & 0o7777, 0o600);
        assert!(!unfinished_record_path(&town).exists());

        let mut holder = town.open(NEW_KEY)?;
        let status = holder.status();
        assert_eq!(status.restore, Some(shown(&town, without_receipt, true)));
        assert!(!status.check_code_entered);
        // Until the recovery key is another one.
        assert_eq!(
            holder.change_recovery_key(recovery_key(9)?.public_key(), &[]),
            Ok(true)
        );
        let changed = Some(shown(&town, without_receipt, false));
        assert_eq!(holder.status().restore, changed);
    }
    Ok(())
}

#[test]
fn between_the_renames_only_a_start_that_opened_the_file_names_the_record() -> TestResult {
    let town = Town::new()?;
    town.lose_the_file()?;
    stopped_between_the_renames(&town, &town.given())?;
    let unfinished = fs::read(unfinished_record_path(&town))?;
    // The old credential is still the final one: the start is refused.
    assert_eq!(
        town.open(FILE_KEY).err(),
        Some(ResidentKeyErrorV1::Unreadable)
    );
    assert!(town.check(&town.given()).is_err());
    assert_eq!(town.open(NEW_KEY)?.status().restore, None);
    assert!(
        fs::read(unfinished_record_path(&town))? == unfinished,
        "the record differs"
    );
    assert!(!record_path(&town).exists());

    let holder = started(&town)?;
    assert!(
        fs::read(record_path(&town))? == unfinished,
        "the record differs"
    );
    assert!(!unfinished_record_path(&town).exists());
    assert_eq!(holder.status().restore, Some(shown(&town, false, true)));
    Ok(())
}

#[test]
fn finishing_names_the_record_and_says_when_the_restore_ran() -> TestResult {
    let town = Town::new()?;
    town.lose_the_file()?;
    stopped_between_the_renames(&town, &town.given())?;
    date(&key_path(&town.state), FILE_TIME)?;
    let finished = town.finish()?.ok_or("not finished")?;
    assert_eq!(finished.time, Some(days(3)));
    assert!(record_path(&town).exists() && !unfinished_record_path(&town).exists());
    // Without the record the file's time, which finishing kept, is all
    // there is.
    fs::remove_file(record_path(&town))?;
    let finished = town.finish()?.ok_or("not finished")?;
    let file_time = WallTime::from_micros(FILE_TIME * 1_000_000);
    assert_eq!(finished.time, Some(file_time));
    Ok(())
}

#[test]
fn an_unfinished_record_that_doesnt_belong_is_left_until_a_start() -> TestResult {
    let changes: [fn(&mut ResidentRestoreRecordV1); 3] = [
        |record| record.number += 1,
        |record| record.file_id = [9; 16],
        |record| record.holder = ResidentHolderV1::Inference,
    ];
    for change in changes {
        let town = Town::new()?;
        town.lose_the_file()?;
        stopped_between_the_renames(&town, &town.given())?;
        let mut record = crafted(&town);
        change(&mut record);
        let other = record.to_bytes()?;
        put(&unfinished_record_path(&town), &other)?;
        town.finish()?.ok_or("not finished")?;
        assert!(
            fs::read(unfinished_record_path(&town))? == other,
            "the record differs"
        );
        assert!(!record_path(&town).exists());
        started(&town)?;
        assert!(!unfinished_record_path(&town).exists());
        assert!(!record_path(&town).exists());
    }
    Ok(())
}

#[test]
fn a_start_removes_an_abandoned_restores_record() -> TestResult {
    let town = Town::new()?;
    // The file wasn't restored, so even this record isn't its own.
    for bytes in [crafted(&town).to_bytes()?, b"damaged".to_vec()] {
        put(&unfinished_record_path(&town), &bytes)?;
        let mut holder = town.open(FILE_KEY)?;
        assert!(
            fs::read(unfinished_record_path(&town))? == bytes,
            "the record differs"
        );
        start(&mut holder)?;
        assert!(!unfinished_record_path(&town).exists());
        assert!(!record_path(&town).exists());
    }
    Ok(())
}

#[test]
fn a_record_counts_only_for_its_own_key_file_and_a_damaged_one_is_shown() -> TestResult {
    let town = Town::new()?;
    let holder = town.open(FILE_KEY)?;
    let path = record_path(&town);
    let own = crafted(&town);
    put(&path, &own.to_bytes()?)?;
    assert_eq!(holder.status().restore, Some(shown(&town, true, false)));
    for other in [
        ResidentRestoreRecordV1 {
            file_id: [9; 16],
            ..own
        },
        ResidentRestoreRecordV1 {
            holder: ResidentHolderV1::Inference,
            ..own
        },
    ] {
        put(&path, &other.to_bytes()?)?;
        assert_eq!(holder.status().restore, None);
    }
    let damaged = Some(ResidentRestoreNoteV1::Damaged);
    put(&path, b"damaged")?;
    assert_eq!(holder.status().restore, damaged);
    put(&path, &own.to_bytes()?)?;
    fs::set_permissions(&path, Permissions::from_mode(0o640))?;
    assert_eq!(holder.status().restore, damaged);
    fs::remove_file(&path)?;
    fs::create_dir(&path)?;
    assert_eq!(holder.status().restore, damaged);
    Ok(())
}

#[test]
fn a_refused_restore_leaves_both_records_as_they_are() -> TestResult {
    let town = Town::new()?;
    put(&record_path(&town), b"the last one")?;
    put(&unfinished_record_path(&town), b"an abandoned one")?;
    let kept = || -> std::io::Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        Ok((
            fs::read(key_path(&town.state))?,
            fs::read(record_path(&town))?,
            fs::read(unfinished_record_path(&town))?,
        ))
    };
    let before = kept()?;
    let not_older = Some(ResidentKeyErrorV1::KeyFileNotOlder);
    assert_eq!(town.restore(&town.given())?.err(), not_older);
    assert!(kept()? == before, "the files differs");

    town.lose_the_file()?;
    let records = || -> std::io::Result<(Vec<u8>, Vec<u8>)> {
        Ok((
            fs::read(record_path(&town))?,
            fs::read(unfinished_record_path(&town))?,
        ))
    };
    let before = records()?;
    let mut given = town.given();
    given.noted = &[];
    let mut receipt = town.receipt;
    receipt.number = 0;
    given.receipt = Some(receipt);
    let refused = Some(ResidentKeyErrorV1::Refused);
    assert_eq!(town.restore(&given)?.err(), refused);
    receipt.number = town.number + 1;
    given.receipt = Some(receipt);
    let differs = Some(ResidentKeyErrorV1::ReceiptDiffers);
    assert_eq!(town.restore(&given)?.err(), differs);
    let another = town.restore_with_key(9, &town.given())?.err();
    assert!(matches!(
        another,
        Some(ResidentKeyErrorV1::CopyNotOpened(_))
    ));
    assert_eq!(records()?, before);
    assert!(!key_path(&town.state).exists());
    Ok(())
}

#[test]
fn a_record_that_cant_be_written_or_named_is_reported() -> TestResult {
    // Nothing can be written under the unfinished name.
    let town = Town::new()?;
    town.lose_the_file()?;
    fs::create_dir(unfinished_record_path(&town))?;
    let not_written = Some(ResidentKeyErrorV1::NotWritten);
    assert_eq!(town.restore(&town.given())?.err(), not_written);
    assert!(!key_path(&town.state).exists());

    // Nothing can be renamed over what has the record's name.
    let town = Town::new()?;
    town.lose_the_file()?;
    fs::create_dir(record_path(&town))?;
    let not_finished = ResidentKeyErrorV1::RestoreNotFinished;
    assert_eq!(town.restore(&town.given())?.err(), Some(not_finished));
    assert_eq!(town.finish().err(), Some(not_finished));
    // A start doesn't depend on the record, and says that it has no name.
    let mut holder = town.open(NEW_KEY)?;
    let actions = plan_of(&holder, ResidentFileActionsV1::default());
    holder.begin_start(actions, now())?;
    let unnamed = ResidentStartDoneV1 {
        record: Some(not_finished),
    };
    assert_eq!(holder.finish_start(), Ok(unnamed));
    assert!(!holder.facts().just_restored);
    holder.make_keys()?;
    assert!(unfinished_record_path(&town).exists());
    // The mark is gone, so the next start removes it.
    drop(holder);
    let mut holder = town.open(NEW_KEY)?;
    let actions = plan_of(&holder, ResidentFileActionsV1::default());
    holder.begin_start(actions, now())?;
    assert_eq!(holder.finish_start(), Ok(SAID_NOTHING));
    assert!(!unfinished_record_path(&town).exists());
    Ok(())
}

#[test]
fn a_content_that_no_key_file_can_hold_writes_neither_file() -> TestResult {
    let state = state()?;
    let mut holder = created(&state, false)?;
    fs::remove_file(key_path(&state))?;
    let mut content = holder.content.clone();
    content.shared.log.push(ResidentLogEntryV1 {
        number: content.shared.number,
        time: now(),
        deletion: retention(vec![[7; 16]; 4_000_000]),
    });
    assert_eq!(
        holder.write_restored(content, b"record", files::no_hook()),
        Err(ResidentKeyErrorV1::DeletionDoesNotFit)
    );
    assert!(!key_path(&state).exists());
    let unfinished = state.path().join("resident-keys.v1.restored.new");
    assert!(!unfinished.exists());
    Ok(())
}

#[test]
fn starting_again_removes_the_record() -> TestResult {
    let town = Town::new()?;
    town.lose_the_file()?;
    town.restore(&town.given())??;
    let mut holder = started(&town)?;
    assert!(record_path(&town).exists());
    let store = town.store();
    holder.start_again(&store, 0, days(4))?;
    assert!(!record_path(&town).exists());
    assert_eq!(holder.status().restore, None);
    drop(holder);

    put(&record_path(&town), &crafted(&town).to_bytes()?)?;
    town.lose_the_file()?;
    let new_file = ResidentNewFileV1 {
        new_file_key: &NEW_KEY,
        present_file_key: None,
        recovery: None,
    };
    let config = town.config();
    ResidentKeyHolder::start_again_without_old_file(config, &new_file, false, &store, days(4))?;
    assert!(!record_path(&town).exists());
    Ok(())
}
