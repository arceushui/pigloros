//! Restoring from the copy: what is written, what refuses it, and crashes.

use std::fs::File;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use pos_crypto::resident::copy::{
    open_resident_copy_v1, resident_copy_digest_v1, verify_resident_copy_v1,
};
use pos_crypto::resident::text::ResidentReceiptTextV1;

use super::copy::{copy, copy_path, look, place, placed, put, with_place};
use super::*;
use crate::holder::standing::judge;
use crate::{
    ResidentFinishedRestoreV1, ResidentFinishedV1, ResidentNewFileV1, ResidentRestoreCheckV1,
    ResidentRestoreNoteV1, ResidentRestoreV1, ResidentRestoredV1,
};

pub(super) const NEW_KEY: [u8; 32] = [0xd2; 32];
/// A time at which a test sets a file to have been written.
pub(super) const FILE_TIME: u64 = 1_000;
const LATER_KEY: [u8; 32] = [0xd3; 32];
const AS_NAMED: ResidentFinishedRestoreV1 = ResidentFinishedRestoreV1 {
    named_copy: Some(true),
    place_marked: true,
};
const MARK: &[u8] = b"PiglorOS.ResidentCopyPlace.v1";

/// A town with a confirmed copy that holds one erasure, and what the operator
/// keeps of it.
pub(super) struct Town {
    pub(super) state: TempDir,
    place: TempDir,
    /// A handed-out key, and a record sealed under it.
    kept: [u8; 16],
    sealed: SealedResidentRecordV1,
    /// A key that the erasure destroyed.
    gone: [u8; 16],
    /// The key of a room without a backup.
    outside: [u8; 16],
    pub(super) file_id: [u8; 16],
    pub(super) number: u64,
    code: [u8; 5],
    checking_key: ResidentCheckingKeyV1,
    pub(super) receipt: ResidentReceiptTextV1,
    /// A copy from before the erasure.
    stray: Vec<u8>,
}

impl Town {
    pub(super) fn new() -> std::result::Result<Self, Box<dyn std::error::Error>> {
        let state = state()?;
        let place = place()?;
        let mut holder = with_place(&state, &place)?;
        holder.make_keys()?;
        copy(&mut holder, now())?;
        let kept = handed_out(&mut holder, ROOM)?;
        let gone = handed_out(&mut holder, MEMORY)?;
        let outside = holder.make_kept_out_key(ROOM)?;
        holder.mark_handed_out(outside)?;
        let sealed = holder.with_keys(&[kept], |keys| keys.seal(1, b"record", b"words"))??;
        let code = holder.content.shared.check_code.ok_or("no code")?;
        holder.enter_check_code(code, &[])?;
        copy(&mut holder, now())?;
        let stray = fs::read(copy_path(&place))?;
        holder.destroy(erasure(1, vec![gone])?, now(), now())?;
        copy(&mut holder, now())?.ok_or("not confirmed")?;
        let status = holder.status();
        let ResidentReceiptStateV1::Latest(receipt) = status.receipt else {
            return Err("no receipt".into());
        };
        let checking_key = status.checking_key.ok_or("no checking key")?;
        let facts = holder.facts();
        drop(holder);
        Ok(Self {
            state,
            place,
            kept,
            sealed,
            gone,
            outside,
            file_id: facts.file_id,
            number: facts.number,
            code,
            checking_key,
            receipt,
            stray,
        })
    }

    pub(super) fn config(&self) -> ResidentKeyConfigV1 {
        placed(&self.state, self.place.path())
    }

    /// What the operator brings: the latest receipt and no store notes.
    pub(super) const fn given(&self) -> ResidentRestoreV1<'_> {
        ResidentRestoreV1 {
            new_file_key: &NEW_KEY,
            checking_key: self.checking_key,
            receipt: Some(self.receipt),
            noted: &[],
            present_file_key: Some(&FILE_KEY),
        }
    }

    /// The check before a restore, as the keys that would be lost.
    pub(super) fn check(&self, given: &ResidentRestoreV1<'_>) -> Result<usize> {
        ResidentKeyHolder::check_restore(&self.config(), given).map(|check| check.kept_out_lost)
    }

    /// Restores with the recovery key of a fill byte, agreeing to what the
    /// check says would be lost.
    pub(super) fn restore_with_key(
        &self,
        fill: u8,
        given: &ResidentRestoreV1<'_>,
    ) -> std::result::Result<Result<ResidentRestoredV1>, ResidentErrorV1> {
        let agreed = ResidentKeyHolder::check_restore(&self.config(), given).unwrap_or_default();
        recovery_key(fill)
            .map(|key| ResidentKeyHolder::restore(self.config(), &key, given, agreed, days(3)))
    }

    /// Restores with the right recovery key.
    pub(super) fn restore(
        &self,
        given: &ResidentRestoreV1<'_>,
    ) -> std::result::Result<Result<ResidentRestoredV1>, ResidentErrorV1> {
        self.restore_with_key(7, given)
    }

    pub(super) fn finish(&self) -> Result<Option<ResidentFinishedV1>> {
        ResidentKeyHolder::finish_earlier_run(self.config(), &NEW_KEY)
    }

    /// The disk with the key file failed.
    pub(super) fn lose_the_file(&self) -> std::io::Result<()> {
        fs::remove_file(key_path(&self.state))
    }

    /// The store with the rows of the town's assigned keys.
    pub(super) fn store(&self) -> ResidentStartFactsV1 {
        let mut outside = active(self.outside);
        outside.kept_out_of_copy = true;
        let gone = row(self.gone, speech(), ResidentKeyStateV1::Destroyed);
        store_with(vec![active(self.kept), gone, outside])
    }

    pub(super) fn open(&self, key: [u8; 32]) -> Result<ResidentKeyHolder> {
        ResidentKeyHolder::open(self.config(), Zeroizing::new(key))
    }

    /// Changes the key file by another erasure, and confirms a copy of it.
    fn advance(&self) -> TestResult {
        let mut holder = self.open(FILE_KEY)?;
        start(&mut holder)?;
        holder.destroy(erasure(2, Vec::new())?, now(), now())?;
        copy(&mut holder, days(1))?.ok_or("not confirmed")?;
        Ok(())
    }
}

/// Sets when a file was last written, in seconds after 1970.
pub(super) fn date(path: &Path, seconds: u64) -> std::io::Result<()> {
    let time = UNIX_EPOCH + Duration::from_secs(seconds);
    File::options()
        .write(true)
        .open(path)
        .and_then(|file| file.set_modified(time))
}

pub(super) fn record_path(town: &Town) -> PathBuf {
    town.state.path().join("resident-keys.v1.restored")
}

pub(super) fn unfinished_record_path(town: &Town) -> PathBuf {
    town.state.path().join("resident-keys.v1.restored.new")
}

fn mark_path(place: &TempDir) -> PathBuf {
    place.path().join("resident-keys.v1.place")
}

#[test]
fn a_restore_writes_the_key_file_from_the_copy() -> TestResult {
    let town = Town::new()?;
    town.lose_the_file()?;
    let bytes = fs::read(copy_path(&town.place))?;
    let noted = [noted(town.file_id, town.number)];
    let mut given = town.given();
    given.noted = &noted;
    assert_eq!(town.check(&given), Ok(0));
    assert!(!key_path(&town.state).exists());
    let restored = town.restore(&given)??;
    assert!(restored.place_marked);
    assert!(
        restored.checking_key != town.checking_key,
        "the checking key is the same"
    );

    let holder = town.open(NEW_KEY)?;
    let facts = holder.facts();
    assert_eq!((facts.file_id, facts.number), (town.file_id, town.number));
    assert!(facts.just_restored && facts.backup && !facts.stands_in);
    assert_eq!(facts.confirmed_number, Some(town.number));
    assert!(facts
        .keys
        .iter()
        .all(|key| key.handed_out && !key.kept_out_of_copy));
    assert!(ids(&facts).contains(&town.kept));
    assert!(!ids(&facts).contains(&town.gone) && !ids(&facts).contains(&town.outside));
    let gateway = ResidentHolderV1::Gateway;
    let shared = open_resident_copy_v1(&bytes, gateway, town.checking_key, &recovery_key(7)?)?;
    let copied = sorted(shared.keys.iter().map(|entry| entry.key.id()).collect());
    assert_eq!(ids(&facts), copied);
    // The keys made ahead of time are among them.
    assert!(copied.len() > 1);
    assert_eq!(facts.log.len(), 1);
    assert!(facts.log[0].held);
    let host = &holder.content.host;
    let confirmed = host.confirmed_copy.ok_or("not confirmed")?;
    assert!(
        confirmed.digest == resident_copy_digest_v1(&bytes),
        "the digest differs"
    );
    assert_eq!(sorted(host.held_keys.clone()), ids(&facts));
    assert!(host.begun_copies.is_empty());
    assert_eq!(host.first_held.len(), 1);
    assert_eq!(host.first_held[0].time, days(3));
    assert!(
        holder.content.shared.check_code == Some(town.code),
        "the check code differs"
    );
    let status = holder.status();
    assert!(!status.check_code_entered);
    assert!(status.receipt == ResidentReceiptStateV1::AfterNextDeletion);
    assert!(
        status.checking_key == Some(restored.checking_key),
        "the checking key differs"
    );
    let backup = holder.content.host.backup.as_ref().ok_or("no backup")?;
    assert!(
        backup.recovery_public_key == recovery()?,
        "the public key differs"
    );
    drop(holder);
    assert_eq!(
        town.open(FILE_KEY).err(),
        Some(ResidentKeyErrorV1::Unreadable)
    );
    Ok(())
}

#[test]
fn a_restored_file_takes_the_old_copy_until_the_next_one() -> TestResult {
    let town = Town::new()?;
    town.lose_the_file()?;
    let restored = town.restore(&town.given())??;
    let mut holder = town.open(NEW_KEY)?;
    let looked = look(&mut holder, days(3))?;
    let confirmed = ResidentPlaceAnswerV1::Confirmed { writable: true };
    assert_eq!(looked.answer(), confirmed);

    // The database doesn't know the keys that were made ahead of time.
    let mut store = town.store();
    store.files = vec![noted(town.file_id, town.number)];
    let file = ResidentFileStateV1::Read(holder.facts());
    let refused = check_start(ResidentHolderV1::Gateway, &file, Some(confirmed), &store);
    let spares = holder.facts().keys.len() - 1;
    assert_eq!(
        refused.err(),
        Some(ResidentStartRefusalV1::UnknownHandedOutKeys(spares))
    );
    assert_eq!(holder.destroy_unknown(&store), Ok(spares));
    // The key of the room without a backup is lost, and the start goes on.
    let plan = host_starts(&mut holder, &store, Some(confirmed))?;
    assert_eq!(plan.store.lost, [town.outside]);
    let opened = holder.with_keys(&[town.kept], |keys| {
        keys.open(&town.sealed.bytes, 1, b"record")
    })??;
    assert_eq!(opened.plaintext.as_slice(), b"words");

    holder.make_keys()?;
    let looked = look(&mut holder, days(4))?;
    let job = holder.prepare_copy(&looked, days(4))?.ok_or("no job")?;
    holder.confirm(&job.run(), days(4))?;
    let bytes = fs::read(copy_path(&town.place))?;
    let gateway = ResidentHolderV1::Gateway;
    assert!(verify_resident_copy_v1(&bytes, gateway, restored.checking_key).is_ok());
    assert!(verify_resident_copy_v1(&bytes, gateway, town.checking_key).is_err());
    assert!(holder.take_ready(ROOM)?.is_some());
    Ok(())
}

#[test]
fn a_stray_copy_from_before_a_deletion_needs_the_operators_word() -> TestResult {
    let town = Town::new()?;
    town.lose_the_file()?;
    put(&copy_path(&town.place), &town.stray)?;
    let newest = [noted(town.file_id, town.number)];
    let another = [noted([9; 16], 1)];
    let both = [noted([9; 16], 1), noted(town.file_id, town.number)];
    let mut other_file = town.receipt;
    other_file.file_id = [9; 16];
    let mut other_holder = town.receipt;
    other_holder.holder = ResidentHolderV1::Inference;
    let differs = ResidentKeyErrorV1::ReceiptDiffers;
    let later = ResidentKeyErrorV1::StoreNotesLater;
    let refusals = [
        (Some(town.receipt), &[][..], differs),
        (Some(other_file), &[], differs),
        (Some(other_holder), &[], differs),
        (None, &newest, later),
        (None, &another, ResidentKeyErrorV1::StoreNotesAnotherFile),
        (None, &both, later),
    ];
    for (receipt, noted, refusal) in refusals {
        let mut given = town.given();
        given.receipt = receipt;
        given.noted = noted;
        assert_eq!(town.check(&given), Err(refusal));
        assert_eq!(town.restore(&given)?.err(), Some(refusal));
        assert!(!key_path(&town.state).exists(), "{refusal:?}");
    }
    let mut given = town.given();
    given.receipt = None;
    town.restore(&given)??;
    // What the receipt guards against: the destroyed key is back.
    assert!(ids(&town.open(NEW_KEY)?.facts()).contains(&town.gone));
    Ok(())
}

#[test]
fn a_receipt_of_this_file_outweighs_another_id_noted_last() -> TestResult {
    let town = Town::new()?;
    town.lose_the_file()?;
    let another = [noted([9; 16], 1)];
    let mut given = town.given();
    given.noted = &another;
    assert_eq!(town.check(&given), Ok(0));
    assert!(town.restore(&given)?.is_ok());
    Ok(())
}

#[test]
fn a_readable_file_that_isnt_older_is_not_written_over() -> TestResult {
    let town = Town::new()?;
    let refused = ResidentKeyErrorV1::KeyFileNotOlder;
    for newer in [false, true] {
        if newer {
            let mut holder = town.open(FILE_KEY)?;
            start(&mut holder)?;
            holder.destroy(erasure(2, Vec::new())?, now(), now())?;
        }
        let before = fs::read(key_path(&town.state))?;
        assert_eq!(town.check(&town.given()), Err(refused), "{newer}");
        assert_eq!(town.restore(&town.given())?.err(), Some(refused));
        assert!(
            fs::read(key_path(&town.state))? == before,
            "the key file differs"
        );
    }
    Ok(())
}

#[test]
fn an_older_file_is_replaced_and_says_what_is_lost_with_it() -> TestResult {
    let town = Town::new()?;
    let older = fs::read(key_path(&town.state))?;
    town.advance()?;
    put(&key_path(&town.state), &older)?;
    let mut given = town.given();
    given.receipt = None;
    // The room without a backup has its key only in that file.
    assert_eq!(town.check(&given), Ok(1));
    assert!(
        fs::read(key_path(&town.state))? == older,
        "the key file differs"
    );
    town.restore(&given)??;
    assert!(!ids(&town.open(NEW_KEY)?.facts()).contains(&town.outside));
    Ok(())
}

#[test]
fn a_readable_file_of_another_id_is_not_written_over() -> TestResult {
    let town = Town::new()?;
    let mut holder = town.open(FILE_KEY)?;
    let mut other = holder.content.clone();
    other.shared.file_id = [9; 16];
    holder.persist(other)?;
    drop(holder);
    let before = fs::read(key_path(&town.state))?;
    let refused = ResidentKeyErrorV1::KeyFileOfAnotherId;
    for receipt in [Some(town.receipt), None] {
        let mut given = town.given();
        given.receipt = receipt;
        assert_eq!(town.check(&given), Err(refused));
        assert_eq!(town.restore(&given)?.err(), Some(refused));
    }
    assert!(
        fs::read(key_path(&town.state))? == before,
        "the key file differs"
    );
    // Moved away by hand, it no longer refuses.
    town.lose_the_file()?;
    town.restore(&town.given())??;
    Ok(())
}

#[test]
fn a_whole_private_file_that_no_key_opens_is_replaced_after_saying_so() -> TestResult {
    for damaged in [false, true] {
        let town = Town::new()?;
        let mut given = town.given();
        if damaged {
            put(&key_path(&town.state), b"damaged")?;
        } else {
            given.present_file_key = None;
        }
        let check = ResidentKeyHolder::check_restore(&town.config(), &given)?;
        assert!(check.replaces_unreadable, "{damaged}");
        assert_eq!(check.kept_out_lost, 0);
        town.restore(&given)??;
        assert_eq!(town.open(NEW_KEY)?.facts().file_id, town.file_id);
    }
    let town = Town::new()?;
    town.lose_the_file()?;
    let check = ResidentKeyHolder::check_restore(&town.config(), &town.given())?;
    assert!(!check.replaces_unreadable);
    Ok(())
}

/// What may be a healthy file that only has to be put right.
#[derive(Clone, Copy, Debug)]
enum Amiss {
    Mode,
    SecondLink,
    Symlink,
    Directory,
    TooLarge,
}

impl Amiss {
    fn make(self, path: &Path, beside: &Path) -> std::io::Result<()> {
        match self {
            Self::Mode => fs::set_permissions(path, Permissions::from_mode(0o640)),
            Self::SecondLink => fs::hard_link(path, beside),
            Self::Symlink => fs::rename(path, beside).and_then(|()| symlink(beside, path)),
            Self::Directory => fs::remove_file(path).and_then(|()| fs::create_dir(path)),
            Self::TooLarge => File::options()
                .write(true)
                .open(path)
                .and_then(|file| file.set_len(MAX_RESIDENT_KEY_FILE_BYTES as u64 + 1)),
        }
    }

    const fn refusal(self) -> ResidentKeyErrorV1 {
        match self {
            Self::TooLarge => ResidentKeyErrorV1::KeyFileTooLarge,
            _ => ResidentKeyErrorV1::KeyFileNotPrivate,
        }
    }
}

#[test]
fn a_file_that_isnt_a_whole_private_one_stops_every_new_file() -> TestResult {
    for amiss in [
        Amiss::Mode,
        Amiss::SecondLink,
        Amiss::Symlink,
        Amiss::Directory,
        Amiss::TooLarge,
    ] {
        let town = Town::new()?;
        let path = key_path(&town.state);
        amiss.make(&path, &town.state.path().join("beside"))?;
        let before = fs::symlink_metadata(&path)?;
        let content = || {
            fs::read(&path)
                .ok()
                .map(|bytes| resident_copy_digest_v1(&bytes))
        };
        let held = content();
        let refused = Some(amiss.refusal());
        // With the file key that opens it and without one.
        for present_file_key in [Some(&FILE_KEY), None] {
            let mut given = town.given();
            given.present_file_key = present_file_key;
            assert_eq!(town.check(&given).err(), refused, "{amiss:?}");
            assert_eq!(town.restore(&given)?.err(), refused);
            let new_file = ResidentNewFileV1 {
                new_file_key: &NEW_KEY,
                present_file_key,
                recovery: None,
            };
            let checked =
                ResidentKeyHolder::check_start_again_without_old_file(&town.config(), &new_file);
            assert_eq!(checked.err(), refused, "{amiss:?}");
            let store = town.store();
            let again = ResidentKeyHolder::start_again_without_old_file(
                town.config(),
                &new_file,
                false,
                &store,
                now(),
            );
            assert_eq!(again.err(), refused, "{amiss:?}");
        }
        assert_eq!(town.finish().err(), refused, "{amiss:?}");
        let after = fs::symlink_metadata(&path)?;
        assert_eq!(after.len(), before.len(), "{amiss:?}");
        assert_eq!(after.file_type(), before.file_type());
        assert!(content() == held, "{amiss:?}");
    }
    Ok(())
}

#[test]
fn a_file_that_the_disk_doesnt_give_is_not_replaced() {
    let holder = ResidentHolderV1::Gateway;
    let judged = judge(Found::Unreadable, true, holder, &NEW_KEY, Some(&FILE_KEY));
    assert!(matches!(judged, Err(ResidentKeyErrorV1::KeyFileNotRead)));
}

#[test]
fn a_finished_restore_is_reported_and_never_written_over() -> TestResult {
    let town = Town::new()?;
    town.lose_the_file()?;
    assert!(town.finish()?.is_none());
    let restored = town.restore(&town.given())??;
    date(&key_path(&town.state), FILE_TIME)?;
    let finished = town.finish()?.ok_or("not finished")?;
    assert_eq!(
        (finished.file_id, finished.number),
        (town.file_id, town.number)
    );
    assert_eq!(finished.time, Some(days(3)));
    assert!(
        finished.checking_key == Some(restored.checking_key),
        "the checking key differs"
    );
    assert_eq!(finished.restore, Some(AS_NAMED));
    assert!(town.open(NEW_KEY)?.facts().just_restored);

    // Running it again reports the same time.
    let again = town.finish()?.ok_or("not finished")?;
    assert_eq!(again.time, finished.time);

    // Another copy stands there now. The mark that is there is reported.
    put(&copy_path(&town.place), &town.stray)?;
    let marked = ResidentFinishedRestoreV1 {
        named_copy: Some(false),
        place_marked: true,
    };
    let finished = town.finish()?.ok_or("not finished")?;
    assert_eq!(finished.restore, Some(marked));
    fs::remove_file(mark_path(&town.place))?;
    let finished = town.finish()?.ok_or("not finished")?;
    let another = ResidentFinishedRestoreV1 {
        named_copy: Some(false),
        place_marked: false,
    };
    assert_eq!(finished.restore, Some(another));
    // A place with another copy is set up with its own check code.
    assert!(!mark_path(&town.place).exists());

    // No copy can be read.
    fs::remove_file(copy_path(&town.place))?;
    let none = ResidentFinishedRestoreV1 {
        named_copy: None,
        place_marked: false,
    };
    let finished = town.finish()?.ok_or("not finished")?;
    assert_eq!(finished.restore, Some(none));
    let unnamed = ResidentKeyHolder::finish_earlier_run(config(&town.state), &NEW_KEY)?;
    assert_eq!(unnamed.and_then(|finished| finished.restore), Some(none));
    put(&mark_path(&town.place), MARK)?;
    let marked = ResidentFinishedRestoreV1 {
        named_copy: None,
        place_marked: true,
    };
    let finished = town.finish()?.ok_or("not finished")?;
    assert_eq!(finished.restore, Some(marked));

    // Nothing asks for the copy before this refusal.
    let refused = ResidentKeyErrorV1::KeyFileUnderNewKey;
    assert_eq!(town.check(&town.given()), Err(refused));
    assert_eq!(town.restore(&town.given())?.err(), Some(refused));
    let new_file = ResidentNewFileV1 {
        new_file_key: &NEW_KEY,
        present_file_key: None,
        recovery: None,
    };
    let again = ResidentKeyHolder::start_again_without_old_file(
        town.config(),
        &new_file,
        false,
        &town.store(),
        now(),
    );
    assert_eq!(again.err(), Some(refused));
    Ok(())
}

#[test]
fn a_file_of_another_command_is_finished_and_isnt_a_restore() -> TestResult {
    let town = Town::new()?;
    town.lose_the_file()?;
    let new_key = Zeroizing::new(NEW_KEY);
    drop(ResidentKeyHolder::create(town.config(), new_key, None)?);
    date(&key_path(&town.state), 2_000)?;
    let finished = town.finish()?.ok_or("not finished")?;
    assert_eq!(finished.number, 1);
    assert_eq!(finished.time, Some(WallTime::from_micros(2_000_000_000)));
    assert_ne!(finished.file_id, town.file_id);
    assert!(finished.checking_key.is_none() && finished.restore.is_none());
    let refused = ResidentKeyErrorV1::KeyFileUnderNewKey;
    assert_eq!(town.restore(&town.given())?.err(), Some(refused));
    // A file under another key is none of this run's.
    let other = ResidentKeyHolder::finish_earlier_run(town.config(), &LATER_KEY)?;
    assert!(other.is_none());
    Ok(())
}

#[test]
fn finishing_reports_what_it_cant_write() -> TestResult {
    let town = Town::new()?;
    town.lose_the_file()?;
    town.restore(&town.given())??;
    let hooks = [
        fail_at(Step::Written, 1),
        files::no_hook(),
        files::no_hook(),
    ];
    let finished = ResidentKeyHolder::finish_with(town.config(), &NEW_KEY, hooks);
    assert_eq!(finished.err(), Some(ResidentKeyErrorV1::NotWritten));
    let holder = town.open(NEW_KEY)?;
    assert_eq!(town.finish().err(), Some(ResidentKeyErrorV1::Busy));
    drop(holder);
    Ok(())
}

#[test]
fn only_a_private_copy_at_the_named_place_is_read() -> TestResult {
    let town = Town::new()?;
    town.lose_the_file()?;
    let given = town.given();
    let check = |config| ResidentKeyHolder::check_restore(&config, &given).map(drop);
    let refused = Err(ResidentKeyErrorV1::PlaceRefused);
    assert_eq!(check(config(&town.state)), refused);
    let nowhere = town.place.path().join("nowhere");
    assert_eq!(check(placed(&town.state, &nowhere)), refused);
    fs::set_permissions(town.place.path(), Permissions::from_mode(0o750))?;
    assert_eq!(check(town.config()), refused);
    fs::set_permissions(town.place.path(), Permissions::from_mode(0o700))?;

    let none = Err(ResidentKeyErrorV1::NoCopy);
    let path = copy_path(&town.place);
    fs::set_permissions(&path, Permissions::from_mode(0o644))?;
    assert_eq!(check(town.config()), none);
    fs::remove_file(&path)?;
    assert_eq!(check(town.config()), none);
    fs::create_dir(&path)?;
    assert_eq!(check(town.config()), none);
    assert_eq!(
        town.restore(&given)?.err(),
        Some(ResidentKeyErrorV1::NoCopy)
    );
    assert!(!key_path(&town.state).exists());
    Ok(())
}

#[test]
fn only_the_holders_own_copy_opens_with_both_keys() -> TestResult {
    let town = Town::new()?;
    town.lose_the_file()?;
    let not_opened = ResidentKeyErrorV1::CopyNotOpened;
    let mut wrong_signer = town.given();
    wrong_signer.checking_key = ResidentSigningSeedV1::from_bytes([5; 32]).checking_key();
    let signature = not_opened(ResidentErrorV1::InvalidSignature);
    assert_eq!(town.check(&wrong_signer), Err(signature));
    // Only the recovery key can tell that it is the wrong one.
    assert_eq!(town.check(&town.given()), Ok(0));
    let another = not_opened(ResidentErrorV1::ContextMismatch);
    let wrong_key = town.restore_with_key(9, &town.given())?;
    assert_eq!(wrong_key.err(), Some(another));

    let bytes = fs::read(copy_path(&town.place))?;
    put(&town.place.path().join("provenance-keys.v1.copy"), &bytes)?;
    let mut inference = town.config();
    inference.holder = ResidentHolderV1::Inference;
    let checked = ResidentKeyHolder::check_restore(&inference, &town.given()).map(drop);
    assert_eq!(checked, Err(another));
    assert!(!key_path(&town.state).exists());
    Ok(())
}

#[test]
fn only_the_current_recovery_key_restores_after_a_change() -> TestResult {
    let town = Town::new()?;
    let mut holder = town.open(FILE_KEY)?;
    start(&mut holder)?;
    holder.change_recovery_key(recovery_key(9)?.public_key(), &[])?;
    copy(&mut holder, days(1))?.ok_or("not confirmed")?;
    drop(holder);
    town.lose_the_file()?;
    let mut given = town.given();
    given.receipt = None;
    let another = ResidentKeyErrorV1::CopyNotOpened(ResidentErrorV1::ContextMismatch);
    assert_eq!(town.restore(&given)?.err(), Some(another));
    town.restore_with_key(9, &given)??;
    Ok(())
}

#[test]
fn a_missing_mark_is_written_only_where_a_place_may_be() -> TestResult {
    let town = Town::new()?;
    town.lose_the_file()?;
    fs::remove_file(mark_path(&town.place))?;
    assert!(town.restore(&town.given())??.place_marked);
    assert_eq!(fs::read(mark_path(&town.place))?, MARK);

    // A directory on the file system of the key file is no second place.
    let beside = state()?;
    let bytes = fs::read(copy_path(&town.place))?;
    put(&copy_path(&beside), &bytes)?;
    town.lose_the_file()?;
    let restored = ResidentKeyHolder::restore(
        placed(&town.state, beside.path()),
        &recovery_key(7)?,
        &town.given(),
        ResidentRestoreCheckV1::default(),
        now(),
    )?;
    assert!(!restored.place_marked);
    assert!(!mark_path(&beside).exists());
    Ok(())
}

#[test]
fn a_restore_reports_what_it_cant_do() -> TestResult {
    let town = Town::new()?;
    town.lose_the_file()?;
    let given = town.given();
    let key = recovery_key(7)?;
    let restore = |fill: Fill, hook: Hook| {
        ResidentKeyHolder::restore_with(
            town.config(),
            &key,
            &given,
            ResidentRestoreCheckV1::default(),
            now(),
            fill,
            [hook, files::no_hook(), files::no_hook()],
        )
        .err()
    };
    assert_eq!(
        restore(|_| Err(getrandom::Error::UNSUPPORTED), files::no_hook()),
        Some(ResidentKeyErrorV1::Entropy)
    );
    assert_eq!(
        restore(getrandom::fill, fail_at(Step::Written, 1)),
        Some(ResidentKeyErrorV1::NotWritten)
    );
    assert!(!key_path(&town.state).exists());
    let held = ResidentKeyHolder::create(config(&town.state), file_key(), None)?;
    assert_eq!(town.check(&given), Err(ResidentKeyErrorV1::Busy));
    assert_eq!(town.restore(&given)?.err(), Some(ResidentKeyErrorV1::Busy));
    drop(held);
    Ok(())
}

/// The steps of writing one file.
const WRITE_STEPS: [Step; 5] = [
    Step::Created,
    Step::Written,
    Step::Synced,
    Step::Renamed,
    Step::DirectorySynced,
];

/// Hooks that stop the write of the key file, of the record or of the mark,
/// by its place in this order, after one step.
fn stopping(write: usize, step: Step) -> [Hook; 3] {
    let mut hooks = [files::no_hook(), files::no_hook(), files::no_hook()];
    hooks[write] = crash_at(step);
    hooks
}

/// Every step of writing the key file, the record and the mark.
fn every_stop() -> impl Iterator<Item = (usize, Step)> {
    let of = |write, steps: &[Step]| {
        let steps = steps.to_vec();
        steps.into_iter().map(move |step| (write, step))
    };
    of(0, &STEPS)
        .chain(of(1, &WRITE_STEPS))
        .chain(of(2, &WRITE_STEPS))
}

#[test]
fn a_restore_can_be_run_again_after_a_crash_at_any_step() -> TestResult {
    for (write, step) in every_stop() {
        let town = Town::new()?;
        town.lose_the_file()?;
        fs::remove_file(mark_path(&town.place))?;
        let given = town.given();
        let key = recovery_key(7)?;
        let crashed = catch_unwind(AssertUnwindSafe(|| {
            ResidentKeyHolder::restore_with(
                town.config(),
                &key,
                &given,
                ResidentRestoreCheckV1::default(),
                now(),
                getrandom::fill,
                stopping(write, step),
            )
            .map(drop)
        }));
        assert!(crashed.is_err(), "{write} {step:?}");

        // The run again finishes a written file, or else restores.
        let renamed = matches!(step, Step::Renamed | Step::DirectorySynced);
        let written = write == 2 || renamed;
        let finished = town.finish()?;
        assert_eq!(finished.is_some(), written, "{write} {step:?}");
        let ran = if let Some(finished) = finished {
            assert_eq!(finished.restore, Some(AS_NAMED));
            assert_eq!(finished.time, Some(now()), "{write} {step:?}");
            now()
        } else {
            assert!(town.restore(&given)??.place_marked);
            days(3)
        };
        assert_eq!(fs::read(mark_path(&town.place))?, MARK);
        let mut holder = town.open(NEW_KEY)?;
        let store = town.store();
        holder.destroy_unknown(&store)?;
        host_starts(&mut holder, &store, None)?;
        assert!(holder.with_keys(&[town.kept], |_| ()).is_ok());
        assert!(holder.with_keys(&[town.gone], |_| ()).is_err());
        assert_eq!(holder.facts().log.len(), 1);
        let note = ResidentRestoreNoteV1::Restored {
            time: ran,
            number: town.number,
            without_receipt: false,
            change_recovery_key: true,
        };
        assert_eq!(holder.status().restore, Some(note), "{write} {step:?}");
        assert!(finished_writing(&town), "{write} {step:?}");
        drop(holder);

        // With the new credential in place, the file is there.
        let mut after = given;
        after.new_file_key = &LATER_KEY;
        after.present_file_key = Some(&NEW_KEY);
        assert_eq!(town.check(&after), Err(ResidentKeyErrorV1::KeyFileNotOlder));
    }
    Ok(())
}

/// Whether no unfinished file is left, beside the key file or at the place.
fn finished_writing(town: &Town) -> bool {
    let mark = town.place.path().join("resident-keys.v1.place.new");
    finished(&town.state) && !mark.exists() && !unfinished_record_path(town).exists()
}

#[test]
fn a_refused_receipt_or_store_note_leaves_an_older_file_and_the_mark() -> TestResult {
    let town = Town::new()?;
    let older = fs::read(key_path(&town.state))?;
    town.advance()?;
    put(&key_path(&town.state), &older)?;
    let mark = fs::read(mark_path(&town.place))?;
    let gateway = ResidentHolderV1::Gateway;
    let bytes = fs::read(copy_path(&town.place))?;
    let current = verify_resident_copy_v1(&bytes, gateway, town.checking_key)?.number;
    // The receipt of the copy that is there, and others with its number.
    let mut latest = town.receipt;
    latest.number = current;
    let mut other_file = latest;
    other_file.file_id = [9; 16];
    let mut other_holder = latest;
    other_holder.holder = ResidentHolderV1::Inference;
    let mut above = latest;
    above.number = current + 1;
    let later = [noted(town.file_id, current + 1)];
    let another = [noted([9; 16], 1)];
    let differs = ResidentKeyErrorV1::ReceiptDiffers;
    let refusals = [
        (Some(other_file), &[][..], differs),
        (Some(other_holder), &[], differs),
        (Some(above), &[], differs),
        (None, &later, ResidentKeyErrorV1::StoreNotesLater),
        (None, &another, ResidentKeyErrorV1::StoreNotesAnotherFile),
    ];
    for (receipt, noted, refusal) in refusals {
        let mut given = town.given();
        given.receipt = receipt;
        given.noted = noted;
        assert_eq!(town.check(&given), Err(refusal));
        assert_eq!(town.restore(&given)?.err(), Some(refusal));
        assert!(fs::read(key_path(&town.state))? == older, "{refusal:?}");
        assert_eq!(fs::read(mark_path(&town.place))?, mark, "{refusal:?}");
    }
    let mut given = town.given();
    given.receipt = Some(latest);
    assert_eq!(town.check(&given), Ok(1));
    Ok(())
}

#[test]
fn nothing_is_written_if_the_loss_isnt_the_one_agreed_to() -> TestResult {
    let town = Town::new()?;
    let older = fs::read(key_path(&town.state))?;
    town.advance()?;
    put(&key_path(&town.state), &older)?;
    let key = recovery_key(7)?;
    // One key would be lost, and the file can be read.
    for agreed in [
        ResidentRestoreCheckV1::default(),
        ResidentRestoreCheckV1 {
            kept_out_lost: 1,
            replaces_unreadable: true,
        },
    ] {
        let restored =
            ResidentKeyHolder::restore(town.config(), &key, &town.given(), agreed, now());
        assert_eq!(restored.err(), Some(ResidentKeyErrorV1::LossNotAgreed));
        assert!(
            fs::read(key_path(&town.state))? == older,
            "the key file differs"
        );
    }
    Ok(())
}

#[test]
fn finishing_can_be_run_again_after_a_crash_at_any_step() -> TestResult {
    for (write, step) in every_stop() {
        // Finishing only renames the record.
        let writes = !matches!(step, Step::Renamed | Step::DirectorySynced);
        if write == 1 && writes {
            continue;
        }
        let town = Town::new()?;
        town.lose_the_file()?;
        let key = recovery_key(7)?;
        let crashed = catch_unwind(AssertUnwindSafe(|| {
            ResidentKeyHolder::restore_with(
                town.config(),
                &key,
                &town.given(),
                ResidentRestoreCheckV1::default(),
                now(),
                getrandom::fill,
                stopping(0, Step::DirectorySynced),
            )
            .map(drop)
        }));
        assert!(crashed.is_err());
        date(&key_path(&town.state), FILE_TIME)?;
        // Without its mark the place is written to by finishing.
        fs::remove_file(mark_path(&town.place))?;
        let crashed = catch_unwind(AssertUnwindSafe(|| {
            let hooks = stopping(write, step);
            ResidentKeyHolder::finish_with(town.config(), &NEW_KEY, hooks).map(drop)
        }));
        assert!(crashed.is_err(), "{write} {step:?}");
        let finished = town.finish()?.ok_or("not finished")?;
        assert_eq!(finished.restore, Some(AS_NAMED), "{write} {step:?}");
        assert_eq!(finished.time, Some(now()), "{write} {step:?}");
        // Finishing keeps the file's time, however often it runs.
        let written = fs::metadata(key_path(&town.state))?.modified()?;
        let first = UNIX_EPOCH + Duration::from_secs(FILE_TIME);
        assert_eq!(written, first, "{write} {step:?}");
        assert_eq!(fs::read(mark_path(&town.place))?, MARK);
        assert!(record_path(&town).exists());
        assert!(finished_writing(&town), "{write} {step:?}");
    }
    Ok(())
}
