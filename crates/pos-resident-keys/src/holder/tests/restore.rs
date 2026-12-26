//! Restoring from the copy: what is written, what refuses it, and crashes.

use pos_crypto::resident::copy::{resident_copy_digest_v1, verify_resident_copy_v1};
use pos_crypto::resident::text::ResidentReceiptTextV1;

use super::copy::{copy, copy_path, look, place, placed, put, with_place};
use super::*;
use crate::{ResidentRestoreV1, ResidentRestoredV1};

const NEW_KEY: [u8; 32] = [0xd2; 32];
const LATER_KEY: [u8; 32] = [0xd3; 32];
const MARK: &[u8] = b"PiglorOS.ResidentCopyPlace.v1";

/// A town with a confirmed copy that holds one erasure, and what the operator
/// keeps of it.
struct Town {
    state: TempDir,
    place: TempDir,
    /// A handed-out key, and a record sealed under it.
    kept: [u8; 16],
    sealed: SealedResidentRecordV1,
    /// A key that the erasure destroyed.
    gone: [u8; 16],
    /// The key of a room without a backup.
    outside: [u8; 16],
    file_id: [u8; 16],
    number: u64,
    code: [u8; 5],
    checking_key: ResidentCheckingKeyV1,
    receipt: ResidentReceiptTextV1,
    /// A copy from before the erasure.
    stray: Vec<u8>,
}

impl Town {
    fn new() -> std::result::Result<Self, Box<dyn std::error::Error>> {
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
        holder.enter_check_code(code)?;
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

    fn config(&self) -> ResidentKeyConfigV1 {
        placed(&self.state, self.place.path())
    }

    /// What the operator brings: the latest receipt and no store notes.
    const fn given(&self) -> ResidentRestoreV1<'_> {
        ResidentRestoreV1 {
            checking_key: self.checking_key,
            receipt: Some(self.receipt),
            noted: &[],
            present_file_key: Some(&FILE_KEY),
        }
    }

    /// The check before a restore, as the keys that would be lost.
    fn check(&self, given: &ResidentRestoreV1<'_>) -> Result<usize> {
        ResidentKeyHolder::check_restore(&self.config(), given).map(|check| check.kept_out_lost)
    }

    fn restore_under(
        &self,
        file_key: [u8; 32],
        fill: u8,
        given: &ResidentRestoreV1<'_>,
    ) -> std::result::Result<Result<ResidentRestoredV1>, ResidentErrorV1> {
        let file_key = Zeroizing::new(file_key);
        recovery_key(fill).map(|recovery| {
            ResidentKeyHolder::restore(self.config(), file_key, &recovery, given, days(3))
        })
    }

    /// Restores under the new file key with the right recovery key.
    fn restore(
        &self,
        given: &ResidentRestoreV1<'_>,
    ) -> std::result::Result<Result<ResidentRestoredV1>, ResidentErrorV1> {
        self.restore_under(NEW_KEY, 7, given)
    }

    /// The disk with the key file failed.
    fn lose_the_file(&self) -> std::io::Result<()> {
        fs::remove_file(key_path(&self.state))
    }

    /// The store with the rows of the town's assigned keys.
    fn store(&self) -> ResidentStartFactsV1 {
        let mut outside = active(self.outside);
        outside.kept_out_of_copy = true;
        let gone = row(self.gone, speech(), ResidentKeyStateV1::Destroyed);
        store_with(vec![active(self.kept), gone, outside])
    }

    fn open(&self, key: [u8; 32]) -> Result<ResidentKeyHolder> {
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
    assert_ne!(restored.checking_key, town.checking_key);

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
    assert_eq!(facts.log.len(), 1);
    assert!(facts.log[0].held);
    let host = &holder.content.host;
    let confirmed = host.confirmed_copy.ok_or("not confirmed")?;
    assert_eq!(confirmed.digest, resident_copy_digest_v1(&bytes));
    assert_eq!(sorted(host.held_keys.clone()), ids(&facts));
    assert!(host.begun_copies.is_empty());
    assert_eq!(host.first_held.len(), 1);
    assert_eq!(host.first_held[0].time, days(3));
    assert_eq!(holder.content.shared.check_code, Some(town.code));
    let status = holder.status();
    assert!(!status.check_code_entered);
    assert!(status.receipt == ResidentReceiptStateV1::AfterNextDeletion);
    assert_eq!(status.checking_key, Some(restored.checking_key));
    let backup = holder.content.host.backup.as_ref().ok_or("no backup")?;
    assert_eq!(backup.recovery_public_key, recovery()?);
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
        assert_eq!(fs::read(key_path(&town.state))?, before);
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
    assert_eq!(fs::read(key_path(&town.state))?, older);
    town.restore(&given)??;
    assert!(!ids(&town.open(NEW_KEY)?.facts()).contains(&town.outside));
    Ok(())
}

/// What stands where the key file goes.
#[derive(Clone, Copy, Debug)]
enum There {
    AnotherFile,
    Damaged,
    /// The operator has no file key that would read it.
    NoKey,
}

#[test]
fn a_damaged_file_or_another_one_doesnt_refuse() -> TestResult {
    for there in [There::AnotherFile, There::Damaged, There::NoKey] {
        let town = Town::new()?;
        let mut given = town.given();
        match there {
            There::AnotherFile => {
                let mut holder = town.open(FILE_KEY)?;
                let mut other = holder.content.clone();
                other.shared.file_id = [9; 16];
                holder.persist(other)?;
            }
            There::Damaged => put(&key_path(&town.state), b"damaged")?,
            There::NoKey => given.present_file_key = None,
        }
        assert!(town.restore(&given)?.is_ok(), "{there:?}");
        assert_eq!(town.open(NEW_KEY)?.facts().file_id, town.file_id);
    }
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
    let wrong_key = town.restore_under(NEW_KEY, 9, &town.given())?;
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
    holder.change_recovery_key(recovery_key(9)?.public_key())?;
    copy(&mut holder, days(1))?.ok_or("not confirmed")?;
    drop(holder);
    town.lose_the_file()?;
    let mut given = town.given();
    given.receipt = None;
    let another = ResidentKeyErrorV1::CopyNotOpened(ResidentErrorV1::ContextMismatch);
    assert_eq!(town.restore(&given)?.err(), Some(another));
    town.restore_under(NEW_KEY, 9, &given)??;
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
        Zeroizing::new(NEW_KEY),
        &recovery_key(7)?,
        &town.given(),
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
            Zeroizing::new(NEW_KEY),
            &key,
            &given,
            now(),
            fill,
            [hook, files::no_hook()],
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

#[test]
fn a_restore_can_be_run_again_after_a_crash_at_any_step() -> TestResult {
    // The steps of writing the key file, then those of writing the mark.
    let mark_steps = [
        Step::Created,
        Step::Written,
        Step::Synced,
        Step::Renamed,
        Step::DirectorySynced,
    ];
    let steps = STEPS
        .map(|step| (step, false))
        .into_iter()
        .chain(mark_steps.map(|step| (step, true)));
    for (step, at_mark) in steps {
        let town = Town::new()?;
        town.lose_the_file()?;
        fs::remove_file(mark_path(&town.place))?;
        let given = town.given();
        let key = recovery_key(7)?;
        let hooks = if at_mark {
            [files::no_hook(), crash_at(step)]
        } else {
            [crash_at(step), files::no_hook()]
        };
        let crashed = catch_unwind(AssertUnwindSafe(|| {
            ResidentKeyHolder::restore_with(
                town.config(),
                Zeroizing::new(NEW_KEY),
                &key,
                &given,
                now(),
                getrandom::fill,
                hooks,
            )
            .map(drop)
        }));
        assert!(crashed.is_err(), "{step:?} {at_mark}");

        // The new credential isn't in place yet, so it is run again.
        let restored = town.restore_under(LATER_KEY, 7, &given)??;
        assert!(restored.place_marked, "{step:?} {at_mark}");
        let mut holder = town.open(LATER_KEY)?;
        let store = town.store();
        holder.destroy_unknown(&store)?;
        host_starts(&mut holder, &store, None)?;
        assert!(holder.with_keys(&[town.kept], |_| ()).is_ok());
        assert!(holder.with_keys(&[town.gone], |_| ()).is_err());
        assert_eq!(holder.facts().log.len(), 1);
        assert!(finished(&town.state), "{step:?} {at_mark}");
        assert!(!town
            .place
            .path()
            .join("resident-keys.v1.place.new")
            .exists());
        drop(holder);

        // With the new credential in place, the file is there.
        let mut after = given;
        after.present_file_key = Some(&LATER_KEY);
        assert_eq!(town.check(&after), Err(ResidentKeyErrorV1::KeyFileNotOlder));
    }
    Ok(())
}
