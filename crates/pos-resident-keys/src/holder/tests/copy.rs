//! The copy: looking, writing, confirming, what may be replaced and when to
//! try again.

use std::path::Path;

use pos_crypto::resident::copy::{seal_resident_copy_v1, verify_resident_copy_v1};
use pos_crypto::resident::keys::ResidentSigningSeedV1;
use pos_crypto::resident::text::ResidentReceiptTextV1;

use super::*;
use crate::ResidentPlaceAnswerV1;

const MINUTE_MICROS: u64 = 60_000_000;

fn a_minute_on() -> WallTime {
    WallTime::from_micros(NOW + MINUTE_MICROS)
}

const fn latest(receipt: ResidentReceiptStateV1) -> Option<ResidentReceiptTextV1> {
    match receipt {
        ResidentReceiptStateV1::Latest(text) => Some(text),
        _ => None,
    }
}

/// A second place on another file system than the state directory and root.
pub(super) fn place() -> std::io::Result<TempDir> {
    let directory = tempfile::tempdir_in("/dev/shm")?;
    fs::set_permissions(directory.path(), Permissions::from_mode(0o700))?;
    Ok(directory)
}

pub(super) fn placed(state: &TempDir, place: &Path) -> ResidentKeyConfigV1 {
    ResidentKeyConfigV1 {
        second_place: Some(place.to_path_buf()),
        ..config(state)
    }
}

pub(super) fn set_up(holder: &mut ResidentKeyHolder) -> Result<()> {
    let done = holder.begin_add_place(now(), &[])?.run();
    holder.add_second_place(&done, &[])
}

pub(super) fn look(holder: &mut ResidentKeyHolder, time: WallTime) -> Result<ResidentLookV1> {
    holder.begin_look(time).map(ResidentLookJobV1::run)
}

/// Looks, and writes and confirms a copy if one is due.
pub(super) fn copy(
    holder: &mut ResidentKeyHolder,
    time: WallTime,
) -> Result<Option<ResidentFileNoteV1>> {
    let looked = look(holder, time)?;
    let job = holder.prepare_copy(&looked, time)?;
    job.map(|job| holder.confirm(&job.run(), time)).transpose()
}

/// A look, and a copy job that fails at a step.
fn try_and_fail(holder: &mut ResidentKeyHolder, step: Step) -> Result<()> {
    let looked = look(holder, now())?;
    let mut job = holder
        .prepare_copy(&looked, now())?
        .ok_or(ResidentKeyErrorV1::UnknownKey)?;
    job.hook = fail_at(step, 1);
    let written = job.run();
    holder.confirm(&written, now()).map(|_| ())
}

/// A holder with a backup and a second place that has been set up.
pub(super) fn with_place(
    state: &TempDir,
    place: &TempDir,
) -> std::result::Result<ResidentKeyHolder, Box<dyn std::error::Error>> {
    let mut holder =
        ResidentKeyHolder::create(placed(state, place.path()), file_key(), Some(recovery()?))?;
    start(&mut holder)?;
    set_up(&mut holder)?;
    Ok(holder)
}

pub(super) fn again(state: &TempDir, place: &TempDir) -> Result<ResidentKeyHolder> {
    let mut holder = ResidentKeyHolder::open(placed(state, place.path()), file_key())?;
    start(&mut holder)?;
    Ok(holder)
}

pub(super) fn copy_path(place: &TempDir) -> PathBuf {
    place.path().join("resident-keys.v1.copy")
}

fn unfinished_path(place: &TempDir) -> PathBuf {
    place.path().join("resident-keys.v1.copy.new")
}

/// Puts a private file under a name, as another host would.
pub(super) fn put(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::write(path, bytes)?;
    fs::set_permissions(path, Permissions::from_mode(0o600))
}

/// Does something to the second place when a job reaches a step.
fn at(wanted: Step, mut act: impl FnMut() -> std::io::Result<()> + Send + 'static) -> Hook {
    Box::new(move |step| {
        if step == wanted {
            act()?;
        }
        Ok(())
    })
}

#[test]
fn a_copy_is_written_confirmed_and_makes_keys_ready() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    holder.make_keys()?;
    let looked = look(&mut holder, now())?;
    assert_eq!(
        looked.answer(),
        ResidentPlaceAnswerV1::Empty { writable: true }
    );
    let job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
    assert_eq!(holder.take_ready(ROOM)?, None);
    let written = job.run();
    assert_eq!(written.outcome(), ResidentCopyOutcomeV1::InPlace);
    assert!(!unfinished_path(&place).exists());
    let note = holder.confirm(&written, now())?;
    let status = holder.status();
    let number = status.file_number;
    assert_eq!(
        format!("{status:?}"),
        format!(
            "ResidentStatusV1 {{ file_number: {number}, confirmed_number: Some({number}), \
             deletions_not_final: 0, last_answer: Some(Empty {{ writable: true }}), \
             not_ours_hold: Off, .. }}"
        )
    );
    assert_eq!(note.file.number, NonZeroU64::new(status.file_number));
    assert_eq!(status.confirmed_number, Some(status.file_number));
    assert_eq!(status.ready, [(ROOM, 32), (MEMORY, 32)]);
    assert_eq!(status.deletions_not_final, 0);
    assert!(!status.file_is_large);
    assert!(status.second_place_named && !status.check_code_entered);
    assert_eq!(status.job_out_since, None);
    assert_eq!(status.next_copy_try, Some(days(1)));
    let receipt = latest(status.receipt).ok_or("no receipt")?;
    assert_eq!((receipt.number, receipt.time), (status.file_number, now()));
    let bytes = fs::read(copy_path(&place))?;
    let checking_key = status.checking_key.ok_or("no checking key")?;
    let header = verify_resident_copy_v1(&bytes, ResidentHolderV1::Gateway, checking_key)?;
    assert_eq!(header.number, status.file_number);
    assert_eq!(
        fs::metadata(copy_path(&place))?.permissions().mode() & 0o777,
        0o600
    );
    assert!(holder.take_ready(ROOM)?.is_some());

    // The confirmed copy of this number needs no other one.
    let looked = look(&mut holder, days(1))?;
    assert_eq!(
        looked.answer(),
        ResidentPlaceAnswerV1::Confirmed { writable: true }
    );
    assert!(holder.prepare_copy(&looked, days(1))?.is_none());
    assert_eq!(holder.status().next_copy_try, Some(days(2)));
    Ok(())
}

#[test]
fn a_step_of_the_write_that_fails_makes_no_key_ready() -> TestResult {
    let steps = [
        (Step::Created, ResidentCopyOutcomeV1::NotInPlace),
        (Step::Written, ResidentCopyOutcomeV1::NotInPlace),
        (Step::Synced, ResidentCopyOutcomeV1::NotInPlace),
        (Step::Rechecked, ResidentCopyOutcomeV1::NotInPlace),
        (Step::Renamed, ResidentCopyOutcomeV1::Unknown),
        (Step::DirectorySynced, ResidentCopyOutcomeV1::Unknown),
    ];
    for (step, outcome) in steps {
        let state = state()?;
        let place = place()?;
        let mut holder = with_place(&state, &place)?;
        holder.make_keys()?;
        let looked = look(&mut holder, now())?;
        let mut job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
        job.hook = fail_at(step, 1);
        let written = job.run();
        assert_eq!(written.outcome(), outcome, "{step:?}");
        assert_eq!(
            holder.confirm(&written, now()).err(),
            Some(ResidentKeyErrorV1::NotInPlace)
        );
        assert_eq!(holder.take_ready(ROOM)?, None, "{step:?}");
        // A later try, with a sync that succeeds, confirms.
        assert!(copy(&mut holder, days(1))?.is_some(), "{step:?}");
        assert!(holder.take_ready(ROOM)?.is_some());
        assert_eq!(holder.content.host.begun_copies.len(), 0);
    }
    Ok(())
}

#[test]
fn a_read_back_that_differs_stops_before_the_rename() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let looked = look(&mut holder, now())?;
    let mut job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
    let unfinished = unfinished_path(&place);
    job.hook = at(Step::Written, move || fs::write(&unfinished, b"short"));
    assert_eq!(job.run().outcome(), ResidentCopyOutcomeV1::NotInPlace);
    assert!(!copy_path(&place).exists());
    Ok(())
}

#[test]
fn a_copy_replaced_by_another_host_is_never_confirmed() -> TestResult {
    for (step, renamed) in [
        (Step::Synced, false),
        (Step::Rechecked, true),
        (Step::Renamed, true),
    ] {
        for unfinished in [false, true] {
            if unfinished && step == Step::Renamed {
                continue;
            }
            let state = state()?;
            let place = place()?;
            let mut holder = with_place(&state, &place)?;
            let looked = look(&mut holder, now())?;
            let mut job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
            let path = if unfinished {
                unfinished_path(&place)
            } else {
                copy_path(&place)
            };
            job.hook = at(step, move || {
                if path.exists() {
                    fs::remove_file(&path)?;
                }
                put(&path, b"of another host")
            });
            let written = job.run();
            let outcome = written.outcome();
            // A final file replaced before the rename is overwritten unseen.
            if step == Step::Rechecked && !unfinished {
                assert_eq!(outcome, ResidentCopyOutcomeV1::InPlace);
                continue;
            }
            let expected = if renamed {
                ResidentCopyOutcomeV1::Unknown
            } else {
                ResidentCopyOutcomeV1::NotInPlace
            };
            assert_eq!(outcome, expected, "{step:?} {unfinished}");
            assert!(holder.confirm(&written, now()).is_err());
        }
    }
    Ok(())
}

#[test]
fn an_unfinished_file_of_another_host_with_the_same_bytes_is_noticed() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let looked = look(&mut holder, now())?;
    let mut job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
    let path = unfinished_path(&place);
    job.hook = at(Step::Synced, move || {
        let bytes = fs::read(&path)?;
        fs::remove_file(&path)?;
        put(&path, &bytes)
    });
    assert_eq!(job.run().outcome(), ResidentCopyOutcomeV1::NotInPlace);
    Ok(())
}

#[test]
fn a_crash_at_any_step_of_the_write_is_repaired_by_the_next_copy() -> TestResult {
    for step in [
        Step::Created,
        Step::Written,
        Step::Synced,
        Step::Rechecked,
        Step::Renamed,
        Step::DirectorySynced,
    ] {
        let state = state()?;
        let place = place()?;
        let mut holder = with_place(&state, &place)?;
        copy(&mut holder, now())?;
        holder.make_keys()?;
        let looked = look(&mut holder, now())?;
        let mut job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
        job.hook = crash_at(step);
        assert!(catch_unwind(AssertUnwindSafe(|| job.run())).is_err());
        drop(holder);
        let mut holder = again(&state, &place)?;
        assert!(copy(&mut holder, days(1))?.is_some(), "{step:?}");
        assert!(holder.take_ready(ROOM)?.is_some());
        assert!(!unfinished_path(&place).exists(), "{step:?}");
    }
    Ok(())
}

#[test]
fn a_crash_before_the_confirmation_leaves_a_copy_that_may_be_replaced() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    copy(&mut holder, now())?;
    holder.make_keys()?;
    let looked = look(&mut holder, now())?;
    let job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
    drop(job.run());
    drop(holder);
    let mut holder = again(&state, &place)?;
    let looked = look(&mut holder, days(1))?;
    assert_eq!(
        looked.answer(),
        ResidentPlaceAnswerV1::Replaceable { writable: true }
    );
    let job = holder.prepare_copy(&looked, days(1))?.ok_or("no job")?;
    holder.confirm(&job.run(), days(1))?;
    assert!(holder.content.host.begun_copies.is_empty());
    Ok(())
}

#[test]
fn a_second_holder_overwrites_nothing_and_makes_no_ready_key() -> TestResult {
    let place = place()?;
    let first_state = state()?;
    let mut first = with_place(&first_state, &place)?;
    copy(&mut first, now())?;
    let bytes = fs::read(copy_path(&place))?;

    let second_state = state()?;
    let mut second = with_place(&second_state, &place)?;
    let looked = look(&mut second, now())?;
    assert_eq!(looked.answer(), ResidentPlaceAnswerV1::NotOurs);
    assert_eq!(
        second.prepare_copy(&looked, now()).err(),
        Some(ResidentKeyErrorV1::NotWritable)
    );
    assert_eq!(second.make_keys()?, 0);
    assert_eq!(
        second.make_kept_out_key(ROOM),
        Err(ResidentKeyErrorV1::CopyNotOurs)
    );
    assert_eq!(
        second.status().last_answer,
        Some(ResidentPlaceAnswerV1::NotOurs)
    );
    assert_eq!(fs::read(copy_path(&place))?, bytes);

    // An answer of away doesn't say that the copy is ours again.
    fs::remove_file(place.path().join("resident-keys.v1.place"))?;
    fs::remove_file(copy_path(&place))?;
    let looked = look(&mut second, days(1))?;
    assert_eq!(looked.answer(), ResidentPlaceAnswerV1::Away);
    assert!(second.prepare_copy(&looked, days(1)).is_err());
    assert_eq!(second.make_keys()?, 0);
    // Setting the place up doesn't either; the next look does.
    set_up(&mut second)?;
    assert_eq!(second.make_keys()?, 0);
    copy(&mut second, days(1))?.ok_or("not confirmed")?;
    assert_eq!(second.make_keys()?, 64);
    second.make_kept_out_key(ROOM)?;
    Ok(())
}

#[test]
fn a_copy_may_be_replaced_if_it_is_noted_or_signed_and_not_newer() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    copy(&mut holder, now())?;
    let older = fs::read(copy_path(&place))?;
    holder.make_keys()?;
    copy(&mut holder, now())?;

    let answer = |holder: &mut ResidentKeyHolder, bytes: &[u8]| {
        put(&copy_path(&place), bytes).map_err(|_| ResidentKeyErrorV1::Refused)?;
        look(holder, now()).map(|looked| looked.answer())
    };
    let replaceable = ResidentPlaceAnswerV1::Replaceable { writable: true };
    // Another disk that takes turns holds an older copy of this file.
    assert_eq!(answer(&mut holder, &older)?, replaceable);
    let mut other_file = holder.content.clone();
    other_file.shared.file_id = [9; 16];
    let bytes = seal_resident_copy_v1(&other_file)?;
    assert_eq!(answer(&mut holder, &bytes)?, ResidentPlaceAnswerV1::NotOurs);
    let mut newer = holder.content.clone();
    newer.shared.number += 1;
    let bytes = seal_resident_copy_v1(&newer)?;
    assert_eq!(answer(&mut holder, &bytes)?, ResidentPlaceAnswerV1::NotOurs);
    assert_eq!(
        answer(&mut holder, b"no copy")?,
        ResidentPlaceAnswerV1::NotOurs
    );
    Ok(())
}

#[test]
fn a_file_as_a_restore_leaves_it_takes_the_old_copy_as_confirmed() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    holder.make_keys()?;
    copy(&mut holder, now())?;
    let mut restored = holder.content.clone();
    let backup = restored.host.backup.as_mut().ok_or("no backup")?;
    backup.signing_seed = ResidentSigningSeedV1::from_bytes([3; 32]);
    restored.host.receipt = None;
    restored.host.just_restored = true;
    holder.commit(restored, holder.not_older_than(&[])?)?;
    drop(holder);

    let mut holder = again(&state, &place)?;
    assert!(holder.status().receipt == ResidentReceiptStateV1::AfterNextDeletion);
    let looked = look(&mut holder, days(1))?;
    assert_eq!(
        looked.answer(),
        ResidentPlaceAnswerV1::Confirmed { writable: true }
    );
    assert!(holder.take_ready(ROOM)?.is_some());
    for _ in 0..16 {
        let key_id = holder.take_ready(ROOM)?.ok_or("no key")?;
        holder.mark_handed_out(key_id)?;
    }
    assert_eq!(holder.make_keys()?, 32);
    assert!(copy(&mut holder, days(1))?.is_some());
    assert!(holder.status().receipt == ResidentReceiptStateV1::AfterNextDeletion);
    Ok(())
}

#[test]
fn a_deletion_is_final_and_has_a_receipt_once_a_copy_holds_it() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    holder.make_keys()?;
    copy(&mut holder, now())?;
    let key_id = holder.take_ready(ROOM)?.ok_or("no key")?;
    holder.mark_handed_out(key_id)?;
    let gone = holder.take_ready(MEMORY)?.ok_or("no key")?;
    let first = holder.status().receipt;
    assert_eq!(holder.destroy(erasure(1, vec![gone])?, now(), now())?, None);
    assert_eq!(
        holder.destroy(permission(2, Some(key_id)), now(), now())?,
        None
    );
    holder.destroy(retention(vec![[7; 16]]), now(), now())?;
    let status = holder.status();
    assert_eq!(status.deletions_not_final, 3);
    assert!(status.receipt == first);
    assert_eq!(status.next_copy_try, Some(WallTime::from_micros(0)));

    let note = copy(&mut holder, days(1))?.ok_or("not confirmed")?;
    assert_eq!(note.logged_erasures.len(), 1);
    assert_eq!(note.logged_grants.len(), 1);
    let status = holder.status();
    assert_eq!(status.deletions_not_final, 0);
    assert_eq!(latest(status.receipt).ok_or("no receipt")?.time, days(1));
    assert!(holder
        .destroy(erasure(1, Vec::new())?, days(2), days(2))?
        .is_some());

    // A copy that holds no new entry keeps the receipt.
    holder.make_keys()?;
    let marked = holder.take_ready(ROOM)?.ok_or("no key")?;
    holder.mark_handed_out(marked)?;
    for _ in 0..15 {
        let spare = holder.take_ready(ROOM)?.ok_or("no key")?;
        holder.mark_handed_out(spare)?;
    }
    assert_eq!(holder.make_keys()?, 32);
    copy(&mut holder, days(3))?.ok_or("not confirmed")?;
    assert!(holder.status().receipt == status.receipt);

    // The entries are dropped a year after the copy first held them.
    let noted = NonZeroU64::new(holder.status().file_number);
    holder.drop_due_entries(days(366), noted)?;
    assert!(holder.facts().log.is_empty());
    Ok(())
}

#[test]
fn notes_of_copies_grow_only_with_a_crash() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    for _ in 0..3 {
        assert!(try_and_fail(&mut holder, Step::Written).is_err());
    }
    assert_eq!(holder.content.host.begun_copies.len(), 1);
    let note = holder.content.host.begun_copies[0];
    // A new number replaces the note of a copy that never got there.
    holder.make_keys()?;
    assert!(try_and_fail(&mut holder, Step::Written).is_err());
    assert_eq!(holder.content.host.begun_copies.len(), 1);
    assert_ne!(holder.content.host.begun_copies[0], note);
    // One that may have got there keeps its note.
    assert!(try_and_fail(&mut holder, Step::Renamed).is_err());
    holder.destroy(erasure(1, Vec::new())?, now(), now())?;
    assert!(try_and_fail(&mut holder, Step::Written).is_err());
    assert_eq!(holder.content.host.begun_copies.len(), 2);
    Ok(())
}

/// How a job ends without saying that its copy stayed away.
#[derive(Clone, Copy, Debug)]
enum Silent {
    FailsAfterTheRename,
    NeverReports,
    ConfirmationNotWritten,
}

#[test]
fn a_copy_that_may_be_at_the_place_keeps_its_note() -> TestResult {
    for first in [
        Silent::FailsAfterTheRename,
        Silent::NeverReports,
        Silent::ConfirmationNotWritten,
    ] {
        let state = state()?;
        let place = place()?;
        let mut holder = with_place(&state, &place)?;
        if matches!(first, Silent::FailsAfterTheRename) {
            assert!(try_and_fail(&mut holder, Step::Renamed).is_err());
        } else {
            let looked = look(&mut holder, now())?;
            let written = holder.prepare_copy(&looked, now())?.ok_or("no job")?.run();
            if matches!(first, Silent::ConfirmationNotWritten) {
                holder.hook = fail_at(Step::Written, 1);
                assert_eq!(
                    holder.confirm(&written, now()).err(),
                    Some(ResidentKeyErrorV1::NotWritten)
                );
                assert_eq!(holder.status().next_copy_try, Some(a_minute_on()));
            }
        }
        // A later job with the same bytes stays away, and one of a new number.
        assert!(try_and_fail(&mut holder, Step::Written).is_err());
        holder.destroy(erasure(1, Vec::new())?, now(), now())?;
        assert!(try_and_fail(&mut holder, Step::Written).is_err());
        assert_eq!(
            look(&mut holder, now())?.answer(),
            ResidentPlaceAnswerV1::Replaceable { writable: true },
            "{first:?}"
        );
    }
    Ok(())
}

#[test]
fn a_note_is_still_dropped_after_a_later_one_could_not_be_written() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    assert!(try_and_fail(&mut holder, Step::Written).is_err());
    let stayed_away = holder.content.host.begun_copies.clone();
    holder.make_keys()?;
    let looked = look(&mut holder, now())?;
    holder.hook = fail_at(Step::Written, 1);
    assert!(holder.prepare_copy(&looked, now()).is_err());
    assert_eq!(holder.content.host.begun_copies, stayed_away);
    holder.destroy(erasure(1, Vec::new())?, now(), now())?;
    assert!(try_and_fail(&mut holder, Step::Written).is_err());
    assert_eq!(holder.content.host.begun_copies.len(), 1);
    assert_ne!(holder.content.host.begun_copies, stayed_away);
    Ok(())
}

#[test]
fn a_place_that_changes_after_the_look_gets_no_copy() -> TestResult {
    // The mark goes, the mode changes, or no file takes the name of the copy.
    let changes: [fn(&Path) -> std::io::Result<()>; 3] = [
        |place| fs::remove_file(place.join("resident-keys.v1.place")),
        |place| fs::set_permissions(place, Permissions::from_mode(0o750)),
        |place| fs::create_dir(place.join("resident-keys.v1.copy")),
    ];
    for change in changes {
        let state = state()?;
        let place = place()?;
        let mut holder = with_place(&state, &place)?;
        let looked = look(&mut holder, now())?;
        let job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
        change(place.path())?;
        assert_eq!(job.run().outcome(), ResidentCopyOutcomeV1::NotInPlace);
        assert!(!copy_path(&place).is_file());
    }
    Ok(())
}

#[test]
fn two_places_that_take_turns_are_never_refused() -> TestResult {
    let state = state()?;
    let one = place()?;
    let two = place()?;
    let turn = |holder: &mut ResidentKeyHolder, place: &TempDir| {
        holder.config.second_place = Some(place.path().to_path_buf());
    };
    let changed = |holder: &mut ResidentKeyHolder, id: u8| -> TestResult {
        holder.destroy(erasure(id, Vec::new())?, now(), now())?;
        Ok(())
    };
    let mut holder = with_place(&state, &one)?;
    turn(&mut holder, &two);
    set_up(&mut holder)?;
    for (id, place) in [(1, &one), (2, &two), (3, &one), (4, &two)] {
        turn(&mut holder, place);
        changed(&mut holder, id)?;
        copy(&mut holder, now())?.ok_or("not confirmed")?;
    }
    // A stop between writing a copy and confirming it, then either place.
    for (id, crashed, next) in [(5, &one, &two), (8, &two, &two), (11, &one, &one)] {
        turn(&mut holder, crashed);
        changed(&mut holder, id)?;
        let looked = look(&mut holder, now())?;
        drop(holder.prepare_copy(&looked, now())?.ok_or("no job")?.run());
        drop(holder);
        holder = again(&state, next)?;
        copy(&mut holder, now())?.ok_or("not confirmed")?;
        // The place whose copy was never confirmed comes round again.
        turn(&mut holder, crashed);
        changed(&mut holder, id + 1)?;
        copy(&mut holder, now())?.ok_or("not confirmed")?;
    }
    Ok(())
}

#[test]
fn a_note_that_cant_be_written_keeps_the_sealed_bytes() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let looked = look(&mut holder, now())?;
    holder.hook = fail_at(Step::Written, 1);
    assert_eq!(
        holder.prepare_copy(&looked, now()).err(),
        Some(ResidentKeyErrorV1::NotWritten)
    );
    assert!(holder.content.host.begun_copies.is_empty());
    assert!(holder.facts().stands_in);
    assert_eq!(holder.status().job_out_since, None);
    assert_eq!(holder.status().next_copy_try, Some(a_minute_on()));
    assert!(copy(&mut holder, now())?.is_some());
    Ok(())
}

#[test]
fn one_job_is_out_at_a_time_and_holds_up_nothing_else() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    copy(&mut holder, now())?;
    let marked = {
        holder.make_keys()?;
        copy(&mut holder, now())?;
        let key_id = holder.take_ready(ROOM)?.ok_or("no key")?;
        holder.mark_handed_out(key_id)?;
        key_id
    };
    let looked = look(&mut holder, now())?;
    let hanging = holder.begin_look(days(1))?;
    let refused = ResidentKeyErrorV1::JobOut;
    assert_eq!(holder.begin_look(days(2)).err(), Some(refused));
    assert_eq!(holder.begin_add_place(days(2), &[]).err(), Some(refused));
    assert_eq!(holder.status().job_out_since, Some(days(1)));
    holder.make_keys()?;
    assert!(holder.with_keys(&[marked], |_| ()).is_ok());
    assert!(holder
        .destroy(retention(vec![marked]), now(), now())
        .is_ok());
    assert_eq!(holder.prepare_copy(&looked, days(2)).err(), Some(refused));
    drop(hanging);
    let job = holder.prepare_copy(&looked, days(2))?.ok_or("no job")?;
    assert_eq!(holder.begin_look(days(2)).err(), Some(refused));
    drop(job);
    assert!(holder.begin_look(days(2)).is_ok());
    Ok(())
}

#[test]
fn the_key_file_stands_in_until_the_first_copy_is_begun() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    // No copy is begun: ready keys are usable and a deletion is final at once.
    let key_id = handed_out(&mut holder, ROOM)?;
    let note = holder
        .destroy(erasure(1, Vec::new())?, now(), now())?
        .ok_or("not final")?;
    assert_eq!(note.file.number, NonZeroU64::new(holder.facts().number));
    assert!(holder.facts().stands_in);

    // From the note of the first copy on only a confirmed copy counts.
    let looked = look(&mut holder, now())?;
    let job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
    assert!(!holder.facts().stands_in);
    assert_eq!(holder.take_ready(ROOM)?, None);
    let after = holder.destroy(erasure(2, vec![key_id])?, now(), now())?;
    assert_eq!(after, None);
    assert_eq!(holder.status().deletions_not_final, 1);
    // The deletion from before stays final, and no number is noted.
    let before = holder
        .destroy(erasure(1, Vec::new())?, now(), now())?
        .ok_or("no longer final")?;
    assert_eq!(before.file.number, None);
    assert_eq!(before.logged_erasures.len(), 1);

    // A stop between the note and the confirmation changes none of this.
    drop(job.run());
    drop(holder);
    let mut holder = again(&state, &place)?;
    assert!(!holder.facts().stands_in);
    assert_eq!(holder.take_ready(ROOM)?, None);
    assert_eq!(holder.status().deletions_not_final, 1);
    let confirmed = copy(&mut holder, now())?.ok_or("not confirmed")?;
    assert_eq!(confirmed.logged_erasures.len(), 2);
    assert_eq!(holder.status().deletions_not_final, 0);
    assert!(holder.take_ready(ROOM)?.is_some());
    Ok(())
}

#[test]
fn a_copy_that_isnt_ours_leaves_new_deletions_not_final() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let before = holder.destroy(erasure(1, Vec::new())?, now(), now())?;
    assert!(before.is_some());
    put(&copy_path(&place), b"of another host")?;
    let looked = look(&mut holder, now())?;
    assert_eq!(looked.answer(), ResidentPlaceAnswerV1::NotOurs);
    assert!(holder.prepare_copy(&looked, now()).is_err());
    // No copy is begun, so only the look holds the deletion back.
    assert!(holder.facts().stands_in);
    let after = holder.destroy(erasure(2, Vec::new())?, now(), now())?;
    assert_eq!(after, None);

    // Pulling the disk out doesn't lift it, nor does setting the place up.
    fs::remove_file(place.path().join("resident-keys.v1.place"))?;
    fs::remove_file(copy_path(&place))?;
    let looked = look(&mut holder, now())?;
    assert_eq!(looked.answer(), ResidentPlaceAnswerV1::Away);
    assert!(holder.prepare_copy(&looked, now()).is_err());
    assert_eq!(holder.destroy(erasure(3, Vec::new())?, now(), now())?, None);
    set_up(&mut holder)?;
    assert_eq!(holder.destroy(erasure(4, Vec::new())?, now(), now())?, None);
    assert_eq!(holder.status().deletions_not_final, 3);

    // A look that finds no copy does. The note of the copy can't be written,
    // so the file still stands in.
    let looked = look(&mut holder, now())?;
    assert_eq!(
        looked.answer(),
        ResidentPlaceAnswerV1::Empty { writable: true }
    );
    holder.hook = fail_at(Step::Written, 1);
    assert!(holder.prepare_copy(&looked, now()).is_err());
    let lifted = holder.destroy(erasure(5, Vec::new())?, now(), now())?;
    assert!(lifted.is_some());
    copy(&mut holder, now())?.ok_or("not confirmed")?;
    assert_eq!(holder.status().deletions_not_final, 0);
    Ok(())
}

#[test]
fn a_change_while_a_copy_is_written_leaves_the_next_one_due() -> TestResult {
    let due = Some(WallTime::from_micros(0));
    for destroys in [true, false] {
        let state = state()?;
        let place = place()?;
        let mut holder = with_place(&state, &place)?;
        let looked = look(&mut holder, now())?;
        let job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
        if destroys {
            holder.destroy(erasure(1, Vec::new())?, now(), now())?;
        } else {
            assert_eq!(holder.make_keys()?, 64);
        }
        holder.confirm(&job.run(), now())?;
        assert_eq!(holder.status().next_copy_try, due, "{destroys}");
    }
    Ok(())
}

#[test]
fn a_copy_confirmed_again_is_a_day_ahead_only_without_a_change() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let looked = look(&mut holder, now())?;
    let written = holder.prepare_copy(&looked, now())?.ok_or("no job")?.run();
    for _ in 0..2 {
        holder.confirm(&written, now())?;
        assert_eq!(holder.status().next_copy_try, Some(days(1)));
    }
    holder.destroy(erasure(1, Vec::new())?, now(), now())?;
    holder.confirm(&written, now())?;
    assert_eq!(
        holder.status().next_copy_try,
        Some(WallTime::from_micros(0))
    );
    Ok(())
}

#[test]
fn a_look_counts_although_no_copy_is_prepared() -> TestResult {
    let state = state()?;
    let place = place()?;
    drop(with_place(&state, &place)?);
    put(&copy_path(&place), b"of another host")?;
    let mut holder = ResidentKeyHolder::open(placed(&state, place.path()), file_key())?;
    let hold = |holder: &ResidentKeyHolder| holder.status().not_ours_hold;
    assert_eq!(hold(&holder), ResidentNotOursHoldV1::Off);
    let looked = look(&mut holder, now())?;
    holder.take_look(&looked)?;
    let status = holder.status();
    assert_eq!(status.last_answer, Some(ResidentPlaceAnswerV1::NotOurs));
    assert_eq!(status.not_ours_hold, ResidentNotOursHoldV1::On);
    start(&mut holder)?;
    assert_eq!(holder.destroy(erasure(1, Vec::new())?, now(), now())?, None);

    fs::remove_file(place.path().join("resident-keys.v1.place"))?;
    fs::remove_file(copy_path(&place))?;
    let away = look(&mut holder, now())?;
    holder.take_look(&away)?;
    let status = holder.status();
    assert_eq!(status.last_answer, Some(ResidentPlaceAnswerV1::Away));
    assert_eq!(status.not_ours_hold, ResidentNotOursHoldV1::On);
    set_up(&mut holder)?;
    let empty = look(&mut holder, now())?;
    holder.take_look(&empty)?;
    assert_eq!(hold(&holder), ResidentNotOursHoldV1::Off);

    holder.phase = Phase::Closed;
    assert_eq!(holder.take_look(&empty), Err(ResidentKeyErrorV1::Closed));
    Ok(())
}

#[test]
fn a_look_from_before_the_last_confirmation_is_stale() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let early = look(&mut holder, now())?;
    let looked = look(&mut holder, now())?;
    let job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
    let written = job.run();
    holder.confirm(&written, now())?;
    let outrun = Some(ResidentKeyErrorV1::StaleLook);
    assert_eq!(holder.prepare_copy(&early, now()).err(), outrun);
    // The last confirmed copy may be confirmed again, an outrun one may not.
    let receipt = holder.content.host.receipt;
    holder.confirm(&written, days(1))?;
    assert_eq!(holder.content.host.receipt, receipt);
    holder.destroy(erasure(1, Vec::new())?, now(), now())?;
    copy(&mut holder, now())?.ok_or("not confirmed")?;
    assert_eq!(holder.confirm(&written, now()).err(), outrun);
    Ok(())
}

#[test]
fn a_confirmed_copy_that_is_gone_is_written_again() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    holder.make_keys()?;
    copy(&mut holder, now())?.ok_or("not confirmed")?;
    let bytes = fs::read(copy_path(&place))?;
    fs::remove_file(copy_path(&place))?;
    let looked = look(&mut holder, days(1))?;
    assert_eq!(
        looked.answer(),
        ResidentPlaceAnswerV1::Empty { writable: true }
    );
    let job = holder.prepare_copy(&looked, days(1))?.ok_or("no job")?;
    assert!(holder.content.host.begun_copies.is_empty());
    holder.confirm(&job.run(), days(1))?;
    assert_eq!(fs::read(copy_path(&place))?, bytes);
    assert_eq!(holder.status().deletions_not_final, 0);
    assert!(holder.take_ready(ROOM)?.is_some());
    Ok(())
}

#[test]
fn disks_swapped_with_no_change_in_between_get_the_confirmed_copy() -> TestResult {
    let state = state()?;
    let one = place()?;
    let two = place()?;
    let turn = |holder: &mut ResidentKeyHolder, place: &TempDir| {
        holder.config.second_place = Some(place.path().to_path_buf());
    };
    let mut holder = with_place(&state, &one)?;
    turn(&mut holder, &two);
    set_up(&mut holder)?;
    // The second disk is still empty.
    turn(&mut holder, &one);
    copy(&mut holder, now())?.ok_or("not confirmed")?;
    turn(&mut holder, &two);
    copy(&mut holder, now())?.ok_or("not written to the empty disk")?;
    assert_eq!(fs::read(copy_path(&two))?, fs::read(copy_path(&one))?);

    // The first disk now has an older copy.
    holder.destroy(erasure(1, Vec::new())?, now(), now())?;
    copy(&mut holder, now())?.ok_or("not confirmed")?;
    turn(&mut holder, &one);
    let looked = look(&mut holder, days(1))?;
    assert_eq!(
        looked.answer(),
        ResidentPlaceAnswerV1::Replaceable { writable: true }
    );
    let job = holder.prepare_copy(&looked, days(1))?.ok_or("no job")?;
    holder.confirm(&job.run(), days(1))?;
    assert_eq!(fs::read(copy_path(&one))?, fs::read(copy_path(&two))?);
    Ok(())
}

#[test]
fn the_next_try_comes_after_a_minute_then_twice_as_long_up_to_an_hour() -> TestResult {
    let state = state()?;
    let mut holder = created(&state, true)?;
    assert!(!holder.status().second_place_named);
    let mut wait = MINUTE_MICROS;
    for _ in 0..10 {
        let looked = look(&mut holder, now())?;
        assert_eq!(looked.answer(), ResidentPlaceAnswerV1::Away);
        assert!(holder.prepare_copy(&looked, now()).is_err());
        assert_eq!(
            holder.status().next_copy_try,
            Some(WallTime::from_micros(NOW + wait))
        );
        wait = (wait * 2).min(60 * MINUTE_MICROS);
    }
    assert_eq!(wait, 60 * MINUTE_MICROS);
    // No copy is begun without a place, so the key file stands in for one.
    let note = holder.destroy(erasure(1, Vec::new())?, now(), now())?;
    assert!(note.is_some());
    Ok(())
}

#[test]
fn a_lost_copy_job_waits_like_a_failed_copy() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    drop(holder.begin_look(now())?);
    holder.copy_lost(now());
    assert_eq!(holder.status().next_copy_try, Some(a_minute_on()));
    Ok(())
}

#[test]
fn a_copy_is_only_prepared_for_a_started_holder() -> TestResult {
    let state = state()?;
    let place = place()?;
    drop(with_place(&state, &place)?);
    let mut holder = ResidentKeyHolder::open(placed(&state, place.path()), file_key())?;
    let looked = look(&mut holder, now())?;
    let refused = ResidentKeyErrorV1::NotStarted;
    assert_eq!(holder.status().last_answer, None);
    assert_eq!(holder.prepare_copy(&looked, now()).err(), Some(refused));
    // The answer is noted all the same.
    assert_eq!(holder.status().last_answer, Some(looked.answer()));
    start(&mut holder)?;
    let job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
    let written = job.run();
    holder.phase = Phase::Opened;
    assert_eq!(holder.confirm(&written, now()).err(), Some(refused));
    holder.phase = Phase::Closed;
    assert_eq!(
        holder.begin_look(now()).err(),
        Some(ResidentKeyErrorV1::Closed)
    );
    assert_eq!(
        holder.prepare_copy(&looked, now()).err(),
        Some(ResidentKeyErrorV1::Closed)
    );
    Ok(())
}

#[test]
fn a_late_report_of_a_copy_that_stayed_away_changes_no_note() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let looked = look(&mut holder, now())?;
    let mut job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
    job.hook = fail_at(Step::Written, 1);
    let stayed_away = job.run();
    let refused = Some(ResidentKeyErrorV1::NotInPlace);

    // The note of a later copy can't be written, so no job was made for it.
    holder.make_keys()?;
    let looked = look(&mut holder, now())?;
    holder.hook = fail_at(Step::Written, 1);
    assert!(holder.prepare_copy(&looked, now()).is_err());
    let noted = holder.content.host.begun_copies.clone();
    assert_eq!(holder.confirm(&stayed_away, now()).err(), refused);
    assert_eq!(holder.content.host.begun_copies, noted);

    // A restarted holder has sealed no copy yet.
    drop(holder);
    let mut holder = again(&state, &place)?;
    assert_eq!(holder.confirm(&stayed_away, now()).err(), refused);
    assert_eq!(holder.content.host.begun_copies, noted);
    assert_eq!(holder.status().next_copy_try, Some(a_minute_on()));
    assert!(copy(&mut holder, now())?.is_some());
    Ok(())
}

#[test]
fn a_holder_without_a_backup_writes_no_copy_for_the_look_of_another() -> TestResult {
    let bare_state = state()?;
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let looked = look(&mut holder, now())?;
    let mut bare = created(&bare_state, false)?;
    let bytes = fs::read(key_path(&bare_state))?;
    assert_eq!(
        bare.prepare_copy(&looked, now()).err(),
        Some(ResidentKeyErrorV1::Refused)
    );
    assert_eq!(fs::read(key_path(&bare_state))?, bytes);
    assert!(!copy_path(&place).exists());
    Ok(())
}

#[test]
fn keys_run_out_while_the_place_is_away_and_come_back_alone() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    holder.make_keys()?;
    copy(&mut holder, now())?;
    let away = place.path().join("resident-keys.v1.place");
    let mark = fs::read(&away)?;
    fs::remove_file(&away)?;
    for _ in 0..32 {
        let key_id = holder.take_ready(ROOM)?.ok_or("no key")?;
        holder.mark_handed_out(key_id)?;
    }
    holder.make_keys()?;
    assert_eq!(holder.take_ready(ROOM)?, None);
    assert!(holder.take_ready(MEMORY)?.is_some());
    assert!(copy(&mut holder, days(1)).is_err());
    assert_eq!(holder.take_ready(ROOM)?, None);
    put(&away, &mark)?;
    copy(&mut holder, days(1))?.ok_or("not confirmed")?;
    assert!(holder.take_ready(ROOM)?.is_some());
    Ok(())
}
