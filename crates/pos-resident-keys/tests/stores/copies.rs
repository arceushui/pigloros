//! The change-over at the first copy and a confirmed copy that goes missing.

use super::*;

on_both!(
    until_the_first_copy_is_begun_the_key_file_stands_in,
    a_confirmed_copy_that_goes_missing_is_written_again,
    a_confirmed_copy_that_goes_missing_is_written_again_after_a_restart,
);

const ROLE: ResidentRoleV1 = ResidentRoleV1::RoomSpeech;

/// Ends a room's retention and writes its entry, and returns what was noted if
/// that deletion is final.
fn end_room<D: Database>(
    town: &mut Town<D>,
    room: EntityId,
    key_id: [u8; 16],
) -> TestResult<Option<ResidentNotedFileV1>> {
    let ending = town.data.port().end_resident_room_retention(room)?;
    let deletion = ResidentDeletionV1::RetentionEnded {
        room,
        key_ids: vec![key_id],
    };
    let note = town.destroy(deletion, ending.time)?;
    town.data.port().finish_resident_key_destruction(key_id)?;
    Ok(note.map(|note| note.file))
}

fn until_the_first_copy_is_begun_the_key_file_stands_in<D: Database>() -> TestResult {
    let mut town = Town::<D>::with_backup()?;
    let [one, two, three] = [1, 2, 3].map(entity);
    let first = town.assign(room_speech(one))?;
    let second = town.assign(room_speech(two))?;
    let reserved = town.take(ROLE)?;

    // Final at once, under the file's own number, and ready keys may be
    // assigned.
    let noted = end_room(&mut town, one, first)?;
    let own = town.holder()?.status().file_number;
    let noted = noted.and_then(|file| file.number);
    assert_eq!(noted.map(NonZeroU64::get), Some(own));
    assert!(town.ready(ROLE)? > 0);

    // The first copy is begun and not yet confirmed.
    let look = town.look()?;
    let now = town.tick();
    let job = town.holder()?.prepare_copy(&look, now)?;
    let job = job.ok_or("no copy to write")?;
    assert_eq!(town.ready(ROLE)?, 0);
    town.data.assign(reserved, room_speech(three), false)?;
    town.holder()?.mark_handed_out(reserved)?;
    assert!(end_room(&mut town, two, second)?.is_none());

    // The process ends before the copy is written.
    drop(job);
    town.crash()?;
    let plan = town.start()?;
    assert_eq!(plan.store.file.file.number, None);
    assert_eq!(town.data.noted_number()?, Some(own));
    assert_eq!(town.ready(ROLE)?, 0);
    assert_eq!(town.holder()?.status().deletions_not_final, 1);

    town.copy()?;
    assert!(town.ready(ROLE)? > 0);
    let status = town.holder()?.status();
    assert_eq!(status.deletions_not_final, 0);
    assert_eq!(town.data.noted_number()?, status.confirmed_number);
    Ok(())
}

/// A town whose one confirmed copy is gone, with no change since.
fn copy_gone<D: Database>() -> TestResult<Town<D>> {
    let mut town = Town::<D>::with_backup()?;
    town.assign(room_speech(ROOM))?;
    town.copy()?;
    fs::remove_file(town.copy_path())?;
    Ok(town)
}

/// The next copy round writes the copy again under the same number.
fn assert_written_again<D: Database>(town: &mut Town<D>) -> TestResult {
    let confirmed = town.holder()?.status().confirmed_number;
    town.copy()?;
    assert!(town.copy_file().is_some());
    assert_eq!(town.holder()?.status().confirmed_number, confirmed);
    let answer = town.look()?.answer();
    assert_eq!(answer, ResidentPlaceAnswerV1::Confirmed { writable: true });
    Ok(())
}

fn a_confirmed_copy_that_goes_missing_is_written_again<D: Database>() -> TestResult {
    let mut town = copy_gone::<D>()?;
    assert_written_again(&mut town)
}

fn a_confirmed_copy_that_goes_missing_is_written_again_after_a_restart<D: Database>() -> TestResult
{
    let mut town = copy_gone::<D>()?;
    town.crash()?;
    town.start()?;
    assert_written_again(&mut town)
}
