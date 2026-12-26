//! An older, empty or unrelated database, an old key file and both at once.

use pos_resident_keys::{ResidentKeyErrorV1, ResidentNotOursHoldV1};

use super::*;

on_both!(
    an_older_empty_or_unrelated_database_is_refused,
    a_restored_key_file_refuses_a_database_without_its_keys,
    an_old_key_file_is_refused_with_the_second_place_answering_and_away,
    both_set_back_are_refused_while_the_newer_copy_is_there,
    both_set_back_are_refused_for_a_second_place_set_up_since,
    both_set_back_with_the_second_place_away_overwrite_nothing,
    a_database_older_than_the_log_reaches_is_refused_at_an_ordinary_start,
    a_host_without_a_backup_starts_deletes_and_refuses_its_old_file,
    an_old_key_file_never_ends_a_room_without_a_backup,
    a_restore_records_only_the_keys_of_rooms_without_a_backup_as_lost,
    a_restore_without_a_key_that_the_copy_should_hold_is_refused,
);

const YEAR_MICROS: u64 = 31_536_000_000_000;

fn file_id<D: Database>(town: &mut Town<D>) -> TestResult<[u8; 16]> {
    Ok(town.holder()?.facts().file_id)
}

/// The database of another town, with its own key file and key.
fn unrelated<D: Database>() -> TestResult<Data<D>> {
    let mut other = Town::<D>::new()?;
    other.assign(room_speech(entity(0x77)))?;
    Ok(other.data)
}

fn assert_in_use<D: Database>(town: &mut Town<D>, key_ids: &[[u8; 16]]) -> TestResult {
    for key_id in key_ids {
        assert_eq!(town.data.state(*key_id)?, ResidentKeyStateV1::Active);
        assert!(town.usable(*key_id)?);
    }
    Ok(())
}

fn an_older_empty_or_unrelated_database_is_refused<D: Database>() -> TestResult {
    let mut town = Town::<D>::with_backup()?;
    let id = file_id(&mut town)?;
    let person_key = town.assign(speech(entity(1)))?;
    let older = Data::<D>::new()?;
    older.note_file(id, 1)?;
    older.assign(person_key, speech(entity(1)), false)?;
    let room_key = town.assign(room_speech(ROOM))?;
    let wrong = [(Data::new()?, 2), (older, 1), (unrelated()?, 2)];
    for (database, unknown) in wrong {
        let right = town.put_data(database)?;
        town.assert_refused(ResidentStartRefusalV1::UnknownHandedOutKeys(unknown))?;
        town.put_data(right)?;
    }
    town.crash()?;
    town.start()?;
    assert_in_use(&mut town, &[person_key, room_key])
}

fn a_restored_key_file_refuses_a_database_without_its_keys<D: Database>() -> TestResult {
    let mut town = Town::<D>::with_backup()?;
    let person_key = town.assign(speech(entity(1)))?;
    let room_key = town.assign(room_speech(ROOM))?;
    town.restore()?;
    let right = town.put_data(Data::new()?)?;
    town.assert_refused(ResidentStartRefusalV1::UnknownHandedOutKeys(2))?;
    town.put_data(right)?;
    town.start()?;
    assert_in_use(&mut town, &[person_key, room_key])
}

/// A town whose newer copy is at the second place, with its key file and its
/// database as they were after the first copy.
fn two_copies<D: Database>() -> TestResult<(Town<D>, Vec<u8>, Data<D>)> {
    let mut town = Town::<D>::with_backup()?;
    let person = entity(1);
    let key_id = town.assign(speech(person))?;
    town.copy()?;
    let old_file = town.key_file()?;
    let id = file_id(&mut town)?;
    let confirmed = town.holder()?.status().confirmed_number;
    let older = Data::<D>::new()?;
    older.assign(key_id, speech(person), false)?;
    older.note_file(id, confirmed.ok_or("no copy")?)?;
    let erasure = Erasure::private(person, 1)?;
    town.data.freeze(&erasure)?;
    town.erase_key(&erasure, key_id)?;
    town.copy()?;
    Ok((town, old_file, older))
}

fn an_old_key_file_is_refused_with_the_second_place_answering_and_away<D: Database>() -> TestResult
{
    let (mut town, old_file, _older) = two_copies::<D>()?;
    town.put_key_file(&old_file)?;
    town.assert_refused(ResidentStartRefusalV1::KeyFileLostOrOld)?;
    town.pull_disk()?;
    town.assert_refused(ResidentStartRefusalV1::KeyFileLostOrOld)
}

/// What the place says to the newest key file, which shows the state that it is
/// in, and then that the old key file is refused there.
fn assert_not_ours<D: Database>(
    town: &mut Town<D>,
    newest: &[u8],
    old_file: &[u8],
    state: ResidentPlaceAnswerV1,
) -> TestResult {
    town.put_key_file(newest)?;
    assert_eq!(town.look()?.answer(), state);
    town.put_key_file(old_file)?;
    town.assert_refused(ResidentStartRefusalV1::CopyNotOurs)
}

fn both_set_back_are_refused_while_the_newer_copy_is_there<D: Database>() -> TestResult {
    let (mut town, old_file, older) = two_copies::<D>()?;
    let newest = town.key_file()?;
    town.put_data(older)?;
    let answering = ResidentPlaceAnswerV1::Confirmed { writable: true };
    assert_not_ours(&mut town, &newest, &old_file, answering)?;
    // No new copy can be made there: its unfinished name is taken.
    let unfinished = town.place().join("resident-keys.v1.copy.new");
    fs::create_dir(&unfinished)?;
    let full = ResidentPlaceAnswerV1::Confirmed { writable: false };
    assert_not_ours(&mut town, &newest, &old_file, full)?;
    fs::remove_dir(&unfinished)?;
    // A place that can only be read fails its check, as one without its mark.
    let away = ResidentPlaceAnswerV1::Away;
    fs::set_permissions(town.place(), Permissions::from_mode(0o500))?;
    assert_not_ours(&mut town, &newest, &old_file, away)?;
    fs::set_permissions(town.place(), Permissions::from_mode(0o700))?;
    fs::remove_file(town.place().join("resident-keys.v1.place"))?;
    assert_not_ours(&mut town, &newest, &old_file, away)
}

fn both_set_back_are_refused_for_a_second_place_set_up_since<D: Database>() -> TestResult {
    let mut town = Town::<D>::create(Some(recovery_key()?))?;
    town.holder()?.make_keys()?;
    let person = entity(1);
    let key_id = town.assign(speech(person))?;
    let old_file = town.key_file()?;
    let id = file_id(&mut town)?;
    let older = Data::<D>::new()?;
    older.assign(key_id, speech(person), false)?;
    older.note_file(id, 1)?;
    town.add_place()?;
    town.copy()?;
    let newest = town.key_file()?;
    town.put_data(older)?;
    let answering = ResidentPlaceAnswerV1::Confirmed { writable: true };
    assert_not_ours(&mut town, &newest, &old_file, answering)
}

fn both_set_back_with_the_second_place_away_overwrite_nothing<D: Database>() -> TestResult {
    let (mut town, old_file, older) = two_copies::<D>()?;
    let newest = town.key_file()?;
    town.put_key_file(&old_file)?;
    town.put_data(older)?;
    town.pull_disk()?;
    town.start()?;
    town.return_disk()?;
    let newer = town.copy_file();
    let look = town.look()?;
    assert_eq!(look.answer(), ResidentPlaceAnswerV1::NotOurs);
    let hold = town.holder()?.status().not_ours_hold;
    assert_eq!(hold, ResidentNotOursHoldV1::On);
    let now = town.tick();
    let refused = town.holder()?.prepare_copy(&look, now).err();
    assert_eq!(refused, Some(ResidentKeyErrorV1::NotWritable));
    let made = town.holder()?.make_kept_out_key(ResidentRoleV1::RoomSpeech);
    assert_eq!(made, Err(ResidentKeyErrorV1::CopyNotOurs));
    assert_eq!(town.copy_file(), newer);
    town.crash()?;
    town.assert_refused(ResidentStartRefusalV1::CopyNotOurs)?;
    // The place that came back could have been written.
    town.put_key_file(&newest)?;
    let answering = ResidentPlaceAnswerV1::Confirmed { writable: true };
    assert_eq!(town.look()?.answer(), answering);
    Ok(())
}

fn a_database_older_than_the_log_reaches_is_refused_at_an_ordinary_start<D: Database>() -> TestResult
{
    let mut town = Town::<D>::new()?;
    let person = entity(1);
    let key_id = town.assign(speech(person))?;
    let id = file_id(&mut town)?;
    let older = Data::<D>::new()?;
    older.assign(key_id, speech(person), false)?;
    older.note_file(id, 1)?;
    let erasure = Erasure::private(person, 1)?;
    town.data.freeze(&erasure)?;
    town.erase_key(&erasure, key_id)?;
    let noted = town.data.noted_number()?.and_then(NonZeroU64::new);
    town.now += YEAR_MICROS;
    let now = town.tick();
    town.holder()?.drop_due_entries(now, noted)?;
    town.assert_logged(&[])?;
    for database in [older, Data::new()?] {
        let right = town.put_data(database)?;
        town.assert_refused(ResidentStartRefusalV1::DatabaseTooOld)?;
        town.put_data(right)?;
    }
    town.crash()?;
    town.start()?;
    town.assert_logged(&[])
}

fn a_host_without_a_backup_starts_deletes_and_refuses_its_old_file<D: Database>() -> TestResult {
    let mut town = Town::<D>::new()?;
    let person = entity(1);
    let key_id = town.assign(speech(person))?;
    let old_file = town.key_file()?;
    let erasure = Erasure::private(person, 1)?;
    town.data.freeze(&erasure)?;
    town.erase_key(&erasure, key_id)?;
    town.crash()?;
    town.start()?;
    assert!(!town.holds(key_id)?);
    town.put_key_file(&old_file)?;
    town.assert_refused(ResidentStartRefusalV1::KeyFileLostOrOld)
}

fn an_old_key_file_never_ends_a_room_without_a_backup<D: Database>() -> TestResult {
    let mut town = Town::<D>::new()?;
    let old_file = town.key_file()?;
    let key_id = town.assign_kept_out(room_speech(ROOM))?;
    town.put_key_file(&old_file)?;
    town.assert_refused(ResidentStartRefusalV1::KeysLost(1))?;
    assert_eq!(town.data.state(key_id)?, ResidentKeyStateV1::Active);
    Ok(())
}

fn a_restore_records_only_the_keys_of_rooms_without_a_backup_as_lost<D: Database>() -> TestResult {
    let mut town = Town::<D>::with_backup()?;
    let kept_out = town.assign_kept_out(room_speech(entity(0x56)))?;
    let in_copy = town.assign(room_speech(ROOM))?;
    town.restore()?;
    let plan = town.start()?;
    assert_eq!(plan.store.lost, [kept_out]);
    let row = town.data.row(kept_out)?;
    assert!(row.lost);
    assert_eq!(row.state, ResidentKeyStateV1::Destroyed);
    assert_in_use(&mut town, &[in_copy])?;
    town.assert_logged(&[])
}

fn a_restore_without_a_key_that_the_copy_should_hold_is_refused<D: Database>() -> TestResult {
    let mut town = Town::<D>::with_backup()?;
    town.assign_kept_out(room_speech(entity(0x56)))?;
    let in_copy = town.assign(room_speech(ROOM))?;
    town.restore()?;
    town.edit_key_file(|file| {
        file.shared.keys.retain(|entry| entry.key.id() != in_copy);
        file.host.handed_out.retain(|id| *id != in_copy);
        file.host.held_keys.retain(|id| *id != in_copy);
    })?;
    town.assert_refused(ResidentStartRefusalV1::KeysLost(1))
}
