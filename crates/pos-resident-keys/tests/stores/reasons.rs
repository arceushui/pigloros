//! The reason of a destruction and the refusals of an assignment, from the
//! holder's ready key to the log entry.

use pos_resident_keys::ResidentFileFactsV1;

use super::*;

on_both!(
    each_key_is_only_in_the_entry_of_its_own_reason,
    a_retention_end_leaves_a_key_pending_for_an_erasure_to_that_entry,
    a_pending_row_without_a_valid_reason_is_refused_unless_the_log_names_it,
    a_frozen_request_without_its_time_is_refused_unless_the_log_has_it,
    a_key_refused_for_an_erasure_stays_ready_for_another_try,
    no_key_is_assigned_to_an_ended_grant_an_ended_room_or_an_erased_id,
);

const PERSON: EntityId = entity(1);

/// The retention ending of a room, as its log entry.
const fn retention(room: EntityId, key_ids: Vec<[u8; 16]>) -> ResidentDeletionV1 {
    ResidentDeletionV1::RetentionEnded { room, key_ids }
}

/// Keys that are to be destroyed, each for its own reason, and the entries
/// that their rows call for.
fn pending_keys<D: Database>(
    town: &mut Town<D>,
) -> TestResult<(Vec<[u8; 16]>, Vec<ResidentDeletionV1>)> {
    let [closed, third] = [0x56, 0x57].map(entity);
    let erased = town.assign(speech(PERSON))?;
    let withdrawn = town.data.grant(PERSON, ROOM)?;
    let granted = town.assign(withdrawn.memory())?;
    // This grant's key stays `active`, as a crash leaves it.
    let crashed = town.data.grant(PERSON, third)?;
    let left_active = town.assign(crashed.memory())?;
    let speaking = ResidentKeyAssignmentV1::PersonSpeech {
        room: closed,
        person: PERSON,
    };
    let waiting = town.assign(speaking)?;
    let room_key = town.assign(room_speech(closed))?;

    let later = Erasure::private(PERSON, 2)?;
    town.data.freeze(&later)?;
    town.data.revoke(&withdrawn)?;
    town.data.port().begin_resident_key_destruction(
        granted,
        ResidentDestructionReasonV1::GrantEnding(withdrawn.given),
    )?;
    town.data.revoke(&crashed)?;
    for key_id in [erased, waiting] {
        town.data
            .port()
            .begin_resident_key_destruction(key_id, later.reason())?;
    }
    town.data.port().end_resident_room_retention(closed)?;
    let entries = vec![
        later.deletion(&[erased, waiting]),
        withdrawn.ending(Some(granted)),
        crashed.ending(Some(left_active)),
        retention(closed, vec![room_key]),
    ];
    let keys = vec![erased, granted, left_active, waiting, room_key];
    Ok((keys, entries))
}

fn each_key_is_only_in_the_entry_of_its_own_reason<D: Database>() -> TestResult {
    let mut town = Town::<D>::new()?;
    let earlier = Erasure::private(PERSON, 1)?;
    town.data.freeze(&earlier)?;
    let time = town.data.frozen_time(&earlier)?;
    town.destroy(earlier.deletion(&[]), time)?;
    town.data.finish(&earlier)?;
    let (keys, mut entries) = pending_keys(&mut town)?;
    entries.push(earlier.deletion(&[]));

    town.crash()?;
    town.start()?;
    town.assert_logged(&entries)?;
    for key_id in &keys {
        assert_eq!(town.data.state(*key_id)?, ResidentKeyStateV1::Destroyed);
        assert!(!town.holds(*key_id)?);
    }
    town.crash()?;
    town.start()?;
    town.assert_logged(&entries)
}

fn a_retention_end_leaves_a_key_pending_for_an_erasure_to_that_entry<D: Database>() -> TestResult {
    let mut town = Town::<D>::new()?;
    let waiting = town.assign(speech(PERSON))?;
    let room_key = town.assign(room_speech(ROOM))?;
    let erasure = Erasure::private(PERSON, 1)?;
    town.data.freeze(&erasure)?;
    town.data
        .port()
        .begin_resident_key_destruction(waiting, erasure.reason())?;
    let ending = town.data.port().end_resident_room_retention(ROOM)?;
    let mut both = vec![waiting, room_key];
    both.sort_unstable();
    assert_eq!(ending.keys, both);

    town.crash()?;
    town.start()?;
    town.assert_logged(&[
        erasure.deletion(&[waiting]),
        retention(ROOM, vec![room_key]),
    ])?;
    assert_eq!(town.data.state(waiting)?, ResidentKeyStateV1::Destroyed);
    assert_eq!(town.data.state(room_key)?, ResidentKeyStateV1::Destroyed);
    Ok(())
}

/// What the start check refuses a Gateway without a backup for.
fn refusal(
    file: &ResidentFileFactsV1,
    store: &ResidentStartFactsV1,
) -> Option<ResidentStartRefusalV1> {
    let file = ResidentFileStateV1::Read(file.clone());
    check_start(GATEWAY, &file, None, store).err()
}

/// The store never writes such a row, so real facts are altered here.
fn a_pending_row_without_a_valid_reason_is_refused_unless_the_log_names_it<D: Database>(
) -> TestResult {
    let mut town = Town::<D>::new()?;
    let key_id = town.assign(room_speech(ROOM))?;
    town.data.port().end_resident_room_retention(ROOM)?;
    let unlogged = town.holder()?.facts();
    let store = town.data.facts()?;
    assert_eq!(refusal(&unlogged, &store), None);

    let mut without_reason = store.clone();
    let mut other_room = store.clone();
    let mut without_ending = store;
    let elsewhere = ResidentDestructionReasonV1::RetentionEnding(entity(0x99));
    for row in &mut without_reason.keys {
        row.reason = None;
    }
    for row in &mut other_room.keys {
        row.reason = Some(elsewhere);
    }
    without_ending.retentions.clear();
    let damaged = [without_reason, other_room, without_ending];
    for facts in &damaged {
        let found = refusal(&unlogged, facts);
        assert_eq!(found, Some(ResidentStartRefusalV1::ResidentStoreDamaged));
    }

    town.log(retention(ROOM, vec![key_id]), micros(5))?;
    let logged = town.holder()?.facts();
    for facts in &damaged {
        assert_eq!(refusal(&logged, facts), None);
    }
    Ok(())
}

/// The store gives every freeze its time, so the time is taken out of real
/// facts here.
fn a_frozen_request_without_its_time_is_refused_unless_the_log_has_it<D: Database>() -> TestResult {
    let mut town = Town::<D>::new()?;
    let erasure = Erasure::private(PERSON, 1)?;
    town.data.freeze(&erasure)?;
    let mut store = town.data.facts()?;
    for stored in &mut store.erasures {
        stored.time = None;
    }
    let damaged = Some(ResidentStartRefusalV1::ResidentStoreDamaged);
    assert_eq!(refusal(&town.holder()?.facts(), &store), damaged);
    let missing = ResidentFileStateV1::Missing;
    // The store has noted a key file, which is gone.
    assert_eq!(check_start(GATEWAY, &missing, None, &store).err(), damaged);
    let mut never_had_a_file = store.clone();
    never_had_a_file.files.clear();
    let checked = check_start(GATEWAY, &missing, None, &never_had_a_file);
    assert!(matches!(checked, Ok(None)));

    town.log(erasure.deletion(&[]), micros(5))?;
    assert_eq!(refusal(&town.holder()?.facts(), &store), None);
    Ok(())
}

fn a_key_refused_for_an_erasure_stays_ready_for_another_try<D: Database>() -> TestResult {
    let mut town = Town::<D>::new()?;
    let key_id = town.take(ResidentRoleV1::PersonSpeech)?;
    let seen = town.data.highest_time()?;
    let erasure = Erasure::private(PERSON, 1)?;
    town.data.freeze(&erasure)?;
    let erased_since = Err(ResidentKeyStoreErrorV1::ErasedSince);
    let refused = town.data.assign_at(key_id, speech(PERSON), seen);
    assert_eq!(refused, erased_since);
    town.data.finish(&erasure)?;
    let refused = town.data.assign_at(key_id, speech(PERSON), seen);
    assert_eq!(refused, erased_since);
    town.holder()?.give_back(key_id);
    assert_eq!(town.take(ResidentRoleV1::PersonSpeech)?, key_id);

    // A caller that begins after the freeze gets the key, which that erasure
    // doesn't cover.
    let fresh = town.data.highest_time()?;
    town.data.assign_at(key_id, speech(PERSON), fresh)?;
    town.holder()?.mark_handed_out(key_id)?;
    let covered = town
        .data
        .port()
        .begin_resident_key_destruction(key_id, erasure.reason());
    assert_eq!(covered, Err(ResidentKeyStoreErrorV1::NoDestructionReason));

    let room_key = town.take(ResidentRoleV1::RoomSpeech)?;
    let unread = micros(fresh.as_micros() + 1);
    let refused = town.data.assign_at(room_key, room_speech(ROOM), unread);
    assert_eq!(refused, Err(ResidentKeyStoreErrorV1::TimeNotRead));
    town.crash()?;
    town.start()?;
    assert_eq!(town.data.state(key_id)?, ResidentKeyStateV1::Active);
    assert!(town.usable(key_id)?);
    Ok(())
}

fn no_key_is_assigned_to_an_ended_grant_an_ended_room_or_an_erased_id<D: Database>() -> TestResult {
    let mut town = Town::<D>::new()?;
    let grant = town.data.grant(PERSON, ROOM)?;
    town.data.revoke(&grant)?;
    let memory = town.take(ResidentRoleV1::Memory)?;
    let seen = town.data.highest_time()?;
    let ended = Err(ResidentKeyStoreErrorV1::GrantEnded);
    assert_eq!(town.data.assign_at(memory, grant.memory(), seen), ended);
    // Also once the ending's log entry is written.
    town.destroy(grant.ending(None), seen)?;
    assert_eq!(town.data.assign_at(memory, grant.memory(), seen), ended);

    let closed = entity(0x56);
    let old = town.assign(room_speech(closed))?;
    town.data.port().end_resident_room_retention(closed)?;
    let fresh = town.take(ResidentRoleV1::RoomSpeech)?;
    let seen = town.data.highest_time()?;
    let refused = town.data.assign_at(fresh, room_speech(closed), seen);
    assert_eq!(refused, Err(ResidentKeyStoreErrorV1::RetentionEnded));

    // The id of an erased row is never accepted again.
    town.destroy(retention(closed, vec![old]), seen)?;
    town.data.port().finish_resident_key_destruction(old)?;
    town.data.port().erase_resident_key(old)?;
    let refused = town.data.assign_at(old, room_speech(ROOM), seen);
    assert_eq!(refused, Err(ResidentKeyStoreErrorV1::Conflict));

    town.crash()?;
    town.start()?;
    for key_id in [memory, fresh, old] {
        assert!(town.data.port().resident_key(key_id)?.is_none());
    }
    Ok(())
}
