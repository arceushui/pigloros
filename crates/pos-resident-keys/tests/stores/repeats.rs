//! Erasures that an older database has to repeat, ids that are frozen twice
//! and notes that a crash left.

use super::*;

on_both!(
    an_id_frozen_again_keeps_the_logs_time_and_closes_the_routes,
    a_rejected_old_request_leaves_the_note_until_the_person_asks_again,
    a_noted_erasure_stays_noted_and_askable_until_it_is_repeated,
    a_log_time_from_another_database_repeats_nothing,
    only_a_later_receipted_erasure_of_the_person_and_class_repeats,
    an_erasure_without_a_time_repeats_nothing,
    a_note_left_by_a_crash_after_the_receipt_is_taken_away,
    an_erasure_frozen_before_the_note_repeats_once_it_has_its_receipt,
    an_erasure_that_the_confirmed_copy_holds_is_noted_as_logged,
);

const PERSON: EntityId = entity(1);

/// A town that erased a person, and its database as it was before that.
struct Erased<D> {
    town: Town<D>,
    older: Data<D>,
    erasure: Erasure,
    key_id: [u8; 16],
}

fn erased<D: Database>() -> TestResult<Erased<D>> {
    let mut town = Town::<D>::new()?;
    let key_id = town.assign(speech(PERSON))?;
    let id = town.holder()?.facts().file_id;
    let older = Data::<D>::new()?;
    older.note_file(id, 1)?;
    older.assign(key_id, speech(PERSON), false)?;
    let erasure = Erasure::private(PERSON, 1)?;
    town.data.clock.set(500);
    town.data.freeze(&erasure)?;
    town.erase_key(&erasure, key_id)?;
    town.data.finish(&erasure)?;
    Ok(Erased {
        town,
        older,
        erasure,
        key_id,
    })
}

/// The time and keys of each log entry of an erasure.
fn entries<D: Database>(
    town: &mut Town<D>,
    erasure: &Erasure,
) -> TestResult<Vec<(WallTime, Vec<[u8; 16]>)>> {
    let log = town.holder()?.facts().log;
    Ok(log
        .into_iter()
        .filter_map(|fact| match fact.entry.deletion {
            ResidentDeletionV1::Erasure {
                key_ids,
                request_digest,
                ..
            } if request_digest == erasure.request() => Some((fact.entry.time, key_ids)),
            _ => None,
        })
        .collect())
}

/// Gives the erased person a new permission and withdraws it, and puts the
/// older database in place with another clock.
fn withdraw_and_set_back<D: Database>(
    town: &mut Town<D>,
    older: Data<D>,
    reading: u64,
) -> TestResult {
    let grant = town.data.grant(PERSON, ROOM)?;
    town.data.clock.set(600);
    town.data.revoke(&grant)?;
    let ended = town.data.facts()?.ended_grants;
    let ended = ended.first().ok_or("no ended grant")?.time;
    town.destroy(grant.ending(None), ended)?;
    town.put_data(older)?;
    town.data.clock.set(reading);
    Ok(())
}

fn an_id_frozen_again_keeps_the_logs_time_and_closes_the_routes<D: Database>() -> TestResult {
    for reading in [10, 9_000_000] {
        let Erased {
            mut town,
            older,
            erasure,
            key_id,
        } = erased::<D>()?;
        withdraw_and_set_back(&mut town, older, reading)?;
        town.start()?;
        assert_eq!(town.data.state(key_id)?, ResidentKeyStateV1::Destroyed);
        assert_eq!(town.data.noted_repeats()?, [erasure.request()]);
        assert_eq!(town.data.withdrawn_persons()?, [PERSON]);

        // Frozen again, without its receipt yet.
        town.data.freeze(&erasure)?;
        town.start()?;
        assert_eq!(town.data.noted_repeats()?, [erasure.request()]);
        let again = town.data.frozen_time(&erasure)?;
        assert_ne!(again, micros(500));
        town.destroy(erasure.deletion(&[]), again)?;
        assert_eq!(town.data.withdrawn_persons()?, []);

        town.data.finish(&erasure)?;
        town.start()?;
        assert_eq!(town.data.noted_repeats()?, []);
        town.crash()?;
        town.start()?;
        assert_eq!(town.data.noted_repeats()?, []);
        assert_eq!(town.data.withdrawn_persons()?, []);
        let logged = entries(&mut town, &erasure)?;
        assert_eq!(logged, [(micros(500), vec![key_id])], "{reading}");
    }
    Ok(())
}

fn a_rejected_old_request_leaves_the_note_until_the_person_asks_again<D: Database>() -> TestResult {
    let Erased {
        mut town,
        older,
        erasure,
        ..
    } = erased::<D>()?;
    // The older database holds the request as submitted.
    older.submit(&erasure)?;
    town.put_data(older)?;
    town.start()?;
    assert_eq!(town.data.noted_repeats()?, [erasure.request()]);
    town.data.reject(&erasure)?;
    town.crash()?;
    town.start()?;
    assert_eq!(town.data.noted_repeats()?, [erasure.request()]);

    let asked = Erasure::private(PERSON, 2)?;
    town.data.freeze(&asked)?;
    town.data.finish(&asked)?;
    town.start()?;
    assert_eq!(town.data.noted_repeats()?, []);
    town.crash()?;
    town.start()?;
    assert_eq!(town.data.noted_repeats()?, []);
    Ok(())
}

/// What a start would let someone ask for, had the Local Principal named the
/// person. This setup has no Local Principal, so it is added to real facts.
fn askable<D: Database>(town: &mut Town<D>) -> TestResult<Vec<ErasureReferenceV1>> {
    let file = ResidentFileStateV1::Read(town.holder()?.facts());
    let query = resident_start_query(GATEWAY, &file, None);
    let mut store = town.data.port().resident_start_facts(&query)?;
    store.principal_actors = vec![PERSON];
    let plan = check_start(GATEWAY, &file, None, &store)?.ok_or("nothing to start")?;
    Ok(plan.askable)
}

fn a_noted_erasure_stays_noted_and_askable_until_it_is_repeated<D: Database>() -> TestResult {
    let Erased {
        mut town,
        older,
        erasure,
        ..
    } = erased::<D>()?;
    town.put_data(older)?;
    town.start()?;
    // The host stops before anyone asks.
    town.crash()?;
    assert_eq!(askable(&mut town)?, [erasure.request()]);
    let second = town.start()?;
    assert!(second.store.repeats.is_empty());
    assert!(second.repeated.is_empty());
    assert_eq!(town.data.noted_repeats()?, [erasure.request()]);

    let asked = Erasure::private(PERSON, 2)?;
    town.data.freeze(&asked)?;
    town.data.finish(&asked)?;
    assert_eq!(askable(&mut town)?, []);
    let third = town.start()?;
    assert_eq!(third.repeated, [erasure.request()]);
    Ok(())
}

/// A database that froze an erasure at 50 and was put away before it was
/// logged, and the town's life in an older one until that database is back.
struct Returned<D> {
    town: Town<D>,
    third: Erasure,
    first: Erasure,
    spare: [u8; 16],
}

fn returned<D: Database>() -> TestResult<Returned<D>> {
    let mut town = Town::<D>::new()?;
    let id = town.holder()?.facts().file_id;
    // A crash left this key's row without its mark.
    let spare = town.take(ResidentRoleV1::PersonSpeech)?;
    town.data.assign(spare, speech(PERSON), false)?;
    let third = Erasure::private(PERSON, 3)?;
    town.data.clock.set(50);
    town.data.freeze(&third)?;
    town.data
        .port()
        .begin_resident_key_destruction(spare, third.reason())?;

    let older = Data::<D>::new()?;
    older.note_file(id, 1)?;
    let away = town.put_data(older)?;
    town.crash()?;
    town.start()?;
    let first = Erasure::private(PERSON, 1)?;
    town.data.clock.set(100);
    town.data.freeze(&first)?;
    let time = town.data.frozen_time(&first)?;
    town.destroy(first.deletion(&[]), time)?;
    let grant = town.data.grant(PERSON, ROOM)?;
    town.data.clock.set(110);
    town.data.revoke(&grant)?;
    town.destroy(grant.ending(None), micros(110))?;
    town.data.clock.set(120);
    town.data.freeze(&third)?;
    let time = town.data.frozen_time(&third)?;
    town.destroy(third.deletion(&[]), time)?;

    town.put_data(away)?;
    town.data.finish(&third)?;
    town.crash()?;
    Ok(Returned {
        town,
        third,
        first,
        spare,
    })
}

fn a_log_time_from_another_database_repeats_nothing<D: Database>() -> TestResult {
    let Returned {
        mut town,
        third,
        first,
        spare,
    } = returned::<D>()?;
    town.start()?;
    // By the log's time the third would repeat the first; by its own it
    // doesn't.
    assert_eq!(town.data.noted_repeats()?, [first.request()]);
    assert_eq!(town.data.withdrawn_persons()?, []);
    assert_eq!(town.data.state(spare)?, ResidentKeyStateV1::Destroyed);
    assert!(!town.holds(spare)?);
    // The file opens with both entries of the id, and they tell the log's time.
    town.crash()?;
    town.start()?;
    let logged = entries(&mut town, &third)?;
    let expected = [(micros(120), Vec::new()), (micros(120), vec![spare])];
    assert_eq!(logged, expected);
    Ok(())
}

fn only_a_later_receipted_erasure_of_the_person_and_class_repeats<D: Database>() -> TestResult {
    let mut town = Town::<D>::new()?;
    let id = town.holder()?.facts().file_id;
    let earlier = Erasure::private(PERSON, 9)?;
    let logged = Erasure::private(PERSON, 1)?;
    for (erasure, reading) in [(&earlier, 100), (&logged, 500)] {
        town.data.clock.set(reading);
        town.data.freeze(erasure)?;
        let time = town.data.frozen_time(erasure)?;
        town.destroy(erasure.deletion(&[]), time)?;
        town.data.finish(erasure)?;
    }
    let older = Data::<D>::new()?;
    older.note_file(id, 1)?;
    older.clock.set(100);
    older.freeze(&earlier)?;
    older.finish(&earlier)?;
    town.put_data(older)?;
    town.start()?;
    assert_eq!(town.data.noted_repeats()?, [logged.request()]);

    // Another class, another person and one without a receipt don't count.
    let class = ResidentErasureClassV1::ConsentedSharedData;
    let shared = Erasure::new(PERSON, 2, class)?;
    let foreign = Erasure::private(entity(2), 3)?;
    for erasure in [&shared, &foreign] {
        town.data.freeze(erasure)?;
        town.data.finish(erasure)?;
    }
    let unfinished = Erasure::private(PERSON, 4)?;
    town.data.freeze(&unfinished)?;
    town.start()?;
    assert_eq!(town.data.noted_repeats()?, [logged.request()]);
    let ended = town
        .data
        .port()
        .end_resident_erasure_to_repeat(logged.request());
    assert_eq!(ended, Err(ResidentKeyStoreErrorV1::NotRepeated));

    town.data.finish(&unfinished)?;
    let plan = town.start()?;
    assert_eq!(plan.repeated, [logged.request()]);
    assert_eq!(town.data.noted_repeats()?, []);
    town.crash()?;
    let again = town.start()?;
    assert!(again.store.repeats.is_empty());
    assert_eq!(town.data.noted_repeats()?, []);
    Ok(())
}

/// The store's facts always give a frozen request its time, so the time is
/// taken out of real facts here.
fn an_erasure_without_a_time_repeats_nothing<D: Database>() -> TestResult {
    let mut town = Town::<D>::new()?;
    let logged = Erasure::private(PERSON, 1)?;
    let later = Erasure::private(PERSON, 2)?;
    for (erasure, reading) in [(&logged, 500), (&later, 600)] {
        town.data.clock.set(reading);
        town.data.freeze(erasure)?;
        let time = town.data.frozen_time(erasure)?;
        town.destroy(erasure.deletion(&[]), time)?;
    }
    let older = Data::<D>::new()?;
    older.clock.set(600);
    older.freeze(&later)?;
    older.finish(&later)?;
    town.put_data(older)?;

    let file = ResidentFileStateV1::Read(town.holder()?.facts());
    let query = resident_start_query(GATEWAY, &file, None);
    let mut store = town.data.port().resident_start_facts(&query)?;
    let timed = check_start(GATEWAY, &file, None, &store)?.ok_or("nothing to start")?;
    assert!(timed.store.repeats.is_empty());
    for erasure in &mut store.erasures {
        erasure.time = None;
    }
    let untimed = check_start(GATEWAY, &file, None, &store)?.ok_or("nothing to start")?;
    let noted: Vec<ErasureReferenceV1> = untimed
        .store
        .repeats
        .iter()
        .map(|note| note.identity.request)
        .collect();
    assert_eq!(noted, [logged.request()]);
    Ok(())
}

fn a_note_left_by_a_crash_after_the_receipt_is_taken_away<D: Database>() -> TestResult {
    let Erased {
        mut town,
        older,
        erasure,
        ..
    } = erased::<D>()?;
    town.put_data(older)?;
    town.start()?;
    let asked = Erasure::private(PERSON, 2)?;
    town.data.freeze(&asked)?;
    town.data.finish(&asked)?;
    // The process ends before the note is taken away.
    town.start_until(Stop::Rows)?;
    assert_eq!(town.data.noted_repeats()?, [erasure.request()]);
    town.crash()?;
    let plan = town.start()?;
    assert_eq!(plan.repeated, [erasure.request()]);
    assert_eq!(town.data.noted_repeats()?, []);
    let again = town.start()?;
    assert!(again.store.repeats.is_empty());
    assert_eq!(town.data.noted_repeats()?, []);
    Ok(())
}

fn an_erasure_frozen_before_the_note_repeats_once_it_has_its_receipt<D: Database>() -> TestResult {
    let Erased {
        mut town,
        older,
        erasure,
        ..
    } = erased::<D>()?;
    // Frozen after the logged one, and before the note.
    let asked = Erasure::private(PERSON, 2)?;
    older.clock.set(900);
    older.freeze(&asked)?;
    town.put_data(older)?;
    town.start()?;
    assert_eq!(town.data.noted_repeats()?, [erasure.request()]);
    town.data.finish(&asked)?;
    let plan = town.start()?;
    assert_eq!(plan.repeated, [erasure.request()]);
    assert_eq!(town.data.noted_repeats()?, []);
    town.start()?;
    assert_eq!(town.data.noted_repeats()?, []);
    Ok(())
}

fn an_erasure_that_the_confirmed_copy_holds_is_noted_as_logged<D: Database>() -> TestResult {
    let mut town = Town::<D>::with_backup()?;
    let key_id = town.assign(speech(PERSON))?;
    town.copy()?;
    let id = town.holder()?.facts().file_id;
    let confirmed = town.holder()?.status().confirmed_number;
    let older = Data::<D>::new()?;
    older.note_file(id, confirmed.ok_or("no copy")?)?;
    older.assign(key_id, speech(PERSON), false)?;
    let erasure = Erasure::private(PERSON, 1)?;
    town.data.freeze(&erasure)?;
    town.erase_key(&erasure, key_id)?;
    town.copy()?;

    older.freeze(&erasure)?;
    town.put_data(older)?;
    let copy = town.copy_file();
    let plan = town.start()?;
    assert!(plan.file.actions.log.is_empty());
    let logged: Vec<ErasureReferenceV1> = plan
        .store
        .file
        .logged_erasures
        .iter()
        .map(|logged| logged.request)
        .collect();
    assert_eq!(logged, [erasure.request()]);
    let erasures = town.data.facts()?.erasures;
    assert!(erasures.iter().all(|stored| stored.logged));
    assert_eq!(town.data.state(key_id)?, ResidentKeyStateV1::Destroyed);
    let look = town.look()?;
    let now = town.tick();
    let job = town.holder()?.prepare_copy(&look, now)?;
    assert!(job.is_none());
    assert_eq!(town.copy_file(), copy);
    Ok(())
}
