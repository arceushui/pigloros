//! Starting again: what a new file keeps, what refuses it and what it logs.

use pos_core::{
    ResidentDestructionReasonV1, ResidentEndedGrantV1, ResidentErasureIdentityV1,
    ResidentGrantStandingV1, ResidentPersonRecordStateV1, ResidentPersonRecordV1,
    ResidentStoredErasureV1,
};

use super::copy::{copy, copy_path, look, place, placed, put, set_up, with_place};
use super::*;
use crate::{ResidentNewFileV1, ResidentRegistryActionV1, ResidentStartedAgainV1};

const NEW_KEY: [u8; 32] = [0xd2; 32];

fn new_key_file() -> Zeroizing<[u8; 32]> {
    Zeroizing::new(NEW_KEY)
}

/// A new file for a host that has the usual file key.
const fn new_file(recovery: Option<ResidentRecoveryPublicKeyV1>) -> ResidentNewFileV1<'static> {
    ResidentNewFileV1 {
        new_file_key: &NEW_KEY,
        present_file_key: Some(&FILE_KEY),
        recovery,
    }
}

fn grant(number: u8) -> ResidentGrantRefV1 {
    ResidentGrantRefV1 {
        timeline: TimelineId::from_ulid(Ulid::from_bytes([0x88; 16])),
        event: EventId::from_ulid(Ulid::from_bytes([number; 16])),
    }
}

fn identity(
    request: u8,
) -> std::result::Result<ResidentErasureIdentityV1, pos_core::ErasureErrorV1> {
    let erasure_id = Ulid::from_bytes([request; 16]);
    pos_core::local_erasure_request_v1(erasure_id).map(|digest| ResidentErasureIdentityV1 {
        request: digest,
        erasure_id,
        person: person(),
        class: ResidentErasureClassV1::PrivateSubjectData,
    })
}

pub(super) fn stored(
    request: u8,
    time: WallTime,
) -> std::result::Result<ResidentStoredErasureV1, pos_core::ErasureErrorV1> {
    identity(request).map(|identity| ResidentStoredErasureV1 {
        identity,
        time: Some(time),
        receipt: false,
        logged: false,
    })
}

fn ended(number: u8, time: WallTime) -> ResidentEndedGrantV1 {
    ResidentEndedGrantV1 {
        grant: grant(number),
        room: room(),
        person: person(),
        grant_digest: Hash::from_bytes([0xaa; 32]),
        cause: ResidentEndCauseV1::Revoked,
        time,
        logged: true,
    }
}

fn memory(number: u8) -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::Memory {
        room: room(),
        person: person(),
        grant: grant(number),
        grant_digest: Hash::from_bytes([0xaa; 32]),
    }
}

/// What the store records after starting again.
fn record_lost(store: &mut ResidentStartFactsV1, started: &ResidentStartedAgainV1) {
    let with_registry = started.with_registry.iter().map(|action| action.key_id);
    let lost: BTreeSet<[u8; 16]> = started.lost.iter().copied().chain(with_registry).collect();
    for row in &mut store.keys {
        if lost.contains(&row.key_id) {
            row.state = ResidentKeyStateV1::Destroyed;
            row.lost = true;
        }
    }
    // The one person key's registry record follows its row.
    if !started.with_registry.is_empty() {
        for record in &mut store.person_records {
            record.state = ResidentPersonRecordStateV1::Destroyed;
        }
    }
}

/// Each log entry's number and time, in the order of the times.
fn logged(holder: &ResidentKeyHolder) -> Vec<(u64, WallTime)> {
    let mut entries: Vec<(u64, WallTime)> = holder
        .facts()
        .log
        .iter()
        .map(|fact| (fact.entry.number, fact.entry.time))
        .collect();
    entries.sort_by_key(|(number, time)| (*number, time.as_micros()));
    entries
}

const fn time(micros: u64) -> WallTime {
    WallTime::from_micros(micros)
}

#[test]
fn it_keeps_the_keys_that_an_active_row_assigns_and_no_others() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let kept = handed_out(&mut holder, ROOM)?;
    let pending = handed_out(&mut holder, MEMORY)?;
    let spare = holder.take_ready(ROOM)?.ok_or("no key")?;
    let outside = holder.make_kept_out_key(ROOM)?;
    holder.mark_handed_out(outside)?;
    let before = holder.facts();
    let sealed = holder.with_keys(&[kept], |keys| keys.seal(1, b"record", b"words"))??;
    let (gone, person_gone) = ([3; 16], [4; 16]);
    let speech_of_a_person = ResidentKeyAssignmentV1::PersonSpeech {
        room: room(),
        person: person(),
    };
    let mut waiting = row(
        pending,
        speech_of_a_person,
        ResidentKeyStateV1::DestructionPending,
    );
    waiting.reason = Some(ResidentDestructionReasonV1::Erasure(identity(1)?.request));
    let mut outside_row = active(outside);
    outside_row.kept_out_of_copy = true;
    let person_row = row(
        person_gone,
        ResidentKeyAssignmentV1::PersonData {
            person: person(),
            epoch: 1,
        },
        ResidentKeyStateV1::Active,
    );
    let mut store = store_with(vec![
        active(kept),
        waiting,
        outside_row,
        active(gone),
        person_row,
    ]);
    store.erasures = vec![stored(1, now())?];
    store.person_records = vec![ResidentPersonRecordV1 {
        person: Some(person()),
        epoch: 1,
        state: ResidentPersonRecordStateV1::Active,
    }];

    let started = holder.start_again(&store, 0, days(1))?;
    assert_eq!(started.lost, [gone]);
    let expected = ResidentRegistryActionV1 {
        key_id: person_gone,
        lost: true,
        log_entry: None,
    };
    assert_eq!(started.with_registry, [expected]);
    let debug = format!("{started:?}");
    assert_eq!(
        debug,
        "ResidentStartedAgainV1 { lost: 1, with_registry: 1 }"
    );
    let facts = holder.facts();
    assert_ne!(facts.file_id, before.file_id);
    assert_eq!((facts.number, facts.dropped_through), (1, 0));
    assert_eq!(ids(&facts), sorted(vec![kept, outside]));
    assert!(facts.keys.iter().all(|key| key.handed_out));
    let kept_out = |id| {
        facts
            .keys
            .iter()
            .any(|key| key.key_id == id && key.kept_out_of_copy)
    };
    assert!(kept_out(outside) && !kept_out(kept));
    assert_eq!(logged(&holder), [(1, now())]);
    assert!(facts.log[0].held && facts.stands_in && !facts.backup && !facts.just_restored);
    assert_eq!(holder.content.host.first_held[0].time, days(1));
    assert_eq!(
        holder.with_keys(&[kept], |_| ()),
        Err(ResidentKeyErrorV1::NotStarted)
    );
    assert_eq!(holder.take_ready(ROOM), Err(ResidentKeyErrorV1::NotStarted));

    record_lost(&mut store, &started);
    let plan = host_starts(&mut holder, &store, None)?;
    assert_eq!(plan.store.destroyed, [pending]);
    assert!(plan.store.lost.is_empty());
    let opened = holder.with_keys(&[kept], |keys| keys.open(&sealed.bytes, 1, b"record"))??;
    assert_eq!(opened.plaintext.as_slice(), b"words");
    for destroyed in [pending, spare] {
        assert_eq!(
            holder.with_keys(&[destroyed], |_| ()),
            Err(ResidentKeyErrorV1::UnknownKey)
        );
    }
    // The reservation of the old file is gone with its keys.
    assert!(holder.reserved.is_empty());
    Ok(())
}

#[test]
fn a_key_that_the_new_log_names_stays_out() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let key_id = handed_out(&mut holder, MEMORY)?;
    let mut store = store_with(vec![row(key_id, memory(2), ResidentKeyStateV1::Active)]);
    store.ended_grants = vec![ended(2, now())];
    let started = holder.start_again(&store, 0, now())?;
    assert_eq!(started, ResidentStartedAgainV1::default());
    assert!(holder.facts().keys.is_empty());
    assert_eq!(holder.facts().log.len(), 1);
    store.log_grants = vec![ResidentGrantStandingV1::Ended];
    let plan = host_starts(&mut holder, &store, None)?;
    assert_eq!(plan.store.destroyed, [key_id]);
    Ok(())
}

#[test]
fn with_a_backup_no_deletion_is_final_until_a_new_copy_is_confirmed() -> TestResult {
    for changed in [false, true] {
        let state = state()?;
        let place = place()?;
        let mut holder = with_place(&state, &place)?;
        let kept = handed_out(&mut holder, ROOM)?;
        let code = holder.content.shared.check_code.ok_or("no code")?;
        holder.enter_check_code(code, &[])?;
        holder.destroy(erasure(1, Vec::new())?, now(), now())?;
        copy(&mut holder, now())?.ok_or("not confirmed")?;
        let checking_key = holder.status().checking_key;
        let old_copy = fs::read(copy_path(&place))?;
        let store = store_with(vec![active(kept)]);

        let started = holder.start_again(&store, 0, days(1))?;
        assert_eq!(started, ResidentStartedAgainV1::default());
        assert!(
            holder.content.shared.check_code == Some(code),
            "the check code differs"
        );
        let status = holder.status();
        assert!(status.check_code_entered);
        assert!(
            status.checking_key == checking_key,
            "the checking key differs"
        );
        assert!(status.receipt == ResidentReceiptStateV1::NoCopy);
        assert_eq!(status.confirmed_number, None);
        assert_eq!(status.next_copy_try, Some(WallTime::from_micros(0)));
        let begun = &holder.content.host.begun_copies;
        assert_eq!(begun.len(), 1);
        assert_eq!(begun[0].number, 1);
        assert!(holder.content.host.first_held.is_empty());
        assert!(!holder.facts().stands_in);

        let plan = host_starts(&mut holder, &store, None)?;
        assert_eq!(plan.store.file.file.number, None);
        // The kept key goes on working before the first new copy.
        assert!(holder.with_keys(&[kept], |_| ()).is_ok());
        if changed {
            let after = holder.destroy(erasure(2, Vec::new())?, days(1), days(1))?;
            assert_eq!(after, None);
        }
        let deletions = if changed { 2 } else { 1 };
        assert_eq!(holder.status().deletions_not_final, deletions);

        // The old copy isn't overwritten; the operator removes it.
        let looked = look(&mut holder, days(1))?;
        assert_eq!(looked.answer(), ResidentPlaceAnswerV1::NotOurs);
        assert!(holder.prepare_copy(&looked, days(1)).is_err());
        assert!(fs::read(copy_path(&place))? == old_copy, "the copy differs");
        fs::remove_file(copy_path(&place))?;
        let looked = look(&mut holder, days(2))?;
        let job = holder.prepare_copy(&looked, days(2))?.ok_or("no job")?;
        assert_eq!(holder.content.host.begun_copies.len(), 1, "{changed}");
        holder.confirm(&job.run(), days(2))?;
        assert!(holder.content.host.begun_copies.is_empty());
        assert_eq!(holder.status().deletions_not_final, 0);
    }
    Ok(())
}

#[test]
fn it_is_refused_for_an_old_database_and_then_for_unknown_keys() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let known = handed_out(&mut holder, ROOM)?;
    handed_out(&mut holder, MEMORY)?;
    let mut next = holder.content.clone();
    next.shared.dropped_through = holder.content.shared.number;
    holder.commit(next, holder.not_older_than(&[])?)?;
    let facts = holder.facts();
    let dropped = facts.dropped_through;
    let too_old = ResidentKeyErrorV1::Start(ResidentStartRefusalV1::DatabaseTooOld);
    for files in [
        Vec::new(),
        vec![noted(facts.file_id, dropped - 1)],
        vec![noted([9; 16], dropped)],
    ] {
        let mut store = store_with(Vec::new());
        store.files = files;
        assert_eq!(holder.start_again(&store, 0, now()), Err(too_old));
        assert_eq!(holder.destroy_unknown(&store), Err(too_old));
        assert_eq!(holder.facts(), facts);
    }
    let mut store = store_with(vec![active(known)]);
    store.files = vec![noted(facts.file_id, dropped)];
    let unknown = ResidentKeyErrorV1::Start(ResidentStartRefusalV1::UnknownHandedOutKeys(1));
    assert_eq!(holder.start_again(&store, 0, now()), Err(unknown));
    assert_eq!(
        unknown.to_string(),
        "1 handed-out resident keys have no row"
    );
    assert_eq!(holder.facts(), facts);
    // Confirming the database comes first.
    assert_eq!(holder.destroy_unknown(&store), Ok(1));
    holder.start_again(&store, 0, now())?;
    assert_eq!(ids(&holder.facts()), [known]);
    Ok(())
}

#[test]
fn the_new_log_has_the_old_entries_and_the_stores_each_once() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    holder.destroy(erasure(1, Vec::new())?, time(100), now())?;
    holder.destroy(permission(2, None), time(200), now())?;
    holder.destroy(retention(vec![[7; 16]]), time(300), now())?;
    let mut store = store_with(Vec::new());
    store.erasures = vec![stored(1, time(900))?, stored(3, time(400))?];
    store.ended_grants = vec![ended(2, time(900)), ended(4, time(500))];
    holder.start_again(&store, 0, now())?;
    let times = [100, 200, 300, 400, 500].map(|micros| (1, time(micros)));
    assert_eq!(logged(&holder), times);
    Ok(())
}

#[test]
fn a_database_from_before_brings_back_neither_the_person_nor_the_permission() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    holder.destroy(erasure(1, Vec::new())?, time(100), now())?;
    holder.destroy(permission(2, None), time(200), now())?;
    // The database in use never held either.
    holder.start_again(&store_with(Vec::new()), 0, now())?;
    let mut older = store_with(Vec::new());
    older.log_grants = vec![ResidentGrantStandingV1::Given];
    let plan = host_starts(&mut holder, &older, None)?;
    assert_eq!(plan.revoke.len(), 1);
    assert_eq!(plan.revoke[0].grant, grant(2));
    assert_eq!(plan.store.repeats.len(), 1);
    assert_eq!(plan.store.repeats[0].identity, identity(1)?);
    Ok(())
}

#[test]
fn a_withdrawal_by_someone_erased_later_leaves_no_note() -> TestResult {
    for (erased, notes) in [(300, 0), (100, 1)] {
        let directory = state()?;
        let mut holder = created(&directory, false)?;
        holder.destroy(permission(2, None), time(200), now())?;
        holder.destroy(erasure(1, Vec::new())?, time(erased), now())?;
        holder.start_again(&store_with(Vec::new()), 0, now())?;
        let mut older = store_with(Vec::new());
        older.log_grants = vec![ResidentGrantStandingV1::NotHeld];
        let plan = host_starts(&mut holder, &older, None)?;
        assert_eq!(plan.store.withdrawn.len(), notes, "{erased}");
    }
    Ok(())
}

#[test]
fn without_the_old_file_the_new_one_has_the_store_and_no_keys() -> TestResult {
    for there in [false, true] {
        let state = state()?;
        if there {
            put(&key_path(&state), b"damaged")?;
        }
        let mut outside = active([2; 16]);
        outside.kept_out_of_copy = true;
        let mut store = store_with(vec![active([1; 16]), outside]);
        store.erasures = vec![stored(1, now())?];
        let given = new_file(Some(recovery()?));
        let checked =
            ResidentKeyHolder::check_start_again_without_old_file(&config(&state), &given);
        assert_eq!(checked, Ok(there));
        let (holder, started) = ResidentKeyHolder::start_again_without_old_file(
            config(&state),
            &given,
            there,
            &store,
            now(),
        )?;
        assert_eq!(started.lost, [[1; 16], [2; 16]]);
        let facts = holder.facts();
        assert!(facts.keys.is_empty() && facts.backup && !facts.stands_in);
        assert_eq!(facts.number, 1);
        assert_eq!(logged(&holder), [(1, now())]);
        assert!(!facts.log[0].held);
        assert_eq!(holder.content.host.begun_copies.len(), 1);
        let status = holder.status();
        assert!(status.checking_key.is_some() && !status.check_code_entered);
        drop(holder);
        assert_eq!(
            ResidentKeyHolder::open(config(&state), file_key()).err(),
            Some(ResidentKeyErrorV1::Unreadable)
        );
        drop(ResidentKeyHolder::open(config(&state), new_key_file())?);
    }
    Ok(())
}

#[test]
fn without_a_backup_the_new_file_stands_in() -> TestResult {
    let state = state()?;
    let mut store = store_with(Vec::new());
    store.erasures = vec![stored(1, now())?];
    let (mut holder, started) = ResidentKeyHolder::start_again_without_old_file(
        config(&state),
        &new_file(None),
        false,
        &store,
        days(1),
    )?;
    assert_eq!(started, ResidentStartedAgainV1::default());
    assert!(holder.facts().stands_in && !holder.facts().backup);
    assert!(holder.facts().log[0].held);
    assert_eq!(holder.content.host.first_held[0].time, days(1));
    host_starts(&mut holder, &store, None)?;
    Ok(())
}

#[test]
fn a_file_that_can_be_read_isnt_written_over_without_it() -> TestResult {
    let state = state()?;
    let holder = created(&state, false)?;
    let facts = holder.facts();
    let store = store_with(Vec::new());
    let given = new_file(None);
    let without = |fill: Fill, hook: Hook| {
        ResidentKeyHolder::without_old_file_with(
            config(&state),
            &given,
            false,
            &store,
            now(),
            fill,
            hook,
        )
        .map(drop)
    };
    let check = || ResidentKeyHolder::check_start_again_without_old_file(&config(&state), &given);
    let busy = Err(ResidentKeyErrorV1::Busy);
    assert_eq!(without(getrandom::fill, files::no_hook()), busy);
    assert_eq!(check(), Err(ResidentKeyErrorV1::Busy));
    drop(holder);
    let exists = Err(ResidentKeyErrorV1::Exists);
    assert_eq!(without(getrandom::fill, files::no_hook()), exists);
    assert_eq!(check(), Err(ResidentKeyErrorV1::Exists));
    assert_eq!(
        ResidentKeyHolder::open(config(&state), file_key())?.facts(),
        facts
    );
    fs::remove_file(key_path(&state))?;
    assert_eq!(check(), Ok(false));
    assert_eq!(
        without(|_| Err(getrandom::Error::UNSUPPORTED), files::no_hook()),
        Err(ResidentKeyErrorV1::Entropy)
    );
    assert_eq!(
        without(getrandom::fill, fail_at(Step::Written, 1)),
        Err(ResidentKeyErrorV1::NotWritten)
    );
    assert!(!key_path(&state).exists());
    Ok(())
}

#[test]
fn starting_again_reports_what_it_cant_write() -> TestResult {
    let state = state()?;
    let mut holder = created(&state, false)?;
    let facts = holder.facts();
    let store = store_with(Vec::new());
    holder.fill = |_| Err(getrandom::Error::UNSUPPORTED);
    assert_eq!(
        holder.start_again(&store, 0, now()),
        Err(ResidentKeyErrorV1::Entropy)
    );
    holder.fill = getrandom::fill;
    holder.hook = fail_at(Step::Written, 1);
    assert_eq!(
        holder.start_again(&store, 0, now()),
        Err(ResidentKeyErrorV1::NotWritten)
    );
    assert_eq!(holder.facts(), facts);
    holder.phase = Phase::Closed;
    assert_eq!(
        holder.start_again(&store, 0, now()),
        Err(ResidentKeyErrorV1::Closed)
    );
    Ok(())
}

#[test]
fn starting_again_can_be_run_again_after_a_crash_at_any_step() -> TestResult {
    for step in STEPS {
        for backup in [false, true] {
            let state = state()?;
            let mut holder = created(&state, backup)?;
            let kept = handed_out(&mut holder, ROOM)?;
            let doomed = handed_out(&mut holder, MEMORY)?;
            holder.destroy(erasure(1, vec![doomed])?, now(), now())?;
            let mut store = store_with(vec![active(kept), active([3; 16])]);
            store.erasures = vec![stored(2, now())?];
            holder.hook = crash_at(step);
            let crashed = catch_unwind(AssertUnwindSafe(|| {
                holder.start_again(&store, 0, now()).map(drop)
            }));
            assert!(crashed.is_err(), "{step:?}");
            drop(holder);

            let mut holder = ResidentKeyHolder::open(config(&state), file_key())?;
            let started = holder.start_again(&store, 0, now())?;
            assert_eq!(started.lost, [[3; 16]], "{step:?}");
            record_lost(&mut store, &started);
            host_starts(&mut holder, &store, None)?;
            assert!(finished(&state), "{step:?}");
            assert_eq!(ids(&holder.facts()), [kept]);
            assert!(holder.with_keys(&[kept], |_| ()).is_ok());
            assert!(holder.with_keys(&[doomed], |_| ()).is_err());
            assert_eq!(holder.facts().log.len(), 2, "{step:?}");
        }
    }
    Ok(())
}

#[test]
fn a_crash_without_the_old_file_leaves_one_that_can_be_started_again() -> TestResult {
    for step in STEPS {
        let state = state()?;
        put(&key_path(&state), b"damaged")?;
        let mut store = store_with(vec![active([3; 16])]);
        store.erasures = vec![stored(1, now())?];
        let given = new_file(None);
        let again = |hook: Hook| {
            ResidentKeyHolder::without_old_file_with(
                config(&state),
                &given,
                true,
                &store,
                now(),
                getrandom::fill,
                hook,
            )
        };
        let crashed = catch_unwind(AssertUnwindSafe(|| again(crash_at(step)).map(drop)));
        assert!(crashed.is_err(), "{step:?}");
        // From the rename on the new file is there and can be read.
        let renamed = matches!(step, Step::Renamed | Step::DirectorySynced);
        let (mut holder, started) = if renamed {
            assert_eq!(
                again(files::no_hook()).err(),
                Some(ResidentKeyErrorV1::KeyFileUnderNewKey)
            );
            let finished = ResidentKeyHolder::finish_earlier_run(config(&state), &NEW_KEY)?
                .ok_or("not finished")?;
            assert!(finished.restore.is_none());
            let mut holder = ResidentKeyHolder::open(config(&state), new_key_file())?;
            let started = holder.start_again(&store, 0, now())?;
            (holder, started)
        } else {
            again(files::no_hook())?
        };
        assert_eq!(started.lost, [[3; 16]], "{step:?}");
        record_lost(&mut store, &started);
        host_starts(&mut holder, &store, None)?;
        assert!(finished(&state), "{step:?}");
        assert_eq!(holder.facts().log.len(), 1);
    }
    Ok(())
}

#[test]
fn a_new_file_is_sealed_to_the_second_place_it_is_told_of() -> TestResult {
    let state = state()?;
    let place = place()?;
    let store = store_with(Vec::new());
    let (mut holder, _) = ResidentKeyHolder::start_again_without_old_file(
        placed(&state, place.path()),
        &new_file(Some(recovery()?)),
        false,
        &store,
        now(),
    )?;
    host_starts(&mut holder, &store, None)?;
    set_up(&mut holder)?;
    assert!(copy(&mut holder, now())?.is_some());
    assert_eq!(
        holder.status().confirmed_number,
        Some(holder.facts().number)
    );
    Ok(())
}

#[test]
fn an_older_file_is_started_again_with_the_unknown_keys_agreed_to() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let known = handed_out(&mut holder, ROOM)?;
    handed_out(&mut holder, MEMORY)?;
    let facts = holder.facts();
    let mut store = store_with(vec![active(known)]);
    store.files = vec![noted(facts.file_id, facts.number + 1)];
    // Confirming would raise the file's number to the noted one.
    let older = ResidentKeyErrorV1::Start(ResidentStartRefusalV1::KeyFileLostOrOld);
    assert_eq!(holder.destroy_unknown(&store), Err(older));
    assert_eq!(holder.facts(), facts);
    let unknown = ResidentKeyErrorV1::Start(ResidentStartRefusalV1::UnknownHandedOutKeys(1));
    assert_eq!(holder.start_again(&store, 0, now()), Err(unknown));
    assert_eq!(holder.facts(), facts);
    // More than are there may be agreed to.
    holder.start_again(&store, 2, now())?;
    assert_ne!(holder.facts().file_id, facts.file_id);
    assert_eq!(ids(&holder.facts()), [known]);
    Ok(())
}

#[test]
fn the_same_agreement_runs_again_after_a_crash_at_any_step() -> TestResult {
    for step in STEPS {
        let state = state()?;
        let mut holder = created(&state, false)?;
        let known = handed_out(&mut holder, ROOM)?;
        handed_out(&mut holder, MEMORY)?;
        let facts = holder.facts();
        let mut store = store_with(vec![active(known)]);
        store.files = vec![noted(facts.file_id, facts.number + 1)];
        holder.hook = crash_at(step);
        let crashed = catch_unwind(AssertUnwindSafe(|| {
            holder.start_again(&store, 1, now()).map(drop)
        }));
        assert!(crashed.is_err(), "{step:?}");
        drop(holder);

        // From the rename on there is no key without a row any more.
        let mut holder = ResidentKeyHolder::open(config(&state), file_key())?;
        holder.start_again(&store, 1, now())?;
        assert!(finished(&state), "{step:?}");
        assert_eq!(ids(&holder.facts()), [known], "{step:?}");
        host_starts(&mut holder, &store, None)?;
    }
    Ok(())
}

#[test]
fn a_damaged_store_stops_starting_again_before_anything_is_written() -> TestResult {
    let damaged = ResidentKeyErrorV1::Start(ResidentStartRefusalV1::ResidentStoreDamaged);
    let mut untimed = stored(1, now())?;
    untimed.time = None;
    let mut store = store_with(Vec::new());
    store.erasures = vec![untimed];

    let waiting = row([3; 16], speech(), ResidentKeyStateV1::DestructionPending);
    for kind in [store.clone(), store_with(vec![waiting])] {
        let directory = state()?;
        let mut holder = created(&directory, false)?;
        let before = fs::read(key_path(&directory))?;
        assert_eq!(holder.start_again(&kind, 0, now()), Err(damaged));
        assert_eq!(holder.destroy_unknown(&kind), Err(damaged));
        assert!(
            fs::read(key_path(&directory))? == before,
            "the key file differs"
        );
        let other = state()?;
        let again = ResidentKeyHolder::start_again_without_old_file(
            config(&other),
            &new_file(None),
            false,
            &kind,
            now(),
        );
        assert_eq!(again.err(), Some(damaged));
        assert!(!key_path(&other).exists());
    }

    let directory = state()?;
    let mut holder = created(&directory, false)?;
    // With the erasure in the old log, its time is there.
    holder.destroy(erasure(1, Vec::new())?, time(100), now())?;
    holder.start_again(&store, 0, now())?;
    Ok(())
}

#[test]
fn starting_again_keeps_a_check_code_that_wasnt_entered() -> TestResult {
    let state = state()?;
    let mut holder = created(&state, true)?;
    let code = holder.content.shared.check_code;
    holder.start_again(&store_with(Vec::new()), 0, now())?;
    assert!(
        holder.content.shared.check_code == code,
        "the check code differs"
    );
    assert!(!holder.status().check_code_entered);
    Ok(())
}

#[test]
fn until_the_lost_rows_are_recorded_a_start_is_refused_and_they_are_named_again() -> TestResult {
    let state = state()?;
    let mut holder = created(&state, false)?;
    let mut store = store_with(vec![active([3; 16])]);
    let first = holder.start_again(&store, 0, now())?;
    drop(holder);

    // It stopped before the store had recorded them.
    let mut holder = ResidentKeyHolder::open(config(&state), file_key())?;
    let file = ResidentFileStateV1::Read(holder.facts());
    let refused = check_start(ResidentHolderV1::Gateway, &file, None, &store);
    assert_eq!(refused.err(), Some(ResidentStartRefusalV1::KeysLost(1)));
    let second = holder.start_again(&store, 0, now())?;
    assert_eq!(second, first);
    record_lost(&mut store, &second);
    host_starts(&mut holder, &store, None)?;
    Ok(())
}

#[test]
fn starting_again_needs_the_loss_that_was_agreed_to() -> TestResult {
    for there in [false, true] {
        let state = state()?;
        if there {
            put(&key_path(&state), b"damaged")?;
        }
        let again = ResidentKeyHolder::start_again_without_old_file(
            config(&state),
            &new_file(None),
            !there,
            &store_with(Vec::new()),
            now(),
        );
        assert_eq!(again.err(), Some(ResidentKeyErrorV1::LossNotAgreed));
        assert_eq!(key_path(&state).exists(), there);
        if there {
            assert_eq!(fs::read(key_path(&state))?, b"damaged");
        }
    }
    Ok(())
}

/// Puts an entry that names these keys into the log that is held.
fn add_long_entry(holder: &mut ResidentKeyHolder, key_ids: Vec<[u8; 16]>) {
    let number = holder.content.shared.number;
    holder.content.shared.log.push(ResidentLogEntryV1 {
        number,
        time: now(),
        deletion: retention(key_ids),
    });
}

#[test]
fn a_log_that_no_key_file_can_hold_refuses_starting_again() -> TestResult {
    // The file is refused by its length before its key ids are read, so
    // they need not differ.
    for backup in [false, true] {
        let state = state()?;
        let mut holder = created(&state, backup)?;
        let before = fs::read(key_path(&state))?;
        add_long_entry(&mut holder, vec![[7; 16]; 4_000_000]);
        assert_eq!(
            holder.start_again(&store_with(Vec::new()), 0, now()).err(),
            Some(ResidentKeyErrorV1::DeletionDoesNotFit)
        );
        assert!(fs::read(key_path(&state))? == before, "{backup}");
    }
    Ok(())
}
