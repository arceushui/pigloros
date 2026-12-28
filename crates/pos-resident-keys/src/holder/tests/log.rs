//! Destroying keys, the deletion log and dropping its entries.

use pos_crypto::resident::key_file::ResidentLogEntryV1;

use super::copy::{copy, look, place, with_place};
use super::*;

fn numbers(holder: &ResidentKeyHolder) -> Vec<u64> {
    let facts = holder.facts();
    facts.log.iter().map(|fact| fact.entry.number).collect()
}

fn grant_ref(grant: u8) -> ResidentGrantRefV1 {
    ResidentGrantRefV1 {
        timeline: TimelineId::from_ulid(Ulid::from_bytes([0x88; 16])),
        event: EventId::from_ulid(Ulid::from_bytes([grant; 16])),
    }
}

#[test]
fn destroying_writes_the_entry_and_removes_the_keys_in_one_change() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let room_key = handed_out(&mut holder, ROOM)?;
    let kept_out = holder.make_kept_out_key(MEMORY)?;
    let file_id = holder.facts().file_id;
    let note = holder
        .destroy(retention(vec![room_key, kept_out]), days(1), days(2))?
        .ok_or("not final")?;
    assert_eq!(note.file.file_id, file_id);
    assert_eq!(note.file.number, NonZeroU64::new(holder.facts().number));
    assert!(note.logged_erasures.is_empty() && note.logged_grants.is_empty());
    let facts = holder.facts();
    assert!(!facts.keys.iter().any(|key| key.key_id == room_key));
    assert!(!facts.keys.iter().any(|key| key.key_id == kept_out));
    assert_eq!(numbers(&holder), [facts.number]);
    assert_eq!(facts.log[0].entry.time, days(1));
    assert_eq!(
        holder.with_keys(&[room_key], |_| ()),
        Err(ResidentKeyErrorV1::UnknownKey)
    );
    // The reservation of the destroyed key is gone too.
    assert!(!holder.reserved.contains(&kept_out));
    drop(holder);
    assert_eq!(ordered(reopened(&directory)?.facts()), ordered(facts));
    Ok(())
}

#[test]
fn an_entry_that_is_there_is_not_written_again() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let memory = handed_out(&mut holder, MEMORY)?;
    holder.destroy(permission(1, Some(memory)), days(1), days(1))?;
    let number = holder.facts().number;
    let again = holder
        .destroy(permission(1, None), days(3), days(3))?
        .ok_or("not final")?;
    assert_eq!(again.logged_grants, [grant_ref(1)]);
    assert_eq!(holder.facts().number, number);
    assert_eq!(holder.facts().log.len(), 1);
    holder.destroy(permission(2, None), days(3), days(3))?;
    assert_eq!(holder.facts().log.len(), 2);
    let told: Vec<ResidentLogEntryV1> = holder
        .facts()
        .log
        .into_iter()
        .map(|fact| fact.entry)
        .collect();
    assert_eq!(holder.log(), told);
    Ok(())
}

#[test]
fn an_erasure_in_steps_names_only_the_keys_of_each_step() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let one = handed_out(&mut holder, MEMORY)?;
    let two = handed_out(&mut holder, ROOM)?;
    let first = holder
        .destroy(erasure(3, Vec::new())?, days(1), days(1))?
        .ok_or("not final")?;
    assert_eq!(first.logged_erasures.len(), 1);
    assert_eq!(first.logged_erasures[0].time, days(1));
    holder.destroy(erasure(3, vec![one])?, days(2), days(2))?;
    holder.destroy(erasure(3, vec![one, two])?, days(3), days(3))?;
    let number = holder.facts().number;
    // Nothing is left to destroy: no further entry, and still final.
    let last = holder.destroy(erasure(3, vec![one])?, days(4), days(4))?;
    assert!(last.is_some());
    assert_eq!(holder.facts().number, number);
    let facts = holder.facts();
    let entries: Vec<_> = facts
        .log
        .iter()
        .map(|fact| (fact.entry.time, named_keys(&fact.entry.deletion).to_vec()))
        .collect();
    assert_eq!(
        entries,
        [
            (days(1), Vec::new()),
            (days(1), vec![one]),
            (days(1), vec![two]),
        ]
    );
    holder.destroy(erasure(4, Vec::new())?, days(5), days(5))?;
    assert_eq!(holder.facts().log.len(), 4);
    Ok(())
}

#[test]
fn an_ended_retention_is_logged_once_for_its_keys() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let key_id = handed_out(&mut holder, ROOM)?;
    holder.destroy(retention(vec![key_id]), now(), now())?;
    assert!(holder
        .destroy(retention(vec![key_id]), now(), now())?
        .is_some());
    assert_eq!(holder.facts().log.len(), 1);
    Ok(())
}

#[test]
fn once_a_copy_is_begun_a_deletion_is_not_final_before_one_holds_it() -> TestResult {
    let directory = state()?;
    let other = place()?;
    let mut holder = with_place(&directory, &other)?;
    let looked = look(&mut holder, now())?;
    drop(holder.prepare_copy(&looked, now())?.ok_or("no job")?);
    let note = holder.destroy(erasure(3, Vec::new())?, now(), now())?;
    assert_eq!(note, None);
    assert!(!holder.facts().log[0].held);
    // The entry that is there is still not held.
    assert_eq!(holder.destroy(erasure(3, Vec::new())?, now(), now())?, None);
    Ok(())
}

#[test]
fn an_entry_names_its_keys_ascending_as_the_file_does() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    holder.destroy(retention(vec![[9; 16], [3; 16]]), now(), now())?;
    let facts = holder.facts();
    assert_eq!(named_keys(&facts.log[0].entry.deletion), [[3; 16], [9; 16]]);
    drop(holder);
    assert_eq!(reopened(&directory)?.facts(), facts);
    Ok(())
}

#[test]
fn an_entry_that_the_file_cant_hold_is_refused() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    holder.destroy(erasure(3, Vec::new())?, now(), now())?;
    let key_id = handed_out(&mut holder, ROOM)?;
    let other = erasure_of(3, vec![key_id], ResidentErasureClassV1::ConsentedSharedData)?;
    let facts = holder.facts();
    // The class of the request that is in the log stays: one id has one class.
    assert_eq!(
        holder.destroy(other, now(), now()),
        Err(ResidentKeyErrorV1::Refused)
    );
    assert_eq!(holder.facts(), facts);
    assert_eq!(
        holder.destroy(retention(Vec::new()), now(), now()),
        Err(ResidentKeyErrorV1::Refused)
    );
    Ok(())
}

#[test]
fn a_deletion_that_does_not_fit_leaves_the_keys() -> TestResult {
    assert!(entry_fits(0, 58_720_256));
    assert!(!entry_fits(0, 58_720_257));
    assert!(entry_fits(60_000_000, 60_000_000));
    assert!(!entry_fits(60_000_000, 60_000_001));
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let key_id = handed_out(&mut holder, ROOM)?;
    let facts = holder.facts();
    let mut key_ids = countless(3_500_000);
    key_ids.push(key_id);
    assert_eq!(
        holder.destroy(retention(key_ids), now(), now()),
        Err(ResidentKeyErrorV1::DeletionDoesNotFit)
    );
    assert_eq!(holder.facts(), facts);
    // A file past the limit still takes the notes of a copy.
    let mut full = holder.content.clone();
    full.shared.log.push(ResidentLogEntryV1 {
        number: full.shared.number,
        time: now(),
        deletion: retention(countless(3_500_000)),
    });
    let mut noted = full.clone();
    noted.host.handed_out.push([9; 16]);
    assert!(!entry_fits(full.counted_len(), noted.counted_len()));
    assert!(fits(&full, &noted));
    // So does a new entry that leaves the file no longer than it was.
    let mut shorter = full.clone();
    shorter.shared.keys.clear();
    shorter.host.handed_out.clear();
    shorter.shared.log.push(ResidentLogEntryV1 {
        number: full.shared.number,
        time: now(),
        deletion: retention(vec![[9; 16]]),
    });
    assert!(shorter.counted_len() > MAX_BYTES_WITH_NEW_ENTRY);
    assert!(fits(&full, &shorter));
    Ok(())
}

#[test]
fn an_entry_is_dropped_a_year_after_it_was_held_and_noted() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    holder.destroy(erasure(1, Vec::new())?, now(), now())?;
    holder.destroy(erasure(2, Vec::new())?, now(), days(10))?;
    let number = holder.facts().number;
    let noted = NonZeroU64::new(number);
    holder.drop_due_entries(days(364), noted)?;
    holder.drop_due_entries(days(400), None)?;
    holder.drop_due_entries(days(400), NonZeroU64::new(1))?;
    assert_eq!(numbers(&holder).len(), 2);
    assert_eq!(holder.facts().number, number);
    holder.drop_due_entries(days(365), noted)?;
    assert_eq!(numbers(&holder), [number]);
    assert_eq!(holder.facts().dropped_through, number - 1);
    assert_eq!(holder.facts().number, number + 1);
    holder.drop_due_entries(days(375), noted)?;
    assert!(numbers(&holder).is_empty());
    assert!(holder.content.host.first_held.is_empty());
    let facts = holder.facts();
    drop(holder);
    assert_eq!(ordered(reopened(&directory)?.facts()), ordered(facts));
    Ok(())
}

#[test]
fn an_entry_that_is_not_due_keeps_every_later_one() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    holder.destroy(erasure(1, Vec::new())?, now(), days(10))?;
    // The clock was set back before the second entry was written.
    holder.destroy(erasure(2, Vec::new())?, now(), now())?;
    let number = holder.facts().number;
    holder.drop_due_entries(days(370), NonZeroU64::new(number))?;
    assert_eq!(numbers(&holder).len(), 2);
    holder.drop_due_entries(days(375), NonZeroU64::new(number))?;
    assert!(numbers(&holder).is_empty());
    Ok(())
}

/// The length that a file would have with one more entry.
fn with_entry(content: &ResidentKeyFileV1, deletion: ResidentDeletionV1) -> usize {
    let mut longer = content.clone();
    longer.shared.log.push(ResidentLogEntryV1 {
        number: content.shared.number + 1,
        time: now(),
        deletion,
    });
    longer.counted_len()
}

/// An ended retention of so many keys that its entry leaves a file less than
/// `margin` and at most `margin + 17` bytes below the limit for a new entry.
fn leaving(content: &ResidentKeyFileV1, margin: usize) -> ResidentDeletionV1 {
    // A list this long has the array head of every longer one.
    const SOME: u32 = 65_536;
    let length = with_entry(content, retention(countless(SOME)));
    // Each further key id takes 17 bytes.
    let more = (MAX_BYTES_WITH_NEW_ENTRY - margin - length) / 17;
    let count = SOME + u32::try_from(more).unwrap_or(0);
    retention(countless(count))
}

#[test]
fn an_entry_is_measured_with_the_marks_of_the_start() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    holder.make_keys()?;
    let mark: Vec<[u8; 16]> = holder.facts().keys.iter().map(|k| k.key_id).collect();
    // It would fit without the 64 marks, which take 17 bytes each.
    let large = leaving(&holder.content, 500);
    let actions = ResidentFileActionsV1 {
        log: vec![(large.clone(), now())],
        destroy: Vec::new(),
        mark,
    };
    let (_, left) = holder.begin_start(plan_of(&holder, actions), now())?;
    assert_eq!(left.entries, [large]);
    assert!(holder.facts().keys.iter().all(|key| key.handed_out));
    assert!(holder.facts().log.is_empty());

    // An entry that names no key is told of too.
    let keyless = erasure(1, Vec::new())?;
    let actions = ResidentFileActionsV1 {
        log: vec![
            (leaving(&holder.content, 10), now()),
            (keyless.clone(), now()),
        ],
        ..ResidentFileActionsV1::default()
    };
    let (_, left) = holder.begin_start(plan_of(&holder, actions), now())?;
    assert_eq!(left.entries, [keyless]);
    assert!(left.keys.is_empty());
    assert_eq!(holder.facts().log.len(), 1);
    Ok(())
}

#[test]
fn a_full_file_notes_a_copy_and_takes_no_longer_one() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    holder.make_keys()?;
    // One long entry: the file is written far faster than with many. It is set
    // and not written, as preparing the copy writes the whole file.
    let filling = ResidentLogEntryV1 {
        number: holder.content.shared.number + 1,
        time: now(),
        deletion: leaving(&holder.content, 100),
    };
    holder.content.shared.number = filling.number;
    holder.content.shared.log = vec![filling];
    let counted = holder.content.counted_len();
    assert!(counted <= MAX_BYTES_WITH_NEW_ENTRY && counted > MAX_BYTES_WITH_NEW_ENTRY - 400);

    // The notes of a confirmed copy take the file past the limit all the same.
    copy(&mut holder, now())?.ok_or("not confirmed")?;
    assert_eq!(holder.status().deletions_not_final, 0);
    assert!(holder.content.counted_len() > MAX_BYTES_WITH_NEW_ENTRY);

    // Past it an entry is refused, unless the file gets no longer by it.
    assert_eq!(
        holder.destroy(erasure(1, Vec::new())?, now(), now()),
        Err(ResidentKeyErrorV1::DeletionDoesNotFit)
    );
    let mut keys: Vec<[u8; 16]> = holder.facts().keys.iter().map(|k| k.key_id).collect();
    keys.sort_unstable();
    holder.destroy(retention(keys), now(), now())?;
    assert!(holder.facts().keys.is_empty());
    Ok(())
}

#[test]
fn only_an_erasure_takes_a_persons_data_key() -> TestResult {
    let state = state()?;
    let settings = ResidentKeyConfigV1 {
        roles: vec![ResidentRoleV1::PersonData, ROOM],
        ..config(&state)
    };
    let mut holder = ResidentKeyHolder::create(settings, file_key(), None)?;
    start(&mut holder)?;
    let person_key = handed_out(&mut holder, ResidentRoleV1::PersonData)?;
    let room_key = handed_out(&mut holder, ROOM)?;
    let before = fs::read(key_path(&state))?;
    for deletion in [
        retention(vec![room_key, person_key]),
        permission(2, Some(person_key)),
    ] {
        let refused = holder.destroy(deletion, now(), now());
        assert_eq!(refused.err(), Some(ResidentKeyErrorV1::Refused));
    }
    assert!(
        fs::read(key_path(&state))? == before,
        "the key file differs"
    );
    holder.destroy(erasure(1, vec![person_key])?, now(), now())?;
    assert!(!ids(&holder.facts()).contains(&person_key));
    Ok(())
}
