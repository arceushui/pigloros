//! Destroying keys, the deletion log and dropping its entries.

use pos_crypto::resident::key_file::ResidentLogEntryV1;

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
fn with_a_backup_a_deletion_is_not_final_before_a_copy_holds_it() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, true)?;
    let note = holder.destroy(erasure(3, Vec::new())?, now(), now())?;
    assert_eq!(note, None);
    assert!(!holder.facts().log[0].held);
    // The entry that is there is still not held.
    assert_eq!(holder.destroy(erasure(3, Vec::new())?, now(), now())?, None);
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
