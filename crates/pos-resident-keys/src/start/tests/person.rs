//! Person key rows: compared with the key registry, then planned with it.

use pos_crypto::resident::authorization::resident_log_entry_authorization;

use super::*;
use crate::ResidentRegistryActionV1;

const PENDING: ResidentKeyStateV1 = ResidentKeyStateV1::DestructionPending;
const LIVE: ResidentPersonRecordStateV1 = ResidentPersonRecordStateV1::Active;
const GONE: ResidentPersonRecordStateV1 = ResidentPersonRecordStateV1::Destroyed;

fn pending_under(authorization: Hash) -> ResidentPersonRecordStateV1 {
    ResidentPersonRecordStateV1::DestructionPending(authorization)
}

fn person_row(n: u8, person: u8, epoch: u64, state: ResidentKeyStateV1) -> ResidentKeyRowV1 {
    row(n, person_data(entity(person), epoch), state)
}

fn holding_keys(keys: &[u8]) -> ResidentFileFactsV1 {
    ResidentFileFactsV1 {
        keys: keys.iter().map(|&n| in_file(n, true)).collect(),
        ..file()
    }
}

/// The action for a person key, with the digest of the entry that names it.
fn action(n: u8, lost: bool, entry: Option<&ResidentLogEntryV1>) -> ResidentRegistryActionV1 {
    ResidentRegistryActionV1 {
        key_id: key(n),
        lost,
        log_entry: entry.and_then(resident_log_entry_authorization),
    }
}

/// Two active person keys that one erasure entry of the file names.
fn named() -> Result<(ResidentFileFactsV1, ResidentStartFactsV1), ErasureErrorV1> {
    let entry = logged(30, erased(3, 0x66, vec![key(7), key(8)])?, false);
    let facts = ResidentFileFactsV1 {
        log: vec![entry],
        ..holding_keys(&[7, 8])
    };
    let mut store = store();
    store.keys = vec![
        person_row(7, 0x66, 1, ResidentKeyStateV1::Active),
        person_row(8, 0x44, 2, ResidentKeyStateV1::Active),
    ];
    store.person_records = vec![record(0x44, 2, LIVE), record(0x66, 1, LIVE)];
    Ok((facts, store))
}

#[test]
fn a_named_person_key_is_begun_with_the_digest_of_its_entry() -> TestResult {
    let (facts, store) = named()?;
    let entry = facts.log[0].entry.clone();
    let plan = plan(facts, &store)?;
    assert!(resident_log_entry_authorization(&entry).is_some());
    assert_eq!(
        plan.with_registry,
        [
            action(7, false, Some(&entry)),
            action(8, false, Some(&entry)),
        ]
    );
    assert_eq!(plan.file.actions.destroy, [key(7), key(8)]);
    assert!(plan.file.actions.log.is_empty());
    assert!(plan.store.destroyed.is_empty() && plan.store.lost.is_empty());
    Ok(())
}

#[test]
fn each_named_person_key_has_the_digest_of_its_own_entry() -> TestResult {
    let (facts, store) = named()?;
    let first = logged(30, erased(3, 0x66, vec![key(7)])?, false);
    let second = logged(31, erased(4, 0x44, vec![key(8)])?, false);
    let entries = [first.entry.clone(), second.entry.clone()];
    assert_ne!(
        resident_log_entry_authorization(&entries[0]),
        resident_log_entry_authorization(&entries[1])
    );
    let facts = ResidentFileFactsV1 {
        log: vec![first, second],
        ..facts
    };
    assert_eq!(
        plan(facts, &store)?.with_registry,
        [
            action(7, false, Some(&entries[0])),
            action(8, false, Some(&entries[1])),
        ]
    );
    Ok(())
}

#[test]
fn an_active_person_key_named_only_by_another_entry_is_refused() -> TestResult {
    let retired = retained(0x55, vec![key(7)]);
    let mut store = store();
    store.keys = vec![person_row(7, 0x66, 1, ResidentKeyStateV1::Active)];
    store.person_records = vec![record(0x66, 1, LIVE)];
    let naming = |log| ResidentFileFactsV1 {
        log,
        ..holding_keys(&[7])
    };
    let only = naming(vec![logged(30, retired.clone(), false)]);
    assert_eq!(
        check(only, &store).err(),
        Some(Refusal::ResidentStoreDamaged)
    );
    // An erasure that names it too gives its digest.
    let erasure = logged(31, erased(3, 0x66, vec![key(7)])?, false);
    let entry = erasure.entry.clone();
    let plan = plan(naming(vec![logged(30, retired, false), erasure]), &store)?;
    assert_eq!(plan.with_registry, [action(7, false, Some(&entry))]);
    Ok(())
}

#[test]
fn the_digest_of_a_named_key_is_the_same_after_starting_again() -> TestResult {
    let (facts, store) = named()?;
    let old: Vec<_> = facts.log.iter().map(|fact| fact.entry.clone()).collect();
    let new_log = log_for_new_file(GATEWAY, &old, &store);
    assert_ne!(new_log[0].number, old[0].number);
    let restarted = ResidentFileFactsV1 {
        log: new_log
            .into_iter()
            .map(|entry| ResidentLogFactV1 { entry, held: false })
            .collect(),
        ..facts.clone()
    };
    let before = plan(facts, &store)?.with_registry;
    assert_eq!(plan(restarted, &store)?.with_registry, before);
    Ok(())
}

#[test]
fn a_pending_person_key_is_finished_under_the_authorization_it_has() -> TestResult {
    let reason = ResidentDestructionReasonV1::LogEntry(digest());
    let mut store = store();
    store.keys = vec![because(person_row(7, 0x66, 1, PENDING), reason)];
    store.person_records = vec![record(0x66, 1, pending_under(digest()))];
    // The log no longer names the key.
    let plan = plan(holding_keys(&[7]), &store)?;
    assert_eq!(plan.with_registry, [action(7, false, None)]);
    assert_eq!(plan.file.actions.destroy, [key(7)]);
    assert!(plan.file.actions.log.is_empty());
    Ok(())
}

#[test]
fn a_log_entry_reason_holds_only_with_the_digest_of_the_record() {
    let damage = Some(Refusal::ResidentStoreDamaged);
    let reason = ResidentDestructionReasonV1::LogEntry(digest());
    let under = |authorization| {
        let mut store = store();
        store.keys = vec![because(person_row(7, 0x66, 1, PENDING), reason)];
        store.person_records = vec![record(0x66, 1, pending_under(authorization))];
        store
    };
    assert_eq!(check(file(), &under(digest())).err(), None);
    let other = Hash::from_bytes([0xab; 32]);
    assert_eq!(check(file(), &under(other)).err(), damage);
    // A key that is no person's has no record to hold the digest.
    let mut speaking = store();
    speaking.keys = vec![because(pending(7, speech(0x55)), reason)];
    assert_eq!(check(file(), &speaking).err(), damage);
}

#[test]
fn a_person_key_without_a_reason_or_an_entry_is_refused() -> TestResult {
    let mut store = store();
    store.keys = vec![person_row(7, 0x66, 1, PENDING)];
    store.person_records = vec![record(0x66, 1, pending_under(digest()))];
    assert_eq!(
        check(holding_keys(&[7]), &store).err(),
        Some(Refusal::ResidentStoreDamaged)
    );
    let naming = ResidentFileFactsV1 {
        log: vec![logged(30, erased(3, 0x66, vec![key(7)])?, false)],
        ..holding_keys(&[7])
    };
    let plan = plan(naming, &store)?;
    assert_eq!(plan.with_registry, [action(7, false, None)]);
    Ok(())
}

#[test]
fn a_row_and_a_registry_record_that_differ_are_a_damaged_store() {
    let first = person_row(7, 0x66, 1, ResidentKeyStateV1::Destroyed);
    let second = person_row(8, 0x66, 2, ResidentKeyStateV1::Active);
    let compared = |keys: &[ResidentKeyRowV1], records: &[ResidentPersonRecordV1]| {
        let mut store = store();
        store.keys = keys.to_vec();
        store.person_records = records.to_vec();
        check(holding_keys(&[8]), &store).err()
    };
    let records = [record(0x66, 1, GONE), record(0x66, 2, LIVE)];
    assert_eq!(compared(&[first, second], &records), None);
    let nameless = ResidentPersonRecordV1 {
        person: None,
        ..records[0]
    };
    let waiting = pending_under(digest());
    let differing: [(&[ResidentKeyRowV1], &[ResidentPersonRecordV1]); 7] = [
        // A record without its row, and a row without its record.
        (&[second], &records),
        (&[first, second], &[records[1]]),
        // Another state, person or epoch.
        (&[first, second], &[record(0x66, 1, LIVE), records[1]]),
        (&[first, second], &[records[0], record(0x66, 2, waiting)]),
        (&[first, second], &[record(0x44, 1, GONE), records[1]]),
        (&[first, second], &[record(0x66, 3, GONE), records[1]]),
        (&[first, second], &[nameless, records[1]]),
    ];
    for (position, (keys, records)) in differing.into_iter().enumerate() {
        assert_eq!(
            compared(keys, records),
            Some(Refusal::ResidentStoreDamaged),
            "case {position}"
        );
    }
}

#[test]
fn without_a_file_and_a_noted_one_the_registry_is_not_compared() {
    let mut store = store();
    store.files.clear();
    store.person_records = vec![record(0x66, 1, LIVE)];
    let missing = ResidentFileStateV1::Missing;
    assert!(check_start(GATEWAY, &missing, None, &store).is_ok_and(|plan| plan.is_none()));
    // With a noted file the difference shows, before the missing file does.
    store.files = vec![noted(FILE, 4)];
    assert_eq!(
        check_start(GATEWAY, &missing, None, &store).err(),
        Some(Refusal::ResidentStoreDamaged)
    );
}

#[test]
fn a_lost_person_key_is_planned_with_the_registry() -> TestResult {
    let mut store = store();
    store.keys = vec![ResidentKeyRowV1 {
        kept_out_of_copy: true,
        ..person_row(7, 0x66, 1, ResidentKeyStateV1::Active)
    }];
    store.person_records = vec![record(0x66, 1, LIVE)];
    let restored = ResidentFileFactsV1 {
        just_restored: true,
        ..file()
    };
    let plan = plan(restored, &store)?;
    assert_eq!(plan.with_registry, [action(7, true, None)]);
    assert!(plan.file.actions.destroy.is_empty() && plan.store.lost.is_empty());
    Ok(())
}

#[test]
fn the_debug_forms_of_person_facts_name_no_key_or_person() -> TestResult {
    let (facts, store) = named()?;
    let plan = plan(facts, &store)?;
    let text = format!("{:?} {:?}", plan.with_registry, store.person_records);
    assert!(text.contains("logged: true"), "an action says it is logged");
    assert!(!text.contains(&format!("{:?}", key(7))), "a key id shows");
    assert!(!text.contains("EntityId"), "a person shows");

    // No form of a pending key shows the authorization it is pending under.
    let reason = ResidentDestructionReasonV1::LogEntry(digest());
    let mut waiting = store;
    waiting.keys = vec![because(person_row(7, 0x66, 1, PENDING), reason)];
    waiting.person_records = vec![record(0x66, 1, pending_under(digest()))];
    let text = format!(
        "{reason:?} {:?} {:?} {waiting:?}",
        waiting.keys, waiting.person_records
    );
    assert!(text.contains("LogEntry(..)"), "the reason is named");
    assert!(
        text.contains("DestructionPending(..)"),
        "the state is named"
    );
    assert!(!text.contains(&format!("{:?}", digest())), "a digest shows");
    Ok(())
}
