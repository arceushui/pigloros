//! Withdrawn permissions: which are noted, and which keys they end.

use super::*;

on_both!(
    a_withdrawal_without_its_grant_is_noted_unless_a_later_erasure_covers_it,
    the_order_of_an_ending_and_a_freeze_decides_the_note,
    a_withdrawn_grant_ends_its_later_key_also_after_a_lost_one,
);

fn a_withdrawal_without_its_grant_is_noted_unless_a_later_erasure_covers_it<D: Database>(
) -> TestResult {
    let mut town = Town::<D>::new()?;
    let [alone, logged, held, before, ran_out] = [1, 2, 3, 4, 5].map(entity);
    town.log(Grant::unheld(11, alone).ending(None), micros(100))?;
    // A later erasure that only the log tells of.
    town.log(Grant::unheld(12, logged).ending(None), micros(100))?;
    town.log(Erasure::private(logged, 1)?.deletion(&[]), micros(200))?;
    // A later erasure that the store holds.
    town.log(Grant::unheld(13, held).ending(None), micros(100))?;
    town.data.clock.set(300);
    town.data.freeze(&Erasure::private(held, 2)?)?;
    // An earlier erasure.
    town.log(Erasure::private(before, 3)?.deletion(&[]), micros(50))?;
    town.log(Grant::unheld(14, before).ending(None), micros(100))?;
    let lapsed = Grant::unheld(15, ran_out).ended(ResidentEndCauseV1::RanOut, None);
    town.log(lapsed, micros(100))?;

    town.start()?;
    assert_eq!(town.data.withdrawn_persons()?, [alone, before]);
    let again = town.start()?;
    assert!(again.store.withdrawn.is_empty());

    // A note stays until its person is erased.
    let erasure = Erasure::private(alone, 4)?;
    town.data.clock.set(500);
    town.data.freeze(&erasure)?;
    let time = town.data.frozen_time(&erasure)?;
    town.destroy(erasure.deletion(&[]), time)?;
    assert_eq!(town.data.withdrawn_persons()?, [before]);
    Ok(())
}

/// How many withdrawals are noted when a grant ends and its person is erased,
/// with the store's clock moved between them, and a database that holds
/// neither is put in place.
fn notes_after<D: Database>(ending_first: bool, second_reading: u64) -> TestResult<usize> {
    let mut town = Town::<D>::new()?;
    let id = town.holder()?.facts().file_id;
    let person = entity(1);
    let grant = town.data.grant(person, ROOM)?;
    let erasure = Erasure::private(person, 1)?;
    town.data.clock.set(1_000);
    if ending_first {
        town.data.revoke(&grant)?;
        town.data.clock.set(second_reading);
        town.data.freeze(&erasure)?;
    } else {
        town.data.freeze(&erasure)?;
        town.data.clock.set(second_reading);
        town.data.revoke(&grant)?;
    }
    let ended = town.data.facts()?.ended_grants;
    let ended = ended.first().ok_or("no ended grant")?.time;
    let frozen = town.data.frozen_time(&erasure)?;
    town.log(grant.ending(None), ended)?;
    town.log(erasure.deletion(&[]), frozen)?;

    let older = Data::<D>::new()?;
    older.note_file(id, 1)?;
    town.put_data(older)?;
    town.start()?;
    town.start()?;
    Ok(town.data.withdrawn_persons()?.len())
}

fn the_order_of_an_ending_and_a_freeze_decides_the_note<D: Database>() -> TestResult {
    for ending_first in [true, false] {
        // The clock is set back, or far ahead.
        for second_reading in [10, 10_000_000] {
            let noted = notes_after::<D>(ending_first, second_reading)?;
            let expected = usize::from(!ending_first);
            assert_eq!(noted, expected, "{ending_first} {second_reading}");
        }
    }
    Ok(())
}

/// Reserves keys of rooms without a backup until one has an id above `floor`.
fn kept_out_above<D: Database>(town: &mut Town<D>, floor: [u8; 16]) -> TestResult<[u8; 16]> {
    for _ in 0..64 {
        let key_id = town.holder()?.make_kept_out_key(ResidentRoleV1::Memory)?;
        if key_id > floor {
            return Ok(key_id);
        }
    }
    Err("no key above the floor".into())
}

/// The lowest of eight new ids, so that a later key can have a higher one.
fn low_kept_out<D: Database>(town: &mut Town<D>) -> TestResult<[u8; 16]> {
    let mut lowest = [u8::MAX; 16];
    for _ in 0..8 {
        let key_id = town.holder()?.make_kept_out_key(ResidentRoleV1::Memory)?;
        lowest = lowest.min(key_id);
    }
    Ok(lowest)
}

fn a_withdrawn_grant_ends_its_later_key_also_after_a_lost_one<D: Database>() -> TestResult {
    // The process ends before the row is made pending, or just after.
    for pending in [false, true] {
        let mut town = Town::<D>::with_backup()?;
        let grant = town.data.grant(entity(1), ROOM)?;
        // The lost key's row is listed first: its id is the lower one.
        let lost = low_kept_out(&mut town)?;
        town.data.assign(lost, grant.memory(), true)?;
        town.holder()?.mark_handed_out(lost)?;
        town.restore()?;
        let restored = town.start()?;
        assert_eq!(restored.store.lost, [lost]);

        let later = kept_out_above(&mut town, lost)?;
        town.data.assign(later, grant.memory(), true)?;
        town.holder()?.mark_handed_out(later)?;
        town.data.revoke(&grant)?;
        if pending {
            let reason = ResidentDestructionReasonV1::GrantEnding(grant.given);
            town.data
                .port()
                .begin_resident_key_destruction(later, reason)?;
        }
        town.crash()?;
        town.start()?;
        let state = town.data.state(later)?;
        assert_eq!(state, ResidentKeyStateV1::Destroyed, "{pending}");
        assert!(!town.holds(later)?, "{pending}");
        let named = town.logged()?.contains(&grant.ending(Some(later)));
        assert!(named, "{pending}");
    }
    Ok(())
}
