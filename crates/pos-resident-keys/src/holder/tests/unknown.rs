//! Confirming a database: what is destroyed, and when nothing is.

use super::again::stored;
use super::copy::{copy, place, with_place};
use super::*;

#[test]
fn only_handed_out_keys_without_a_row_are_destroyed_and_not_logged() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    holder.make_keys()?;
    copy(&mut holder, now())?;
    let known = handed_out(&mut holder, ROOM)?;
    let done = handed_out(&mut holder, ROOM)?;
    let unknown = handed_out(&mut holder, MEMORY)?;
    let outside = holder.make_kept_out_key(ROOM)?;
    holder.mark_handed_out(outside)?;
    let store = store_with(vec![
        active(known),
        row(done, speech(), ResidentKeyStateV1::Destroyed),
    ]);
    let before = holder.facts();
    assert_eq!(holder.status().next_copy_try, Some(days(1)));
    // Asking how many changes nothing.
    assert_eq!(holder.check_destroy_unknown(&store), Ok(2));
    assert_eq!(ids(&holder.facts()), ids(&before));
    assert_eq!(holder.destroy_unknown(&store), Ok(2));
    let facts = holder.facts();
    let gone = [unknown, outside];
    let mut expected = ids(&before);
    expected.retain(|id| !gone.contains(id));
    assert_eq!(ids(&facts), expected);
    assert!(ids(&facts).contains(&done) && ids(&facts).contains(&known));
    assert!(facts.log.is_empty());
    assert_eq!(facts.number, before.number + 1);
    assert_eq!(
        holder.status().next_copy_try,
        Some(WallTime::from_micros(0))
    );
    assert_eq!(holder.destroy_unknown(&store), Ok(0));
    // A store that noted this very number has the latest file.
    let mut latest = store.clone();
    latest.files = vec![noted(facts.file_id, facts.number)];
    assert_eq!(holder.destroy_unknown(&latest), Ok(0));
    holder.phase = Phase::Closed;
    assert_eq!(
        holder.destroy_unknown(&store),
        Err(ResidentKeyErrorV1::Closed)
    );
    assert_eq!(
        holder.check_destroy_unknown(&store),
        Err(ResidentKeyErrorV1::Closed)
    );
    Ok(())
}

#[test]
fn nothing_is_destroyed_before_confirming_and_the_right_database_starts() -> TestResult {
    let state = state()?;
    let mut holder = created(&state, false)?;
    let first = handed_out(&mut holder, ROOM)?;
    let second = handed_out(&mut holder, MEMORY)?;
    drop(holder);
    let mut holder = ResidentKeyHolder::open(config(&state), file_key())?;
    let facts = holder.facts();
    let file = ResidentFileStateV1::Read(holder.facts());
    let unrelated = store_with(Vec::new());
    let refused = check_start(ResidentHolderV1::Gateway, &file, None, &unrelated);
    assert_eq!(
        refused.err(),
        Some(ResidentStartRefusalV1::UnknownHandedOutKeys(2))
    );
    assert_eq!(holder.facts(), facts);
    let right = store_with(vec![active(first), active(second)]);
    host_starts(&mut holder, &right, None)?;
    assert!(holder.with_keys(&[first], |_| ()).is_ok());
    assert!(holder.with_keys(&[second], |_| ()).is_ok());
    Ok(())
}

#[test]
fn confirming_can_be_run_again_after_a_crash_at_any_step() -> TestResult {
    for step in STEPS {
        let state = state()?;
        let mut holder = created(&state, false)?;
        let known = handed_out(&mut holder, ROOM)?;
        let unknown = handed_out(&mut holder, MEMORY)?;
        let store = store_with(vec![active(known)]);
        holder.hook = crash_at(step);
        let crashed = catch_unwind(AssertUnwindSafe(|| holder.destroy_unknown(&store)));
        assert!(crashed.is_err(), "{step:?}");
        drop(holder);
        let mut holder = ResidentKeyHolder::open(config(&state), file_key())?;
        holder.destroy_unknown(&store)?;
        host_starts(&mut holder, &store, None)?;
        assert!(finished(&state), "{step:?}");
        assert!(holder.with_keys(&[known], |_| ()).is_ok());
        assert!(!ids(&holder.facts()).contains(&unknown), "{step:?}");
    }
    Ok(())
}

#[test]
fn a_write_that_fails_destroys_nothing() -> TestResult {
    let state = state()?;
    let mut holder = created(&state, false)?;
    handed_out(&mut holder, ROOM)?;
    let facts = holder.facts();
    holder.hook = fail_at(Step::Written, 1);
    assert_eq!(
        holder.destroy_unknown(&store_with(Vec::new())),
        Err(ResidentKeyErrorV1::NotWritten)
    );
    assert_eq!(holder.facts(), facts);
    Ok(())
}

#[test]
fn a_damaged_store_stops_confirming() -> TestResult {
    let state = state()?;
    let mut holder = created(&state, false)?;
    handed_out(&mut holder, ROOM)?;
    let facts = holder.facts();
    let mut untimed = stored(1, now())?;
    untimed.time = None;
    let mut store = store_with(Vec::new());
    store.erasures = vec![untimed];
    let damaged = ResidentStartRefusalV1::ResidentStoreDamaged;
    assert_eq!(
        holder.destroy_unknown(&store),
        Err(ResidentKeyErrorV1::Start(damaged))
    );
    assert_eq!(holder.facts(), facts);
    Ok(())
}
