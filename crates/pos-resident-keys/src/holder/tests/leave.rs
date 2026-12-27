//! No change is written to a file that no start has accepted and that the
//! store says is older than the latest.

use super::copy::{look, place, placed, with_place};
use super::*;

#[test]
fn no_change_is_written_to_a_file_older_than_the_store_says() -> TestResult {
    let older = ResidentKeyErrorV1::Start(ResidentStartRefusalV1::KeyFileLostOrOld);
    let other = recovery_key(9)?.public_key();
    for backup in [false, true] {
        let state = state()?;
        drop(created(&state, backup)?);
        let mut holder = ResidentKeyHolder::open(config(&state), file_key())?;
        let facts = holder.facts();
        let newer = [noted(facts.file_id, facts.number + 1)];
        let mut store = store_with(Vec::new());
        store.files = newer.to_vec();
        let before = fs::read(key_path(&state))?;

        let set_up = holder.set_up_backup(recovery()?, &newer);
        assert_eq!(set_up.err(), Some(older));
        assert_eq!(holder.enter_check_code([0; 5], &newer), Err(older));
        assert_eq!(holder.change_recovery_key(other, &newer), Err(older));
        assert_eq!(holder.destroy_unknown(&store), Err(older));
        // A start doesn't accept it either.
        let file = ResidentFileStateV1::Read(holder.facts());
        let refused = check_start(ResidentHolderV1::Gateway, &file, None, &store);
        assert_eq!(
            refused.err(),
            Some(ResidentStartRefusalV1::KeyFileLostOrOld)
        );

        // Everything else needs a start.
        let not_started = ResidentKeyErrorV1::NotStarted;
        assert_eq!(holder.finish_start(), Err(not_started));
        assert_eq!(holder.make_keys(), Err(not_started));
        assert_eq!(holder.make_kept_out_key(ROOM), Err(not_started));
        assert_eq!(holder.mark_handed_out([1; 16]), Err(not_started));
        let destroyed = holder.destroy(erasure(1, Vec::new())?, now(), now());
        assert_eq!(destroyed.err(), Some(not_started));
        assert_eq!(holder.drop_due_entries(now(), None), Err(not_started));
        assert_eq!(holder.begin_add_place(now()).err(), Some(not_started));
        assert!(fs::read(key_path(&state))? == before, "{backup}");
    }
    Ok(())
}

#[test]
fn a_copy_is_not_prepared_before_a_start() -> TestResult {
    let state = state()?;
    let place = place()?;
    drop(with_place(&state, &place)?);
    let mut holder = ResidentKeyHolder::open(placed(&state, place.path()), file_key())?;
    let before = fs::read(key_path(&state))?;
    let looked = look(&mut holder, now())?;
    let prepared = holder.prepare_copy(&looked, now());
    assert_eq!(prepared.err(), Some(ResidentKeyErrorV1::NotStarted));
    assert!(
        fs::read(key_path(&state))? == before,
        "the key file differs"
    );
    Ok(())
}

#[test]
fn a_file_as_new_as_the_store_says_is_changed_before_a_start() -> TestResult {
    let state = state()?;
    drop(created(&state, false)?);
    let mut holder = ResidentKeyHolder::open(config(&state), file_key())?;
    let facts = holder.facts();
    let noted_at = |number| {
        [
            noted([9; 16], facts.number + 9),
            noted(facts.file_id, number),
        ]
    };
    holder.set_up_backup(recovery()?, &noted_at(facts.number))?;
    let number = holder.facts().number;
    assert!(number > facts.number);
    let code = holder.content.shared.check_code.ok_or("no code")?;
    holder.enter_check_code(code, &noted_at(number))?;
    let other = recovery_key(9)?.public_key();
    let changed = holder.change_recovery_key(other, &noted_at(number));
    assert_eq!(changed, Ok(true));
    Ok(())
}
