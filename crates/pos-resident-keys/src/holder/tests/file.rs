//! Creating, opening, starting, and what failed writes and crashes leave.

use super::*;
use crate::ResidentRegistryActionV1;

const STEPS: [Step; 6] = [
    Step::Created,
    Step::Written,
    Step::Synced,
    Step::Rechecked,
    Step::Renamed,
    Step::DirectorySynced,
];

#[test]
fn a_new_file_is_private_has_number_one_and_is_not_started() -> TestResult {
    let directory = state()?;
    let mut holder = ResidentKeyHolder::create(config(&directory), file_key(), None)?;
    let facts = holder.facts();
    assert_eq!(facts.number, 1);
    assert_eq!(facts.holder, ResidentHolderV1::Gateway);
    assert!(!facts.backup && !facts.just_restored);
    assert!(facts.keys.is_empty() && facts.log.is_empty());
    assert_ne!(facts.file_id, [0; 16]);
    let mode = fs::metadata(key_path(&directory))?.permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(directory.path().join("resident-keys.v1.lock").exists());
    assert_eq!(holder.take_ready(ROOM), Err(ResidentKeyErrorV1::NotStarted));
    Ok(())
}

#[test]
fn the_inference_service_has_names_of_its_own() -> TestResult {
    let directory = state()?;
    let mut settings = config(&directory);
    settings.holder = ResidentHolderV1::Inference;
    settings.roles = vec![ResidentRoleV1::Provenance];
    let mut holder = ResidentKeyHolder::create(settings, file_key(), None)?;
    start(&mut holder)?;
    assert_eq!(holder.make_keys()?, 32);
    assert!(directory.path().join("provenance-keys.v1").exists());
    assert!(directory.path().join("provenance-keys.v1.lock").exists());
    Ok(())
}

#[test]
fn only_one_holder_opens_a_file_and_nothing_is_written_over() -> TestResult {
    let directory = state()?;
    let first = ResidentKeyHolder::create(config(&directory), file_key(), None)?;
    let facts = first.facts();
    assert_eq!(
        ResidentKeyHolder::open(config(&directory), file_key()).err(),
        Some(ResidentKeyErrorV1::Busy)
    );
    drop(first);
    assert_eq!(
        ResidentKeyHolder::create(config(&directory), file_key(), None).err(),
        Some(ResidentKeyErrorV1::Exists)
    );
    let opened = ResidentKeyHolder::open(config(&directory), file_key())?;
    assert_eq!(opened.facts(), facts);
    Ok(())
}

#[test]
fn open_tells_a_missing_file_from_one_that_cant_be_read() -> TestResult {
    let directory = state()?;
    let open = |key| ResidentKeyHolder::open(config(&directory), key).err();
    assert_eq!(open(file_key()), Some(ResidentKeyErrorV1::Missing));
    drop(ResidentKeyHolder::create(
        config(&directory),
        file_key(),
        None,
    )?);
    let other = Zeroizing::new([0; 32]);
    assert_eq!(open(other), Some(ResidentKeyErrorV1::Unreadable));
    fs::set_permissions(key_path(&directory), Permissions::from_mode(0o644))?;
    assert_eq!(open(file_key()), Some(ResidentKeyErrorV1::Unreadable));
    fs::set_permissions(directory.path(), Permissions::from_mode(0o755))?;
    assert_eq!(open(file_key()), Some(ResidentKeyErrorV1::Unreadable));
    assert_eq!(
        ResidentKeyHolder::create(config(&directory), file_key(), None).err(),
        Some(ResidentKeyErrorV1::Unreadable)
    );
    Ok(())
}

#[test]
fn open_removes_an_unfinished_file_and_refuses_one_it_cant_remove() -> TestResult {
    let directory = state()?;
    drop(ResidentKeyHolder::create(
        config(&directory),
        file_key(),
        None,
    )?);
    let unfinished = directory.path().join("resident-keys.v1.new");
    fs::write(&unfinished, b"left over")?;
    drop(ResidentKeyHolder::open(config(&directory), file_key())?);
    assert!(!unfinished.exists());
    fs::create_dir(&unfinished)?;
    assert_eq!(
        ResidentKeyHolder::open(config(&directory), file_key()).err(),
        Some(ResidentKeyErrorV1::Unreadable)
    );
    Ok(())
}

#[test]
fn a_first_write_that_fails_leaves_no_key_file() -> TestResult {
    let directory = state()?;
    fs::create_dir(directory.path().join("resident-keys.v1.new"))?;
    assert_eq!(
        ResidentKeyHolder::create(config(&directory), file_key(), None).err(),
        Some(ResidentKeyErrorV1::NotWritten)
    );
    assert!(!key_path(&directory).exists());
    Ok(())
}

#[test]
fn missing_entropy_is_reported_by_each_draw() -> TestResult {
    fn refuse<const N: usize>(bytes: &mut [u8]) -> std::result::Result<(), getrandom::Error> {
        if bytes.len() == N {
            return Err(getrandom::Error::UNSUPPORTED);
        }
        getrandom::fill(bytes)
    }
    let fills: [Fill; 3] = [refuse::<16>, refuse::<5>, refuse::<32>];
    for fill in fills {
        let directory = state()?;
        let made =
            ResidentKeyHolder::create_with(config(&directory), file_key(), Some(recovery()?), fill);
        assert_eq!(made.err(), Some(ResidentKeyErrorV1::Entropy));
    }
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    for fill in [refuse::<16> as Fill, refuse::<32>] {
        holder.fill = fill;
        assert_eq!(holder.make_keys(), Err(ResidentKeyErrorV1::Entropy));
        assert_eq!(
            holder.make_kept_out_key(ROOM),
            Err(ResidentKeyErrorV1::Entropy)
        );
    }
    for fill in [refuse::<5> as Fill, refuse::<32>] {
        holder.fill = fill;
        assert_eq!(
            holder.set_up_backup(recovery()?, &[]),
            Err(ResidentKeyErrorV1::Entropy)
        );
    }
    Ok(())
}

#[test]
fn a_start_has_two_file_steps_in_their_order() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let marked = handed_out(&mut holder, ROOM)?;
    let unmarked = holder.take_ready(ROOM)?.ok_or("no key")?;
    let doomed = holder.take_ready(MEMORY)?.ok_or("no key")?;
    let mut restored = holder.content.clone();
    restored.host.just_restored = true;
    holder.commit(restored, holder.not_older_than(&[])?)?;
    drop(holder);
    let mut holder = reopened_unstarted(&directory)?;
    assert_eq!(holder.finish_start(), Err(ResidentKeyErrorV1::NotStarted));
    let actions = ResidentFileActionsV1 {
        log: vec![(erasure(1, vec![doomed])?, days(1))],
        destroy: vec![marked],
        mark: vec![unmarked, unmarked, marked, [9; 16]],
    };
    let (_, left) = holder.begin_start(plan_of(&holder, actions), now())?;
    assert_eq!(left, ResidentStartLeftV1::default());
    assert_eq!(holder.make_keys(), Err(ResidentKeyErrorV1::NotStarted));
    assert_eq!(holder.finish_start()?, SAID_NOTHING);
    let facts = holder.facts();
    assert!(!facts.just_restored);
    let fact = |id| facts.keys.iter().find(|key| key.key_id == id);
    assert!(fact(marked).is_none() && fact(doomed).is_none());
    assert!(fact(unmarked).is_some_and(|key| key.handed_out));
    assert_eq!(facts.log.len(), 1);
    assert!(facts.log[0].held);
    assert_eq!(facts.log[0].entry.time, days(1));
    assert_eq!(facts.log[0].entry.number, facts.number);
    Ok(())
}

fn reopened_unstarted(directory: &TempDir) -> Result<ResidentKeyHolder> {
    ResidentKeyHolder::open(config(directory), file_key())
}

#[test]
fn the_file_part_of_a_plan_is_enough_for_the_file_steps() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let doomed = handed_out(&mut holder, ROOM)?;
    drop(holder);
    let mut holder = reopened_unstarted(&directory)?;
    let facts = holder.facts();
    let plan = ResidentFilePlanV1 {
        file_id: facts.file_id,
        number: facts.number,
        actions: ResidentFileActionsV1 {
            log: vec![(retention(vec![doomed]), days(1))],
            destroy: vec![doomed],
            mark: Vec::new(),
        },
    };
    // It is refused for another file id and for another number.
    let mut other_id = plan.clone();
    other_id.file_id[0] ^= 1;
    let mut other_number = plan.clone();
    other_number.number -= 1;
    for stale in [other_id, other_number] {
        let refused = holder.begin_file_start(&stale, now());
        assert_eq!(refused, Err(ResidentKeyErrorV1::StalePlan));
        assert_eq!(holder.facts(), facts);
        assert_eq!(holder.finish_start(), Err(ResidentKeyErrorV1::NotStarted));
    }
    let left = holder.begin_file_start(&plan, now())?;
    assert_eq!(left, ResidentStartLeftV1::default());
    // The file has another number now, so the plan is stale.
    let again = holder.begin_file_start(&plan, now());
    assert_eq!(again, Err(ResidentKeyErrorV1::StalePlan));
    assert_eq!(holder.finish_start()?, SAID_NOTHING);
    let after = holder.facts();
    assert_eq!(after.number, facts.number + 1);
    assert!(after.keys.iter().all(|key| key.key_id != doomed));
    assert_eq!(after.log.len(), 1);
    Ok(())
}

#[test]
fn a_start_keeps_the_keys_of_an_entry_that_does_not_fit() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let kept = handed_out(&mut holder, ROOM)?;
    let gone = handed_out(&mut holder, MEMORY)?;
    let mut key_ids = countless(3_500_000);
    key_ids.push(kept);
    let actions = ResidentFileActionsV1 {
        log: vec![
            (retention(key_ids), now()),
            (erasure(1, vec![gone])?, now()),
        ],
        destroy: vec![kept],
        mark: Vec::new(),
    };
    let mut plan = plan_of(&holder, actions);
    plan.store.destroyed = vec![kept, gone];
    plan.with_registry = [kept, gone]
        .map(|key_id| ResidentRegistryActionV1 {
            key_id,
            lost: false,
            log_entry: None,
        })
        .to_vec();
    let (plan, left) = holder.begin_start(plan, now())?;
    // The row of a key that stays is left to the next start.
    assert_eq!(plan.store.destroyed, [gone]);
    let registry: Vec<_> = plan.with_registry.iter().map(|a| a.key_id).collect();
    assert_eq!(registry, [gone]);
    assert_eq!(left.entries.len(), 1);
    assert_eq!(left.keys.len(), 3_500_001);
    assert!(left.keys.contains(&kept) && !left.keys.contains(&gone));
    let text = format!("{left:?}");
    assert_eq!(text, "ResidentStartLeftV1 { entries: 1, keys: 3500001 }");
    let facts = holder.facts();
    assert_eq!(facts.log.len(), 1);
    assert!(facts.keys.iter().any(|key| key.key_id == kept));
    assert!(!facts.keys.iter().any(|key| key.key_id == gone));
    Ok(())
}

#[test]
fn a_write_that_fails_before_the_rename_changes_nothing() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let before = holder.facts();
    let bytes = fs::read(key_path(&directory))?;
    for step in &STEPS[..4] {
        holder.hook = fail_at(*step, 1);
        assert_eq!(holder.make_keys(), Err(ResidentKeyErrorV1::NotWritten));
        assert_eq!(holder.facts(), before);
        assert_eq!(fs::read(key_path(&directory))?, bytes);
        assert_eq!(holder.take_ready(ROOM)?, None);
    }
    assert_eq!(holder.make_keys()?, 64);
    Ok(())
}

#[test]
fn a_failed_step_after_the_rename_writes_the_whole_content_again() -> TestResult {
    for step in [Step::Renamed, Step::DirectorySynced] {
        let directory = state()?;
        let mut holder = created(&directory, false)?;
        holder.hook = fail_at(step, 1);
        assert_eq!(holder.make_keys(), Ok(64), "{step:?}");
        let facts = holder.facts();
        drop(holder);
        assert_eq!(ordered(reopened(&directory)?.facts()), ordered(facts));
    }
    Ok(())
}

#[test]
fn a_rename_that_fails_leaves_the_old_content_which_is_written_again() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let before = holder.facts();
    let unfinished = directory.path().join("resident-keys.v1.new");
    let mut taken = false;
    holder.hook = Box::new(move |step| {
        if step == Step::Rechecked && !taken {
            taken = true;
            fs::remove_file(&unfinished)?;
        }
        Ok(())
    });
    assert_eq!(holder.make_keys(), Err(ResidentKeyErrorV1::NotWritten));
    assert_eq!(holder.facts(), before);
    assert_eq!(holder.make_keys()?, 64);
    Ok(())
}

#[test]
fn a_holder_that_cant_settle_a_write_stays_closed() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let marked = handed_out(&mut holder, ROOM)?;
    holder.hook = fail_at(Step::DirectorySynced, 2);
    assert_eq!(
        holder.destroy(retention(vec![marked]), now(), now()),
        Err(ResidentKeyErrorV1::Closed)
    );
    let closed = Err(ResidentKeyErrorV1::Closed);
    assert_eq!(holder.make_keys(), Err(ResidentKeyErrorV1::Closed));
    assert_eq!(holder.with_keys(&[marked], |_| ()), closed);
    assert_eq!(holder.finish_start(), Err(ResidentKeyErrorV1::Closed));
    assert_eq!(holder.enter_check_code([0; 5], &[]), closed);
    let actions = plan_of(&holder, ResidentFileActionsV1::default());
    assert_eq!(
        holder.begin_start(actions, now()).err(),
        Some(ResidentKeyErrorV1::Closed)
    );
    assert_eq!(
        holder.set_up_backup(recovery()?, &[]),
        Err(ResidentKeyErrorV1::Closed)
    );
    drop(holder);
    assert!(reopened(&directory).is_ok());

    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let path = key_path(&directory);
    holder.hook = Box::new(move |step| {
        if step == Step::Renamed {
            fs::remove_file(&path)?;
            return Err(std::io::Error::other("injected"));
        }
        Ok(())
    });
    assert_eq!(holder.make_keys(), Err(ResidentKeyErrorV1::Closed));
    Ok(())
}

#[test]
fn a_crash_after_any_step_leaves_the_old_or_the_new_content() -> TestResult {
    for step in STEPS {
        let directory = state()?;
        let mut holder = created(&directory, false)?;
        let marked = handed_out(&mut holder, ROOM)?;
        let before = ordered(holder.facts());
        holder.hook = crash_at(step);
        let crashed = catch_unwind(AssertUnwindSafe(|| {
            holder.destroy(retention(vec![marked]), now(), now())
        }));
        assert!(crashed.is_err(), "{step:?}");
        drop(holder);
        let facts = ordered(reopened(&directory)?.facts());
        let renamed = matches!(step, Step::Renamed | Step::DirectorySynced);
        if renamed {
            assert_eq!(facts.log.len(), 1, "{step:?}");
            assert!(!facts.keys.iter().any(|key| key.key_id == marked));
        } else {
            assert_eq!(facts.log, before.log, "{step:?}");
            assert_eq!(facts.keys, before.keys, "{step:?}");
        }
        assert!(!directory.path().join("resident-keys.v1.new").exists());
    }
    Ok(())
}

#[test]
fn no_debug_form_and_no_file_holds_an_id_in_clear() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let marked = handed_out(&mut holder, ROOM)?;
    holder.destroy(erasure(0x77, Vec::new())?, now(), now())?;
    let lent = holder.with_keys(&[marked], |keys| format!("{keys:?}"))?;
    let facts = holder.facts();
    let actions = ResidentFileActionsV1 {
        log: vec![(erasure(0x77, vec![marked])?, now())],
        destroy: vec![marked],
        mark: vec![marked],
    };
    let text = format!(
        "{holder:?} {lent} {facts:?} {:?} {:?} {actions:?}",
        facts.keys, facts.log
    );
    let person = person().inner().to_string();
    let room = room().inner().to_string();
    for (index, secret) in [
        format!("{marked:?}"),
        format!("{:?}", facts.file_id),
        person,
        room,
        directory.path().display().to_string(),
    ]
    .iter()
    .enumerate()
    {
        assert!(!text.contains(secret), "secret {index} is said");
    }
    assert_eq!(
        format!("{holder:?} {lent}"),
        "ResidentKeyHolder { holder: Gateway, .. } ResidentLentKeys { role: RoomSpeech, .. }"
    );
    let number = facts.number;
    assert_eq!(
        format!("{facts:?}"),
        format!(
            "ResidentFileFactsV1 {{ holder: Gateway, number: {number}, dropped_through: 0, \
             just_restored: false, keys: 64, log: 1, confirmed_number: None, \
             stands_in: true, backup: false, .. }}"
        )
    );
    assert!(format!("{:?}", facts.keys).contains(
        "ResidentKeyFactV1 { role: RoomSpeech, handed_out: true, \
             kept_out_of_copy: false, .. }"
    ));
    assert_eq!(
        format!("{:?} {actions:?}", facts.log),
        format!(
            "[ResidentLogFactV1 {{ number: {number}, held: true, .. }}] \
             ResidentFileActionsV1 {{ log: 1, destroy: 1, mark: 1 }}"
        )
    );
    let bytes = fs::read(key_path(&directory))?;
    for id in [marked, facts.file_id, [0x77; 16], [0x66; 16]] {
        assert!(!bytes.windows(id.len()).any(|window| window == id));
    }
    Ok(())
}
