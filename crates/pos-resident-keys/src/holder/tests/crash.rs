//! A panic in an operation: its message names no key, id, path or person. A
//! write step, a job step or the source of random bytes is made to panic.

use std::num::NonZeroU64;

use super::copy::{again, copy, look, place, with_place};
use super::*;
use crate::holder::files::no_hook;

/// Runs an operation that must panic, and searches the message.
fn searched<T>(secrets: &[String], operation: impl FnOnce() -> T) -> TestResult {
    let crashed = catch_unwind(AssertUnwindSafe(operation));
    let message = crashed.err().ok_or("no panic")?;
    let text = message.downcast_ref::<&str>().ok_or("another payload")?;
    assert!(
        secrets.iter().all(|secret| !text.contains(secret)),
        "{text}"
    );
    Ok(())
}

/// What no message may name, for a holder and one of its keys.
fn secrets(
    holder: &ResidentKeyHolder,
    key_id: [u8; 16],
    directories: [&TempDir; 2],
) -> Vec<String> {
    let mut secrets = vec![
        format!("{key_id:?}"),
        format!("{:?}", holder.facts().file_id),
        person().inner().to_string(),
        room().inner().to_string(),
    ];
    secrets.extend(
        directories
            .iter()
            .map(|directory| directory.path().display().to_string()),
    );
    secrets
}

#[test]
fn a_panic_while_writing_the_key_file_names_nothing() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let directories = [&state, &place];
    holder.hook = crash_at(Step::Created);
    searched(&secrets(&holder, [0x77; 16], directories), || {
        holder.make_keys()
    })?;
    holder.hook = no_hook();
    holder.make_keys()?;
    copy(&mut holder, now())?;
    let marked = holder.take_ready(ROOM)?.ok_or("no key")?;
    let secrets = secrets(&holder, marked, directories);
    holder.hook = crash_at(Step::Created);
    searched(&secrets, || holder.mark_handed_out(marked))?;
    holder.hook = no_hook();
    holder.mark_handed_out(marked)?;
    holder.hook = crash_at(Step::Written);
    searched(&secrets, || holder.make_kept_out_key(MEMORY))?;
    let deletion = erasure(1, vec![marked])?;
    searched(&secrets, || holder.destroy(deletion, now(), now()))?;
    searched(&secrets, || {
        holder.begin_start(&ResidentFileActionsV1::default(), now())
    })?;
    holder.phase = Phase::Starting;
    searched(&secrets, || holder.finish_start())?;
    holder.phase = Phase::Started;
    let code = holder.content.shared.check_code.ok_or("no code")?;
    searched(&secrets, || holder.enter_check_code(code))?;
    Ok(())
}

#[test]
fn a_panic_in_a_copy_or_a_job_names_nothing() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let directories = [&state, &place];
    holder.make_keys()?;
    copy(&mut holder, now())?;
    let marked = handed_out(&mut holder, ROOM)?;
    let secrets = secrets(&holder, marked, directories);
    holder.destroy(erasure(1, vec![marked])?, now(), now())?;

    let looked = look(&mut holder, now())?;
    holder.hook = crash_at(Step::Created);
    searched(&secrets, || holder.prepare_copy(&looked, now()))?;
    drop(holder);

    let mut holder = again(&state, &place)?;
    let looked = look(&mut holder, now())?;
    let mut job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
    job.hook = crash_at(Step::Renamed);
    searched(&secrets, || job.run())?;
    drop(holder);

    let mut holder = again(&state, &place)?;
    let looked = look(&mut holder, now())?;
    let job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
    let written = job.run();
    holder.hook = crash_at(Step::Created);
    searched(&secrets, || holder.confirm(&written, now()))?;
    holder.hook = no_hook();
    holder.confirm(&written, now())?;

    let noted = NonZeroU64::new(holder.facts().number);
    holder.hook = crash_at(Step::Created);
    searched(&secrets, || holder.drop_due_entries(days(400), noted))?;

    let mut job = holder.begin_add_place(now())?;
    job.hook = crash_at(Step::Created);
    searched(&secrets, || job.run())?;
    let done = holder.begin_add_place(now())?.run();
    searched(&secrets, || holder.add_second_place(&done))?;
    Ok(())
}

#[test]
fn a_panic_while_making_a_file_or_a_backup_names_nothing() -> TestResult {
    let state = state()?;
    let secrets = [state.path().display().to_string()];
    searched(&secrets, || {
        ResidentKeyHolder::create_with(config(&state), file_key(), None, |_| {
            resume_unwind(Box::new("crash"))
        })
    })?;
    let mut holder = created(&state, false)?;
    let recovery = recovery()?;
    holder.hook = crash_at(Step::Created);
    searched(&secrets, || holder.set_up_backup(recovery))?;
    Ok(())
}
