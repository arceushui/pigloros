//! What an operation says and writes: no error or debug form names a key, id,
//! path or person, and no file holds a key or a marked id in clear.

use std::fmt::Write as _;

use super::copy::{copy, look, place, placed, with_place};
use super::*;

/// The material of every key that these tests make.
const MATERIAL: [u8; 32] = [0x5a; 32];

fn known(bytes: &mut [u8]) -> std::result::Result<(), getrandom::Error> {
    if bytes.len() == MATERIAL.len() {
        bytes.copy_from_slice(&MATERIAL);
        return Ok(());
    }
    getrandom::fill(bytes)
}

/// A write whose every step fails with an error that names the secrets.
fn telling(secrets: &[String]) -> Hook {
    let text = secrets.join(" ");
    Box::new(move |_| Err(std::io::Error::other(text.clone())))
}

/// Takes down what a caller, and so a crash report, can print of a failure.
fn refused<T>(said: &mut String, wanted: ResidentKeyErrorV1, result: Result<T>) -> TestResult {
    let error = result.err().ok_or("not refused")?;
    assert_eq!(error, wanted);
    writeln!(said, "{error} {error:?}")?;
    Ok(())
}

/// Runs an operation in which something panics, and returns what a crash
/// report would say.
fn panicked<T>(operation: impl FnOnce() -> T) -> std::result::Result<String, &'static str> {
    let Err(payload) = catch_unwind(AssertUnwindSafe(operation)) else {
        return Err("no panic");
    };
    let message = payload.downcast::<String>();
    message.map(|text| *text).map_err(|_| "another payload")
}

fn broken(_: &mut [u8]) -> std::result::Result<(), getrandom::Error> {
    resume_unwind(Box::new("the entropy source broke".to_owned()))
}

#[test]
fn a_panic_passes_through_and_leaves_the_holder_and_the_file() -> TestResult {
    let Town {
        state,
        mut holder,
        marked,
        secrets,
        ..
    } = town()?;
    let before = fs::read(key_path(&state))?;
    // In the closure that is lent the keys.
    let mut said = panicked(|| {
        holder.with_keys::<()>(&[marked], |lent| {
            resume_unwind(Box::new(format!("{lent:?}")))
        })
    })?;
    // In the entropy source.
    holder.fill = broken;
    said += &panicked(|| holder.make_kept_out_key(MEMORY))?;
    holder.fill = known;
    // In a write, before the rename.
    holder.hook = Box::new(|step| {
        if step == Step::Rechecked {
            resume_unwind(Box::new(format!("{step:?}")));
        }
        Ok(())
    });
    said += &panicked(|| holder.make_kept_out_key(MEMORY))?;
    holder.hook = files::no_hook();
    silent(&said, &secrets);

    assert_eq!(fs::read(key_path(&state))?, before);
    holder.with_keys(&[marked], |_| ())?;
    holder.make_kept_out_key(MEMORY)?;
    assert_ne!(fs::read(key_path(&state))?, before);
    assert!(!state.path().join("resident-keys.v1.new").exists());
    Ok(())
}

/// A holder whose keys, ids and paths must not be said.
struct Town {
    state: TempDir,
    place: TempDir,
    holder: ResidentKeyHolder,
    /// A key that is handed out, and one that is only reserved.
    marked: [u8; 16],
    unmarked: [u8; 16],
    secrets: Vec<String>,
}

fn town() -> std::result::Result<Town, Box<dyn std::error::Error>> {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    holder.fill = known;
    holder.make_keys()?;
    copy(&mut holder, now())?;
    let marked = handed_out(&mut holder, ROOM)?;
    let unmarked = holder.take_ready(ROOM)?.ok_or("no key")?;
    holder.destroy(erasure(1, Vec::new())?, now(), now())?;
    let mut secrets = vec![
        state.path().display().to_string(),
        place.path().display().to_string(),
        "90, 90, 90".to_owned(),
        format!("{:?}", holder.facts().file_id),
        format!("{:?}", person()),
        person().inner().to_string(),
        format!("{:?}", room()),
        room().inner().to_string(),
        Ulid::from_bytes([1; 16]).to_string(),
    ];
    let keys = holder.facts().keys;
    secrets.extend(keys.iter().map(|key| format!("{:?}", key.key_id)));
    Ok(Town {
        state,
        place,
        holder,
        marked,
        unmarked,
        secrets,
    })
}

fn silent(said: &str, secrets: &[String]) {
    for (index, secret) in secrets.iter().enumerate() {
        assert!(!said.contains(secret), "secret {index} is said");
    }
}

#[test]
fn debug_forms_and_refusals_name_no_key_id_path_or_person() -> TestResult {
    use ResidentKeyErrorV1 as Error;
    let Town {
        state,
        place,
        mut holder,
        marked,
        unmarked,
        secrets,
    } = town()?;
    let settings = || placed(&state, place.path());
    let facts = holder.facts();
    let status = holder.status();
    let mut said = format!("{holder:?} {facts:?} {status:?}");
    write!(said, " {:?} {:?}", facts.keys, facts.log)?;
    said += &holder.with_keys(&[marked], |lent| format!("{lent:?}"))?;

    // The lock is taken before the file is looked for.
    let made_again = ResidentKeyHolder::create(settings(), file_key(), None);
    refused(&mut said, Error::Busy, made_again)?;
    let busy = ResidentKeyHolder::open(settings(), file_key());
    refused(&mut said, Error::Busy, busy)?;
    let lent = holder.with_keys(&[unmarked], |_| ());
    refused(&mut said, Error::UnknownKey, lent)?;
    let marked_again = holder.mark_handed_out(marked);
    refused(&mut said, Error::UnknownKey, marked_again)?;
    let empty = holder.destroy(retention(Vec::new()), now(), now());
    refused(&mut said, Error::Refused, empty)?;
    let code = holder.content.shared.check_code.ok_or("no code")?;
    let other_code = holder.enter_check_code([code[0] ^ 1; 5], &[]);
    refused(&mut said, Error::WrongCheckCode, other_code)?;
    let second_backup = holder.set_up_backup(recovery()?, &[]);
    refused(&mut said, Error::BackupExists, second_backup)?;
    drop(holder);
    let exists = ResidentKeyHolder::create(settings(), file_key(), None);
    refused(&mut said, Error::Exists, exists)?;
    silent(&said, &secrets);
    Ok(())
}

#[test]
fn a_failed_write_names_no_key_id_path_or_person() -> TestResult {
    use ResidentKeyErrorV1 as Error;
    let Town {
        state,
        place,
        mut holder,
        marked,
        unmarked,
        secrets,
    } = town()?;
    let mut said = String::new();
    let code = holder.content.shared.check_code.ok_or("no code")?;
    // The disk's own errors name everything; none of it comes through.
    holder.hook = telling(&secrets);
    let mark = holder.mark_handed_out(unmarked);
    refused(&mut said, Error::NotWritten, mark)?;
    let kept_out = holder.make_kept_out_key(MEMORY);
    refused(&mut said, Error::NotWritten, kept_out)?;
    let destroyed = holder.destroy(erasure(2, vec![marked])?, now(), now());
    refused(&mut said, Error::NotWritten, destroyed)?;
    let entered = holder.enter_check_code(code, &[]);
    refused(&mut said, Error::NotWritten, entered)?;
    let actions = plan_of(&holder, ResidentFileActionsV1::default());
    let started = holder.begin_start(actions, now());
    refused(&mut said, Error::NotWritten, started)?;
    holder.phase = Phase::Starting;
    let finished = holder.finish_start();
    refused(&mut said, Error::NotWritten, finished)?;
    let taken = holder.take_ready(ROOM);
    refused(&mut said, Error::NotStarted, taken)?;
    holder.phase = Phase::Started;

    holder.hook = fail_at(Step::DirectorySynced, 2);
    let closed = holder.destroy(erasure(2, vec![marked])?, now(), now());
    refused(&mut said, Error::Closed, closed)?;
    drop(holder);
    let other_key = Zeroizing::new([0; 32]);
    let unread = ResidentKeyHolder::open(placed(&state, place.path()), other_key);
    refused(&mut said, Error::Unreadable, unread)?;
    silent(&said, &secrets);
    Ok(())
}

#[test]
fn a_failed_copy_or_set_up_names_no_key_id_path_or_person() -> TestResult {
    use ResidentKeyErrorV1 as Error;
    // The directories are kept: without them the place is away.
    let Town {
        state: _state,
        place: _place,
        mut holder,
        secrets,
        ..
    } = town()?;
    let mut said = String::new();
    let looked = look(&mut holder, now())?;
    holder.hook = telling(&secrets);
    let noted = holder.prepare_copy(&looked, now());
    refused(&mut said, Error::NotWritten, noted)?;
    holder.hook = files::no_hook();
    let job = holder.prepare_copy(&looked, now())?.ok_or("no job")?;
    refused(&mut said, Error::JobOut, holder.begin_look(now()))?;
    refused(&mut said, Error::JobOut, holder.begin_add_place(now(), &[]))?;
    let written = job.run();
    write!(said, "{:?} {:?}", written.outcome(), looked.answer())?;
    holder.hook = telling(&secrets);
    let confirmed = holder.confirm(&written, now());
    refused(&mut said, Error::NotWritten, confirmed)?;
    holder.hook = files::no_hook();
    holder.confirm(&written, now())?;
    let number = NonZeroU64::new(holder.facts().number);
    holder.hook = telling(&secrets);
    let dropped = holder.drop_due_entries(days(400), number);
    refused(&mut said, Error::NotWritten, dropped)?;

    let mut job = holder.begin_add_place(now(), &[])?;
    job.hook = telling(&secrets);
    let failed = holder.add_second_place(&job.run(), &[]);
    refused(&mut said, Error::PlaceRefused, failed)?;
    let done = holder.begin_add_place(now(), &[])?.run();
    let added = holder.add_second_place(&done, &[]);
    refused(&mut said, Error::NotWritten, added)?;
    silent(&said, &secrets);
    Ok(())
}

#[test]
fn no_file_holds_a_key_or_a_marked_id_in_clear() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    holder.fill = known;
    holder.make_keys()?;
    copy(&mut holder, now())?;
    let marked = handed_out(&mut holder, ROOM)?;
    let kept_out = holder.make_kept_out_key(MEMORY)?;
    holder.mark_handed_out(kept_out)?;
    holder.destroy(erasure(1, Vec::new())?, now(), now())?;
    holder.destroy(permission(2, None), now(), now())?;
    copy(&mut holder, days(1))?.ok_or("not confirmed")?;
    let file_id = holder.facts().file_id;
    let person = [0x66; 16];
    let room = [0x55; 16];
    let secrets = [&MATERIAL[..], &marked, &kept_out, &person, &room];
    let mut files = 0;
    for directory in [&state, &place] {
        for found in fs::read_dir(directory.path())? {
            let path = found?.path();
            let bytes = fs::read(&path)?;
            let holds = |wanted: &[u8]| bytes.windows(wanted.len()).any(|w| w == wanted);
            assert!(secrets.iter().all(|secret| !holds(secret)), "{path:?}");
            // The copy's clear header tells the file id.
            assert!(directory.path() == place.path() || !holds(&file_id));
            files += 1;
        }
    }
    // The key file, its lock, the copy and the mark.
    assert_eq!(files, 4);
    Ok(())
}
