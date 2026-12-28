//! Setting up a second place, and what a look makes of one.

use std::os::unix::fs::{symlink, MetadataExt as _};
use std::path::Path;

use pos_crypto::resident::copy::MAX_RESIDENT_COPY_BYTES;

use super::copy::{again, copy, look, place, placed, set_up, with_place};
use super::*;
use crate::holder::files::Found;
use crate::ResidentPlaceAnswerV1;

const AWAY: ResidentPlaceAnswerV1 = ResidentPlaceAnswerV1::Away;
const NOT_OURS: ResidentPlaceAnswerV1 = ResidentPlaceAnswerV1::NotOurs;

fn mark_path(place: &Path) -> PathBuf {
    place.join("resident-keys.v1.place")
}

fn private_directory_in(parent: &Path, name: &str) -> std::io::Result<PathBuf> {
    let path = parent.join(name);
    fs::create_dir(&path)?;
    fs::set_permissions(&path, Permissions::from_mode(0o700))?;
    Ok(path)
}

/// A holder with a backup whose second place is at a path.
fn holding(
    state: &TempDir,
    path: &Path,
) -> std::result::Result<ResidentKeyHolder, Box<dyn std::error::Error>> {
    let mut holder = ResidentKeyHolder::create(placed(state, path), file_key(), Some(recovery()?))?;
    start(&mut holder)?;
    Ok(holder)
}

#[test]
fn setting_up_writes_the_mark_and_a_new_check_code() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = holding(&state, place.path())?;
    assert_eq!(look(&mut holder, now())?.answer(), AWAY);
    let code = holder.content.shared.check_code.ok_or("no code")?;
    holder.enter_check_code(code, &[])?;
    set_up(&mut holder)?;
    let mark = mark_path(place.path());
    assert_eq!(fs::read(&mark)?, b"PiglorOS.ResidentCopyPlace.v1");
    assert_eq!(fs::metadata(&mark)?.permissions().mode() & 0o777, 0o600);
    assert_ne!(holder.content.shared.check_code, Some(code));
    assert!(!holder.status().check_code_entered);
    assert_eq!(
        holder.status().next_copy_try,
        Some(WallTime::from_micros(0))
    );
    assert_eq!(holder.status().last_answer, None);
    // A second disk, or the same one again, is set up over its mark.
    fs::write(&mark, b"changed")?;
    assert_eq!(look(&mut holder, now())?.answer(), AWAY);
    set_up(&mut holder)?;
    assert_eq!(
        look(&mut holder, now())?.answer(),
        ResidentPlaceAnswerV1::Empty { writable: true }
    );
    Ok(())
}

#[test]
fn setting_up_needs_a_backup_and_a_named_place() -> TestResult {
    let state = state()?;
    let mut holder = created(&state, false)?;
    assert_eq!(
        holder.begin_add_place(now(), &[]).err(),
        Some(ResidentKeyErrorV1::NoBackup)
    );
    assert_eq!(
        holder.begin_look(now()).err(),
        Some(ResidentKeyErrorV1::NoBackup)
    );
    assert_eq!(holder.status().next_copy_try, None);
    holder.set_up_backup(recovery()?, &[])?;
    assert_eq!(
        holder.begin_add_place(now(), &[]).err(),
        Some(ResidentKeyErrorV1::PlaceRefused)
    );
    Ok(())
}

#[test]
fn a_place_on_a_file_system_in_use_is_refused_and_away() -> TestResult {
    // Root, the state directory and another named directory, each alone.
    let on_root = state()?;
    let shared = place()?;
    let state_on_shared = private_directory_in(shared.path(), "state")?;
    let beside_state = private_directory_in(shared.path(), "place")?;
    let other = place()?;
    let cases = [
        (
            state_on_shared.clone(),
            on_root.path().to_path_buf(),
            Vec::new(),
        ),
        (state_on_shared, beside_state, Vec::new()),
        (
            private_directory_in(on_root.path(), "state")?,
            private_directory_in(shared.path(), "second")?,
            vec![other.path().to_path_buf()],
        ),
    ];
    for (state_directory, second, other_directories) in cases {
        let settings = ResidentKeyConfigV1 {
            holder: ResidentHolderV1::Gateway,
            state_directory: state_directory.clone(),
            roles: vec![ROOM],
            second_place: Some(second.clone()),
            other_directories,
        };
        fs::set_permissions(&second, Permissions::from_mode(0o700))?;
        let mut holder = ResidentKeyHolder::create(settings, file_key(), Some(recovery()?))?;
        start(&mut holder)?;
        assert_eq!(set_up(&mut holder), Err(ResidentKeyErrorV1::PlaceRefused));
        assert!(!mark_path(&second).exists());
        put_mark(&second)?;
        assert_eq!(look(&mut holder, now())?.answer(), AWAY);
        fs::remove_file(mark_path(&second))?;
        drop(holder);
        for name in ["resident-keys.v1", "resident-keys.v1.lock"] {
            fs::remove_file(state_directory.join(name))?;
        }
    }
    Ok(())
}

fn put_mark(place: &Path) -> std::io::Result<()> {
    let path = mark_path(place);
    fs::write(&path, b"PiglorOS.ResidentCopyPlace.v1")?;
    fs::set_permissions(path, Permissions::from_mode(0o600))
}

#[test]
fn setting_up_refuses_what_is_not_private_and_a_failed_write() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = holding(&state, place.path())?;
    let refused = Err(ResidentKeyErrorV1::PlaceRefused);
    for name in ["resident-keys.v1.place", "resident-keys.v1.copy"] {
        let path = place.path().join(name);
        fs::write(&path, b"x")?;
        fs::set_permissions(&path, Permissions::from_mode(0o644))?;
        assert_eq!(set_up(&mut holder), refused, "{name}");
        fs::remove_file(&path)?;
    }
    fs::set_permissions(place.path(), Permissions::from_mode(0o750))?;
    assert_eq!(set_up(&mut holder), refused);
    fs::set_permissions(place.path(), Permissions::from_mode(0o700))?;
    for step in [Step::Synced, Step::DirectorySynced] {
        let mut job = holder.begin_add_place(now(), &[])?;
        job.hook = fail_at(step, 1);
        assert_eq!(holder.add_second_place(&job.run(), &[]), refused);
    }
    // A directory that isn't there is refused.
    let mut job = holder.begin_add_place(now(), &[])?;
    job.place.path = place.path().join("missing");
    assert_eq!(holder.add_second_place(&job.run(), &[]), refused);
    set_up(&mut holder)?;
    Ok(())
}

#[test]
fn a_check_code_that_cant_be_drawn_or_written_keeps_the_old_one() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let code = holder.content.shared.check_code;
    let done = holder.begin_add_place(now(), &[])?.run();
    holder.fill = |_| Err(getrandom::Error::UNSUPPORTED);
    assert_eq!(
        holder.add_second_place(&done, &[]),
        Err(ResidentKeyErrorV1::Entropy)
    );
    holder.fill = getrandom::fill;
    holder.hook = fail_at(Step::Written, 1);
    assert_eq!(
        holder.add_second_place(&done, &[]),
        Err(ResidentKeyErrorV1::NotWritten)
    );
    assert_eq!(holder.content.shared.check_code, code);
    holder.phase = Phase::Closed;
    assert_eq!(
        holder.add_second_place(&done, &[]),
        Err(ResidentKeyErrorV1::Closed)
    );
    Ok(())
}

#[test]
fn a_place_that_fails_a_check_is_away() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    copy(&mut holder, now())?;
    let copy_path = place.path().join("resident-keys.v1.copy");
    let mark = mark_path(place.path());
    let answer = |holder: &mut ResidentKeyHolder| look(holder, now()).map(|l| l.answer());

    fs::set_permissions(&copy_path, Permissions::from_mode(0o644))?;
    assert_eq!(answer(&mut holder)?, AWAY);
    fs::set_permissions(&copy_path, Permissions::from_mode(0o600))?;
    fs::set_permissions(place.path(), Permissions::from_mode(0o500))?;
    assert_eq!(answer(&mut holder)?, AWAY);
    fs::set_permissions(place.path(), Permissions::from_mode(0o700))?;
    fs::set_permissions(&mark, Permissions::from_mode(0o640))?;
    assert_eq!(answer(&mut holder)?, AWAY);
    fs::remove_file(&mark)?;
    assert_eq!(answer(&mut holder)?, AWAY);
    holder.config.second_place = Some(place.path().join("unmounted"));
    assert_eq!(answer(&mut holder)?, AWAY);
    Ok(())
}

#[test]
fn what_cant_be_replaced_is_not_ours_whatever_else_is_wrong() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let copy_path = place.path().join("resident-keys.v1.copy");
    fs::remove_file(mark_path(place.path()))?;
    let answer = |holder: &mut ResidentKeyHolder| look(holder, now()).map(|l| l.answer());

    fs::File::create(&copy_path)?.set_len(u64::try_from(MAX_RESIDENT_COPY_BYTES)? + 1)?;
    assert_eq!(answer(&mut holder)?, NOT_OURS);
    fs::remove_file(&copy_path)?;
    fs::create_dir(&copy_path)?;
    assert_eq!(answer(&mut holder)?, NOT_OURS);
    fs::remove_dir(&copy_path)?;
    symlink(mark_path(place.path()), &copy_path)?;
    assert_eq!(answer(&mut holder)?, NOT_OURS);
    Ok(())
}

#[test]
fn a_disk_error_while_reading_the_copy_is_away() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    let job = holder.begin_look(now())?;
    assert_eq!(job.judge(Found::Unreadable), Err(AWAY));
    assert_eq!(job.judge(Found::Other), Err(NOT_OURS));
    assert_eq!(job.judge(Found::Nothing), Ok((None, true)));
    Ok(())
}

#[test]
fn a_full_or_read_only_place_keeps_its_confirmed_copy_and_gets_no_new_one() -> TestResult {
    let state = state()?;
    let place = place()?;
    let mut holder = with_place(&state, &place)?;
    copy(&mut holder, now())?;
    holder.make_keys()?;
    let full = |holder: &mut ResidentKeyHolder| {
        let mut job = holder.begin_look(now())?;
        job.needed = u64::MAX;
        Ok::<_, ResidentKeyErrorV1>(job.run())
    };
    let unwritable = ResidentPlaceAnswerV1::Confirmed { writable: false };
    let looked = full(&mut holder)?;
    assert_eq!(looked.answer(), unwritable);
    assert_eq!(
        holder.prepare_copy(&looked, now()).err(),
        Some(ResidentKeyErrorV1::NotWritable)
    );
    // A name that can't be written stands for a read-only disk.
    fs::create_dir(place.path().join("resident-keys.v1.copy.new"))?;
    let bytes = fs::read(state.path().join("resident-keys.v1"))?;
    for _ in 0..5 {
        let mut again = holder.begin_look(now())?;
        again.needed = 0;
        let looked = again.run();
        assert_eq!(looked.answer(), unwritable);
        assert!(holder.prepare_copy(&looked, now()).is_err());
    }
    assert!(holder.content.host.begun_copies.is_empty());
    assert!(holder.content.host.confirmed_copy.is_some());
    assert_eq!(fs::read(state.path().join("resident-keys.v1"))?, bytes);

    // Restarts try again, and the key file doesn't grow with them.
    let confirmed = holder.content.host.confirmed_copy;
    drop(holder);
    for _ in 0..5 {
        let mut holder = again(&state, &place)?;
        let looked = look(&mut holder, now())?;
        assert_eq!(looked.answer(), unwritable);
        assert!(holder.prepare_copy(&looked, now()).is_err());
        assert!(holder.content.host.begun_copies.is_empty());
        assert_eq!(holder.content.host.confirmed_copy, confirmed);
        let length = fs::metadata(state.path().join("resident-keys.v1"))?.len();
        assert_eq!(length, bytes.len() as u64);
    }
    Ok(())
}

#[test]
fn state_directory_root_and_place_on_three_file_systems() -> TestResult {
    let on_root = state()?;
    // `/run/lock` and `/dev/shm` are two memory file systems of their own.
    let state = tempfile::tempdir_in("/run/lock")?;
    fs::set_permissions(state.path(), Permissions::from_mode(0o700))?;
    let place = place()?;
    let device = |path: &Path| fs::metadata(path).map(|found| found.dev());
    let root = device(Path::new("/"))?;
    let devices = [device(state.path())?, device(place.path())?, root];
    assert!(
        devices[0] != devices[1] && devices[0] != root && devices[1] != root,
        "{devices:?}"
    );
    assert_eq!(device(on_root.path())?, root);

    let mut holder = holding(&state, place.path())?;
    set_up(&mut holder)?;
    let empty = ResidentPlaceAnswerV1::Empty { writable: true };
    assert_eq!(look(&mut holder, now())?.answer(), empty);

    // An unmounted place: the mount point is an ordinary directory on any of
    // the three, without the mark of the disk that isn't there.
    for (parent, shared) in [
        (on_root.path(), true),
        (state.path(), true),
        (place.path(), false),
    ] {
        let mount_point = private_directory_in(parent, "unmounted")?;
        holder.config.second_place = Some(mount_point.clone());
        assert_eq!(look(&mut holder, now())?.answer(), AWAY);
        if shared {
            assert_eq!(set_up(&mut holder), Err(ResidentKeyErrorV1::PlaceRefused));
            // Not even a mark makes it usable.
            put_mark(&mount_point)?;
            assert_eq!(look(&mut holder, now())?.answer(), AWAY);
        }
    }
    Ok(())
}

/// The source that the mount table names for what is mounted at a path.
fn mounted_at(mount_point: &str) -> Option<String> {
    let table = fs::read_to_string("/proc/self/mountinfo").ok()?;
    table
        .lines()
        .rev()
        .filter_map(|line| line.split_once(" - "))
        .find(|(before, _)| before.split(' ').nth(4) == Some(mount_point))
        .and_then(|(_, after)| after.split(' ').nth(1).map(str::to_owned))
}

#[test]
fn the_mount_of_a_second_place_is_told_without_writing() -> TestResult {
    let state = state()?;
    let second = place()?;
    let settings = placed(&state, second.path());
    let mount = settings.second_place_mount()?;
    assert_eq!(mount.mount_point, "/dev/shm");
    assert_eq!(Some(mount.source), mounted_at("/dev/shm"));
    assert!(!mark_path(second.path()).exists());
    put_mark(second.path())?;
    fs::set_permissions(mark_path(second.path()), Permissions::from_mode(0o644))?;
    let refused = Some(ResidentKeyErrorV1::PlaceRefused);
    assert_eq!(settings.second_place_mount().err(), refused);
    // A directory on the file system of the state directory, and none at all.
    let same_disk = private_directory_in(state.path(), "second")?;
    let settings = placed(&state, &same_disk);
    assert_eq!(settings.second_place_mount().err(), refused);
    let settings = ResidentKeyConfigV1 {
        second_place: None,
        ..settings
    };
    assert_eq!(settings.second_place_mount().err(), refused);
    Ok(())
}
