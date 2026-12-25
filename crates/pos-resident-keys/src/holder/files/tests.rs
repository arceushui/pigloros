//! The checks of private files, the lock and the write.

use std::fs::{self as std_fs, Permissions};
use std::os::unix::fs::{symlink, PermissionsExt as _};

use rustix::fs::{FileType, Mode, CWD};
use rustix::io::Errno;
use tempfile::TempDir;

use super::*;

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

fn mode(path: &Path, mode: u32) -> io::Result<()> {
    std_fs::set_permissions(path, Permissions::from_mode(mode))
}

fn private_temp() -> io::Result<TempDir> {
    let directory = tempfile::tempdir()?;
    mode(directory.path(), 0o700)?;
    Ok(directory)
}

fn write_private(directory: &TempDir, name: &str, bytes: &[u8]) -> io::Result<()> {
    let path = directory.path().join(name);
    std_fs::write(&path, bytes)?;
    mode(&path, 0o600)
}

fn found(directory: &OwnedFd, name: &str) -> &'static str {
    match read(directory, name, 8) {
        Found::Nothing => "nothing",
        Found::File { private: true, .. } => "private",
        Found::File { private: false, .. } => "open to others",
        Found::Other => "other",
        Found::Unreadable => "unreadable",
    }
}

#[test]
fn only_an_absolute_private_directory_is_a_state_directory() -> TestResult {
    let directory = private_temp()?;
    assert!(open_state_directory(directory.path()).is_ok());
    assert!(open_state_directory(Path::new("relative")).is_err());
    let linked = directory.path().join("link");
    symlink(directory.path(), &linked)?;
    assert!(open_state_directory(&linked).is_err());
    for other in [0o750, 0o500, 0o1700] {
        mode(directory.path(), other)?;
        assert!(open_state_directory(directory.path()).is_err());
    }
    mode(directory.path(), 0o700)?;
    Ok(())
}

#[test]
fn a_private_file_has_one_owner_one_link_and_mode_0600() -> TestResult {
    let directory = private_temp()?;
    write_private(&directory, "file", b"x")?;
    let path = directory.path().join("file");
    let mut stat = fs::stat(&path)?;
    assert!(private_file(&stat));
    assert!(!private_directory(&stat));
    stat.st_uid = stat.st_uid.wrapping_add(1);
    assert!(!private_file(&stat));
    mode(&path, 0o644)?;
    assert!(!private_file(&fs::stat(&path)?));
    mode(&path, 0o600)?;
    std_fs::hard_link(&path, directory.path().join("second"))?;
    assert!(!private_file(&fs::stat(&path)?));
    assert!(private_directory(&fs::stat(directory.path())?));
    Ok(())
}

#[test]
fn reading_tells_apart_what_stands_under_a_name() -> TestResult {
    let directory = private_temp()?;
    let fd = open_directory(directory.path())?;
    assert_eq!(found(&fd, "missing"), "nothing");
    assert!(absent(&fd, "missing"));
    write_private(&directory, "file", b"12345678")?;
    assert_eq!(found(&fd, "file"), "private");
    assert!(!absent(&fd, "file"));
    mode(&directory.path().join("file"), 0o644)?;
    assert_eq!(found(&fd, "file"), "open to others");
    write_private(&directory, "long", b"123456789")?;
    assert_eq!(found(&fd, "long"), "other");
    symlink(directory.path().join("file"), directory.path().join("link"))?;
    assert_eq!(found(&fd, "link"), "other");
    std_fs::create_dir(directory.path().join("directory"))?;
    assert_eq!(found(&fd, "directory"), "other");
    fs::mknodat(&fd, "pipe", FileType::Fifo, Mode::RUSR, 0)?;
    assert_eq!(found(&fd, "pipe"), "other");
    // A name below a file can't be opened at all.
    assert_eq!(found(&fd, "file/below"), "unreadable");
    Ok(())
}

#[test]
fn an_error_of_opening_says_what_is_there() {
    assert!(matches!(unopened(Errno::NOENT), Found::Nothing));
    for error in [Errno::LOOP, Errno::NXIO, Errno::ACCESS, Errno::PERM] {
        assert!(matches!(unopened(error), Found::Other));
    }
    assert!(matches!(unopened(Errno::IO), Found::Unreadable));
}

#[test]
fn the_lock_is_held_by_one_at_a_time() -> TestResult {
    let directory = private_temp()?;
    let fd = open_directory(directory.path())?;
    let held = lock(&fd, "lock")?;
    assert_eq!(lock(&fd, "lock").err(), Some(ResidentKeyErrorV1::Busy));
    drop(held);
    assert!(lock(&fd, "lock").is_ok());
    Ok(())
}

#[test]
fn a_lock_file_that_is_not_private_is_refused() -> TestResult {
    let directory = private_temp()?;
    let fd = open_directory(directory.path())?;
    write_private(&directory, "lock", b"")?;
    mode(&directory.path().join("lock"), 0o640)?;
    assert_eq!(
        lock(&fd, "lock").err(),
        Some(ResidentKeyErrorV1::Unreadable)
    );
    std_fs::create_dir(directory.path().join("taken"))?;
    assert_eq!(
        lock(&fd, "taken").err(),
        Some(ResidentKeyErrorV1::Unreadable)
    );
    Ok(())
}

#[test]
fn a_name_that_means_another_file_is_noticed() -> TestResult {
    let directory = private_temp()?;
    let fd = open_directory(directory.path())?;
    write_private(&directory, "one", b"1")?;
    write_private(&directory, "two", b"2")?;
    let one = std_fs::File::open(directory.path().join("one"))?;
    assert!(still_named(&fd, "one", &one).is_ok());
    assert!(still_named(&fd, "two", &one).is_err());
    assert!(still_named(&fd, "missing", &one).is_err());
    let mut stat = fs::fstat(&one)?;
    let named = stat;
    assert!(same_file(&stat, &named));
    stat.st_dev = stat.st_dev.wrapping_add(1);
    assert!(!same_file(&stat, &named));
    Ok(())
}

#[test]
fn a_new_file_replaces_what_was_left_and_then_the_target() -> TestResult {
    let directory = private_temp()?;
    let fd = open_directory(directory.path())?;
    write_private(&directory, "target.new", b"left over")?;
    let steps = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = std::sync::Arc::clone(&steps);
    let mut hook: Hook = Box::new(move |step| {
        seen.lock().map(|mut seen| seen.push(step)).ok();
        Ok(())
    });
    let mut file = Unfinished::create(&fd, "target", &mut hook)?;
    file.fill(b"content", &mut hook)?;
    file.check_name()?;
    file.rename("target", &mut hook)?;
    assert_eq!(std_fs::read(directory.path().join("target"))?, b"content");
    assert!(absent(&fd, "target.new"));
    assert!(private_file(&fs::statat(&fd, "target", AtFlags::empty())?));
    assert_eq!(
        steps.lock().map(|steps| steps.clone()).ok(),
        Some(vec![
            Step::Created,
            Step::Written,
            Step::Synced,
            Step::Renamed,
            Step::DirectorySynced,
        ])
    );
    Ok(())
}

#[test]
fn removing_needs_no_file_and_fails_for_a_directory() -> TestResult {
    let directory = private_temp()?;
    let fd = open_directory(directory.path())?;
    assert!(remove(&fd, "missing").is_ok());
    std_fs::create_dir(directory.path().join("directory"))?;
    assert!(remove(&fd, "directory").is_err());
    assert!(open_directory(&directory.path().join("missing")).is_err());
    assert!(fs::statat(CWD, directory.path(), AtFlags::empty()).is_ok());
    Ok(())
}
