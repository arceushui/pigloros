#![cfg(any(test, feature = "test-support"))]
#![cfg(target_os = "linux")]

use std::fs::{self, Permissions};
use std::io::{self, Write as _};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use pos_owner_bridge::encryptor_lock::linux::SubjectEncryptorLock;
use pos_owner_bridge::{BridgeError, UnavailableCode};

pub mod support;
use support::{private_directory, Sandbox};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const LOCK: &str = "pigloros.subject-encryptor.v1.lock";
const CASE: &str = "PIGLOROS_ENCRYPTOR_LOCK_PROBE";
const DIRECTORY: &str = "PIGLOROS_ENCRYPTOR_LOCK_TEST_DIRECTORY";
const MARKER: &str = "ENCRYPTOR_LOCK_PROBE_EXECUTED";
const UNAVAILABLE: BridgeError = BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable);
const COMPONENTS: [&str; 3] = [".local", "state", "pigloros"];

static SPAWN: Mutex<()> = Mutex::new(());

fn spawn(command: &mut Command) -> io::Result<Child> {
    let _serialised = SPAWN.lock().unwrap_or_else(PoisonError::into_inner);
    command.spawn()
}

fn probe(case: &str) -> TestResult<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["--exact", "lock_probe", "--nocapture", "--test-threads=1"])
        .env(CASE, case)
        .env_remove(DIRECTORY)
        .env_remove("XDG_STATE_HOME")
        .env_remove("HOME");
    Ok(command)
}

fn run(mut command: Command) -> TestResult<Output> {
    let child = spawn(command.stdout(Stdio::piped()).stderr(Stdio::piped()))?;
    let output = finish(child, Instant::now() + Duration::from_secs(30))?;
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains(MARKER));
    Ok(output)
}

fn finish(mut child: Child, deadline: Instant) -> TestResult<Output> {
    while child.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err("lock probe exceeded its subprocess deadline".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    child.wait_with_output().map_err(Into::into)
}

#[test]
fn probe_harness_rejects_unknown_cases_and_reaps_timed_out_children() -> TestResult {
    let child = spawn(
        probe("unknown")?
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )?;
    let rejected = finish(child, Instant::now() + Duration::from_secs(30))?;
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("unknown lock probe"));
    let child = spawn(Command::new("/bin/sleep").arg("60"))?;
    let pid = child.id();
    assert_eq!(
        finish(child, Instant::now())
            .err()
            .map(|error| error.to_string()),
        Some("lock probe exceeded its subprocess deadline".to_owned())
    );
    assert!(!Path::new("/proc").join(pid.to_string()).exists());
    Ok(())
}

fn assert_lock_is_close_on_exec() -> TestResult {
    let mut found = 0;
    for entry in fs::read_dir("/proc/self/fd")? {
        let entry = entry?;
        if fs::read_link(entry.path())
            .ok()
            .is_some_and(|target| target.file_name() == Some(std::ffi::OsStr::new(LOCK)))
        {
            let info = fs::read_to_string(Path::new("/proc/self/fdinfo").join(entry.file_name()))?;
            let flags = info
                .lines()
                .find_map(|line| line.strip_prefix("flags:"))
                .ok_or("missing descriptor flags")?;
            assert_ne!(
                u64::from_str_radix(flags.trim(), 8)?
                    & u64::from(rustix::fs::OFlags::CLOEXEC.bits()),
                0
            );
            found += 1;
        }
    }
    assert_eq!(found, 1);
    Ok(())
}

#[test]
fn lock_probe() -> TestResult {
    let Ok(case) = std::env::var(CASE) else {
        return Ok(());
    };
    let directory = std::env::var_os(DIRECTORY)
        .map(PathBuf::from)
        .unwrap_or_default();
    match case.as_str() {
        "acquire" => {
            let guard = SubjectEncryptorLock::acquire(&directory)?;
            assert_lock_is_close_on_exec()?;
            assert!(!format!("{guard:?}").is_empty());
        }
        "denied" | "restrictive-umask" => {
            let previous = (case == "restrictive-umask")
                .then(|| rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o777)));
            let acquired = SubjectEncryptorLock::acquire(&directory);
            if let Some(previous) = previous {
                rustix::process::umask(previous);
            }
            assert_eq!(
                acquired.err(),
                Some(BridgeError::Unavailable(
                    UnavailableCode::InterfaceUnavailable
                ))
            );
        }
        "contention" => {
            let guard = SubjectEncryptorLock::acquire(&directory)?;
            assert_eq!(
                SubjectEncryptorLock::acquire(&directory).err(),
                Some(BridgeError::Unavailable(
                    UnavailableCode::InterfaceUnavailable
                ))
            );
            let mut contender = probe("denied")?;
            contender.env(DIRECTORY, &directory);
            run(contender)?;
            drop(guard);
            let mut successor = probe("acquire")?;
            successor.env(DIRECTORY, &directory);
            run(successor)?;
        }
        _ => return Err("unknown lock probe".into()),
    }
    writeln!(io::stdout(), "{MARKER}")?;
    Ok(())
}

#[test]
fn contention_is_nonblocking_across_descriptors_and_processes_and_drop_releases() -> TestResult {
    let root = Sandbox::new()?;
    let mut command = probe("contention")?;
    command.env(DIRECTORY, &root.0);
    run(command)?;
    let lock = root.0.join("pigloros").join(LOCK);
    let original = fs::metadata(&lock)?;
    let mut command = probe("acquire")?;
    command.env(DIRECTORY, &root.0);
    run(command)?;
    let retained = fs::metadata(&lock)?;
    assert_eq!(
        (original.dev(), original.ino()),
        (retained.dev(), retained.ino())
    );
    assert_eq!(retained.permissions().mode() & 0o7777, 0o600);
    assert_eq!(retained.nlink(), 1);
    Ok(())
}

#[test]
fn explicit_test_directory_does_not_resolve_environment_paths() -> TestResult {
    let root = Sandbox::new()?;
    let ambient = Sandbox::new()?;
    let mut command = probe("acquire")?;
    command
        .env(DIRECTORY, &root.0)
        .env("HOME", &ambient.0)
        .env("XDG_STATE_HOME", &ambient.0);
    run(command)?;
    assert!(root.0.join("pigloros").join(LOCK).is_file());
    assert_eq!(
        fs::metadata(root.0.join("pigloros"))?.mode() & 0o7777,
        0o700
    );
    assert_eq!(fs::read_dir(&ambient.0)?.count(), 0);
    Ok(())
}

#[test]
fn invalid_explicit_directories_fail_before_creating_state() -> TestResult {
    let root = Sandbox::new()?;
    let file = root.0.join("file");
    fs::write(&file, b"untouched")?;
    for directory in [
        PathBuf::new(),
        PathBuf::from("relative"),
        root.0.join("missing"),
        file,
    ] {
        let mut command = probe("denied")?;
        command.env(DIRECTORY, directory);
        run(command)?;
    }
    run(probe("denied")?)?;
    assert!(!root.0.join(".local").exists());
    assert!(!root.0.join("pigloros").exists());
    Ok(())
}

#[test]
fn trusted_test_directory_symlink_is_followed_but_leaf_symlink_is_not() -> TestResult {
    let root = Sandbox::new()?;
    let trusted = root.0.join("trusted");
    private_directory(&trusted)?;
    let alias = root.0.join("alias");
    symlink(&trusted, &alias)?;
    let mut command = probe("acquire")?;
    command.env(DIRECTORY, alias);
    run(command)?;
    assert!(trusted.join("pigloros").join(LOCK).is_file());
    let other = root.0.join("other");
    private_directory(&other)?;
    let link = other.join("pigloros");
    symlink(&trusted, &link)?;
    let mut command = probe("denied")?;
    command.env(DIRECTORY, &other);
    run(command)?;
    assert!(fs::symlink_metadata(link)?.file_type().is_symlink());
    Ok(())
}

#[test]
fn unsafe_lock_nodes_and_modes_are_rejected_without_replacement() -> TestResult {
    for kind in ["symlink", "hardlink", "directory", "mode", "special-mode"] {
        let root = Sandbox::new()?;
        let leaf = root.0.join("pigloros");
        private_directory(&leaf)?;
        let lock = leaf.join(LOCK);
        let original = root.0.join("original");
        fs::write(&original, b"retained")?;
        fs::set_permissions(&original, Permissions::from_mode(0o600))?;
        match kind {
            "symlink" => symlink(&original, &lock)?,
            "hardlink" => fs::hard_link(&original, &lock)?,
            "directory" => private_directory(&lock)?,
            _ => {
                fs::write(&lock, b"retained lock")?;
                let mode = if kind == "mode" { 0o640 } else { 0o1600 };
                fs::set_permissions(&lock, Permissions::from_mode(mode))?;
            }
        }
        let before = fs::symlink_metadata(&lock)?;
        let mut command = probe("denied")?;
        command.env(DIRECTORY, &root.0);
        run(command)?;
        let after = fs::symlink_metadata(&lock)?;
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
        assert_eq!(before.mode(), after.mode());
        assert_eq!(fs::read(original)?, b"retained");
    }
    Ok(())
}

#[test]
fn unsafe_leaf_permissions_and_creation_umask_fail_closed() -> TestResult {
    let root = Sandbox::new()?;
    let leaf = root.0.join("pigloros");
    private_directory(&leaf)?;
    for mode in [0o755, 0o1700] {
        fs::set_permissions(&leaf, Permissions::from_mode(mode))?;
        let mut command = probe("denied")?;
        command.env(DIRECTORY, &root.0);
        run(command)?;
        assert!(!leaf.join(LOCK).exists());
    }
    fs::set_permissions(&leaf, Permissions::from_mode(0o700))?;
    let mut command = probe("restrictive-umask")?;
    command.env(DIRECTORY, &root.0);
    run(command)?;
    assert_eq!(fs::metadata(leaf.join(LOCK))?.mode() & 0o7777, 0);
    fs::set_permissions(leaf.join(LOCK), Permissions::from_mode(0o600))?;
    let mut command = probe("acquire")?;
    command.env(DIRECTORY, &root.0);
    run(command)?;
    Ok(())
}

fn home_fallback(home: &Path) -> PathBuf {
    home.join(".local").join("state").join("pigloros")
}

fn acquire_home(home: &Path) -> TestResult {
    drop(SubjectEncryptorLock::acquire_under_home(home)?);
    Ok(())
}

fn acquired_home() -> TestResult<(Sandbox, SubjectEncryptorLock)> {
    let root = Sandbox::new()?;
    let guard = SubjectEncryptorLock::acquire_under_home(&root.0)?;
    Ok((root, guard))
}

fn assert_mode(path: &Path, mode: u32) -> TestResult {
    assert!(fs::symlink_metadata(path)?.is_dir());
    assert_eq!(fs::metadata(path)?.mode() & 0o7777, mode);
    Ok(())
}

fn existing_components(root: &Path, depth: usize) -> TestResult<PathBuf> {
    let mut parent = root.to_path_buf();
    for name in COMPONENTS.iter().take(depth) {
        parent = parent.join(name);
        private_directory(&parent)?;
    }
    Ok(parent)
}

fn plant_symlink(root: &Path, depth: usize) -> TestResult<PathBuf> {
    private_directory(&root.join("elsewhere"))?;
    let link = existing_components(root, depth)?.join(COMPONENTS[depth]);
    symlink(root.join("elsewhere"), &link)?;
    Ok(link)
}

fn assert_untouched(root: &Path, link: &Path) -> TestResult {
    assert!(fs::symlink_metadata(link)?.file_type().is_symlink());
    assert_eq!(fs::read_dir(root.join("elsewhere"))?.count(), 0);
    Ok(())
}

fn refused_at(depth: usize) -> TestResult {
    let root = Sandbox::new()?;
    let link = plant_symlink(&root.0, depth)?;
    assert_eq!(
        SubjectEncryptorLock::acquire_under_home(&root.0).err(),
        Some(UNAVAILABLE)
    );
    assert_untouched(&root.0, &link)
}

fn loose_home(root: &Path) -> TestResult<PathBuf> {
    let real = root.join("real");
    private_directory(&real)?;
    fs::create_dir(real.join(".local"))?;
    fs::set_permissions(real.join(".local"), Permissions::from_mode(0o755))?;
    Ok(real)
}

fn aliased_home(root: &Path) -> TestResult<PathBuf> {
    let alias = root.join("alias");
    symlink(loose_home(root)?, &alias)?;
    Ok(alias)
}

fn assert_reused(real: &Path) -> TestResult {
    acquire_home(real)?;
    assert!(home_fallback(real).join(LOCK).is_file());
    assert_mode(&real.join(".local"), 0o755)
}

fn acquire_twice(home: &Path) -> TestResult {
    let _serialised = SPAWN.lock().unwrap_or_else(PoisonError::into_inner);
    acquire_home(home)?;
    acquire_home(home)
}

#[test]
fn home_fallback_creates_the_lock_under_the_fallback_directory() -> TestResult {
    let (root, _guard) = acquired_home()?;
    assert!(home_fallback(&root.0).join(LOCK).is_file());
    Ok(())
}

#[test]
fn home_fallback_creates_every_missing_component_at_mode_0700() -> TestResult {
    let (root, _guard) = acquired_home()?;
    assert_mode(&root.0.join(".local"), 0o700)?;
    assert_mode(&root.0.join(".local/state"), 0o700)?;
    assert_mode(&home_fallback(&root.0), 0o700)
}

#[test]
fn home_fallback_reuses_existing_components_without_changing_their_mode() -> TestResult {
    let root = Sandbox::new()?;
    let real = loose_home(&root.0)?;
    assert_reused(&real)
}

#[test]
fn home_fallback_follows_a_home_symlink_and_reacquires() -> TestResult {
    let root = Sandbox::new()?;
    let alias = aliased_home(&root.0)?;
    acquire_twice(&alias)?;
    assert!(home_fallback(&root.0.join("real")).join(LOCK).is_file());
    Ok(())
}

#[test]
fn home_fallback_refuses_a_symlinked_local() -> TestResult {
    refused_at(0)
}

#[test]
fn home_fallback_refuses_a_symlinked_state() -> TestResult {
    refused_at(1)
}

#[test]
fn home_fallback_refuses_a_symlinked_leaf() -> TestResult {
    refused_at(2)
}

#[test]
fn home_fallback_refuses_a_file_component_and_a_relative_home() -> TestResult {
    let root = Sandbox::new()?;
    fs::write(root.0.join(".local"), b"untouched")?;
    assert_eq!(
        SubjectEncryptorLock::acquire_under_home(&root.0).err(),
        Some(UNAVAILABLE)
    );
    assert_eq!(fs::read(root.0.join(".local"))?, b"untouched");
    assert_eq!(
        SubjectEncryptorLock::acquire_under_home(Path::new("relative")).err(),
        Some(UNAVAILABLE)
    );
    assert_eq!(
        SubjectEncryptorLock::acquire_under_home(&root.0.join("missing")).err(),
        Some(UNAVAILABLE)
    );
    Ok(())
}

#[test]
fn the_held_leaf_stays_the_locked_directory_when_its_path_is_replaced() -> TestResult {
    let root = Sandbox::new()?;
    let guard = SubjectEncryptorLock::acquire(&root.0)?;
    let (leaf, moved) = (root.0.join("pigloros"), root.0.join("moved"));
    fs::rename(&leaf, &moved)?;
    private_directory(&leaf)?;
    let held = guard.held_leaf();
    assert!(held.is_absolute());
    fs::write(held.join("marker"), b"held")?;
    assert_eq!(fs::read(moved.join("marker"))?, b"held");
    assert!(!leaf.join("marker").exists());
    Ok(())
}
