#![cfg(any(test, feature = "test-support"))]
#![cfg(target_os = "linux")]
//! ADR-137 G3 evidence at the public boundary of the L4 composition root: the
//! two-process lease contention, the release of both locks when the holder is
//! killed, the lock order seen from a second process, and the
//! `LeaseIdentityMismatch` release after a rename race (Redmine #1566).
//!
//! A second process is the test binary itself, re-executed with a role in its
//! environment and an exact filter for `child_process_entry`. A holder child
//! takes its locks, says so on stdout and waits for the end of its stdin; a
//! probe child makes one attempt and reports the closed result on stdout. The
//! kernel releases a `flock` when its holder dies, so no test waits for a
//! timeout or sleeps: every wait is a blocking read or a process wait.

use std::fs::Permissions;
use std::io::{self, BufRead, BufReader, Write as _};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::Duration;

use pos_core::{GatewayModeBindingHostV1, GatewayModeBindingPortV1, GatewayModeProfileRefV1};
use pos_store::owner_store_binding::OwnerStoreContextV1;
use pos_store::owner_store_composition::{OwnerStoreCompositionErrorV1, OwnerStoreRootGuardV1};
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::owner_store_mode_lock::OwnerStoreModeLockKindV1;
use pos_store::sqlite::gateway_consent_lease::GatewayConsentLeaseErrorV1;
use pos_store::sqlite::SqliteStore;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Refusal = OwnerStoreCompositionErrorV1;
type Outcome = Result<(), Refusal>;
type Case = (&'static str, &'static str, Outcome);

const MAIN: &str = "store.db";
const KEPT: &str = "store.db.kept";
const ROLE: &str = "PIGLOROS_G3_ROLE";
const KIND: &str = "PIGLOROS_G3_KIND";
const DIRECTORY: &str = "PIGLOROS_G3_DIRECTORY";
const NAME: &str = "PIGLOROS_G3_NAME";
const READY: &str = "G3-READY";
const PROBED: &str = "G3-PROBED ";
const LEASED: &str = "leased";
const SHARED: &str = "shared";
const EXCLUSIVE: &str = "exclusive";
const SIGKILL: i32 = 9;
/// A generous bound on one blocking wait for a child; a healthy child answers
/// at once, so the bound is only reached when the child is broken.
const BOUND: Duration = Duration::from_mins(2);
const LEASE_HELD: Refusal = Refusal::Lease(GatewayConsentLeaseErrorV1::LeaseHeld);
const MISMATCH: Refusal = Refusal::Lease(GatewayConsentLeaseErrorV1::LeaseIdentityMismatch);
const MODE_LOCK: Refusal = Refusal::StoreLockUnavailable;

/// The lock a participant of `kind` takes on `name`.
fn acquire(kind: &str, directory: &Path, name: &str) -> Result<OwnerStoreRootGuardV1, Refusal> {
    match kind {
        LEASED => OwnerStoreRootGuardV1::lock_leased(directory, name),
        EXCLUSIVE => OwnerStoreRootGuardV1::lock_lease_free(
            directory,
            name,
            OwnerStoreModeLockKindV1::Exclusive,
        ),
        _ => OwnerStoreRootGuardV1::lock_lease_free(
            directory,
            name,
            OwnerStoreModeLockKindV1::Shared,
        ),
    }
}

/// The line a probe child prints for `outcome`, and the parent expects.
fn probed_line(outcome: Outcome) -> String {
    format!("{PROBED}{outcome:?}")
}

fn private_directory() -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
}

fn utf8(path: &Path) -> TestResult<&str> {
    path.to_str().ok_or_else(|| "path is not UTF-8".into())
}

fn bind(store: &mut SqliteStore) -> TestResult {
    let profile = GatewayModeProfileRefV1::try_new("owner-store-two-process-test", [9; 32])?;
    store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile))?;
    Ok(())
}

/// Create a bound ordinary store at `path` and close it.
fn create_store(path: &Path) -> TestResult {
    let mut store = SqliteStore::open(utf8(path)?)?;
    bind(&mut store)
}

/// Create the bound store `MAIN` in `directory`, make it private and install
/// the ADR-123 coordination child for it.
fn install_store(directory: &Path) -> TestResult {
    let path = directory.join(MAIN);
    create_store(&path)?;
    std::fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    install_owner_store_namespace_v1(directory, MAIN)?;
    Ok(())
}

/// The test binary re-executed as `role` for a participant of `kind`.
fn command(role: &str, kind: &str, directory: &Path, name: &str) -> TestResult<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args([
            "--exact",
            "child_process_entry",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ROLE, role)
        .env(KIND, kind)
        .env(DIRECTORY, directory)
        .env(NAME, name);
    Ok(command)
}

/// The first line of `text` that starts with `marker`, without the marker.
fn marked_line(text: &str, marker: &str) -> TestResult<String> {
    text.lines()
        .find_map(|line| line.strip_prefix(marker))
        .map(str::to_owned)
        .ok_or_else(|| format!("no {marker:?} line in {text:?}").into())
}

/// Run one probe child to its end and return what it reported.
fn probe_child(kind: &str, directory: &Path, name: &str) -> TestResult<String> {
    let output = command("probe", kind, directory, name)?.output()?;
    assert!(output.status.success(), "{output:?}");
    marked_line(&String::from_utf8_lossy(&output.stdout), PROBED)
        .map(|rest| format!("{PROBED}{rest}"))
}

/// Forward the lines of the child's stdout from a reader thread.
fn lines(child: &mut Child) -> TestResult<Receiver<String>> {
    let stdout = child.stdout.take().ok_or("child stdout is not piped")?;
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    Ok(receiver)
}

/// Wait for the line `marker`; a child that ends first closes the channel.
fn wait_for(receiver: &Receiver<String>, marker: &str) -> TestResult {
    loop {
        if receiver.recv_timeout(BOUND)? == marker {
            return Ok(());
        }
    }
}

fn spawn_holder(kind: &str, directory: &Path, name: &str) -> TestResult<Child> {
    Ok(command("hold", kind, directory, name)?
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?)
}

/// A child process that holds its locks until its stdin ends or it is killed.
struct Holder {
    child: Child,
    _lines: Receiver<String>,
}

impl Holder {
    /// Start the child and wait until it reports that it holds its locks.
    fn start(kind: &str, directory: &Path, name: &str) -> TestResult<Self> {
        let mut child = spawn_holder(kind, directory, name)?;
        let receiver = lines(&mut child)?;
        wait_for(&receiver, READY)?;
        Ok(Self {
            child,
            _lines: receiver,
        })
    }

    /// Kill the holder with `SIGKILL`, the crash, and wait for it to be gone.
    fn kill(mut self) -> TestResult {
        self.child.kill()?;
        let status = self.child.wait()?;
        assert_eq!(status.signal(), Some(SIGKILL));
        Ok(())
    }

    /// End the holder's stdin, the orderly exit, and wait for it.
    fn finish(mut self) -> TestResult {
        drop(self.child.stdin.take());
        let status = self.child.wait()?;
        assert!(status.success(), "{status:?}");
        Ok(())
    }
}

/// An installed, bound store in a private directory.
struct World {
    directory: tempfile::TempDir,
}

impl World {
    fn new() -> TestResult<Self> {
        let directory = private_directory()?;
        install_store(directory.path())?;
        Ok(Self { directory })
    }

    fn path(&self) -> &Path {
        self.directory.path()
    }

    fn hold(&self, kind: &str) -> TestResult<Holder> {
        Holder::start(kind, self.path(), MAIN)
    }

    /// Assert the result of this process's attempt, which is released again.
    fn parent_sees(&self, kind: &str, name: &str, expected: Outcome) {
        assert_eq!(acquire(kind, self.path(), name).map(drop), expected);
    }

    /// Assert the result of one probe child's attempt.
    fn child_sees(&self, kind: &str, name: &str, expected: Outcome) -> TestResult {
        assert_eq!(probe_child(kind, self.path(), name)?, probed_line(expected));
        Ok(())
    }

    fn children_see(&self, cases: &[Case]) -> TestResult {
        for (kind, name, expected) in cases {
            self.child_sees(kind, name, *expected)?;
        }
        Ok(())
    }

    /// Replace `MAIN` by another installed store; the old file is kept as
    /// `KEPT` with its inode and so its lock entries.
    fn replace_main(&self) -> TestResult {
        let staging = private_directory()?;
        create_store(&staging.path().join(MAIN))?;
        self.move_into_place(staging.path())?;
        install_owner_store_namespace_v1(self.path(), MAIN)?;
        Ok(())
    }

    fn move_into_place(&self, staging: &Path) -> TestResult {
        std::fs::rename(self.path().join(MAIN), self.path().join(KEPT))?;
        std::fs::rename(staging.join(MAIN), self.path().join(MAIN))?;
        std::fs::set_permissions(self.path().join(MAIN), Permissions::from_mode(0o600))?;
        Ok(())
    }

    /// Pre-screen and lock as a lease holder, lose the rename race, show a
    /// second process that both locks are still held, then open.
    fn open_after_rename_race(&self) -> TestResult<Option<Refusal>> {
        let guard = OwnerStoreRootGuardV1::lock_leased(self.path(), MAIN)?;
        self.replace_main()?;
        self.children_see(&[
            (LEASED, KEPT, Err(LEASE_HELD)),
            (EXCLUSIVE, KEPT, Err(MODE_LOCK)),
        ])?;
        Ok(guard
            .open(Arc::new(OwnerStoreContextV1::default()))
            .err()
            .map(|refusal| refusal.error))
    }
}

/// The child half of every two-process test. A normal run of the test binary
/// has no role in its environment and passes at once.
#[test]
fn child_process_entry() -> TestResult {
    std::env::var(ROLE).map_or(Ok(()), |role| run_child(&role))
}

/// The kind, directory and basename the parent gave the child.
fn child_target() -> TestResult<(String, PathBuf, String)> {
    Ok((
        std::env::var(KIND)?,
        PathBuf::from(std::env::var(DIRECTORY)?),
        std::env::var(NAME)?,
    ))
}

fn run_child(role: &str) -> TestResult {
    let (kind, directory, name) = child_target()?;
    if role == "hold" {
        hold(&kind, &directory, &name)
    } else {
        probe(&kind, &directory, &name)
    }
}

/// Take the locks, say so, and keep them until stdin ends.
fn hold(kind: &str, directory: &Path, name: &str) -> TestResult {
    let _guard = acquire(kind, directory, name)?;
    writeln!(io::stdout(), "\n{READY}")?;
    io::copy(&mut io::stdin().lock(), &mut io::sink())?;
    Ok(())
}

/// Make one attempt and report its closed result.
fn probe(kind: &str, directory: &Path, name: &str) -> TestResult {
    let outcome = acquire(kind, directory, name).map(drop);
    writeln!(io::stdout(), "\n{}", probed_line(outcome))?;
    Ok(())
}

#[test]
fn a_lease_held_by_another_process_refuses_a_lease_contender_and_not_a_lease_free_writer(
) -> TestResult {
    let world = World::new()?;
    let holder = world.hold(LEASED)?;
    world.parent_sees(LEASED, MAIN, Err(LEASE_HELD));
    world.parent_sees(SHARED, MAIN, Ok(()));
    world.parent_sees(EXCLUSIVE, MAIN, Err(MODE_LOCK));
    holder.finish()
}

#[test]
fn an_exclusive_mode_lock_in_another_process_refuses_at_the_mode_lock_before_the_lease(
) -> TestResult {
    let world = World::new()?;
    let holder = world.hold(EXCLUSIVE)?;
    world.parent_sees(LEASED, MAIN, Err(MODE_LOCK));
    world.parent_sees(SHARED, MAIN, Err(MODE_LOCK));
    holder.kill()?;
    // The refused attempts took no lease: a lease holder now gets all of it.
    world.parent_sees(LEASED, MAIN, Ok(()));
    Ok(())
}

#[test]
fn a_killed_lease_holder_releases_the_lease_and_the_mode_lock() -> TestResult {
    let world = World::new()?;
    let holder = world.hold(LEASED)?;
    world.parent_sees(LEASED, MAIN, Err(LEASE_HELD));
    holder.kill()?;
    world.parent_sees(LEASED, MAIN, Ok(()));
    world.parent_sees(EXCLUSIVE, MAIN, Ok(()));
    Ok(())
}

#[test]
fn a_killed_exclusive_writer_releases_the_mode_lock() -> TestResult {
    let world = World::new()?;
    let holder = world.hold(EXCLUSIVE)?;
    world.parent_sees(SHARED, MAIN, Err(MODE_LOCK));
    holder.kill()?;
    world.parent_sees(SHARED, MAIN, Ok(()));
    world.parent_sees(EXCLUSIVE, MAIN, Ok(()));
    Ok(())
}

#[test]
fn a_holder_that_exits_in_order_releases_the_lease_and_the_mode_lock() -> TestResult {
    let world = World::new()?;
    let holder = world.hold(LEASED)?;
    holder.finish()?;
    world.parent_sees(EXCLUSIVE, MAIN, Ok(()));
    world.parent_sees(LEASED, MAIN, Ok(()));
    Ok(())
}

#[test]
fn a_lease_held_by_this_process_is_refused_to_another_process_until_released() -> TestResult {
    let world = World::new()?;
    let guard = OwnerStoreRootGuardV1::lock_leased(world.path(), MAIN)?;
    world.children_see(&[
        (LEASED, MAIN, Err(LEASE_HELD)),
        (SHARED, MAIN, Ok(())),
        (EXCLUSIVE, MAIN, Err(MODE_LOCK)),
    ])?;
    drop(guard);
    world.children_see(&[(LEASED, MAIN, Ok(())), (EXCLUSIVE, MAIN, Ok(()))])
}

#[test]
fn a_rename_race_returns_the_mismatch_and_releases_both_locks_for_another_process() -> TestResult {
    let world = World::new()?;
    assert_eq!(world.open_after_rename_race()?, Some(MISMATCH));
    world.children_see(&[(LEASED, KEPT, Ok(())), (EXCLUSIVE, KEPT, Ok(()))])
}
