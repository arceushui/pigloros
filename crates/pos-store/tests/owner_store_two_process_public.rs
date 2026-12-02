#![cfg(any(test, feature = "test-support"))]
#![cfg(target_os = "linux")]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
//! Evidence at the public boundary of the L4 composition root: the
//! two-process lease contention, the release of both locks when the holder is
//! killed, the lock order seen from a second process, and the
//! `LeaseIdentityMismatch` release after a rename race.
//!
//! A second process is the test binary itself, re-executed with a role in its
//! environment and an exact filter for `child_process_entry`. A holder child
//! takes its locks, says so on stdout and waits for the end of its stdin (or,
//! for the kill tests, parks forever so only a real `SIGKILL` releases them); a
//! probe child makes one attempt and reports the closed result on stdout. The
//! kernel releases a `flock` when its holder dies, so no test waits for a
//! timeout or sleeps: every wait is a bounded read or a bounded process wait.

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs::Permissions;
    use std::io::{self, BufRead, BufReader, Write as _};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
    use std::sync::mpsc::{self, Receiver};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};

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
    const HOLD: &str = "hold";
    const PARK: &str = "park";
    const SIGKILL: i32 = 9;
    /// A generous bound on the total wait for one line of a child; a healthy child answers
    /// at once, so the bound is only reached when the child is broken.
    const BOUND: Duration = Duration::from_mins(2);
    /// The pause between two checks of a child that has been asked to exit.
    const POLL: Duration = Duration::from_millis(5);
    const LEASE_HELD: Refusal = Refusal::Lease(GatewayConsentLeaseErrorV1::LeaseHeld);
    const MISMATCH: Refusal = Refusal::Lease(GatewayConsentLeaseErrorV1::LeaseIdentityMismatch);
    const MODE_LOCK: Refusal = Refusal::StoreLockUnavailable;

    /// Serialises forks against lock releases in this multi-threaded harness.
    ///
    /// Between fork and exec a spawned child holds a copy of every parent
    /// descriptor, `O_CLOEXEC` lock descriptors included, so a `flock` that a test
    /// thread releases by dropping its guard stays held by the shared open file
    /// description until that concurrent child execs. Every spawn goes through
    /// [`Peer::spawn`], which holds this gate until `Command::spawn` has observed
    /// the exec, and every release that the test then needs to be acquirable goes
    /// through [`release_quiesced`].
    static FORK_GATE: Mutex<()> = Mutex::new(());

    fn fork_gate() -> MutexGuard<'static, ()> {
        FORK_GATE.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Drops `held` while no fork of this process is between fork and exec.
    fn release_quiesced<T>(held: T) {
        let forks = fork_gate();
        drop(held);
        drop(forks);
    }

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
    /// the coordination child for it.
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
                "tests::child_process_entry",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ROLE, role)
            .env(KIND, kind)
            .env(DIRECTORY, directory)
            .env(NAME, name);
        Ok(command)
    }

    /// Forward the lines of `stdout` to the returned channel from a thread that
    /// ends with the pipe.
    fn forward_lines(stdout: ChildStdout) -> Receiver<String> {
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        lines
    }

    /// A child process of this test: killed and reaped when dropped, so a failing
    /// assertion never leaves it lingering.
    struct Peer {
        child: Child,
        lines: Receiver<String>,
    }

    impl Peer {
        /// Spawn the test binary as `role` under the fork gate.
        fn spawn(
            role: &str,
            kind: &str,
            directory: &Path,
            name: &str,
            stdin: Stdio,
        ) -> TestResult<Self> {
            let mut command = command(role, kind, directory, name)?;
            command.stdin(stdin).stdout(Stdio::piped());
            let mut child = {
                let _forks = fork_gate();
                command.spawn()?
            };
            let stdout = child.stdout.take().ok_or("child stdout is not piped")?;
            Ok(Self {
                child,
                lines: forward_lines(stdout),
            })
        }

        /// The first line that starts with `prefix`, within `BOUND` in total; a
        /// child that ends first closes the channel.
        fn line_with(&self, prefix: &str) -> TestResult<String> {
            let deadline = Instant::now() + BOUND;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                let line = self.lines.recv_timeout(left)?;
                if line.starts_with(prefix) {
                    return Ok(line);
                }
            }
        }

        /// End the child's stdin and wait for it to exit, within `BOUND` in total;
        /// a child that is still running then is killed and reported.
        fn reap(&mut self) -> TestResult<ExitStatus> {
            drop(self.child.stdin.take());
            let deadline = Instant::now() + BOUND;
            loop {
                if let Some(status) = self.poll(deadline)? {
                    return Ok(status);
                }
                std::thread::sleep(POLL);
            }
        }

        /// The child's exit status if it has exited; otherwise kill it and fail
        /// once `deadline` has passed.
        fn poll(&mut self, deadline: Instant) -> TestResult<Option<ExitStatus>> {
            let status = self.child.try_wait()?;
            status.map_or_else(|| self.expire(deadline).map(|()| None), |s| Ok(Some(s)))
        }

        /// Kill the child and fail once `deadline` has passed.
        fn expire(&mut self, deadline: Instant) -> TestResult {
            if Instant::now() >= deadline {
                self.child.kill()?;
                return Err("child did not exit within the bound".into());
            }
            Ok(())
        }
    }

    impl Drop for Peer {
        fn drop(&mut self) {
            self.child.kill().ok();
            self.child.wait().ok();
        }
    }

    /// Run one probe child to its end and return what it reported.
    fn probe_child(kind: &str, directory: &Path, name: &str) -> TestResult<String> {
        let mut peer = Peer::spawn("probe", kind, directory, name, Stdio::null())?;
        let line = peer.line_with(PROBED)?;
        assert!(peer.reap()?.success());
        Ok(line)
    }

    /// A child process that holds its locks until its stdin ends (`HOLD`) or it is
    /// killed (`PARK`, which ignores the end of its stdin).
    struct Holder(Peer);

    impl Holder {
        /// Start the child and wait until it reports that it holds its locks.
        fn start(role: &str, kind: &str, directory: &Path, name: &str) -> TestResult<Self> {
            let peer = Peer::spawn(role, kind, directory, name, Stdio::piped())?;
            peer.line_with(READY)?;
            Ok(Self(peer))
        }

        /// Kill the holder with `SIGKILL`, the crash, wait for it to be gone and
        /// return the signal that ended it.
        fn kill(mut self) -> TestResult<Option<i32>> {
            self.0.child.kill()?;
            Ok(self.0.child.wait()?.signal())
        }

        /// End the holder's stdin, the orderly exit, wait for it and return its
        /// exit code.
        fn finish(mut self) -> TestResult<Option<i32>> {
            Ok(self.0.reap()?.code())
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

        /// A holder that exits in order when its stdin ends.
        fn hold(&self, kind: &str) -> TestResult<Holder> {
            Holder::start(HOLD, kind, self.path(), MAIN)
        }

        /// A holder that ignores the end of its stdin: only a kill releases it.
        fn park(&self, kind: &str) -> TestResult<Holder> {
            Holder::start(PARK, kind, self.path(), MAIN)
        }

        /// Assert the result of this process's attempt, which is released again.
        fn parent_sees(&self, kind: &str, name: &str, expected: Outcome) {
            let attempt = acquire(kind, self.path(), name);
            let seen = attempt.as_ref().map(|_| ()).map_err(|refusal| *refusal);
            release_quiesced(attempt);
            assert_eq!(seen, expected);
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
            install_owner_store_namespace_v1(self.path(), MAIN)
                .map(drop)
                .map_err(Into::into)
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
            let forks = fork_gate();
            let opened = guard.open(Arc::new(OwnerStoreContextV1::default()));
            drop(forks);
            Ok(opened.err().map(|refusal| refusal.error))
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
        match role {
            HOLD => hold(&kind, &directory, &name),
            PARK => park(&kind, &directory, &name),
            _ => probe(&kind, &directory, &name),
        }
    }

    /// Take the locks, say so, and keep them until stdin ends.
    fn hold(kind: &str, directory: &Path, name: &str) -> TestResult {
        let _guard = acquire(kind, directory, name)?;
        writeln!(io::stdout(), "\n{READY}")?;
        io::copy(&mut io::stdin().lock(), &mut io::sink())?;
        Ok(())
    }

    /// Take the locks, say so, and keep them until killed, whatever happens to
    /// stdin.
    fn park(kind: &str, directory: &Path, name: &str) -> TestResult {
        let _guard = acquire(kind, directory, name)?;
        writeln!(io::stdout(), "\n{READY}")?;
        loop {
            std::thread::park();
        }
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
        assert_eq!(holder.finish()?, Some(0));
        Ok(())
    }

    #[test]
    fn an_exclusive_mode_lock_in_another_process_refuses_at_the_mode_lock_before_the_lease(
    ) -> TestResult {
        let world = World::new()?;
        let exclusive = world.park(EXCLUSIVE)?;
        world.parent_sees(LEASED, MAIN, Err(MODE_LOCK));
        world.parent_sees(SHARED, MAIN, Err(MODE_LOCK));
        world.parent_sees(EXCLUSIVE, MAIN, Err(MODE_LOCK));
        assert_eq!(exclusive.kill()?, Some(SIGKILL));
        world.parent_sees(LEASED, MAIN, Ok(()));
        Ok(())
    }

    #[test]
    fn a_shared_holder_in_another_process_refuses_an_exclusive_writer_only() -> TestResult {
        let world = World::new()?;
        let holder = world.park(SHARED)?;
        world.parent_sees(EXCLUSIVE, MAIN, Err(MODE_LOCK));
        world.parent_sees(LEASED, MAIN, Ok(()));
        world.parent_sees(SHARED, MAIN, Ok(()));
        assert_eq!(holder.kill()?, Some(SIGKILL));
        world.parent_sees(EXCLUSIVE, MAIN, Ok(()));
        Ok(())
    }

    #[test]
    fn a_killed_lease_holder_releases_the_lease_and_the_mode_lock() -> TestResult {
        let world = World::new()?;
        let holder = world.park(LEASED)?;
        world.parent_sees(LEASED, MAIN, Err(LEASE_HELD));
        world.parent_sees(EXCLUSIVE, MAIN, Err(MODE_LOCK));
        assert_eq!(holder.kill()?, Some(SIGKILL));
        world.parent_sees(LEASED, MAIN, Ok(()));
        world.parent_sees(EXCLUSIVE, MAIN, Ok(()));
        Ok(())
    }

    #[test]
    fn a_killed_exclusive_writer_releases_the_mode_lock() -> TestResult {
        let world = World::new()?;
        let holder = world.park(EXCLUSIVE)?;
        world.parent_sees(SHARED, MAIN, Err(MODE_LOCK));
        world.parent_sees(EXCLUSIVE, MAIN, Err(MODE_LOCK));
        assert_eq!(holder.kill()?, Some(SIGKILL));
        world.parent_sees(SHARED, MAIN, Ok(()));
        world.parent_sees(EXCLUSIVE, MAIN, Ok(()));
        Ok(())
    }

    #[test]
    fn a_holder_that_exits_in_order_releases_the_lease_and_the_mode_lock() -> TestResult {
        let world = World::new()?;
        let holder = world.hold(LEASED)?;
        world.parent_sees(LEASED, MAIN, Err(LEASE_HELD));
        world.parent_sees(EXCLUSIVE, MAIN, Err(MODE_LOCK));
        assert_eq!(holder.finish()?, Some(0));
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
        release_quiesced(guard);
        world.children_see(&[(LEASED, MAIN, Ok(())), (EXCLUSIVE, MAIN, Ok(()))])
    }

    #[test]
    fn a_rename_race_returns_the_mismatch_and_releases_both_locks_for_another_process() -> TestResult
    {
        let world = World::new()?;
        assert_eq!(world.open_after_rename_race()?, Some(MISMATCH));
        world.children_see(&[(LEASED, KEPT, Ok(())), (EXCLUSIVE, KEPT, Ok(()))])
    }
}
