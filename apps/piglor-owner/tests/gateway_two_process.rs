#![cfg(any(test, feature = "test-support"))]
#![cfg(all(target_os = "linux", feature = "test-support"))]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
//! An owner command that meets a Gateway, in a second process, holding a
//! guarded `BEGIN IMMEDIATE` on the same installed store.
//!
//! The command finds the transaction at its first store access after the
//! grant's ceremony opens, the key registry read of the write API, and is
//! refused there.
//!
//! The Gateway is the test binary itself, re-executed with the store directory
//! in its environment and an exact filter for `child_entry`. It takes the
//! leased composition, reports on stdout once its transaction is open and
//! keeps it open until a line arrives on stdin, so no test sleeps.

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::io::{self, BufRead, BufReader, Write as _};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::mpsc::{self, Receiver};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use piglor_owner::app::execute;
    use piglor_owner::env::Env;
    use piglor_owner::error::CliError;
    use piglor_owner::test_support::{open_attached, Installed, SoftEnv, TestResult, MAIN};
    use pos_core::{EntityId, Event, EventStore, Seq, SeqRange};
    use pos_local_erasure_loader::local_principal::local_principal_consent_timeline;
    use pos_owner_bridge::encryptor_lock::state_dir::OwnerStateBase;
    use pos_store::owner_store_binding::{release_claimed_identity_for_test, OwnerStoreContextV1};
    use pos_store::owner_store_composition::{
        reclaim_retained_connections_for_test, release_retired_roots_in, OwnerStoreRootGuardV1,
    };

    const DIRECTORY: &str = "PIGLOROS_GATEWAY_PEER_DIRECTORY";
    const DUMP: &str = "PIGLOROS_GATEWAY_PEER_DUMP";
    const HELD: &str = "PEER-HELD";
    /// The start of every line the peer reports.
    const REPORT: &str = "PEER-";
    const END: &str = "PEER-END";
    const DONE: &str = "PEER-DONE";
    /// The total wait for one line of the peer, and for its exit.
    const BOUND: Duration = Duration::from_mins(2);
    /// The pause between two checks of a peer that is about to exit.
    const POLL: Duration = Duration::from_millis(5);

    /// A Gateway peer process, killed and reaped when dropped.
    struct Peer {
        child: Child,
        lines: Receiver<String>,
    }

    impl Peer {
        fn spawn(directory: &Path, role: Option<(&str, &str)>) -> TestResult<Self> {
            let mut child = Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "tests::child_entry",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(DIRECTORY, directory)
                .envs(role)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?;
            let stdout = child.stdout.take().ok_or("peer stdout is not piped")?;
            let (sender, lines) = mpsc::channel();
            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    if sender.send(line).is_err() {
                        break;
                    }
                }
            });
            Ok(Self { child, lines })
        }

        /// The first line that starts with `prefix`, within `BOUND` in total; a
        /// peer that ends first fails.
        fn line_with(&self, prefix: &str) -> TestResult<String> {
            let deadline = Instant::now() + BOUND;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err("the Gateway peer sent no such line within the bound".into());
                }
                let line = self.lines.recv_timeout(left)?;
                if line.starts_with(prefix) {
                    return Ok(line);
                }
            }
        }

        fn resume(&mut self) -> TestResult {
            let stdin = self.child.stdin.as_mut().ok_or("peer stdin is not piped")?;
            writeln!(stdin)?;
            Ok(())
        }

        /// Every reported line before `end`.
        fn lines_until(&self, end: &str) -> TestResult<Vec<String>> {
            let mut reported = Vec::new();
            loop {
                let line = self.line_with(REPORT)?;
                if line == end {
                    return Ok(reported);
                }
                reported.push(line);
            }
        }

        /// Wait for the peer's last line and its successful exit.
        fn finish(mut self) -> TestResult {
            self.line_with(DONE)?;
            let deadline = Instant::now() + BOUND;
            loop {
                if let Some(status) = self.poll(deadline)? {
                    assert!(status.success(), "the Gateway peer failed: {status}");
                    return Ok(());
                }
                std::thread::sleep(POLL);
            }
        }

        /// The exit status if the peer has exited; kill it once `deadline` has
        /// passed.
        fn poll(&mut self, deadline: Instant) -> TestResult<Option<ExitStatus>> {
            let status = self.child.try_wait()?;
            if status.is_none() && Instant::now() >= deadline {
                self.child.kill()?;
                return Err("the Gateway peer did not exit within the bound".into());
            }
            Ok(status)
        }
    }

    impl Drop for Peer {
        fn drop(&mut self) {
            self.child.kill().ok();
            self.child.wait().ok();
        }
    }

    /// The peer half of the test; a normal run of the binary has no directory.
    #[test]
    fn child_entry() -> TestResult {
        let Ok(directory) = std::env::var(DIRECTORY) else {
            return Ok(());
        };
        let directory = Path::new(&directory);
        if std::env::var(DUMP).is_ok() {
            print_rows(directory)?;
        } else {
            hold_a_write_transaction(directory)?;
        }
        say(DONE)
    }

    fn print_rows(directory: &Path) -> TestResult {
        for row in all_rows(directory)? {
            say(&format!("{REPORT}ROW {row}"))?;
        }
        say(END)
    }

    /// The store's rows, as a second process reads them: the owner's native
    /// proof refuses the descriptor a second connection leaves behind in its
    /// own process.
    fn observed_rows(directory: &Path) -> TestResult<Vec<String>> {
        let peer = Peer::spawn(directory, Some((DUMP, "")))?;
        let rows = peer.lines_until(END)?;
        peer.finish()?;
        Ok(rows)
    }

    fn say(line: &str) -> TestResult {
        writeln!(io::stdout(), "\n{line}")?;
        Ok(())
    }

    fn await_parent() -> TestResult {
        io::stdin().lock().read_line(&mut String::new())?;
        Ok(())
    }

    /// Keep one guarded `BEGIN IMMEDIATE` open until the parent resumes.
    fn hold_a_write_transaction(directory: &Path) -> TestResult {
        let mut store = OwnerStoreRootGuardV1::lock_leased(directory, MAIN)?
            .open(Arc::new(OwnerStoreContextV1::default()))?
            .store;
        store
            .guarded(|_| {
                say(HELD)
                    .and_then(|()| await_parent())
                    .map_err(|error| error.to_string())
            })
            .map_err(|error| format!("{error:?}"))??;
        store.close().map_err(|_| "close")?;
        Ok(())
    }

    /// The command environment that starts `gateway` when the grant's ceremony
    /// opens: after the command composed its store and before it appends.
    struct HoldAtCeremony {
        env: SoftEnv,
        directory: PathBuf,
        gateway: Option<(Peer, Vec<String>)>,
    }

    impl HoldAtCeremony {
        /// The held peer and every row of the store while it holds.
        fn hold(&self) -> TestResult<(Peer, Vec<String>)> {
            let peer = Peer::spawn(&self.directory, None)?;
            peer.line_with(HELD)?;
            Ok((peer, observed_rows(&self.directory)?))
        }
    }

    impl Env for HoldAtCeremony {
        type Port = <SoftEnv as Env>::Port;
        type Clock = <SoftEnv as Env>::Clock;
        type Random = <SoftEnv as Env>::Random;
        type Terminal = <SoftEnv as Env>::Terminal;

        fn harden(&mut self) -> Result<(), CliError> {
            self.env.harden()
        }

        fn stdin_is_terminal(&self) -> bool {
            self.env.stdin_is_terminal()
        }

        fn stdout_is_terminal(&self) -> bool {
            self.env.stdout_is_terminal()
        }

        fn read_stdin(&mut self, limit: usize) -> Result<zeroize::Zeroizing<Vec<u8>>, CliError> {
            self.env.read_stdin(limit)
        }

        fn write_stdout(&mut self, bytes: &[u8]) -> Result<(), CliError> {
            self.env.write_stdout(bytes)
        }

        fn write_stderr(&mut self, bytes: &[u8]) {
            self.env.write_stderr(bytes);
        }

        fn state_base(&self) -> Result<OwnerStateBase, CliError> {
            self.env.state_base()
        }

        fn authenticator(&mut self) -> Result<Self::Port, CliError> {
            let held = self
                .hold()
                .map_err(|_| CliError::AuthenticatorUnavailable)?;
            self.gateway = Some(held);
            self.env.authenticator()
        }

        fn clock(&self) -> Self::Clock {
            self.env.clock()
        }

        fn random(&mut self) -> Self::Random {
            self.env.random()
        }

        fn require_terminal(&mut self) -> Result<(), CliError> {
            self.env.require_terminal()
        }

        fn terminal(&mut self) -> Result<Self::Terminal, CliError> {
            self.env.terminal()
        }
    }

    fn grant_arguments(fixture: &Installed) -> Vec<OsString> {
        [
            OsString::from("grant-consent"),
            OsString::from(fixture.subject.inner().to_string()),
            fixture.store_path().into_os_string(),
        ]
        .into()
    }

    fn grant_environment(fixture: &Installed, grantee: EntityId) -> SoftEnv {
        let document = format!(
            "[consent]\nsubject = \"{}\"\ngrantee = \"{grantee}\"\n\n\
             [[consent.grants]]\npurpose = \"operation\"\nmodalities = 0\n\
             min_geo_resolution = 0\nfork_permitted = false\nexport_permitted = true\n\
             retention_days = 0\nexpiry_secs = 0\n",
            fixture.subject
        );
        SoftEnv {
            stdin: document.into_bytes(),
            terminal: Some(Vec::new()),
            ..fixture.env()
        }
    }

    fn grant(fixture: &Installed, grantee: EntityId) -> u8 {
        execute(
            &mut grant_environment(fixture, grantee),
            grant_arguments(fixture),
        )
    }

    fn store_directory(fixture: &Installed) -> TestResult<PathBuf> {
        Ok(fixture
            .store_path()
            .parent()
            .ok_or("store directory")?
            .to_path_buf())
    }

    /// The consent Timeline, read from a copy of the store files so the installed
    /// store is never opened a second time.
    fn consent_events(fixture: &Installed) -> TestResult<Vec<Event>> {
        let copy = tempfile::tempdir()?;
        for entry in fs::read_dir(store_directory(fixture)?)? {
            let path = entry?.path();
            let named = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if path.is_file() && named.starts_with(MAIN) {
                fs::copy(&path, copy.path().join(named))?;
            }
        }
        let store = open_attached(&copy.path().join(MAIN))?;
        let range = SeqRange {
            from: Seq::ZERO,
            to: None,
        };
        Ok(store.read(local_principal_consent_timeline(), range)?)
    }

    /// Releases what a refused command keeps until its process exits, when run
    /// and again when dropped, so a failed test keeps no claim.
    struct Release(PathBuf);

    impl Release {
        fn run(&self) {
            reclaim_retained_connections_for_test();
            if let Some(directory) = self.0.parent() {
                release_retired_roots_in(directory);
            }
            if let Ok(metadata) = fs::metadata(&self.0) {
                release_claimed_identity_for_test([metadata.dev(), metadata.ino()]);
            }
        }
    }

    impl Drop for Release {
        fn drop(&mut self) {
            self.run();
        }
    }

    /// Every row of every table of the store's main database.
    fn all_rows(directory: &Path) -> TestResult<Vec<String>> {
        let connection = rusqlite::Connection::open(directory.join(MAIN))?;
        let tables = connection
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")?
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut snapshot = Vec::new();
        for table in tables {
            let mut statement = connection.prepare(&format!("SELECT * FROM \"{table}\""))?;
            let columns = statement.column_count();
            let mut rows = statement
                .query_map([], |row| {
                    (0..columns)
                        .map(|column| row.get::<_, rusqlite::types::Value>(column))
                        .collect::<Result<Vec<_>, _>>()
                })?
                .map(|row| row.map(|values| format!("{table}: {values:?}")))
                .collect::<Result<Vec<_>, _>>()?;
            rows.sort_unstable();
            snapshot.append(&mut rows);
        }
        Ok(snapshot)
    }

    #[test]
    fn a_grant_command_meeting_a_held_gateway_transaction_writes_nothing() -> TestResult {
        let fixture = Installed::enrolled()?;
        let release = Release(fixture.store_path());
        let grantee = EntityId::new();
        let mut env = HoldAtCeremony {
            env: grant_environment(&fixture, grantee),
            directory: store_directory(&fixture)?,
            gateway: None,
        };

        let code = execute(&mut env, grant_arguments(&fixture));

        let (mut gateway, before) = env.gateway.take().ok_or("the Gateway never held")?;
        let writer = rusqlite::Connection::open(fixture.store_path())?;
        writer.busy_timeout(Duration::ZERO)?;
        assert!(writer.execute_batch("BEGIN IMMEDIATE").is_err());
        drop(writer);
        assert_eq!(code, 1);
        assert_eq!(env.env.stderr, CliError::WriteRefused.line().into_bytes());
        gateway.resume()?;
        gateway.finish()?;
        assert!(!before.is_empty());
        assert_eq!(observed_rows(&store_directory(&fixture)?)?, before);
        assert!(consent_events(&fixture)?.is_empty());

        release.run();
        assert_eq!(grant(&fixture, grantee), 0);
        assert_eq!(consent_events(&fixture)?.len(), 1);
        Ok(())
    }
}
