//! Fixtures for the command tests: an installed store and a persistent device.
//!
//! The store has a Gateway-style root Timeline for one subject. The in-process
//! environment's software authenticator keeps its credentials from one
//! ceremony to the next.

use std::cell::Cell;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, Cursor, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pos_core::{
    EntityId, ErasureContainmentGateV1, EventStore, GatewayModeBindingHostV1,
    GatewayModeBindingPortV1, GatewayModeProfileRefV1, KeyRegistryStateV1, TimelineMeta,
    TimelineMode,
};
use pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1;
use pos_local_erasure_loader::local_principal::local_principal_consent_timeline;
use pos_owner_bridge::fake::clock::{FakeClock, FakeRandom};
use pos_owner_bridge::{BridgeError, MonotonicClock, UnavailableCode};
use pos_owner_ctap::{
    CtapAuthenticator, Drbg, MemoryHid, Notice, PinBuffer, PinPrompt, SoftAuthenticator,
};
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::sqlite::SqliteStore;
use zeroize::Zeroizing;

use crate::command::{Command, Request};
use crate::env::{read_bounded, Env, TerminalIo};
use crate::error::CliError;

/// The result type of the command tests.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The basename of the fixture store.
pub const MAIN: &str = "store.db";

/// The next seed of an environment's randomness, so that two enrollments never
/// draw the same root.
static NEXT_SEED: AtomicU64 = AtomicU64::new(11);

/// A PIN prompt of a machine without a terminal.
pub struct NoPin;

impl PinPrompt for NoPin {
    fn read_pin(
        &mut self,
        _retries: u64,
        _pin: &mut PinBuffer,
        _deadline: Instant,
        _clock: &dyn MonotonicClock,
    ) -> Result<(), BridgeError> {
        Err(BridgeError::Unavailable(
            UnavailableCode::InterfaceUnavailable,
        ))
    }

    fn notice(&mut self, _notice: Notice) {}
}

/// The software authenticator client of the fixture environment.
pub type SoftPort = CtapAuthenticator<MemoryHid, NoPin, Drbg>;

/// A new software device with built-in user verification, on `clock`.
///
/// Two devices made this way know none of each other's credentials.
#[must_use]
pub fn software_device(clock: &FakeClock) -> MemoryHid {
    MemoryHid::new(
        SoftAuthenticator::new("owner-soft", b"2468", true),
        clock.clone(),
    )
}

/// The terminal of the fixture environment: scripted input, and an output
/// that the environment keeps.
pub struct SoftTerminal {
    input: Cursor<Vec<u8>>,
    output: Arc<Mutex<Vec<u8>>>,
    discarded: Arc<AtomicBool>,
}

impl TerminalIo for SoftTerminal {
    fn discard_input(&mut self) {
        self.discarded.store(true, Ordering::Relaxed);
    }
}

impl Read for SoftTerminal {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.input.read(buffer)
    }
}

impl Write for SoftTerminal {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.output
            .lock()
            .map_err(|_| io::Error::other("terminal output poisoned"))
            .map(|mut output| {
                output.extend_from_slice(bytes);
                bytes.len()
            })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A step of the fixture environment that can be made to fail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    /// Hardening the process.
    Harden,
    /// Opening the authenticator.
    Authenticator,
}

/// An in-process environment: scripted standard streams and a software
/// authenticator with built-in user verification. Every authenticator it opens
/// is a client of the same device.
pub struct SoftEnv {
    /// The bytes standard input holds.
    pub stdin: Vec<u8>,
    /// Whether standard input is a terminal.
    pub stdin_terminal: bool,
    /// Whether standard output is a terminal.
    pub stdout_terminal: bool,
    /// What the command wrote to standard output.
    pub stdout: Vec<u8>,
    /// What the command wrote to standard error.
    pub stderr: Vec<u8>,
    /// The limit of the last standard input read.
    pub last_stdin_limit: usize,
    /// The step that fails, if any.
    pub failure: Option<Failure>,
    /// How many authenticators open before every later one is unavailable.
    pub authenticators_left: Option<usize>,
    /// The state directory, or none for an unresolvable one.
    pub state: Option<PathBuf>,
    /// The clock of the ceremonies and the software device.
    pub clock: FakeClock,
    /// The device every authenticator of the environment talks to.
    pub device: MemoryHid,
    /// The seed of the randomness the environment hands out.
    pub seed: u64,
    /// What the terminal holds to be read, or none for a machine without one.
    pub terminal: Option<Vec<u8>>,
    /// What the commands wrote to the terminal.
    pub terminal_output: Arc<Mutex<Vec<u8>>>,
    /// Whether a command discarded the terminal's unread input.
    pub terminal_discarded: Arc<AtomicBool>,
    /// What runs each time the command opens the authenticator, which it does
    /// after it checked the subject's standing and before it registers a key.
    pub before_authenticator: Option<Box<dyn FnMut()>>,
}

impl SoftEnv {
    fn run_before_authenticator(&mut self) {
        if let Some(hook) = self.before_authenticator.as_mut() {
            hook();
        }
    }

    /// An environment with empty redirected streams and no state directory.
    #[must_use]
    pub fn new() -> Self {
        let clock = FakeClock::start();
        Self {
            stdin: Vec::new(),
            stdin_terminal: false,
            stdout_terminal: false,
            stdout: Vec::new(),
            stderr: Vec::new(),
            last_stdin_limit: 0,
            failure: None,
            authenticators_left: None,
            state: None,
            device: software_device(&clock),
            clock,
            seed: NEXT_SEED.fetch_add(1, Ordering::Relaxed),
            terminal: None,
            terminal_output: Arc::new(Mutex::new(Vec::new())),
            terminal_discarded: Arc::new(AtomicBool::new(false)),
            before_authenticator: None,
        }
    }

    /// This environment with `change` applied once to the key registry of the
    /// installed store at `store`, just before the authenticator opens, as a
    /// concurrent writer would. The flag tells whether the change applied.
    ///
    /// # Panics
    /// The hook panics when the change fails, which fails the running test.
    #[must_use]
    pub fn racing(
        mut self,
        store: PathBuf,
        change: impl FnOnce(&mut SqliteStore) -> TestResult + 'static,
    ) -> (Self, Rc<Cell<bool>>) {
        let applied = Rc::new(Cell::new(false));
        let flag = Rc::clone(&applied);
        let mut change = Some(change);
        self.before_authenticator = Some(Box::new(move || {
            if let Some(change) = change.take() {
                let outcome = replay_registry(&store, change);
                assert!(outcome.is_ok(), "the injected change failed: {outcome:?}");
                flag.set(true);
            }
        }));
        (self, applied)
    }
}

impl Default for SoftEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl Env for SoftEnv {
    type Port = SoftPort;
    type Clock = FakeClock;
    type Random = FakeRandom;
    type Terminal = SoftTerminal;

    fn harden(&mut self) -> Result<(), CliError> {
        if self.failure == Some(Failure::Harden) {
            Err(CliError::HardeningFailed)
        } else {
            Ok(())
        }
    }

    fn stdin_is_terminal(&self) -> bool {
        self.stdin_terminal
    }

    fn stdout_is_terminal(&self) -> bool {
        self.stdout_terminal
    }

    fn read_stdin(&mut self, limit: usize) -> Result<Zeroizing<Vec<u8>>, CliError> {
        self.last_stdin_limit = limit;
        read_bounded(self.stdin.as_slice(), limit)
    }

    fn write_stdout(&mut self, bytes: &[u8]) -> Result<(), CliError> {
        self.stdout.extend_from_slice(bytes);
        Ok(())
    }

    fn write_stderr(&mut self, bytes: &[u8]) {
        self.stderr.extend_from_slice(bytes);
    }

    fn state_directory(&self) -> Result<PathBuf, CliError> {
        self.state
            .clone()
            .ok_or(CliError::StateDirectoryUnavailable)
    }

    fn authenticator(&mut self) -> Result<Self::Port, CliError> {
        self.run_before_authenticator();
        let exhausted = self.authenticators_left == Some(0);
        self.authenticators_left = self.authenticators_left.map(|left| left.saturating_sub(1));
        if self.failure == Some(Failure::Authenticator) || exhausted {
            return Err(CliError::AuthenticatorUnavailable);
        }
        Ok(CtapAuthenticator::new(
            self.device.clone(),
            NoPin,
            Drbg::new("owner-client"),
        ))
    }

    fn clock(&self) -> Self::Clock {
        self.clock.clone()
    }

    fn random(&mut self) -> Self::Random {
        FakeRandom::seeded(self.seed)
    }

    fn terminal(&mut self) -> Result<Self::Terminal, CliError> {
        self.terminal
            .clone()
            .map(|input| SoftTerminal {
                input: Cursor::new(input),
                output: Arc::clone(&self.terminal_output),
                discarded: Arc::clone(&self.terminal_discarded),
            })
            .ok_or(CliError::InterfaceUnavailable)
    }
}

/// A state directory and a store directory of one subject.
pub struct Installed {
    /// The subject whose root Timeline the store holds.
    pub subject: EntityId,
    /// The clock of every environment of the fixture.
    pub clock: FakeClock,
    /// The device every environment of the fixture talks to.
    pub device: MemoryHid,
    state: tempfile::TempDir,
    database: tempfile::TempDir,
}

impl Drop for Installed {
    fn drop(&mut self) {
        pos_store::owner_store_composition::release_retired_roots_in(self.database.path());
    }
}

fn private_directory() -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
}

/// The profile every fixture store is bound to.
fn mode_profile() -> TestResult<GatewayModeProfileRefV1> {
    Ok(GatewayModeProfileRefV1::try_new(
        "owner-commands-test",
        [3; 32],
    )?)
}

fn open_plain(path: &Path) -> TestResult<SqliteStore> {
    Ok(SqliteStore::open(path.to_str().ok_or("path")?)?)
}

fn bind_open_gate(store: &mut SqliteStore) -> TestResult {
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    Ok(())
}

const REGISTRY_BLOB: &str = "SELECT state_cbor FROM key_registry WHERE singleton = 1";
const REGISTRY_STORE: &str = "UPDATE key_registry SET state_cbor = ?1 WHERE singleton = 1";

fn registry_blob(store: &Path) -> TestResult<Vec<u8>> {
    Ok(rusqlite::Connection::open(store)?.query_row(REGISTRY_BLOB, [], |row| row.get(0))?)
}

fn store_registry_blob(store: &Path, blob: &[u8]) -> TestResult {
    let connection = rusqlite::Connection::open(store)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    let changed = connection.execute(REGISTRY_STORE, [blob])?;
    (changed == 1)
        .then_some(())
        .ok_or_else(|| "no registry row".into())
}

/// Apply `change` to a scratch store that holds the registry of the installed
/// store at `store`, then write the changed registry back to it. An installed
/// store refuses an ordinary second handle, so the change cannot run on it.
fn replay_registry(
    store: &Path,
    change: impl FnOnce(&mut SqliteStore) -> TestResult,
) -> TestResult {
    let scratch = Installed::uninstalled()?;
    let copy = scratch.store_path();
    copy_registry(store, &copy)?;
    change_registry(&copy, change)?;
    copy_registry(&copy, store)
}

fn copy_registry(from: &Path, to: &Path) -> TestResult {
    store_registry_blob(to, &registry_blob(from)?)
}

fn change_registry(
    store: &Path,
    change: impl FnOnce(&mut SqliteStore) -> TestResult,
) -> TestResult {
    let mut handle = open_attached(store)?;
    change(&mut handle)
}

/// A handle over an existing store file, attached to the fixture mode with an
/// open gate.
pub(crate) fn open_attached(path: &Path) -> TestResult<SqliteStore> {
    let mut store = open_plain(path)?;
    store.attach_mode_binding(&mode_profile()?)?;
    bind_open_gate(&mut store)?;
    Ok(store)
}

fn save_registry_if(store: &mut SqliteStore, registry: bool) -> TestResult {
    if registry {
        store.save_key_registry(&KeyRegistryStateV1::new())?;
    }
    Ok(())
}

fn open_new(path: &Path, registry: bool) -> TestResult<SqliteStore> {
    let mut store = open_plain(path)?;
    bind_open_gate(&mut store)?;
    save_registry_if(&mut store, registry)?;
    Ok(store)
}

fn bind_mode(store: &mut SqliteStore) -> TestResult {
    let authority = GatewayModeBindingHostV1::new().authorize_bind(mode_profile()?);
    store.bind_empty_store_mode(authority)?;
    Ok(())
}

fn create_subject_timelines(store: &mut SqliteStore, owners: &[EntityId]) -> TestResult {
    for owner in owners {
        store.create_timeline_with_meta(TimelineMeta::root_owned("subject", *owner))?;
    }
    Ok(())
}

fn create_consent_timeline(store: &mut SqliteStore) -> TestResult {
    store.create_timeline_with_meta(TimelineMeta {
        id: local_principal_consent_timeline(),
        mode: TimelineMode::Live,
        name: Some("pigloros.local-principal.consents".to_owned()),
        owner: None,
        fork_point: None,
    })?;
    Ok(())
}

fn seed_timelines(
    store: &mut SqliteStore,
    owners: &[EntityId],
    consent_timeline: bool,
) -> TestResult {
    create_subject_timelines(store, owners)?;
    if consent_timeline {
        create_consent_timeline(store)?;
    }
    Ok(())
}

fn create_store(
    path: &Path,
    owners: &[EntityId],
    consent_timeline: bool,
    registry: bool,
) -> TestResult {
    let mut store = open_new(path, registry)?;
    bind_mode(&mut store)?;
    seed_timelines(&mut store, owners, consent_timeline)?;
    drop(store);
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(())
}

impl Installed {
    /// An installed store with one root Timeline for a new subject.
    ///
    /// # Errors
    /// Returns the failure of creating the directories or the store.
    pub fn new() -> TestResult<Self> {
        Self::build(true, 1, true)
    }

    /// The same store without the consent Timeline the Gateway creates.
    ///
    /// # Errors
    /// Returns the failure of creating the directories or the store.
    pub fn without_consent_timeline() -> TestResult<Self> {
        Self::build(true, 1, false)
    }

    /// An installed store where the subject owns `roots` root Timelines.
    ///
    /// # Errors
    /// Returns the failure of creating the directories or the store.
    pub fn with_roots(roots: usize) -> TestResult<Self> {
        Self::build(true, roots, true)
    }

    /// An installed store whose subject is enrolled and has an owner signing
    /// identity, through the real commands and adapters.
    ///
    /// # Errors
    /// Returns the failure of the fixture or of the enrollment.
    pub fn enrolled() -> TestResult<Self> {
        let fixture = Self::new()?;
        fixture.enroll()?;
        Ok(fixture)
    }

    /// An installed store with a root Timeline for the fixture subject and one
    /// for the returned second subject.
    ///
    /// # Errors
    /// Returns the failure of creating the directories or the store.
    pub fn with_second_subject() -> TestResult<(Self, EntityId)> {
        let fixture = Self::empty()?;
        let second = EntityId::new();
        fixture.provision_owners(&[fixture.subject, second])?;
        Ok((fixture, second))
    }

    /// The same store without the key registry, which the first enrollment
    /// creates.
    ///
    /// # Errors
    /// Returns the failure of creating the directories or the store.
    pub fn without_registry() -> TestResult<Self> {
        let fixture = Self::empty()?;
        fixture.provision_without_registry()?;
        Ok(fixture)
    }

    fn provision_without_registry(&self) -> TestResult {
        create_store(&self.store_path(), &[self.subject], true, false)?;
        self.install()?;
        self.write_state_leaf()
    }

    /// The same store without the namespace installation the Gateway performs.
    ///
    /// # Errors
    /// Returns the failure of creating the directories or the store.
    pub fn uninstalled() -> TestResult<Self> {
        Self::build(false, 1, true)
    }

    fn build(installed: bool, roots: usize, consent_timeline: bool) -> TestResult<Self> {
        let fixture = Self::empty()?;
        fixture.provision(installed, roots, consent_timeline)?;
        Ok(fixture)
    }

    fn empty() -> TestResult<Self> {
        let clock = FakeClock::start();
        Ok(Self {
            subject: EntityId::new(),
            device: software_device(&clock),
            clock,
            state: private_directory()?,
            database: private_directory()?,
        })
    }

    fn provision(&self, installed: bool, roots: usize, consent_timeline: bool) -> TestResult {
        create_store(
            &self.store_path(),
            &vec![self.subject; roots],
            consent_timeline,
            true,
        )?;
        if installed {
            self.install()?;
        }
        self.write_state_leaf()
    }

    fn provision_owners(&self, owners: &[EntityId]) -> TestResult {
        create_store(&self.store_path(), owners, true, true)?;
        self.install()?;
        self.write_state_leaf()
    }

    fn write_state_leaf(&self) -> TestResult {
        let leaf = self.state_leaf();
        DirBuilder::new().mode(0o700).create(&leaf)?;
        let ledger = leaf.join("subject-nonce-ledger.v1");
        fs::write(&ledger, SubjectNonceLedgerV1::new(Vec::new())?.as_bytes())?;
        fs::set_permissions(ledger, Permissions::from_mode(0o600))?;
        Ok(())
    }

    /// Install the owner store namespace the Gateway installs.
    ///
    /// # Errors
    /// Returns the failure of the installation.
    pub fn install(&self) -> TestResult {
        install_owner_store_namespace_v1(self.database.path(), MAIN)?;
        Ok(())
    }

    /// Enroll the subject through the enroll command.
    ///
    /// # Errors
    /// Returns the failure of the enrollment.
    pub fn enroll(&self) -> TestResult {
        crate::cmd::enroll::run(&mut self.env(), &self.request(Command::Enroll, None))?;
        Ok(())
    }

    /// The request of `command` for `subject`, which owns a root Timeline of
    /// this fixture's store.
    #[must_use]
    pub fn request_for(&self, subject: EntityId, command: Command) -> Request {
        Request {
            subject,
            ..self.request(command, None)
        }
    }

    /// The path of the store's main file.
    #[must_use]
    pub fn store_path(&self) -> PathBuf {
        self.database.path().join(MAIN)
    }

    /// The directory that holds the owner state of this fixture.
    #[must_use]
    pub fn state_leaf(&self) -> PathBuf {
        self.state.path().join("pigloros")
    }

    /// An environment whose state directory, clock and device are this fixture's.
    #[must_use]
    pub fn env(&self) -> SoftEnv {
        SoftEnv {
            state: Some(self.state.path().to_path_buf()),
            clock: self.clock.clone(),
            device: self.device.clone(),
            ..SoftEnv::new()
        }
    }

    /// The request of `command` for this fixture's subject and store.
    #[must_use]
    pub fn request(&self, command: Command, tag: Option<&str>) -> Request {
        Request {
            command,
            subject: self.subject,
            store: self.store_path(),
            tag: tag.map(str::to_owned),
        }
    }
}

/// How many P3a staging records the installed store holds, counted through a
/// raw read that leaves the owner's own handle alone.
///
/// # Errors
/// Returns `RegistryRefused` when the store cannot be read.
pub fn staging_records(fixture: &Installed) -> Result<usize, CliError> {
    rusqlite::Connection::open(fixture.store_path())
        .and_then(|connection| {
            connection.query_row("SELECT count(*) FROM subject_key_staging", [], |row| {
                row.get::<_, u32>(0)
            })
        })
        .map(|count| count as usize)
        .map_err(|_| CliError::RegistryRefused)
}

/// The key registry of the installed store, decoded in a scratch store from
/// the registry bytes of the installed one.
///
/// # Errors
/// Returns `RegistryRefused` when the registry cannot be read.
pub fn registry_snapshot(fixture: &Installed) -> Result<KeyRegistryStateV1, CliError> {
    let read = || -> TestResult<Option<KeyRegistryStateV1>> {
        let scratch = Installed::uninstalled()?;
        store_registry_blob(
            &scratch.store_path(),
            &registry_blob(&fixture.store_path())?,
        )?;
        let registry = open_attached(&scratch.store_path())?.load_key_registry()?;
        Ok(registry)
    };
    read().ok().flatten().ok_or(CliError::RegistryRefused)
}
