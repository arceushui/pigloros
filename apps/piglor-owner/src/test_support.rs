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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError};
use std::time::{Duration, Instant};

use pos_core::{
    EntityId, ErasureContainmentGateV1, EventStore, GatewayModeBindingHostV1,
    GatewayModeBindingPortV1, GatewayModeProfileRefV1, Hash, KeyDestructionRequestV1,
    KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1, TimelineMeta,
    TimelineMode,
};
use pos_crypto::subject_key::{
    subject_owner_id, SubjectKeyWrapParamsV1, SubjectKeyWrapV1, SubjectPrfOutputV1,
    SubjectRootKeyV1,
};
use pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1;
use pos_local_erasure_loader::local_principal::local_principal_consent_timeline;
use pos_owner_bridge::fake::clock::{FakeClock, FakeRandom};
use pos_owner_bridge::{BridgeError, MonotonicClock, UnavailableCode};
use pos_owner_ctap::{
    CtapAuthenticator, Drbg, MemoryHid, Notice, PinBuffer, PinPrompt, SoftAuthenticator,
};
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::sqlite::owner_store_adapters::destroy_authorization_digest;
use pos_store::sqlite::subject_key_deletion::SubjectKeyDeletionArtifactV1;
use pos_store::sqlite::subject_key_staging::SubjectKeyStagingIdentityV1;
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
    /// Run once when the next authenticator opens, which is inside an
    /// operation, after its checks and before its effect.
    pub before_authenticator: Option<Box<dyn FnOnce()>>,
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
}

impl SoftEnv {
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
            before_authenticator: None,
            authenticators_left: None,
            state: None,
            device: software_device(&clock),
            clock,
            seed: NEXT_SEED.fetch_add(1, Ordering::Relaxed),
            terminal: None,
            terminal_output: Arc::new(Mutex::new(Vec::new())),
            terminal_discarded: Arc::new(AtomicBool::new(false)),
        }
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
        self.before_authenticator
            .take()
            .into_iter()
            .for_each(|run| run());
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

    fn require_terminal(&mut self) -> Result<(), CliError> {
        self.terminal
            .is_some()
            .then_some(())
            .ok_or(CliError::InterfaceUnavailable)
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
    /// Dropped last, after the directories.
    gate: Box<dyn std::any::Any>,
}

/// A child process inherits every open `flock` until it starts its program, so
/// a fixture whose test spawns one excludes every other fixture.
static SPAWN_GATE: RwLock<()> = RwLock::new(());

thread_local! {
    /// The shared fixtures this thread holds.
    static SHARED_HERE: Cell<usize> = const { Cell::new(0) };
    /// Whether this thread holds an exclusive fixture.
    static ALONE_HERE: Cell<bool> = const { Cell::new(false) };
}

struct Beside {
    _gate: RwLockReadGuard<'static, ()>,
}

impl Drop for Beside {
    fn drop(&mut self) {
        SHARED_HERE.set(SHARED_HERE.get() - 1);
    }
}

struct Alone {
    _gate: RwLockWriteGuard<'static, ()>,
}

impl Drop for Alone {
    fn drop(&mut self) {
        ALONE_HERE.set(false);
    }
}

fn beside_others() -> Box<dyn std::any::Any> {
    assert!(
        !ALONE_HERE.get(),
        "a shared fixture would wait for the exclusive one this test holds"
    );
    let gate = SPAWN_GATE.read().unwrap_or_else(PoisonError::into_inner);
    SHARED_HERE.set(SHARED_HERE.get() + 1);
    Box::new(Beside { _gate: gate })
}

/// Polls, so that a waiting writer never blocks a test that takes a second
/// shared fixture.
fn alone() -> Box<dyn std::any::Any> {
    assert!(
        SHARED_HERE.get() == 0 && !ALONE_HERE.get(),
        "an exclusive fixture would wait for the one this test holds"
    );
    let gate = loop {
        match SPAWN_GATE.try_write() {
            Ok(guard) => break guard,
            Err(TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
        }
    };
    ALONE_HERE.set(true);
    Box::new(Alone { _gate: gate })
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

/// A handle over an existing store file, attached to the fixture mode with an
/// open gate.
///
/// # Errors
/// Returns the failure of opening the store, attaching the mode or binding
/// the gate.
pub fn open_attached(path: &Path) -> TestResult<SqliteStore> {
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

/// `N` bytes derived one-way from `label`, so no literal key material is used.
fn derived<const N: usize>(label: &str) -> [u8; N] {
    std::array::from_fn(|index| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(label.as_bytes());
        hasher.update(&index.to_le_bytes());
        hasher.finalize().as_bytes()[0]
    })
}

fn register_key(store: &mut SqliteStore, identity: KeyIdentityV1, digest: Hash) -> TestResult {
    let mut registry = store.load_key_registry()?.ok_or("registry")?;
    registry.register_key(KeyRegistrationV1::new(identity, digest, None))?;
    store.save_key_registry(&registry)?;
    Ok(())
}

impl Installed {
    /// An installed store with one root Timeline for a new subject.
    ///
    /// # Errors
    /// Returns the failure of creating the directories or the store.
    ///
    /// # Panics
    /// When this thread already holds an exclusive fixture, as every other
    /// constructor of a shared fixture does.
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

    /// A store bound to no execution mode, without the namespace installation.
    ///
    /// # Errors
    /// Returns the failure of creating the directories or the store.
    pub fn unbound_uninstalled() -> TestResult<Self> {
        let fixture = Self::empty()?;
        drop(open_new(&fixture.store_path(), false)?);
        fs::set_permissions(fixture.store_path(), Permissions::from_mode(0o600))?;
        fixture.write_state_leaf()?;
        Ok(fixture)
    }

    /// The same store without the namespace installation the Gateway performs.
    ///
    /// # Errors
    /// Returns the failure of creating the directories or the store.
    pub fn uninstalled() -> TestResult<Self> {
        Self::build(false, 1, true)
    }

    /// [`Self::new`] for a test that calls
    /// [`mode_writer::change_mode_elsewhere`].
    ///
    /// # Errors
    /// Returns the failure of creating the directories or the store.
    ///
    /// # Panics
    /// When this thread already holds a fixture.
    pub fn new_alone() -> TestResult<Self> {
        let fixture = Self::empty_behind(alone())?;
        fixture.provision(true, 1, true)?;
        Ok(fixture)
    }

    /// [`Self::enrolled`] for a test that calls
    /// [`mode_writer::change_mode_elsewhere`].
    ///
    /// # Errors
    /// Returns the failure of the fixture or of the enrollment.
    ///
    /// # Panics
    /// When this thread already holds a fixture.
    pub fn enrolled_alone() -> TestResult<Self> {
        let fixture = Self::new_alone()?;
        fixture.enroll()?;
        Ok(fixture)
    }

    /// Whether no other fixture exists beside this one.
    #[must_use]
    pub fn runs_alone(&self) -> bool {
        self.gate.is::<Alone>()
    }

    fn build(installed: bool, roots: usize, consent_timeline: bool) -> TestResult<Self> {
        let fixture = Self::empty()?;
        fixture.provision(installed, roots, consent_timeline)?;
        Ok(fixture)
    }

    fn empty() -> TestResult<Self> {
        Self::empty_behind(beside_others())
    }

    fn empty_behind(gate: Box<dyn std::any::Any>) -> TestResult<Self> {
        let clock = FakeClock::start();
        Ok(Self {
            subject: EntityId::new(),
            device: software_device(&clock),
            clock,
            state: private_directory()?,
            database: private_directory()?,
            gate,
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

    /// Register a data key of `subject` at epoch 1, mark it pending
    /// destruction, record a `Started` wrap receipt for another file identity,
    /// and leave a wrap of the key in the key directory, so that the
    /// destruction of the key refuses at every start. The store must not be
    /// installed yet.
    ///
    /// # Errors
    /// Returns the failure of the store, the registry or the file.
    pub fn pend_with_a_mismatched_wrap(&self, subject: EntityId) -> TestResult {
        self.pend_mismatched(subject, false)
    }

    /// The same as [`Self::pend_with_a_mismatched_wrap`], with the destruction
    /// recorded under the owner destroy authorization.
    ///
    /// # Errors
    /// Returns the failure of the store, the registry or the file.
    pub fn pend_under_own_authorization(&self, subject: EntityId) -> TestResult {
        self.pend_mismatched(subject, true)
    }

    fn pend_mismatched(&self, subject: EntityId, own: bool) -> TestResult {
        let owner = subject_owner_id(subject)?;
        let identity = KeyIdentityV1::new(
            OwnerIdV1::new(owner.clone())?,
            KeyRoleV1::SubjectDataEncryption,
            1,
        );
        self.pend_key(identity, own)?;
        let name = format!("wrap.{}.1.skw1", owner.trim_start_matches("subject:"));
        self.write_wrap(subject, &name)
    }

    fn pend_key(&self, identity: KeyIdentityV1, own: bool) -> TestResult {
        let digest = Hash::from_bytes([7; 32]);
        let request = KeyDestructionRequestV1::new(identity, digest, authorization(&identity, own));
        let mut store = open_attached(&self.store_path())?;
        register_key(&mut store, identity, digest)?;
        store.begin_key_registry_destruction(request)?;
        store.record_subject_key_deletion_started(
            &request,
            SubjectKeyDeletionArtifactV1::Wrap,
            &[9, 9, 9],
        )?;
        Ok(())
    }

    fn write_wrap(&self, subject: EntityId, name: &str) -> TestResult {
        let wrap = SubjectKeyWrapV1::seal(
            SubjectKeyWrapParamsV1 {
                subject_id: subject,
                epoch: 1,
                rp_id: "localhost".to_owned(),
                credential_id: vec![0x80, 0x81],
                prf_input: derived("prf input"),
                wrap_salt: derived("wrap salt"),
                subkey_salt: derived("subkey salt"),
                wrap_nonce: derived("wrap nonce"),
            },
            &SubjectRootKeyV1::from_bytes(derived("root")),
            &SubjectPrfOutputV1::from_bytes(derived("prf output")),
        )?;
        let keys = self.state_leaf().join("subject-keys.v1");
        DirBuilder::new().mode(0o700).create(&keys)?;
        let path = keys.join(name);
        fs::write(&path, wrap.to_bytes())?;
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
        Ok(())
    }

    /// Leave work for the next start: a pending destruction of an unrelated
    /// key, and a staging record of another store. The store must not be
    /// installed yet.
    ///
    /// # Errors
    /// Returns the failure of the store or the registry.
    pub fn leave_startup_work(&self) -> TestResult {
        let mut store = open_attached(&self.store_path())?;
        leave_pending_destruction(&mut store)?;
        leave_foreign_staging(&store)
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

fn leave_pending_destruction(store: &mut SqliteStore) -> TestResult {
    let identity = KeyIdentityV1::new(
        OwnerIdV1::new(subject_owner_id(EntityId::new())?)?,
        KeyRoleV1::SubjectDataEncryption,
        1,
    );
    let digest = Hash::from_bytes([11; 32]);
    let request = KeyDestructionRequestV1::new(identity, digest, authorization(&identity, false));
    register_key(store, identity, digest)?;
    store.begin_key_registry_destruction(request)?;
    Ok(())
}

fn leave_foreign_staging(store: &SqliteStore) -> TestResult {
    let staged = subject_owner_id(EntityId::new())?;
    store.commit_subject_key_staging_record(
        &SubjectKeyStagingIdentityV1::new(&staged, 1, &[9, 9, 9]),
        local_principal_consent_timeline(),
    )?;
    Ok(())
}

fn authorization(identity: &KeyIdentityV1, own: bool) -> Hash {
    if own {
        destroy_authorization_digest(identity, &Hash::from_bytes([7; 32]))
    } else {
        Hash::from_bytes([9; 32])
    }
}

/// A second process that changes the mode of an installed store: the native
/// proof refuses a second connection in the owner's own process.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod mode_writer {
    use super::{Installed, TestResult};

    const WRITER_PATH: &str = "PIGLOROS_TEST_OWNER_WRITER_PATH";
    const WRITER_CHANGE: &str = "PIGLOROS_TEST_OWNER_WRITER_CHANGE";

    /// A step that runs `change`, `rotate` or `migrate`, on the fixture store
    /// in another process.
    ///
    /// # Panics
    /// Panics for a fixture that other tests run beside; the step panics when
    /// the other process fails.
    #[must_use]
    pub fn change_mode_elsewhere(fixture: &Installed, change: &str) -> Box<dyn FnOnce()> {
        assert!(fixture.runs_alone());
        let path = fixture.store_path();
        let change = change.to_owned();
        Box::new(move || {
            let status = std::env::current_exe().and_then(|executable| {
                std::process::Command::new(executable)
                    .args([
                        "--exact",
                        "test_support::mode_writer::second_writer_process",
                    ])
                    .env(WRITER_PATH, path)
                    .env(WRITER_CHANGE, change)
                    .status()
            });
            assert!(status.is_ok_and(|status| status.success()));
        })
    }

    #[test]
    fn a_fixture_that_would_wait_for_this_threads_own_panics() -> TestResult {
        let shared = Installed::new()?;
        assert!(!shared.runs_alone());
        assert!(std::panic::catch_unwind(Installed::new_alone).is_err());
        drop(shared);
        let exclusive = Installed::new_alone()?;
        assert!(exclusive.runs_alone());
        assert!(std::panic::catch_unwind(Installed::new).is_err());
        assert!(std::panic::catch_unwind(Installed::new_alone).is_err());
        drop(exclusive);
        assert!(!Installed::new()?.runs_alone());
        Ok(())
    }

    /// The child of [`change_mode_elsewhere`]; does nothing in an ordinary run.
    #[test]
    fn second_writer_process() -> TestResult {
        std::env::var_os(WRITER_PATH)
            .zip(std::env::var(WRITER_CHANGE).ok())
            .map_or(Ok(()), |(path, change)| {
                write(std::path::Path::new(&path), &change)
            })
    }

    /// A rotation keeps the `profile_id` and a migration replaces it; each
    /// takes the next epoch.
    fn write(path: &std::path::Path, change: &str) -> TestResult {
        let (profile_id, kind) = if change == "rotate" {
            ("owner-commands-test", 2)
        } else {
            ("owner-commands-other", 3)
        };
        rusqlite::Connection::open(path)?.execute_batch(&format!(
            "BEGIN IMMEDIATE;
             INSERT INTO gateway_mode_binding_history
                 (binding_epoch, profile_id, profile_digest, kind)
                 SELECT binding_epoch + 1, '{profile_id}', zeroblob(32), {kind}
                 FROM gateway_mode_binding;
             UPDATE gateway_mode_binding
                 SET binding_epoch = binding_epoch + 1, profile_id = '{profile_id}',
                     profile_digest = zeroblob(32);
             COMMIT;"
        ))?;
        Ok(())
    }
}
