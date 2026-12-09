//! Fixtures for the command tests: an installed qualified store with a
//! Gateway-style root Timeline for one subject, and an in-process environment
//! with a software authenticator.

use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use pos_core::{
    EntityId, ErasureContainmentGateV1, EventStore, GatewayModeBindingHostV1,
    GatewayModeBindingPortV1, GatewayModeProfileRefV1, KeyRegistryStateV1, TimelineMeta,
};
use pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1;
use pos_owner_bridge::fake::clock::{FakeClock, FakeRandom};
use pos_owner_bridge::{BridgeError, MonotonicClock, UnavailableCode};
use pos_owner_ctap::{
    CtapAuthenticator, Drbg, MemoryHid, Notice, PinBuffer, PinPrompt, SoftAuthenticator,
};
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::sqlite::SqliteStore;
use zeroize::Zeroizing;

use crate::command::{Command, Request};
use crate::env::{read_bounded, Env};
use crate::error::CliError;

/// The result type of the command tests.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The basename of the fixture store.
pub const MAIN: &str = "store.db";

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

/// A step of the fixture environment that can be made to fail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    /// Hardening the process.
    Harden,
    /// Opening the authenticator.
    Authenticator,
}

/// An in-process environment: scripted standard streams and a software
/// authenticator with built-in user verification.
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
    /// The state directory, or none for an unresolvable one.
    pub state: Option<PathBuf>,
    /// The clock of the ceremonies and the software device.
    pub clock: FakeClock,
}

impl SoftEnv {
    /// An environment with empty redirected streams and no state directory.
    #[must_use]
    pub fn new() -> Self {
        Self {
            stdin: Vec::new(),
            stdin_terminal: false,
            stdout_terminal: false,
            stdout: Vec::new(),
            stderr: Vec::new(),
            last_stdin_limit: 0,
            failure: None,
            state: None,
            clock: FakeClock::start(),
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
        if self.failure == Some(Failure::Authenticator) {
            return Err(CliError::AuthenticatorUnavailable);
        }
        let device = MemoryHid::new(
            SoftAuthenticator::new("owner-soft", b"2468", true),
            self.clock.clone(),
        );
        Ok(CtapAuthenticator::new(
            device,
            NoPin,
            Drbg::new("owner-client"),
        ))
    }

    fn clock(&self) -> Self::Clock {
        self.clock.clone()
    }

    fn random(&mut self) -> Self::Random {
        FakeRandom::seeded(11)
    }
}

/// A state directory and a store directory of one subject.
pub struct Installed {
    /// The subject whose root Timeline the store holds.
    pub subject: EntityId,
    state: tempfile::TempDir,
    database: tempfile::TempDir,
}

fn private_directory() -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
}

fn create_store(path: &std::path::Path, owners: &[EntityId]) -> TestResult {
    let mut store = SqliteStore::open(path.to_str().ok_or("path")?)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    store.save_key_registry(&KeyRegistryStateV1::new())?;
    let profile = GatewayModeProfileRefV1::try_new("owner-commands-test", [3; 32])?;
    store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile))?;
    for owner in owners {
        store.create_timeline_with_meta(TimelineMeta::root_owned("subject", *owner))?;
    }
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
        Self::build(true)
    }

    /// The same store without the namespace installation the Gateway performs.
    ///
    /// # Errors
    /// Returns the failure of creating the directories or the store.
    pub fn uninstalled() -> TestResult<Self> {
        Self::build(false)
    }

    fn build(installed: bool) -> TestResult<Self> {
        let subject = EntityId::new();
        let fixture = Self {
            subject,
            state: private_directory()?,
            database: private_directory()?,
        };
        create_store(&fixture.store_path(), &[subject])?;
        if installed {
            install_owner_store_namespace_v1(fixture.database.path(), MAIN)?;
        }
        let leaf = fixture.state.path().join("pigloros");
        DirBuilder::new().mode(0o700).create(&leaf)?;
        let ledger = leaf.join("subject-nonce-ledger.v1");
        fs::write(&ledger, SubjectNonceLedgerV1::new(Vec::new())?.as_bytes())?;
        fs::set_permissions(ledger, Permissions::from_mode(0o600))?;
        Ok(fixture)
    }

    /// The path of the store's main file.
    #[must_use]
    pub fn store_path(&self) -> PathBuf {
        self.database.path().join(MAIN)
    }

    /// An environment whose state directory is this fixture's.
    #[must_use]
    pub fn env(&self) -> SoftEnv {
        SoftEnv {
            state: Some(self.state.path().to_path_buf()),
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
