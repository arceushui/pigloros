use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use pos_core::{EntityId, EventId};
use pos_owner_adapter::enrollment::OwnerEnrollmentAdapter;
use pos_owner_bridge::fake::clock::{FakeClock, FakeRandom};
use pos_owner_ctap::{CtapAuthenticator, Drbg, MemoryHid, SoftAuthenticator};

use super::*;
use crate::command::Command;
use crate::test_support::{Failure, Installed, NoPin, SoftEnv, SoftPort, TestResult};

const TAG: &str = PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG;

/// An environment whose authenticator is one shared device, so a credential
/// enrolled by one command is known to the next.
struct DeviceEnv {
    inner: SoftEnv,
    device: MemoryHid,
}

impl Env for DeviceEnv {
    type Port = SoftPort;
    type Clock = FakeClock;
    type Random = FakeRandom;

    fn harden(&mut self) -> Result<(), CliError> {
        self.inner.harden()
    }

    fn stdin_is_terminal(&self) -> bool {
        self.inner.stdin_is_terminal()
    }

    fn stdout_is_terminal(&self) -> bool {
        self.inner.stdout_is_terminal()
    }

    fn read_stdin(&mut self, limit: usize) -> Result<zeroize::Zeroizing<Vec<u8>>, CliError> {
        self.inner.read_stdin(limit)
    }

    fn write_stdout(&mut self, bytes: &[u8]) -> Result<(), CliError> {
        self.inner.write_stdout(bytes)
    }

    fn write_stderr(&mut self, bytes: &[u8]) {
        self.inner.write_stderr(bytes);
    }

    fn state_directory(&self) -> Result<PathBuf, CliError> {
        self.inner.state_directory()
    }

    fn authenticator(&mut self) -> Result<SoftPort, CliError> {
        if self.inner.failure == Some(Failure::Authenticator) {
            Err(CliError::AuthenticatorUnavailable)
        } else {
            Ok(CtapAuthenticator::new(
                self.device.clone(),
                NoPin,
                Drbg::new("owner-client"),
            ))
        }
    }

    fn clock(&self) -> FakeClock {
        self.inner.clock()
    }

    fn random(&mut self) -> FakeRandom {
        self.inner.random()
    }
}

fn device(clock: &FakeClock) -> MemoryHid {
    MemoryHid::new(
        SoftAuthenticator::new("owner-soft", b"2468", true),
        clock.clone(),
    )
}

/// The accepted weight set `{name: [0.5, 1.0]}` for a short name.
fn weights(name: &str) -> Vec<u8> {
    let mut bytes = vec![0xa1, 0x60 + u8::try_from(name.len()).unwrap_or(u8::MAX)];
    bytes.extend_from_slice(name.as_bytes());
    bytes.extend_from_slice(&[0x82, 0xf9, 0x38, 0x00, 0xf9, 0x3c, 0x00]);
    bytes
}

struct World {
    fixture: Installed,
    device: MemoryHid,
    clock: FakeClock,
}

impl World {
    fn unenrolled() -> TestResult<Self> {
        let clock = FakeClock::start();
        Ok(Self {
            fixture: Installed::new()?,
            device: device(&clock),
            clock,
        })
    }

    fn enrolled() -> TestResult<Self> {
        let world = Self::unenrolled()?;
        world.enroll()?;
        Ok(world)
    }

    fn env(&self, stdin: &[u8]) -> DeviceEnv {
        DeviceEnv {
            inner: SoftEnv {
                stdin: stdin.to_vec(),
                clock: self.clock.clone(),
                ..self.fixture.env()
            },
            device: self.device.clone(),
        }
    }

    fn request(&self) -> Request {
        self.fixture.request(Command::WriteField, Some(TAG))
    }

    fn write(&self, plaintext: &[u8]) -> Result<(), CliError> {
        run(&mut self.env(plaintext), &self.request())
    }

    fn leaf(&self) -> PathBuf {
        self.fixture
            .env()
            .state
            .unwrap_or_default()
            .join("pigloros")
    }

    fn enroll(&self) -> TestResult {
        let mut env = self.env(&[]);
        let request = self.fixture.request(Command::Enroll, None);
        Session::with(&mut env, &request, |env, session| {
            let seams = session.root().seams();
            let mut adapter = OwnerEnrollmentAdapter::open(
                seams.lock,
                request.subject_id(),
                None,
                QualifiedOwnerStores::new(seams.store),
                env.random(),
            )
            .map_err(|_| CliError::CeremonyFailed)?;
            let context = adapter.context().clone();
            let mut owner_bridge = bridge(env)?;
            owner_bridge
                .enroll(&context, &mut adapter)
                .map_err(|_| CliError::CeremonyFailed)
        })?;
        Ok(())
    }

    fn latest(&self) -> TestResult<Option<EventId>> {
        let mut env = self.env(&[]);
        let request = self.request();
        let subject = request.subject;
        Ok(Session::with(&mut env, &request, |_, session| {
            session
                .root()
                .seams()
                .store
                .guarded(|binding| {
                    subject_root_timeline(binding, subject).and_then(|timeline| {
                        latest_subject_field_event_id(binding, timeline, subject, TAG)
                    })
                })
                .ok()
                .and_then(Result::ok)
                .ok_or(CliError::ReadRefused)
        })?)
    }
}

#[test]
fn a_first_value_is_written_with_nothing_on_standard_output() -> TestResult {
    let world = World::enrolled()?;
    assert_eq!(world.latest()?, None);
    let mut env = world.env(&weights("alpha"));
    assert_eq!(run(&mut env, &world.request()), Ok(()));
    assert!(env.inner.stdout.is_empty());
    assert_eq!(env.inner.last_stdin_limit, MAX_SUBJECT_DATA_BYTES + 1);
    assert!(world.latest()?.is_some());
    Ok(())
}

#[test]
fn a_second_value_replaces_the_first_through_its_predecessor() -> TestResult {
    let world = World::enrolled()?;
    assert_eq!(world.write(&weights("alpha")), Ok(()));
    let first = world.latest()?;
    assert_eq!(world.write(&weights("beta")), Ok(()));
    let second = world.latest()?;
    assert!(first.is_some() && second.is_some());
    assert_ne!(first, second);
    Ok(())
}

#[test]
fn a_retry_of_the_same_plaintext_commits_nothing_more() -> TestResult {
    let world = World::enrolled()?;
    assert_eq!(world.write(&weights("alpha")), Ok(()));
    let first = world.latest()?;
    assert_eq!(world.write(&weights("alpha")), Ok(()));
    assert_eq!(world.latest()?, first);
    assert_eq!(world.write(&weights("beta")), Ok(()));
    assert_ne!(world.latest()?, first);
    Ok(())
}

#[test]
fn the_retry_identity_binds_the_subject_the_tag_and_the_plaintext() {
    let subject = EntityId::new();
    let identity = retry_identity(subject, "tag", b"value");
    assert_eq!(identity, retry_identity(subject, "tag", b"value"));
    assert_ne!(identity, retry_identity(EntityId::new(), "tag", b"value"));
    assert_ne!(identity, retry_identity(subject, "tag2", b"value"));
    assert_ne!(identity, retry_identity(subject, "tag", b"value2"));
    assert_ne!(identity, retry_identity(subject, "ta", b"gvalue"));
    let mut hasher = blake3::Hasher::new();
    hasher.update(&subject.inner().to_bytes());
    hasher.update(&3_usize.to_le_bytes());
    hasher.update(b"tag");
    hasher.update(b"value");
    assert_eq!(identity, *hasher.finalize().as_bytes());
}

#[test]
fn input_that_is_not_a_document_is_refused_before_the_ceremony() -> TestResult {
    let world = World::enrolled()?;
    let requests = world.device.requests().len();
    for stdin in [Vec::new(), b"not a weight set".to_vec()] {
        assert_eq!(world.write(&stdin), Err(CliError::InvalidDocument));
    }
    let other = Request {
        tag: Some("other.field".to_owned()),
        ..world.request()
    };
    assert_eq!(
        run(&mut world.env(&weights("alpha")), &other),
        Err(CliError::InvalidDocument)
    );
    let untagged = Request {
        tag: None,
        ..world.request()
    };
    assert_eq!(
        run(&mut world.env(&weights("alpha")), &untagged),
        Err(CliError::InvalidDocument)
    );
    assert_eq!(world.device.requests().len(), requests);
    assert_eq!(world.latest()?, None);
    Ok(())
}

#[test]
fn oversize_input_and_a_terminal_are_refused() -> TestResult {
    let world = World::enrolled()?;
    let mut env = world.env(&vec![0; MAX_SUBJECT_DATA_BYTES + 1]);
    assert_eq!(
        run(&mut env, &world.request()),
        Err(CliError::InputTooLarge)
    );
    assert_eq!(env.inner.last_stdin_limit, MAX_SUBJECT_DATA_BYTES + 1);
    let mut terminal = world.env(&weights("alpha"));
    terminal.inner.stdin_terminal = true;
    assert_eq!(
        run(&mut terminal, &world.request()),
        Err(CliError::StdinIsTerminal)
    );
    assert_eq!(world.latest()?, None);
    Ok(())
}

#[test]
fn an_unknown_or_unenrolled_subject_is_unavailable() -> TestResult {
    let world = World::enrolled()?;
    let stranger = Request {
        subject: EntityId::new(),
        ..world.request()
    };
    assert_eq!(
        run(&mut world.env(&weights("alpha")), &stranger),
        Err(CliError::SubjectUnavailable)
    );
    let unenrolled = World::unenrolled()?;
    assert_eq!(
        unenrolled.write(&weights("alpha")),
        Err(CliError::SubjectUnavailable)
    );
    Ok(())
}

#[test]
fn a_ceremony_that_fails_leaves_the_root_closed_and_the_next_write_succeeds() -> TestResult {
    let world = World::enrolled()?;
    let mut stranger_device = world.env(&weights("alpha"));
    stranger_device.device = device(&world.clock);
    assert_eq!(
        run(&mut stranger_device, &world.request()),
        Err(CliError::CeremonyFailed)
    );
    let mut missing = world.env(&weights("alpha"));
    missing.inner.failure = Some(Failure::Authenticator);
    assert_eq!(
        run(&mut missing, &world.request()),
        Err(CliError::AuthenticatorUnavailable)
    );
    assert!(stranger_device.inner.stdout.is_empty());
    assert_eq!(world.latest()?, None);
    assert_eq!(world.write(&weights("alpha")), Ok(()));
    Ok(())
}

#[test]
fn a_subject_without_its_wrap_cannot_be_unlocked() -> TestResult {
    let world = World::enrolled()?;
    let keys = world.leaf().join("subject-keys.v1");
    for entry in fs::read_dir(&keys)? {
        let path = entry?.path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("wrap."))
        {
            fs::remove_file(path)?;
        }
    }
    assert_eq!(
        world.write(&weights("alpha")),
        Err(CliError::RegistryRefused)
    );
    assert_eq!(world.latest()?, None);
    Ok(())
}

#[test]
fn an_unusable_signing_key_file_refuses_before_the_ceremony() -> TestResult {
    let world = World::enrolled()?;
    let path = world.leaf().join("owner-signing-key.v1");
    fs::write(&path, b"short")?;
    fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    let requests = world.device.requests().len();
    assert_eq!(
        world.write(&weights("alpha")),
        Err(CliError::InterfaceUnavailable)
    );
    assert_eq!(world.device.requests().len(), requests);
    Ok(())
}

#[test]
fn a_refused_append_is_a_write_refusal_and_leaves_no_value() -> TestResult {
    let world = World::enrolled()?;
    fs::write(world.leaf().join("subject-nonce-ledger.v1"), b"garbage")?;
    assert_eq!(world.write(&weights("alpha")), Err(CliError::WriteRefused));
    assert_eq!(world.latest()?, None);
    Ok(())
}

#[test]
fn the_registry_runs_the_command() -> TestResult {
    let world = World::enrolled()?;
    assert_eq!(
        crate::cmd::run(&mut world.env(&weights("alpha")), &world.request()),
        Ok(())
    );
    assert!(world.latest()?.is_some());
    Ok(())
}
