use std::fs;
use std::path::PathBuf;

use pos_core::{EventStore, Seq, SeqRange};
use pos_owner_adapter::enrollment::OwnerEnrollmentAdapter;
use pos_owner_bridge::fake::clock::{FakeClock, FakeRandom};
use pos_owner_ctap::{CtapAuthenticator, Drbg, MemoryHid, SoftAuthenticator};
use pos_store::sqlite::SqliteStore;

use super::*;
use crate::command::Command;
use crate::test_support::{Failure, Installed, NoPin, SoftEnv, SoftPort, TestResult};

const GRANT: &str = concat!(
    "[[consent.grants]]\n",
    "purpose = \"operation\"\n",
    "modalities = 0\n",
    "min_geo_resolution = 0\n",
    "fork_permitted = false\n",
    "export_permitted = true\n",
    "retention_days = 0\n",
    "expiry_secs = 0\n",
);

/// An environment whose software authenticator keeps its credentials from one
/// ceremony to the next.
struct Persistent {
    env: SoftEnv,
    hid: MemoryHid,
}

impl Persistent {
    fn new(fixture: &Installed) -> Self {
        let env = fixture.env();
        let hid = device(&env.clock);
        Self { env, hid }
    }
}

fn device(clock: &FakeClock) -> MemoryHid {
    MemoryHid::new(
        SoftAuthenticator::new("owner-soft", b"2468", true),
        clock.clone(),
    )
}

impl Env for Persistent {
    type Port = SoftPort;
    type Clock = FakeClock;
    type Random = FakeRandom;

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

    fn state_directory(&self) -> Result<PathBuf, CliError> {
        self.env.state_directory()
    }

    fn authenticator(&mut self) -> Result<SoftPort, CliError> {
        if self.env.failure == Some(Failure::Authenticator) {
            Err(CliError::AuthenticatorUnavailable)
        } else {
            Ok(CtapAuthenticator::new(
                self.hid.clone(),
                NoPin,
                Drbg::new("owner-client"),
            ))
        }
    }

    fn clock(&self) -> FakeClock {
        self.env.clock()
    }

    fn random(&mut self) -> FakeRandom {
        self.env.random()
    }
}

fn request(fixture: &Installed) -> Request {
    fixture.request(Command::GrantConsent, None)
}

/// An installed store whose subject is enrolled and has a signing identity.
fn enrolled() -> TestResult<(Installed, Persistent)> {
    let fixture = Installed::new()?;
    let mut env = Persistent::new(&fixture);
    Session::with(&mut env, &request(&fixture), |env, session| {
        let request = request(&fixture);
        let mut ceremony = bridge(env)?;
        let seams = session.root().seams();
        let mut adapter = OwnerEnrollmentAdapter::open(
            seams.lock,
            request.subject_id(),
            None,
            QualifiedOwnerStores::new(seams.store),
            env.random(),
        )
        .map_err(|_| CliError::RegistryRefused)?;
        let context = adapter.context().clone();
        ceremony
            .enroll(&context, &mut adapter)
            .map_err(|_| CliError::CeremonyFailed)?;
        drop(adapter);
        session
            .root()
            .load_or_create_signing_identity(OWNER_SIGNING_EPOCH)
            .map(|_| ())
            .map_err(CliError::from)
    })?;
    Ok((fixture, env))
}

fn header(subject: &str, grantee: &str) -> String {
    format!("[consent]\nsubject = \"{subject}\"\ngrantee = \"{grantee}\"\n\n")
}

fn grantee() -> String {
    EntityId::new().to_string()
}

fn document(fixture: &Installed, grants: usize) -> String {
    format!(
        "{}{}",
        header(&fixture.subject.to_string(), &grantee()),
        GRANT.repeat(grants)
    )
}

fn run_document(env: &mut Persistent, fixture: &Installed, text: &str) -> Result<(), CliError> {
    env.env.stdin = text.as_bytes().to_vec();
    run(env, &request(fixture))
}

/// How many Events the subject's root Timeline holds.
fn stored(fixture: &Installed, env: &mut Persistent) -> TestResult<usize> {
    let timeline = Session::with(env, &request(fixture), |_, session| {
        resolve(session, fixture.subject).map(|context| context.timeline)
    })?;
    let store = SqliteStore::open(fixture.store_path().to_str().ok_or("path")?)?;
    let range = SeqRange {
        from: Seq::ZERO,
        to: None,
    };
    let events = store.read(timeline, range)?;
    Ok(events.len())
}

/// The root was closed: a new session composes.
fn assert_closed(fixture: &Installed) {
    let mut env = fixture.env();
    assert_eq!(
        Session::with(&mut env, &request(fixture), |_, _| Ok(())),
        Ok(())
    );
}

fn assert_refused(env: &mut Persistent, fixture: &Installed, text: &str, expected: CliError) {
    assert_eq!(run_document(env, fixture, text), Err(expected));
    assert!(env.env.stdout.is_empty());
    assert_closed(fixture);
}

#[test]
fn every_grant_is_appended_in_order() -> TestResult {
    let (fixture, mut env) = enrolled()?;
    assert_eq!(
        run_document(&mut env, &fixture, &document(&fixture, 3)),
        Ok(())
    );
    assert!(env.env.stdout.is_empty());
    assert!(env.env.stderr.is_empty());
    assert_eq!(stored(&fixture, &mut env)?, 3);
    Ok(())
}

#[test]
fn running_the_same_document_again_appends_nothing() -> TestResult {
    let (fixture, mut env) = enrolled()?;
    let text = document(&fixture, 2);
    assert_eq!(run_document(&mut env, &fixture, &text), Ok(()));
    assert_eq!(run_document(&mut env, &fixture, &text), Ok(()));
    assert_eq!(stored(&fixture, &mut env)?, 2);
    Ok(())
}

#[test]
fn a_changed_document_is_a_new_request() -> TestResult {
    let (fixture, mut env) = enrolled()?;
    let text = document(&fixture, 1);
    assert_eq!(run_document(&mut env, &fixture, &text), Ok(()));
    let changed = text.replace("operation", "action");
    assert_eq!(run_document(&mut env, &fixture, &changed), Ok(()));
    assert_eq!(stored(&fixture, &mut env)?, 2);
    Ok(())
}

#[test]
fn a_terminal_standard_input_is_refused_before_anything_is_composed() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = SoftEnv::new();
    env.stdin = document(&fixture, 1).into_bytes();
    env.stdin_terminal = true;
    assert_eq!(
        run(&mut env, &request(&fixture)),
        Err(CliError::StdinIsTerminal)
    );
    assert!(env.stdout.is_empty());
    Ok(())
}

#[test]
fn an_oversize_document_is_refused_before_anything_is_composed() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = SoftEnv::new();
    env.stdin = vec![b'#'; MAX_DOCUMENT_BYTES + 1];
    assert_eq!(
        run(&mut env, &request(&fixture)),
        Err(CliError::InputTooLarge)
    );
    assert!(env.stdout.is_empty());
    Ok(())
}

fn invalid_documents(subject: &str) -> Vec<String> {
    let other = grantee();
    let head = header(subject, &other);
    let one = format!("{head}{GRANT}");
    vec![
        "not toml [".to_owned(),
        String::new(),
        format!("other = 1\n{one}"),
        format!("extra = 1\n{one}"),
        format!("{head}extra = 1\n{GRANT}"),
        format!("{one}extra = 1\n"),
        one.replace("expiry_secs = 0\n", ""),
        one.replace("modalities = 0", "modalities = \"0\""),
        format!("{head}grants = []\n"),
        format!("{head}{}", GRANT.repeat(MAX_GRANTS + 1)),
        one.replace("modalities = 0", "modalities = 256"),
        one.replace("retention_days = 0", "retention_days = 65536"),
        one.replace("expiry_secs = 0", "expiry_secs = -1"),
        one.replace("modalities = 0", "modalities = 16"),
        one.replace("min_geo_resolution = 0", "min_geo_resolution = 2"),
        one.replace("\"operation\"", &format!("\"{}\"", "p".repeat(129))),
        format!("{}{GRANT}", header(&grantee(), &other)),
        format!("{}{GRANT}", header(subject, "not-a-ulid")),
        format!("{}{GRANT}", header(subject, "00000000000000000000000000")),
    ]
}

#[test]
fn every_malformed_document_is_refused_before_anything_is_composed() -> TestResult {
    let fixture = Installed::new()?;
    for text in invalid_documents(&fixture.subject.to_string()) {
        let mut env = SoftEnv::new();
        env.stdin = text.into_bytes();
        assert_eq!(
            run(&mut env, &request(&fixture)),
            Err(CliError::InvalidDocument)
        );
        assert!(env.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn a_document_that_is_not_utf8_is_refused() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = SoftEnv::new();
    env.stdin = vec![0xff, 0xfe];
    assert_eq!(
        run(&mut env, &request(&fixture)),
        Err(CliError::InvalidDocument)
    );
    Ok(())
}

#[test]
fn the_maximum_number_of_grants_is_accepted_by_the_parser() -> TestResult {
    let fixture = Installed::new()?;
    let grants = parse(document(&fixture, MAX_GRANTS).as_bytes(), fixture.subject)?;
    assert_eq!(grants.len(), MAX_GRANTS);
    Ok(())
}

#[test]
fn a_subject_without_a_root_timeline_is_unavailable() -> TestResult {
    let fixture = Installed::new()?;
    let stranger = EntityId::new();
    let mut env = fixture.env();
    env.stdin = format!("{}{GRANT}", header(&stranger.to_string(), &grantee())).into_bytes();
    let mut asked = request(&fixture);
    asked.subject = stranger;
    assert_eq!(run(&mut env, &asked), Err(CliError::SubjectUnavailable));
    assert!(env.stdout.is_empty());
    assert_closed(&fixture);
    Ok(())
}

#[test]
fn a_subject_without_a_key_is_refused() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = Persistent::new(&fixture);
    let text = document(&fixture, 1);
    assert_refused(&mut env, &fixture, &text, CliError::RegistryRefused);
    Ok(())
}

#[test]
fn an_unavailable_authenticator_is_refused() -> TestResult {
    let (fixture, mut env) = enrolled()?;
    env.env.failure = Some(Failure::Authenticator);
    let text = document(&fixture, 1);
    assert_refused(
        &mut env,
        &fixture,
        &text,
        CliError::AuthenticatorUnavailable,
    );
    assert_eq!(stored(&fixture, &mut env)?, 0);
    Ok(())
}

#[test]
fn an_authenticator_without_the_credential_fails_the_ceremony() -> TestResult {
    let (fixture, mut env) = enrolled()?;
    env.hid = MemoryHid::new(
        SoftAuthenticator::new("another", b"2468", true),
        env.env.clock.clone(),
    );
    let text = document(&fixture, 1);
    assert_refused(&mut env, &fixture, &text, CliError::CeremonyFailed);
    assert_eq!(stored(&fixture, &mut env)?, 0);
    Ok(())
}

#[test]
fn a_missing_binding_refuses_the_unlock() -> TestResult {
    let (fixture, mut env) = enrolled()?;
    let leaf = env.env.state.clone().ok_or("state")?.join("pigloros");
    for entry in fs::read_dir(leaf)? {
        let path = entry?.path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("binding."))
        {
            fs::remove_file(path)?;
        }
    }
    let text = document(&fixture, 1);
    assert_refused(&mut env, &fixture, &text, CliError::RegistryRefused);
    assert_eq!(stored(&fixture, &mut env)?, 0);
    Ok(())
}

#[test]
fn a_refused_write_is_reported_and_writes_nothing() -> TestResult {
    let (fixture, mut env) = enrolled()?;
    let ledger = env
        .env
        .state
        .clone()
        .ok_or("state")?
        .join("pigloros")
        .join("subject-nonce-ledger.v1");
    fs::write(ledger, b"garbage")?;
    let text = document(&fixture, 2);
    assert_refused(&mut env, &fixture, &text, CliError::WriteRefused);
    assert_eq!(stored(&fixture, &mut env)?, 0);
    Ok(())
}
