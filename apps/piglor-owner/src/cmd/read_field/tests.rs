use std::sync::Arc;

use pos_core::{
    CanonicalBytes, ErasureContainmentGateV1, EventDraft, EventStore, GatewayModeBindingPortV1,
    GatewayModeProfileRefV1, Kind, Timeline,
};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::subject_data::SUBJECT_DATA_EVENT_TYPE;
use pos_owner_adapter::enrollment::OwnerEnrollmentAdapter;
use pos_owner_adapter::root::OwnerRootSeamsV1;
use pos_owner_bridge::fake::clock::{FakeClock, FakeRandom};
use pos_owner_ctap::{CtapAuthenticator, Drbg, MemoryHid, SoftAuthenticator};
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::sqlite::SqliteStore;
use pos_store::subject_data_consumer::owner_write::{
    append_owner_subject_field, OwnerSubjectFieldAppendV1,
};

use super::*;
use crate::command::Command;
use crate::test_support::{Failure, Installed, NoPin, SoftEnv, SoftPort, TestResult, MAIN};

const TAG: &str = PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG;
const WEIGHTS: [u8; 10] = [0xa1, 0x61, b'a', 0x82, 0xf9, 0x38, 0x00, 0xf9, 0x3c, 0x00];

struct Shared {
    env: SoftEnv,
    hid: MemoryHid,
}

impl Shared {
    fn new(fixture: &Installed) -> Self {
        let env = fixture.env();
        let device = SoftAuthenticator::new("owner-soft", b"2468", true);
        let hid = MemoryHid::new(device, env.clock.clone());
        Self { env, hid }
    }

    fn requests(&self) -> usize {
        self.hid.requests().len()
    }
}

impl Env for Shared {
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

    fn state_directory(&self) -> Result<std::path::PathBuf, CliError> {
        self.env.state_directory()
    }

    fn authenticator(&mut self) -> Result<Self::Port, CliError> {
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

    fn clock(&self) -> Self::Clock {
        self.env.clock()
    }

    fn random(&mut self) -> Self::Random {
        self.env.random()
    }
}

fn enroll(device: &mut Shared, seams: &mut OwnerRootSeamsV1<'_>, request: &Request) -> TestResult {
    let random = device.random();
    let mut adapter = OwnerEnrollmentAdapter::open(
        seams.lock,
        request.subject_id(),
        None,
        QualifiedOwnerStores::new(&mut *seams.store),
        random,
    )?;
    let context = adapter.context().clone();
    bridge(device)?.enroll(&context, &mut adapter)?;
    Ok(())
}

fn write(
    device: &mut Shared,
    seams: &mut OwnerRootSeamsV1<'_>,
    request: &Request,
    signing: &SigningKeyMaterial,
    plaintext: &[u8],
) -> TestResult {
    let mut keys = unlocked_keyring(device, seams.lock, &mut *seams.store, request)?;
    let timeline_id = subject_timeline(&mut *seams.store, request.subject)?;
    let append = OwnerSubjectFieldAppendV1 {
        timeline_id,
        epoch: 1,
        field_tag: TAG,
        plaintext,
        retry_identity: &[7; 32],
        expected_predecessor: None,
        signing,
    };
    let outcome = append_owner_subject_field(
        &mut *seams.store,
        &mut keys,
        &mut seams.nonces,
        seams.mac_key,
        &append,
    )?;
    drop(outcome);
    Ok(())
}

fn seed_in(
    device: &mut Shared,
    session: &mut Session,
    request: &Request,
    plaintext: Option<&[u8]>,
) -> TestResult {
    let signing = session.root().load_or_create_signing_identity(1)?;
    let mut seams = session.root().seams();
    enroll(device, &mut seams, request)?;
    plaintext.map_or(Ok(()), |plaintext| {
        write(device, &mut seams, request, &signing, plaintext)
    })
}

fn finish_seed(fixture: Installed, plaintext: Option<&[u8]>) -> TestResult<(Installed, Shared)> {
    let mut device = Shared::new(&fixture);
    let request = request(&fixture);
    let mut outcome: TestResult = Ok(());
    Session::with(&mut device, &request, |device, session| {
        outcome = seed_in(device, session, &request, plaintext);
        Ok(())
    })?;
    outcome?;
    Ok((fixture, device))
}

fn seeded(plaintext: Option<&[u8]>) -> TestResult<(Installed, Shared)> {
    finish_seed(Installed::new()?, plaintext)
}

fn append_garbage(fixture: &Installed) -> TestResult {
    let path = fixture.store_path();
    let mut store = SqliteStore::open(path.to_str().ok_or("path")?)?;
    let profile = GatewayModeProfileRefV1::try_new("owner-commands-test", [3; 32])?;
    store.attach_mode_binding(&profile)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let timeline = store
        .list_timelines()?
        .first()
        .map(Timeline::id)
        .ok_or("timeline")?;
    let payload = CanonicalBytes::from_vec(b"not an SDP1 payload".to_vec());
    let draft = EventDraft::new(fixture.subject, Kind::new(SUBJECT_DATA_EVENT_TYPE), payload);
    store.append(timeline, &[draft])?;
    Ok(())
}

fn tampered() -> TestResult<(Installed, Shared)> {
    let fixture = Installed::uninstalled()?;
    append_garbage(&fixture)?;
    let path = fixture.store_path();
    let directory = path.parent().ok_or("directory")?;
    install_owner_store_namespace_v1(directory, MAIN)?;
    finish_seed(fixture, None)
}

fn request(fixture: &Installed) -> Request {
    fixture.request(Command::ReadField, Some(TAG))
}

fn remove_key_artifacts(device: &Shared) -> TestResult {
    let state = device.env.state.as_deref().ok_or("state")?;
    let directory = state.join("pigloros").join("subject-keys.v1");
    for entry in std::fs::read_dir(directory)? {
        std::fs::remove_file(entry?.path())?;
    }
    Ok(())
}

fn assert_refused(device: &mut Shared, request: &Request, expected: CliError) {
    assert_eq!(run(device, request), Err(expected));
    assert!(device.env.stdout.is_empty());
    assert_eq!(Session::with(device, request, |_, _| Ok(())), Ok(()));
}

#[test]
fn the_stored_value_is_written_to_standard_output_and_the_root_closes() -> TestResult {
    let (fixture, mut device) = seeded(Some(&WEIGHTS))?;
    let request = request(&fixture);
    let before = device.requests();
    assert_eq!(run(&mut device, &request), Ok(()));
    assert_eq!(device.env.stdout, WEIGHTS);
    assert!(device.env.stderr.is_empty());
    assert!(device.requests() > before);
    assert_eq!(Session::with(&mut device, &request, |_, _| Ok(())), Ok(()));
    Ok(())
}

#[test]
fn a_field_without_a_value_is_refused_with_empty_output() -> TestResult {
    let (fixture, mut device) = seeded(None)?;
    assert_refused(&mut device, &request(&fixture), CliError::ReadRefused);
    Ok(())
}

#[test]
fn a_tampered_latest_record_is_refused_with_empty_output() -> TestResult {
    let (fixture, mut device) = tampered()?;
    assert_refused(&mut device, &request(&fixture), CliError::ReadRefused);
    Ok(())
}

#[test]
fn a_terminal_standard_output_is_refused_before_anything_is_composed() -> TestResult {
    let (fixture, mut device) = seeded(Some(&WEIGHTS))?;
    let before = device.requests();
    device.env.stdout_terminal = true;
    assert_refused(&mut device, &request(&fixture), CliError::StdoutIsTerminal);
    assert_eq!(device.requests(), before);
    Ok(())
}

#[test]
fn an_unregistered_field_tag_is_refused_before_anything_is_composed() -> TestResult {
    let (fixture, mut device) = seeded(Some(&WEIGHTS))?;
    let before = device.requests();
    let other = fixture.request(Command::ReadField, Some("persona.other"));
    assert_refused(&mut device, &other, CliError::InvalidFieldTag);
    assert_eq!(device.requests(), before);
    Ok(())
}

#[test]
fn an_unknown_subject_is_refused_before_any_ceremony() -> TestResult {
    let (fixture, mut device) = seeded(Some(&WEIGHTS))?;
    let before = device.requests();
    let mut stranger = request(&fixture);
    stranger.subject = EntityId::new();
    assert_refused(&mut device, &stranger, CliError::SubjectUnavailable);
    assert_eq!(device.requests(), before);
    Ok(())
}

#[test]
fn a_subject_that_is_not_enrolled_is_refused_before_any_ceremony() -> TestResult {
    let fixture = Installed::new()?;
    let mut device = Shared::new(&fixture);
    assert_refused(&mut device, &request(&fixture), CliError::RegistryRefused);
    assert_eq!(device.requests(), 0);
    Ok(())
}

#[test]
fn an_uninstalled_store_is_refused() -> TestResult {
    let fixture = Installed::uninstalled()?;
    let mut device = Shared::new(&fixture);
    assert_eq!(
        run(&mut device, &request(&fixture)),
        Err(CliError::StoreUnavailable)
    );
    assert!(device.env.stdout.is_empty());
    Ok(())
}

#[test]
fn a_device_without_the_credential_fails_the_ceremony() -> TestResult {
    let (fixture, _) = seeded(Some(&WEIGHTS))?;
    let mut stranger = Shared::new(&fixture);
    assert_refused(&mut stranger, &request(&fixture), CliError::CeremonyFailed);
    Ok(())
}

#[test]
fn missing_key_artifacts_are_refused_by_the_registry_before_any_ceremony() -> TestResult {
    let (fixture, mut device) = seeded(Some(&WEIGHTS))?;
    remove_key_artifacts(&device)?;
    let before = device.requests();
    assert_refused(&mut device, &request(&fixture), CliError::RegistryRefused);
    assert_eq!(device.requests(), before);
    Ok(())
}

#[test]
fn an_unavailable_authenticator_is_refused() -> TestResult {
    let (fixture, mut device) = seeded(Some(&WEIGHTS))?;
    device.env.failure = Some(Failure::Authenticator);
    assert_refused(
        &mut device,
        &request(&fixture),
        CliError::AuthenticatorUnavailable,
    );
    Ok(())
}

#[test]
fn the_plaintext_copy_equals_the_delivered_bytes() {
    let copy = plaintext_of(CanonicalBytes::from_vec(WEIGHTS.to_vec()));
    assert_eq!(copy.as_slice(), WEIGHTS);
}
