use std::fs;
use std::sync::Arc;

use pos_core::{
    CanonicalBytes, ErasureContainmentGateV1, EventDraft, EventStore, GatewayModeBindingPortV1,
    GatewayModeProfileRefV1, Kind, Timeline,
};
use pos_crypto::subject_data::SUBJECT_DATA_EVENT_TYPE;
use pos_store::sqlite::SqliteStore;

use super::*;
use crate::command::Command;
use crate::test_support::{software_device, Failure, Installed, SoftEnv, TestResult};

const TAG: &str = PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG;
const WEIGHTS: [u8; 10] = [0xa1, 0x61, b'a', 0x82, 0xf9, 0x38, 0x00, 0xf9, 0x3c, 0x00];

fn request(fixture: &Installed) -> Request {
    fixture.request(Command::ReadField, Some(TAG))
}

fn requests(fixture: &Installed) -> usize {
    fixture.device.requests().len()
}

/// An enrolled subject whose field holds `WEIGHTS`.
fn seeded() -> TestResult<Installed> {
    let fixture = Installed::enrolled()?;
    let mut env = SoftEnv {
        stdin: WEIGHTS.to_vec(),
        ..fixture.env()
    };
    crate::cmd::write_field::run(&mut env, &fixture.request(Command::WriteField, Some(TAG)))?;
    Ok(fixture)
}

fn append_garbage(fixture: &Installed) -> TestResult {
    let path = fixture.store_path();
    let mut store = SqliteStore::open(path.to_str().ok_or("path")?)?;
    let profile = GatewayModeProfileRefV1::try_new("owner-commands-test", [3; 32])?;
    store.attach_mode_binding(&profile)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let timeline = store
        .list_timelines()?
        .iter()
        .find(|timeline| timeline.meta.owner == Some(fixture.subject))
        .map(Timeline::id)
        .ok_or("timeline")?;
    let payload = CanonicalBytes::from_vec(b"not an SDP1 payload".to_vec());
    let draft = EventDraft::new(fixture.subject, Kind::new(SUBJECT_DATA_EVENT_TYPE), payload);
    store.append(timeline, &[draft])?;
    Ok(())
}

/// An enrolled subject whose latest record is not a value.
fn tampered() -> TestResult<Installed> {
    let fixture = Installed::uninstalled()?;
    append_garbage(&fixture)?;
    fixture.install()?;
    fixture.enroll()?;
    Ok(fixture)
}

fn remove_key_artifacts(fixture: &Installed) -> TestResult {
    for entry in fs::read_dir(fixture.state_leaf().join("subject-keys.v1"))? {
        fs::remove_file(entry?.path())?;
    }
    Ok(())
}

fn assert_closed(fixture: &Installed) {
    let mut env = fixture.env();
    assert_eq!(
        Session::with(&mut env, &request(fixture), |_, _| Ok(())),
        Ok(())
    );
}

fn assert_refused(env: &mut SoftEnv, fixture: &Installed, asked: &Request, expected: CliError) {
    assert_eq!(run(env, asked), Err(expected));
    assert!(env.stdout.is_empty());
    assert_closed(fixture);
}

#[test]
fn the_stored_value_is_written_to_standard_output_and_the_root_closes() -> TestResult {
    let fixture = seeded()?;
    let before = requests(&fixture);
    let mut env = fixture.env();
    assert_eq!(run(&mut env, &request(&fixture)), Ok(()));
    assert_eq!(env.stdout, WEIGHTS);
    assert!(env.stderr.is_empty());
    assert!(requests(&fixture) > before);
    assert_closed(&fixture);
    Ok(())
}

#[test]
fn a_field_without_a_value_is_refused_with_empty_output() -> TestResult {
    let fixture = Installed::enrolled()?;
    let mut env = fixture.env();
    let asked = request(&fixture);
    assert_refused(&mut env, &fixture, &asked, CliError::ReadRefused);
    Ok(())
}

#[test]
fn a_tampered_latest_record_is_refused_with_empty_output() -> TestResult {
    let fixture = tampered()?;
    let mut env = fixture.env();
    let asked = request(&fixture);
    assert_refused(&mut env, &fixture, &asked, CliError::ReadRefused);
    Ok(())
}

#[test]
fn a_terminal_standard_output_is_refused_before_anything_is_composed() -> TestResult {
    let fixture = seeded()?;
    let before = requests(&fixture);
    let mut env = fixture.env();
    env.stdout_terminal = true;
    let asked = request(&fixture);
    assert_refused(&mut env, &fixture, &asked, CliError::StdoutIsTerminal);
    assert_eq!(requests(&fixture), before);
    Ok(())
}

#[test]
fn an_unregistered_field_tag_is_refused_before_anything_is_composed() -> TestResult {
    let fixture = seeded()?;
    let before = requests(&fixture);
    let other = fixture.request(Command::ReadField, Some("persona.other"));
    let mut env = fixture.env();
    assert_refused(&mut env, &fixture, &other, CliError::InvalidFieldTag);
    assert_eq!(requests(&fixture), before);
    Ok(())
}

#[test]
fn an_unknown_subject_is_refused_before_any_ceremony() -> TestResult {
    let fixture = seeded()?;
    let before = requests(&fixture);
    let mut stranger = request(&fixture);
    stranger.subject = EntityId::new();
    let mut env = fixture.env();
    assert_refused(&mut env, &fixture, &stranger, CliError::SubjectUnavailable);
    assert_eq!(requests(&fixture), before);
    Ok(())
}

#[test]
fn a_subject_that_is_not_enrolled_is_refused_before_any_ceremony() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    let asked = request(&fixture);
    assert_refused(&mut env, &fixture, &asked, CliError::RegistryRefused);
    assert_eq!(requests(&fixture), 0);
    Ok(())
}

#[test]
fn an_uninstalled_store_is_refused() -> TestResult {
    let fixture = Installed::uninstalled()?;
    let mut env = fixture.env();
    assert_eq!(
        run(&mut env, &request(&fixture)),
        Err(CliError::StoreUnavailable)
    );
    assert!(env.stdout.is_empty());
    Ok(())
}

#[test]
fn a_device_without_the_credential_fails_the_ceremony() -> TestResult {
    let fixture = seeded()?;
    let mut stranger = fixture.env();
    stranger.device = software_device(&fixture.clock);
    let asked = request(&fixture);
    assert_refused(&mut stranger, &fixture, &asked, CliError::CeremonyFailed);
    Ok(())
}

#[test]
fn missing_key_artifacts_are_refused_by_the_registry_before_any_ceremony() -> TestResult {
    let fixture = seeded()?;
    remove_key_artifacts(&fixture)?;
    let before = requests(&fixture);
    let mut env = fixture.env();
    let asked = request(&fixture);
    assert_refused(&mut env, &fixture, &asked, CliError::RegistryRefused);
    assert_eq!(requests(&fixture), before);
    Ok(())
}

#[test]
fn an_unavailable_authenticator_is_refused() -> TestResult {
    let fixture = seeded()?;
    let mut env = fixture.env();
    env.failure = Some(Failure::Authenticator);
    let asked = request(&fixture);
    assert_refused(
        &mut env,
        &fixture,
        &asked,
        CliError::AuthenticatorUnavailable,
    );
    Ok(())
}

#[test]
fn the_plaintext_copy_equals_the_delivered_bytes() {
    let copy = plaintext_of(CanonicalBytes::from_vec(WEIGHTS.to_vec()));
    assert_eq!(copy.as_slice(), WEIGHTS);
}
