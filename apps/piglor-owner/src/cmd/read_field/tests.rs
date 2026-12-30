use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use pos_core::{
    CanonicalBytes, Event, EventDraft, EventStore, Hash, KeyIdentityV1, KeyRegistryStateV1,
    KeyRoleV1, Kind, OwnerIdV1, PersonEventHeaderV1, SeqRange, Timeline, TimelineEventEnvelopeV1,
    TimelineEventVerificationV1,
};
use pos_crypto::key_roles::{
    sign_timeline_event_for_registered_role, verify_committed_timeline_event_v1, SigningKeyMaterial,
};
use pos_crypto::subject_data::{SubjectDataV1, SUBJECT_DATA_EVENT_TYPE};
use pos_crypto::subject_key::subject_owner_id;
use pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1;
use pos_store::person_seal::{PersonKeyAtV1, PersonSealerV1};
use pos_store::person_seal_test_support::TestPersonKeyServiceV1;
use pos_store::sqlite::owner_key_destruction_support::record_key_destruction;
use pos_store::sqlite::SqliteStore;

use super::*;
use crate::command::Command;
use crate::test_support::{
    open_attached, software_device, Failure, Installed, SoftEnv, TestResult,
};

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

fn rotate(fixture: &Installed) -> Result<(), CliError> {
    let mut env = SoftEnv {
        terminal: Some(format!("{}\n", fixture.subject.inner()).into_bytes()),
        ..fixture.env()
    };
    crate::cmd::rotate::run(&mut env, &fixture.request(Command::Rotate, None))
}

fn record_destruction(fixture: &Installed, epoch: u64, finish: bool) -> TestResult {
    let identity = KeyIdentityV1::new(
        OwnerIdV1::new(subject_owner_id(fixture.subject)?)?,
        KeyRoleV1::SubjectDataEncryption,
        epoch,
    );
    Session::with(&mut fixture.env(), &request(fixture), |_, session| {
        session
            .root()
            .seams()
            .store
            .guarded(|binding| record_key_destruction(binding, identity, finish))
            .ok()
            .and_then(Result::ok)
            .ok_or(CliError::RegistryRefused)
    })?;
    Ok(())
}

fn owned_timeline(store: &SqliteStore, subject: EntityId) -> TestResult<TimelineId> {
    store
        .list_timelines()?
        .iter()
        .find(|timeline| timeline.meta.owner == Some(subject))
        .map(Timeline::id)
        .ok_or_else(|| "timeline".into())
}

fn append_garbage(fixture: &Installed) -> TestResult {
    let mut store = open_attached(&fixture.store_path())?;
    let timeline = owned_timeline(&store, fixture.subject)?;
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

fn key_artifacts(fixture: &Installed) -> TestResult<Vec<PathBuf>> {
    let directory = fixture.state_leaf().join("subject-keys.v1");
    fs::read_dir(directory)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<_, _>>()
        .map_err(Into::into)
}

/// What a completed destruction leaves: no key files and no nonce ledger rows.
fn erase_key_material(fixture: &Installed, files: &[PathBuf]) -> TestResult {
    files.iter().try_for_each(fs::remove_file)?;
    fs::write(
        fixture.state_leaf().join("subject-nonce-ledger.v1"),
        SubjectNonceLedgerV1::new(Vec::new())?.as_bytes(),
    )?;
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
    let before = requests(&fixture);
    let mut env = fixture.env();
    let asked = request(&fixture);
    assert_refused(&mut env, &fixture, &asked, CliError::ReadRefused);
    assert_eq!(requests(&fixture), before);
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

const OTHER_WEIGHTS: [u8; 10] = [0xa1, 0x61, b'b', 0x82, 0xf9, 0x38, 0x00, 0xf9, 0x3c, 0x00];

fn touches(fixture: &Installed) -> TestResult<usize> {
    let before = requests(fixture);
    let mut env = fixture.env();
    run(&mut env, &request(fixture))?;
    assert_eq!(env.stdout, WEIGHTS);
    Ok(requests(fixture) - before)
}

#[test]
fn a_value_written_before_a_rotation_reads_after_it_with_the_same_touches() -> TestResult {
    let fixture = seeded()?;
    let before_rotation = touches(&fixture)?;
    rotate(&fixture)?;
    assert_eq!(touches(&fixture)?, before_rotation);
    Ok(())
}

#[test]
fn a_value_written_after_a_rotation_reads_under_the_new_epoch() -> TestResult {
    let fixture = seeded()?;
    rotate(&fixture)?;
    let mut env = SoftEnv {
        stdin: OTHER_WEIGHTS.to_vec(),
        ..fixture.env()
    };
    crate::cmd::write_field::run(&mut env, &fixture.request(Command::WriteField, Some(TAG)))?;
    let mut env = fixture.env();
    assert_eq!(run(&mut env, &request(&fixture)), Ok(()));
    assert_eq!(env.stdout, OTHER_WEIGHTS);
    Ok(())
}

/// A subject whose value was written under epoch 1, rotated to epoch 2, with
/// the key files of epoch 1 listed.
fn rotated() -> TestResult<(Installed, Vec<PathBuf>)> {
    let fixture = seeded()?;
    let first_epoch = key_artifacts(&fixture)?;
    rotate(&fixture)?;
    Ok((fixture, first_epoch))
}

fn assert_refused_before_any_ceremony(fixture: &Installed) {
    let before = requests(fixture);
    let mut env = fixture.env();
    let asked = request(fixture);
    assert_refused(&mut env, fixture, &asked, CliError::ReadRefused);
    assert_eq!(requests(fixture), before);
}

#[test]
fn a_value_under_an_epoch_pending_destruction_is_refused_before_any_ceremony() -> TestResult {
    let (fixture, _) = rotated()?;
    record_destruction(&fixture, 1, false)?;
    assert_refused_before_any_ceremony(&fixture);
    Ok(())
}

#[test]
fn a_value_under_a_destroyed_epoch_is_refused_before_any_ceremony() -> TestResult {
    let (fixture, first_epoch) = rotated()?;
    record_destruction(&fixture, 1, true)?;
    erase_key_material(&fixture, &first_epoch)?;
    assert_refused_before_any_ceremony(&fixture);
    Ok(())
}

#[test]
fn a_destruction_of_an_unregistered_epoch_is_refused() -> TestResult {
    let fixture = seeded()?;
    assert!(record_destruction(&fixture, 9, false).is_err());
    Ok(())
}

/// `payload` with only the epoch of its clear header changed.
fn with_header_epoch(payload: &[u8], from: u8, to: u8) -> TestResult<Vec<u8>> {
    (0..payload.len())
        .filter(|index| payload[*index] == from)
        .map(|index| {
            let mut candidate = payload.to_vec();
            candidate[index] = to;
            candidate
        })
        .find(|candidate| {
            SubjectDataV1::from_bytes(candidate)
                .is_ok_and(|data| data.ciphertext().epoch() == u64::from(to))
        })
        .ok_or_else(|| "no header epoch".into())
}

fn owner_signing(fixture: &Installed) -> Result<SigningKeyMaterial, CliError> {
    Session::with(&mut fixture.env(), &request(fixture), |_, session| {
        subject::signer(session, fixture.subject).map(|signer| signer.signing)
    })
}

/// An ordinary handle on a copy of the store, which the installed namespace
/// does not protect, with the directory that holds it.
fn copied_store(fixture: &Installed) -> TestResult<(SqliteStore, tempfile::TempDir)> {
    let directory = tempfile::tempdir()?;
    let source = fixture.store_path();
    let name = source.file_name().ok_or("name")?.to_string_lossy();
    [name.to_string(), format!("{name}-wal")]
        .iter()
        .map(|file| (source.with_file_name(file), directory.path().join(file)))
        .filter(|(from, _)| from.exists())
        .try_for_each(|(from, to)| fs::copy(from, to).map(drop))?;
    open_attached(&directory.path().join(name.as_ref())).map(|store| (store, directory))
}

fn value_event(store: &SqliteStore, subject: EntityId) -> TestResult<Event> {
    let timeline = owned_timeline(store, subject)?;
    store
        .read(timeline, SeqRange::all())?
        .into_iter()
        .find(|event| event.event_type == Kind::new(SUBJECT_DATA_EVENT_TYPE))
        .ok_or_else(|| "no value".into())
}

/// The one stored value, its Timeline and the registry that verifies it.
fn stored_value(fixture: &Installed) -> TestResult<(TimelineId, Event, KeyRegistryStateV1)> {
    let (store, _copy) = copied_store(fixture)?;
    let timeline = owned_timeline(&store, fixture.subject)?;
    let event = value_event(&store, fixture.subject)?;
    let registry = store.load_key_registry()?.ok_or("registry")?;
    Ok((timeline, event, registry))
}

/// Put `payload` in the Event, sign it as `signing` and check it verifies.
fn sign_again(
    event: &mut Event,
    registry: &mut KeyRegistryStateV1,
    signing: &SigningKeyMaterial,
    payload: Vec<u8>,
) -> TestResult {
    event.payload_hash = Hash::from_bytes(*blake3::hash(&payload).as_bytes());
    event.payload = CanonicalBytes::from_vec(payload);
    let envelope = TimelineEventEnvelopeV1::from_committed_event(event)?;
    let signature =
        sign_timeline_event_for_registered_role(registry, signing, &envelope, &event.payload)?;
    event.signature = Some(signature);
    let anchor = (envelope.identity(), signing.public_verification_key());
    assert_eq!(
        verify_committed_timeline_event_v1(event, Some(registry), Some(anchor)),
        TimelineEventVerificationV1::Verified
    );
    Ok(())
}

/// Write `event` over the stored value, sealed under the subject's person key as
/// the store seals it.
fn overwrite_value(fixture: &Installed, timeline: TimelineId, event: &Event) -> TestResult {
    let signature = event.signature.ok_or("signature")?;
    let connection = rusqlite::Connection::open(fixture.store_path())?;
    let epoch: i64 = connection.query_row(
        "SELECT key_epoch FROM events WHERE event_type = ?1",
        [SUBJECT_DATA_EVENT_TYPE],
        |row| row.get(0),
    )?;
    let at = PersonKeyAtV1 {
        person: fixture.subject,
        epoch: u64::try_from(epoch)?,
    };
    let key = PersonSealerV1::new(Some(Arc::new(TestPersonKeyServiceV1)))
        .sqlite_row_key(&connection, Some(at))?;
    let header = PersonEventHeaderV1 {
        timeline,
        seq: event.seq,
        event: event.id,
        entity: event.entity,
        event_type: &event.event_type,
        schema_version: event.schema_version,
    };
    let payload = key.seal_event(&header, event.payload.as_slice())?;
    let sealed = key.seal_event_hash(timeline, event.seq, event.payload_hash)?;
    connection.execute(
        "UPDATE events SET payload = ?1, payload_hash = ?2, sealed = ?3, signature = ?4
         WHERE event_type = ?5",
        rusqlite::params![
            payload,
            blake3::hash(&payload).as_bytes().as_slice(),
            sealed,
            signature.as_bytes().as_slice(),
            SUBJECT_DATA_EVENT_TYPE
        ],
    )?;
    Ok(())
}

/// Set the header epoch of the one stored value and sign its Event again, so
/// that the Event still verifies.
fn resign_with_header_epoch(fixture: &Installed, from: u8, to: u8) -> TestResult {
    let signing = owner_signing(fixture)?;
    let (timeline, mut event, mut registry) = stored_value(fixture)?;
    let payload = with_header_epoch(event.payload.as_slice(), from, to)?;
    sign_again(&mut event, &mut registry, &signing, payload)?;
    overwrite_value(fixture, timeline, &event)
}

#[test]
fn a_header_epoch_that_is_not_the_values_key_is_refused_by_the_read() -> TestResult {
    let (fixture, _) = rotated()?;
    resign_with_header_epoch(&fixture, 1, 1)?;
    touches(&fixture)?;
    resign_with_header_epoch(&fixture, 1, 2)?;
    let before = requests(&fixture);
    let mut env = fixture.env();
    let asked = request(&fixture);
    assert_refused(&mut env, &fixture, &asked, CliError::ReadRefused);
    assert!(requests(&fixture) > before);
    Ok(())
}
