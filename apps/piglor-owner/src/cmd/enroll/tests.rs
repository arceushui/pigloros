use std::fs;
use std::os::unix::fs::PermissionsExt;

use pos_core::{
    deletion_receipt, EntityId, EventStore, Hash, KeyDestructionRequestV1, KeyIdentityV1,
    KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1,
};
use pos_crypto::subject_key::subject_owner_id;
use pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1;
use pos_store::sqlite::SqliteStore;

use super::*;
use crate::command::Command;
use crate::test_support::{
    open_attached, registry_snapshot, staging_records, Failure, Installed, SoftEnv, TestResult,
};

fn artifacts(fixture: &Installed) -> TestResult<Vec<String>> {
    let mut names = match fs::read_dir(fixture.state_leaf().join("subject-keys.v1")) {
        Ok(entries) => entries
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>, _>>()?,
        Err(_) => Vec::new(),
    };
    names.sort();
    Ok(names)
}

fn ledger_epochs(fixture: &Installed) -> TestResult<Vec<u64>> {
    let bytes = fs::read(fixture.state_leaf().join("subject-nonce-ledger.v1"))?;
    let ledger = SubjectNonceLedgerV1::from_bytes(&bytes)?;
    Ok(ledger.rows().map(|row| row.epoch).collect())
}

fn enroll(fixture: &Installed, env: &mut SoftEnv) -> Result<(), CliError> {
    run(env, &fixture.request(Command::Enroll, None))
}

#[test]
fn enrollment_stores_the_wrap_and_binding_and_leaves_the_streams_empty() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    assert_eq!(enroll(&fixture, &mut env), Ok(()));
    let owner = subject_owner_id(fixture.subject)?;
    let hex = owner.as_str().replace("subject:", "");
    assert_eq!(
        artifacts(&fixture)?,
        vec![
            format!("binding.{hex}.1.scb1"),
            format!("wrap.{hex}.1.skw1")
        ]
    );
    assert_eq!(ledger_epochs(&fixture)?, vec![1]);
    assert!(env.stdout.is_empty());
    assert!(env.stderr.is_empty());
    Ok(())
}

#[test]
fn the_first_enrollment_creates_the_key_registry_a_store_lacks() -> TestResult {
    let fixture = Installed::without_registry()?;
    assert_eq!(enroll(&fixture, &mut fixture.env()), Ok(()));
    assert_eq!(artifacts(&fixture)?.len(), 2);
    assert_eq!(ledger_epochs(&fixture)?, vec![1]);
    Ok(())
}

fn rotate(fixture: &Installed) -> Result<(), CliError> {
    let mut env = SoftEnv {
        terminal: Some(format!("{}\n", fixture.subject.inner()).into_bytes()),
        ..fixture.env()
    };
    crate::cmd::rotate::run(&mut env, &fixture.request(Command::Rotate, None))
}

#[test]
fn an_enrolled_subject_is_refused_before_any_effect() -> TestResult {
    let fixture = Installed::enrolled()?;
    let artifacts_before = artifacts(&fixture)?;
    let key = signing_key(&fixture)?;
    let requests = fixture.device.requests().len();
    let mut env = fixture.env();
    assert_eq!(enroll(&fixture, &mut env), Err(CliError::AlreadyEnrolled));
    assert!(env.stdout.is_empty());
    assert_eq!(artifacts(&fixture)?, artifacts_before);
    assert_eq!(ledger_epochs(&fixture)?, vec![1]);
    assert_eq!(signing_key(&fixture)?, key);
    assert_eq!(fixture.device.requests().len(), requests);
    Ok(())
}

#[test]
fn a_rotated_subject_is_still_refused_and_signs_under_the_first_anchor() -> TestResult {
    let fixture = Installed::enrolled()?;
    assert_eq!(rotate(&fixture), Ok(()));
    assert_eq!(
        enroll(&fixture, &mut fixture.env()),
        Err(CliError::AlreadyEnrolled)
    );
    assert_eq!(artifacts(&fixture)?.len(), 4);
    let request = fixture.request(Command::Enroll, None);
    let anchored = Session::with(&mut fixture.env(), &request, |_, session| {
        crate::subject::signer(session, fixture.subject)
            .map(|signer| (signer.epoch, signer.keys.timeline_signing_anchor().0.epoch))
    });
    assert_eq!(anchored, Ok((2, 1)));
    Ok(())
}

#[test]
fn a_corrupt_ledger_refuses_a_second_enrollment_at_startup() -> TestResult {
    let fixture = Installed::enrolled()?;
    fs::write(
        fixture.state_leaf().join("subject-nonce-ledger.v1"),
        b"not a ledger",
    )?;
    let requests = fixture.device.requests().len();
    assert_eq!(
        enroll(&fixture, &mut fixture.env()),
        Err(CliError::InterfaceUnavailable)
    );
    assert_eq!(artifacts(&fixture)?.len(), 2);
    assert_eq!(fixture.device.requests().len(), requests);
    Ok(())
}

#[test]
fn a_lost_signing_key_file_refuses_the_enrollment_of_another_subject() -> TestResult {
    let (fixture, subject) = Installed::with_second_subject()?;
    fixture.enroll()?;
    fs::remove_file(fixture.state_leaf().join("owner-signing-key.v1"))?;
    let requests = fixture.device.requests().len();
    let second = fixture.request_for(subject, Command::Enroll);
    assert_eq!(
        run(&mut fixture.env(), &second),
        Err(CliError::SigningIdentityRefused)
    );
    assert_eq!(artifacts(&fixture)?.len(), 2);
    assert_eq!(fixture.device.requests().len(), requests);
    Ok(())
}

#[test]
fn an_uninstalled_store_is_refused() -> TestResult {
    let fixture = Installed::uninstalled()?;
    let mut env = fixture.env();
    assert_eq!(enroll(&fixture, &mut env), Err(CliError::StoreUnavailable));
    assert!(artifacts(&fixture)?.is_empty());
    assert!(env.stdout.is_empty());
    Ok(())
}

#[test]
fn a_subject_without_a_root_timeline_is_refused() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    let mut request = fixture.request(Command::Enroll, None);
    request.subject = EntityId::new();
    assert_eq!(run(&mut env, &request), Err(CliError::SubjectUnavailable));
    assert!(artifacts(&fixture)?.is_empty());
    assert_eq!(enroll(&fixture, &mut env), Ok(()));
    Ok(())
}

#[test]
fn a_subject_with_several_root_timelines_is_refused() -> TestResult {
    let fixture = Installed::with_roots(2)?;
    let mut env = fixture.env();
    assert_eq!(
        enroll(&fixture, &mut env),
        Err(CliError::SubjectUnavailable)
    );
    assert!(artifacts(&fixture)?.is_empty());
    Ok(())
}

#[test]
fn an_unreadable_nonce_ledger_refuses_startup() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    fs::write(
        fixture.state_leaf().join("subject-nonce-ledger.v1"),
        b"not a ledger",
    )?;
    assert_eq!(
        enroll(&fixture, &mut env),
        Err(CliError::InterfaceUnavailable)
    );
    assert!(artifacts(&fixture)?.is_empty());
    Ok(())
}

#[test]
fn enrollment_registers_the_signing_key_so_that_a_read_finds_no_value() -> TestResult {
    let fixture = Installed::new()?;
    assert_eq!(enroll(&fixture, &mut fixture.env()), Ok(()));
    let mut env = fixture.env();
    assert_eq!(
        crate::cmd::read_field::run(
            &mut env,
            &fixture.request(
                Command::ReadField,
                Some(pos_store::subject_data_consumer::PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG)
            )
        ),
        Err(CliError::ReadRefused)
    );
    assert!(fixture.state_leaf().join("owner-signing-key.v1").is_file());
    Ok(())
}

#[test]
fn an_unusable_signing_key_file_enrolls_nothing() -> TestResult {
    let fixture = Installed::new()?;
    let path = fixture.state_leaf().join("owner-signing-key.v1");
    fs::write(&path, b"short")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let requests = fixture.device.requests().len();
    assert_eq!(
        enroll(&fixture, &mut fixture.env()),
        Err(CliError::InterfaceUnavailable)
    );
    assert!(artifacts(&fixture)?.is_empty());
    assert_eq!(fixture.device.requests().len(), requests);
    Ok(())
}

#[test]
fn a_missing_authenticator_enrolls_nothing_and_releases_the_root() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    env.failure = Some(Failure::Authenticator);
    assert_eq!(
        enroll(&fixture, &mut env),
        Err(CliError::AuthenticatorUnavailable)
    );
    assert!(artifacts(&fixture)?.is_empty());
    assert!(env.stdout.is_empty());
    env.failure = None;
    assert_eq!(enroll(&fixture, &mut env), Ok(()));
    Ok(())
}

fn signing_anchor_epoch(fixture: &Installed, request: &Request) -> Result<u64, CliError> {
    Session::with(&mut fixture.env(), request, |_, session| {
        crate::subject::signer(session, request.subject)
            .map(|signer| signer.keys.timeline_signing_anchor().0.epoch)
    })
}

fn signing_key(fixture: &Installed) -> TestResult<Vec<u8>> {
    Ok(fs::read(fixture.state_leaf().join("owner-signing-key.v1"))?)
}

#[test]
fn a_second_subject_reuses_the_signing_identity_at_epoch_one() -> TestResult {
    let (fixture, subject) = Installed::with_second_subject()?;
    fixture.enroll()?;
    let key = signing_key(&fixture)?;
    let second = fixture.request_for(subject, Command::Enroll);
    assert_eq!(run(&mut fixture.env(), &second), Ok(()));
    assert_eq!(
        run(&mut fixture.env(), &second),
        Err(CliError::AlreadyEnrolled)
    );
    assert_eq!(signing_anchor_epoch(&fixture, &second), Ok(1));
    let first = fixture.request(Command::Enroll, None);
    assert_eq!(signing_anchor_epoch(&fixture, &first), Ok(1));
    assert_eq!(signing_key(&fixture).ok(), Some(key));
    Ok(())
}

const ROLE: KeyRoleV1 = KeyRoleV1::SubjectDataEncryption;

type Snapshot = (Vec<String>, Option<Vec<u8>>, usize);

fn snapshot(fixture: &Installed) -> TestResult<Snapshot> {
    let key = fs::read(fixture.state_leaf().join("owner-signing-key.v1")).ok();
    Ok((artifacts(fixture)?, key, fixture.device.requests().len()))
}

fn request_of(fixture: &Installed, epoch: u8) -> TestResult<KeyDestructionRequestV1> {
    let owner = OwnerIdV1::new(subject_owner_id(fixture.subject)?)?;
    Ok(KeyDestructionRequestV1::new(
        KeyIdentityV1::new(owner, ROLE, u64::from(epoch)),
        Hash::from_bytes([epoch; 32]),
        Hash::from_bytes([9; 32]),
    ))
}

fn register_all(
    registry: &mut KeyRegistryStateV1,
    fixture: &Installed,
    epochs: &[u8],
) -> TestResult {
    for epoch in epochs {
        let q = request_of(fixture, *epoch)?;
        let r = KeyRegistrationV1::new(q.identity, q.expected_material_digest, None);
        registry.register_key(r)?;
    }
    Ok(())
}

fn edit(
    store: &mut SqliteStore,
    change: impl FnOnce(&mut KeyRegistryStateV1) -> TestResult,
) -> TestResult {
    let mut registry = store.load_key_registry()?.ok_or("registry")?;
    change(&mut registry)?;
    store.save_key_registry(&registry)?;
    Ok(())
}

fn seeded_store(epochs: &[u8]) -> TestResult<(Installed, SqliteStore)> {
    let fixture = Installed::uninstalled()?;
    let mut store = open_attached(&fixture.store_path())?;
    edit(&mut store, |r| register_all(r, &fixture, epochs))?;
    Ok((fixture, store))
}

fn corrupt_registry(fixture: &Installed) -> TestResult {
    rusqlite::Connection::open(fixture.store_path())?
        .execute_batch("UPDATE key_registry SET state_cbor = X'00'")?;
    Ok(())
}

#[test]
fn an_unreadable_registry_refuses_at_startup_with_no_effect() -> TestResult {
    let fixture = Installed::new()?;
    corrupt_registry(&fixture)?;
    let before = snapshot(&fixture)?;
    assert_eq!(
        enroll(&fixture, &mut fixture.env()),
        Err(CliError::InterfaceUnavailable)
    );
    assert!(before.0.is_empty());
    assert_eq!(snapshot(&fixture)?, before);
    Ok(())
}

#[test]
fn a_subject_whose_only_key_is_pending_destruction_must_retry_later() -> TestResult {
    let (fixture, mut store) = seeded_store(&[1])?;
    store.begin_key_registry_destruction(request_of(&fixture, 1)?)?;
    drop(store);
    fixture.install()?;
    let before = snapshot(&fixture)?;
    assert_eq!(
        enroll(&fixture, &mut fixture.env()),
        Err(CliError::DestructionRetryLater)
    );
    assert!(before.0.is_empty());
    assert_eq!(snapshot(&fixture)?, before);
    Ok(())
}

#[test]
fn a_subject_with_only_a_retained_key_is_already_enrolled() -> TestResult {
    let (fixture, mut store) = seeded_store(&[1, 2])?;
    let request = request_of(&fixture, 2)?;
    store.begin_key_registry_destruction(request)?;
    store.complete_key_registry_destruction(request, deletion_receipt(&request))?;
    drop(store);
    fixture.install()?;
    let before = snapshot(&fixture)?;
    assert_eq!(
        enroll(&fixture, &mut fixture.env()),
        Err(CliError::AlreadyEnrolled)
    );
    assert!(before.0.is_empty());
    assert_eq!(snapshot(&fixture)?, before);
    Ok(())
}

#[test]
fn an_enrollment_that_loses_to_a_concurrent_one_is_refused_and_removes_its_attempt() -> TestResult {
    let fixture = Installed::new()?;
    let owner = OwnerIdV1::new(subject_owner_id(fixture.subject)?)?;
    let first = KeyIdentityV1::new(owner, KeyRoleV1::SubjectDataEncryption, 1);
    let (mut env, applied) = fixture.env().racing(fixture.store_path(), move |store| {
        edit(store, |registry| {
            registry.register_key(KeyRegistrationV1::new(
                first,
                Hash::from_bytes([1; 32]),
                None,
            ))?;
            Ok(())
        })
    });
    assert_eq!(enroll(&fixture, &mut env), Err(CliError::RegistryRefused));
    assert!(applied.get());
    assert!(artifacts(&fixture)?.is_empty());
    assert_eq!(staging_records(&fixture), Ok(0));
    let registry = registry_snapshot(&fixture)?;
    assert_eq!(
        registry.highest_epoch(&owner, KeyRoleV1::SubjectDataEncryption),
        Some(1)
    );
    assert!(env.stdout.is_empty());
    Ok(())
}
