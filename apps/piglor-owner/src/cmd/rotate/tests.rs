#![cfg(any(test, feature = "test-support"))]
#![cfg(test)]

use std::fs;

use pos_core::{
    deletion_receipt, EntityId, EventStore, Hash, KeyDestructionRequestV1, KeyIdentityV1,
    KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1,
};
use pos_crypto::subject_key::subject_owner_id;
use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;
use pos_owner_adapter::enrollment::{
    EnrollmentStore, OwnerEnrollmentAdapter, RegistrationError, SubjectKeyRegistration,
};
use pos_owner_adapter::stores::QualifiedOwnerStores;
use pos_owner_bridge::{BridgeError, OwnerError, OwnerErrorKind};
use pos_store::sqlite::owner_subject_append::read_owner_key_registry;
use pos_store::sqlite::SqliteStore;

use super::*;
use crate::command::Command;
use crate::test_support::{open_attached, Failure, Installed, SoftEnv, TestResult};

const WEIGHTS: [u8; 10] = [0xa1, 0x61, b'a', 0x82, 0xf9, 0x38, 0x00, 0xf9, 0x3c, 0x00];
const TAG: &str = pos_store::subject_data_consumer::PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG;

fn typed(fixture: &Installed) -> Vec<u8> {
    format!("{}\n", fixture.subject.inner()).into_bytes()
}

fn at_terminal(fixture: &Installed, line: Option<Vec<u8>>) -> SoftEnv {
    SoftEnv {
        terminal: line,
        ..fixture.env()
    }
}

fn rotate(fixture: &Installed) -> Result<(), CliError> {
    run(
        &mut at_terminal(fixture, Some(typed(fixture))),
        &fixture.request(Command::Rotate, None),
    )
}

fn artifacts(fixture: &Installed) -> TestResult<Vec<String>> {
    let mut names = fs::read_dir(fixture.state_leaf().join("subject-keys.v1"))?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    names.sort();
    Ok(names)
}

fn requests(fixture: &Installed) -> usize {
    fixture.device.requests().len()
}

fn active_epoch(fixture: &Installed) -> Result<u64, CliError> {
    let request = fixture.request(Command::Rotate, None);
    Session::with(&mut fixture.env(), &request, |_, session| {
        subject::signer(session, fixture.subject).map(|signer| signer.epoch)
    })
}

fn owner(fixture: &Installed) -> TestResult<OwnerIdV1> {
    Ok(OwnerIdV1::new(subject_owner_id(fixture.subject)?)?)
}

fn key(fixture: &Installed, epoch: u64) -> TestResult<KeyIdentityV1> {
    Ok(KeyIdentityV1::new(
        owner(fixture)?,
        KeyRoleV1::SubjectDataEncryption,
        epoch,
    ))
}

fn request_of(fixture: &Installed, epoch: u64) -> TestResult<KeyDestructionRequestV1> {
    let byte = u8::try_from(epoch)?;
    Ok(KeyDestructionRequestV1::new(
        key(fixture, epoch)?,
        Hash::from_bytes([byte; 32]),
        Hash::from_bytes([9; 32]),
    ))
}

fn register_epochs(store: &mut SqliteStore, fixture: &Installed, epochs: &[u64]) -> TestResult {
    let mut registry = store.load_key_registry()?.ok_or("registry")?;
    add_epochs(&mut registry, fixture, epochs)?;
    store.save_key_registry(&registry)?;
    Ok(())
}

fn add_epochs(
    registry: &mut KeyRegistryStateV1,
    fixture: &Installed,
    epochs: &[u64],
) -> TestResult {
    for epoch in epochs {
        registry.register_key(registration_of(fixture, *epoch)?)?;
    }
    Ok(())
}

fn seeded_store(epochs: &[u64]) -> TestResult<(Installed, SqliteStore)> {
    let fixture = Installed::uninstalled()?;
    let mut store = open_attached(&fixture.store_path())?;
    register_epochs(&mut store, &fixture, epochs)?;
    Ok((fixture, store))
}

fn registration_of(fixture: &Installed, epoch: u64) -> TestResult<KeyRegistrationV1> {
    let request = request_of(fixture, epoch)?;
    Ok(KeyRegistrationV1::new(
        request.identity,
        request.expected_material_digest,
        None,
    ))
}

/// A store whose registry holds data keys at `epochs` before the namespace is
/// installed, so that the subject is not enrolled through a ceremony.
fn registered(
    epochs: &[u64],
    then: impl FnOnce(&mut SqliteStore, &Installed) -> TestResult,
) -> TestResult<Installed> {
    let (fixture, mut store) = seeded_store(epochs)?;
    then(&mut store, &fixture)?;
    drop(store);
    fixture.install()?;
    Ok(fixture)
}

fn stored_registry(fixture: &Installed) -> Result<KeyRegistryStateV1, CliError> {
    let request = fixture.request(Command::Rotate, None);
    Session::with(&mut fixture.env(), &request, |_, session| {
        read_owner_key_registry(session.root().seams().store)
            .ok()
            .flatten()
            .ok_or(CliError::RegistryRefused)
    })
}

#[test]
fn rotation_registers_the_next_epoch_and_keeps_the_first() -> TestResult {
    let fixture = Installed::enrolled()?;
    let before = artifacts(&fixture)?;
    let first_wrap = fs::read(
        fixture
            .state_leaf()
            .join("subject-keys.v1")
            .join(&before[1]),
    )?;
    let mut env = at_terminal(&fixture, Some(typed(&fixture)));
    assert_eq!(
        run(&mut env, &fixture.request(Command::Rotate, None)),
        Ok(())
    );
    assert!(env.stdout.is_empty());
    assert!(env.stderr.is_empty());
    assert_eq!(artifacts(&fixture)?.len(), 4);
    assert_eq!(
        fs::read(
            fixture
                .state_leaf()
                .join("subject-keys.v1")
                .join(&before[1])
        )?,
        first_wrap
    );
    assert_eq!(active_epoch(&fixture), Ok(2));
    let registry = stored_registry(&fixture)?;
    let active = registry
        .active_key(&owner(&fixture)?, KeyRoleV1::SubjectDataEncryption)
        .ok_or("active")?;
    assert_eq!(active.identity.epoch, 2);
    assert!(registry
        .key_record(key(&fixture, 1)?)
        .is_some_and(|record| record.private_material_digest.is_some()));
    Ok(())
}

#[test]
fn the_prompt_goes_to_the_terminal_and_the_ceremony_runs_once() -> TestResult {
    let fixture = Installed::enrolled()?;
    let before = requests(&fixture);
    let mut env = at_terminal(&fixture, Some(typed(&fixture)));
    run(&mut env, &fixture.request(Command::Rotate, None))?;
    assert_eq!(
        env.terminal_output.lock().map(|output| output.clone()).ok(),
        Some(b"Type the subject ID to confirm: ".to_vec())
    );
    assert!(requests(&fixture) > before);
    Ok(())
}

#[test]
fn a_second_rotation_registers_the_third_epoch() -> TestResult {
    let fixture = Installed::enrolled()?;
    assert_eq!(rotate(&fixture), Ok(()));
    assert_eq!(rotate(&fixture), Ok(()));
    assert_eq!(artifacts(&fixture)?.len(), 6);
    assert_eq!(active_epoch(&fixture), Ok(3));
    Ok(())
}

#[test]
fn the_rotated_subject_writes_and_reads_under_the_new_epoch() -> TestResult {
    let fixture = Installed::enrolled()?;
    assert_eq!(rotate(&fixture), Ok(()));
    let mut writing = SoftEnv {
        stdin: WEIGHTS.to_vec(),
        ..fixture.env()
    };
    crate::cmd::write_field::run(
        &mut writing,
        &fixture.request(Command::WriteField, Some(TAG)),
    )?;
    let mut reading = fixture.env();
    crate::cmd::read_field::run(
        &mut reading,
        &fixture.request(Command::ReadField, Some(TAG)),
    )?;
    assert_eq!(reading.stdout, WEIGHTS);
    Ok(())
}

#[test]
fn a_wrong_confirmation_refuses_before_any_ceremony() -> TestResult {
    let fixture = Installed::enrolled()?;
    let before = requests(&fixture);
    let upper = typed(&fixture);
    let lower = String::from_utf8(upper.clone())?
        .to_lowercase()
        .into_bytes();
    let stranger = format!("{}\n", EntityId::new().inner()).into_bytes();
    let cases = [
        lower,
        stranger,
        upper[..upper.len() - 1].to_vec(),
        [&upper[..upper.len() - 1], b"\r\n"].concat(),
        Vec::new(),
    ];
    for line in cases {
        let mut env = at_terminal(&fixture, Some(line));
        assert_eq!(
            run(&mut env, &fixture.request(Command::Rotate, None)),
            Err(CliError::ConfirmationMismatch)
        );
        assert!(env.stdout.is_empty());
    }
    assert_eq!(requests(&fixture), before);
    assert_eq!(artifacts(&fixture)?.len(), 2);
    assert_eq!(active_epoch(&fixture), Ok(1));
    Ok(())
}

#[test]
fn no_terminal_refuses_with_no_effect() -> TestResult {
    let fixture = Installed::enrolled()?;
    let before = requests(&fixture);
    assert_eq!(
        run(
            &mut at_terminal(&fixture, None),
            &fixture.request(Command::Rotate, None)
        ),
        Err(CliError::InterfaceUnavailable)
    );
    assert_eq!(requests(&fixture), before);
    assert_eq!(artifacts(&fixture)?.len(), 2);
    Ok(())
}

#[test]
fn a_subject_that_was_never_enrolled_is_refused_before_the_prompt() -> TestResult {
    for fixture in [Installed::new()?, Installed::without_registry()?] {
        let mut env = at_terminal(&fixture, None);
        assert_eq!(
            run(&mut env, &fixture.request(Command::Rotate, None)),
            Err(CliError::NotEnrolled)
        );
        assert!(env
            .terminal_output
            .lock()
            .is_ok_and(|output| output.is_empty()));
        assert_eq!(requests(&fixture), 0);
    }
    Ok(())
}

#[test]
fn a_subject_whose_only_key_is_pending_under_this_owner_must_retry_later() -> TestResult {
    let fixture = Installed::uninstalled()?;
    fixture.pend_under_own_authorization(fixture.subject)?;
    fixture.install()?;
    assert_eq!(rotate(&fixture), Err(CliError::DestructionRetryLater));
    assert_eq!(requests(&fixture), 0);
    Ok(())
}

#[test]
fn a_subject_whose_only_key_is_pending_under_another_authorization_is_refused() -> TestResult {
    let fixture = Installed::uninstalled()?;
    fixture.pend_with_a_mismatched_wrap(fixture.subject)?;
    fixture.install()?;
    let before = artifacts(&fixture)?;
    let foreign = KeyDestructionRequestV1::new(
        key(&fixture, 1)?,
        Hash::from_bytes([7; 32]),
        Hash::from_bytes([9; 32]),
    );
    assert_eq!(rotate(&fixture), Err(CliError::DestructionConflict));
    assert_eq!(requests(&fixture), 0);
    assert_eq!(artifacts(&fixture)?, before);
    assert_eq!(
        stored_registry(&fixture)?
            .pending_destruction_requests()
            .collect::<Vec<_>>(),
        vec![foreign]
    );
    Ok(())
}

fn stranger_identity() -> TestResult<KeyIdentityV1> {
    let owner = OwnerIdV1::new(subject_owner_id(EntityId::new())?)?;
    Ok(KeyIdentityV1::new(
        owner,
        KeyRoleV1::SubjectDataEncryption,
        1,
    ))
}

fn register_identity(store: &mut SqliteStore, identity: KeyIdentityV1, digest: Hash) -> TestResult {
    let mut registry = store.load_key_registry()?.ok_or("registry")?;
    registry.register_key(KeyRegistrationV1::new(identity, digest, None))?;
    store.save_key_registry(&registry)?;
    Ok(())
}

fn begin_stranger_pending(store: &mut SqliteStore, _fixture: &Installed) -> TestResult {
    let identity = stranger_identity()?;
    let digest = Hash::from_bytes([7; 32]);
    register_identity(store, identity, digest)?;
    let request = KeyDestructionRequestV1::new(identity, digest, Hash::from_bytes([9; 32]));
    store.begin_key_registry_destruction(request)?;
    Ok(())
}

#[test]
fn another_subjects_pending_key_does_not_make_this_one_wait() -> TestResult {
    let fixture = registered(&[], begin_stranger_pending)?;
    assert_eq!(rotate(&fixture), Err(CliError::NotEnrolled));
    Ok(())
}

#[test]
fn a_subject_with_only_a_retained_key_counts_as_not_enrolled() -> TestResult {
    let fixture = registered(&[1, 2], |store, fixture| {
        let request = request_of(fixture, 2)?;
        store.begin_key_registry_destruction(request)?;
        store.complete_key_registry_destruction(request, deletion_receipt(&request))?;
        Ok(())
    })?;
    let registry = stored_registry(&fixture)?;
    assert!(registry
        .active_key(&owner(&fixture)?, KeyRoleV1::SubjectDataEncryption)
        .is_none());
    assert_eq!(rotate(&fixture), Err(CliError::NotEnrolled));
    assert_eq!(requests(&fixture), 0);
    Ok(())
}

#[test]
fn a_subject_without_exactly_one_root_is_unavailable() -> TestResult {
    let fixture = Installed::with_roots(2)?;
    assert_eq!(rotate(&fixture), Err(CliError::SubjectUnavailable));
    assert_eq!(requests(&fixture), 0);
    Ok(())
}

#[test]
fn a_failed_ceremony_registers_nothing() -> TestResult {
    let fixture = Installed::enrolled()?;
    let mut env = SoftEnv {
        failure: Some(Failure::Authenticator),
        ..at_terminal(&fixture, Some(typed(&fixture)))
    };
    assert_eq!(
        run(&mut env, &fixture.request(Command::Rotate, None)),
        Err(CliError::AuthenticatorUnavailable)
    );
    assert_eq!(artifacts(&fixture)?.len(), 2);
    assert_eq!(active_epoch(&fixture), Ok(1));
    Ok(())
}

const LOST: OwnerError = OwnerError::new(OwnerErrorKind::DurableWrite);

/// Registers for real, then reports the outcome as unknown.
struct LostAcknowledgement<'store>(QualifiedOwnerStores<'store>);

impl EnrollmentStore for LostAcknowledgement<'_> {
    fn registry_epoch_ceiling(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
    ) -> Result<u64, OwnerError> {
        self.0.registry_epoch_ceiling(owner_id, subject_id)
    }

    fn staged_epoch_ceiling(&mut self, owner_id: &str, epoch: u64) -> Result<u64, OwnerError> {
        self.0.staged_epoch_ceiling(owner_id, epoch)
    }

    fn commit_staging_record(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
        epoch: u64,
    ) -> Result<SubjectStoreFileIdV1, OwnerError> {
        self.0.commit_staging_record(owner_id, subject_id, epoch)
    }

    fn register(&mut self, registration: &SubjectKeyRegistration) -> Result<(), RegistrationError> {
        self.0.register(registration)?;
        Err(RegistrationError::Unconfirmed(LOST))
    }

    fn delete_staging_record(&mut self, owner_id: &str, epoch: u64) -> Result<(), OwnerError> {
        self.0.delete_staging_record(owner_id, epoch)
    }
}

/// One rotation from epoch 1 whose registration commits and is reported lost.
fn rotate_with_a_lost_acknowledgement(fixture: &Installed) -> Result<(), CliError> {
    let request = fixture.request(Command::Rotate, None);
    Session::with(&mut fixture.env(), &request, |env, session| {
        let seams = session.root().seams();
        let store = LostAcknowledgement(QualifiedOwnerStores::for_enrollment(
            seams.store,
            Enrollment::Rotation { active_epoch: 1 },
        ));
        let mut adapter = OwnerEnrollmentAdapter::open(
            seams.lock,
            request.subject_id(),
            None,
            store,
            env.random(),
        )?;
        let context = adapter.context().clone();
        let outcome = host::bridge(env)?.enroll(&context, &mut adapter);
        assert_eq!(outcome, Err(BridgeError::Owner(LOST)));
        Ok(())
    })
}

/// The registered data key epochs of the subject and the active one.
fn data_epochs(fixture: &Installed) -> TestResult<(Vec<u64>, u64)> {
    let registry = stored_registry(fixture)?;
    let owner = owner(fixture)?;
    let mut epochs: Vec<u64> = registry
        .key_records()
        .filter(|record| {
            record.identity.owner_id == owner
                && record.identity.role == KeyRoleV1::SubjectDataEncryption
                && record.private_material_digest.is_some()
        })
        .map(|record| record.identity.epoch)
        .collect();
    epochs.sort_unstable();
    let active = registry
        .active_key(&owner, KeyRoleV1::SubjectDataEncryption)
        .ok_or("active")?;
    Ok((epochs, active.identity.epoch))
}

#[test]
fn a_rerun_after_an_unknown_outcome_adds_one_more_retained_epoch() -> TestResult {
    let fixture = Installed::enrolled()?;
    rotate_with_a_lost_acknowledgement(&fixture)?;
    assert_eq!(data_epochs(&fixture)?, (vec![1, 2], 2));
    assert_eq!(rotate(&fixture), Ok(()));
    assert_eq!(data_epochs(&fixture)?, (vec![1, 2, 3], 3));
    Ok(())
}
