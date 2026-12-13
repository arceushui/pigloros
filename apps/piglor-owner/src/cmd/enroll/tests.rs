use std::fs;
use std::os::unix::fs::PermissionsExt;

use pos_core::EntityId;
use pos_crypto::subject_key::subject_owner_id;
use pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1;

use super::*;
use crate::command::Command;
use crate::test_support::{software_device, Failure, Installed, SoftEnv, TestResult};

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

#[test]
fn the_same_device_enrolls_the_subject_again_at_the_next_epoch() -> TestResult {
    let fixture = Installed::new()?;
    assert_eq!(enroll(&fixture, &mut fixture.env()), Ok(()));
    assert_eq!(artifacts(&fixture)?.len(), 2);
    assert_eq!(enroll(&fixture, &mut fixture.env()), Ok(()));
    assert_eq!(artifacts(&fixture)?.len(), 4);
    let request = fixture.request(Command::Enroll, None);
    let anchored = Session::with(&mut fixture.env(), &request, |_, session| {
        crate::subject::signer(session, fixture.subject)
            .map(|signer| (signer.epoch, signer.keys.timeline_signing_anchor().0.epoch))
    });
    assert_eq!(anchored, Ok((2, 1)));
    Ok(())
}

const WEIGHTS: [u8; 10] = [0xa1, 0x61, b'a', 0x82, 0xf9, 0x38, 0x00, 0xf9, 0x3c, 0x00];

#[test]
fn a_second_epoch_keeps_write_and_read_working_under_the_first_signing_anchor() -> TestResult {
    let fixture = Installed::new()?;
    assert_eq!(enroll(&fixture, &mut fixture.env()), Ok(()));
    assert_eq!(enroll(&fixture, &mut fixture.env()), Ok(()));
    let tag = pos_store::subject_data_consumer::PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG;
    let write = fixture.request(Command::WriteField, Some(tag));
    let read = fixture.request(Command::ReadField, Some(tag));
    let mut writing = fixture.env();
    writing.stdin = WEIGHTS.to_vec();
    assert_eq!(crate::cmd::write_field::run(&mut writing, &write), Ok(()));
    let mut reading = fixture.env();
    assert_eq!(crate::cmd::read_field::run(&mut reading, &read), Ok(()));
    assert_eq!(reading.stdout, WEIGHTS);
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
fn a_lost_signing_key_file_refuses_a_further_enrollment() -> TestResult {
    let fixture = Installed::enrolled()?;
    fs::remove_file(fixture.state_leaf().join("owner-signing-key.v1"))?;
    let requests = fixture.device.requests().len();
    assert_eq!(
        enroll(&fixture, &mut fixture.env()),
        Err(CliError::SigningIdentityRefused)
    );
    assert_eq!(artifacts(&fixture)?.len(), 2);
    assert_eq!(fixture.device.requests().len(), requests);
    Ok(())
}

#[test]
fn a_device_without_the_credential_cannot_enroll_a_subject_again() -> TestResult {
    let fixture = Installed::new()?;
    assert_eq!(enroll(&fixture, &mut fixture.env()), Ok(()));
    let enrolled = artifacts(&fixture)?;
    let mut again = fixture.env();
    again.device = software_device(&fixture.clock);
    assert_eq!(enroll(&fixture, &mut again), Err(CliError::CeremonyFailed));
    assert_eq!(artifacts(&fixture)?, enrolled);
    assert_eq!(ledger_epochs(&fixture)?, vec![1]);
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

fn enroll_without_signing(env: &mut SoftEnv, request: &Request) -> Result<(), CliError> {
    Session::with(env, request, |env, session| {
        let mut seams = session.root().seams();
        enroll_subject(&mut seams, request.subject_id(), env.random(), || {
            host::bridge(env)
        })
    })
}

#[test]
fn a_second_subject_reuses_the_signing_identity_at_epoch_one() -> TestResult {
    let (fixture, subject) = Installed::with_second_subject()?;
    fixture.enroll()?;
    let key = signing_key(&fixture)?;
    let second = fixture.request_for(subject, Command::Enroll);
    assert_eq!(run(&mut fixture.env(), &second), Ok(()));
    assert_eq!(run(&mut fixture.env(), &second), Ok(()));
    assert_eq!(signing_anchor_epoch(&fixture, &second), Ok(1));
    let first = fixture.request(Command::Enroll, None);
    assert_eq!(signing_anchor_epoch(&fixture, &first), Ok(1));
    assert_eq!(signing_key(&fixture).ok(), Some(key));
    Ok(())
}

#[test]
fn signing_is_anchored_at_epoch_one_after_the_first_data_epoch() -> TestResult {
    let fixture = Installed::new()?;
    let request = fixture.request(Command::Enroll, None);
    assert_eq!(enroll_without_signing(&mut fixture.env(), &request), Ok(()));
    assert_eq!(enroll(&fixture, &mut fixture.env()), Ok(()));
    assert_eq!(ledger_epochs(&fixture)?, vec![1, 2]);
    assert_eq!(signing_anchor_epoch(&fixture, &request), Ok(1));
    let key = signing_key(&fixture)?;
    assert_eq!(enroll(&fixture, &mut fixture.env()), Ok(()));
    assert_eq!(signing_key(&fixture).ok(), Some(key));
    Ok(())
}
