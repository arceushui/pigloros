use std::fs;

use pos_core::{deletion_receipt, EventStore, Hash, KeyDestructionRequestV1, KeyIdentityV1};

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

fn edit_registry(
    fixture: &Installed,
    edit: impl FnOnce(&mut KeyRegistryStateV1, &OwnerIdV1) -> TestResult,
) -> TestResult {
    let mut store = open_attached(&fixture.store_path())?;
    let mut registry = store.load_key_registry()?.ok_or("registry")?;
    edit(&mut registry, &owner(fixture)?)?;
    store.save_key_registry(&registry)?;
    Ok(())
}

fn request_for_epoch(
    registry: &KeyRegistryStateV1,
    owner: &OwnerIdV1,
    epoch: u64,
) -> TestResult<KeyDestructionRequestV1> {
    let identity = KeyIdentityV1::new(*owner, KeyRoleV1::SubjectDataEncryption, epoch);
    let digest = registry
        .key_record(identity)
        .and_then(|record| record.private_material_digest)
        .ok_or("record")?;
    Ok(KeyDestructionRequestV1::new(
        identity,
        digest,
        Hash::from_bytes([9; 32]),
    ))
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
    let first = KeyIdentityV1::new(owner(&fixture)?, KeyRoleV1::SubjectDataEncryption, 1);
    edit_registry(&fixture, |registry, owner| {
        let active = registry
            .active_key(owner, KeyRoleV1::SubjectDataEncryption)
            .ok_or("active")?;
        assert_eq!(active.identity.epoch, 2);
        assert!(registry
            .key_record(first)
            .is_some_and(|record| record.private_material_digest.is_some()));
        Ok(())
    })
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
fn a_subject_whose_only_key_is_pending_destruction_must_retry_later() -> TestResult {
    let fixture = Installed::enrolled()?;
    edit_registry(&fixture, |registry, owner| {
        let request = request_for_epoch(registry, owner, 1)?;
        registry.begin_key_destruction(request)?;
        Ok(())
    })?;
    let before = requests(&fixture);
    assert_eq!(rotate(&fixture), Err(CliError::DestructionRetryLater));
    assert_eq!(requests(&fixture), before);
    assert_eq!(artifacts(&fixture)?.len(), 2);
    Ok(())
}

#[test]
fn a_subject_with_only_a_retained_key_counts_as_not_enrolled() -> TestResult {
    let fixture = Installed::enrolled()?;
    assert_eq!(rotate(&fixture), Ok(()));
    edit_registry(&fixture, |registry, owner| {
        let request = request_for_epoch(registry, owner, 2)?;
        registry.begin_key_destruction(request)?;
        registry.complete_key_destruction(request, deletion_receipt(&request))?;
        Ok(())
    })?;
    assert_eq!(rotate(&fixture), Err(CliError::NotEnrolled));
    assert_eq!(artifacts(&fixture)?.len(), 4);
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
