use pos_core::EntityId;

use super::*;
use crate::command::Command;
use crate::test_support::{Installed, TestResult};

#[test]
fn the_root_timeline_is_the_one_of_the_subject() -> TestResult {
    let fixture = Installed::new()?;
    let request = fixture.request(Command::Enroll, None);
    let mut env = fixture.env();
    let found = Session::with(&mut env, &request, |_, session| {
        root_timeline(session, fixture.subject)
    });
    assert!(found.is_ok());
    let stranger = Session::with(&mut env, &request, |_, session| {
        root_timeline(session, EntityId::new())
    });
    assert_eq!(stranger.err(), Some(CliError::SubjectUnavailable));
    Ok(())
}

#[test]
fn a_store_without_a_registry_has_no_reader_and_no_signer() -> TestResult {
    let fixture = Installed::new()?;
    let request = fixture.request(Command::Enroll, None);
    let mut env = fixture.env();
    let reading = Session::with(&mut env, &request, |_, session| {
        reader(session, fixture.subject).map(drop)
    });
    assert_eq!(reading, Err(CliError::RegistryRefused));
    let signing = Session::with(&mut env, &request, |_, session| {
        signer(session, fixture.subject).map(|signer| signer.epoch)
    });
    assert_eq!(signing, Err(CliError::RegistryRefused));
    Ok(())
}

#[test]
fn enrollment_registers_the_signing_key_for_the_reader_and_the_signer() -> TestResult {
    let fixture = Installed::enrolled()?;
    let request = fixture.request(Command::Enroll, None);
    let mut env = fixture.env();
    let reading = Session::with(&mut env, &request, |_, session| {
        reader(session, fixture.subject).map(drop)
    });
    assert_eq!(reading, Ok(()));
    let signing = Session::with(&mut env, &request, |_, session| {
        signer(session, fixture.subject).map(|signer| signer.epoch)
    });
    assert_eq!(signing, Ok(1));
    Ok(())
}

fn standing(fixture: &Installed, subject: EntityId, epoch: u64) -> Result<(), CliError> {
    let request = fixture.request(Command::ReadField, None);
    Session::with(&mut fixture.env(), &request, |_, session| {
        let (_, registry) = reader(session, fixture.subject)?;
        require_decryptable(&registry, subject, epoch)
    })
}

#[test]
fn only_a_registered_epoch_of_a_real_subject_may_decrypt() -> TestResult {
    let fixture = Installed::enrolled()?;
    assert_eq!(standing(&fixture, fixture.subject, 1), Ok(()));
    assert_eq!(
        standing(&fixture, fixture.subject, 9),
        Err(CliError::RegistryRefused)
    );
    let nil = EntityId::from_ulid(ulid::Ulid::nil());
    assert_eq!(standing(&fixture, nil, 1), Err(CliError::RegistryRefused));
    Ok(())
}
