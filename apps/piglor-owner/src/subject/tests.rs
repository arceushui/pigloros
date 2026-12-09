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
fn a_subject_without_a_data_key_has_no_reader_and_no_signer() -> TestResult {
    let fixture = Installed::new()?;
    let request = fixture.request(Command::Enroll, None);
    let mut env = fixture.env();
    let reading = Session::with(&mut env, &request, |_, session| {
        reader(session, fixture.subject).map(|(_, epoch)| epoch)
    });
    assert_eq!(reading, Err(CliError::RegistryRefused));
    let signing = Session::with(&mut env, &request, |_, session| {
        signer(session, fixture.subject).map(|signer| signer.epoch)
    });
    assert_eq!(signing, Err(CliError::RegistryRefused));
    Ok(())
}

#[test]
fn a_reader_needs_the_registered_signing_key_and_a_signer_registers_it() -> TestResult {
    let fixture = Installed::new()?;
    let request = fixture.request(Command::Enroll, None);
    crate::cmd::enroll::run(&mut fixture.env(), &request)?;
    let mut env = fixture.env();
    let unsigned = Session::with(&mut env, &request, |_, session| {
        reader(session, fixture.subject).map(|(_, epoch)| epoch)
    });
    assert_eq!(unsigned, Err(CliError::RegistryRefused));
    let signing = Session::with(&mut env, &request, |_, session| {
        signer(session, fixture.subject).map(|signer| signer.epoch)
    });
    assert_eq!(signing, Ok(1));
    let reading = Session::with(&mut env, &request, |_, session| {
        reader(session, fixture.subject).map(|(_, epoch)| epoch)
    });
    assert_eq!(reading, Ok(1));
    Ok(())
}
