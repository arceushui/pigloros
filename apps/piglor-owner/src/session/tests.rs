use super::*;
use crate::command::Command;
use crate::subject;
use crate::test_support::mode_writer::change_mode_elsewhere;
use crate::test_support::{Installed, SoftEnv, TestResult};

#[test]
fn the_root_closes_after_a_successful_operation() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    let request = fixture.request(Command::Enroll, None);
    let value = Session::with(&mut env, &request, |_, session| {
        let _lock = session.root().lock();
        Ok(7)
    })?;
    assert_eq!(value, 7);
    let again = Session::with(&mut env, &request, |_, _| Ok(()));
    assert_eq!(again, Ok(()));
    Ok(())
}

#[test]
fn the_root_closes_after_a_failed_operation_and_its_error_wins() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    let request = fixture.request(Command::Enroll, None);
    let failed: Result<(), CliError> =
        Session::with(&mut env, &request, |_, _| Err(CliError::CeremonyFailed));
    assert_eq!(failed, Err(CliError::CeremonyFailed));
    assert_eq!(Session::with(&mut env, &request, |_, _| Ok(())), Ok(()));
    Ok(())
}

#[test]
fn the_operation_gets_the_env_back() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    let request = fixture.request(Command::Enroll, None);
    Session::with(&mut env, &request, |env, _| {
        env.write_stderr(b"x");
        Ok(())
    })?;
    assert_eq!(env.stderr, b"x");
    Ok(())
}

#[test]
fn an_uninstalled_store_is_refused_before_the_operation_runs() -> TestResult {
    let fixture = Installed::uninstalled()?;
    let mut env = fixture.env();
    let request = fixture.request(Command::Enroll, None);
    let mut ran = false;
    let refused = Session::with(&mut env, &request, |_, _| {
        ran = true;
        Ok(())
    });
    assert_eq!(refused, Err(CliError::StoreUnavailable));
    assert!(!ran);
    Ok(())
}

#[test]
fn a_missing_state_directory_and_a_bad_store_path_are_refused() -> TestResult {
    let fixture = Installed::new()?;
    let request = fixture.request(Command::Enroll, None);
    let mut env = SoftEnv::new();
    assert_eq!(
        Session::with(&mut env, &request, |_, _| Ok(())),
        Err(CliError::StateDirectoryUnavailable)
    );
    let mut env = fixture.env();
    let mut bad = request;
    bad.store = "/".into();
    assert_eq!(
        Session::with(&mut env, &bad, |_, _| Ok(())),
        Err(CliError::InvalidStorePath)
    );
    Ok(())
}

#[test]
fn a_second_session_cannot_open_while_one_is_held() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    let request = fixture.request(Command::Enroll, None);
    let nested = Session::with(&mut env, &request, |env, _| {
        Session::with(env, &request, |_, _| Ok(()))
    });
    assert_eq!(nested, Err(CliError::InterfaceUnavailable));
    assert_eq!(Session::with(&mut env, &request, |_, _| Ok(())), Ok(()));
    Ok(())
}

#[test]
fn a_refused_mode_binding_is_every_later_failure() -> TestResult {
    let fixture = Installed::new_alone()?;
    let mut env = fixture.env();
    let request = fixture.request(Command::Enroll, None);
    let change = change_mode_elsewhere(&fixture, "migrate");
    let refused: Result<(), CliError> = Session::with(&mut env, &request, |_, session| {
        assert_eq!(session.follow_mode_binding(), Ok(()));
        assert_eq!(session.refused_append(), CliError::WriteRefused);
        change();
        assert_eq!(session.refused_append(), CliError::StoreUnavailable);
        assert_eq!(
            session.follow_mode_binding(),
            Err(CliError::StoreUnavailable)
        );
        assert_eq!(
            subject::standing(session, fixture.subject).map(drop),
            Err(CliError::RegistryRefused)
        );
        Err(CliError::RegistryRefused)
    });
    assert_eq!(refused, Err(CliError::StoreUnavailable));
    Ok(())
}

#[test]
fn an_operation_that_ignores_a_refused_mode_still_fails() -> TestResult {
    let fixture = Installed::new_alone()?;
    let mut env = fixture.env();
    let request = fixture.request(Command::Enroll, None);
    let change = change_mode_elsewhere(&fixture, "migrate");
    let ignored = Session::with(&mut env, &request, |_, session| {
        change();
        assert_eq!(
            session.follow_mode_binding(),
            Err(CliError::StoreUnavailable)
        );
        Ok(())
    });
    assert_eq!(ignored, Err(CliError::StoreUnavailable));
    Ok(())
}
