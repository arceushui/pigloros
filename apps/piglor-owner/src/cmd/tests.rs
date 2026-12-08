use super::*;
use crate::test_support::{Installed, TestResult};

#[test]
fn enroll_is_registered() -> TestResult {
    let fixture = Installed::new()?;
    let request = fixture.request(Command::Enroll, None);
    assert_eq!(
        run(&mut fixture.env(), &request),
        Err(CliError::NotImplemented)
    );
    Ok(())
}

#[test]
fn write_field_is_registered() -> TestResult {
    let fixture = Installed::new()?;
    let request = fixture.request(Command::WriteField, Some("note"));
    assert_eq!(
        run(&mut fixture.env(), &request),
        Err(CliError::NotImplemented)
    );
    Ok(())
}

#[test]
fn read_field_is_registered() -> TestResult {
    let fixture = Installed::new()?;
    let request = fixture.request(Command::ReadField, Some("note"));
    assert_eq!(
        run(&mut fixture.env(), &request),
        Err(CliError::NotImplemented)
    );
    Ok(())
}

#[test]
fn grant_consent_is_registered() -> TestResult {
    let fixture = Installed::new()?;
    let request = fixture.request(Command::GrantConsent, None);
    assert_eq!(
        run(&mut fixture.env(), &request),
        Err(CliError::NotImplemented)
    );
    Ok(())
}
