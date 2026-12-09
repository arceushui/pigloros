use super::*;
use crate::test_support::{Installed, TestResult};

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
