//! The command registry: one module per command, one arm per module.

use crate::command::{Command, Request};
use crate::env::Env;
use crate::error::CliError;

pub mod destroy;
pub mod enroll;
pub mod grant_consent;
pub mod read_field;
pub mod rotate;
pub mod write_field;

/// Run the command of `request`.
///
/// # Errors
/// Returns the command's failure.
pub fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    match request.command {
        Command::Enroll => enroll::run(env, request),
        Command::WriteField => write_field::run(env, request),
        Command::ReadField => read_field::run(env, request),
        Command::GrantConsent => grant_consent::run(env, request),
        Command::Rotate => rotate::run(env, request),
        Command::Destroy => destroy::run(env, request),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::test_support::{Installed, SoftEnv, TestResult};

    const WEIGHTS: [u8; 10] = [0xa1, 0x61, b'a', 0x82, 0xf9, 0x38, 0x00, 0xf9, 0x3c, 0x00];
    const TAG: &str = pos_store::subject_data_consumer::PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG;

    #[test]
    fn the_registry_runs_enroll() -> TestResult {
        let fixture = Installed::new()?;
        let mut env = fixture.env();
        assert_eq!(
            run(&mut env, &fixture.request(Command::Enroll, None)),
            Ok(())
        );
        Ok(())
    }

    #[test]
    fn the_registry_runs_read_field() -> TestResult {
        let fixture = Installed::enrolled()?;
        let mut env = SoftEnv {
            stdin: WEIGHTS.to_vec(),
            ..fixture.env()
        };
        run(&mut env, &fixture.request(Command::WriteField, Some(TAG)))?;
        let mut env = fixture.env();
        assert_eq!(
            run(&mut env, &fixture.request(Command::ReadField, Some(TAG))),
            Ok(())
        );
        assert_eq!(env.stdout, WEIGHTS);
        Ok(())
    }

    #[test]
    fn the_registry_runs_rotate() -> TestResult {
        let fixture = Installed::enrolled()?;
        let mut env = SoftEnv {
            terminal: Some(format!("{}\n", fixture.subject.inner()).into_bytes()),
            ..fixture.env()
        };
        assert_eq!(
            run(&mut env, &fixture.request(Command::Rotate, None)),
            Ok(())
        );
        Ok(())
    }

    #[test]
    fn the_registry_runs_destroy() -> TestResult {
        let fixture = Installed::enrolled()?;
        let mut env = SoftEnv {
            terminal: Some(format!("{}\n", fixture.subject.inner()).into_bytes()),
            ..fixture.env()
        };
        assert_eq!(
            run(&mut env, &fixture.request(Command::Destroy, None)),
            Ok(())
        );
        Ok(())
    }

    #[test]
    fn the_registry_runs_grant_consent() -> TestResult {
        let fixture = Installed::enrolled()?;
        let mut env = SoftEnv {
            stdin: b"not a document".to_vec(),
            ..fixture.env()
        };
        assert_eq!(
            run(&mut env, &fixture.request(Command::GrantConsent, None)),
            Err(CliError::InvalidDocument)
        );
        Ok(())
    }
}
