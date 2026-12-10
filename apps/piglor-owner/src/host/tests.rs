#![cfg(any(test, feature = "test-support"))]
#![cfg(test)]
use pos_owner_bridge::{
    ConfirmedBinding, EnrollmentContext, EnrollmentPort, OwnerError, PrfOutput, RootFingerprint,
    SealInputs,
};
use pos_owner_bridge_codec::SubjectId;
use sha2::{Digest, Sha256};

use super::*;
use crate::test_support::{Failure, SoftEnv};

fn fingerprint(prf: &[u8; 32]) -> RootFingerprint {
    RootFingerprint::from_bytes(Sha256::digest(prf).into())
}

#[derive(Default)]
struct Enrollment {
    committed: bool,
}

impl EnrollmentPort for Enrollment {
    type Candidate = [u8; 32];

    fn credential_unbound(&mut self, _credential_id: &[u8]) -> Result<bool, OwnerError> {
        Ok(true)
    }

    fn seal_candidate(
        &mut self,
        prf: PrfOutput<'_>,
        _inputs: SealInputs<'_>,
    ) -> Result<([u8; 32], RootFingerprint), OwnerError> {
        Ok((*prf.as_bytes(), fingerprint(prf.as_bytes())))
    }

    fn confirm_candidate(
        &mut self,
        _candidate: &[u8; 32],
        prf: PrfOutput<'_>,
    ) -> Result<RootFingerprint, OwnerError> {
        Ok(fingerprint(prf.as_bytes()))
    }

    fn commit(
        &mut self,
        _candidate: [u8; 32],
        _binding: ConfirmedBinding,
    ) -> Result<(), OwnerError> {
        self.committed = true;
        Ok(())
    }

    fn abandon(&mut self, _candidate: [u8; 32]) {}
}

#[test]
fn a_bridge_of_the_env_enrolls_through_the_direct_host() -> Result<(), Box<dyn std::error::Error>> {
    let mut env = SoftEnv::new();
    let mut owner_bridge = bridge(&mut env)?;
    let context = EnrollmentContext {
        owner_id: "owner".to_owned(),
        subject_id: SubjectId::from_bytes([3; 16]),
        epoch: 1,
        owner_window: None,
    };
    let mut enrollment = Enrollment::default();
    owner_bridge.enroll(&context, &mut enrollment)?;
    assert!(enrollment.committed);
    Ok(())
}

#[test]
fn the_direct_host_never_holds_a_quarantined_driver() -> Result<(), Box<dyn std::error::Error>> {
    let mut env = SoftEnv::new();
    let port = env.authenticator()?;
    let mut host = DirectHost::new(port, env.clock());
    let poll = host.poll_quarantine();
    assert!(poll.driver.is_none());
    assert!(!poll.remaining);
    Ok(())
}

#[test]
fn a_missing_authenticator_stops_the_bridge() {
    let mut env = SoftEnv::new();
    env.failure = Some(Failure::Authenticator);
    assert_eq!(
        bridge(&mut env).err(),
        Some(crate::error::CliError::AuthenticatorUnavailable)
    );
}
