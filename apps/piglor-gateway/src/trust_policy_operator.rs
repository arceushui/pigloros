//! Offline operator commands over the deployment trust state store.
//!
//! ```text
//! piglor-gateway advance-trust-policy <absolute-tps1-path>
//! piglor-gateway provision-trust-state <absolute-tps1-path>
//! piglor-gateway reset-trust-clock
//! ```
//!
//! Each command runs under its own systemd unit, whose credential directory
//! holds exactly the deployment release anchor
//! [`pos_local_erasure_loader::deployment_trust::RELEASE_TRUST_CREDENTIAL_NAME`].
//! The store's write transaction serializes changes to an existing store with a
//! running Gateway, and each success leaves an audit record.
//!
//! `provision-trust-state` creates the store from the genesis TPS1 that the
//! release anchor pins, and never changes an existing store.
//! `advance-trust-policy` is the only production command that installs a
//! successor TPS1. `reset-trust-clock` moves the Air-Gapped UTC high-water
//! mark to the current host clock and never changes the TPS1.

use std::{
    fs::File,
    io::{self, Read as _, Write},
    path::{Path, PathBuf},
};

use pos_conformance::MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1;
use pos_local_erasure_loader::credentials::read_single_credential;
use pos_local_erasure_loader::deployment_trust::{
    release_trust_from_credential, DeploymentTrustErrorV1, MAX_RELEASE_TRUST_CREDENTIAL_BYTES,
    RELEASE_TRUST_CREDENTIAL_NAME,
};
use pos_store::trust_policy_registry::{
    DeploymentTrustPolicyRegistryV1, OperatorReleaseTrustV1, TrustPolicyRegistryErrorV1,
};
use thiserror::Error;

/// Closed refusals of the trust policy operator commands.
#[derive(Debug, Error)]
pub enum TrustPolicyOperatorErrorV1 {
    #[error(
        "Usage: piglor-gateway advance-trust-policy <absolute-tps1-path> | \
         piglor-gateway provision-trust-state <absolute-tps1-path> | \
         piglor-gateway reset-trust-clock"
    )]
    Usage,
    #[error("the TPS1 file cannot be read: {0}")]
    PolicyFile(io::Error),
    #[error("the release trust credential is unavailable")]
    Credentials,
    #[error(transparent)]
    ReleaseTrust(DeploymentTrustErrorV1),
    #[error(
        "the TPS1 is expired or too close to its expiry. Nothing was saved. Unless this exact \
         TPS1 was already installed, its revocations are NOT active. Sign a TPS1 with a later \
         expiry and run the command again"
    )]
    Expired,
    #[error(
        "{0}. The TPS1 is not confirmed as installed. Treat its revocations as NOT active until \
         the command succeeds"
    )]
    NotInstalled(TrustPolicyRegistryErrorV1),
    #[error(
        "the genesis TPS1 is expired or too close to its expiry. No trust state store was \
         created. Sign a genesis TPS1 with a later expiry, pin its digest as genesis_digest in \
         the release trust credential and run the command again"
    )]
    GenesisExpired,
    #[error("{0}. This run did not confirm that it created the trust state store")]
    NotProvisioned(TrustPolicyRegistryErrorV1),
    #[error("the trust clock reset is not confirmed: {0}")]
    NotReset(TrustPolicyRegistryErrorV1),
    #[error("the command succeeded, but its report cannot be written: {0}")]
    Report(io::Error),
}

/// One parsed trust policy operator command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrustPolicyOperatorCommandV1 {
    /// Install the successor TPS1 in this file.
    Advance(PathBuf),
    /// Create the trust state store from the genesis TPS1 in this file.
    Provision(PathBuf),
    /// Reset the Air-Gapped UTC high-water mark.
    ResetClock,
}

impl TrustPolicyOperatorCommandV1 {
    /// Parse a command name and its arguments.
    ///
    /// # Errors
    /// Returns [`TrustPolicyOperatorErrorV1::Usage`] for an unknown command,
    /// a wrong argument count or a path that is not absolute.
    pub fn parse(command: &str, arguments: &[String]) -> Result<Self, TrustPolicyOperatorErrorV1> {
        match (command, arguments) {
            ("reset-trust-clock", []) => Ok(Self::ResetClock),
            (_, [path]) if Path::new(path).is_absolute() => {
                Self::with_policy_file(command, PathBuf::from(path))
            }
            _ => Err(TrustPolicyOperatorErrorV1::Usage),
        }
    }

    fn with_policy_file(command: &str, path: PathBuf) -> Result<Self, TrustPolicyOperatorErrorV1> {
        match command {
            "advance-trust-policy" => Ok(Self::Advance(path)),
            "provision-trust-state" => Ok(Self::Provision(path)),
            _ => Err(TrustPolicyOperatorErrorV1::Usage),
        }
    }

    /// Run the command on the trust state store at `trust_state` under the
    /// release anchor in `credential_directory`, and write its report line.
    ///
    /// # Errors
    /// Returns a [`TrustPolicyOperatorErrorV1`] refusal.
    pub fn execute(
        &self,
        credential_directory: &Path,
        trust_state: &Path,
        output: &mut dyn Write,
    ) -> Result<(), TrustPolicyOperatorErrorV1> {
        let release = release_trust(credential_directory)?;
        let report = self.apply(trust_state, release)?;
        writeln!(output, "{report}").map_err(TrustPolicyOperatorErrorV1::Report)
    }

    /// Change the store and describe the change.
    fn apply(
        &self,
        trust_state: &Path,
        release: OperatorReleaseTrustV1,
    ) -> Result<String, TrustPolicyOperatorErrorV1> {
        match self {
            Self::Advance(path) => policy_file(path)
                .and_then(|tps1| advance(trust_state, release, &tps1))
                .map(|epoch| format!("TPS1 epoch {epoch} is installed")),
            Self::Provision(path) => policy_file(path)
                .and_then(|tps1| provision(trust_state, &release, &tps1))
                .map(|()| "the trust state store is created with the genesis TPS1".to_owned()),
            Self::ResetClock => {
                DeploymentTrustPolicyRegistryV1::reset_clock_explicit(trust_state, release)
                    .map_err(TrustPolicyOperatorErrorV1::NotReset)
                    .map(|()| "the trust clock mark is reset to the current host clock".to_owned())
            }
        }
    }
}

fn release_trust(
    credential_directory: &Path,
) -> Result<OperatorReleaseTrustV1, TrustPolicyOperatorErrorV1> {
    read_single_credential(
        credential_directory,
        RELEASE_TRUST_CREDENTIAL_NAME,
        rustix::process::geteuid().as_raw(),
        MAX_RELEASE_TRUST_CREDENTIAL_BYTES,
    )
    .map_err(|_| TrustPolicyOperatorErrorV1::Credentials)
    .and_then(|bytes| {
        release_trust_from_credential(&bytes).map_err(TrustPolicyOperatorErrorV1::ReleaseTrust)
    })
}

/// Read at most one byte more than the largest TPS1; the registry refuses
/// the oversized record.
fn read_policy(path: &Path) -> io::Result<Vec<u8>> {
    let limit = MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1 as u64 + 1;
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(limit).read_to_end(&mut bytes))
        .map(|_| bytes)
}

fn policy_file(path: &Path) -> Result<Vec<u8>, TrustPolicyOperatorErrorV1> {
    read_policy(path).map_err(TrustPolicyOperatorErrorV1::PolicyFile)
}

fn provision(
    trust_state: &Path,
    release: &OperatorReleaseTrustV1,
    tps1: &[u8],
) -> Result<(), TrustPolicyOperatorErrorV1> {
    DeploymentTrustPolicyRegistryV1::provision_explicit(trust_state, release, tps1).map_err(
        |error| match error {
            TrustPolicyRegistryErrorV1::Expired => TrustPolicyOperatorErrorV1::GenesisExpired,
            error => TrustPolicyOperatorErrorV1::NotProvisioned(error),
        },
    )
}

fn advance(
    trust_state: &Path,
    release: OperatorReleaseTrustV1,
    tps1: &[u8],
) -> Result<u64, TrustPolicyOperatorErrorV1> {
    DeploymentTrustPolicyRegistryV1::open_current(trust_state, release)
        .and_then(|mut registry| registry.advance_explicit(tps1))
        .map_err(|error| match error {
            TrustPolicyRegistryErrorV1::Expired => TrustPolicyOperatorErrorV1::Expired,
            error => TrustPolicyOperatorErrorV1::NotInstalled(error),
        })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
