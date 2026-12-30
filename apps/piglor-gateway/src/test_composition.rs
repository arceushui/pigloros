#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The serve composition for the tests of other crates.
//!
//! It takes what only a release or a real host can give it: installed execution profiles with
//! their trust state, and resident keys in a directory of the test's own.
//!
//! The module exists only in `test-support` builds. No deployable build can enable that
//! feature: `scripts/check_test_support_features.py`, which CI runs, rejects it in a normal or
//! build dependency and in a default feature.

use std::{
    io,
    path::{Path, PathBuf},
};

use pos_conformance::{DeploymentScopeV1, ReleaseTupleV1};
use pos_local_erasure_loader::LocalErasureTrustSourceV1;
use pos_runtime::ErasureExecutionHostV1;

use crate::{
    local_erasure_composition::LocalErasureServeV1,
    local_principal::{
        consents::{provision_from, ProvisionOutcomeV1},
        local_gateway_over,
    },
    mode_profile::{GatewayModeBindingV1, GatewayModeProfileIdV1},
    resident_service::{ResidentPathsV1, ResidentPlaceRunnerV1, ResidentSourceV1},
    Gateway, PositiveRegistrationV1,
};

#[cfg(any(test, feature = "test-support"))]
pub mod profiles;

/// The resident key places of a test host, all in `directory`.
#[must_use]
pub fn resident_paths_in(directory: &Path) -> ResidentPathsV1 {
    ResidentPathsV1 {
        state_directory: directory.to_path_buf(),
        status_file: directory.join("resident-keys.status.v1"),
        binding_note: directory.join("resident-keys.credential"),
    }
}

/// `serve` with its resident keys in `directory` instead of the host's own places.
///
/// A closed composition holds no resident keys and stays as it is.
#[must_use]
pub fn serve_with_test_resident_keys(
    serve: LocalErasureServeV1,
    directory: &Path,
) -> LocalErasureServeV1 {
    serve.with_resident_paths(resident_paths_in(directory))
}

/// Provision the Local Principal as `provision-local-principal` does, on a test host.
///
/// The deployment trust state is at `trust_state` and the resident keys are in
/// `state_directory`, instead of the host's own places.
///
/// # Errors
/// The errors of `provision_local_principal_from_credentials`.
pub fn provision_local_principal_for_test(
    sqlite_path: &str,
    (credential_directory, trust_state, state_directory): (&Path, &Path, &Path),
) -> io::Result<ProvisionOutcomeV1> {
    let trust = LocalErasureTrustSourceV1 {
        credential_directory: Some(credential_directory.to_path_buf()),
        trust_state: trust_state.to_path_buf(),
    };
    let keys = ResidentSourceV1 {
        paths: resident_paths_in(state_directory),
        database: PathBuf::from(sqlite_path),
        credential_directory: credential_directory.to_path_buf(),
        second_place: None,
        bundle_expiry: 0,
        place: ResidentPlaceRunnerV1::default(),
    };
    provision_from(sqlite_path, &trust, &keys)
}

/// The verified Air-Gapped closure of `mode`: its manifest digest and its member digests.
#[must_use]
pub fn verified_closure_for_test(mode: &GatewayModeBindingV1) -> Option<([u8; 32], Vec<[u8; 32]>)> {
    mode.verified_closure()
        .map(|(manifest, members)| (manifest, members.to_vec()))
}

/// The serve composition of `local_gateway` with registration allowed, over the profiles of
/// `table` under the trust state at `trust_state` instead of the release table's.
///
/// The registration also takes the live profile from the host table of the composing thread.
///
/// # Errors
/// The errors of `local_gateway`.
pub fn local_gateway_with_test_profiles(
    host: ErasureExecutionHostV1,
    mode: &GatewayModeBindingV1,
    (table, trust_state): (&[ReleaseTupleV1<'_>], &Path),
) -> io::Result<Gateway> {
    let scope = match mode.mode_id() {
        GatewayModeProfileIdV1::Local => DeploymentScopeV1::Local,
        GatewayModeProfileIdV1::AirGapped => DeploymentScopeV1::AirGapped,
    };
    let install = |gateway: Gateway| {
        gateway.with_table_profiles(table, trust_state, scope, mode.verified_closure())
    };
    let allowed = PositiveRegistrationV1::Allowed;
    local_gateway_over(host, None, mode, (allowed, install))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::path::Path;

    use pos_conformance::DeploymentScopeV1;

    use super::{
        profiles::provision_test_profiles, resident_paths_in, serve_with_test_resident_keys,
    };
    use crate::local_erasure_composition::LocalErasureServeV1;

    #[test]
    fn every_resident_key_place_of_a_test_host_is_in_its_directory() {
        let directory = Path::new("/nonexistent/test-host");
        let paths = resident_paths_in(directory);
        assert_eq!(paths.state_directory, directory);
        assert!(paths.status_file.starts_with(directory));
        assert!(paths.binding_note.starts_with(directory));
        assert_ne!(paths.status_file, paths.binding_note);
    }

    #[test]
    fn a_closed_composition_takes_no_resident_keys() {
        let directory = Path::new("/nonexistent/test-host");
        let serve = serve_with_test_resident_keys(LocalErasureServeV1::closed(), directory);
        assert!(!serve.holds_resident_source());
    }

    #[test]
    fn a_test_host_without_its_directory_gets_no_profiles() {
        let directory = Path::new("/nonexistent/test-host");
        let profiles = provision_test_profiles(directory, DeploymentScopeV1::Local, None);
        assert!(profiles.is_none());
    }
}
