#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The serve composition for the tests of other crates, with what only a release can give it:
//! installed execution profiles and their trust state.
//!
//! The module exists only in `test-support` builds. No deployable build can enable that
//! feature: `scripts/check_test_support_features.py`, which CI runs, rejects it in a normal or
//! build dependency and in a default feature.

use std::{io, path::Path};

use pos_conformance::{DeploymentScopeV1, ReleaseTupleV1};
use pos_runtime::ErasureExecutionHostV1;

use crate::{
    local_principal::local_gateway_over,
    mode_profile::{GatewayModeBindingV1, GatewayModeProfileIdV1},
    Gateway, PositiveRegistrationV1,
};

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
    use std::{
        collections::BTreeSet,
        net::{Ipv4Addr, SocketAddr},
        path::Path,
    };

    use pos_runtime::ErasureCoordinatorCompositionV1;
    use pos_store::StoreConfig;

    use super::*;
    use crate::{
        mode_profile::{bind_gateway_mode_v1, GatewayServeCompositionV1},
        startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn an_air_gapped_binding_names_its_verified_closure() -> TestResult {
        let directory = tempfile::tempdir()?;
        let mut host = open_recovered_erasure_host(
            StoreConfig::Sqlite {
                path: directory.path().join("store.sqlite").display().to_string(),
            },
            GatewayHostStoreV1::Standard,
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        let mode = bind_gateway_mode_v1(
            GatewayModeProfileIdV1::AirGapped,
            GatewayServeCompositionV1 {
                tcp_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                owntracks_owner_key: None,
                fork_admission_socket: None,
                ledger_source: None,
                network_grants: BTreeSet::new(),
                listed_hosts: BTreeSet::new(),
                bundle: Some(
                    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/air_gapped_closure"),
                ),
            },
            &mut host,
        )?;
        let named = verified_closure_for_test(&mode);
        assert_eq!(named.as_ref().map(|(_, members)| members.len()), Some(1));
        assert_eq!(
            named.map(|(manifest, _)| manifest),
            mode.verified_closure().map(|(manifest, _)| manifest)
        );
        Ok(())
    }
}
