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
