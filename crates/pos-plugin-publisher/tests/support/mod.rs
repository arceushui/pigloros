#![cfg(any(test, feature = "test-support"))]

pub mod encoding;
pub mod release;
pub mod spy_registry;
pub mod world;

pub use pos_conformance::PluginTrustPolicyAnchorV1;
pub use pos_core::trusted_clock::ScriptedTrustedWallSourceV1;
pub use pos_crypto::plugin_trust::TrustedPluginRootAnchorV1;
pub use pos_plugin_release::{
    build_oci_closure_v1, BundleAddressV1, ReleaseClosureInputV1, ReleaseSourceV1,
};

pub type BoxResult<T> = Result<T, Box<dyn std::error::Error>>;
