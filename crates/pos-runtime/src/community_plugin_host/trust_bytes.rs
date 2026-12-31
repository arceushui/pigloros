use std::sync::Arc;

use pos_conformance::{PluginTrustPolicyAnchorV1, PLUGIN_OPERATOR_ROLE_V1};
use pos_crypto::plugin_trust::TrustedPluginRootAnchorV1;
use thiserror::Error;

use super::{
    CommunityPluginTrustMaterialV1, PluginTrustMaterialSourceV1, PluginTrustMaterialUnavailableV1,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommunityTrustAnchorBytesV1 {
    pub scope: String,
    pub ptr1_genesis_digest: [u8; 32],
    pub operator_key: [u8; 32],
    pub genesis_tps1_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum CommunityTrustBytesErrorV1 {
    #[error("Plugin trust anchor is invalid")]
    Anchor,
    #[error("Plugin trust record history is empty")]
    Empty,
}

impl CommunityPluginTrustMaterialV1 {
    /// # Errors
    /// Returns `Empty` for an empty PTR1 or PRV1 history and `Anchor` when the scope or the
    /// operator key is not valid. Nothing else is checked: the gate verifies every record on
    /// every call.
    pub fn from_bytes_v1(
        anchor: &CommunityTrustAnchorBytesV1,
        tps1: Vec<u8>,
        roots: Vec<Vec<u8>>,
        revocations: Vec<Vec<u8>>,
    ) -> Result<Self, CommunityTrustBytesErrorV1> {
        if roots.is_empty() || revocations.is_empty() {
            return Err(CommunityTrustBytesErrorV1::Empty);
        }
        let root = TrustedPluginRootAnchorV1::new(&anchor.scope, anchor.ptr1_genesis_digest)
            .map_err(|_| CommunityTrustBytesErrorV1::Anchor)?;
        let policy = PluginTrustPolicyAnchorV1::new(
            &anchor.scope,
            anchor.ptr1_genesis_digest,
            anchor.operator_key,
            PLUGIN_OPERATOR_ROLE_V1,
            anchor.genesis_tps1_digest,
        )
        .map_err(|_| CommunityTrustBytesErrorV1::Anchor)?;
        Ok(Self::new(policy, root, tps1, roots, revocations))
    }
}

#[derive(Clone, Debug)]
pub struct FixedTrustMaterialSourceV1 {
    material: Option<Arc<CommunityPluginTrustMaterialV1>>,
}

impl FixedTrustMaterialSourceV1 {
    #[must_use]
    pub fn new(material: CommunityPluginTrustMaterialV1) -> Self {
        Self {
            material: Some(Arc::new(material)),
        }
    }

    #[must_use]
    pub const fn unavailable() -> Self {
        Self { material: None }
    }
}

impl PluginTrustMaterialSourceV1 for FixedTrustMaterialSourceV1 {
    fn material(&self) -> Result<CommunityPluginTrustMaterialV1, PluginTrustMaterialUnavailableV1> {
        self.material
            .as_deref()
            .cloned()
            .ok_or(PluginTrustMaterialUnavailableV1)
    }
}
