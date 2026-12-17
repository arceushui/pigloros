use pos_core::PluginId;
use pos_plugin_release::{BundleAddressV1, ReleaseSourceV1};
use pos_runtime::community_plugin_host::{
    CommunityPassAuthorizationV1, CommunityPluginExpectationV1, CommunityPluginHostErrorV1,
    CommunityPluginMemberV1, PluginTrustMaterialSourceV1,
};
use pos_runtime::{PluginRegistry, RuntimeError};

use crate::adapter::CommunityPluginHandleV1;

pub struct CommunityMemberV1 {
    handle: CommunityPluginHandleV1,
    source: Box<dyn ReleaseSourceV1>,
    address: BundleAddressV1,
    material: Box<dyn PluginTrustMaterialSourceV1>,
    expectation: CommunityPluginExpectationV1,
}

impl CommunityMemberV1 {
    #[must_use]
    pub const fn new(
        handle: CommunityPluginHandleV1,
        source: Box<dyn ReleaseSourceV1>,
        address: BundleAddressV1,
        material: Box<dyn PluginTrustMaterialSourceV1>,
        expectation: CommunityPluginExpectationV1,
    ) -> Self {
        Self {
            handle,
            source,
            address,
            material,
            expectation,
        }
    }
}

impl CommunityPluginMemberV1 for CommunityMemberV1 {
    fn plugin(&self) -> PluginId {
        self.handle.plugin_id()
    }

    fn expectation(&self) -> &CommunityPluginExpectationV1 {
        &self.expectation
    }

    fn release_source(&self) -> &dyn ReleaseSourceV1 {
        self.source.as_ref()
    }

    fn release_address(&self) -> &BundleAddressV1 {
        &self.address
    }

    fn trust_material(&self) -> &dyn PluginTrustMaterialSourceV1 {
        self.material.as_ref()
    }

    fn offer_authorization(
        &self,
        authorization: CommunityPassAuthorizationV1,
    ) -> Result<(), CommunityPluginHostErrorV1> {
        self.handle.offer_authorization(authorization)
    }

    fn record_refusal(&self, error: CommunityPluginHostErrorV1) {
        self.handle.record_refusal(error);
    }

    fn close_pass(&self) {
        self.handle.close_pass();
    }

    fn pass_failure(&self) -> Option<CommunityPluginHostErrorV1> {
        self.handle.pass_failure()
    }

    fn pass_invocation_id(&self) -> Option<[u8; 16]> {
        self.handle.pass_invocation_id()
    }

    fn sync_registry(&self, registry: &mut PluginRegistry) -> Result<(), RuntimeError> {
        self.handle.sync_registry(registry)
    }
}
