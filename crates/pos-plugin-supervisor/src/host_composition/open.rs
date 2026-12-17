use pos_core::community_lifecycle::CommunityLifecycleErrorV1 as Error;
use pos_store::community::{
    CommunityBootstrapRequestV1, CommunityDomainOpenedV1, MemoryCommunityDomainV1,
};

use super::{CommunityInstalledCatalogueV1, CommunityLifecycleHostV1};

impl<'a> CommunityLifecycleHostV1<'a> {
    /// # Errors
    /// Returns `EvidenceUnavailable` for missing, revoked, or conflicting evidence, or
    /// `Conflict` if the control identity names another request.
    pub fn open_memory(
        catalogue: CommunityInstalledCatalogueV1,
        domain: &'a mut MemoryCommunityDomainV1,
        request: CommunityBootstrapRequestV1,
    ) -> Result<(Self, CommunityDomainOpenedV1), Error> {
        let mut host = Self { catalogue, domain };
        host.open_domain(request).map(|opened| (host, opened))
    }

    fn open_domain(
        &mut self,
        request: CommunityBootstrapRequestV1,
    ) -> Result<CommunityDomainOpenedV1, Error> {
        let (binding, authority) = self.catalogue.domain_parts();
        self.domain.open(binding, authority, request)
    }
}
