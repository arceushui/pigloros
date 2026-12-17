mod catalogue;
mod open;

pub use catalogue::CommunityInstalledCatalogueV1;
pub use pos_store::community::{
    CommunityBootstrapRequestV1, CommunityDomainOpenedV1, MemoryCommunityDomainV1,
};

pub struct CommunityLifecycleHostV1<'a> {
    catalogue: CommunityInstalledCatalogueV1,
    domain: &'a mut MemoryCommunityDomainV1,
}
