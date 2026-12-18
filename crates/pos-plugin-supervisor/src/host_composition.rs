mod catalogue;
mod open;

pub use catalogue::CommunityInstalledCatalogueV1;
pub use pos_store::community::{
    CommunityBootstrapRequestV1, CommunityDomainOpenedV1, MemoryCommunityDomainV1,
};

/// Closed community lifecycle facade for one protected domain.
///
/// Exposes no key, store, state, or nonce getters, and keeps its fields private:
///
/// ```compile_fail,E0599
/// fn leak(host: &pos_plugin_supervisor::host_composition::CommunityLifecycleHostV1<'_>) {
///     let _ = host.key();
/// }
/// ```
///
/// ```compile_fail,E0599
/// fn leak(host: &pos_plugin_supervisor::host_composition::CommunityLifecycleHostV1<'_>) {
///     let _ = host.store();
/// }
/// ```
///
/// ```compile_fail,E0599
/// fn leak(host: &pos_plugin_supervisor::host_composition::CommunityLifecycleHostV1<'_>) {
///     let _ = host.state();
/// }
/// ```
///
/// ```compile_fail,E0599
/// fn leak(host: &pos_plugin_supervisor::host_composition::CommunityLifecycleHostV1<'_>) {
///     let _ = host.nonce();
/// }
/// ```
///
/// ```compile_fail,E0616
/// fn leak(host: &pos_plugin_supervisor::host_composition::CommunityLifecycleHostV1<'_>) {
///     let _ = &host.domain;
/// }
/// ```
pub struct CommunityLifecycleHostV1<'a> {
    catalogue: CommunityInstalledCatalogueV1,
    domain: &'a mut MemoryCommunityDomainV1,
}
