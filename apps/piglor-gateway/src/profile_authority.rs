#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The Gateway's leased consent authority in profile composition.
//!
//! The generation comes from a held consent lease, so an authority built here
//! carries a `Leased` origin. Binding it to the host refuses every other
//! origin and a quarantined authority before any effect, so profile
//! composition never binds an `Unshared` permit. This module is available only
//! in tests and `test-support` builds.

use pos_core::{
    ConsentAuthority, ConsentAuthorityErrorV1, ConsentAuthorityOriginV1, ConsentLeaseGenerationV1,
    ErasureHostErrorV1,
};
use pos_runtime::ErasureExecutionHostV1;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

/// Why a consent authority could not be bound to the host in profile composition.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum LeasedAuthorityBindingErrorV1 {
    /// The authority has no lease generation.
    #[error("profile composition binds only a leased consent authority")]
    NotLeased,
    /// The authority is quarantined and mints no permit.
    #[error(transparent)]
    Authority(#[from] ConsentAuthorityErrorV1),
    /// The host refused the binding.
    #[error(transparent)]
    Host(#[from] ErasureHostErrorV1),
}

/// A new consent authority of the lease holder of `generation`.
#[must_use]
pub fn leased_consent_authority(generation: ConsentLeaseGenerationV1) -> ConsentAuthority {
    ConsentAuthority::new(ConsentAuthorityOriginV1::Leased(generation))
}

/// Bind `authority` to `host`: every protected read of the host runs in its
/// consent snapshot and its `Leased` permit is the host's one consent permit.
///
/// # Errors
/// Returns [`LeasedAuthorityBindingErrorV1::NotLeased`] for an authority that
/// is not leased and [`LeasedAuthorityBindingErrorV1::Authority`] for a
/// quarantined one, both with no effect. Returns
/// [`LeasedAuthorityBindingErrorV1::Host`] when the host refuses the permit,
/// for example a host that is not ready or one bound to another permit.
pub fn bind_leased_consent_authority(
    host: &mut ErasureExecutionHostV1,
    authority: &ConsentAuthority,
) -> Result<(), LeasedAuthorityBindingErrorV1> {
    if authority.origin().generation().is_none() {
        return Err(LeasedAuthorityBindingErrorV1::NotLeased);
    }
    let permit = authority.serving_append_permit()?;
    host.bind_consent_authority(permit)?;
    host.bind_consent_read_authority(authority.clone());
    Ok(())
}
