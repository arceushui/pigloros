//! The compiled-in identity of the Gateway revocation signer.

use pos_core::{KeyIdentityV1, KeyRoleV1, OwnerIdV1};

/// The owner id of the Gateway revocation signing key.
pub const GATEWAY_SIGNER_OWNER_ID: &str = "piglor-gateway";

/// The Gateway revocation signer identity at `epoch`.
#[must_use]
pub fn gateway_revocation_signer_identity_v1(epoch: u64) -> KeyIdentityV1 {
    KeyIdentityV1::new(
        OwnerIdV1::from_static(GATEWAY_SIGNER_OWNER_ID),
        KeyRoleV1::TimelineIntegritySigning,
        epoch,
    )
}
