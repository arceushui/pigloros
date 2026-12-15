#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! Test support: put one registered key into the state a destruction leaves.
//!
//! The owner never runs a destruction through this module; it lets the owner
//! command tests start from a registry in which an epoch is pending or
//! destroyed, on the guarded transaction of an installed store that an
//! ordinary handle cannot open.

use pos_core::{
    deletion_receipt, error::CoreError, EventStore, Hash, KeyDestructionRequestV1, KeyIdentityV1,
};

use super::owner_store_binding::ProtectedStoreFileBindingV1;

const KEY_NOT_REGISTERED: &str = "key to destroy is not registered";

/// Record the destruction request of the registered key `identity`, and its
/// completion too when `finish` is set.
///
/// # Errors
/// Fails closed with a fixed refusal when the registry holds no live key of
/// the identity, and with the store's refusal of either step.
pub fn record_key_destruction(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    identity: KeyIdentityV1,
    finish: bool,
) -> Result<(), CoreError> {
    let store = binding.store();
    store
        .load_key_registry()
        .and_then(|registry| {
            registry
                .and_then(|registry| registry.key_record(identity))
                .and_then(|record| record.private_material_digest)
                .ok_or_else(|| CoreError::Storage(KEY_NOT_REGISTERED.to_owned()))
        })
        .map(|digest| KeyDestructionRequestV1::new(identity, digest, Hash::from_bytes([9; 32])))
        .and_then(|request| {
            store
                .begin_key_registry_destruction(request)
                .map(|_| request)
        })
        .and_then(|request| {
            if finish {
                store
                    .complete_key_registry_destruction(request, deletion_receipt(&request))
                    .map(drop)
            } else {
                Ok(())
            }
        })
}
