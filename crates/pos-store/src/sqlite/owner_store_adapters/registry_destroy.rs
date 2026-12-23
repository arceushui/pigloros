#![cfg(any(test, feature = "test-support"))]
//! The guarded form of the registry-only key destruction, for tests.

use pos_core::error::CoreError;

use crate::sqlite::owner_store_binding::ProtectedStoreFileBindingV1;

/// Destroy the owner's live subject key at `epoch` inside the guarded
/// transaction.
///
/// # Errors
/// Fails closed with the staging refusal for an invalid owner or a key that is
/// not live, and with the registry's refusal of the destruction steps.
pub fn destroy_subject_key(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    owner_id: &str,
    epoch: u64,
) -> Result<(), CoreError> {
    binding.store().destroy_subject_key(owner_id, epoch)
}
