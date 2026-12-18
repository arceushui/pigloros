#![cfg(any(test, feature = "test-support"))]

use pos_core::EntityId;
use pos_owner_bridge::{OwnerError, OwnerErrorKind};

use crate::enrollment::VolatileEnrollmentStore;

const REGISTRY: OwnerError = OwnerError::new(OwnerErrorKind::Registry);

pub trait UnlockStore {
    /// # Errors
    /// Returns the store failure if the identity is absent, pending destruction, destroyed,
    /// or if the registry is unreadable or malformed.
    fn registered_root_material_digest(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
        epoch: u64,
    ) -> Result<[u8; 32], OwnerError>;
}

impl UnlockStore for VolatileEnrollmentStore {
    fn registered_root_material_digest(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
        epoch: u64,
    ) -> Result<[u8; 32], OwnerError> {
        self.registrations()
            .iter()
            .find(|registration| {
                registration.owner_id == owner_id
                    && registration.subject_id == subject_id
                    && registration.epoch == epoch
            })
            .map(|registration| registration.root_material_digest)
            .ok_or(REGISTRY)
    }
}
