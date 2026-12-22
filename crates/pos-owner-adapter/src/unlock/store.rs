use pos_core::EntityId;
use pos_owner_bridge::OwnerError;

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
