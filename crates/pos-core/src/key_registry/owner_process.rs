#![cfg(any(test, feature = "test-support"))]
//! The registration paths that may use the owner id reserved for the owner
//! process.
//!
//! [`KeyRegistryStateV1::register_key`] refuses that owner id. The owner
//! process registers its own identity through
//! [`KeyRegistryStateV1::register_owner_process_key`], and fixtures through
//! [`KeyRegistryStateV1::register_key_for_fixture`]. Both stay test-support
//! gated until owner activation.

use super::{
    KeyRegistrationOutcomeV1, KeyRegistrationV1, KeyRegistryErrorV1, KeyRegistryStateV1,
    RESERVED_OWNER_PROCESS_OWNER_ID,
};

impl KeyRegistryStateV1 {
    /// Register a key identity of the owner process, whose owner id is the
    /// reserved one.
    ///
    /// # Errors
    ///
    /// Returns [`KeyRegistryErrorV1::ReservedOwnerId`] for any other owner id,
    /// and otherwise the refusals of [`Self::register_key`].
    pub fn register_owner_process_key(
        &mut self,
        registration: KeyRegistrationV1,
    ) -> Result<KeyRegistrationOutcomeV1, KeyRegistryErrorV1> {
        if registration.identity.owner_id.as_str() == RESERVED_OWNER_PROCESS_OWNER_ID {
            self.register_key_unchecked(registration)
        } else {
            Err(KeyRegistryErrorV1::ReservedOwnerId)
        }
    }

    /// Register a key identity of any owner id, the reserved one included, for
    /// test fixtures.
    ///
    /// # Errors
    ///
    /// Returns the refusals of [`Self::register_key`] other than
    /// [`KeyRegistryErrorV1::ReservedOwnerId`].
    pub fn register_key_for_fixture(
        &mut self,
        registration: KeyRegistrationV1,
    ) -> Result<KeyRegistrationOutcomeV1, KeyRegistryErrorV1> {
        self.register_key_unchecked(registration)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::{KeyIdentityV1, KeyRegistryPortV1, KeyRoleV1, OwnerIdV1, PublicKey};

    fn registration(owner: &'static str, seed: u8) -> KeyRegistrationV1 {
        let digest = crate::Hash::from_bytes(*blake3::hash(&[seed]).as_bytes());
        let public = PublicKey::from_bytes(*blake3::hash(&[seed, seed]).as_bytes());
        KeyRegistrationV1::new(
            KeyIdentityV1::new(
                OwnerIdV1::from_static(owner),
                KeyRoleV1::TimelineIntegritySigning,
                1,
            ),
            digest,
            Some(public),
        )
    }

    fn owner_record(registry: &KeyRegistryStateV1) -> Option<crate::KeyRecordV1> {
        registry.active_key(
            &OwnerIdV1::from_static(RESERVED_OWNER_PROCESS_OWNER_ID),
            KeyRoleV1::TimelineIntegritySigning,
        )
    }

    #[test]
    fn the_reserved_id_is_the_owner_process_pair() {
        assert_eq!(RESERVED_OWNER_PROCESS_OWNER_ID, "piglor-owner");
    }

    #[test]
    fn register_key_refuses_the_reserved_owner_id_without_effect() {
        let mut registry = KeyRegistryStateV1::new();
        let before = registry.clone();
        assert_eq!(
            registry.register_key(registration("piglor-owner", 1)),
            Err(KeyRegistryErrorV1::ReservedOwnerId)
        );
        assert_eq!(
            KeyRegistryPortV1::register_key(&mut registry, registration("piglor-owner", 1)),
            Err(KeyRegistryErrorV1::ReservedOwnerId)
        );
        assert_eq!(registry, before);
        assert_eq!(owner_record(&registry), None);
    }

    #[test]
    fn register_key_still_registers_other_owner_ids() {
        let mut registry = KeyRegistryStateV1::new();
        assert_eq!(
            registry.register_key(registration("timeline-owner", 2)),
            Ok(KeyRegistrationOutcomeV1::Registered)
        );
        assert_eq!(
            registry.register_key(registration("piglor-owner-2", 3)),
            Ok(KeyRegistrationOutcomeV1::Registered)
        );
    }

    #[test]
    fn the_owner_process_path_registers_only_the_reserved_owner_id() {
        let mut registry = KeyRegistryStateV1::new();
        assert_eq!(
            registry.register_owner_process_key(registration("timeline-owner", 4)),
            Err(KeyRegistryErrorV1::ReservedOwnerId)
        );
        assert_eq!(owner_record(&registry), None);
        let owner = registration("piglor-owner", 5);
        assert_eq!(
            registry.register_owner_process_key(owner),
            Ok(KeyRegistrationOutcomeV1::Registered)
        );
        assert_eq!(
            registry.register_owner_process_key(owner),
            Ok(KeyRegistrationOutcomeV1::AlreadyRegistered)
        );
        assert_eq!(
            owner_record(&registry).map(|record| record.identity),
            Some(owner.identity)
        );
    }

    #[test]
    fn the_fixture_path_registers_any_owner_id() {
        let mut registry = KeyRegistryStateV1::new();
        assert_eq!(
            registry.register_key_for_fixture(registration("piglor-owner", 6)),
            Ok(KeyRegistrationOutcomeV1::Registered)
        );
        assert_eq!(
            registry.register_key_for_fixture(registration("timeline-owner", 7)),
            Ok(KeyRegistrationOutcomeV1::Registered)
        );
        assert_eq!(
            registry.register_key_for_fixture(registration("piglor-owner", 6)),
            Ok(KeyRegistrationOutcomeV1::AlreadyRegistered)
        );
        assert_eq!(
            owner_record(&registry).map(|record| record.identity.epoch),
            Some(1)
        );
    }
}
