#![cfg(any(test, feature = "test-support"))]
//! Registration of the owner process's own signing identity.
//!
//! The identity is the fixed pair `OWNER_SIGNING_OWNER_ID` and
//! `OWNER_SIGNING_ROLE`, so that the startup recovery of
//! [`SqliteStore::pending_subject_key_destructions`] resumes it. The pair is
//! compiled in and never an argument.

use pos_core::{
    error::CoreError, EventStore, Hash, KeyIdentityV1, KeyRegistrationOutcomeV1, KeyRegistrationV1,
    KeyRegistryStateV1, OwnerIdV1, PublicKey,
};

use super::{refusal, OWNER_SIGNING_OWNER_ID, OWNER_SIGNING_ROLE};
use crate::sqlite::SqliteStore;

impl SqliteStore {
    /// Whether the registry holds any epoch of the owner's own signing
    /// identity, including a pending or destroyed one.
    ///
    /// # Errors
    /// Returns the registry read's failure.
    pub fn owner_signing_identity_registered(&self) -> Result<bool, CoreError> {
        self.load_key_registry().map(|registry| {
            registry.is_some_and(|registry| {
                registry
                    .highest_epoch(
                        &OwnerIdV1::from_static(OWNER_SIGNING_OWNER_ID),
                        OWNER_SIGNING_ROLE,
                    )
                    .is_some()
            })
        })
    }

    /// Create the empty key registry when the store holds none, so that P1
    /// reads at owner start find one. A registry that exists is never touched.
    ///
    /// # Errors
    /// Fails closed, with a fixed message, for an unreadable registry, a stale
    /// inventory data version and a failed write.
    pub fn provision_key_registry_if_absent(&self) -> Result<(), CoreError> {
        self.staging_transaction(|store| {
            store.load_key_registry().and_then(|registry| {
                registry.map_or_else(
                    || store.save_key_registry_in_transaction(&KeyRegistryStateV1::new()),
                    |_| Ok(()),
                )
            })
        })
    }

    /// Register the owner's own signing identity at `epoch`, creating the
    /// registry when the store holds none.
    ///
    /// Registering the same epoch with the same material and public key again
    /// is [`KeyRegistrationOutcomeV1::AlreadyRegistered`].
    ///
    /// # Errors
    /// Fails closed, with a fixed message, for epoch zero, an epoch below the
    /// highest registered one, a different key at a registered epoch, material
    /// the registry already reserves, a stale inventory data version and a
    /// failed write. A failed commit may carry an unknown outcome, which stays
    /// [`CoreError::StorageOutcomeUnknown`].
    pub fn register_owner_signing_key(
        &self,
        epoch: u64,
        private_material_digest: Hash,
        public_verification_key: PublicKey,
    ) -> Result<KeyRegistrationOutcomeV1, CoreError> {
        let identity = KeyIdentityV1::new(
            OwnerIdV1::from_static(OWNER_SIGNING_OWNER_ID),
            OWNER_SIGNING_ROLE,
            epoch,
        );
        self.staging_transaction(|store| {
            store
                .load_key_registry()
                .map(|registry| registry.unwrap_or_else(KeyRegistryStateV1::new))
                .and_then(|mut registry| {
                    registry
                        .register_owner_process_key(KeyRegistrationV1::new(
                            identity,
                            private_material_digest,
                            Some(public_verification_key),
                        ))
                        .map_err(|_| refusal())
                        .map(|outcome| (registry, outcome))
                })
                .and_then(|(registry, outcome)| {
                    store
                        .save_key_registry_in_transaction(&registry)
                        .map(|()| outcome)
                })
        })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::{KeyDestructionRequestV1, KeyRoleV1};

    use super::*;
    use crate::sqlite::subject_key_staging::REFUSED;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn derived(label: &str) -> [u8; 32] {
        *blake3::hash(label.as_bytes()).as_bytes()
    }

    fn pair(epoch: u64) -> KeyIdentityV1 {
        KeyIdentityV1::new(
            OwnerIdV1::from_static("piglor-owner"),
            KeyRoleV1::TimelineIntegritySigning,
            epoch,
        )
    }

    fn register(
        store: &SqliteStore,
        epoch: u64,
        label: &str,
    ) -> Result<KeyRegistrationOutcomeV1, String> {
        store
            .register_owner_signing_key(
                epoch,
                Hash::from_bytes(derived(label)),
                PublicKey::from_bytes(derived(&format!("{label}/public"))),
            )
            .map_err(|error| error.to_string())
    }

    fn refusal() -> Result<KeyRegistrationOutcomeV1, String> {
        Err(CoreError::Storage(REFUSED.to_owned()).to_string())
    }

    #[test]
    fn the_first_registration_creates_the_registry_under_the_fixed_pair() -> TestResult {
        let store = SqliteStore::open_in_memory()?;
        assert!(store.load_key_registry()?.is_none());
        assert_eq!(
            register(&store, 1, "one"),
            Ok(KeyRegistrationOutcomeV1::Registered)
        );
        let registry = store.load_key_registry()?.ok_or("no registry")?;
        let record = registry
            .active_key(
                &OwnerIdV1::from_static("piglor-owner"),
                KeyRoleV1::TimelineIntegritySigning,
            )
            .ok_or("no owner key")?;
        assert_eq!(record.identity, pair(1));
        assert_eq!(
            record.public_verification_key,
            Some(PublicKey::from_bytes(derived("one/public")))
        );
        Ok(())
    }

    #[test]
    fn the_registered_check_sees_no_registry_then_the_pair() -> TestResult {
        let store = SqliteStore::open_in_memory()?;
        assert!(!store.owner_signing_identity_registered()?);
        register(&store, 1, "one")?;
        assert!(store.owner_signing_identity_registered()?);
        Ok(())
    }

    #[test]
    fn a_replay_is_idempotent_and_a_different_key_at_the_epoch_is_refused() -> TestResult {
        let store = SqliteStore::open_in_memory()?;
        register(&store, 1, "one")?;
        assert_eq!(
            register(&store, 1, "one"),
            Ok(KeyRegistrationOutcomeV1::AlreadyRegistered)
        );
        assert_eq!(register(&store, 1, "other"), refusal());
        Ok(())
    }

    #[test]
    fn a_stale_or_zero_epoch_is_refused_and_a_later_epoch_registers() -> TestResult {
        let store = SqliteStore::open_in_memory()?;
        register(&store, 2, "two")?;
        assert_eq!(register(&store, 1, "one"), refusal());
        assert_eq!(register(&store, 0, "zero"), refusal());
        assert_eq!(
            register(&store, 3, "three"),
            Ok(KeyRegistrationOutcomeV1::Registered)
        );
        Ok(())
    }

    #[test]
    fn the_startup_recovery_lists_the_registered_identity_when_its_destruction_is_pending(
    ) -> TestResult {
        let mut store = SqliteStore::open_in_memory()?;
        register(&store, 1, "one")?;
        assert!(store
            .pending_subject_key_destructions()?
            .signing_keys
            .is_empty());
        let request = KeyDestructionRequestV1::new(
            pair(1),
            Hash::from_bytes(derived("one")),
            Hash::from_bytes(derived("authorization")),
        );
        store.begin_key_registry_destruction(request)?;
        assert_eq!(
            store.pending_subject_key_destructions()?.signing_keys,
            vec![request]
        );
        Ok(())
    }
}
