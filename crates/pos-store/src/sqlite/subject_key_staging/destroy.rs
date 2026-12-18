#![cfg(any(test, feature = "test-support"))]
//! The owner `destroy` marking: every live subject key becomes
//! `DestructionPending` in one transaction.

use pos_core::{
    error::CoreError, Hash, KeyDestructionRequestV1, KeyIdentityV1, KeyRegistryErrorV1,
    KeyRegistryStateV1, KeyRoleV1, OwnerIdV1,
};

use super::{refusal, subject_owner};
use crate::sqlite::owner_store_adapters::DESTROY_AUTHORIZATION_CONFLICT;
use crate::sqlite::SqliteStore;

/// The domain of the retry identity of one epoch's destruction.
const AUTHORIZATION_DOMAIN: &[u8] = b"pigloros/owner-destroy/v1\0";

/// The authorization digest of the destruction of `identity`: the domain, the
/// owner id, the epoch in eight big-endian bytes and the material digest.
pub(in crate::sqlite) fn authorization_digest(
    identity: &KeyIdentityV1,
    material_digest: &Hash,
) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(AUTHORIZATION_DOMAIN);
    hasher.update(identity.owner_id.as_str().as_bytes());
    hasher.update(&identity.epoch.to_be_bytes());
    hasher.update(material_digest.as_bytes());
    Hash::from_bytes(*hasher.finalize().as_bytes())
}

/// The destruction request of every `SubjectDataEncryption` key of `owner`
/// whose material is not destroyed. The registry keeps its records in a
/// `BTreeMap` keyed by owner, role and epoch, so one owner and role come in
/// ascending epoch order.
fn live_requests(registry: &KeyRegistryStateV1, owner: OwnerIdV1) -> Vec<KeyDestructionRequestV1> {
    registry
        .key_records()
        .filter(|record| {
            record.identity.owner_id == owner
                && record.identity.role == KeyRoleV1::SubjectDataEncryption
        })
        .filter_map(|record| {
            record.private_material_digest.map(|digest| {
                KeyDestructionRequestV1::new(
                    record.identity,
                    digest,
                    authorization_digest(&record.identity, &digest),
                )
            })
        })
        .collect()
}

/// Begin the destruction of every request, refusing an empty set and telling
/// a pending request of another authorization from any other refusal.
fn mark_all(
    registry: &mut KeyRegistryStateV1,
    requests: &[KeyDestructionRequestV1],
) -> Result<(), CoreError> {
    if requests.is_empty() {
        return Err(refusal());
    }
    requests.iter().try_for_each(|request| {
        registry
            .begin_key_destruction(*request)
            .map(drop)
            .map_err(|error| match error {
                KeyRegistryErrorV1::DestructionAuthorizationMismatch => {
                    CoreError::Storage(DESTROY_AUTHORIZATION_CONFLICT.to_owned())
                }
                _ => refusal(),
            })
    })
}

impl SqliteStore {
    /// Move every live `SubjectDataEncryption` key of `owner_id` to
    /// `DestructionPending` in one `BEGIN IMMEDIATE`, and return the request
    /// of each, in ascending epoch order.
    ///
    /// Each request carries the owner destroy authorization digest, so a
    /// repeated call recomputes the same requests and an epoch that is already
    /// pending stays as it is.
    ///
    /// # Errors
    /// Fails closed, with a fixed message, for an `owner_id` that is not a
    /// subject owner, an owner with no live key, an absent or unreadable registry, a
    /// stale inventory data version and a failed write. A pending request that
    /// another authorization recorded fails with
    /// [`DESTROY_AUTHORIZATION_CONFLICT`]. Nothing is marked
    /// after a failure. A failed commit may carry an unknown outcome, which
    /// stays [`CoreError::StorageOutcomeUnknown`].
    pub fn begin_subject_key_destructions(
        &self,
        owner_id: &str,
    ) -> Result<Vec<KeyDestructionRequestV1>, CoreError> {
        subject_owner(owner_id).and_then(|owner| {
            self.staging_transaction(|store| {
                store
                    .available_subject_registry()
                    .and_then(|mut registry| {
                        let requests = live_requests(&registry, owner);
                        mark_all(&mut registry, &requests).map(|()| (registry, requests))
                    })
                    .and_then(|(registry, requests)| {
                        store
                            .save_key_registry_in_transaction(&registry)
                            .map(|()| requests)
                    })
            })
        })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::{EventStore, KeyRegistrationV1};

    use super::*;
    use crate::sqlite::subject_key_staging::REFUSED;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const OWNER: &str = "subject:00000000000000000000000000000001";
    const OTHER: &str = "subject:00000000000000000000000000000002";

    fn identity(owner_id: &str, epoch: u64) -> Result<KeyIdentityV1, Box<dyn std::error::Error>> {
        Ok(KeyIdentityV1::new(
            OwnerIdV1::new(owner_id)?,
            KeyRoleV1::SubjectDataEncryption,
            epoch,
        ))
    }

    fn material(seed: u8) -> Hash {
        Hash::from_bytes([seed; 32])
    }

    fn store_with(keys: &[(&str, u64, u8)]) -> Result<SqliteStore, Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open_in_memory()?;
        let mut registry = KeyRegistryStateV1::new();
        for &(owner_id, epoch, seed) in keys {
            registry.register_key(KeyRegistrationV1::new(
                identity(owner_id, epoch)?,
                material(seed),
                None,
            ))?;
        }
        store.save_key_registry(&registry)?;
        Ok(store)
    }

    fn registry_of(store: &SqliteStore) -> Result<KeyRegistryStateV1, Box<dyn std::error::Error>> {
        Ok(store.load_key_registry()?.ok_or("no registry")?)
    }

    fn pending(
        store: &SqliteStore,
    ) -> Result<Vec<KeyDestructionRequestV1>, Box<dyn std::error::Error>> {
        let mut pending: Vec<KeyDestructionRequestV1> =
            registry_of(store)?.pending_destruction_requests().collect();
        pending.sort_by_key(|request| (request.identity.owner_id, request.identity.epoch));
        Ok(pending)
    }

    fn expected_digest(owner_id: &str, epoch: u64, seed: u8) -> Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"pigloros/owner-destroy/v1\0");
        hasher.update(owner_id.as_bytes());
        hasher.update(&epoch.to_be_bytes());
        hasher.update(&[seed; 32]);
        Hash::from_bytes(*hasher.finalize().as_bytes())
    }

    fn request(owner_id: &str, epoch: u64, seed: u8) -> Result<KeyDestructionRequestV1, String> {
        identity(owner_id, epoch)
            .map(|identity| {
                KeyDestructionRequestV1::new(
                    identity,
                    material(seed),
                    expected_digest(owner_id, epoch, seed),
                )
            })
            .map_err(|error| error.to_string())
    }

    fn refused() -> Result<Vec<KeyDestructionRequestV1>, String> {
        Err(CoreError::Storage(REFUSED.to_owned()).to_string())
    }

    fn marked(store: &SqliteStore, owner_id: &str) -> Result<Vec<KeyDestructionRequestV1>, String> {
        store
            .begin_subject_key_destructions(owner_id)
            .map_err(|error| error.to_string())
    }

    #[test]
    fn every_live_epoch_becomes_pending_with_its_digest_in_ascending_order() -> TestResult {
        let store = store_with(&[
            (OWNER, 1, 11),
            (OWNER, 2, 12),
            (OWNER, 3, 13),
            (OTHER, 1, 21),
        ])?;
        assert_eq!(
            marked(&store, OWNER),
            Ok(vec![
                request(OWNER, 1, 11)?,
                request(OWNER, 2, 12)?,
                request(OWNER, 3, 13)?,
            ])
        );
        assert_eq!(
            pending(&store)?,
            vec![
                request(OWNER, 1, 11)?,
                request(OWNER, 2, 12)?,
                request(OWNER, 3, 13)?,
            ]
        );
        let registry = registry_of(&store)?;
        assert!(registry
            .active_key(&OwnerIdV1::new(OWNER)?, KeyRoleV1::SubjectDataEncryption)
            .is_none());
        assert!(registry
            .active_key(&OwnerIdV1::new(OTHER)?, KeyRoleV1::SubjectDataEncryption)
            .is_some());
        Ok(())
    }

    #[test]
    fn a_repeated_call_returns_the_same_requests_and_changes_nothing() -> TestResult {
        let store = store_with(&[(OWNER, 1, 11), (OWNER, 2, 12)])?;
        let first = marked(&store, OWNER)?;
        let before = pending(&store)?;
        assert_eq!(marked(&store, OWNER), Ok(first));
        assert_eq!(pending(&store)?, before);
        Ok(())
    }

    #[test]
    fn a_destroyed_epoch_is_not_marked_again() -> TestResult {
        let mut store = store_with(&[(OWNER, 1, 11), (OWNER, 2, 12)])?;
        store.destroy_subject_key(OWNER, 1)?;
        assert_eq!(marked(&store, OWNER), Ok(vec![request(OWNER, 2, 12)?]));
        Ok(())
    }

    #[test]
    fn an_owner_without_a_live_key_or_a_non_subject_owner_is_refused() -> TestResult {
        let mut store = store_with(&[(OWNER, 1, 11)])?;
        assert_eq!(marked(&store, OTHER), refused());
        assert_eq!(marked(&store, "piglor-owner"), refused());
        store.destroy_subject_key(OWNER, 1)?;
        assert_eq!(marked(&store, OWNER), refused());
        Ok(())
    }

    #[test]
    fn a_pending_request_of_another_authorization_refuses_and_marks_nothing() -> TestResult {
        let mut store = store_with(&[(OWNER, 1, 11), (OWNER, 2, 12)])?;
        store.begin_key_registry_destruction(KeyDestructionRequestV1::new(
            identity(OWNER, 2)?,
            material(12),
            material(200),
        ))?;
        let before = pending(&store)?;
        assert_eq!(before.len(), 1);
        assert_eq!(
            marked(&store, OWNER),
            Err(CoreError::Storage(DESTROY_AUTHORIZATION_CONFLICT.to_owned()).to_string())
        );
        assert_eq!(pending(&store)?, before);
        Ok(())
    }
}
