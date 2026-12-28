//! What the erasure host does with what people sealed under their own keys:
//! it hands its store the key service, reads the stored form of rows for an
//! erasure, and holds back the key step while a run has opened data.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pos_core::{
    CoreError, EntityId, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1, PersonSealPortV1,
    ServedPersonKeysPortV1, TimelineId,
};
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
use pos_store::sqlite::qualified_host_store::QualifiedHostStoreV1;
use pos_store::{memory::MemoryStore, sqlite::SqliteStore};

/// What one page of the stored rows of a Timeline holds.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub(super) struct StoredRowsPageV1 {
    /// Where the next page starts, none after the last.
    pub(super) next: Option<Vec<u8>>,
    /// Whether a row of the page holds content in clear, or a table that isn't
    /// written for a person has a row of the Timeline.
    pub(super) clear: bool,
    /// The person and epoch of each key that a sealed row of the page names.
    pub(super) keys: Vec<(EntityId, u64)>,
}

/// A host store that holds what people sealed under their own keys.
pub(super) trait PersonDataStoreV1 {
    /// Hand the store the service that holds person keys, none on a host
    /// without a key file.
    fn hand_person_keys(
        &mut self,
        service: Option<Arc<dyn PersonSealPortV1>>,
    ) -> Result<(), CoreError>;

    /// Read the stored form of one page of the rows of `timeline`, from where
    /// `_after` says, of at most `_max_rows` rows or `_max_bytes` bytes and at
    /// least one row. No store shows its stored rows yet, so every Timeline
    /// reads as holding clear content, and no erasure claims it is gone.
    #[cfg(target_os = "linux")]
    fn stored_rows_page(
        &self,
        _timeline: TimelineId,
        _after: Option<&[u8]>,
        _max_rows: usize,
        _max_bytes: usize,
    ) -> Result<StoredRowsPageV1, CoreError> {
        Ok(StoredRowsPageV1 {
            next: None,
            clear: true,
            keys: Vec::new(),
        })
    }
}

impl PersonDataStoreV1 for SqliteStore {
    fn hand_person_keys(
        &mut self,
        service: Option<Arc<dyn PersonSealPortV1>>,
    ) -> Result<(), CoreError> {
        self.serve_person_keys(service)
    }
}

impl PersonDataStoreV1 for MemoryStore {
    fn hand_person_keys(
        &mut self,
        service: Option<Arc<dyn PersonSealPortV1>>,
    ) -> Result<(), CoreError> {
        self.serve_person_keys(service)
    }
}

/// The view of an installed owner store takes no key service.
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
impl PersonDataStoreV1 for QualifiedHostStoreV1 {
    fn hand_person_keys(
        &mut self,
        service: Option<Arc<dyn PersonSealPortV1>>,
    ) -> Result<(), CoreError> {
        service.map_or(Ok(()), |_| {
            Err(CoreError::Storage(
                "the owner store view takes no person key service".to_owned(),
            ))
        })
    }
}

/// The owner id that the person keys of `person` are registered under.
fn person_owner(person: EntityId) -> Option<OwnerIdV1> {
    pos_crypto::subject_key::subject_owner_id(person)
        .ok()
        .and_then(|owner| OwnerIdV1::new(owner).ok())
}

/// Whether the registry holds the tombstone of `person`'s key of `epoch`.
#[cfg(target_os = "linux")]
pub(super) fn person_key_destroyed(
    registry: Option<&KeyRegistryStateV1>,
    person: EntityId,
    epoch: u64,
) -> bool {
    registry
        .zip(person_owner(person))
        .is_some_and(|(registry, owner)| {
            let identity =
                pos_core::KeyIdentityV1::new(owner, KeyRoleV1::SubjectDataEncryption, epoch);
            registry.tombstone(identity).is_some()
        })
}

/// Whether every person key that the registry holds of `person` is destroyed,
/// which it is when the registry holds none.
pub(super) fn person_keys_destroyed(
    registry: Option<&KeyRegistryStateV1>,
    person: EntityId,
) -> bool {
    registry
        .zip(person_owner(person))
        .is_none_or(|(registry, owner)| {
            registry
                .key_records()
                .map(|record| record.identity)
                .filter(|identity| {
                    identity.role == KeyRoleV1::SubjectDataEncryption && identity.owner_id == owner
                })
                .all(|identity| registry.tombstone(identity).is_some())
        })
}

/// How many runs hold opened data of each Timeline.
type HeldTimelinesV1 = BTreeMap<TimelineId, usize>;

/// The Timelines whose opened data a run holds in memory.
#[derive(Clone, Default)]
pub(super) struct OpenedDataHoldsV1(Arc<Mutex<HeldTimelinesV1>>);

impl OpenedDataHoldsV1 {
    fn held(&self) -> MutexGuard<'_, HeldTimelinesV1> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count one more run that holds opened data of `timeline`.
    pub(super) fn hold(&self, timeline: TimelineId) -> OpenedDataHoldV1 {
        *self.held().entry(timeline).or_default() += 1;
        OpenedDataHoldV1 {
            holds: self.clone(),
            timeline,
        }
    }

    /// Whether a run holds opened data of one of `timelines`.
    #[cfg(target_os = "linux")]
    pub(super) fn holds_any(&self, timelines: &[TimelineId]) -> bool {
        let held = self.held();
        timelines.iter().any(|timeline| held.contains_key(timeline))
    }

    fn release(&self, timeline: TimelineId) {
        let mut held = self.held();
        let runs = held.remove(&timeline).unwrap_or_default();
        if runs > 1 {
            held.insert(timeline, runs - 1);
        }
    }
}

/// What a run keeps while it has opened data of one Timeline in memory.
///
/// While it lives, an erasure that takes the Timeline records its person key
/// as pending and leaves the key in its key file. Dropping it releases that.
pub struct OpenedDataHoldV1 {
    holds: OpenedDataHoldsV1,
    timeline: TimelineId,
}

/// The debug form shows no Timeline.
impl fmt::Debug for OpenedDataHoldV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenedDataHoldV1")
            .finish_non_exhaustive()
    }
}

impl Drop for OpenedDataHoldV1 {
    fn drop(&mut self) {
        self.holds.release(self.timeline);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use pos_core::{Hash, KeyDestructionRequestV1, KeyIdentityV1, KeyRegistrationV1};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A registry in which `person` holds the key of epoch 1, destroyed or not.
    fn registry(
        person: EntityId,
        destroyed: bool,
    ) -> Result<KeyRegistryStateV1, Box<dyn std::error::Error>> {
        let owner = person_owner(person).ok_or("no owner")?;
        let identity = KeyIdentityV1::new(owner, KeyRoleV1::SubjectDataEncryption, 1);
        let material = Hash::from_bytes([1; 32]);
        let mut registry = KeyRegistryStateV1::new();
        registry.register_key(KeyRegistrationV1::new(identity, material, None))?;
        if destroyed {
            let request =
                KeyDestructionRequestV1::new(identity, material, Hash::from_bytes([2; 32]));
            registry.begin_key_destruction(request)?;
            registry.complete_key_destruction(request, pos_core::deletion_receipt(&request))?;
        }
        Ok(registry)
    }

    #[test]
    fn a_person_key_is_destroyed_only_with_its_tombstone() -> TestResult {
        let person = EntityId::new();
        let active = registry(person, false)?;
        let destroyed = registry(person, true)?;
        assert!(!person_keys_destroyed(Some(&active), person));
        assert!(person_keys_destroyed(Some(&destroyed), person));
        // Another person's keys don't count, and without a registry there is none.
        assert!(person_keys_destroyed(Some(&active), EntityId::new()));
        assert!(person_keys_destroyed(None, person));
        #[cfg(target_os = "linux")]
        {
            assert!(!person_key_destroyed(Some(&active), person, 1));
            assert!(person_key_destroyed(Some(&destroyed), person, 1));
            assert!(!person_key_destroyed(Some(&destroyed), person, 2));
            assert!(!person_key_destroyed(None, person, 1));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_timeline_is_held_until_its_last_hold_is_dropped() {
        let holds = OpenedDataHoldsV1::default();
        let timeline = TimelineId::new();
        let others = [TimelineId::new()];
        let both = [others[0], timeline];
        assert!(!holds.holds_any(&both));
        let first = holds.hold(timeline);
        let second = holds.hold(timeline);
        assert!(holds.holds_any(&both));
        assert!(!holds.holds_any(&others));
        drop(first);
        assert!(holds.holds_any(&both));
        assert_eq!(format!("{second:?}"), "OpenedDataHoldV1 { .. }");
        drop(second);
        assert!(!holds.holds_any(&both));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_store_shows_no_stored_rows_yet() -> Result<(), CoreError> {
        let page = MemoryStore::new().stored_rows_page(TimelineId::new(), None, 1, 1)?;
        assert_eq!(page.next, None);
        assert!(page.clear);
        assert!(page.keys.is_empty());
        Ok(())
    }

    #[test]
    fn a_host_store_is_handed_the_key_service_or_none() -> Result<(), CoreError> {
        MemoryStore::new().hand_person_keys(None)?;
        SqliteStore::open_in_memory()?.hand_person_keys(None)
    }
}
