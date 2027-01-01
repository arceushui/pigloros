//! What the erasure host does with what people sealed under their own keys:
//! it hands its store the key service, reads the stored form of rows for an
//! erasure, and holds back the key step while a run has opened data.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::AtomicBool;
#[cfg(target_os = "linux")]
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pos_core::{
    CoreError, EntityId, HostTimelineReadPermitV1, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1,
    PersonSealPortV1, ServedPersonKeysPortV1, TimelineId,
};
use pos_store::person_seal::PersonKeyAtV1;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
use pos_store::sqlite::qualified_host_store::QualifiedHostStoreV1;
#[cfg(target_os = "linux")]
use pos_store::StoredRowsPageV1;
use pos_store::{memory::MemoryStore, sqlite::SqliteStore};

/// What a host store does with what a person wrote.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersonDataSupportV1 {
    /// The store writes nothing to disk.
    InMemory,
    /// The store writes to disk, sealed under the person's own key.
    Sealed,
    /// The store writes to disk and was handed no key service, so it takes no
    /// person's data.
    Refused,
}

impl PersonDataSupportV1 {
    /// The support of a database whose store has a key service when `served`.
    const fn of_database(served: bool) -> Self {
        if served {
            Self::Sealed
        } else {
            Self::Refused
        }
    }
}

/// A host store that holds what people sealed under their own keys.
pub(super) trait PersonDataStoreV1 {
    /// What the store does with a person's data.
    fn person_data_support(&self) -> PersonDataSupportV1;

    /// Hand the store the service that holds person keys, none on a host
    /// without a key file.
    fn hand_person_keys(
        &mut self,
        service: Option<Arc<dyn PersonSealPortV1>>,
    ) -> Result<(), CoreError>;

    /// Read the stored form of one page of the rows of `timeline`, from where
    /// `after` says, of at most `max_rows` rows or `max_bytes` bytes and at
    /// least one row. It takes no key.
    #[cfg(target_os = "linux")]
    fn stored_rows_page(
        &self,
        timeline: TimelineId,
        after: Option<&[u8]>,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<StoredRowsPageV1, CoreError>;

    /// The highest data key epoch of every person that has a key row.
    fn person_key_epochs(&self) -> Result<BTreeMap<EntityId, u64>, CoreError>;

    /// The Timelines whose name starts with `prefix`, frozen ones included.
    fn timeline_ids_with_name_prefix(
        &self,
        permit: &HostTimelineReadPermitV1,
        prefix: &str,
    ) -> Result<Vec<TimelineId>, CoreError>;

    /// The owner recorded for `timeline`, also for a frozen one.
    fn recorded_timeline_owner(
        &self,
        permit: &HostTimelineReadPermitV1,
        timeline: TimelineId,
    ) -> Result<Option<EntityId>, CoreError>;

    /// The person key `timeline` is written under, also for a frozen one.
    fn timeline_person_key(
        &self,
        permit: &HostTimelineReadPermitV1,
        timeline: TimelineId,
    ) -> Result<Option<PersonKeyAtV1>, CoreError>;

    /// The keyed digest that stands for a room request's plain digest, and the
    /// epoch of the key it is made with.
    fn room_request_mac(
        &self,
        person: EntityId,
        epoch: Option<u64>,
        digest: &[u8; 32],
    ) -> Result<(u64, [u8; 32]), CoreError>;
}

impl PersonDataStoreV1 for SqliteStore {
    fn person_data_support(&self) -> PersonDataSupportV1 {
        PersonDataSupportV1::of_database(self.person_keys().is_some())
    }

    fn hand_person_keys(
        &mut self,
        service: Option<Arc<dyn PersonSealPortV1>>,
    ) -> Result<(), CoreError> {
        self.serve_person_keys(service)
    }

    #[cfg(target_os = "linux")]
    fn stored_rows_page(
        &self,
        timeline: TimelineId,
        after: Option<&[u8]>,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<StoredRowsPageV1, CoreError> {
        self.stored_rows_page(timeline, after, max_rows, max_bytes)
    }

    fn person_key_epochs(&self) -> Result<BTreeMap<EntityId, u64>, CoreError> {
        self.person_key_epochs()
    }

    fn timeline_ids_with_name_prefix(
        &self,
        permit: &HostTimelineReadPermitV1,
        prefix: &str,
    ) -> Result<Vec<TimelineId>, CoreError> {
        self.timeline_ids_with_name_prefix(permit, prefix)
    }

    fn recorded_timeline_owner(
        &self,
        permit: &HostTimelineReadPermitV1,
        timeline: TimelineId,
    ) -> Result<Option<EntityId>, CoreError> {
        self.recorded_timeline_owner(permit, timeline)
    }

    fn timeline_person_key(
        &self,
        permit: &HostTimelineReadPermitV1,
        timeline: TimelineId,
    ) -> Result<Option<PersonKeyAtV1>, CoreError> {
        self.timeline_person_key(permit, timeline)
    }

    fn room_request_mac(
        &self,
        person: EntityId,
        epoch: Option<u64>,
        digest: &[u8; 32],
    ) -> Result<(u64, [u8; 32]), CoreError> {
        self.room_request_mac(person, epoch, digest)
    }
}

impl PersonDataStoreV1 for MemoryStore {
    fn person_data_support(&self) -> PersonDataSupportV1 {
        PersonDataSupportV1::InMemory
    }

    fn hand_person_keys(
        &mut self,
        service: Option<Arc<dyn PersonSealPortV1>>,
    ) -> Result<(), CoreError> {
        self.serve_person_keys(service)
    }

    #[cfg(target_os = "linux")]
    fn stored_rows_page(
        &self,
        timeline: TimelineId,
        after: Option<&[u8]>,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<StoredRowsPageV1, CoreError> {
        self.stored_rows_page(timeline, after, max_rows, max_bytes)
    }

    fn person_key_epochs(&self) -> Result<BTreeMap<EntityId, u64>, CoreError> {
        self.person_key_epochs()
    }

    fn timeline_ids_with_name_prefix(
        &self,
        permit: &HostTimelineReadPermitV1,
        prefix: &str,
    ) -> Result<Vec<TimelineId>, CoreError> {
        self.timeline_ids_with_name_prefix(permit, prefix)
    }

    fn recorded_timeline_owner(
        &self,
        permit: &HostTimelineReadPermitV1,
        timeline: TimelineId,
    ) -> Result<Option<EntityId>, CoreError> {
        self.recorded_timeline_owner(permit, timeline)
    }

    fn timeline_person_key(
        &self,
        permit: &HostTimelineReadPermitV1,
        timeline: TimelineId,
    ) -> Result<Option<PersonKeyAtV1>, CoreError> {
        self.timeline_person_key(permit, timeline)
    }

    fn room_request_mac(
        &self,
        person: EntityId,
        epoch: Option<u64>,
        digest: &[u8; 32],
    ) -> Result<(u64, [u8; 32]), CoreError> {
        self.room_request_mac(person, epoch, digest)
    }
}

/// The view of an installed owner store takes no key service.
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
impl PersonDataStoreV1 for QualifiedHostStoreV1 {
    fn person_data_support(&self) -> PersonDataSupportV1 {
        PersonDataSupportV1::Refused
    }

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

    #[cfg(target_os = "linux")]
    fn stored_rows_page(
        &self,
        timeline: TimelineId,
        after: Option<&[u8]>,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<StoredRowsPageV1, CoreError> {
        self.stored_rows_page(timeline, after, max_rows, max_bytes)
    }

    fn person_key_epochs(&self) -> Result<BTreeMap<EntityId, u64>, CoreError> {
        self.person_key_epochs()
    }

    fn timeline_ids_with_name_prefix(
        &self,
        permit: &HostTimelineReadPermitV1,
        prefix: &str,
    ) -> Result<Vec<TimelineId>, CoreError> {
        self.timeline_ids_with_name_prefix(permit, prefix)
    }

    fn recorded_timeline_owner(
        &self,
        permit: &HostTimelineReadPermitV1,
        timeline: TimelineId,
    ) -> Result<Option<EntityId>, CoreError> {
        self.recorded_timeline_owner(permit, timeline)
    }

    fn timeline_person_key(
        &self,
        permit: &HostTimelineReadPermitV1,
        timeline: TimelineId,
    ) -> Result<Option<PersonKeyAtV1>, CoreError> {
        self.timeline_person_key(permit, timeline)
    }

    fn room_request_mac(
        &self,
        _person: EntityId,
        _epoch: Option<u64>,
        _digest: &[u8; 32],
    ) -> Result<(u64, [u8; 32]), CoreError> {
        Err(CoreError::Storage(
            "the owner store view takes no person key service".to_owned(),
        ))
    }
}

/// The owner id that the person keys of `person` are registered under.
pub(super) fn person_owner(person: EntityId) -> Option<OwnerIdV1> {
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

/// Whether the key that a row names, `person`'s of `epoch`, is one of
/// `erased`'s that is destroyed.
#[cfg(target_os = "linux")]
pub(super) fn erased_key_destroyed(
    registry: Option<&KeyRegistryStateV1>,
    erased: EntityId,
    (person, epoch): (EntityId, u64),
) -> bool {
    person == erased && person_key_destroyed(registry, person, epoch)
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

/// What a run holds opened data of: one Timeline, or what is under one
/// person's key.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum OpenedDataV1 {
    Timeline(TimelineId),
    Person(EntityId),
}

/// The stop flags of the runs that hold opened data of each of them.
type HeldDataV1 = BTreeMap<OpenedDataV1, Vec<Arc<AtomicBool>>>;

/// The Timelines and persons whose opened data a run holds in memory.
#[derive(Clone, Default)]
pub(super) struct OpenedDataHoldsV1(Arc<Mutex<HeldDataV1>>);

impl OpenedDataHoldsV1 {
    fn held(&self) -> MutexGuard<'_, HeldDataV1> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count one more run that holds opened data of `timeline` and stops
    /// when `stop` is set.
    pub(super) fn hold(&self, timeline: TimelineId, stop: Arc<AtomicBool>) -> OpenedDataHoldV1 {
        self.hold_data(OpenedDataV1::Timeline(timeline), stop)
    }

    /// Count one more run that holds data opened under `person`'s key and
    /// stops when `stop` is set.
    pub(super) fn hold_person(&self, person: EntityId, stop: Arc<AtomicBool>) -> OpenedDataHoldV1 {
        self.hold_data(OpenedDataV1::Person(person), stop)
    }

    fn hold_data(&self, data: OpenedDataV1, stop: Arc<AtomicBool>) -> OpenedDataHoldV1 {
        self.held().entry(data).or_default().push(Arc::clone(&stop));
        OpenedDataHoldV1 {
            holds: self.clone(),
            data,
            stop,
        }
    }

    /// Tell every run that holds opened data of one of `timelines`, or data
    /// under the key of `owner`, to stop. Returns whether there is such a run.
    #[cfg(target_os = "linux")]
    pub(super) fn ask_to_stop(&self, timelines: &[TimelineId], owner: OwnerIdV1) -> bool {
        let asked = self
            .held()
            .iter()
            .filter(|(data, _)| match data {
                OpenedDataV1::Timeline(timeline) => timelines.contains(timeline),
                OpenedDataV1::Person(person) => person_owner(*person) == Some(owner),
            })
            .flat_map(|(_, runs)| runs)
            .map(|stop| stop.store(true, Ordering::SeqCst))
            .count();
        asked > 0
    }

    fn release(&self, data: OpenedDataV1, stop: &Arc<AtomicBool>) {
        let mut held = self.held();
        let mut runs = held.remove(&data).unwrap_or_default();
        let position = runs.iter().position(|run| Arc::ptr_eq(run, stop));
        let released = position.map(|position| runs.swap_remove(position));
        drop(released);
        if !runs.is_empty() {
            held.insert(data, runs);
        }
    }
}

/// What a run keeps while it has opened data of one Timeline, or under one
/// person's key, in memory.
///
/// While it lives, an erasure that takes the Timeline, or a key step of the
/// person, records the person key as pending, leaves the key in its key file
/// and sets the run's stop flag. Dropping it releases that.
pub struct OpenedDataHoldV1 {
    holds: OpenedDataHoldsV1,
    data: OpenedDataV1,
    stop: Arc<AtomicBool>,
}

/// The debug form shows neither a Timeline nor a person.
impl fmt::Debug for OpenedDataHoldV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenedDataHoldV1")
            .finish_non_exhaustive()
    }
}

impl Drop for OpenedDataHoldV1 {
    fn drop(&mut self) {
        self.holds.release(self.data, &self.stop);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use pos_core::{CanonicalBytes, ErasureContainmentGateV1, EventDraft, EventStore as _, Kind};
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
    fn only_a_destroyed_key_of_the_erased_person_counts_for_a_row() -> TestResult {
        let erased = EntityId::new();
        let other = EntityId::new();
        let destroyed = registry(erased, true)?;
        let active = registry(erased, false)?;
        let others = registry(other, true)?;
        let counts = |held: &KeyRegistryStateV1, person| {
            erased_key_destroyed(Some(held), erased, (person, 1))
        };
        assert!(counts(&destroyed, erased));
        assert!(!counts(&active, erased));
        assert!(!counts(&others, other));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_timeline_is_held_until_its_last_hold_is_dropped() -> TestResult {
        let holds = OpenedDataHoldsV1::default();
        let timeline = TimelineId::new();
        let owner = person_owner(EntityId::new()).ok_or("no owner")?;
        let others = [TimelineId::new()];
        let both = [others[0], timeline];
        assert!(!holds.ask_to_stop(&both, owner));
        let stops = [Arc::<AtomicBool>::default(), Arc::default()];
        let first = holds.hold(timeline, Arc::clone(&stops[0]));
        let second = holds.hold(timeline, Arc::clone(&stops[1]));
        assert!(!holds.ask_to_stop(&others, owner));
        assert!(!stops[0].load(Ordering::SeqCst));
        assert!(holds.ask_to_stop(&both, owner));
        assert!(stops.iter().all(|stop| stop.load(Ordering::SeqCst)));
        drop(first);
        assert!(holds.ask_to_stop(&both, owner));
        assert_eq!(format!("{second:?}"), "OpenedDataHoldV1 { .. }");
        drop(second);
        assert!(!holds.ask_to_stop(&both, owner));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_person_is_held_for_their_own_key_step_until_the_hold_is_dropped() -> TestResult {
        let holds = OpenedDataHoldsV1::default();
        let person = EntityId::new();
        let owner = person_owner(person).ok_or("no owner")?;
        let other = person_owner(EntityId::new()).ok_or("no owner")?;
        let stop = Arc::<AtomicBool>::default();
        let hold = holds.hold_person(person, Arc::clone(&stop));
        assert!(!holds.ask_to_stop(&[TimelineId::new()], other));
        assert!(!stop.load(Ordering::SeqCst));
        assert!(holds.ask_to_stop(&[], owner));
        assert!(stop.load(Ordering::SeqCst));
        drop(hold);
        assert!(!holds.ask_to_stop(&[], owner));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_host_store_shows_its_stored_rows() -> Result<(), CoreError> {
        let mut store = MemoryStore::new();
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        let timeline = store.create_timeline("clear")?;
        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new("test.event"),
            CanonicalBytes::from_vec(vec![1]),
        );
        store.append(timeline.id(), &[draft])?;
        let page = PersonDataStoreV1::stored_rows_page(&store, timeline.id(), None, 1, 1)?;
        assert_eq!(page.next, None);
        assert!(page.clear);
        assert!(page.keys.is_empty());
        // A Timeline with no row holds nothing in clear.
        let empty = PersonDataStoreV1::stored_rows_page(&store, TimelineId::new(), None, 1, 1)?;
        assert!(!empty.clear);
        Ok(())
    }

    /// The service a store is handed is the one its writes use.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_store_seals_with_the_key_service_it_is_handed() -> Result<(), CoreError> {
        seals_with_the_handed_service(&mut MemoryStore::new())?;
        seals_with_the_handed_service(&mut SqliteStore::open_in_memory()?)
    }

    #[cfg(target_os = "linux")]
    fn seals_with_the_handed_service<S>(store: &mut S) -> Result<(), CoreError>
    where
        S: pos_core::EventStore + PersonDataStoreV1,
    {
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        store.hand_person_keys(pos_store::person_seal_test_support::initial_person_keys())?;
        let meta = pos_core::TimelineMeta::root_owned("owned", EntityId::new());
        let owned = store.create_timeline_with_meta(meta)?.id();
        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new("test.event"),
            CanonicalBytes::from_vec(vec![1]),
        );
        store.append(owned, std::slice::from_ref(&draft))?;
        store.hand_person_keys(None)?;
        assert!(store.append(owned, &[draft]).is_err());
        Ok(())
    }

    #[test]
    fn a_database_takes_person_data_only_with_a_key_service() -> Result<(), CoreError> {
        let memory = MemoryStore::new();
        assert_eq!(memory.person_data_support(), PersonDataSupportV1::InMemory);
        let mut database = SqliteStore::open_in_memory()?;
        assert_eq!(database.person_data_support(), PersonDataSupportV1::Sealed);
        database.hand_person_keys(None)?;
        assert_eq!(database.person_data_support(), PersonDataSupportV1::Refused);
        Ok(())
    }

    #[test]
    fn a_host_store_is_handed_the_key_service_or_none() -> Result<(), CoreError> {
        MemoryStore::new().hand_person_keys(None)?;
        SqliteStore::open_in_memory()?.hand_person_keys(None)
    }
}
