//! `MemoryStore` adapter for the host-owned resident key records.

use std::collections::BTreeMap;

use pos_core::{
    AppendDedupScope, ConsentAppendPermit, CoreError, EntityId, ErasureErrorV1, ErasureReferenceV1,
    Event, EventDraft, EventStore, KeyIdentityV1, KeyRegistryStateV1, PreparedErasureCasV1,
    ResidentEndCauseV1, ResidentKeyRowV1, ResidentKeyStoreErrorV1, SeqRange,
    StoredErasureManifestV1, TimelineId, WallTime,
};

use super::MemoryStore;
use crate::resident_keys::person::{
    complete_row, ensure_no_row, stored_registry, ResidentRegistryV1,
};
use crate::resident_keys::{person_epochs, person_row, ResidentHostV1, ResidentRecordsV1};

/// Every resident key record of one adapter instance, by kind and key.
#[derive(Clone, Debug, Default)]
pub(super) struct MemoryResidentRecordsV1(BTreeMap<(u8, Vec<u8>), Vec<u8>>);

impl ResidentRecordsV1 for MemoryResidentRecordsV1 {
    fn value(&self, kind: u8, key: &[u8]) -> Result<Option<Vec<u8>>, ResidentKeyStoreErrorV1> {
        Ok(self.0.get(&(kind, key.to_vec())).cloned())
    }

    fn entries(&self, kind: u8) -> Result<Vec<(Vec<u8>, Vec<u8>)>, ResidentKeyStoreErrorV1> {
        Ok(self
            .0
            .range((kind, Vec::new())..)
            .take_while(|((found, _), _)| *found == kind)
            .map(|((_, key), value)| (key.clone(), value.clone()))
            .collect())
    }

    fn put(&mut self, kind: u8, key: &[u8], value: &[u8]) -> Result<(), ResidentKeyStoreErrorV1> {
        self.0.insert((kind, key.to_vec()), value.to_vec());
        Ok(())
    }

    fn remove(&mut self, kind: u8, key: &[u8]) -> Result<(), ResidentKeyStoreErrorV1> {
        self.0.remove(&(kind, key.to_vec()));
        Ok(())
    }
}

impl ResidentHostV1 for MemoryStore {
    fn erasure_manifests(
        &self,
    ) -> Result<Vec<(ErasureReferenceV1, StoredErasureManifestV1)>, ResidentKeyStoreErrorV1> {
        Ok(self
            .erasure_records
            .iter()
            .map(|(request, (digest, bytes))| {
                let manifest = StoredErasureManifestV1::from_stored(*digest, bytes.clone());
                (*request, manifest)
            })
            .collect())
    }

    fn timeline_events(&self, timeline: TimelineId) -> Result<Vec<Event>, CoreError> {
        self.collect_events_in_range(timeline, SeqRange::all())
    }
}

/// The registry as one port write leaves it.
struct MemoryResidentRegistryV1<'a> {
    store: &'a MemoryStore,
    next: Option<KeyRegistryStateV1>,
}

impl ResidentRegistryV1 for MemoryResidentRegistryV1<'_> {
    fn registry(&self) -> Result<KeyRegistryStateV1, ResidentKeyStoreErrorV1> {
        self.next
            .clone()
            .map_or_else(|| stored_registry(self.store), Ok)
    }

    fn replace_registry(
        &mut self,
        next: &KeyRegistryStateV1,
    ) -> Result<(), ResidentKeyStoreErrorV1> {
        self.store
            .ensure_key_registry_write_allowed()
            .ok()
            .ok_or(ResidentKeyStoreErrorV1::Unavailable)
            .and_then(|()| self.registry())
            .and_then(|current| {
                current
                    .validate_replacement(next)
                    .ok()
                    .ok_or(ResidentKeyStoreErrorV1::Damaged)
            })
            .map(|()| self.next = Some(next.clone()))
    }
}

impl MemoryStore {
    /// The key row of a person.
    pub(crate) fn person_key_row(
        &self,
        person: EntityId,
        epoch: Option<u64>,
    ) -> Result<Option<ResidentKeyRowV1>, CoreError> {
        person_row(&self.resident_records, person, epoch)
            .map_err(|error| CoreError::Storage(error.to_string()))
    }

    /// The highest data key epoch of every person that has a key row.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] for key records that can't be read.
    pub fn person_key_epochs(&self) -> Result<BTreeMap<EntityId, u64>, CoreError> {
        person_epochs(&self.resident_records).map_err(|error| CoreError::Storage(error.to_string()))
    }

    fn resident_read<T>(
        &self,
        read: impl FnOnce(&MemoryResidentRecordsV1, &Self) -> Result<T, ResidentKeyStoreErrorV1>,
    ) -> Result<T, ResidentKeyStoreErrorV1> {
        read(&self.resident_records, self)
    }

    /// Change a copy of the records and keep it only if every step succeeded.
    fn resident_write<T>(
        &mut self,
        write: impl FnOnce(&mut MemoryResidentRecordsV1, &Self) -> Result<T, ResidentKeyStoreErrorV1>,
    ) -> Result<T, ResidentKeyStoreErrorV1> {
        let mut records = self.resident_records.clone();
        let written = write(&mut records, self)?;
        self.resident_records = records;
        Ok(written)
    }

    /// As [`Self::resident_write`], with the key registry kept or dropped
    /// together with the records.
    fn resident_person_write<T>(
        &mut self,
        write: impl FnOnce(
            &mut MemoryResidentRecordsV1,
            &mut MemoryResidentRegistryV1<'_>,
            &Self,
        ) -> Result<T, ResidentKeyStoreErrorV1>,
    ) -> Result<T, ResidentKeyStoreErrorV1> {
        let mut records = self.resident_records.clone();
        let mut registry = MemoryResidentRegistryV1 {
            store: self,
            next: None,
        };
        let written = write(&mut records, &mut registry, self)?;
        if let Some(next) = registry.next {
            self.key_registry = Some(next);
        }
        self.resident_records = records;
        Ok(written)
    }

    /// Turn every revision of the person that `choose` answers into its
    /// tombstone and take the content of their export seals once its records
    /// are kept, and answer how many revisions there were.
    fn tombstone_person_revisions(
        &mut self,
        choose: impl FnOnce(
            &mut MemoryResidentRecordsV1,
            &mut MemoryResidentRegistryV1<'_>,
        ) -> Result<Option<EntityId>, ResidentKeyStoreErrorV1>,
    ) -> Result<usize, ResidentKeyStoreErrorV1> {
        self.resident_person_write(|records, registry, _| choose(records, registry))
            .map(|person| {
                person.map_or(0, |person| {
                    self.gateway_revisions.seals.erase_subject(person);
                    self.gateway_revisions.erase_subject(person)
                })
            })
    }

    fn resident_reading(&mut self) -> Option<WallTime> {
        self.clock.now().ok()
    }

    /// Run `apply` and, if `mutation` freezes its request, note the time with it.
    pub(super) fn with_freeze_time<T>(
        &mut self,
        mutation: &PreparedErasureCasV1,
        apply: impl FnOnce(&mut Self) -> Result<T, ErasureErrorV1>,
    ) -> Result<T, ErasureErrorV1> {
        let records = self.records_with_freeze_time(mutation)?;
        apply(self).inspect(|_| {
            if let Some(records) = records {
                self.resident_records = records;
            }
        })
    }

    /// The records as they are after `mutation`, if it freezes its request.
    fn records_with_freeze_time(
        &mut self,
        mutation: &PreparedErasureCasV1,
    ) -> Result<Option<MemoryResidentRecordsV1>, ErasureErrorV1> {
        if !crate::resident_keys::freezes(mutation) {
            return Ok(None);
        }
        let mut records = self.resident_records.clone();
        let clock = &mut self.clock;
        crate::resident_keys::note_freeze(&mut records, mutation.request(), || clock.now().ok())
            .map_err(|_| ErasureErrorV1::ReceiptCommitFailed)?;
        Ok(Some(records))
    }

    fn append_resident_ending(
        &mut self,
        timeline: TimelineId,
        draft: &EventDraft,
        room: EntityId,
        cause: ResidentEndCauseV1,
        permit: ConsentAppendPermit,
        cleanup_scope: AppendDedupScope,
    ) -> Result<Vec<Event>, CoreError> {
        let reading = self.resident_reading();
        let mut records = self.resident_records.clone();
        crate::resident_keys::note_grant_ending(
            &mut records,
            self,
            timeline,
            draft,
            room,
            cause,
            reading,
        )?;
        let events = self.append_unshared_consent_revocation(
            timeline,
            std::slice::from_ref(draft),
            permit,
            cleanup_scope,
        )?;
        self.resident_records = records;
        Ok(events)
    }
}

impl MemoryStore {
    /// Refuses a change of the record alone for a person key that has a row.
    pub(super) fn ensure_no_resident_person_row(
        &self,
        identity: KeyIdentityV1,
    ) -> Result<(), CoreError> {
        ensure_no_row(&self.resident_records, identity)
    }

    /// The resident records with a person key's row recorded as destroyed.
    pub(super) fn resident_person_row_completed(
        &self,
        identity: KeyIdentityV1,
    ) -> Result<MemoryResidentRecordsV1, ResidentKeyStoreErrorV1> {
        let mut records = self.resident_records.clone();
        complete_row(&mut records, identity).map(|()| records)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl MemoryStore {
    /// Make the stored highest time unreadable, so no new time can be noted.
    pub fn damage_resident_highest_time_for_test(&mut self) {
        let key = (crate::resident_keys::HIGHEST_TIME, Vec::new());
        self.resident_records.0.insert(key, Vec::new());
    }
}

crate::resident_keys::resident_key_store_port!(MemoryStore);

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::{
        EventId, Hash, ResidentDestructionReasonV1, ResidentGrantRefV1, ResidentHolderV1,
        ResidentKeyAssignmentV1, ResidentKeyRowV1, ResidentKeyStateV1, ResidentKeyStorePortV1,
        ResidentPersonDestructionV1,
    };

    use super::*;
    use crate::resident_keys::{GRANT_KEY, KEY};

    fn memory_key() -> ResidentKeyAssignmentV1 {
        ResidentKeyAssignmentV1::Memory {
            room: EntityId::new(),
            person: EntityId::new(),
            grant: ResidentGrantRefV1 {
                timeline: TimelineId::new(),
                event: EventId::new(),
            },
            grant_digest: Hash::from_bytes([5; 32]),
        }
    }

    #[test]
    fn a_grant_record_answers_for_its_key_alone_and_goes_with_its_row() {
        let mut store = MemoryStore::new();
        let memory = memory_key();
        let read = WallTime::from_micros(0);
        // A damaged row of another key is not read.
        assert_eq!(store.resident_records.put(KEY, &[9; 16], &[0xff]), Ok(()));
        assert_eq!(
            store.assign_resident_key([1; 16], memory, false, read),
            Ok(())
        );
        let records = |store: &MemoryStore| {
            store
                .resident_records
                .entries(GRANT_KEY)
                .map(|entries| entries.len())
        };
        assert_eq!(records(&store), Ok(1));
        assert_eq!(store.record_resident_key_lost([1; 16]), Ok(()));
        assert_eq!(store.erase_resident_key([1; 16]), Ok(()));
        assert_eq!(records(&store), Ok(0));
        // A record that names no key id is damage.
        assert_eq!(
            store.assign_resident_key([2; 16], memory, false, read),
            Ok(())
        );
        assert_eq!(records(&store), Ok(1));
        let found = store
            .resident_records
            .entries(GRANT_KEY)
            .unwrap_or_default();
        for (of_grant, _) in found {
            let short = store.resident_records.put(GRANT_KEY, &of_grant, &[2; 15]);
            assert_eq!(short, Ok(()));
        }
        assert_eq!(
            store.assign_resident_key([3; 16], memory, false, read),
            Err(ResidentKeyStoreErrorV1::Damaged)
        );
    }

    #[test]
    fn a_person_key_row_does_not_change_alone() {
        let mut store = MemoryStore::new();
        let row = ResidentKeyRowV1 {
            key_id: [1; 16],
            assignment: ResidentKeyAssignmentV1::PersonData {
                person: EntityId::new(),
                epoch: 1,
            },
            kept_out_of_copy: false,
            state: ResidentKeyStateV1::Active,
            lost: false,
            reason: None,
            highest_time_read: WallTime::from_micros(0),
        };
        let mut bytes = Vec::new();
        assert!(ciborium::into_writer(&row, &mut bytes).is_ok());
        assert_eq!(store.resident_records.put(KEY, &row.key_id, &bytes), Ok(()));
        let refused = Err(ResidentKeyStoreErrorV1::NeedsKeyRegistry);
        let reason = ResidentDestructionReasonV1::RetentionEnding(EntityId::new());
        assert_eq!(
            store.begin_resident_key_destruction(row.key_id, reason),
            refused
        );
        assert_eq!(store.finish_resident_key_destruction(row.key_id), refused);
        assert_eq!(store.record_resident_key_lost(row.key_id), refused);
        assert_eq!(store.erase_resident_key(row.key_id), refused);
        assert_eq!(store.resident_key(row.key_id), Ok(Some(row)));
    }

    #[test]
    fn a_person_key_row_without_its_registry_record_is_damage() {
        let mut store = MemoryStore::new();
        let person = EntityId::new();
        let material = Hash::from_bytes([1; 32]);
        let read = WallTime::from_micros(0);
        assert_eq!(
            store.assign_resident_person_key([1; 16], person, material, read),
            Ok(1)
        );
        store.key_registry = None;
        let destruction = ResidentPersonDestructionV1::LogEntry(material);
        let damaged = Err(ResidentKeyStoreErrorV1::Damaged);
        assert_eq!(
            store.begin_resident_person_key_destruction([1; 16], destruction),
            damaged
        );
        assert_eq!(
            store.finish_resident_person_key_destruction([1; 16]),
            damaged
        );
        assert_eq!(
            store.record_resident_person_key_lost([1; 16]),
            Err(ResidentKeyStoreErrorV1::Damaged)
        );
        assert_eq!(
            store.tombstone_resident_person_revisions([1; 16]),
            Err(ResidentKeyStoreErrorV1::Damaged)
        );
    }

    #[test]
    fn a_row_with_trailing_bytes_or_under_another_id_is_damaged() {
        let row = ResidentKeyRowV1 {
            key_id: [1; 16],
            assignment: ResidentKeyAssignmentV1::RoomSpeech {
                room: EntityId::new(),
            },
            kept_out_of_copy: false,
            state: ResidentKeyStateV1::Active,
            lost: false,
            reason: None,
            highest_time_read: WallTime::from_micros(0),
        };
        let mut bytes = Vec::new();
        assert!(ciborium::into_writer(&row, &mut bytes).is_ok());
        let trailing = [bytes.as_slice(), &[0]].concat();
        let damaged = Err(ResidentKeyStoreErrorV1::Damaged);
        for (key_id, record) in [([1; 16], trailing), ([2; 16], bytes)] {
            let mut store = MemoryStore::new();
            assert_eq!(store.resident_records.put(KEY, &key_id, &record), Ok(()));
            assert_eq!(store.resident_key(key_id).map(drop), damaged);
            assert_eq!(
                store
                    .resident_keys(ResidentHolderV1::Gateway, ResidentKeyStateV1::Active)
                    .map(drop),
                damaged
            );
        }
    }

    #[test]
    fn a_record_that_does_not_decode_is_damaged() {
        let mut store = MemoryStore::new();
        assert_eq!(store.resident_records.put(KEY, &[1; 16], &[0xff]), Ok(()));
        assert_eq!(
            store.resident_key([1; 16]),
            Err(ResidentKeyStoreErrorV1::Damaged)
        );
        assert_eq!(
            store.erase_resident_key([1; 16]),
            Err(ResidentKeyStoreErrorV1::Damaged)
        );
    }
}
