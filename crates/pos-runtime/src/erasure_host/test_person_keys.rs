//! Person keys without a key file, for tests of Gateway revisions.

use std::sync::Arc;

use pos_core::{
    EntityId, Hash, ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyFilePortV1,
    ResidentKeyRemovalErrorV1, ResidentKeyStateV1, ResidentKeyStoreErrorV1,
    ResidentPersonDestructionV1, ResidentPersonKeyRemovalV1, ResidentPersonRowErrorV1,
    ResidentPersonRowKeyV1,
};
use pos_crypto::person_record::{PersonKeyV1, PersonRowV1};
use pos_crypto::resident::keys::ResidentKeyV1;
use zeroize::Zeroizing;

use super::ErasureExecutionHostV1;

/// A key file that has a key for every key id, derived from the id.
pub(super) struct DerivedKeyFileV1;

fn derived(key_id: [u8; 16]) -> Result<ResidentKeyV1, ResidentPersonRowErrorV1> {
    ResidentKeyV1::new(key_id, *blake3::hash(&key_id).as_bytes())
        .or(Err(ResidentPersonRowErrorV1::Unavailable))
}

impl ResidentKeyFilePortV1 for DerivedKeyFileV1 {
    fn remove_person_key(
        &self,
        _removal: &ResidentPersonKeyRemovalV1,
    ) -> Result<(), ResidentKeyRemovalErrorV1> {
        Ok(())
    }

    fn seal_person_row(
        &self,
        row: &ResidentPersonRowKeyV1,
        content: &[u8],
    ) -> Result<Vec<u8>, ResidentPersonRowErrorV1> {
        derived(row.key_id).and_then(|key| {
            let key = PersonKeyV1 {
                key: &key,
                person: row.person,
                epoch: row.epoch,
            };
            PersonRowV1::encrypt(key, row.revision, content)
                .map(|sealed| sealed.as_bytes().to_vec())
                .or(Err(ResidentPersonRowErrorV1::Unavailable))
        })
    }

    fn open_person_row(
        &self,
        row: &ResidentPersonRowKeyV1,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ResidentPersonRowErrorV1> {
        derived(row.key_id).and_then(|key| {
            let key = PersonKeyV1 {
                key: &key,
                person: row.person,
                epoch: row.epoch,
            };
            PersonRowV1::from_bytes(sealed)
                .and_then(|sealed| sealed.decrypt(key, row.revision))
                .or(Err(ResidentPersonRowErrorV1::Refused))
        })
    }
}

impl ErasureExecutionHostV1 {
    /// Bind a key file for tests and see that `person` has an active person
    /// key, assigning one if they have none.
    ///
    /// The assignment skips the erasure authority, which a store without an
    /// erasure store identity doesn't have.
    ///
    /// # Errors
    /// Returns the store's refusal, such as
    /// [`ResidentKeyStoreErrorV1::PersonHasKey`] while an earlier key of the
    /// person waits to be destroyed.
    pub fn assign_test_person_key(
        &mut self,
        person: EntityId,
    ) -> Result<(), ResidentKeyStoreErrorV1> {
        self.bind_resident_key_file(Arc::new(DerivedKeyFileV1));
        let key_id = person.inner().to_bytes();
        let digest = Hash::from_bytes(*blake3::hash(&key_id).as_bytes());
        let rows = self.store.host_store().resident_key_store();
        rows.resident_keys(ResidentHolderV1::Gateway, ResidentKeyStateV1::Active)
            .and_then(|active| {
                let has_key = active.iter().any(|row| {
                    matches!(
                        row.assignment,
                        ResidentKeyAssignmentV1::PersonData { person: of, .. } if of == person
                    )
                });
                if has_key {
                    return Ok(());
                }
                rows.resident_highest_time()
                    .and_then(|highest| {
                        rows.assign_resident_person_key(key_id, person, digest, highest)
                    })
                    .map(drop)
            })
    }

    /// Assign `person`, whose first test key is destroyed, a further test key
    /// of the next epoch.
    ///
    /// # Errors
    /// Returns the store's refusal.
    pub fn renew_test_person_key(
        &mut self,
        person: EntityId,
    ) -> Result<(), ResidentKeyStoreErrorV1> {
        let digest = *blake3::hash(&person.inner().to_bytes()).as_bytes();
        let mut key_id = [0; 16];
        key_id.copy_from_slice(&digest[..16]);
        let material = Hash::from_bytes(*blake3::hash(&key_id).as_bytes());
        let rows = self.store.host_store().resident_key_store();
        rows.resident_highest_time()
            .and_then(|highest| rows.assign_resident_person_key(key_id, person, material, highest))
            .map(drop)
    }

    /// Make `person`'s test key wait for its destruction.
    ///
    /// An erasure's key step does the same. No row under the key is removed.
    /// The write goes through the host's own connection, so the host's reads
    /// go on.
    ///
    /// # Errors
    /// Returns the store's refusal.
    pub fn pend_test_person_key(
        &mut self,
        person: EntityId,
    ) -> Result<(), ResidentKeyStoreErrorV1> {
        self.store
            .host_store()
            .resident_key_store()
            .begin_resident_person_key_destruction(
                person.inner().to_bytes(),
                ResidentPersonDestructionV1::LogEntry(Hash::from_bytes([3; 32])),
            )
    }

    /// Ask every run that holds opened data of one of `timelines` or of
    /// `person` to stop, as a key step does, and answer whether one holds any.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn stop_opened_data_for_test(
        &self,
        timelines: &[pos_core::TimelineId],
        person: EntityId,
    ) -> bool {
        super::person_data::person_owner(person)
            .is_some_and(|owner| self.opened_data.ask_to_stop(timelines, owner))
    }

    /// Destroy `person`'s test key.
    ///
    /// The key waits for its destruction first, as in an erasure. No row under
    /// it is removed.
    ///
    /// # Errors
    /// Returns the store's refusal.
    pub fn destroy_test_person_key(
        &mut self,
        person: EntityId,
    ) -> Result<(), ResidentKeyStoreErrorV1> {
        self.pend_test_person_key(person).and_then(|()| {
            self.store
                .host_store()
                .resident_key_store()
                .finish_resident_person_key_destruction(person.inner().to_bytes())
        })
    }
}
