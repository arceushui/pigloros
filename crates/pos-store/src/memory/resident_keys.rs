//! `MemoryStore` adapter for the host-owned resident key rows.

use std::{
    collections::{btree_map::Entry, BTreeMap},
    num::NonZeroU64,
};

use pos_core::{
    ensure_resident_id_v1, ensure_standalone_resident_role_v1, ResidentHolderV1,
    ResidentKeyAssignmentV1, ResidentKeyRowV1, ResidentKeyStateV1, ResidentKeyStoreErrorV1,
    ResidentKeyStorePortV1, ResidentNotedFileV1,
};

use super::MemoryStore;

/// Every resident key row and noted file of one adapter instance.
#[derive(Debug, Default)]
pub(super) struct MemoryResidentRowsV1 {
    keys: BTreeMap<[u8; 16], ResidentKeyRowV1>,
    /// Each holder's noted files, the last noted one first.
    files: BTreeMap<ResidentHolderV1, Vec<ResidentNotedFileV1>>,
}

impl ResidentKeyStorePortV1 for MemoryStore {
    fn assign_resident_key(
        &mut self,
        key_id: [u8; 16],
        assignment: ResidentKeyAssignmentV1,
        kept_out_of_copy: bool,
    ) -> Result<(), ResidentKeyStoreErrorV1> {
        ensure_resident_id_v1(key_id)?;
        ensure_standalone_resident_role_v1(assignment.role())?;
        match self.resident_rows.keys.entry(key_id) {
            Entry::Occupied(_) => Err(ResidentKeyStoreErrorV1::Conflict),
            Entry::Vacant(slot) => {
                slot.insert(ResidentKeyRowV1 {
                    key_id,
                    assignment,
                    kept_out_of_copy,
                    state: ResidentKeyStateV1::Active,
                });
                Ok(())
            }
        }
    }

    fn advance_resident_key(
        &mut self,
        key_id: [u8; 16],
        state: ResidentKeyStateV1,
    ) -> Result<(), ResidentKeyStoreErrorV1> {
        let row = self
            .resident_rows
            .keys
            .get_mut(&key_id)
            .ok_or(ResidentKeyStoreErrorV1::NotFound)?;
        ensure_standalone_resident_role_v1(row.assignment.role())?;
        if state < row.state {
            return Err(ResidentKeyStoreErrorV1::BackwardState);
        }
        row.state = state;
        Ok(())
    }

    fn erase_resident_key(&mut self, key_id: [u8; 16]) -> Result<(), ResidentKeyStoreErrorV1> {
        let keys = &mut self.resident_rows.keys;
        if keys
            .get(&key_id)
            .is_some_and(|row| row.state != ResidentKeyStateV1::Destroyed)
        {
            return Err(ResidentKeyStoreErrorV1::NotDestroyed);
        }
        keys.remove(&key_id);
        Ok(())
    }

    fn resident_key(
        &self,
        key_id: [u8; 16],
    ) -> Result<Option<ResidentKeyRowV1>, ResidentKeyStoreErrorV1> {
        Ok(self.resident_rows.keys.get(&key_id).copied())
    }

    fn resident_keys(
        &self,
        holder: ResidentHolderV1,
        state: ResidentKeyStateV1,
    ) -> Result<Vec<ResidentKeyRowV1>, ResidentKeyStoreErrorV1> {
        Ok(self
            .resident_rows
            .keys
            .values()
            .filter(|row| row.assignment.holder() == holder && row.state == state)
            .copied()
            .collect())
    }

    fn note_resident_key_file(
        &mut self,
        holder: ResidentHolderV1,
        file_id: [u8; 16],
        number: Option<NonZeroU64>,
    ) -> Result<(), ResidentKeyStoreErrorV1> {
        ensure_resident_id_v1(file_id)?;
        let files = self.resident_rows.files.entry(holder).or_default();
        let position = files.iter().position(|file| file.file_id == file_id);
        let noted = position.and_then(|index| files[index].number);
        let kept = number.or(noted);
        if kept < noted {
            return Err(ResidentKeyStoreErrorV1::NumberLowered);
        }
        if let Some(index) = position {
            files.remove(index);
        }
        files.insert(
            0,
            ResidentNotedFileV1 {
                file_id,
                number: kept,
            },
        );
        Ok(())
    }

    fn resident_key_files(
        &self,
        holder: ResidentHolderV1,
    ) -> Result<Vec<ResidentNotedFileV1>, ResidentKeyStoreErrorV1> {
        Ok(self
            .resident_rows
            .files
            .get(&holder)
            .cloned()
            .unwrap_or_default())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::EntityId;

    use super::*;

    #[test]
    fn a_person_key_row_does_not_change_state_alone() {
        let mut store = MemoryStore::new();
        let row = ResidentKeyRowV1 {
            key_id: [1; 16],
            assignment: ResidentKeyAssignmentV1::PersonData {
                person: EntityId::new(),
            },
            kept_out_of_copy: false,
            state: ResidentKeyStateV1::Active,
        };
        store.resident_rows.keys.insert(row.key_id, row);
        assert_eq!(
            store.advance_resident_key(row.key_id, ResidentKeyStateV1::DestructionPending),
            Err(ResidentKeyStoreErrorV1::NeedsKeyRegistry)
        );
        assert_eq!(store.resident_key(row.key_id), Ok(Some(row)));
    }
}
