//! The sealed forms of the receipt and counterfactual rows in memory.
//!
//! A row holds the values that `SQLite` seals in the same form, under the same
//! row keys, so destroying a person's key ends the reading of them here too.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use pos_core::counterfactual_dependency::{decode_row_values_v1, encode_row_values_v1};
use pos_core::{
    CoreError, CounterfactualStoreErrorV1, Hash, PersonRecordRefV1, PersonRecordSaltV1,
    PersonTickRefV1, TimelineId,
};

use crate::memory::MemoryStore;
use crate::person_seal::{
    PersonKeyAtV1, PersonSealerV1, PersonStoreKeyV1, PersonStoreTickOpenerV1,
};

/// A read whose rejection of a stored row stays apart from a failing store.
pub(in crate::memory) type Staged<T> = Result<Result<T, CounterfactualStoreErrorV1>, CoreError>;

/// Run `next` on what a read accepted.
pub(in crate::memory) fn then_staged<T, U>(
    staged: Staged<T>,
    next: impl FnOnce(T) -> Staged<U>,
) -> Staged<U> {
    staged.and_then(|accepted| accepted.map_or_else(|rejected| Ok(Err(rejected)), next))
}

/// What seals the rows of this store.
pub(in crate::memory) fn sealer_of(store: &MemoryStore) -> PersonSealerV1 {
    PersonSealerV1::new(store.person_keys.clone())
}

/// The key that a Timeline's rows are written and searched under.
pub(in crate::memory) fn timeline_key(
    store: &MemoryStore,
    timeline: TimelineId,
) -> Result<PersonStoreKeyV1, CoreError> {
    sealer_of(store).memory_timeline_key(store, timeline)
}

/// A stored digest.
pub(in crate::memory) fn stored_digest(bytes: Vec<u8>) -> Result<Hash, CounterfactualStoreErrorV1> {
    <[u8; 32]>::try_from(bytes)
        .map(Hash::from_bytes)
        .or(Err(CounterfactualStoreErrorV1::CorruptState))
}

/// The values of one row, sealed as its record, with the key that seals them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::memory) struct SealedValuesV1 {
    at: Option<PersonKeyAtV1>,
    sealed: Vec<u8>,
}

impl SealedValuesV1 {
    /// Seal the values of one row, with a new salt.
    pub(in crate::memory) fn seal(
        key: &PersonStoreKeyV1,
        record: &PersonRecordRefV1<'_>,
        values: &[&[u8]],
    ) -> Result<Self, CoreError> {
        Self::seal_encoded(key, record, &encode_row_values_v1(values))
    }

    /// Seal the encoded value list of one row.
    pub(in crate::memory) fn seal_encoded(
        key: &PersonStoreKeyV1,
        record: &PersonRecordRefV1<'_>,
        encoded: &[u8],
    ) -> Result<Self, CoreError> {
        key.seal_record(record, encoded).map(|sealed| Self {
            at: key.at(),
            sealed,
        })
    }

    /// The `N` values of the row. Bytes that don't open under the row's key,
    /// or that don't hold `N` values, are a corrupt row.
    pub(in crate::memory) fn open<const N: usize>(
        &self,
        store: &MemoryStore,
        record: &PersonRecordRefV1<'_>,
    ) -> Staged<[Vec<u8>; N]> {
        sealer_of(store).memory_row_key(store, self.at).map(|key| {
            key.open_record(record, &self.sealed)
                .ok()
                .and_then(|values| decode_row_values_v1(&values))
                .ok_or(CounterfactualStoreErrorV1::CorruptState)
        })
    }
}

/// What opens the node and edge rows of one Tick's record, as stored with the
/// set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct SealedTickV1 {
    /// The Timeline that owns the set.
    pub(super) owner: TimelineId,
    /// The set's generation; -1 for a committed prefix.
    pub(super) generation: i64,
    pub(super) at: Option<PersonKeyAtV1>,
    pub(super) salt: Option<PersonRecordSaltV1>,
}

impl SealedTickV1 {
    /// The reference the rows of this record are sealed under.
    pub(super) fn reference(&self, tick: u64) -> PersonTickRefV1 {
        PersonTickRefV1 {
            timeline: self.owner,
            generation: u64::try_from(self.generation).unwrap_or_default(),
            tick,
        }
    }
}

/// The key and row opener of one Tick's record.
pub(super) struct OpenTickV1 {
    pub(super) key: PersonStoreKeyV1,
    pub(super) rows: PersonStoreTickOpenerV1,
}

/// What one read opens rows with. Each Tick's opener is made once.
pub(super) struct MemoryReadV1<'a> {
    pub(super) store: &'a MemoryStore,
    ticks: RefCell<HashMap<(TimelineId, i64, u64), Rc<OpenTickV1>>>,
}

impl<'a> MemoryReadV1<'a> {
    pub(super) fn new(store: &'a MemoryStore) -> Self {
        Self {
            store,
            ticks: RefCell::default(),
        }
    }

    /// What opens the rows of the record of `tick`.
    pub(super) fn tick(
        &self,
        sealed: &SealedTickV1,
        tick: u64,
    ) -> Result<Rc<OpenTickV1>, CoreError> {
        let name = (sealed.owner, sealed.generation, tick);
        let held = self.ticks.borrow().get(&name).cloned();
        held.map_or_else(
            || {
                self.open_tick(sealed, tick).map(|opened| {
                    let opened = Rc::new(opened);
                    self.ticks.borrow_mut().insert(name, Rc::clone(&opened));
                    opened
                })
            },
            Ok,
        )
    }

    fn open_tick(&self, sealed: &SealedTickV1, tick: u64) -> Result<OpenTickV1, CoreError> {
        let reference = sealed.reference(tick);
        sealer_of(self.store)
            .memory_row_key(self.store, sealed.at)
            .and_then(|key| {
                key.open_tick(
                    &reference,
                    sealed.salt.as_ref().map(PersonRecordSaltV1::as_slice),
                )
                .map(|rows| OpenTickV1 { key, rows })
            })
    }
}
