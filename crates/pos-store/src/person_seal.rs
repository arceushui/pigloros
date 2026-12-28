//! What a store seals under a person key, and under which key.
//!
//! A store command makes one [`PersonSealerV1`], asks it for the key of a
//! Timeline or of a stored row, and seals and opens through that
//! [`PersonStoreKeyV1`]. Nothing is sealed yet: a Timeline has no key, and
//! sealing and opening give back the bytes that they were given.
//!
//! The values of a row record and of a Tick's row are the CBOR array of the
//! row's encrypted columns, in the order of the schema.

use std::sync::Arc;

use pos_core::{
    CoreError, EntityId, Hash, PersonColumnV1, PersonEventHeaderV1, PersonRecordRefV1,
    PersonSealPortV1, PersonTickRefV1, PersonTickRowRefV1, ResidentKeyRowV1, Seq, TimelineId,
};
#[cfg(feature = "sqlite")]
use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::memory::MemoryStore;
#[cfg(feature = "sqlite")]
use crate::sqlite::SqliteStore;

/// The person and the key epoch that a Timeline or a stored row is sealed
/// under: what the columns `key_person` and `key_epoch` hold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PersonKeyAtV1 {
    pub person: EntityId,
    pub epoch: u64,
}

/// The key row of `person`'s data that the key service asks a store for: of
/// `epoch`, or without one of the person's highest epoch.
///
/// # Errors
/// Returns [`CoreError::Storage`] for key records that can't be read.
#[cfg(feature = "sqlite")]
pub fn sqlite_person_key_row(
    conn: &Connection,
    person: EntityId,
    epoch: Option<u64>,
) -> Result<Option<ResidentKeyRowV1>, CoreError> {
    SqliteStore::person_key_row_on(conn, person, epoch)
}

/// [`sqlite_person_key_row`] for the in-memory store.
///
/// # Errors
/// Returns [`CoreError::Storage`] for key records that can't be read.
pub fn memory_person_key_row(
    store: &MemoryStore,
    person: EntityId,
    epoch: Option<u64>,
) -> Result<Option<ResidentKeyRowV1>, CoreError> {
    store.person_key_row(person, epoch)
}

/// What one store command seals and opens with.
#[derive(Clone)]
pub struct PersonSealerV1 {
    service: Option<Arc<dyn PersonSealPortV1>>,
}

impl PersonSealerV1 {
    /// A sealer over the store's key service, none on a host without a key
    /// file.
    #[must_use]
    pub const fn new(service: Option<Arc<dyn PersonSealPortV1>>) -> Self {
        Self { service }
    }

    /// The key service that this sealer uses.
    #[must_use]
    pub const fn service(&self) -> Option<&Arc<dyn PersonSealPortV1>> {
        self.service.as_ref()
    }

    /// The key that new rows of `timeline` are written under.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the key can't be read or used.
    #[cfg(feature = "sqlite")]
    pub const fn sqlite_timeline_key(
        &self,
        _conn: &Connection,
        _timeline: TimelineId,
    ) -> Result<PersonStoreKeyV1, CoreError> {
        Ok(PersonStoreKeyV1 { at: None })
    }

    /// The key that a stored row names, none for a row that names none.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the key can't be used.
    #[cfg(feature = "sqlite")]
    pub const fn sqlite_row_key(
        &self,
        _conn: &Connection,
        at: Option<PersonKeyAtV1>,
    ) -> Result<PersonStoreKeyV1, CoreError> {
        Ok(PersonStoreKeyV1 { at })
    }

    /// [`Self::sqlite_timeline_key`] for the in-memory store.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the key can't be read or used.
    pub const fn memory_timeline_key(
        &self,
        _store: &MemoryStore,
        _timeline: TimelineId,
    ) -> Result<PersonStoreKeyV1, CoreError> {
        Ok(PersonStoreKeyV1 { at: None })
    }

    /// [`Self::sqlite_row_key`] for the in-memory store.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the key can't be used.
    pub const fn memory_row_key(
        &self,
        _store: &MemoryStore,
        at: Option<PersonKeyAtV1>,
    ) -> Result<PersonStoreKeyV1, CoreError> {
        Ok(PersonStoreKeyV1 { at })
    }
}

/// The key of one Timeline or row, for one store command.
///
/// A key that names no person leaves every byte as it is.
pub struct PersonStoreKeyV1 {
    at: Option<PersonKeyAtV1>,
}

impl PersonStoreKeyV1 {
    /// What the row's `key_person` and `key_epoch` columns get.
    #[must_use]
    pub const fn at(&self) -> Option<PersonKeyAtV1> {
        self.at
    }

    /// The stored form of an Event's payload.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the payload can't be sealed.
    pub fn seal_event(
        &self,
        _event: &PersonEventHeaderV1<'_>,
        payload: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        Ok(payload.to_vec())
    }

    /// The payload of a stored Event.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the stored bytes can't be opened.
    pub fn open_event(
        &self,
        _event: &PersonEventHeaderV1<'_>,
        stored: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        Ok(Zeroizing::new(stored.to_vec()))
    }

    /// The stored form of the hash of an Event's opened payload, which the
    /// `sealed` column of `events` holds.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the hash can't be sealed.
    pub fn seal_event_hash(
        &self,
        _timeline: TimelineId,
        _seq: Seq,
        hash: Hash,
    ) -> Result<Vec<u8>, CoreError> {
        Ok(hash.as_bytes().to_vec())
    }

    /// The hash that [`Self::seal_event_hash`] stored for this Event.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the stored bytes aren't such a hash.
    pub fn open_event_hash(
        &self,
        _timeline: TimelineId,
        _seq: Seq,
        stored: &[u8],
    ) -> Result<Hash, CoreError> {
        stored_digest(stored)
    }

    /// Seal the values of one row as one record.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the record can't be sealed.
    pub fn seal_record(
        &self,
        _record: &PersonRecordRefV1<'_>,
        values: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        Ok(values.to_vec())
    }

    /// Open a row record.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the stored bytes can't be opened.
    pub fn open_record(
        &self,
        _record: &PersonRecordRefV1<'_>,
        stored: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        Ok(Zeroizing::new(stored.to_vec()))
    }

    /// The stored form of a digest in a joined or searched column: equal
    /// digests give equal bytes, so a search passes what it looks for through
    /// this too.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the digest can't be sealed.
    pub fn seal_column(
        &self,
        _column: PersonColumnV1,
        digest: &[u8; 32],
    ) -> Result<Vec<u8>, CoreError> {
        Ok(digest.to_vec())
    }

    /// The digest that [`Self::seal_column`] stored.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the stored bytes aren't such a digest.
    pub fn open_column(&self, _column: PersonColumnV1, stored: &[u8]) -> Result<Hash, CoreError> {
        stored_digest(stored)
    }

    /// Begin to seal the node and edge rows of one Tick's record.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the record can't be sealed.
    pub const fn seal_tick(
        &self,
        _tick: &PersonTickRefV1,
    ) -> Result<PersonStoreTickSealerV1, CoreError> {
        Ok(PersonStoreTickSealerV1 { salt: None })
    }

    /// Begin to open the node and edge rows of one Tick's record under the
    /// salt that its `_records` row holds.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the record can't be opened.
    pub const fn open_tick(
        &self,
        _tick: &PersonTickRefV1,
        _salt: Option<&[u8]>,
    ) -> Result<PersonStoreTickOpenerV1, CoreError> {
        Ok(PersonStoreTickOpenerV1 { _private: () })
    }
}

/// The rows of one Tick's record that are being written.
pub struct PersonStoreTickSealerV1 {
    salt: Option<[u8; 32]>,
}

impl PersonStoreTickSealerV1 {
    /// The salt that the record's `_records` row stores, none for rows that
    /// aren't sealed.
    #[must_use]
    pub const fn salt(&self) -> Option<[u8; 32]> {
        self.salt
    }

    /// Seal one row. A table's positions must ascend.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the row can't be sealed.
    pub fn seal(
        &mut self,
        _row: &PersonTickRowRefV1<'_>,
        values: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        Ok(values.to_vec())
    }
}

/// The rows of one Tick's record that are being read.
pub struct PersonStoreTickOpenerV1 {
    _private: (),
}

impl PersonStoreTickOpenerV1 {
    /// Open one row.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the stored bytes can't be opened.
    pub fn open(
        &self,
        _row: &PersonTickRowRefV1<'_>,
        stored: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        Ok(Zeroizing::new(stored.to_vec()))
    }
}

fn stored_digest(stored: &[u8]) -> Result<Hash, CoreError> {
    <[u8; 32]>::try_from(stored)
        .map(Hash::from_bytes)
        .map_err(|_| CoreError::Storage("a stored digest is not 32 bytes".to_owned()))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
