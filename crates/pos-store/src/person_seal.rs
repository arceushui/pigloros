//! What a store seals under a person key, and under which key.
//!
//! A store command makes one [`PersonSealerV1`], asks it for the key of a
//! Timeline or of a stored row, and seals and opens through that
//! [`PersonStoreKeyV1`]. A Timeline with an owner is sealed under its owner's
//! key, except a host Timeline. The key of a Timeline that isn't sealed leaves
//! every byte as it is.
//!
//! The values of a row record and of a Tick's row are the CBOR array of the
//! row's encrypted columns, in the order of the schema.

use std::rc::Rc;
use std::sync::Arc;

use pos_core::counterfactual_dependency::{decode_row_values_v1, encode_row_values_v1};
use pos_core::{
    CanonicalBytes, CoreError, EntityId, Event, EventReadBounds, Hash, Hasher, PersonColumnV1,
    PersonEventHeaderV1, PersonKeyColumnV1, PersonRecordRefV1, PersonRecordSaltV1,
    PersonSealErrorV1, PersonSealPortV1, PersonSealSessionV1, PersonTickReaderV1, PersonTickRefV1,
    PersonTickRowRefV1, PersonTickWriterV1, ResidentKeyRowV1, Seq, TimelineId,
};
#[cfg(feature = "sqlite")]
use rusqlite::Connection;
use zeroize::Zeroizing;

use pos_crypto::person_event::{
    MAX_PERSON_EVENT_BYTES, MAX_PERSON_EVENT_PAYLOAD_BYTES, MAX_PERSON_EVENT_TYPE_BYTES,
};

use crate::memory::MemoryStore;
#[cfg(feature = "sqlite")]
use crate::sqlite::SqliteStore;

/// How much longer than its opened payload a sealed payload can be, its Event
/// type name not counted: the widest header, one block of padding and the tag.
pub(crate) const SEALED_PAYLOAD_ROOM: usize =
    MAX_PERSON_EVENT_BYTES - MAX_PERSON_EVENT_TYPE_BYTES - MAX_PERSON_EVENT_PAYLOAD_BYTES + 128;

/// How much longer than its one value a row record can be.
#[cfg(feature = "sqlite")]
pub(crate) const SEALED_RECORD_ROOM: usize = 128;

/// The least payload bytes a stored Event can open to.
pub(crate) const fn least_payload_bytes(
    stored_size: usize,
    event_type_size: usize,
    sealed: bool,
) -> usize {
    let room = SEALED_PAYLOAD_ROOM.saturating_add(event_type_size);
    stored_size.saturating_sub(if sealed { room } else { 0 })
}

/// Bound one Event of a bounded read before it is opened, and answer what it
/// adds to the total. A sealed payload counts the least that it can open to;
/// the opened bytes are bounded after they are opened.
pub(crate) const fn planned_event_bytes(
    stored_size: usize,
    event_type_size: usize,
    sealed: bool,
    bounds: EventReadBounds,
) -> Result<usize, CoreError> {
    let payload_size = least_payload_bytes(stored_size, event_type_size, sealed);
    if payload_size > bounds.max_payload_bytes() {
        return Err(CoreError::PayloadTooLarge { size: payload_size });
    }
    if event_type_size > bounds.max_event_type_bytes() {
        return Err(CoreError::EventMetadataTooLarge {
            field: "event_type",
            size: event_type_size,
        });
    }
    Ok(payload_size.saturating_add(event_type_size))
}

/// Count the opened bytes of a bounded read of sealed rows, which SQL could
/// only bound from above.
pub(crate) fn ensure_opened_bytes_bound(
    events: &[Event],
    bounds: EventReadBounds,
) -> Result<(), CoreError> {
    let mut total_bytes = 0_usize;
    for event in events {
        let size = event.payload.len();
        if size > bounds.max_payload_bytes() {
            return Err(CoreError::PayloadTooLarge { size });
        }
        total_bytes =
            total_bytes.saturating_add(size.saturating_add(event.event_type.as_str().len()));
        if total_bytes > bounds.max_total_bytes() {
            return Err(CoreError::ReadBytesTooLarge { size: total_bytes });
        }
    }
    Ok(())
}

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
    pub fn sqlite_timeline_key(
        &self,
        conn: &Connection,
        timeline: TimelineId,
    ) -> Result<PersonStoreKeyV1, CoreError> {
        SqliteStore::person_key_at_on(conn, timeline).and_then(|at| self.sqlite_row_key(conn, at))
    }

    /// The key of a stored row of `timeline` whose key columns name `at`.
    ///
    /// # Errors
    /// Returns [`CoreError`] unless `at` is the key that rows of the Timeline
    /// are written under, or if that key can't be used.
    #[cfg(feature = "sqlite")]
    pub(crate) fn sqlite_stored_key(
        &self,
        conn: &Connection,
        timeline: TimelineId,
        at: Option<PersonKeyAtV1>,
    ) -> Result<PersonStoreKeyV1, CoreError> {
        SqliteStore::person_key_at_on(conn, timeline)
            .and_then(|noted| ensure_noted_key(noted, at))
            .and_then(|()| self.sqlite_row_key(conn, at))
    }

    /// The key that a stored row names, none for a row that names none.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the key can't be used.
    #[cfg(feature = "sqlite")]
    pub fn sqlite_row_key(
        &self,
        conn: &Connection,
        at: Option<PersonKeyAtV1>,
    ) -> Result<PersonStoreKeyV1, CoreError> {
        self.row_key(at, |at| {
            sqlite_person_key_row(conn, at.person, Some(at.epoch))
        })
    }

    /// [`Self::sqlite_timeline_key`] for the in-memory store.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the key can't be read or used.
    pub fn memory_timeline_key(
        &self,
        store: &MemoryStore,
        timeline: TimelineId,
    ) -> Result<PersonStoreKeyV1, CoreError> {
        store
            .person_key_at(timeline)
            .and_then(|at| self.memory_row_key(store, at))
    }

    /// [`Self::sqlite_row_key`] for the in-memory store.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the key can't be used.
    pub fn memory_row_key(
        &self,
        store: &MemoryStore,
        at: Option<PersonKeyAtV1>,
    ) -> Result<PersonStoreKeyV1, CoreError> {
        self.row_key(at, |at| {
            memory_person_key_row(store, at.person, Some(at.epoch))
        })
    }

    /// The key epoch that a new Timeline of `person` starts under.
    #[cfg(feature = "sqlite")]
    pub(crate) fn sqlite_new_epoch(
        &self,
        conn: &Connection,
        person: EntityId,
    ) -> Result<u64, CoreError> {
        sqlite_person_key_row(conn, person, None)
            .and_then(|row| self.new_epoch(person, row.as_ref()))
    }

    /// [`Self::sqlite_new_epoch`] for the in-memory store.
    pub(crate) fn memory_new_epoch(
        &self,
        store: &MemoryStore,
        person: EntityId,
    ) -> Result<u64, CoreError> {
        memory_person_key_row(store, person, None)
            .and_then(|row| self.new_epoch(person, row.as_ref()))
    }

    /// The keyed digest that stands for `digest` under `person`'s key of
    /// `epoch`, or of their highest epoch without one, with that key's epoch.
    fn request_mac(
        &self,
        person: EntityId,
        epoch: Option<u64>,
        row: Option<&ResidentKeyRowV1>,
        digest: &[u8; 32],
    ) -> Result<(u64, [u8; 32]), CoreError> {
        self.required_service().and_then(|service| {
            service
                .person_key(person, epoch, row)
                .and_then(|key| {
                    service
                        .lend(&key)
                        .and_then(|session| session.room_request_mac(digest))
                        .map(|keyed| (key.epoch, keyed))
                })
                .map_err(person_seal_error)
        })
    }

    /// [`Self::request_mac`] over the key row of the database.
    #[cfg(feature = "sqlite")]
    pub(crate) fn sqlite_request_mac(
        &self,
        conn: &Connection,
        person: EntityId,
        epoch: Option<u64>,
        digest: &[u8; 32],
    ) -> Result<(u64, [u8; 32]), CoreError> {
        sqlite_person_key_row(conn, person, epoch)
            .and_then(|row| self.request_mac(person, epoch, row.as_ref(), digest))
    }

    /// [`Self::sqlite_request_mac`] for the in-memory store.
    pub(crate) fn memory_request_mac(
        &self,
        store: &MemoryStore,
        person: EntityId,
        epoch: Option<u64>,
        digest: &[u8; 32],
    ) -> Result<(u64, [u8; 32]), CoreError> {
        memory_person_key_row(store, person, epoch)
            .and_then(|row| self.request_mac(person, epoch, row.as_ref(), digest))
    }

    /// The service, without which nothing of a person can be stored or read.
    fn required_service(&self) -> Result<&Arc<dyn PersonSealPortV1>, CoreError> {
        self.service
            .as_ref()
            .ok_or_else(|| CoreError::Storage("there is no person key service".to_owned()))
    }

    fn new_epoch(
        &self,
        person: EntityId,
        row: Option<&ResidentKeyRowV1>,
    ) -> Result<u64, CoreError> {
        self.required_service().and_then(|service| {
            service
                .person_key(person, None, row)
                .map(|key| key.epoch)
                .map_err(person_seal_error)
        })
    }

    fn row_key(
        &self,
        at: Option<PersonKeyAtV1>,
        row: impl FnOnce(PersonKeyAtV1) -> Result<Option<ResidentKeyRowV1>, CoreError>,
    ) -> Result<PersonStoreKeyV1, CoreError> {
        let Some(at) = at else {
            return Ok(PersonStoreKeyV1 { held: None });
        };
        let service = self.required_service()?;
        let row = row(at)?;
        crate::measure_probe::timed(&crate::measure_probe::LEND_NANOS, || {
            service
                .person_key(at.person, Some(at.epoch), row.as_ref())
                .and_then(|key| service.lend(&key))
        })
        .map(|session| PersonStoreKeyV1 {
            held: Some(HeldKeyV1 {
                at,
                session: Rc::from(session),
            }),
        })
        .map_err(person_seal_error)
    }
}

/// Refuse a stored row that doesn't name the key noted for its Timeline,
/// also one that names none.
#[cfg(feature = "sqlite")]
pub(crate) fn ensure_noted_key(
    noted: Option<PersonKeyAtV1>,
    at: Option<PersonKeyAtV1>,
) -> Result<(), CoreError> {
    (noted == at).then_some(()).ok_or_else(|| {
        CoreError::Storage("a stored row does not name its Timeline's key".to_owned())
    })
}

/// What a caller of a store gets for a key that did not seal or open.
fn person_seal_error(error: PersonSealErrorV1) -> CoreError {
    match error {
        PersonSealErrorV1::KeyNotActive => CoreError::ErasureAccessFrozen,
        PersonSealErrorV1::Unavailable => CoreError::ErasureContainmentUnavailable,
        PersonSealErrorV1::Refused => CoreError::Storage(error.to_string()),
    }
}

/// A person key that one store command holds.
struct HeldKeyV1 {
    at: PersonKeyAtV1,
    session: Rc<dyn PersonSealSessionV1>,
}

/// The key of one Timeline or row, for one store command.
///
/// A key that names no person leaves every byte as it is.
pub struct PersonStoreKeyV1 {
    held: Option<HeldKeyV1>,
}

/// What a row of `events` stores of one Event's payload.
#[cfg(feature = "sqlite")]
pub(crate) struct PersonStoredEventV1 {
    /// The bytes that the row and the chain hold.
    pub(crate) payload: CanonicalBytes,
    /// The hash of those bytes.
    pub(crate) payload_hash: Hash,
    /// The row record of the opened payload's hash, none for a clear row.
    pub(crate) sealed: Option<Vec<u8>>,
    pub(crate) at: Option<PersonKeyAtV1>,
}

/// What the payload of `event`, which carries its local sequence, is bound to.
pub(crate) const fn event_header(timeline: TimelineId, event: &Event) -> PersonEventHeaderV1<'_> {
    PersonEventHeaderV1 {
        timeline,
        seq: event.seq,
        event: event.id,
        entity: event.entity,
        event_type: &event.event_type,
        schema_version: event.schema_version,
    }
}

/// The column of a row record with one byte-string column.
fn the_one_value(values: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    decode_row_values_v1::<1>(values)
        .map(|[column]| Zeroizing::new(column))
        .ok_or_else(|| CoreError::Storage("a row record does not hold one value".to_owned()))
}

/// Run `with` over the reference of the row record that an Event's `sealed`
/// column is.
fn event_hash_record<T>(
    timeline: TimelineId,
    seq: Seq,
    with: impl FnOnce(&PersonRecordRefV1<'_>) -> T,
) -> T {
    let key = timeline.to_string();
    let row_key = [
        PersonKeyColumnV1::Text(&key),
        PersonKeyColumnV1::Integer(i64::try_from(seq.as_u64()).unwrap_or(i64::MAX)),
    ];
    with(&PersonRecordRefV1 {
        timeline,
        table: "events",
        row_key: &row_key,
    })
}

impl PersonStoreKeyV1 {
    /// What the row's `key_person` and `key_epoch` columns get.
    #[must_use]
    pub fn at(&self) -> Option<PersonKeyAtV1> {
        self.held.as_ref().map(|held| held.at)
    }

    /// Run `sealed` with the session of a held key, or `clear` without one.
    fn through<T>(
        &self,
        clear: impl FnOnce() -> Result<T, CoreError>,
        sealed: impl FnOnce(&dyn PersonSealSessionV1) -> Result<T, PersonSealErrorV1>,
    ) -> Result<T, CoreError> {
        self.held.as_ref().map_or_else(clear, |held| {
            crate::measure_probe::CIPHER_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            crate::measure_probe::timed(&crate::measure_probe::CIPHER_NANOS, || {
                sealed(held.session.as_ref())
            })
            .map_err(person_seal_error)
        })
    }

    /// The stored form of an Event's payload.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the payload can't be sealed.
    pub fn seal_event(
        &self,
        event: &PersonEventHeaderV1<'_>,
        payload: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        self.through(
            || Ok(payload.to_vec()),
            |session| session.seal_event(event, payload),
        )
    }

    /// The payload of a stored Event.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the stored bytes can't be opened.
    pub fn open_event(
        &self,
        event: &PersonEventHeaderV1<'_>,
        stored: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        self.through(
            || Ok(Zeroizing::new(stored.to_vec())),
            |session| session.open_event(event, stored),
        )
    }

    /// The stored form of the hash of an Event's opened payload, which the
    /// `sealed` column of `events` holds.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the hash can't be sealed.
    pub fn seal_event_hash(
        &self,
        timeline: TimelineId,
        seq: Seq,
        hash: Hash,
    ) -> Result<Vec<u8>, CoreError> {
        if self.held.is_none() {
            return Ok(hash.as_bytes().to_vec());
        }
        event_hash_record(timeline, seq, |record| {
            self.seal_one(record, hash.as_bytes())
        })
    }

    /// The hash that [`Self::seal_event_hash`] stored for this Event.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the stored bytes aren't such a hash.
    pub fn open_event_hash(
        &self,
        timeline: TimelineId,
        seq: Seq,
        stored: &[u8],
    ) -> Result<Hash, CoreError> {
        if self.held.is_none() {
            return stored_digest(stored);
        }
        event_hash_record(timeline, seq, |record| self.open_one(record, stored))
            .and_then(|hash| stored_digest(&hash))
    }

    /// The record of a row whose only encrypted column holds `value`, or
    /// `value` itself under a clear key.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the record can't be sealed.
    pub(crate) fn seal_one(
        &self,
        record: &PersonRecordRefV1<'_>,
        value: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        if self.held.is_none() {
            return Ok(value.to_vec());
        }
        self.seal_record(record, &encode_row_values_v1(&[value]))
    }

    /// The value that [`Self::seal_one`] stored.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the stored bytes aren't such a record.
    pub(crate) fn open_one(
        &self,
        record: &PersonRecordRefV1<'_>,
        stored: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if self.held.is_none() {
            return Ok(Zeroizing::new(stored.to_vec()));
        }
        self.open_record(record, stored)
            .and_then(|values| the_one_value(&values))
    }

    /// What the row of a new Event stores, `opened_hash` being the hash of
    /// `payload`.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the payload can't be sealed.
    #[cfg(feature = "sqlite")]
    pub(crate) fn stored_event(
        &self,
        hasher: &dyn Hasher,
        header: &PersonEventHeaderV1<'_>,
        payload: &CanonicalBytes,
        opened_hash: Hash,
    ) -> Result<PersonStoredEventV1, CoreError> {
        if self.held.is_none() {
            return Ok(PersonStoredEventV1 {
                payload: payload.clone(),
                payload_hash: opened_hash,
                sealed: None,
                at: None,
            });
        }
        let stored = CanonicalBytes::from_vec(self.seal_event(header, payload.as_slice())?);
        self.seal_event_hash(header.timeline, header.seq, opened_hash)
            .map(|sealed| PersonStoredEventV1 {
                payload_hash: hasher.hash_payload(&stored),
                payload: stored,
                sealed: Some(sealed),
                at: self.at(),
            })
    }

    /// Replace the stored payload of an Event, which must match its hash, by
    /// the opened one. The Event carries its local sequence.
    ///
    /// # Errors
    /// Returns [`CoreError`] for stored bytes that don't match their hash or
    /// can't be opened.
    #[cfg(feature = "sqlite")]
    pub(crate) fn open_stored(
        &self,
        hasher: &dyn Hasher,
        timeline: TimelineId,
        event: &mut Event,
    ) -> Result<(), CoreError> {
        if self.held.is_none() {
            return Ok(());
        }
        if hasher.hash_payload(&event.payload) != event.payload_hash {
            return Err(CoreError::Storage(
                "a sealed payload does not match its stored hash".to_owned(),
            ));
        }
        self.open_event(&event_header(timeline, event), event.payload.as_slice())
            .map(|opened| {
                event.payload = CanonicalBytes::from_vec(opened.to_vec());
                event.payload_hash = hasher.hash_payload(&event.payload);
            })
    }

    /// [`Self::open_stored`] for the in-memory store, whose Events keep the
    /// hash of the opened payload.
    pub(crate) fn open_held(
        &self,
        hasher: &dyn Hasher,
        timeline: TimelineId,
        event: &mut Event,
    ) -> Result<(), CoreError> {
        if self.held.is_none() {
            return Ok(());
        }
        self.open_event(&event_header(timeline, event), event.payload.as_slice())
            .and_then(|opened| {
                let payload = CanonicalBytes::from_vec(opened.to_vec());
                if hasher.hash_payload(&payload) != event.payload_hash {
                    return Err(CoreError::Storage(
                        "a sealed payload does not match its stored hash".to_owned(),
                    ));
                }
                event.payload = payload;
                Ok(())
            })
    }

    /// Replace the payload of an Event of the in-memory store by its stored form.
    pub(crate) fn seal_held(
        &self,
        timeline: TimelineId,
        event: &mut Event,
    ) -> Result<(), CoreError> {
        if self.held.is_none() {
            return Ok(());
        }
        self.seal_event(&event_header(timeline, event), event.payload.as_slice())
            .map(|stored| event.payload = CanonicalBytes::from_vec(stored))
    }

    /// Seal the values of one row as one record.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the record can't be sealed.
    pub fn seal_record(
        &self,
        record: &PersonRecordRefV1<'_>,
        values: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        self.through(
            || Ok(values.to_vec()),
            |session| session.seal_record(record, values),
        )
    }

    /// Open a row record.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the stored bytes can't be opened.
    pub fn open_record(
        &self,
        record: &PersonRecordRefV1<'_>,
        stored: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        self.through(
            || Ok(Zeroizing::new(stored.to_vec())),
            |session| session.open_record(record, stored),
        )
    }

    /// The stored form of a digest in a joined or searched column: equal
    /// digests give equal bytes, so a search passes what it looks for through
    /// this too.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the digest can't be sealed.
    pub fn seal_column(
        &self,
        column: PersonColumnV1,
        digest: &[u8; 32],
    ) -> Result<Vec<u8>, CoreError> {
        self.through(
            || Ok(digest.to_vec()),
            |session| {
                session
                    .seal_column(column, digest)
                    .map(|sealed| sealed.to_vec())
            },
        )
    }

    /// The digest that [`Self::seal_column`] stored.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the stored bytes aren't such a digest.
    pub fn open_column(&self, column: PersonColumnV1, stored: &[u8]) -> Result<Hash, CoreError> {
        self.held.as_ref().map_or_else(
            || stored_digest(stored),
            |held| {
                held.session
                    .open_column(column, stored)
                    .map(Hash::from_bytes)
                    .map_err(person_seal_error)
            },
        )
    }

    /// Begin to seal the node and edge rows of one Tick's record.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the record can't be sealed.
    pub fn seal_tick(
        &self,
        tick: &PersonTickRefV1,
    ) -> Result<PersonStoreTickSealerV1<'_>, CoreError> {
        self.held
            .as_ref()
            .map(|held| held.session.seal_tick(tick))
            .transpose()
            .map(|writer| PersonStoreTickSealerV1 { writer })
            .map_err(person_seal_error)
    }

    /// Begin to open the node and edge rows of one Tick's record under the
    /// salt that its `_records` row holds.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the record can't be opened.
    pub fn open_tick(
        &self,
        tick: &PersonTickRefV1,
        stored: Option<&[u8]>,
    ) -> Result<PersonStoreTickOpenerV1, CoreError> {
        let Some(held) = self.held.as_ref() else {
            return Ok(PersonStoreTickOpenerV1 { reader: None });
        };
        stored_digest(stored.unwrap_or_default()).and_then(|bytes| {
            let record = PersonRecordSaltV1::from_stored_bytes(*bytes.as_bytes());
            Rc::clone(&held.session)
                .open_tick(tick, &record)
                .map(|reader| PersonStoreTickOpenerV1 {
                    reader: Some(reader),
                })
                .map_err(person_seal_error)
        })
    }
}

/// The rows of one Tick's record that are being written.
pub struct PersonStoreTickSealerV1<'key> {
    writer: Option<Box<dyn PersonTickWriterV1 + 'key>>,
}

impl PersonStoreTickSealerV1<'_> {
    /// The salt that the record's `_records` row stores, none for rows that
    /// aren't sealed.
    #[must_use]
    pub fn salt(&self) -> Option<PersonRecordSaltV1> {
        self.writer.as_ref().map(|writer| writer.salt())
    }

    /// Seal one row. A table's positions must ascend.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the row can't be sealed.
    pub fn seal(
        &mut self,
        row: &PersonTickRowRefV1<'_>,
        values: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        self.writer.as_mut().map_or_else(
            || Ok(values.to_vec()),
            |writer| writer.seal(row, values).map_err(person_seal_error),
        )
    }
}

/// The rows of one Tick's record that are being read.
pub struct PersonStoreTickOpenerV1 {
    reader: Option<Box<dyn PersonTickReaderV1>>,
}

impl PersonStoreTickOpenerV1 {
    /// Open one row.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the stored bytes can't be opened.
    pub fn open(
        &self,
        row: &PersonTickRowRefV1<'_>,
        stored: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        self.reader.as_ref().map_or_else(
            || Ok(Zeroizing::new(stored.to_vec())),
            |reader| reader.open(row, stored).map_err(person_seal_error),
        )
    }
}

fn stored_digest(stored: &[u8]) -> Result<Hash, CoreError> {
    <[u8; 32]>::try_from(stored)
        .map(Hash::from_bytes)
        .map_err(|_| CoreError::Storage("a stored digest is not 32 bytes".to_owned()))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod sweeps;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
