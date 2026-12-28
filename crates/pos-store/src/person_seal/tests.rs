//! The store's side of sealing while nothing is sealed, and its key rows.

use pos_core::{
    EventId, Kind, PersonKeyColumnV1, PersonTickTableV1, ResidentKeyStorePortV1,
    ResidentPersonDestructionV1, SchemaVersion, ServedPersonKeysPortV1, WallTime,
};

use super::*;
use crate::person_seal_test_support::TestPersonKeyServiceV1;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const VALUES: &[u8] = b"values";

fn unchanged_through(key: &PersonStoreKeyV1) -> TestResult {
    let timeline = TimelineId::new();
    let kind = Kind::new("note.kept");
    let event = PersonEventHeaderV1 {
        timeline,
        seq: Seq::from_u64(1),
        event: EventId::new(),
        entity: EntityId::new(),
        event_type: &kind,
        schema_version: SchemaVersion::V1,
    };
    assert_eq!(key.seal_event(&event, VALUES)?, VALUES);
    assert_eq!(key.open_event(&event, VALUES)?.as_slice(), VALUES);

    let hash = Hash::from_bytes([5; 32]);
    let stored = key.seal_event_hash(timeline, Seq::from_u64(1), hash)?;
    assert_eq!(stored, hash.as_bytes());
    assert_eq!(
        key.open_event_hash(timeline, Seq::from_u64(1), &stored)?,
        hash
    );
    assert!(key
        .open_event_hash(timeline, Seq::from_u64(1), VALUES)
        .is_err());

    let row_key = [PersonKeyColumnV1::Integer(1)];
    let record = PersonRecordRefV1 {
        timeline,
        table: "events",
        row_key: &row_key,
    };
    assert_eq!(key.seal_record(&record, VALUES)?, VALUES);
    assert_eq!(key.open_record(&record, VALUES)?.as_slice(), VALUES);

    let column = PersonColumnV1::Node(timeline);
    assert_eq!(key.seal_column(column, &[6; 32])?, [6; 32]);
    assert_eq!(
        key.open_column(column, &[6; 32])?,
        Hash::from_bytes([6; 32])
    );
    assert!(key.open_column(column, VALUES).is_err());

    let tick = PersonTickRefV1 {
        timeline,
        generation: 1,
        tick: 2,
    };
    let row = PersonTickRowRefV1 {
        table: PersonTickTableV1::Nodes,
        row_key: &row_key,
        position: 0,
    };
    let mut writer = key.seal_tick(&tick)?;
    assert_eq!(writer.salt(), None);
    assert_eq!(writer.seal(&row, VALUES)?, VALUES);
    let reader = key.open_tick(&tick, None)?;
    assert_eq!(reader.open(&row, VALUES)?.as_slice(), VALUES);
    Ok(())
}

fn named() -> PersonKeyAtV1 {
    PersonKeyAtV1 {
        person: EntityId::new(),
        epoch: 2,
    }
}

#[test]
fn the_memory_keys_leave_bytes_as_they_are() -> TestResult {
    let store = MemoryStore::new();
    let sealer = PersonSealerV1::new(store.person_keys().cloned());
    assert!(sealer.service().is_some());
    let timeline = sealer.memory_timeline_key(&store, TimelineId::new())?;
    assert_eq!(timeline.at(), None);
    unchanged_through(&timeline)?;
    let at = named();
    assert_eq!(sealer.memory_row_key(&store, Some(at))?.at(), Some(at));
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn the_sqlite_keys_name_what_a_row_names() -> TestResult {
    let conn = Connection::open_in_memory()?;
    let sealer = PersonSealerV1::new(None);
    assert!(sealer.service().is_none());
    let timeline = sealer.sqlite_timeline_key(&conn, TimelineId::new())?;
    assert_eq!(timeline.at(), None);
    unchanged_through(&timeline)?;
    let at = named();
    assert_eq!(sealer.sqlite_row_key(&conn, Some(at))?.at(), Some(at));
    Ok(())
}

/// Give `person` two person keys in turn, the first one destroyed.
fn two_epochs(store: &mut impl ResidentKeyStorePortV1, person: EntityId) -> TestResult {
    let unread = WallTime::from_micros(0);
    store.assign_resident_person_key([1; 16], person, Hash::from_bytes([1; 32]), unread)?;
    store.begin_resident_person_key_destruction(
        [1; 16],
        ResidentPersonDestructionV1::LogEntry(Hash::from_bytes([9; 32])),
    )?;
    store.finish_resident_person_key_destruction([1; 16])?;
    store.assign_resident_person_key([2; 16], person, Hash::from_bytes([2; 32]), unread)?;
    Ok(())
}

/// The row of a named epoch, else of the highest one, and no other person's.
fn rows_by_epoch(
    person: EntityId,
    read: impl Fn(EntityId, Option<u64>) -> Result<Option<ResidentKeyRowV1>, CoreError>,
) -> TestResult {
    let ids = |of, epoch| read(of, epoch).map(|row| row.map(|row| row.key_id));
    assert_eq!(ids(person, Some(1))?, Some([1; 16]));
    assert_eq!(ids(person, Some(2))?, Some([2; 16]));
    assert_eq!(ids(person, None)?, Some([2; 16]));
    assert_eq!(ids(person, Some(3))?, None);
    assert_eq!(ids(EntityId::new(), None)?, None);
    Ok(())
}

#[test]
fn the_memory_store_reads_a_persons_key_row() -> TestResult {
    let person = EntityId::new();
    let mut store = MemoryStore::new();
    two_epochs(&mut store, person)?;
    rows_by_epoch(person, |of, epoch| memory_person_key_row(&store, of, epoch))
}

#[cfg(feature = "sqlite")]
#[test]
fn the_sqlite_store_reads_a_persons_key_row() -> TestResult {
    let person = EntityId::new();
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("keys.db");
    let text = path.to_str().ok_or("path")?;
    let mut store = SqliteStore::open(text)?;
    two_epochs(&mut store, person)?;
    let conn = Connection::open(text)?;
    rows_by_epoch(person, |of, epoch| sqlite_person_key_row(&conn, of, epoch))?;
    conn.execute_batch("DROP TABLE resident_records")?;
    assert!(sqlite_person_key_row(&conn, person, None).is_err());
    Ok(())
}

#[test]
fn a_served_memory_store_takes_the_service_or_none() -> TestResult {
    let mut store = MemoryStore::new();
    store.serve_person_keys(None)?;
    assert!(store.person_keys().is_none());
    store.serve_person_keys(Some(Arc::new(TestPersonKeyServiceV1)))?;
    assert!(store.person_keys().is_some());
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn a_served_sqlite_store_takes_the_service_or_none() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    store.serve_person_keys(None)?;
    assert!(store.person_keys().is_none());
    store.serve_person_keys(Some(Arc::new(TestPersonKeyServiceV1)))?;
    assert!(store.person_keys().is_some());
    Ok(())
}
