//! The writes join a caller's transaction, and a port write is durable and
//! restores the store's `synchronous=NORMAL`.

use std::num::NonZeroU64;

use pos_core::{
    EntityId, ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyRowV1, ResidentKeyStateV1,
    ResidentKeyStoreErrorV1, ResidentKeyStorePortV1 as _,
};
use ulid::Ulid;

use super::{advance_key, durably, erase_key, insert_key, note_file, SqliteStore};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The values `PRAGMA synchronous` reads back for `NORMAL` and `FULL`.
const SYNCHRONOUS_NORMAL: i64 = 1;
const SYNCHRONOUS_FULL: i64 = 2;

fn level(store: &SqliteStore) -> rusqlite::Result<i64> {
    store
        .conn
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
}

const fn row() -> ResidentKeyRowV1 {
    ResidentKeyRowV1 {
        key_id: [1; 16],
        assignment: ResidentKeyAssignmentV1::PersonData {
            person: EntityId::from_ulid(Ulid::from_bytes([2; 16])),
        },
        kept_out_of_copy: false,
        state: ResidentKeyStateV1::Active,
    }
}

fn write_all(store: &SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    insert_key(&store.conn, &row())?;
    advance_key(&store.conn, row().key_id, ResidentKeyStateV1::Destroyed)?;
    note_file(
        &store.conn,
        ResidentHolderV1::Gateway,
        [4; 16],
        Some(NonZeroU64::MIN),
    )
}

fn counts(store: &SqliteStore) -> Result<(usize, usize), ResidentKeyStoreErrorV1> {
    Ok((
        store
            .resident_keys(ResidentHolderV1::Gateway, ResidentKeyStateV1::Destroyed)?
            .len(),
        store.resident_key_files(ResidentHolderV1::Gateway)?.len(),
    ))
}

#[test]
fn the_writes_commit_and_roll_back_with_a_callers_transaction() -> TestResult {
    let store = SqliteStore::open_in_memory()?;

    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    write_all(&store)?;
    assert_eq!(counts(&store)?, (1, 1));
    store.conn.execute_batch("ROLLBACK")?;
    assert_eq!(counts(&store)?, (0, 0));

    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    write_all(&store)?;
    store.conn.execute_batch("COMMIT")?;
    assert_eq!(counts(&store)?, (1, 1));

    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    erase_key(&store.conn, row().key_id)?;
    assert_eq!(counts(&store)?, (0, 1));
    store.conn.execute_batch("ROLLBACK")?;
    assert_eq!(counts(&store)?, (1, 1));
    Ok(())
}

#[test]
fn a_port_write_runs_at_full_and_restores_the_normal_level() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let store = SqliteStore::open(path.to_str().ok_or("non-UTF-8 path")?)?;
    assert_eq!(level(&store)?, SYNCHRONOUS_NORMAL);

    let mut during = None;
    durably(&store.conn, |conn| {
        during = conn
            .query_row("PRAGMA synchronous", [], |row| row.get::<_, i64>(0))
            .ok();
        Ok(())
    })?;
    assert_eq!(during, Some(SYNCHRONOUS_FULL));
    assert_eq!(level(&store)?, SYNCHRONOUS_NORMAL, "after a write");

    let refused = durably(&store.conn, |_| Err(ResidentKeyStoreErrorV1::Conflict));
    assert_eq!(refused, Err(ResidentKeyStoreErrorV1::Conflict));
    assert_eq!(level(&store)?, SYNCHRONOUS_NORMAL, "after a refused write");
    Ok(())
}

#[test]
fn a_port_write_is_refused_inside_an_open_transaction() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    assert_eq!(
        store.note_resident_key_file(ResidentHolderV1::Gateway, [4; 16], None),
        Err(ResidentKeyStoreErrorV1::Unavailable)
    );
    store.conn.execute_batch("ROLLBACK")?;
    assert_eq!(store.resident_key_files(ResidentHolderV1::Gateway)?, []);
    Ok(())
}

#[test]
fn a_person_key_row_changes_only_through_the_transaction_writes() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    insert_key(&store.conn, &row())?;
    assert_eq!(store.resident_key(row().key_id)?, Some(row()));
    assert_eq!(
        store.advance_resident_key(row().key_id, ResidentKeyStateV1::DestructionPending),
        Err(ResidentKeyStoreErrorV1::NeedsKeyRegistry)
    );
    assert_eq!(store.resident_key(row().key_id)?, Some(row()));
    advance_key(&store.conn, row().key_id, ResidentKeyStateV1::Destroyed)?;
    store.erase_resident_key(row().key_id)?;
    assert_eq!(store.resident_key(row().key_id)?, None);
    Ok(())
}
