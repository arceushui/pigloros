//! A port write is one durable transaction that restores the store's
//! `synchronous=NORMAL`, and the records join a caller's transaction.

use pos_core::{
    EntityId, ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyStoreErrorV1,
    ResidentKeyStorePortV1 as _, WallTime,
};
use ulid::Ulid;

use super::{SqliteResidentRecords, SqliteStore};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The values `PRAGMA synchronous` reads back for `NORMAL` and `FULL`.
const SYNCHRONOUS_NORMAL: i64 = 1;
const SYNCHRONOUS_FULL: i64 = 2;

const ASSIGNMENT: ResidentKeyAssignmentV1 = ResidentKeyAssignmentV1::RoomSpeech {
    room: EntityId::from_ulid(Ulid::from_bytes([2; 16])),
};

fn level(store: &SqliteStore) -> rusqlite::Result<i64> {
    store
        .conn
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
}

fn file_store() -> Result<(tempfile::TempDir, SqliteStore), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let store = SqliteStore::open(path.to_str().ok_or("non-UTF-8 path")?)?;
    Ok((directory, store))
}

#[test]
fn a_port_write_runs_at_full_and_restores_the_normal_level() -> TestResult {
    let (_directory, mut store) = file_store()?;
    assert_eq!(level(&store)?, SYNCHRONOUS_NORMAL);

    let mut during = None;
    store.resident_write(|_, store| {
        during = level(store).ok();
        Ok(())
    })?;
    assert_eq!(during, Some(SYNCHRONOUS_FULL));
    assert_eq!(level(&store)?, SYNCHRONOUS_NORMAL, "after a write");

    let refused: Result<(), _> =
        store.resident_write(|_, _| Err(ResidentKeyStoreErrorV1::Conflict));
    assert_eq!(refused, Err(ResidentKeyStoreErrorV1::Conflict));
    assert_eq!(level(&store)?, SYNCHRONOUS_NORMAL, "after a refused write");
    Ok(())
}

#[test]
fn a_port_write_is_refused_inside_an_open_transaction_and_a_read_is_not() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    assert_eq!(
        store.assign_resident_key([1; 16], ASSIGNMENT, false),
        Err(ResidentKeyStoreErrorV1::Unavailable)
    );
    assert_eq!(store.resident_key([1; 16])?, None);
    store.conn.execute_batch("ROLLBACK")?;
    assert_eq!(store.resident_key([1; 16])?, None);
    Ok(())
}

#[test]
fn the_records_join_and_roll_back_with_a_callers_transaction() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let assign = || {
        crate::resident_keys::assign(
            &mut SqliteResidentRecords(&store.conn),
            [1; 16],
            ASSIGNMENT,
            false,
        )
    };

    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    assign()?;
    store.conn.execute_batch("ROLLBACK")?;
    assert_eq!(store.resident_key([1; 16])?, None);

    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    assign()?;
    store.conn.execute_batch("COMMIT")?;
    assert_eq!(
        store.resident_key([1; 16])?.map(|row| row.assignment),
        Some(ASSIGNMENT)
    );
    Ok(())
}

#[test]
fn a_damaged_record_is_refused() -> TestResult {
    for record in ["x'ff'", "'text'"] {
        let mut store = SqliteStore::open_in_memory()?;
        store.assign_resident_key([1; 16], ASSIGNMENT, false)?;
        store
            .conn
            .execute_batch(&format!("UPDATE resident_records SET record = {record}"))?;
        assert_eq!(
            store.resident_key([1; 16]),
            Err(ResidentKeyStoreErrorV1::Damaged)
        );
        assert_eq!(
            store.resident_keys(
                ResidentHolderV1::Gateway,
                pos_core::ResidentKeyStateV1::Active
            ),
            Err(ResidentKeyStoreErrorV1::Damaged)
        );
    }
    Ok(())
}

#[test]
fn a_store_without_its_table_is_unavailable() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    store.conn.execute_batch("DROP TABLE resident_records")?;
    let unavailable = Err(ResidentKeyStoreErrorV1::Unavailable);
    assert_eq!(store.resident_key([1; 16]).map(drop), unavailable);
    assert_eq!(
        store
            .resident_key_files(ResidentHolderV1::Gateway)
            .map(drop),
        unavailable
    );
    assert_eq!(
        store.raise_resident_highest_time(WallTime::from_micros(1)),
        unavailable
    );
    assert_eq!(level(&store)?, SYNCHRONOUS_NORMAL);
    Ok(())
}
