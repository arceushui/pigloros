//! The readiness entry of the B6 fence reconciliation, through the public
//! store seam: a writable handle reconciles and refuses, a read-only handle
//! reports Ready without touching the table.

use pos_core::{
    ErasureInventoryPersistencePortV1, ErasureLifecycleV1, ErasureVerifiedEmptyInventoryQueryV1,
    ErasureVerifiedInventoryQueryV1, ErasureVerifiedInventoryV1, TimelineId,
    ERASURE_MAX_INVENTORY_REQUESTS,
};
use pos_store::sqlite::{
    erasure_fence_ready::{ErasureFenceNotReadyV1, ErasureFenceReadyV1},
    SqliteStore,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn temp_database() -> Result<(tempfile::NamedTempFile, String), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or("database path is not UTF-8")?
        .to_owned();
    Ok((database, path))
}

/// The inventory core verifies from a store with no erasure request.
fn empty_inventory(
    store: &mut SqliteStore,
) -> Result<ErasureVerifiedInventoryV1, Box<dyn std::error::Error>> {
    let snapshot = store.complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?;
    Ok(ErasureVerifiedEmptyInventoryQueryV1::new(snapshot)
        .verified_inventory(ERASURE_MAX_INVENTORY_REQUESTS)?)
}

/// A row for a request the verified chains do not contain, as damage leaves it.
fn seed_stray_row(path: &str) -> rusqlite::Result<()> {
    rusqlite::Connection::open(path)?
        .execute(
            "INSERT INTO erasure_fence_rows (timeline_id, erasure_request_id, lifecycle_code)
             VALUES (?1, ?2, ?3)",
            rusqlite::params![
                TimelineId::new().to_string(),
                [7_u8; 32].as_slice(),
                ErasureLifecycleV1::AccessFrozen as u8
            ],
        )
        .map(|_| ())
}

fn row_count(path: &str) -> rusqlite::Result<i64> {
    rusqlite::Connection::open(path)?.query_row(
        "SELECT count(*) FROM erasure_fence_rows",
        [],
        |row| row.get(0),
    )
}

#[test]
fn a_writable_handle_reconciles_a_consistent_table() -> TestResult {
    let (_database, path) = temp_database()?;
    let mut store = SqliteStore::open(&path)?;
    let inventory = empty_inventory(&mut store)?;
    assert_eq!(
        store.reconcile_erasure_fence_rows_for_ready(&inventory),
        Ok(ErasureFenceReadyV1::Reconciled)
    );
    assert_eq!(row_count(&path)?, 0);
    Ok(())
}

#[test]
fn a_writable_handle_is_not_ready_when_the_reconciliation_refuses() -> TestResult {
    let (_database, path) = temp_database()?;
    let mut store = SqliteStore::open(&path)?;
    let inventory = empty_inventory(&mut store)?;
    seed_stray_row(&path)?;
    assert_eq!(
        store.reconcile_erasure_fence_rows_for_ready(&inventory),
        Err(ErasureFenceNotReadyV1)
    );
    assert_eq!(row_count(&path)?, 1);
    Ok(())
}

#[test]
fn a_read_only_handle_is_ready_without_reconciling() -> TestResult {
    let (_database, path) = temp_database()?;
    drop(SqliteStore::open(&path)?);
    seed_stray_row(&path)?;
    let mut store = SqliteStore::open_read_only(&path)?;
    let inventory = empty_inventory(&mut store)?;
    assert_eq!(
        store.reconcile_erasure_fence_rows_for_ready(&inventory),
        Ok(ErasureFenceReadyV1::Skipped)
    );
    assert_eq!(row_count(&path)?, 1);
    Ok(())
}
