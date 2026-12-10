use pos_core::{ids::TimelineId, CoreError};
use rusqlite::{params, Connection};

use crate::sqlite::SqliteStore;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn insert(conn: &Connection, timeline: TimelineId, lifecycle: i64) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO erasure_fence_rows (timeline_id, erasure_request_id, lifecycle_code)
         VALUES (?1, ?2, ?3)",
        params![timeline.to_string(), vec![7_u8; 32], lifecycle],
    )
}

#[test]
fn only_a_timeline_with_a_row_is_frozen() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let frozen = TimelineId::new();
    insert(&store.conn, frozen, 2)?;
    assert!(store.timeline_has_erasure_fence_rows(frozen)?);
    assert!(!store.timeline_has_erasure_fence_rows(TimelineId::new())?);
    Ok(())
}

#[test]
fn every_row_lifecycle_freezes() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    for lifecycle in 2..=6 {
        let timeline = TimelineId::new();
        insert(&store.conn, timeline, lifecycle)?;
        assert!(store.timeline_has_erasure_fence_rows(timeline)?);
    }
    Ok(())
}

#[test]
fn a_malformed_row_fails_closed() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    store
        .conn
        .execute_batch("PRAGMA ignore_check_constraints = ON")?;
    let timeline = TimelineId::new();
    insert(&store.conn, timeline, 9)?;
    assert!(matches!(
        store.timeline_has_erasure_fence_rows(timeline),
        Err(CoreError::Storage(message)) if message.contains("malformed")
    ));
    Ok(())
}

#[test]
fn a_missing_table_fails_closed() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    store.conn.execute_batch("DROP TABLE erasure_fence_rows")?;
    assert!(matches!(
        store.timeline_has_erasure_fence_rows(TimelineId::new()),
        Err(CoreError::Storage(message)) if message.contains("unreadable")
    ));
    Ok(())
}

#[test]
fn a_planted_row_freezes_and_a_planted_malformed_row_fails_closed() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let frozen = TimelineId::new();
    store.plant_erasure_fence_row_for_test(frozen, 2)?;
    assert!(store.timeline_has_erasure_fence_rows(frozen)?);
    let malformed = TimelineId::new();
    store.plant_malformed_erasure_fence_row_for_test(malformed, 9)?;
    assert!(store.timeline_has_erasure_fence_rows(malformed).is_err());
    Ok(())
}

#[test]
fn a_valid_plant_keeps_the_check_constraints() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let refused = store.plant_erasure_fence_row_for_test(TimelineId::new(), 9);
    assert!(matches!(
        refused,
        Err(CoreError::Storage(message)) if message.contains("CHECK")
    ));
    Ok(())
}

#[test]
fn a_failed_malformed_plant_restores_the_check_constraints() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let timeline = TimelineId::new();
    store.plant_malformed_erasure_fence_row_for_test(timeline, 9)?;
    let duplicate = store.plant_malformed_erasure_fence_row_for_test(timeline, 9);
    assert!(matches!(
        duplicate,
        Err(CoreError::Storage(message)) if message.contains("UNIQUE")
    ));
    assert!(insert(&store.conn, TimelineId::new(), 9).is_err());
    Ok(())
}
