//! SQL of the geographic-evidence check that runs before generic reads.
//!
//! The check must cost the same however many Events other Timelines hold, so
//! the lineage drives the join and a partial index holds the geographic Events.

use pos_core::{GEOGRAPHIC_CELL_EVENT_TYPE, GEOGRAPHIC_EVENT_TYPE};

/// The geographic Event types as an SQL list. `SQLite` uses a partial index
/// only for a query that repeats its condition in literals.
fn event_types() -> String {
    format!("('{GEOGRAPHIC_EVENT_TYPE}', '{GEOGRAPHIC_CELL_EVENT_TYPE}')")
}

/// The statement that creates the index of geographic Events.
pub(super) fn index_sql() -> String {
    format!(
        "CREATE INDEX IF NOT EXISTS idx_events_geographic
             ON events(timeline_id, event_type) WHERE event_type IN {}",
        event_types()
    )
}

/// Whether the Timeline `?1` or one of its ancestors holds geographic evidence.
/// `CROSS JOIN` keeps `SQLite` from reordering the lineage behind `events`.
pub(super) fn query_sql() -> String {
    format!(
        "SELECT EXISTS (
            WITH RECURSIVE timeline_lineage(timeline_id) AS (
                SELECT ?1
                UNION
                SELECT timelines.parent_id
                FROM timelines
                JOIN timeline_lineage
                  ON timelines.id = timeline_lineage.timeline_id
                WHERE timelines.parent_id IS NOT NULL
            )
            SELECT 1
            FROM geographic_presence
            JOIN timeline_lineage
              ON geographic_presence.timeline_id = timeline_lineage.timeline_id
            UNION ALL
            SELECT 1
            FROM timeline_lineage
            CROSS JOIN events
              ON events.timeline_id = timeline_lineage.timeline_id
            WHERE events.event_type IN {}
        )",
        event_types()
    )
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::TimelineId;
    use rusqlite::{params, Connection};

    use super::*;
    use crate::sqlite::SqliteStore;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn plan(store: &SqliteStore) -> rusqlite::Result<String> {
        let mut statement = store
            .conn
            .prepare(&format!("EXPLAIN QUERY PLAN {}", query_sql()))?;
        let lines = statement
            .query_map(params![TimelineId::new().to_string()], |row| {
                row.get::<_, String>(3)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(lines.join("\n"))
    }

    fn assert_events_searched_by_lineage(store: &SqliteStore) -> TestResult {
        let plan = plan(store)?;
        assert!(!plan.contains("SCAN events"), "{plan}");
        let search = "idx_events_geographic (timeline_id=? AND event_type=?)";
        assert!(plan.contains(search), "{plan}");
        Ok(())
    }

    #[test]
    fn events_are_searched_by_lineage_and_never_scanned() -> TestResult {
        let store = SqliteStore::open_in_memory()?;
        assert_events_searched_by_lineage(&store)?;
        // A build without test support has no other index that leads with the Timeline.
        store
            .conn
            .execute_batch("DROP INDEX IF EXISTS idx_events_entity_type")?;
        assert_events_searched_by_lineage(&store)
    }

    fn add_timeline(
        store: &SqliteStore,
        parent: Option<TimelineId>,
    ) -> rusqlite::Result<TimelineId> {
        let timeline = TimelineId::new();
        store.conn.execute(
            "INSERT INTO timelines (id, mode, parent_id, chain_head)
             VALUES (?1, 'factual', ?2, zeroblob(32))",
            params![
                timeline.to_string(),
                parent.map(|parent| parent.to_string())
            ],
        )?;
        Ok(timeline)
    }

    fn add_event(
        store: &SqliteStore,
        timeline: TimelineId,
        event_type: &str,
    ) -> rusqlite::Result<usize> {
        store.conn.execute(
            "INSERT INTO events (timeline_id, seq, event_id, entity_id, event_type, payload,
                 wall_time, schema_version, payload_hash, origin_timeline_id, origin_logical_seq)
             VALUES (?1, 1, ?1, 'entity', ?2, x'00', 0, 1, zeroblob(32), ?1, 1)",
            params![timeline.to_string(), event_type],
        )
    }

    #[test]
    fn evidence_of_either_type_is_found_in_the_lineage_only() -> TestResult {
        for event_type in [GEOGRAPHIC_EVENT_TYPE, GEOGRAPHIC_CELL_EVENT_TYPE] {
            let store = SqliteStore::open_in_memory()?;
            let root = add_timeline(&store, None)?;
            let holder = add_timeline(&store, Some(root))?;
            let child = add_timeline(&store, Some(holder))?;
            let sibling = add_timeline(&store, Some(root))?;
            add_event(&store, root, "test.event")?;
            add_event(&store, holder, event_type)?;
            for (timeline, expected) in [
                (root, false),
                (holder, true),
                (child, true),
                (sibling, false),
            ] {
                assert_eq!(
                    store.timeline_contains_geographic_evidence(timeline)?,
                    expected,
                    "{event_type}"
                );
            }
        }
        Ok(())
    }

    fn holds_the_index(store: &SqliteStore) -> rusqlite::Result<bool> {
        store.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'idx_events_geographic')",
            [],
            |row| row.get(0),
        )
    }

    /// A closed store without the index, whose root holds one geographic Event
    /// and has one Fork, which is returned.
    fn store_without_the_index(path: &str) -> Result<TimelineId, Box<dyn std::error::Error>> {
        let store = SqliteStore::open(path)?;
        let holder = add_timeline(&store, None)?;
        let child = add_timeline(&store, Some(holder))?;
        add_event(&store, holder, GEOGRAPHIC_EVENT_TYPE)?;
        // An open requires the head to name the Events the Timeline holds.
        store.conn.execute(
            "UPDATE timelines SET head_seq = 1 WHERE id = ?1",
            params![holder.to_string()],
        )?;
        store
            .conn
            .execute_batch("DROP INDEX idx_events_geographic")?;
        Ok(child)
    }

    /// The refusal of a writable open of a database changed by `change`, and
    /// whether the refused database holds the index.
    fn refused_after(change: &str) -> Result<(String, bool), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let file = directory.path().join("store.db");
        let path = file.to_str().ok_or("non-UTF-8 path")?;
        store_without_the_index(path)?;
        Connection::open(path)?.execute_batch(change)?;
        let refusal = SqliteStore::open(path).err().ok_or("the open succeeded")?;
        let held = Connection::open(path)?.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master
                 WHERE type = 'index' AND name = 'idx_events_geographic')",
            [],
            |row| row.get(0),
        )?;
        Ok((refusal.to_string(), held))
    }

    #[test]
    fn a_refused_database_gets_no_index() -> TestResult {
        let (refusal, held) = refused_after("UPDATE timelines SET head_seq = 7")?;
        assert!(refusal.contains("contiguous"), "{refusal}");
        assert!(!held);
        Ok(())
    }

    #[test]
    fn an_index_that_cannot_be_made_refuses_the_open() -> TestResult {
        let (refusal, held) = refused_after("CREATE TABLE idx_events_geographic(taken)")?;
        assert!(refusal.contains("idx_events_geographic"), "{refusal}");
        assert!(!held);
        Ok(())
    }

    #[test]
    fn a_database_made_without_the_index_gets_it_on_its_next_writable_open() -> TestResult {
        let directory = tempfile::tempdir()?;
        let file = directory.path().join("store.db");
        let path = file.to_str().ok_or("non-UTF-8 path")?;
        let child = store_without_the_index(path)?;

        // A read-only open makes nothing and answers the same.
        let reader = SqliteStore::open_read_only(path)?;
        assert!(!holds_the_index(&reader)?);
        assert!(reader.timeline_contains_geographic_evidence(child)?);
        drop(reader);

        let store = SqliteStore::open(path)?;
        assert!(holds_the_index(&store)?);
        assert_events_searched_by_lineage(&store)?;
        assert!(store.timeline_contains_geographic_evidence(child)?);
        Ok(())
    }

    #[test]
    fn a_presence_row_alone_is_evidence_for_the_lineage() -> TestResult {
        let store = SqliteStore::open_in_memory()?;
        let holder = add_timeline(&store, None)?;
        let child = add_timeline(&store, Some(holder))?;
        let other = add_timeline(&store, None)?;
        store.conn.execute(
            "INSERT INTO geographic_presence (timeline_id, has_evidence) VALUES (?1, 1)",
            params![holder.to_string()],
        )?;
        for (timeline, expected) in [(holder, true), (child, true), (other, false)] {
            assert_eq!(
                store.timeline_contains_geographic_evidence(timeline)?,
                expected
            );
        }
        Ok(())
    }
}
