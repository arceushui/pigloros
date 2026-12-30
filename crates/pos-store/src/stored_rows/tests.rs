//! What a page of stored rows says about a Timeline.

use std::sync::Arc;

use pos_core::{
    CanonicalBytes, ErasureContainmentGateV1, EventDraft, EventStore, Kind, TimelineId,
    TimelineMeta,
};

use super::*;
use crate::memory::MemoryStore;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// An owned root of `person` with `events` Events, and one of nobody.
fn owned_and_clear(
    store: &mut dyn EventStore,
    person: EntityId,
    events: usize,
) -> Result<(TimelineId, TimelineId), CoreError> {
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let meta = TimelineMeta::root_owned("owned", person);
    let owned = store.create_timeline_with_meta(meta)?.id();
    let clear = store.create_timeline("clear")?.id();
    let draft = EventDraft::new(
        EntityId::new(),
        Kind::new("note.kept"),
        CanonicalBytes::from_vec(b"secret".to_vec()),
    );
    for _ in 0..events {
        store.append(owned, std::slice::from_ref(&draft))?;
    }
    store.append(clear, &[draft])?;
    Ok((owned, clear))
}

/// Every page of a Timeline, read with the given limits.
fn pages(
    read: impl Fn(Option<&[u8]>) -> Result<StoredRowsPageV1, CoreError>,
) -> Result<Vec<StoredRowsPageV1>, CoreError> {
    let mut pages = vec![read(None)?];
    while let Some(next) = pages.last().and_then(|page| page.next.clone()) {
        // A page that takes no row would be read again without end.
        assert!(pages.len() < 16, "the pages don't advance");
        pages.push(read(Some(&next))?);
    }
    Ok(pages)
}

fn sealed_pages(pages: &[StoredRowsPageV1], count: usize, person: EntityId) {
    assert_eq!(pages.len(), count);
    for page in pages {
        assert!(!page.clear);
        assert_eq!(page.keys, [(person, 1)]);
    }
}

/// A page takes its first row whatever its size, then only rows that fit.
#[test]
fn a_page_takes_a_first_row_and_then_rows_up_to_its_limits() {
    let mut no_room = StoredRowsFillV1::new(0, 0);
    assert!(no_room.takes(1));
    assert!(!no_room.takes(0));
    let mut fill = StoredRowsFillV1::new(8, 10);
    assert!(fill.takes(4));
    assert!(fill.takes(6));
    assert!(!fill.takes(1));
}

#[test]
fn the_memory_store_pages_the_events_of_a_timeline() -> TestResult {
    let person = EntityId::new();
    let mut store = MemoryStore::new();
    let (owned, clear) = owned_and_clear(&mut store, person, 3)?;
    let whole = pages(|after| store.stored_rows_page(owned, after, 8, 1 << 20))?;
    sealed_pages(&whole, 1, person);
    let by_row = pages(|after| store.stored_rows_page(owned, after, 1, 1 << 20))?;
    sealed_pages(&by_row, 3, person);
    let by_bytes = pages(|after| store.stored_rows_page(owned, after, 8, 0))?;
    sealed_pages(&by_bytes, 3, person);
    let open = store.stored_rows_page(clear, None, 8, 1 << 20)?;
    assert!(open.clear);
    assert!(open.keys.is_empty());
    let none = store.stored_rows_page(TimelineId::new(), None, 8, 1 << 20)?;
    assert_eq!((none.clear, none.next, none.keys.len()), (false, None, 0));
    assert!(store
        .stored_rows_page(owned, Some(&[1, 2]), 8, 1 << 20)
        .is_err());
    Ok(())
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use rusqlite::Connection;

    use super::*;
    use crate::sqlite::SqliteStore;

    /// A file store with an owned Timeline, and another connection to it.
    struct FileStoreV1 {
        store: SqliteStore,
        other: Connection,
        owned: TimelineId,
        clear: TimelineId,
        person: EntityId,
        _directory: tempfile::TempDir,
    }

    impl FileStoreV1 {
        fn new(events: usize) -> Result<Self, Box<dyn std::error::Error>> {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("rows.db");
            let text = path.to_str().ok_or("path")?;
            let mut store = SqliteStore::open(text)?;
            let person = EntityId::new();
            let (owned, clear) = owned_and_clear(&mut store, person, events)?;
            let other = Connection::open(text)?;
            other.execute_batch("PRAGMA foreign_keys = OFF")?;
            Ok(Self {
                store,
                other,
                owned,
                clear,
                person,
                _directory: directory,
            })
        }

        fn page(&self, timeline: TimelineId) -> Result<StoredRowsPageV1, CoreError> {
            self.store.stored_rows_page(timeline, None, 8, 1 << 20)
        }
    }

    #[test]
    fn the_sqlite_store_pages_the_rows_of_a_timeline() -> TestResult {
        let file = FileStoreV1::new(3)?;
        let read = |after: Option<&[u8]>, rows, bytes| {
            file.store.stored_rows_page(file.owned, after, rows, bytes)
        };
        sealed_pages(&pages(|after| read(after, 8, 1 << 20))?, 1, file.person);
        sealed_pages(&pages(|after| read(after, 1, 1 << 20))?, 3, file.person);
        sealed_pages(&pages(|after| read(after, 8, 0))?, 3, file.person);
        let open = file.page(file.clear)?;
        assert!(open.clear);
        assert!(open.keys.is_empty());
        for cursor in [
            &[][..],
            // Cut short in a length, and longer than what follows.
            &[0, 1],
            &[0, 1, 0, 0, 0, 9],
            // An integer of one byte, text that isn't UTF-8, an unknown kind.
            &[0, 0, 0, 0, 0, 1, 7],
            &[0, 1, 0, 0, 0, 1, 0xff],
            &[0, 9, 0, 0, 0, 0],
            // One value for the two columns of the key.
            &[0, 2, 0, 0, 0, 0],
        ] {
            assert!(read(Some(cursor), 8, 1 << 20).is_err(), "{cursor:?}");
        }
        file.other
            .execute("UPDATE events SET payload = x'00'", [])?;
        assert!(file.page(file.owned)?.clear);
        Ok(())
    }

    /// A rowid can change between two pages, as when the database is rebuilt,
    /// so a page resumes after the primary key of the last row it read.
    #[test]
    fn a_page_resumes_by_primary_key_when_rowids_change() -> TestResult {
        let file = FileStoreV1::new(3)?;
        let owned = file.owned.to_string();
        file.other.execute(
            "UPDATE events SET payload = x'00' WHERE timeline_id = ?1 AND seq = 3",
            [&owned],
        )?;
        let first = file.store.stored_rows_page(file.owned, None, 1, 1 << 20)?;
        assert!(!first.clear);
        file.other.execute(
            "UPDATE events SET rowid = -rowid WHERE timeline_id = ?1 AND seq = 3",
            [&owned],
        )?;
        let mut pages = vec![first];
        while let Some(next) = pages.last().and_then(|page| page.next.clone()) {
            let page = file
                .store
                .stored_rows_page(file.owned, Some(&next), 1, 1 << 20)?;
            pages.push(page);
        }
        assert_eq!(pages.len(), 3);
        assert_eq!(pages.iter().filter(|page| page.clear).count(), 1);
        Ok(())
    }

    #[test]
    fn a_page_cannot_resume_after_a_key_that_is_no_key() -> TestResult {
        let file = FileStoreV1::new(3)?;
        file.other.execute(
            "UPDATE events SET seq = 1.5 WHERE timeline_id = ?1 AND seq = 1",
            [file.owned.to_string()],
        )?;
        let first = file.store.stored_rows_page(file.owned, None, 1, 1 << 20)?;
        let next = first.next.ok_or("one page")?;
        let resumed = file
            .store
            .stored_rows_page(file.owned, Some(&next), 1, 1 << 20);
        assert!(resumed.is_err());
        Ok(())
    }

    /// The node and edge rows of the dependency graph have no column for
    /// content in clear, so a page reads neither: a read of one would fail.
    #[test]
    fn a_page_reads_no_row_of_the_dependency_graph() -> TestResult {
        let file = FileStoreV1::new(3)?;
        for table in [
            "counterfactual_dependency_nodes",
            "counterfactual_dependency_edge_blocks",
        ] {
            file.other.execute_batch(&format!(
                "DROP TABLE IF EXISTS {table};
                 CREATE TABLE {table} (unreadable);
                 INSERT INTO {table} VALUES (x'00');"
            ))?;
        }
        let read = pages(|after| file.store.stored_rows_page(file.owned, after, 8, 1 << 20))?;
        sealed_pages(&read, 1, file.person);
        Ok(())
    }

    /// A database need not have every listed table.
    #[test]
    fn a_table_that_the_database_lacks_holds_no_rows() -> TestResult {
        let file = FileStoreV1::new(3)?;
        file.other
            .execute("DROP TABLE fork_intervention_admissions", [])?;
        let read = pages(|after| file.store.stored_rows_page(file.owned, after, 8, 1 << 20))?;
        sealed_pages(&read, 1, file.person);
        Ok(())
    }

    #[test]
    fn a_page_resumes_within_a_table_keyed_by_bytes() -> TestResult {
        let file = FileStoreV1::new(1)?;
        file.other.execute(DEDUP_ROW_SQL, [])?;
        file.other.execute(
            "INSERT INTO geographic_admission_dedup
             (fingerprint, timeline_id, event_id, expires_at, sealed, key_person, key_epoch)
             SELECT ?1, timeline_id, event_id, 0, sealed, key_person, key_epoch
             FROM geographic_admission_dedup",
            [[1_u8; 48].as_slice()],
        )?;
        let by_row = pages(|after| file.store.stored_rows_page(file.owned, after, 1, 1 << 20))?;
        sealed_pages(&by_row, 3, file.person);
        Ok(())
    }

    /// The columns of a duplicate row of a sealed Timeline, made from the row
    /// record of its Event.
    const DEDUP_ROW_SQL: &str = "INSERT INTO geographic_admission_dedup
        (fingerprint, timeline_id, intent, event_id, expires_at, sealed, key_person, key_epoch)
        SELECT zeroblob(48), timeline_id, NULL, event_id, 0, sealed, key_person, key_epoch
        FROM events WHERE sealed IS NOT NULL";

    #[test]
    fn a_column_in_clear_or_missing_counts_as_clear() -> TestResult {
        let file = FileStoreV1::new(1)?;
        file.other.execute(DEDUP_ROW_SQL, [])?;
        sealed_pages(&[file.page(file.owned)?], 1, file.person);
        // The store refuses these rows itself, so put them past its checks.
        file.other
            .execute_batch("PRAGMA ignore_check_constraints = ON")?;
        for change in [
            "fingerprint = zeroblob(32)",
            "sealed = x'00'",
            "sealed = NULL",
            "intent = zeroblob(32)",
            "key_person = NULL",
            "key_epoch = NULL",
            "key_person = 'nobody'",
            "key_epoch = -1",
        ] {
            file.other
                .execute("DELETE FROM geographic_admission_dedup", [])?;
            file.other.execute(DEDUP_ROW_SQL, [])?;
            file.other.execute(
                &format!("UPDATE geographic_admission_dedup SET {change}"),
                [],
            )?;
            assert!(file.page(file.owned)?.clear, "{change}");
        }
        file.other
            .execute_batch("ALTER TABLE geographic_admission_dedup RENAME COLUMN sealed TO kept")?;
        assert!(file.page(file.owned).is_err());
        Ok(())
    }

    #[test]
    fn a_row_of_a_table_that_is_not_written_counts_as_clear() -> TestResult {
        let file = FileStoreV1::new(1)?;
        let registered = "INSERT INTO artifact_registration_timelines
            (timeline_id, registration_address) VALUES (?1, zeroblob(32))";
        let other = TimelineId::new().inner().to_bytes();
        file.other.execute(registered, [other.as_slice()])?;
        assert!(!file.page(file.owned)?.clear);
        let owned = file.owned.inner().to_bytes();
        file.other.execute(registered, [owned.as_slice()])?;
        assert!(file.page(file.owned)?.clear);
        file.other
            .execute("DELETE FROM artifact_registration_timelines", [])?;
        assert!(!file.page(file.owned)?.clear);
        file.other.execute(
            "INSERT INTO world_key_evidence VALUES (zeroblob(32), x'02')",
            [],
        )?;
        assert!(file.page(file.owned)?.clear);
        Ok(())
    }
}
