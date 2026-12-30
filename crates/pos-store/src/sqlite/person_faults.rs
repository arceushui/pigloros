//! What the `SQLite` store does when a note of a Timeline's person key can't be
//! read or a write of a sealed row fails.

use std::error::Error;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use pos_core::store::{EventReadBounds, SeqRange};
use pos_core::{
    CanonicalBytes, CoreError, EntityId, ErasureContainmentGateV1, EventDraft, EventStore, Kind,
    Seq, TimelineId, TimelineMeta,
};
use pos_crypto::chain::Blake3Hasher;
use rusqlite::Connection;

use super::{person_key_of_columns, PersonSealerV1, SqliteStore, StoredForkRowV1};
use crate::classified_fork_fixture::{draft, hash, Authority, TICK_KIND};
use crate::{ForkEventAuthorityErrorV1, ForkEventProvenanceAuthorityPortV1};

type TestResult = Result<(), Box<dyn Error>>;

fn stored<T: std::fmt::Debug>(outcome: Result<T, CoreError>) -> TestResult {
    match outcome {
        Err(CoreError::Storage(_)) => Ok(()),
        other => Err(format!("expected a storage error, got {other:?}").into()),
    }
}

fn open() -> Result<SqliteStore, CoreError> {
    let mut store = SqliteStore::open_in_memory()?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    Ok(store)
}

fn note() -> EventDraft {
    EventDraft::new(
        EntityId::new(),
        Kind::new("note.kept"),
        CanonicalBytes::from_vec(b"secret".to_vec()),
    )
}

#[test]
fn a_note_that_cannot_be_read_is_reported() -> TestResult {
    let conn = Connection::open_in_memory()?;
    let timeline = TimelineId::new();
    let sealer = PersonSealerV1::new(None);
    let mut memory = crate::memory::MemoryStore::new();
    memory.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let clear = memory.create_timeline("clear")?.id();
    let mut events = memory.append(clear, &[note()])?;
    let mut open_one = |conn: &Connection| {
        SqliteStore::open_events_in_place_on(
            conn,
            &sealer,
            &Blake3Hasher,
            (timeline, 0),
            &mut events,
        )
    };
    stored(SqliteStore::person_key_at_on(&conn, timeline))?;
    stored(open_one(&conn))?;
    stored(SqliteStore::event_row_key_on(
        &conn,
        timeline,
        Seq::from_u64(1),
    ))?;

    conn.execute_batch(
        "CREATE TABLE timeline_owners (timeline_id TEXT, owner_id TEXT, key_epoch INTEGER)",
    )?;
    // The note is empty, and the row of the Event can't be read.
    stored(open_one(&conn))?;
    conn.execute(
        "INSERT INTO timeline_owners VALUES (?1, ?2, NULL)",
        [timeline.to_string(), EntityId::new().to_string()],
    )?;
    // Whether the Timeline is the host's can't be read without its identity.
    stored(SqliteStore::person_key_at_on(&conn, timeline))?;
    conn.execute_batch("CREATE TABLE erasure_store_identity (singleton INTEGER, identity BLOB)")?;
    stored(SqliteStore::person_key_at_on(&conn, timeline))?;
    Ok(())
}

#[test]
fn a_row_with_half_a_key_or_no_child_is_refused() -> TestResult {
    let conn = Connection::open_in_memory()?;
    let sealer = PersonSealerV1::new(None);
    let person = EntityId::new().to_string();
    stored(person_key_of_columns(Some(&person), None))?;
    stored(person_key_of_columns(None, Some(1)))?;
    for (key_person, child) in [
        (Some(person), TimelineId::new().to_string()),
        (None, "no child".to_owned()),
    ] {
        let row = StoredForkRowV1 {
            record: Vec::new(),
            key_person,
            key_epoch: None,
            child,
        };
        let opened = super::open_fork_record(
            &conn,
            &sealer,
            "fork_append_operations",
            pos_core::PersonKeyColumnV1::Integer(1),
            row,
        );
        assert!(opened.is_err());
    }
    Ok(())
}

#[test]
fn an_owned_timeline_needs_the_store_identity_and_the_key_rows() -> TestResult {
    let person = EntityId::new();
    let meta = |name: &str| TimelineMeta::root_owned(name, person);
    for damage in [
        "DROP TABLE erasure_store_identity",
        "INSERT INTO resident_records (kind, record_key, record) VALUES (0, x'01', x'00')",
    ] {
        let mut store = open()?;
        let root = store.create_timeline_with_meta(meta("owned"))?.id();
        store.append(root, &[note()])?;
        store.conn.execute_batch(damage)?;
        assert!(
            store.create_timeline_with_meta(meta("late")).is_err(),
            "{damage}"
        );
        assert!(
            store.fork(root, Seq::from_u64(1), "child").is_err(),
            "{damage}"
        );
        assert!(store.read(root, SeqRange::all()).is_err(), "{damage}");
        // A key row that can't be read says nothing about the key itself.
        let suffix = store.read_fork_event_suffix(root, 1);
        assert!(
            !matches!(
                suffix,
                Err(ForkEventAuthorityErrorV1::Erased | ForkEventAuthorityErrorV1::Unavailable)
            ),
            "{damage}: {suffix:?}"
        );
    }
    Ok(())
}

#[test]
fn damaged_key_rows_name_no_current_epoch() -> TestResult {
    let store = open()?;
    store.conn.execute_batch(
        "INSERT INTO resident_records (kind, record_key, record) VALUES (0, x'01', x'00')",
    )?;
    stored(store.person_key_epochs())
}

/// Stop the database at its first progress check in `read`, then at its second,
/// and so on. A read that was stopped fails or answers in full.
fn stopped_at_every_step(
    store: &mut SqliteStore,
    read: impl Fn(&SqliteStore) -> Result<String, CoreError>,
) -> TestResult {
    let expected = read(store)?;
    for steps in 0..100_000_usize {
        let stopped = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stopped);
        let mut left = Some(steps);
        store.conn.progress_handler(
            1,
            Some(move || {
                let stop = left == Some(0);
                left = left.and_then(|left| left.checked_sub(1));
                flag.fetch_or(stop, Ordering::SeqCst);
                stop
            }),
        )?;
        let outcome = read(store);
        store.conn.progress_handler(0, None::<fn() -> bool>)?;
        let stopped = stopped.load(Ordering::SeqCst);
        match outcome {
            Ok(found) => assert_eq!(found, expected, "stopped at step {steps}"),
            Err(error) => assert!(stopped, "step {steps}: {error:?}"),
        }
        if !stopped {
            return Ok(());
        }
    }
    Err("the read never ran to its end".into())
}

#[test]
fn a_stopped_database_never_answers_a_part_of_an_owned_timeline() -> TestResult {
    let mut store = open()?;
    let meta = TimelineMeta::root_owned("owned", EntityId::new());
    let root = store.create_timeline_with_meta(meta)?.id();
    store.append(root, &[note(), note()])?;
    stopped_at_every_step(&mut store, |store| {
        let page = store.stored_rows_page(root, None, 8, 1 << 20)?;
        Ok(format!("{page:?}"))
    })?;
    stopped_at_every_step(&mut store, |store| {
        let events = store.read(root, SeqRange::all())?;
        Ok(format!("{events:?}"))
    })?;
    stopped_at_every_step(&mut store, |store| {
        let bounds = EventReadBounds::new(128, 128, 8, 8);
        let events = store.read_bounded(root, SeqRange::all(), bounds)?;
        Ok(format!("{events:?}"))
    })
}

#[test]
fn a_classified_append_that_cannot_be_written_leaves_no_event() -> TestResult {
    // A refused operation row reads as a repeated operation.
    for (table, refusal) in [
        (
            "fork_event_origins",
            ForkEventAuthorityErrorV1::StorageIndeterminate,
        ),
        (
            "fork_append_operations",
            ForkEventAuthorityErrorV1::Conflict,
        ),
    ] {
        let mut store = open()?;
        let authority = Authority::open(&mut store)?;
        let fork = authority.admit(&mut store, 0xb1)?;
        let permit = authority.host_permit(&store, fork)?;
        let before = store.read(fork, SeqRange::all())?;
        store.conn.execute_batch(&format!(
            "CREATE TRIGGER fault BEFORE INSERT ON {table}
             BEGIN SELECT RAISE(ABORT, 'write denied'); END"
        ))?;
        let appended = store.append_classified(
            &authority.session,
            &permit,
            hash(0x71),
            draft(30, TICK_KIND),
        );
        assert_eq!(appended.map(drop), Err(refusal), "{table}");
        assert_eq!(store.read(fork, SeqRange::all())?, before, "{table}");
    }
    Ok(())
}
