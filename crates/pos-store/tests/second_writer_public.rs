//! What one `SqliteStore` handle observes after another handle on the same
//! file committed: the head and sequence, the retry identities, the key
//! registry and the erasure inventory baseline.
//!
//! The writers take turns. Neither store is an installed owner store.
#![cfg(feature = "sqlite")]

use std::sync::Arc;

use pos_core::{
    AppendDedupKey, AppendDedupScope, AppendIdentity, AppendOrDuplicateOutcome, CanonicalBytes,
    CoreError, EntityId, ErasureContainmentGateV1, ErasureInventoryPersistencePortV1, Event,
    EventDraft, EventId, EventStore, Hash, KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1,
    KeyRoleV1, Kind, Seq, SeqRange, TimelineId, TimelineMeta, WallTime,
};
use pos_store::sqlite::SqliteStore;
use tempfile::TempDir;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Writers {
    _directory: TempDir,
    first: SqliteStore,
    second: SqliteStore,
    timeline: TimelineId,
}

impl Writers {
    /// Two handles with a current inventory baseline over one Timeline.
    fn new() -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("shared.sqlite3");
        let path = path.to_str().ok_or("non-UTF-8 path")?;
        let mut first = open(path)?;
        let timeline = first.create_timeline("shared")?.id();
        let mut second = open(path)?;
        refresh(&mut first)?;
        refresh(&mut second)?;
        Ok(Self {
            _directory: directory,
            first,
            second,
            timeline,
        })
    }
}

fn open(path: &str) -> TestResult<SqliteStore> {
    let mut store = SqliteStore::open(path)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    Ok(store)
}

/// Re-read the erasure inventory, which also saves the store's data version.
fn refresh(store: &mut SqliteStore) -> TestResult {
    store.complete_erasure_inventory_snapshot(8)?;
    Ok(())
}

fn draft(payload: &'static [u8]) -> EventDraft {
    EventDraft::new(
        EntityId::new(),
        Kind::new("test.event"),
        CanonicalBytes::from_static(payload),
    )
}

const fn identity() -> AppendIdentity {
    AppendIdentity::new(
        AppendDedupKey::from_keyed_hash([1; 32]),
        AppendDedupScope::from_keyed_hash([2; 32]),
    )
}

fn append_identified(
    store: &mut SqliteStore,
    timeline: TimelineId,
    retried: &EventDraft,
) -> Result<AppendOrDuplicateOutcome, CoreError> {
    store.append_or_duplicate(
        timeline,
        identity(),
        WallTime::from_micros(1_000_000),
        retried.clone(),
    )
}

fn appended(outcome: AppendOrDuplicateOutcome) -> TestResult<EventId> {
    match outcome {
        AppendOrDuplicateOutcome::Appended(event) => Ok(event.id),
        other => Err(format!("expected an append, got {other:?}").into()),
    }
}

fn sequences(events: &[Event]) -> Vec<Seq> {
    events.iter().map(|event| event.seq).collect()
}

#[test]
fn a_commit_by_the_other_writer_is_refused_until_the_inventory_is_read_again() -> TestResult {
    let mut writers = Writers::new()?;
    writers.first.append(writers.timeline, &[draft(b"one")])?;
    refresh(&mut writers.second)?;
    writers.second.append(writers.timeline, &[draft(b"two")])?;

    assert!(matches!(
        writers.first.append(writers.timeline, &[draft(b"three")]),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    assert!(matches!(
        writers.first.read(writers.timeline, SeqRange::all()),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    Ok(())
}

#[test]
fn the_head_and_sequence_follow_the_other_writers_events() -> TestResult {
    let mut writers = Writers::new()?;
    writers.first.append(writers.timeline, &[draft(b"one")])?;
    refresh(&mut writers.second)?;
    writers.second.append(writers.timeline, &[draft(b"two")])?;
    refresh(&mut writers.first)?;
    writers.first.append(writers.timeline, &[draft(b"three")])?;

    let events = writers.first.read(writers.timeline, SeqRange::all())?;
    assert_eq!(sequences(&events), [1, 2, 3].map(Seq::from_u64).to_vec());
    assert_eq!(
        writers.first.logical_head(writers.timeline)?,
        Seq::from_u64(3)
    );
    Ok(())
}

#[test]
fn a_fork_point_is_checked_against_the_head_the_other_writer_left() -> TestResult {
    let mut writers = Writers::new()?;
    writers
        .second
        .append(writers.timeline, &[draft(b"one"), draft(b"two")])?;
    refresh(&mut writers.first)?;
    let fork_at = |at| TimelineMeta {
        fork_point: Some((writers.timeline, Seq::from_u64(at))),
        ..TimelineMeta::root("fork")
    };

    assert!(matches!(
        writers.first.create_timeline_with_meta(fork_at(3)),
        Err(CoreError::ForkBeyondHead {
            fork_seq: 3,
            head: 2
        })
    ));
    let fork = writers.first.create_timeline_with_meta(fork_at(1))?;
    assert_eq!(
        fork.meta.fork_point,
        Some((writers.timeline, Seq::from_u64(1)))
    );
    Ok(())
}

#[test]
fn a_committed_batch_extends_the_head_the_other_writer_left() -> TestResult {
    let mut writers = Writers::new()?;
    let mut next = writers
        .second
        .append(writers.timeline, &[draft(b"one")])?
        .remove(0);
    refresh(&mut writers.first)?;
    let stale = Event {
        id: EventId::new(),
        ..next.clone()
    };
    next.id = EventId::new();
    next.seq = Seq::from_u64(2);
    next.origin = None;

    assert!(matches!(
        writers.first.append_committed(writers.timeline, &[stale]),
        Err(CoreError::Storage(refusal)) if refusal.contains("contiguous")
    ));
    writers.first.append_committed(writers.timeline, &[next])?;

    assert_eq!(
        writers.first.logical_head(writers.timeline)?,
        Seq::from_u64(2)
    );
    Ok(())
}

#[test]
fn retry_identities_recorded_and_removed_by_the_other_writer_take_effect() -> TestResult {
    let mut writers = Writers::new()?;
    let retried = draft(b"identified");
    let original = appended(append_identified(
        &mut writers.second,
        writers.timeline,
        &retried,
    )?)?;
    refresh(&mut writers.first)?;

    assert!(matches!(
        append_identified(&mut writers.first, writers.timeline, &retried)?,
        AppendOrDuplicateOutcome::Duplicate { event_id } if event_id == original
    ));

    refresh(&mut writers.second)?;
    assert_eq!(
        writers.second.remove_append_identities(identity().scope)?,
        1
    );
    refresh(&mut writers.first)?;
    let again = appended(append_identified(
        &mut writers.first,
        writers.timeline,
        &retried,
    )?)?;
    assert_ne!(again, original);
    Ok(())
}

#[test]
fn a_registry_read_before_the_other_writers_change_cannot_replace_it() -> TestResult {
    let mut writers = Writers::new()?;
    let stale = KeyRegistryStateV1::new();
    writers.first.save_key_registry(&stale)?;
    refresh(&mut writers.second)?;
    let mut registry = stale.clone();
    registry.register_key(KeyRegistrationV1::new(
        KeyIdentityV1::new("second-writer", KeyRoleV1::CommunityArtifactEncryption, 1),
        Hash::from_bytes([7; 32]),
        None,
    ))?;
    writers.second.save_key_registry(&registry)?;
    refresh(&mut writers.first)?;

    assert!(matches!(
        writers.first.save_key_registry(&stale),
        Err(CoreError::Serialization(_))
    ));
    assert_eq!(writers.first.load_key_registry()?, Some(registry));
    Ok(())
}
