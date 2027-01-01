//! The store's side of sealing, its key rows and what its Timelines do with
//! them.

use pos_core::store::{
    AppendDedupKey, AppendDedupScope, AppendIdentity, AppendOrDuplicateOutcome, EventReadBounds,
    SeqRange,
};
use pos_core::trusted_clock::{GuardMonotonicSourceV1, ScriptedGuardMonotonicSourceV1};
use pos_core::{
    CounterfactualFactsV1, CounterfactualStoreErrorV1, CounterfactualStorePortV1,
    ErasureContainmentGateV1, EventDraft, EventId, EventStore, HostTimelineReadPermitV1, Kind,
    PersonKeyColumnV1, PersonKeyRefV1, PersonTickTableV1, ResidentKeyAssignmentV1,
    ResidentKeyStorePortV1, ResidentPersonDestructionV1, SchemaVersion, ServedPersonKeysPortV1,
    TimelineMeta, WallTime,
};
#[cfg(feature = "sqlite")]
use pos_core::{ErasureInventoryPersistencePortV1, ErasureProtectedEffectDispositionV1};

use std::collections::BTreeMap;

use super::*;
use crate::fae1_fixture::{pin_policy, request_for, Port, Shape, Spec, World, PARENT_CUT};
use crate::failing_keys::FailingKeysV1;
use crate::person_seal_test_support::TestPersonKeyServiceV1;
use crate::{
    ForkAttributionIssuerPolicyInstallationPortV1, ForkEventAuthorityErrorV1,
    ForkEventProvenanceAuthorityPortV1, ForkManifestPublicationErrorV1,
    ForkReplayAuthorityReadErrorV1, ForkReplayAuthorityReadPortV1, ForkReplayLineageReadErrorV1,
    ForkReplayReadBudgetV1, ForkReplayReadLimitsV1,
};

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
    assert_eq!(key.seal_one(&record, VALUES)?, VALUES);
    assert_eq!(key.open_one(&record, VALUES)?.as_slice(), VALUES);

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
fn the_memory_keys_leave_bytes_of_an_unowned_timeline_as_they_are() -> TestResult {
    let store = MemoryStore::new();
    let sealer = PersonSealerV1::new(None);
    assert!(sealer.service().is_none());
    let timeline = sealer.memory_timeline_key(&store, TimelineId::new())?;
    assert_eq!(timeline.at(), None);
    unchanged_through(&timeline)
}

#[cfg(feature = "sqlite")]
#[test]
fn the_sqlite_keys_leave_bytes_of_an_unowned_timeline_as_they_are() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("clear.db");
    let text = path.to_str().ok_or("path")?;
    drop(SqliteStore::open(text)?);
    let conn = Connection::open(text)?;
    let sealer = PersonSealerV1::new(None);
    let timeline = sealer.sqlite_timeline_key(&conn, TimelineId::new())?;
    assert_eq!(timeline.at(), None);
    unchanged_through(&timeline)
}

#[test]
fn a_named_key_needs_the_service() -> TestResult {
    let store = MemoryStore::new();
    let at = named();
    assert!(matches!(
        PersonSealerV1::new(None).memory_row_key(&store, Some(at)),
        Err(CoreError::Storage(text)) if text == "there is no person key service"
    ));
    let sealer = PersonSealerV1::new(Some(Arc::new(TestPersonKeyServiceV1)));
    assert!(sealer.service().is_some());
    let key = sealer.memory_row_key(&store, Some(at))?;
    assert_eq!(key.at(), Some(at));
    let column = PersonColumnV1::Location;
    let stored = key.seal_column(column, &[6; 32])?;
    assert_ne!(stored, [6; 32]);
    assert_eq!(key.open_column(column, &stored)?, Hash::from_bytes([6; 32]));
    Ok(())
}

#[test]
fn a_record_of_one_value_holds_one_value() -> TestResult {
    let sealer = PersonSealerV1::new(Some(Arc::new(TestPersonKeyServiceV1)));
    let key = sealer.memory_row_key(&MemoryStore::new(), Some(named()))?;
    let record = PersonRecordRefV1 {
        timeline: TimelineId::new(),
        table: "events",
        row_key: &[PersonKeyColumnV1::Integer(1)],
    };
    let one_column = key.seal_one(&record, VALUES)?;
    assert_eq!(key.open_one(&record, &one_column)?.as_slice(), VALUES);
    let other = key.seal_record(&record, VALUES)?;
    assert!(matches!(
        key.open_one(&record, &other),
        Err(CoreError::Storage(text)) if text == "a row record does not hold one value"
    ));
    Ok(())
}

#[test]
fn opened_bytes_are_counted_against_a_reads_bounds() -> TestResult {
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let timeline = store.create_timeline("bounded")?.id();
    let events = store.append(timeline, &[draft(b"eight by".to_vec())])?;
    let size = events
        .iter()
        .map(|event| event.payload.len() + event.event_type.as_str().len())
        .sum::<usize>();
    let bounds = |payload, total| EventReadBounds::new_with_total_bytes(payload, 128, 8, 8, total);
    ensure_opened_bytes_bound(&events, bounds(8, size))?;
    assert!(matches!(
        ensure_opened_bytes_bound(&events, bounds(7, size)),
        Err(CoreError::PayloadTooLarge { size: 8 })
    ));
    assert!(matches!(
        ensure_opened_bytes_bound(&events, bounds(8, size - 1)),
        Err(CoreError::ReadBytesTooLarge { .. })
    ));
    Ok(())
}

/// The room of a sealed payload is the widest header of 168 bytes, a block of
/// padding, the tag of 16 bytes and a block of spare.
#[test]
fn a_bounded_read_gives_a_sealed_payload_exactly_its_room() {
    let bounds = EventReadBounds::new_with_total_bytes(10, 128, 8, 8, 1024);
    let room = 168 + 128 + 16 + 128;
    let stored = |payload: usize| planned_event_bytes(room + 4 + payload, 4, true, bounds);
    assert!(matches!(stored(10), Ok(14)));
    assert!(matches!(
        stored(11),
        Err(CoreError::PayloadTooLarge { size: 11 })
    ));
}

#[cfg(feature = "sqlite")]
#[test]
fn a_stored_payload_that_does_not_match_its_hash_is_not_opened() -> TestResult {
    let sealer = PersonSealerV1::new(Some(Arc::new(TestPersonKeyServiceV1)));
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let key = sealer.memory_row_key(&store, Some(named()))?;
    let timeline = store.create_timeline("clear")?.id();
    let mut events = store.append(timeline, &[draft(VALUES.to_vec())])?;
    let event = events.first_mut().ok_or("no Event")?;
    event.payload_hash = Hash::from_bytes([9; 32]);
    let refused = key.open_stored(&pos_crypto::chain::Blake3Hasher, timeline, event);
    assert!(matches!(
        refused,
        Err(CoreError::Storage(text)) if text == "a sealed payload does not match its stored hash"
    ));
    Ok(())
}

#[test]
fn a_ticks_rows_open_under_the_salt_that_sealed_them() -> TestResult {
    let sealer = PersonSealerV1::new(Some(Arc::new(TestPersonKeyServiceV1)));
    let key = sealer.memory_row_key(&MemoryStore::new(), Some(named()))?;
    let tick = PersonTickRefV1 {
        timeline: TimelineId::new(),
        generation: 1,
        tick: 2,
    };
    let row = PersonTickRowRefV1 {
        table: PersonTickTableV1::Nodes,
        row_key: &[PersonKeyColumnV1::Integer(1)],
        position: 0,
    };
    let mut writer = key.seal_tick(&tick)?;
    let salt = writer.salt().ok_or("a sealed record has a salt")?;
    let stored = writer.seal(&row, VALUES)?;
    assert_ne!(stored, VALUES);
    let reader = key.open_tick(&tick, Some(salt.as_slice()))?;
    assert_eq!(reader.open(&row, &stored)?.as_slice(), VALUES);
    assert!(reader.open(&row, VALUES).is_err());
    assert!(key.open_tick(&tick, None).is_err());
    // The Tick's key is derived when the record is opened, not for each row.
    let nil = PersonTickRefV1 {
        timeline: TimelineId::from_ulid(ulid::Ulid::nil()),
        ..tick
    };
    assert!(key.open_tick(&nil, Some(salt.as_slice())).is_err());
    Ok(())
}

#[test]
fn a_key_service_error_keeps_its_meaning() {
    assert!(matches!(
        person_seal_error(PersonSealErrorV1::KeyNotActive),
        CoreError::ErasureAccessFrozen
    ));
    assert!(matches!(
        person_seal_error(PersonSealErrorV1::Unavailable),
        CoreError::ErasureContainmentUnavailable
    ));
    assert!(matches!(
        person_seal_error(PersonSealErrorV1::Refused),
        CoreError::Storage(_)
    ));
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

/// A key service that can't be reached.
struct UnreachableKeysV1;

impl PersonSealPortV1 for UnreachableKeysV1 {
    fn person_key(
        &self,
        _person: EntityId,
        _epoch: Option<u64>,
        _row: Option<&ResidentKeyRowV1>,
    ) -> Result<PersonKeyRefV1, PersonSealErrorV1> {
        Err(PersonSealErrorV1::Unavailable)
    }

    fn lend(
        &self,
        _key: &PersonKeyRefV1,
    ) -> Result<Box<dyn PersonSealSessionV1>, PersonSealErrorV1> {
        Err(PersonSealErrorV1::Unavailable)
    }
}

/// What a store needs for these cases.
trait SealingStoreV1: EventStore + ResidentKeyStorePortV1 + ServedPersonKeysPortV1 {}

impl<T: EventStore + ResidentKeyStorePortV1 + ServedPersonKeysPortV1> SealingStoreV1 for T {}

fn open_stores() -> Result<Vec<Box<dyn SealingStoreV1>>, CoreError> {
    let mut stores: Vec<Box<dyn SealingStoreV1>> = vec![Box::new(MemoryStore::new())];
    #[cfg(feature = "sqlite")]
    stores.push(Box::new(SqliteStore::open_in_memory()?));
    for store in &mut stores {
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    }
    Ok(stores)
}

fn draft(payload: Vec<u8>) -> EventDraft {
    EventDraft::new(
        EntityId::new(),
        Kind::new("note.kept"),
        CanonicalBytes::from_vec(payload),
    )
}

/// An owned root with one Event.
fn owned_root(
    store: &mut dyn SealingStoreV1,
    person: EntityId,
) -> Result<(TimelineId, Event), CoreError> {
    let meta = TimelineMeta::root_owned("owned", person);
    let timeline = store.create_timeline_with_meta(meta)?.id();
    let mut appended = store.append(timeline, &[draft(b"secret".to_vec())])?;
    appended
        .pop()
        .map(|event| (timeline, event))
        .ok_or(CoreError::TimelineNotFound(timeline))
}

fn payloads(events: &[Event]) -> Vec<&[u8]> {
    events
        .iter()
        .map(|event| event.payload.as_slice())
        .collect()
}

#[test]
fn an_owned_timeline_reads_back_what_was_appended() -> TestResult {
    for mut store in open_stores()? {
        let (root, event) = owned_root(store.as_mut(), EntityId::new())?;
        assert_eq!(event.payload.as_slice(), b"secret");
        let child = store.fork(root, Seq::from_u64(1), "child")?.id();
        store.append(child, &[draft(b"later".to_vec())])?;
        let read = store.read(child, SeqRange::all())?;
        assert_eq!(payloads(&read), [b"secret".as_slice(), b"later"]);
        assert_eq!(read[0].payload_hash, event.payload_hash);
        let own = store.read_own(child, SeqRange::all())?;
        assert_eq!(payloads(&own), [b"later".as_slice()]);
        let found = store.read_event_by_id(child, event.id)?;
        assert_eq!(
            found.map(|found| found.payload),
            Some(event.payload.clone())
        );
        let bounds = EventReadBounds::new(6, 16, 4, 4);
        let page = store.read_bounded(child, SeqRange::all(), bounds)?;
        assert_eq!(payloads(&page), payloads(&read));
        let tight = EventReadBounds::new(5, 16, 4, 4);
        assert!(matches!(
            store.read_bounded(child, SeqRange::all(), tight),
            Err(CoreError::PayloadTooLarge { size: 6 })
        ));
    }
    Ok(())
}

#[test]
fn the_largest_opened_payload_is_stored_and_no_larger_one() -> TestResult {
    for mut store in open_stores()? {
        let (root, _) = owned_root(store.as_mut(), EntityId::new())?;
        let largest = vec![7; MAX_PERSON_EVENT_PAYLOAD_BYTES];
        store.append(root, &[draft(largest.clone())])?;
        let read = store.read(root, SeqRange::all())?;
        assert_eq!(read[1].payload.as_slice(), largest.as_slice());
        let over = vec![7; MAX_PERSON_EVENT_PAYLOAD_BYTES + 1];
        assert!(store.append(root, &[draft(over)]).is_err());
        assert_eq!(store.read(root, SeqRange::all())?.len(), 2);
    }
    Ok(())
}

#[test]
fn a_host_without_a_key_service_stores_nothing_of_a_person() -> TestResult {
    for mut store in open_stores()? {
        let (root, _) = owned_root(store.as_mut(), EntityId::new())?;
        store.serve_person_keys(None)?;
        let clear = store.create_timeline("clear")?.id();
        store.append(clear, &[draft(b"open".to_vec())])?;
        let meta = TimelineMeta::root_owned("second", EntityId::new());
        for refused in [
            store.create_timeline_with_meta(meta).map(drop),
            store.append(root, &[draft(b"more".to_vec())]).map(drop),
            store.read(root, SeqRange::all()).map(drop),
        ] {
            assert!(matches!(
                refused,
                Err(CoreError::Storage(text)) if text == "there is no person key service"
            ));
        }
        store.serve_person_keys(Some(Arc::new(UnreachableKeysV1)))?;
        assert!(matches!(
            store.read(root, SeqRange::all()),
            Err(CoreError::ErasureContainmentUnavailable)
        ));
    }
    Ok(())
}

#[test]
fn a_destroyed_key_answers_as_erased_and_leaves_its_root_out() -> TestResult {
    for mut store in open_stores()? {
        let person = EntityId::new();
        let unread = WallTime::from_micros(0);
        store.assign_resident_person_key([1; 16], person, Hash::from_bytes([1; 32]), unread)?;
        let (root, event) = owned_root(store.as_mut(), person)?;
        let child = store.fork(root, Seq::from_u64(1), "child")?.id();
        let kept = owned_root(store.as_mut(), EntityId::new())?.0;
        assert_eq!(store.root_timeline_count_bounded(8)?, 2);
        store.begin_resident_person_key_destruction(
            [1; 16],
            ResidentPersonDestructionV1::LogEntry(Hash::from_bytes([9; 32])),
        )?;
        store.finish_resident_person_key_destruction([1; 16])?;
        for refused in [
            store.read(root, SeqRange::all()).map(drop),
            store.read_event_by_id(child, event.id).map(drop),
            store.append(root, &[draft(b"more".to_vec())]).map(drop),
            store.fork(root, Seq::from_u64(1), "late").map(drop),
        ] {
            assert!(matches!(refused, Err(CoreError::ErasureAccessFrozen)));
        }
        assert_eq!(store.root_timeline_count_bounded(8)?, 1);
        assert_eq!(store.read(kept, SeqRange::all())?.len(), 1);
    }
    Ok(())
}

/// A key that is pending or destroyed answers as an erased Timeline does, and
/// never as corrupt state.
fn counterfactual_rows_read_as_erased<S>(mut store: S) -> TestResult
where
    S: SealingStoreV1 + CounterfactualStorePortV1,
{
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let person = EntityId::new();
    let unread = WallTime::from_micros(0);
    store.assign_resident_person_key([1; 16], person, Hash::from_bytes([1; 32]), unread)?;
    let (root, _) = owned_root(&mut store, person)?;
    let fork = store.fork(root, Seq::from_u64(1), "child")?.id();
    let facts = CounterfactualFactsV1 {
        plan_digest: Hash::from_bytes([5; 32]),
        dependency_graph_digest: Hash::from_bytes([3; 32]),
        trust_epoch: 0,
        revocation_epoch: 0,
        erasure_epoch: 0,
    };
    store.publish_counterfactual_facts(fork, facts)?;
    assert!(store.current_counterfactual_basis(fork).is_ok());
    store.begin_resident_person_key_destruction(
        [1; 16],
        ResidentPersonDestructionV1::LogEntry(Hash::from_bytes([9; 32])),
    )?;
    let erased = Some(CounterfactualStoreErrorV1::StorageFailure);
    for finished in [false, true] {
        if finished {
            store.finish_resident_person_key_destruction([1; 16])?;
        }
        assert_eq!(store.current_counterfactual_basis(fork).err(), erased);
        assert_eq!(
            store.publish_counterfactual_facts(fork, facts).err(),
            erased
        );
    }
    Ok(())
}

#[test]
fn memory_counterfactual_rows_under_a_destroyed_key_read_as_erased() -> TestResult {
    counterfactual_rows_read_as_erased(MemoryStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_counterfactual_rows_under_a_destroyed_key_read_as_erased() -> TestResult {
    counterfactual_rows_read_as_erased(SqliteStore::open_in_memory()?)
}

#[test]
fn the_memory_chain_covers_the_stored_bytes() -> TestResult {
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let (root, _) = owned_root(&mut store, EntityId::new())?;
    let child = store.fork(root, Seq::from_u64(1), "child")?.id();
    store.append(child, &[draft(b"later".to_vec())])?;
    let stored = store.stored_chain_hashes(child, Seq::from_u64(2))?;
    assert_eq!(stored.len(), 2);
    assert_eq!(stored[1], store.chain_hash_at(child, Seq::from_u64(2))?);
    let opened = store.read(child, SeqRange::all())?;
    let hasher = store.event_hasher();
    let folded = hasher.hash_event(
        &hasher.genesis_hash(),
        opened[0].id.to_string().as_bytes(),
        &opened[0].payload,
    );
    assert_ne!(folded, stored[0]);
    assert_eq!(store.stored_chain_hashes(child, Seq::from_u64(1))?.len(), 1);
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn the_sqlite_row_holds_sealed_bytes_and_a_changed_row_is_refused() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("sealed.db");
    let text = path.to_str().ok_or("path")?;
    let mut store = SqliteStore::open(text)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let person = EntityId::new();
    let (root, event) = owned_root(&mut store, person)?;
    let conn = Connection::open(text)?;
    let (payload, sealed, named, epoch) = conn.query_row(
        "SELECT payload, sealed, key_person, key_epoch FROM events",
        [],
        |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        },
    )?;
    assert_ne!(payload, b"secret");
    assert_ne!(sealed, event.payload_hash.as_bytes());
    assert_eq!((named, epoch), (person.to_string(), 1));
    conn.execute("UPDATE events SET payload = x'00'", [])?;
    assert!(store.read(root, SeqRange::all()).is_err());
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn an_exact_retry_answers_the_same_after_a_restart() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("retry.db");
    let text = path.to_str().ok_or("path")?;
    let identity = AppendIdentity::new(
        AppendDedupKey::from_keyed_hash([3; 32]),
        AppendDedupScope::from_keyed_hash([4; 32]),
    );
    let mut first = None;
    for _ in 0..2 {
        let mut store = SqliteStore::open(text)?;
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        let timeline = match first {
            Some((timeline, _)) => timeline,
            None => owned_root(&mut store, EntityId::new())?.0,
        };
        let mut same = draft(b"once".to_vec());
        if let Some((_, entity)) = first {
            same.entity = entity;
        }
        let entity = same.entity;
        let now = WallTime::from_micros(1);
        let answer = store.append_or_duplicate(timeline, identity, now, same.clone())?;
        assert_eq!(
            matches!(answer, AppendOrDuplicateOutcome::Appended(_)),
            first.is_none()
        );
        let retry = store.append_or_duplicate(timeline, identity, now, same)?;
        assert!(matches!(retry, AppendOrDuplicateOutcome::Duplicate { .. }));
        let other = EventDraft {
            entity,
            ..draft(b"twice".to_vec())
        };
        let conflict = store.append_or_duplicate(timeline, identity, now, other)?;
        assert!(matches!(conflict, AppendOrDuplicateOutcome::Conflict));
        first = Some((timeline, entity));
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn an_event_row_that_does_not_name_its_timelines_key_is_refused() -> TestResult {
    let forged = CanonicalBytes::from_vec(b"forged".to_vec());
    let other = format!("key_person = '{}'", EntityId::new());
    for change in [
        "sealed = NULL, key_person = NULL, key_epoch = NULL",
        other.as_str(),
        "key_epoch = 2",
    ] {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("forged.db");
        let text = path.to_str().ok_or("path")?;
        let mut store = SqliteStore::open(text)?;
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        let (root, event) = owned_root(&mut store, EntityId::new())?;
        drop(store);
        let hash = pos_crypto::chain::Blake3Hasher.hash_payload(&forged);
        Connection::open(text)?.execute(
            &format!("UPDATE events SET payload = ?1, payload_hash = ?2, {change}"),
            rusqlite::params![forged.as_slice(), hash.as_bytes().as_slice()],
        )?;
        let mut store = SqliteStore::open(text)?;
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        for outcome in [
            store.read(root, SeqRange::all()).map(drop),
            store.read_event_by_id(root, event.id).map(drop),
        ] {
            assert!(
                matches!(&outcome, Err(CoreError::Storage(message))
                    if message == "a stored row does not name its Timeline's key"),
                "{change}: {outcome:?}"
            );
        }
    }
    Ok(())
}

/// A suffix read says that a history is erased, or can't be read now, and not
/// that it is corrupt.
fn a_suffix_read_names_the_key_state<S>(mut store: S) -> TestResult
where
    S: SealingStoreV1 + ForkEventProvenanceAuthorityPortV1,
{
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let person = EntityId::new();
    let unread = WallTime::from_micros(0);
    store.assign_resident_person_key([1; 16], person, Hash::from_bytes([1; 32]), unread)?;
    let (root, _) = owned_root(&mut store, person)?;
    store.serve_person_keys(Some(Arc::new(UnreachableKeysV1)))?;
    assert_eq!(
        store.read_fork_event_suffix(root, 1).err(),
        Some(ForkEventAuthorityErrorV1::Unavailable)
    );
    store.serve_person_keys(Some(Arc::new(TestPersonKeyServiceV1)))?;
    store.begin_resident_person_key_destruction(
        [1; 16],
        ResidentPersonDestructionV1::LogEntry(Hash::from_bytes([9; 32])),
    )?;
    assert_eq!(
        store.read_fork_event_suffix(root, 1).err(),
        Some(ForkEventAuthorityErrorV1::Erased)
    );
    Ok(())
}

#[test]
fn a_memory_suffix_read_names_the_key_state() -> TestResult {
    a_suffix_read_names_the_key_state(MemoryStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn a_sqlite_suffix_read_names_the_key_state() -> TestResult {
    a_suffix_read_names_the_key_state(SqliteStore::open_in_memory()?)
}

type ReplayRead = Result<Vec<Event>, ForkReplayLineageReadErrorV1>;

/// The limits, the clock and the bounds of one complete Event read.
fn complete_read(
    read: impl FnOnce(EventReadBounds, &mut ForkReplayReadBudgetV1<'_>) -> ReplayRead,
) -> Result<ReplayRead, Box<dyn std::error::Error>> {
    let limits = ForkReplayReadLimitsV1::new(8, 128, 512, 16_384, 1_000_000)?;
    let mut clock = ScriptedGuardMonotonicSourceV1::new([std::time::Duration::ZERO]);
    let start = clock.mark();
    let mut budget = ForkReplayReadBudgetV1::new(limits, start, &mut clock)?;
    let bounds =
        EventReadBounds::new_with_total_bytes_and_elapsed(128, 128, 8, 4, 1_024, 1_000_000);
    Ok(read(bounds, &mut budget))
}

/// The key service can stop answering between any two steps of a complete
/// Event read. The read then fails as a whole, at the latest when it opens,
/// and names what the service said: erased or unavailable, not corrupt.
fn replay_reads_fail_when_the_key_service_stops<S: SealingStoreV1>(
    mut store: S,
    read: impl Fn(&S, TimelineId) -> Result<ReplayRead, Box<dyn std::error::Error>>,
) -> TestResult {
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let (root, _) = owned_root(&mut store, EntityId::new())?;
    let child = store.fork(root, Seq::from_u64(1), "child")?.id();
    let unavailable = ForkReplayLineageReadErrorV1::ContainmentUnavailable;
    let frozen = ForkReplayLineageReadErrorV1::AccessFrozen;
    let opening =
        ForkReplayLineageReadErrorV1::Read(ForkReplayAuthorityReadErrorV1::CorruptAuthority);
    for (failure, allowed) in [
        (PersonSealErrorV1::Unavailable, vec![unavailable]),
        (PersonSealErrorV1::KeyNotActive, vec![frozen]),
        // A refusal is neither: it shows up as corrupt where a row is opened.
        (PersonSealErrorV1::Refused, vec![unavailable, opening]),
    ] {
        let mut refused = Vec::new();
        let mut answered = 0;
        for calls in 0..64 {
            store.serve_person_keys(Some(Arc::new(FailingKeysV1::new(calls, failure))))?;
            let outcome = read(&store, child)?;
            match outcome {
                Ok(events) => answered = events.len(),
                Err(error) => refused.push(error),
            }
        }
        assert_eq!(answered, 1);
        assert!(
            allowed.iter().all(|error| refused.contains(error))
                && refused.iter().all(|error| allowed.contains(error)),
            "{failure:?}: {refused:?}"
        );
    }
    Ok(())
}

#[test]
fn a_memory_replay_read_fails_when_the_key_service_stops() -> TestResult {
    replay_reads_fail_when_the_key_service_stops(MemoryStore::new(), |store, child| {
        complete_read(|bounds, budget| {
            store.read_fork_replay_events(child, SeqRange::all(), bounds, budget)
        })
    })
}

#[cfg(feature = "sqlite")]
#[test]
fn a_sqlite_replay_read_fails_when_the_key_service_stops() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    replay_reads_fail_when_the_key_service_stops(store, |store, child| {
        let interval = store.begin_protected_effect_interval()?;
        let result = complete_read(|bounds, budget| {
            store.read_fork_replay_events(child, SeqRange::all(), bounds, budget)
        });
        store.finish_protected_effect_interval(
            interval,
            ErasureProtectedEffectDispositionV1::Rollback,
        )?;
        result
    })
}

/// A committed publication of an owned Fork reads only while the keys of its
/// history can be used.
fn a_publication_read_names_the_key_state<S>(mut store: S) -> TestResult
where
    S: SealingStoreV1 + Port + ForkAttributionIssuerPolicyInstallationPortV1,
{
    let shape = Shape::Mixed;
    let world = World::new(shape, true)?;
    let built = world.build(&Spec::default())?;
    world.seed_sealed_destination(&mut store)?;
    pin_policy(&mut store, &built.policy)?;
    store.import_verified(&request_for(&world, &built))?;
    let child = world.child_at(0)?.id;
    let head = PARENT_CUT + shape.events();
    assert!(store.read_committed(child, head).is_ok());
    for (failure, expected) in [
        (
            PersonSealErrorV1::Unavailable,
            ForkManifestPublicationErrorV1::Unavailable,
        ),
        (
            PersonSealErrorV1::KeyNotActive,
            ForkManifestPublicationErrorV1::Erased,
        ),
    ] {
        store.serve_person_keys(Some(Arc::new(FailingKeysV1::new(0, failure))))?;
        assert_eq!(store.read_committed(child, head).err(), Some(expected));
    }
    Ok(())
}

#[test]
fn a_memory_publication_read_names_the_key_state() -> TestResult {
    a_publication_read_names_the_key_state(MemoryStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn a_sqlite_publication_read_names_the_key_state() -> TestResult {
    a_publication_read_names_the_key_state(SqliteStore::open_in_memory()?)
}

/// Each person's highest epoch, destroyed keys included, and no other key.
fn epochs_of_two_persons<S: ResidentKeyStorePortV1>(
    store: &mut S,
    read: impl Fn(&S) -> Result<BTreeMap<EntityId, u64>, CoreError>,
) -> TestResult {
    assert!(read(store)?.is_empty());
    let (person, other) = (EntityId::new(), EntityId::new());
    two_epochs(store, person)?;
    let unread = WallTime::from_micros(0);
    store.assign_resident_person_key([3; 16], other, Hash::from_bytes([3; 32]), unread)?;
    let room = ResidentKeyAssignmentV1::RoomSpeech {
        room: EntityId::new(),
    };
    store.assign_resident_key([4; 16], room, false, unread)?;
    assert_eq!(read(store)?, BTreeMap::from([(person, 2), (other, 1)]));
    Ok(())
}

#[test]
fn the_memory_store_lists_each_persons_current_epoch() -> TestResult {
    epochs_of_two_persons(&mut MemoryStore::new(), MemoryStore::person_key_epochs)
}

#[cfg(feature = "sqlite")]
#[test]
fn the_sqlite_store_lists_each_persons_current_epoch() -> TestResult {
    epochs_of_two_persons(
        &mut SqliteStore::open_in_memory()?,
        SqliteStore::person_key_epochs,
    )
}

/// The recorded owner of an owned Timeline is its owner, also once it is
/// frozen, and an unowned Timeline has none.
fn reads_the_recorded_owner<S: SealingStoreV1>(
    store: &mut S,
    read: impl Fn(&S, &HostTimelineReadPermitV1, TimelineId) -> Result<Option<EntityId>, CoreError>,
) -> TestResult {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let person = EntityId::new();
    let (owned, _) = owned_root(store, person)?;
    let unowned = store.create_timeline("clear")?.id();
    let permit = gate.host_timeline_read_permit();
    assert_eq!(read(store, &permit, owned)?, Some(person));
    assert_eq!(read(store, &permit, unowned)?, None);
    gate.freeze_timeline_for_test(owned);
    assert_eq!(read(store, &permit, owned)?, Some(person));
    Ok(())
}

#[test]
fn the_memory_store_reads_the_recorded_owner() -> TestResult {
    reads_the_recorded_owner(
        &mut MemoryStore::new(),
        MemoryStore::recorded_timeline_owner,
    )
}

#[cfg(feature = "sqlite")]
#[test]
fn the_sqlite_store_reads_the_recorded_owner() -> TestResult {
    reads_the_recorded_owner(
        &mut SqliteStore::open_in_memory()?,
        SqliteStore::recorded_timeline_owner,
    )
}

/// The key of an owned Timeline is its owner's first one, an unowned Timeline
/// has none, and another gate's permit reads nothing.
fn reads_the_timeline_key<S: SealingStoreV1>(
    store: &mut S,
    read: impl Fn(&S, &HostTimelineReadPermitV1, TimelineId) -> Result<Option<PersonKeyAtV1>, CoreError>,
) -> TestResult {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let person = EntityId::new();
    let (owned, _) = owned_root(store, person)?;
    let unowned = store.create_timeline("clear")?.id();
    let permit = gate.host_timeline_read_permit();
    let key = PersonKeyAtV1 { person, epoch: 1 };
    assert_eq!(read(store, &permit, owned)?, Some(key));
    assert_eq!(read(store, &permit, unowned)?, None);
    let other = ErasureContainmentGateV1::new_test_open().host_timeline_read_permit();
    assert!(matches!(
        read(store, &other, owned),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    Ok(())
}

/// A gate that holds no verified inventory reads no key, not even with its own
/// permit.
fn reads_no_key_without_an_inventory<S: SealingStoreV1>(
    store: &mut S,
    read: impl Fn(&S, &HostTimelineReadPermitV1, TimelineId) -> Result<Option<PersonKeyAtV1>, CoreError>,
) -> TestResult {
    let gate = Arc::new(ErasureContainmentGateV1::new_fail_closed());
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let permit = gate.host_timeline_read_permit();
    assert!(matches!(
        read(store, &permit, TimelineId::new()),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    Ok(())
}

#[test]
fn the_memory_store_reads_no_key_without_an_inventory() -> TestResult {
    reads_no_key_without_an_inventory(&mut MemoryStore::new(), MemoryStore::timeline_person_key)
}

#[cfg(feature = "sqlite")]
#[test]
fn the_sqlite_store_reads_no_key_without_an_inventory() -> TestResult {
    reads_no_key_without_an_inventory(
        &mut SqliteStore::open_in_memory()?,
        SqliteStore::timeline_person_key,
    )
}

#[test]
fn the_memory_store_reads_the_timeline_key() -> TestResult {
    reads_the_timeline_key(&mut MemoryStore::new(), MemoryStore::timeline_person_key)
}

#[cfg(feature = "sqlite")]
#[test]
fn the_sqlite_store_reads_the_timeline_key() -> TestResult {
    reads_the_timeline_key(
        &mut SqliteStore::open_in_memory()?,
        SqliteStore::timeline_person_key,
    )
}

/// The keyed digest and epoch that the test service's key of `person` and
/// `epoch` answers for `digest`.
fn test_key_mac(
    person: EntityId,
    epoch: u64,
    digest: &[u8; 32],
) -> Result<(u64, [u8; 32]), PersonSealErrorV1> {
    let service = TestPersonKeyServiceV1;
    let key = service.person_key(person, Some(epoch), None)?;
    let keyed = service.lend(&key)?.room_request_mac(digest)?;
    Ok((epoch, keyed))
}

/// A room request is keyed under the person's key of the asked epoch, or of
/// their highest one, and only while that key is active.
fn macs_a_room_request<S: ResidentKeyStorePortV1>(
    store: &mut S,
    mac: impl Fn(&S, EntityId, Option<u64>, &[u8; 32]) -> Result<(u64, [u8; 32]), CoreError>,
) -> TestResult {
    let (person, other) = (EntityId::new(), EntityId::new());
    let plain = [6; 32];
    let first = mac(store, person, None, &plain)?;
    assert_eq!(first, test_key_mac(person, 1, &plain)?);
    assert_eq!(mac(store, person, Some(1), &plain)?, first);
    assert_ne!(mac(store, other, None, &plain)?.1, first.1);
    assert_ne!(mac(store, person, None, &[7; 32])?.1, first.1);
    two_epochs(store, person)?;
    let second = mac(store, person, None, &plain)?;
    assert_eq!(second, test_key_mac(person, 2, &plain)?);
    assert_ne!(second.1, first.1);
    assert!(matches!(
        mac(store, person, Some(1), &plain),
        Err(CoreError::ErasureAccessFrozen)
    ));
    Ok(())
}

#[test]
fn the_memory_store_keys_a_room_request() -> TestResult {
    macs_a_room_request(&mut MemoryStore::new(), MemoryStore::room_request_mac)
}

#[cfg(feature = "sqlite")]
#[test]
fn the_sqlite_store_keys_a_room_request() -> TestResult {
    macs_a_room_request(
        &mut SqliteStore::open_in_memory()?,
        SqliteStore::room_request_mac,
    )
}
