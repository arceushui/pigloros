//! The indexed reads of Subject Export claims on the `exports` Timeline, on
//! the Memory and `SQLite` stores.

use std::sync::Arc;

use pos_core::{
    CanonicalBytes, CorrelationId, EntityId, ErasureContainmentGateV1, Event, EventDraft, EventId,
    EventStore, Kind, TimelineId,
};
use pos_store::{memory::MemoryStore, sqlite::SqliteStore};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const REQUEST: &str = "export.request.v1";
const VOLUME: &str = "export.volume.v1";

fn draft(entity: EntityId, event_type: &str, correlation: CorrelationId) -> EventDraft {
    let mut draft = EventDraft::new(
        entity,
        Kind::new(event_type),
        CanonicalBytes::from_vec(vec![1]),
    );
    draft.correlation_id = Some(correlation);
    draft
}

fn id_of(read: Option<Event>) -> Option<EventId> {
    read.map(|event| event.id)
}

fn assert_claim_reads<S: EventStore>(mut store: S) -> TestResult {
    let exports = store.create_timeline("exports")?.id();
    let empty = store.create_timeline("empty")?.id();
    let entities = [EntityId::new(), EntityId::new(), EntityId::new()];
    let correlations = [
        CorrelationId::new(),
        CorrelationId::new(),
        CorrelationId::new(),
    ];
    let committed = store.append(
        exports,
        &[
            draft(entities[0], REQUEST, correlations[0]),
            draft(entities[1], VOLUME, correlations[1]),
            draft(entities[2], "test.note", correlations[2]),
        ],
    )?;

    for (entity, event) in entities.into_iter().zip(&committed).take(2) {
        let read = store.read_export_claim_by_entity(exports, entity)?;
        assert_eq!(id_of(read), Some(event.id));
    }
    for (timeline, entity) in [
        (exports, entities[2]),
        (exports, EntityId::new()),
        (empty, entities[0]),
        (TimelineId::new(), entities[0]),
    ] {
        let read = store.read_export_claim_by_entity(timeline, entity)?;
        assert_eq!(id_of(read), None);
    }

    let read = store.read_export_claim_by_correlation(exports, correlations[1])?;
    assert_eq!(id_of(read), Some(committed[1].id));
    for (timeline, correlation) in [
        (exports, correlations[0]),
        (exports, correlations[2]),
        (empty, correlations[1]),
    ] {
        let read = store.read_export_claim_by_correlation(timeline, correlation)?;
        assert_eq!(id_of(read), None);
    }

    assert_eq!(store.count_export_requests(exports, 10)?, 1);
    assert_eq!(store.count_export_requests(empty, 10)?, 0);
    assert_eq!(store.count_export_requests(TimelineId::new(), 10)?, 0);
    store.append(
        exports,
        &[
            draft(EntityId::new(), REQUEST, CorrelationId::new()),
            draft(EntityId::new(), REQUEST, CorrelationId::new()),
        ],
    )?;
    for (maximum, counted) in [(0, 1), (1, 2), (2, 3), (3, 3), (usize::MAX, 3)] {
        assert_eq!(store.count_export_requests(exports, maximum)?, counted);
    }
    Ok(())
}

fn assert_claim_reads_are_fenced<S: EventStore>(mut store: S) -> TestResult {
    let exports = store.create_timeline("exports")?.id();
    let entity = EntityId::new();
    let correlation = CorrelationId::new();
    store.append(exports, &[draft(entity, VOLUME, correlation)])?;
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    store.bind_erasure_gate(Arc::clone(&gate))?;
    gate.block_timeline(exports);

    let errors = [
        store.read_export_claim_by_entity(exports, entity).err(),
        store
            .read_export_claim_by_correlation(exports, correlation)
            .err(),
        store.count_export_requests(exports, 1).err(),
    ];
    for error in errors {
        assert_eq!(
            error.map(|error| error.to_string()),
            Some("erasure containment boundary is unavailable".to_owned())
        );
    }
    Ok(())
}

#[test]
fn memory_reads_export_claims() -> TestResult {
    assert_claim_reads(MemoryStore::new())
}

#[test]
fn sqlite_reads_export_claims() -> TestResult {
    assert_claim_reads(SqliteStore::open_in_memory()?)
}

#[test]
fn memory_fences_export_claim_reads() -> TestResult {
    assert_claim_reads_are_fenced(MemoryStore::new())
}

#[test]
fn sqlite_fences_export_claim_reads() -> TestResult {
    assert_claim_reads_are_fenced(SqliteStore::open_in_memory()?)
}
