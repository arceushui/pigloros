//! The test key service and the ways to set a key service on a store.

use std::sync::Arc;

use pos_core::{
    EventId, Kind, PersonColumnV1, PersonEventHeaderV1, PersonKeyColumnV1, PersonRecordRefV1,
    PersonTickRefV1, PersonTickRowRefV1, PersonTickTableV1, ResidentKeyAssignmentV1,
    ResidentKeyStateV1, SchemaVersion, Seq, TimelineId, WallTime,
};
use ulid::Ulid;

use super::*;
use crate::memory::MemoryStore;
#[cfg(feature = "sqlite")]
use crate::sqlite::SqliteStore;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn person() -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([0x66; 16]))
}

fn timeline() -> TimelineId {
    TimelineId::from_ulid(Ulid::from_bytes([0x22; 16]))
}

fn event(kind: &Kind) -> PersonEventHeaderV1<'_> {
    PersonEventHeaderV1 {
        timeline: timeline(),
        seq: Seq::from_u64(4),
        event: EventId::from_ulid(Ulid::from_bytes([0x33; 16])),
        entity: person(),
        event_type: kind,
        schema_version: SchemaVersion::V1,
    }
}

const ROW_KEY: &[PersonKeyColumnV1<'_>] = &[
    PersonKeyColumnV1::Integer(-7),
    PersonKeyColumnV1::Text("words"),
    PersonKeyColumnV1::Blob(&[1, 2, 3]),
];

const fn record(table: &str) -> PersonRecordRefV1<'_> {
    PersonRecordRefV1 {
        timeline: TimelineId::from_ulid(Ulid::from_bytes([0x22; 16])),
        table,
        row_key: ROW_KEY,
    }
}

fn tick() -> PersonTickRefV1 {
    PersonTickRefV1 {
        timeline: timeline(),
        generation: 2,
        tick: 9,
    }
}

const fn tick_row(table: PersonTickTableV1, position: u64) -> PersonTickRowRefV1<'static> {
    PersonTickRowRefV1 {
        table,
        row_key: ROW_KEY,
        position,
    }
}

fn session_of(
    service: &dyn PersonSealPortV1,
    person: EntityId,
) -> Result<Box<dyn PersonSealSessionV1>, PersonSealErrorV1> {
    service
        .person_key(person, None, None)
        .and_then(|key| service.lend(&key))
}

fn row(epoch: u64, state: ResidentKeyStateV1) -> ResidentKeyRowV1 {
    ResidentKeyRowV1 {
        key_id: [0x44; 16],
        assignment: ResidentKeyAssignmentV1::PersonData {
            person: person(),
            epoch,
        },
        kept_out_of_copy: false,
        state,
        lost: false,
        reason: None,
        highest_time_read: WallTime::from_micros(1),
    }
}

#[test]
fn a_key_row_of_the_store_decides_before_the_fixed_keys() -> TestResult {
    let service = TestPersonKeyServiceV1;
    let first = service.person_key(person(), None, None)?;
    assert_eq!((first.person, first.epoch), (person(), 1));
    let third = service.person_key(person(), Some(3), None)?;
    assert_eq!(third.epoch, 3);
    assert_ne!(third.key_id, first.key_id);
    let other = service.person_key(EntityId::new(), None, None)?;
    assert_ne!(other.key_id, first.key_id);

    let active = row(2, ResidentKeyStateV1::Active);
    let stored = service.person_key(person(), None, Some(&active))?;
    assert_eq!((stored.key_id, stored.epoch), ([0x44; 16], 2));
    let pending = row(2, ResidentKeyStateV1::DestructionPending);
    assert_eq!(
        service.person_key(person(), Some(2), Some(&pending)),
        Err(PersonSealErrorV1::KeyNotActive)
    );
    Ok(())
}

/// Two handles on one file seal the same row to the same bytes, and open what
/// the other sealed.
#[test]
fn equal_writes_of_two_handles_store_equal_bytes() -> TestResult {
    let one = session_of(&TestPersonKeyServiceV1, person())?;
    let two = session_of(&TestPersonKeyServiceV1, person())?;
    let kind = Kind::new("world.action.v1");
    let event = event(&kind);

    let sealed = one.seal_event(&event, b"action")?;
    assert_eq!(two.seal_event(&event, b"action")?, sealed);
    assert_eq!(two.open_event(&event, &sealed)?.as_slice(), b"action");

    let record = record("events");
    let sealed = one.seal_record(&record, b"values")?;
    assert_eq!(two.seal_record(&record, b"values")?, sealed);
    assert_eq!(two.open_record(&record, &sealed)?.as_slice(), b"values");

    for column in [
        PersonColumnV1::Node(timeline()),
        PersonColumnV1::Artifact(timeline()),
        PersonColumnV1::Location,
    ] {
        let sealed = one.seal_column(column, &[5; 32])?;
        assert_eq!(two.seal_column(column, &[5; 32])?, sealed);
        assert_eq!(two.open_column(column, &sealed)?, [5; 32]);
    }
    assert_eq!(
        one.room_request_mac(&[6; 32])?,
        two.room_request_mac(&[6; 32])?
    );
    Ok(())
}

#[test]
fn the_rows_of_a_tick_open_under_its_salt() -> TestResult {
    let session = session_of(&TestPersonKeyServiceV1, person())?;
    let mut writer = session.seal_tick(&tick())?;
    let node = tick_row(PersonTickTableV1::Nodes, 0);
    let edge = tick_row(PersonTickTableV1::Edges, 0);
    let sealed_node = writer.seal(&node, b"node")?;
    let sealed_edge = writer.seal(&edge, b"edge")?;
    assert_eq!(
        writer.seal(&node, b"again").err(),
        Some(PersonSealErrorV1::Refused)
    );

    let salt = writer.salt();
    assert_eq!(session.seal_tick(&tick())?.salt(), salt);
    let reader = session.open_tick(&tick(), &salt)?;
    assert_eq!(reader.open(&node, &sealed_node)?.as_slice(), b"node");
    assert_eq!(reader.open(&edge, &sealed_edge)?.as_slice(), b"edge");
    assert_eq!(
        reader.open(&node, &sealed_edge).err(),
        Some(PersonSealErrorV1::Refused)
    );
    Ok(())
}

#[test]
fn what_does_not_fit_the_key_is_refused() -> TestResult {
    let session = session_of(&TestPersonKeyServiceV1, person())?;
    let other = session_of(&TestPersonKeyServiceV1, EntityId::new())?;
    let kind = Kind::new("world.action.v1");
    let event = event(&kind);
    let refused = Some(PersonSealErrorV1::Refused);

    let sealed = session.seal_event(&event, b"action")?;
    assert_eq!(other.open_event(&event, &sealed).err(), refused);
    assert_eq!(session.open_event(&event, &[0xff]).err(), refused);
    let stored = session.seal_record(&record("events"), b"values")?;
    assert_eq!(
        session.open_record(&record("receipts"), &stored).err(),
        refused
    );
    assert_eq!(
        session.open_record(&record("events"), &[0xff]).err(),
        refused
    );
    let column = session.seal_column(PersonColumnV1::Node(timeline()), &[5; 32])?;
    assert_eq!(
        session
            .open_column(PersonColumnV1::Artifact(timeline()), &column)
            .err(),
        refused
    );

    let nobody = session_of(
        &TestPersonKeyServiceV1,
        EntityId::from_ulid(Ulid::from_bytes([0; 16])),
    )?;
    assert_eq!(nobody.seal_event(&event, b"action").err(), refused);
    assert_eq!(
        nobody.seal_record(&record("events"), b"values").err(),
        refused
    );
    assert_eq!(
        nobody.seal_column(PersonColumnV1::Location, &[5; 32]).err(),
        refused
    );
    assert_eq!(nobody.room_request_mac(&[6; 32]).err(), refused);
    assert_eq!(nobody.seal_tick(&tick()).err(), refused);
    assert_eq!(nobody.open_tick(&tick(), &[7; 32]).err(), refused);
    Ok(())
}

#[test]
fn a_failure_of_the_system_is_not_a_refusal_of_bytes() {
    for error in [
        PersonRecordErrorV1::EntropyUnavailable,
        PersonRecordErrorV1::EncryptionFailed,
    ] {
        assert_eq!(refusal(error), PersonSealErrorV1::Unavailable);
    }
    assert_eq!(
        refusal(PersonRecordErrorV1::AuthenticationFailed),
        PersonSealErrorV1::Refused
    );
}

#[test]
fn a_store_of_a_test_build_starts_with_the_service_and_can_lose_it() {
    let mut store = MemoryStore::new();
    assert!(store.person_keys().is_some());
    store.set_person_keys(None);
    assert!(store.person_keys().is_none());
    store.set_person_keys(Some(Arc::new(TestPersonKeyServiceV1)));
    assert!(store.person_keys().is_some());
    let store = MemoryStore::new().without_person_keys_for_test();
    assert!(store.person_keys().is_none());
}

#[cfg(feature = "sqlite")]
#[test]
fn an_sqlite_store_of_a_test_build_starts_with_the_service_and_can_lose_it() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    assert!(store.person_keys().is_some());
    store.set_person_keys(None);
    assert!(store.person_keys().is_none());
    store.set_person_keys(Some(Arc::new(TestPersonKeyServiceV1)));
    assert!(store.person_keys().is_some());
    let store = SqliteStore::open_in_memory()?.without_person_keys_for_test();
    assert!(store.person_keys().is_none());
    Ok(())
}
