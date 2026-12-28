//! A lent person key: what it seals, opens and refuses.

use pos_core::{
    EventId, Kind, PersonColumnV1, PersonEventHeaderV1, PersonKeyColumnV1, PersonRecordRefV1,
    PersonSealErrorV1, PersonSealSessionV1, PersonTickRefV1, PersonTickRowRefV1, PersonTickTableV1,
    SchemaVersion, Seq, TimelineId,
};
use pos_crypto::person_record::PersonRecordErrorV1;

use super::*;
use crate::holder::session::refusal;

const ROW_KEY: &[PersonKeyColumnV1<'_>] = &[
    PersonKeyColumnV1::Integer(-7),
    PersonKeyColumnV1::Text("words"),
    PersonKeyColumnV1::Blob(&[1, 2, 3]),
];

fn timeline() -> TimelineId {
    TimelineId::from_ulid(Ulid::from_bytes([0x22; 16]))
}

fn record(table: &str) -> PersonRecordRefV1<'_> {
    PersonRecordRefV1 {
        timeline: timeline(),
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

const fn tick_row(table: PersonTickTableV1) -> PersonTickRowRefV1<'static> {
    PersonTickRowRefV1 {
        table,
        row_key: ROW_KEY,
        position: 0,
    }
}

type Fallible<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// The sessions of two person data keys of `person()`.
fn sessions(
    holder: &mut ResidentKeyHolder,
) -> Fallible<(Box<dyn PersonSealSessionV1>, Box<dyn PersonSealSessionV1>)> {
    let first = handed_out(holder, ResidentRoleV1::PersonData)?;
    let second = handed_out(holder, ResidentRoleV1::PersonData)?;
    let lent = |holder: &ResidentKeyHolder, key_id| {
        holder.with_keys(&[key_id], |keys| keys.person_session(person(), 1))
    };
    Ok((lent(holder, first)??, lent(holder, second)??))
}

fn holder(state: &TempDir) -> Fallible<ResidentKeyHolder> {
    let settings = ResidentKeyConfigV1 {
        roles: vec![ResidentRoleV1::PersonData, ROOM],
        ..config(state)
    };
    let mut holder = ResidentKeyHolder::create(settings, file_key(), None)?;
    start(&mut holder)?;
    Ok(holder)
}

#[test]
fn only_one_person_data_key_gives_a_session() -> TestResult {
    let state = state()?;
    let mut holder = holder(&state)?;
    let room_key = handed_out(&mut holder, ROOM)?;
    let lent = holder.with_keys(&[room_key], |keys| keys.person_session(person(), 1))?;
    assert_eq!(
        lent.err(),
        Some(PersonRecordErrorV1::ContextMismatch { ordinal: 3 })
    );
    Ok(())
}

#[test]
fn a_session_opens_what_it_sealed_and_each_write_has_its_own_salt() -> TestResult {
    let state = state()?;
    let mut holder = holder(&state)?;
    let (session, _) = sessions(&mut holder)?;
    let kind = Kind::new("world.action.v1");
    let event = PersonEventHeaderV1 {
        timeline: timeline(),
        seq: Seq::from_u64(4),
        event: EventId::from_ulid(Ulid::from_bytes([0x33; 16])),
        entity: person(),
        event_type: &kind,
        schema_version: SchemaVersion::V1,
    };

    let sealed = session.seal_event(&event, b"action")?;
    assert_ne!(session.seal_event(&event, b"action")?, sealed);
    assert_eq!(session.open_event(&event, &sealed)?.as_slice(), b"action");

    let record = record("events");
    let sealed = session.seal_record(&record, b"values")?;
    assert_ne!(session.seal_record(&record, b"values")?, sealed);
    assert_eq!(session.open_record(&record, &sealed)?.as_slice(), b"values");

    for column in [
        PersonColumnV1::Node(timeline()),
        PersonColumnV1::Artifact(timeline()),
        PersonColumnV1::Location,
    ] {
        let sealed = session.seal_column(column, &[5; 32])?;
        assert_eq!(session.seal_column(column, &[5; 32])?, sealed);
        assert_eq!(session.open_column(column, &sealed)?, [5; 32]);
    }
    assert_eq!(
        session.room_request_mac(&[6; 32])?,
        session.room_request_mac(&[6; 32])?
    );

    let node = tick_row(PersonTickTableV1::Nodes);
    let edge = tick_row(PersonTickTableV1::Edges);
    let mut writer = session.seal_tick(&tick())?;
    let sealed_node = writer.seal(&node, b"node")?;
    let sealed_edge = writer.seal(&edge, b"edge")?;
    assert_eq!(
        writer.seal(&node, b"again").err(),
        Some(PersonSealErrorV1::Refused)
    );
    assert_ne!(session.seal_tick(&tick())?.salt(), writer.salt());
    let reader = session.open_tick(&tick(), &writer.salt())?;
    assert_eq!(reader.open(&node, &sealed_node)?.as_slice(), b"node");
    assert_eq!(reader.open(&edge, &sealed_edge)?.as_slice(), b"edge");
    assert_eq!(
        reader.open(&node, &sealed_edge).err(),
        Some(PersonSealErrorV1::Refused)
    );
    Ok(())
}

#[test]
fn a_session_refuses_what_another_key_sealed() -> TestResult {
    let state = state()?;
    let mut holder = holder(&state)?;
    let (session, other) = sessions(&mut holder)?;
    let kind = Kind::new("world.action.v1");
    let event = PersonEventHeaderV1 {
        timeline: timeline(),
        seq: Seq::from_u64(4),
        event: EventId::from_ulid(Ulid::from_bytes([0x33; 16])),
        entity: person(),
        event_type: &kind,
        schema_version: SchemaVersion::V1,
    };
    let refused = Some(PersonSealErrorV1::Refused);

    let sealed = session.seal_event(&event, b"action")?;
    assert_eq!(other.open_event(&event, &sealed).err(), refused);
    assert_eq!(session.open_event(&event, &[0xff]).err(), refused);
    let sealed = session.seal_record(&record("events"), b"values")?;
    assert_eq!(other.open_record(&record("events"), &sealed).err(), refused);
    assert_eq!(
        session.open_record(&record("events"), &[0xff]).err(),
        refused
    );
    let column = PersonColumnV1::Location;
    let sealed = session.seal_column(column, &[5; 32])?;
    assert_eq!(other.open_column(column, &sealed).err(), refused);
    assert_ne!(
        other.room_request_mac(&[6; 32])?,
        session.room_request_mac(&[6; 32])?
    );

    let zero = PersonTickRefV1 {
        timeline: TimelineId::from_ulid(Ulid::from_bytes([0; 16])),
        ..tick()
    };
    assert_eq!(session.seal_tick(&zero).err(), refused);
    assert_eq!(session.open_tick(&zero, &[7; 32]).err(), refused);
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
