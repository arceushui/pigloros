//! What a session hands to each form, and what it tells of a refusal.

use pos_core::{EventId, Kind, SchemaVersion, Seq, TimelineId};
use ulid::Ulid;

use super::*;
use crate::person_event::seal_person_column;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ROW_KEY: &[PersonKeyColumnV1<'_>] = &[
    PersonKeyColumnV1::Integer(-7),
    PersonKeyColumnV1::Text("words"),
    PersonKeyColumnV1::Blob(&[1, 2, 3]),
];

fn person() -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([0x66; 16]))
}

fn timeline() -> TimelineId {
    TimelineId::from_ulid(Ulid::from_bytes([0x22; 16]))
}

fn session(salts: PersonSaltsV1) -> Result<Rc<PersonKeySessionV1>, Box<dyn std::error::Error>> {
    let key = ResidentKeyV1::new([0x44; 16], [0x45; 32])?;
    Ok(Rc::new(PersonKeySessionV1::new(key, person(), 3, salts)))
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

fn record() -> PersonRecordRefV1<'static> {
    PersonRecordRefV1 {
        timeline: timeline(),
        table: "events",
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
        position: 5,
    }
}

/// The row key of [`ROW_KEY`], as the forms take it.
fn sealed_row_key() -> SealedRowKeyV1 {
    SealedRowKeyV1::new(&[
        SealedRowKeyColumnV1::Integer(-7),
        SealedRowKeyColumnV1::Text("words"),
        SealedRowKeyColumnV1::Blob(&[1, 2, 3]),
    ])
}

#[test]
fn a_session_hands_each_form_the_coordinates_it_was_given() -> TestResult {
    let session = session(PersonSaltsV1::FROM_ROW)?;
    let key = session.key();
    let kind = Kind::new("world.action.v1");
    let event = event(&kind);
    let context = PersonEventContextV1 {
        timeline: timeline(),
        seq: Seq::from_u64(4),
        event_id: EventId::from_ulid(Ulid::from_bytes([0x33; 16])),
        entity: person(),
        event_type: "world.action.v1",
        schema_version: 1,
    };
    let sealed = session.seal_event(&event, b"action")?;
    let expected = PersonEventV1::seal_with_row_salt(key, &context, b"action")?;
    assert_eq!(sealed, expected.as_bytes());
    assert_eq!(session.open_event(&event, &sealed)?.as_slice(), b"action");

    let row_key = sealed_row_key();
    let place = PersonRowPlaceV1 {
        timeline: timeline(),
        table: "events",
        row_key: &row_key,
    };
    let sealed = session.seal_record(&record(), b"values")?;
    let expected = PersonRowRecordV1::seal_with_row_salt(key, &place, b"values")?;
    assert_eq!(sealed, expected.as_bytes());
    assert_eq!(
        session.open_record(&record(), &sealed)?.as_slice(),
        b"values"
    );

    for (of, form) in [
        (PersonColumnV1::Node(timeline()), Column::Node(timeline())),
        (
            PersonColumnV1::Artifact(timeline()),
            Column::Artifact(timeline()),
        ),
        (PersonColumnV1::Location, Column::Location),
    ] {
        let sealed = session.seal_column(of, &[5; 32])?;
        assert_eq!(sealed, seal_person_column(key, form, &[5; 32])?);
        assert_eq!(session.open_column(of, &sealed)?, [5; 32]);
    }
    // The key kept from the last value serves the next one of its column only.
    let node = (PersonColumnV1::Node(timeline()), Column::Node(timeline()));
    let artifact = (
        PersonColumnV1::Artifact(timeline()),
        Column::Artifact(timeline()),
    );
    // The same group of another Timeline is another column.
    let elsewhere = TimelineId::from_ulid(Ulid::from_bytes([0x23; 16]));
    let other_node = (PersonColumnV1::Node(elsewhere), Column::Node(elsewhere));
    let order = [node, node, artifact, artifact, node, other_node, node];
    for (value, (of, form)) in (6..).zip(order) {
        let sealed = session.seal_column(of, &[value; 32])?;
        assert_eq!(sealed, seal_person_column(key, form, &[value; 32])?);
    }
    assert_eq!(
        session.room_request_mac(&[6; 32])?,
        person_room_request_mac(key, &[6; 32])?
    );

    let form = PersonTickV1 {
        timeline: timeline(),
        generation: 2,
        tick: 9,
    };
    let mut expected = PersonTickSealerV1::with_row_salt(key, form)?;
    let mut writer = session.seal_tick(&tick())?;
    assert_eq!(writer.salt(), expected.salt());
    let reader = Rc::clone(&session).open_tick(&tick(), &writer.salt())?;
    for (of, form) in [
        (PersonTickTableV1::Nodes, Table::Nodes),
        (PersonTickTableV1::Edges, Table::Edges),
    ] {
        let sealed = writer.seal(&tick_row(of), b"row")?;
        assert_eq!(sealed, expected.seal_row(form, &row_key, 5, b"row")?);
        assert_eq!(reader.open(&tick_row(of), &sealed)?.as_slice(), b"row");
    }
    Ok(())
}

#[test]
fn a_session_with_random_salts_writes_each_time_anew() -> TestResult {
    let session = session(PersonSaltsV1::RANDOM)?;
    let kind = Kind::new("world.action.v1");
    let event = event(&kind);
    assert_ne!(
        session.seal_event(&event, b"action")?,
        session.seal_event(&event, b"action")?
    );
    assert_ne!(
        session.seal_record(&record(), b"values")?,
        session.seal_record(&record(), b"values")?
    );
    assert_ne!(
        session.seal_tick(&tick())?.salt(),
        session.seal_tick(&tick())?.salt()
    );
    assert_eq!(format!("{session:?}"), "PersonKeySessionV1(<redacted>)");
    Ok(())
}

#[test]
fn a_session_refuses_what_a_form_refuses() -> TestResult {
    let session = session(PersonSaltsV1::RANDOM)?;
    let refused = Some(PersonSealErrorV1::Refused);
    let kind = Kind::new("world.action.v1");
    assert_eq!(session.open_event(&event(&kind), &[0xff]).err(), refused);
    assert_eq!(session.open_record(&record(), &[0xff]).err(), refused);
    assert_eq!(
        session.open_column(PersonColumnV1::Location, &[0xff]).err(),
        refused
    );
    let nil = PersonTickRefV1 {
        timeline: TimelineId::from_ulid(Ulid::from_bytes([0; 16])),
        ..tick()
    };
    assert_eq!(session.seal_tick(&nil).err(), refused);
    assert_eq!(
        Rc::clone(&session)
            .open_tick(&nil, &PersonRecordSaltV1::from_stored_bytes([7; 32]))
            .err(),
        refused
    );
    let mut writer = session.seal_tick(&tick())?;
    let row = tick_row(PersonTickTableV1::Nodes);
    let sealed = writer.seal(&row, b"row")?;
    assert_eq!(writer.seal(&row, b"again").err(), refused);
    let reader = Rc::clone(&session).open_tick(&tick(), &writer.salt())?;
    let edge = tick_row(PersonTickTableV1::Edges);
    assert_eq!(reader.open(&edge, &sealed).err(), refused);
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
