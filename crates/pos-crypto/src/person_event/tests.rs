//! Byte-exact vectors and every refusal rule of the person forms. The expected
//! bytes and salts were computed by a separate Python implementation of the
//! layouts, not by this code.

use ciborium::Value;
use pos_core::{EntityId, EventId, PersonRecordSaltV1, Seq, TimelineId};
use ulid::Ulid;

use super::row::check_row_length;
use super::{
    event_fields, open_person_column, person_room_request_mac, seal_person_column, PersonColumnV1,
    PersonEventContextV1, PersonEventV1, PersonRowPlaceV1, PersonRowRecordV1, PersonTickOpenerV1,
    PersonTickSealerV1, PersonTickTableV1, PersonTickV1, SealedRowKeyColumnV1, SealedRowKeyV1,
    EVENT_USE, MAX_PERSON_EVENT_BYTES, MAX_PERSON_EVENT_PAYLOAD_BYTES, MAX_PERSON_EVENT_TYPE_BYTES,
    MAX_PERSON_ROW_PLAINTEXT_BYTES,
};
use crate::person_record::{seal_record, PersonKeyV1, PersonRecordErrorV1};
use crate::resident::keys::ResidentKeyV1;
use crate::resident::ResidentErrorV1;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Refusal = PersonRecordErrorV1;
type ContextEdit = fn(&mut PersonEventContextV1<'static>);
type HeaderEdit = fn(&mut PersonEventV1);
type Fill = fn(&mut [u8]) -> Result<(), getrandom::Error>;

const EVENT_RECORD: &str = "
    8d44504556310178287375626a6563743a3031303230333034303530363037303830
    393061306230633064306530663130010350202122232425262728292a2b2c2d2e2f
    0750303132333435363738393a3b3c3d3e3f50404142434445464748494a4b4c4d4e
    4f6f776f726c642e616374696f6e2e76310158205050505050505050505050505050
    50505050505050505050505050505050505058907d7a47e4ef347c2e9ab1bf8512da
    a1b64a47c4c29b1f686ceef52718723d9d49237f65ef63d638eccc4fcab0bad70d87
    b230bc2ac185e3b2ba984f20c54805da50ac3a3ee14d47143d95d2d3545dfc7060c1
    d6a4b780aa4d73e875c5cd9065ace564f285dc41d91bf61e03d45b573ef1ae8ba216
    63066d4ef222542ff1c34bf789af888e3a9b12f7ca3906d7e209e5ad";
const EVENT_TEST_SALT: &str = "40f19adcf2caabc92d220a52262b5501c057331894e93e07e3c3e49687f46f37";
const ROW_RECORD: &str = "
    844450564c3101582050505050505050505050505050505050505050505050505050
    50505050505050564134c49a569a8c549e3d536d6944c94502c6c0d5935f";
const ROW_KEY: &str = "8461742242010219012c";
const ROW_TEST_SALT: &str = "7c6418b928e0881d68e70345cf9762c83177111de8fa00da110ee3c61f5f8443";
const NODE_COLUMN: &str = "
    188ebae9aaac26038b8ba4dffdd213bcd6429cdc1ece13eb857db9ba1f7ab644d326
    2f1fc82caf2a897e0562614e7a5a";
const ARTIFACT_COLUMN: &str = "
    3579265af194af66d55f41697a348c4c919ab8bcbcd7a5858b21cb45e5992994c4bb
    40772236414092f6ce1b25bfbce2";
const LOCATION_COLUMN: &str = "
    71a601e86b3325b1dd6c234ad9d82d6f21f8ff4b8c7c90d389e97eab36efbd637b56
    51983e65ba0543d06d61f367f4d9";
const ROOM_MAC: &str = "54e1bdae5bbcd759df8cd9871549e6a3ff81adf4b24c7f234bdd1b8f71730e74";
const NODE_ROW: &str = "337ae466f40d1b3ae07c5ccce26c0127f3b9fbe71195";
const EDGE_ROW: &str = "d9a2070fa342f4e21fc7092f1fa612de103749e607b5";
const TICK_TEST_SALT: &str = "9e785b9e17561fe500bbac57086d468354ba93c953d2d037b0ea4cd1447f2859";

const PAYLOAD: &[u8] = b"walk north";
const VALUES: &[u8] = &[0x82, 0x43, b'a', b'b', b'c', 0x05];
const DIGEST: [u8; 32] = [0x66; 32];

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .chars()
        .filter_map(|character| character.to_digit(16))
        .filter_map(|digit| u8::try_from(digit).ok())
        .collect();
    digits
        .chunks_exact(2)
        .map(|pair| (pair[0] << 4) | pair[1])
        .collect()
}

fn id(start: u8) -> [u8; 16] {
    std::array::from_fn(|index| start + u8::try_from(index).unwrap_or_default())
}

const fn entity(bytes: [u8; 16]) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes(bytes))
}

const fn timeline_of(bytes: [u8; 16]) -> TimelineId {
    TimelineId::from_ulid(Ulid::from_bytes(bytes))
}

const fn event_of(bytes: [u8; 16]) -> EventId {
    EventId::from_ulid(Ulid::from_bytes(bytes))
}

fn timeline() -> TimelineId {
    timeline_of(id(0x20))
}

fn resident(material: u8) -> Result<ResidentKeyV1, ResidentErrorV1> {
    ResidentKeyV1::new([9; 16], [material; 32])
}

fn person_key(key: &ResidentKeyV1) -> PersonKeyV1<'_> {
    PersonKeyV1 {
        key,
        person: entity(id(1)),
        epoch: 1,
    }
}

/// The key of another person, of another epoch, and another key.
fn wrong_keys<'a>(key: &'a ResidentKeyV1, other: &'a ResidentKeyV1) -> [PersonKeyV1<'a>; 3] {
    let own = person_key(key);
    [
        person_key(other),
        PersonKeyV1 {
            person: entity(id(2)),
            ..own
        },
        PersonKeyV1 { epoch: 2, ..own },
    ]
}

const FIXED_SALT: Fill = |buffer| {
    buffer.fill(0x50);
    Ok(())
};
const NO_ENTROPY: Fill = |_| Err(getrandom::Error::UNSUPPORTED);

/// Every copy of `bytes` with one byte changed.
fn every_changed_byte(bytes: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    (0..bytes.len()).map(|index| {
        let mut changed = bytes.to_vec();
        changed[index] ^= 1;
        changed
    })
}

fn event() -> PersonEventContextV1<'static> {
    PersonEventContextV1 {
        timeline: timeline(),
        seq: Seq::from_u64(7),
        event_id: event_of(id(0x30)),
        entity: entity(id(0x40)),
        event_type: "world.action.v1",
        schema_version: 1,
    }
}

fn edited(edit: ContextEdit) -> PersonEventContextV1<'static> {
    let mut context = event();
    edit(&mut context);
    context
}

fn sealed_event(key: &ResidentKeyV1) -> Result<PersonEventV1, Refusal> {
    PersonEventV1::seal_with_entropy(person_key(key), &event(), PAYLOAD, FIXED_SALT)
}

#[test]
fn the_event_vector_seals_reads_and_opens() -> TestResult {
    let key = resident(0x11)?;
    let sealed = sealed_event(&key)?;
    assert_eq!(sealed.as_bytes(), hex(EVENT_RECORD));
    let read = PersonEventV1::from_bytes(&hex(EVENT_RECORD))?;
    assert_eq!(read, sealed);
    assert_eq!(read.person_id(), entity(id(1)));
    assert_eq!(read.epoch(), 1);
    assert_eq!(read.open(person_key(&key), &event())?.as_slice(), PAYLOAD);
    Ok(())
}

#[test]
fn two_seals_of_one_event_give_two_salts() -> TestResult {
    let key = resident(0x11)?;
    let first = PersonEventV1::seal(person_key(&key), &event(), PAYLOAD)?;
    let second = PersonEventV1::seal(person_key(&key), &event(), PAYLOAD)?;
    assert_ne!(first.salt, second.salt);
    assert_ne!(first.as_bytes(), second.as_bytes());
    Ok(())
}

#[test]
fn every_changed_byte_of_an_event_is_refused() -> TestResult {
    let key = resident(0x11)?;
    for changed in every_changed_byte(sealed_event(&key)?.as_bytes()) {
        let opened = PersonEventV1::from_bytes(&changed)
            .and_then(|read| read.open(person_key(&key), &event()));
        assert!(opened.is_err(), "{changed:02x?}");
    }
    Ok(())
}

#[test]
fn an_event_opens_only_at_its_own_place() -> TestResult {
    let key = resident(0x11)?;
    let other = resident(0x12)?;
    let sealed = sealed_event(&key)?;
    let mismatch = |ordinal| Err(Refusal::ContextMismatch { ordinal });

    let [wrong_key, wrong_person, wrong_epoch] = wrong_keys(&key, &other);
    assert_eq!(
        sealed.open(wrong_key, &event()),
        Err(Refusal::AuthenticationFailed)
    );
    assert_eq!(sealed.open(wrong_person, &event()), mismatch(2));
    assert_eq!(sealed.open(wrong_epoch, &event()), mismatch(3));

    let edits: [(u8, ContextEdit); 6] = [
        (5, |context| context.timeline = timeline_of(id(0x21))),
        (6, |context| context.seq = Seq::from_u64(8)),
        (7, |context| context.event_id = event_of(id(0x31))),
        (8, |context| context.entity = entity(id(0x41))),
        (9, |context| context.event_type = "society.signal"),
        (10, |context| context.schema_version = 2),
    ];
    for (ordinal, edit) in edits {
        assert_eq!(
            sealed.open(person_key(&key), &edited(edit)),
            mismatch(ordinal)
        );
    }
    Ok(())
}

#[test]
fn a_header_that_was_rewritten_does_not_authenticate() -> TestResult {
    let key = resident(0x11)?;
    let sealed = sealed_event(&key)?;
    let refused = Err(Refusal::AuthenticationFailed);

    let rewrites: [(HeaderEdit, ContextEdit); 6] = [
        (
            |record| record.timeline = id(0x21),
            |context| context.timeline = timeline_of(id(0x21)),
        ),
        (
            |record| record.seq = 8,
            |context| context.seq = Seq::from_u64(8),
        ),
        (
            |record| record.event_id = id(0x31),
            |context| context.event_id = event_of(id(0x31)),
        ),
        (
            |record| record.entity = id(0x41),
            |context| context.entity = entity(id(0x41)),
        ),
        (
            |record| "society.signal".clone_into(&mut record.event_type),
            |context| context.event_type = "society.signal",
        ),
        (
            |record| record.schema_version = 2,
            |context| context.schema_version = 2,
        ),
    ];
    for (rewrite, edit) in rewrites {
        let mut moved = sealed.clone();
        rewrite(&mut moved);
        assert_eq!(moved.open(person_key(&key), &edited(edit)), refused);
    }

    let [_, other_person, other_epoch] = wrong_keys(&key, &key);
    let mut moved = sealed.clone();
    moved.person = id(2);
    assert_eq!(moved.open(other_person, &event()), refused);
    let mut moved = sealed;
    moved.epoch = 2;
    assert_eq!(moved.open(other_epoch, &event()), refused);
    Ok(())
}

#[test]
fn sealing_an_event_refuses_what_no_reader_accepts() -> TestResult {
    let key = resident(0x11)?;
    let seal = |key: PersonKeyV1<'_>, context: &PersonEventContextV1<'_>| {
        PersonEventV1::seal(key, context, PAYLOAD).map(|_| ())
    };
    let invalid = |ordinal| Err(Refusal::InvalidField { ordinal });

    let mut nil_person = person_key(&key);
    nil_person.person = entity([0; 16]);
    assert_eq!(seal(nil_person, &event()), invalid(3));
    let mut no_epoch = person_key(&key);
    no_epoch.epoch = 0;
    assert_eq!(seal(no_epoch, &event()), invalid(5));

    let edits: [(u8, ContextEdit); 5] = [
        (5, |context| context.timeline = timeline_of([0; 16])),
        (6, |context| context.seq = Seq::ZERO),
        (7, |context| context.event_id = event_of([0; 16])),
        (8, |context| context.entity = entity([0; 16])),
        (10, |context| context.schema_version = 0),
    ];
    for (ordinal, edit) in edits {
        assert_eq!(seal(person_key(&key), &edited(edit)), invalid(ordinal));
    }

    let long = "x".repeat(MAX_PERSON_EVENT_TYPE_BYTES + 1);
    let context = PersonEventContextV1 {
        event_type: &long,
        ..event()
    };
    assert_eq!(
        seal(person_key(&key), &context),
        Err(Refusal::BoundsExceeded { ordinal: 9 })
    );
    let large = vec![0; MAX_PERSON_EVENT_PAYLOAD_BYTES + 1];
    assert_eq!(
        PersonEventV1::seal(person_key(&key), &event(), &large),
        Err(Refusal::BoundsExceeded { ordinal: 12 })
    );
    assert_eq!(
        PersonEventV1::seal_with_entropy(person_key(&key), &event(), PAYLOAD, NO_ENTROPY),
        Err(Refusal::EntropyUnavailable)
    );
    Ok(())
}

#[test]
fn the_widest_event_fills_the_stored_bound_exactly() -> TestResult {
    let key = resident(0x11)?;
    let widest_key = PersonKeyV1 {
        epoch: u64::MAX,
        ..person_key(&key)
    };
    let long = "x".repeat(MAX_PERSON_EVENT_TYPE_BYTES);
    let context = PersonEventContextV1 {
        seq: Seq::from_u64(u64::MAX),
        event_type: &long,
        schema_version: u32::MAX,
        ..event()
    };
    let payload = vec![0xa5; MAX_PERSON_EVENT_PAYLOAD_BYTES];
    let sealed = PersonEventV1::seal(widest_key, &context, &payload)?;
    assert_eq!(MAX_PERSON_EVENT_PAYLOAD_BYTES, 262_144);
    assert_eq!(MAX_PERSON_EVENT_BYTES, 327_992);
    assert_eq!(sealed.as_bytes().len(), MAX_PERSON_EVENT_BYTES);
    let read = PersonEventV1::from_bytes(sealed.as_bytes())?;
    assert_eq!(read.epoch(), u64::MAX);
    assert_eq!(read.open(widest_key, &context)?.as_slice(), payload);

    let mut longer = sealed.as_bytes().to_vec();
    longer.push(0);
    assert_eq!(
        PersonEventV1::from_bytes(&longer),
        Err(Refusal::BoundsExceeded { ordinal: 13 })
    );
    Ok(())
}

#[test]
fn a_payload_is_padded_to_whole_blocks() -> TestResult {
    let key = resident(0x11)?;
    for (length, stored) in [(0, 144), (124, 144), (125, 272), (252, 272)] {
        let payload = vec![7; length];
        let sealed = PersonEventV1::seal(person_key(&key), &event(), &payload)?;
        assert_eq!(sealed.open(person_key(&key), &event())?.as_slice(), payload);
        assert_eq!(sealed.as_bytes().len() - sealed.ciphertext_start, stored);
    }
    Ok(())
}

/// A plaintext of `size` bytes that states `length` and ends in `last`.
fn plaintext(length: u32, size: usize, last: u8) -> Vec<u8> {
    let mut plaintext = length.to_be_bytes().to_vec();
    plaintext.resize(size, 0);
    plaintext[size - 1] = last;
    plaintext
}

#[test]
fn a_padding_that_no_sealing_writes_is_refused() -> TestResult {
    let key = resident(0x11)?;
    let salt = PersonRecordSaltV1::from_stored_bytes([0x50; 32]);
    for padding in [
        Vec::new(),
        plaintext(125, 128, 0),
        plaintext(u32::MAX, 128, 0),
        plaintext(10, 128, 1),
        plaintext(10, 256, 0),
        plaintext(10, 127, 0),
    ] {
        let (bytes, _) = seal_record(
            person_key(&key),
            EVENT_USE,
            &salt,
            event_fields(&id(1), 1, &event(), &salt),
            &padding,
            (13, MAX_PERSON_EVENT_BYTES),
        )?;
        let read = PersonEventV1::from_bytes(&bytes)?;
        assert_eq!(
            read.open(person_key(&key), &event()),
            Err(Refusal::InvalidField { ordinal: 12 }),
            "{}",
            padding.len()
        );
    }
    Ok(())
}

/// The event vector with element `index` replaced.
fn with_element(index: usize, value: Value) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let record: Value = ciborium::from_reader(hex(EVENT_RECORD).as_slice())?;
    let mut members = record.into_array().map_err(|_| "not an array")?;
    members[index] = value;
    let mut bytes = Vec::new();
    ciborium::into_writer(&Value::Array(members), &mut bytes)?;
    Ok(bytes)
}

#[test]
fn reading_an_event_refuses_each_bad_field() -> TestResult {
    let zeros = || Value::Bytes(vec![0; 16]);
    let invalid = |ordinal| Refusal::InvalidField { ordinal };
    let cases = [
        (0, Value::Bytes(b"PEV2".to_vec()), invalid(0)),
        (1, Value::Integer(2.into()), Refusal::UnsupportedVersion),
        (1, Value::Null, Refusal::InvalidEncoding { ordinal: 1 }),
        (2, Value::Text("subject:nobody".to_owned()), invalid(2)),
        (3, Value::Integer(0.into()), invalid(3)),
        (3, Value::Null, Refusal::InvalidEncoding { ordinal: 3 }),
        (4, Value::Integer(2.into()), invalid(4)),
        (4, Value::Null, Refusal::InvalidEncoding { ordinal: 4 }),
        (5, zeros(), invalid(5)),
        (6, Value::Integer(0.into()), invalid(6)),
        (6, Value::Null, Refusal::InvalidEncoding { ordinal: 6 }),
        (7, zeros(), invalid(7)),
        (8, zeros(), invalid(8)),
        (
            9,
            Value::Text("x".repeat(MAX_PERSON_EVENT_TYPE_BYTES + 1)),
            Refusal::BoundsExceeded { ordinal: 9 },
        ),
        (10, Value::Integer(0.into()), invalid(10)),
        (
            10,
            Value::Integer((u64::from(u32::MAX) + 1).into()),
            invalid(10),
        ),
        (
            11,
            Value::Bytes(vec![0x50; 31]),
            Refusal::InvalidEncoding { ordinal: 11 },
        ),
        (12, Value::Bytes(vec![0; 15]), invalid(12)),
        (
            12,
            Value::Bytes(vec![0; 262_272 + 16 + 1]),
            Refusal::BoundsExceeded { ordinal: 12 },
        ),
    ];
    for (index, value, refusal) in cases {
        let bytes = with_element(index, value)?;
        assert_eq!(PersonEventV1::from_bytes(&bytes), Err(refusal), "{index}");
    }

    let record = hex(EVENT_RECORD);
    let mut short = record.clone();
    short[0] = 0x8c;
    let refused = Err(Refusal::InvalidEncoding { ordinal: 13 });
    assert_eq!(PersonEventV1::from_bytes(&short), refused);
    let mut trailing = record;
    trailing.push(0);
    assert_eq!(PersonEventV1::from_bytes(&trailing), refused);
    Ok(())
}

#[test]
fn an_event_test_salt_comes_from_its_place() -> TestResult {
    let key = resident(0x11)?;
    let seal = |context: &PersonEventContextV1<'_>| {
        PersonEventV1::seal_with_row_salt(person_key(&key), context, PAYLOAD)
    };
    let first = seal(&event())?;
    assert_eq!(first.salt.as_slice(), hex(EVENT_TEST_SALT));
    assert_eq!(seal(&event())?, first);
    assert_eq!(first.open(person_key(&key), &event())?.as_slice(), PAYLOAD);
    let next = edited(|context| context.seq = Seq::from_u64(8));
    assert_ne!(seal(&next)?.salt, first.salt);
    Ok(())
}

fn row_key() -> SealedRowKeyV1 {
    SealedRowKeyV1::new(&[
        SealedRowKeyColumnV1::Text("t"),
        SealedRowKeyColumnV1::Integer(-3),
        SealedRowKeyColumnV1::Blob(&[1, 2]),
        SealedRowKeyColumnV1::Integer(300),
    ])
}

fn place(row_key: &SealedRowKeyV1) -> PersonRowPlaceV1<'_> {
    PersonRowPlaceV1 {
        timeline: timeline(),
        table: "events",
        row_key,
    }
}

#[test]
fn a_row_key_is_one_deterministic_array() {
    assert_eq!(row_key().as_cbor(), hex(ROW_KEY));
    let extremes = SealedRowKeyV1::new(&[
        SealedRowKeyColumnV1::Integer(i64::MIN),
        SealedRowKeyColumnV1::Integer(-1),
        SealedRowKeyColumnV1::Integer(0),
        SealedRowKeyColumnV1::Integer(i64::MAX),
    ]);
    assert_eq!(
        extremes.as_cbor(),
        hex("84 3b7fffffffffffffff 20 00 1b7fffffffffffffff")
    );
}

#[test]
fn the_row_vector_seals_reads_and_opens() -> TestResult {
    let key = resident(0x11)?;
    let row_key = row_key();
    let sealed = PersonRowRecordV1::seal_with_entropy(
        person_key(&key),
        &place(&row_key),
        VALUES,
        FIXED_SALT,
    )?;
    assert_eq!(sealed.as_bytes(), hex(ROW_RECORD));
    let read = PersonRowRecordV1::from_bytes(&hex(ROW_RECORD))?;
    assert_eq!(read, sealed);
    let opened = read.open(person_key(&key), &place(&row_key))?;
    assert_eq!(opened.as_slice(), VALUES);
    Ok(())
}

#[test]
fn each_write_of_a_row_gets_a_new_salt() -> TestResult {
    let key = resident(0x11)?;
    let row_key = row_key();
    let seal = || PersonRowRecordV1::seal(person_key(&key), &place(&row_key), VALUES);
    let first = seal()?;
    let second = seal()?;
    assert_ne!(first.salt, second.salt);
    assert_ne!(first.as_bytes(), second.as_bytes());
    Ok(())
}

#[test]
fn a_row_record_opens_only_in_its_own_row() -> TestResult {
    let key = resident(0x11)?;
    let other = resident(0x12)?;
    let own_key = row_key();
    let own = place(&own_key);
    let sealed = PersonRowRecordV1::seal(person_key(&key), &own, VALUES)?;
    for changed in every_changed_byte(sealed.as_bytes()) {
        let opened = PersonRowRecordV1::from_bytes(&changed)
            .and_then(|read| read.open(person_key(&key), &own));
        assert!(opened.is_err(), "{changed:02x?}");
    }

    let refused = Err(Refusal::AuthenticationFailed);
    for wrong in wrong_keys(&key, &other) {
        assert_eq!(sealed.open(wrong, &own), refused);
    }
    let next_key = SealedRowKeyV1::new(&[SealedRowKeyColumnV1::Integer(1)]);
    let places = [
        PersonRowPlaceV1 {
            timeline: timeline_of(id(0x21)),
            ..own
        },
        PersonRowPlaceV1 {
            table: "counterfactual_forks",
            ..own
        },
        place(&next_key),
    ];
    for wrong in places {
        assert_eq!(sealed.open(person_key(&key), &wrong), refused);
    }
    Ok(())
}

#[test]
fn sealing_a_row_refuses_what_no_reader_accepts() -> TestResult {
    let key = resident(0x11)?;
    let row_key = row_key();
    let own = place(&row_key);
    let invalid = |ordinal| Err(Refusal::InvalidField { ordinal });
    let mut nil_person = person_key(&key);
    nil_person.person = entity([0; 16]);
    assert_eq!(
        PersonRowRecordV1::seal(nil_person, &own, VALUES),
        invalid(3)
    );
    let nil_timeline = PersonRowPlaceV1 {
        timeline: timeline_of([0; 16]),
        ..own
    };
    assert_eq!(
        PersonRowRecordV1::seal(person_key(&key), &nil_timeline, VALUES),
        invalid(5)
    );
    assert_eq!(MAX_PERSON_ROW_PLAINTEXT_BYTES, 268_435_456);
    assert_eq!(check_row_length(MAX_PERSON_ROW_PLAINTEXT_BYTES), Ok(()));
    let large = vec![0; MAX_PERSON_ROW_PLAINTEXT_BYTES + 1];
    assert_eq!(
        PersonRowRecordV1::seal(person_key(&key), &own, &large),
        Err(Refusal::BoundsExceeded { ordinal: 3 })
    );
    assert_eq!(
        PersonRowRecordV1::seal_with_entropy(person_key(&key), &own, VALUES, NO_ENTROPY),
        Err(Refusal::EntropyUnavailable)
    );
    Ok(())
}

#[test]
fn reading_a_row_record_refuses_each_bad_field() {
    let record = hex(ROW_RECORD);
    let changed = |index: usize, byte: u8| {
        let mut bytes = record.clone();
        bytes[index] = byte;
        PersonRowRecordV1::from_bytes(&bytes)
    };
    let encoding = |ordinal| Err(Refusal::InvalidEncoding { ordinal });
    assert_eq!(changed(0, 0x83), encoding(4));
    assert_eq!(changed(2, b'Q'), Err(Refusal::InvalidField { ordinal: 0 }));
    assert_eq!(changed(6, 2), Err(Refusal::UnsupportedVersion));
    assert_eq!(changed(8, 0x1f), encoding(2));

    // The last element follows the array head, magic, version and salt.
    let with_ciphertext = |ciphertext: &[u8]| {
        let mut bytes = record[..41].to_vec();
        bytes.extend_from_slice(ciphertext);
        PersonRowRecordV1::from_bytes(&bytes)
    };
    let mut short = vec![0x4f];
    short.resize(16, 0);
    assert_eq!(
        with_ciphertext(&short),
        Err(Refusal::InvalidField { ordinal: 3 })
    );
    assert_eq!(
        with_ciphertext(&hex("5bffffffffffffffff")),
        Err(Refusal::BoundsExceeded { ordinal: 3 })
    );
    let mut trailing = record.clone();
    trailing.push(0);
    assert_eq!(PersonRowRecordV1::from_bytes(&trailing), encoding(4));

    // The widest ciphertext with its tag passes the bound, so only its
    // missing bytes are refused; one byte more is over the bound.
    assert_eq!(with_ciphertext(&hex("5a10000010")), encoding(3));
    assert_eq!(
        with_ciphertext(&hex("5a10000011")),
        Err(Refusal::BoundsExceeded { ordinal: 3 })
    );
}

#[test]
fn a_row_of_no_values_is_read_back() -> TestResult {
    let key = resident(0x11)?;
    let row_key = row_key();
    let own = place(&row_key);
    let sealed = PersonRowRecordV1::seal(person_key(&key), &own, &[])?;
    let read = PersonRowRecordV1::from_bytes(sealed.as_bytes())?;
    assert_eq!(read, sealed);
    assert!(read.open(person_key(&key), &own)?.is_empty());
    Ok(())
}

#[test]
fn a_row_test_salt_comes_from_its_place() -> TestResult {
    let key = resident(0x11)?;
    let row_key = row_key();
    let seal = |place: &PersonRowPlaceV1<'_>| {
        PersonRowRecordV1::seal_with_row_salt(person_key(&key), place, VALUES)
    };
    let first = seal(&place(&row_key))?;
    assert_eq!(first.salt.as_slice(), hex(ROW_TEST_SALT));
    assert_eq!(seal(&place(&row_key))?, first);
    let next = PersonRowPlaceV1 {
        table: "fork_append_operations",
        ..place(&row_key)
    };
    assert_ne!(seal(&next)?.salt, first.salt);
    Ok(())
}

#[test]
fn the_column_vectors_seal_and_open() -> TestResult {
    let key = resident(0x11)?;
    for (column, expected) in [
        (PersonColumnV1::Node(timeline()), NODE_COLUMN),
        (PersonColumnV1::Artifact(timeline()), ARTIFACT_COLUMN),
        (PersonColumnV1::Location, LOCATION_COLUMN),
    ] {
        let sealed = seal_person_column(person_key(&key), column, &DIGEST)?;
        assert_eq!(sealed.as_slice(), hex(expected), "{column:?}");
        let again = seal_person_column(person_key(&key), column, &DIGEST)?;
        assert_eq!(again, sealed);
        let opened = open_person_column(person_key(&key), column, &sealed)?;
        assert_eq!(opened, DIGEST);
    }
    Ok(())
}

#[test]
fn a_column_opens_only_in_its_group_and_timeline() -> TestResult {
    let key = resident(0x11)?;
    let other = resident(0x12)?;
    let column = PersonColumnV1::Node(timeline());
    let sealed = seal_person_column(person_key(&key), column, &DIGEST)?;
    let open = |key, column, sealed: &[u8]| open_person_column(key, column, sealed);
    let refused = Err(Refusal::AuthenticationFailed);
    for changed in every_changed_byte(&sealed) {
        assert_eq!(open(person_key(&key), column, &changed), refused);
    }
    for wrong in [
        PersonColumnV1::Node(timeline_of(id(0x21))),
        PersonColumnV1::Artifact(timeline()),
        PersonColumnV1::Location,
    ] {
        assert_eq!(open(person_key(&key), wrong, &sealed), refused);
    }
    for wrong in wrong_keys(&key, &other) {
        assert_eq!(open(wrong, column, &sealed), refused);
    }

    let length = Err(Refusal::InvalidField { ordinal: 0 });
    assert_eq!(open(person_key(&key), column, &sealed[..47]), length);
    assert_eq!(open(person_key(&key), column, &[0; 49]), length);
    let mut no_epoch = person_key(&key);
    no_epoch.epoch = 0;
    assert_eq!(
        seal_person_column(no_epoch, column, &DIGEST),
        Err(Refusal::InvalidField { ordinal: 5 })
    );
    Ok(())
}

#[test]
fn the_room_request_digest_is_keyed() -> TestResult {
    let key = resident(0x11)?;
    let mac = person_room_request_mac(person_key(&key), &DIGEST)?;
    assert_eq!(mac.as_slice(), hex(ROOM_MAC));
    assert_ne!(person_room_request_mac(person_key(&key), &[0x67; 32])?, mac);
    let [_, other_person, other_epoch] = wrong_keys(&key, &key);
    assert_ne!(person_room_request_mac(other_person, &DIGEST)?, mac);
    assert_ne!(person_room_request_mac(other_epoch, &DIGEST)?, mac);
    let mut nil_person = person_key(&key);
    nil_person.person = entity([0; 16]);
    assert_eq!(
        person_room_request_mac(nil_person, &DIGEST),
        Err(Refusal::InvalidField { ordinal: 3 })
    );
    Ok(())
}

fn tick() -> PersonTickV1 {
    PersonTickV1 {
        timeline: timeline(),
        generation: 2,
        tick: 9,
    }
}

#[test]
fn the_tick_row_vectors_seal_and_open() -> TestResult {
    let key = resident(0x11)?;
    let row_key = row_key();
    let nodes = PersonTickTableV1::Nodes;
    let edges = PersonTickTableV1::Edges;
    let mut sealer = PersonTickSealerV1::new_with_entropy(person_key(&key), tick(), FIXED_SALT)?;
    assert_eq!(sealer.salt().as_slice(), [0x50; 32]);
    let node = sealer.seal_row(nodes, &row_key, 0, VALUES)?;
    let edge = sealer.seal_row(edges, &row_key, 300, VALUES)?;
    assert_eq!(node, hex(NODE_ROW));
    assert_eq!(edge, hex(EDGE_ROW));
    let opener = PersonTickOpenerV1::new(person_key(&key), tick(), &sealer.salt())?;
    let plain = opener.open_row(nodes, &row_key, 0, &node)?;
    assert_eq!(plain.as_slice(), VALUES);
    let plain = opener.open_row(edges, &row_key, 300, &edge)?;
    assert_eq!(plain.as_slice(), VALUES);
    Ok(())
}

#[test]
fn a_record_written_again_gets_a_new_salt() -> TestResult {
    let key = resident(0x11)?;
    let row_key = row_key();
    let nodes = PersonTickTableV1::Nodes;
    let mut first = PersonTickSealerV1::new(person_key(&key), tick())?;
    let mut second = PersonTickSealerV1::new(person_key(&key), tick())?;
    assert_ne!(first.salt(), second.salt());
    let one = first.seal_row(nodes, &row_key, 0, VALUES)?;
    let other = second.seal_row(nodes, &row_key, 0, VALUES)?;
    assert_ne!(one, other);
    Ok(())
}

#[test]
fn the_positions_of_each_table_must_rise() -> TestResult {
    let key = resident(0x11)?;
    let row_key = row_key();
    let mut sealer = PersonTickSealerV1::new(person_key(&key), tick())?;
    let refused = Err(Refusal::InvalidField { ordinal: 10 });
    for table in [PersonTickTableV1::Nodes, PersonTickTableV1::Edges] {
        sealer.seal_row(table, &row_key, 5, VALUES)?;
        assert_eq!(sealer.seal_row(table, &row_key, 5, VALUES), refused);
        assert_eq!(sealer.seal_row(table, &row_key, 4, VALUES), refused);
        sealer.seal_row(table, &row_key, 6, VALUES)?;
        sealer.seal_row(table, &row_key, u64::MAX, VALUES)?;
        assert_eq!(sealer.seal_row(table, &row_key, u64::MAX, VALUES), refused);
    }
    Ok(())
}

#[test]
fn a_tick_row_opens_only_at_its_own_place() -> TestResult {
    let key = resident(0x11)?;
    let other = resident(0x12)?;
    let own_key = row_key();
    let next_key = SealedRowKeyV1::new(&[SealedRowKeyColumnV1::Integer(1)]);
    let mut writer = PersonTickSealerV1::new(person_key(&key), tick())?;
    let salt = writer.salt();
    let nodes = PersonTickTableV1::Nodes;
    let sealed = writer.seal_row(nodes, &own_key, 3, VALUES)?;
    let opener = PersonTickOpenerV1::new(person_key(&key), tick(), &salt)?;
    let refused = Err(Refusal::AuthenticationFailed);
    for changed in every_changed_byte(&sealed) {
        assert_eq!(opener.open_row(nodes, &own_key, 3, &changed), refused);
    }
    let edges = PersonTickTableV1::Edges;
    assert_eq!(opener.open_row(edges, &own_key, 3, &sealed), refused);
    assert_eq!(opener.open_row(nodes, &next_key, 3, &sealed), refused);
    assert_eq!(opener.open_row(nodes, &own_key, 4, &sealed), refused);
    assert_eq!(
        opener.open_row(nodes, &own_key, 3, &sealed[..15]),
        Err(Refusal::InvalidField { ordinal: 0 })
    );

    let records = [
        PersonTickV1 {
            timeline: timeline_of(id(0x21)),
            ..tick()
        },
        PersonTickV1 {
            generation: 3,
            ..tick()
        },
        PersonTickV1 { tick: 10, ..tick() },
    ];
    for record in records {
        let wrong = PersonTickOpenerV1::new(person_key(&key), record, &salt)?;
        assert_eq!(wrong.open_row(nodes, &own_key, 3, &sealed), refused);
    }
    for wrong in wrong_keys(&key, &other) {
        let wrong = PersonTickOpenerV1::new(wrong, tick(), &salt)?;
        assert_eq!(wrong.open_row(nodes, &own_key, 3, &sealed), refused);
    }
    let wrong = PersonTickOpenerV1::new(
        person_key(&key),
        tick(),
        &PersonRecordSaltV1::from_stored_bytes([0; 32]),
    )?;
    assert_eq!(wrong.open_row(nodes, &own_key, 3, &sealed), refused);
    Ok(())
}

#[test]
fn a_tick_key_is_refused_for_what_no_reader_accepts() -> TestResult {
    let key = resident(0x11)?;
    let invalid = |ordinal| Some(Refusal::InvalidField { ordinal });
    let mut nil_person = person_key(&key);
    nil_person.person = entity([0; 16]);
    assert_eq!(
        PersonTickSealerV1::new(nil_person, tick()).err(),
        invalid(3)
    );
    let nil_timeline = PersonTickV1 {
        timeline: timeline_of([0; 16]),
        ..tick()
    };
    assert_eq!(
        PersonTickOpenerV1::new(
            person_key(&key),
            nil_timeline,
            &PersonRecordSaltV1::from_stored_bytes([0; 32])
        )
        .err(),
        invalid(5)
    );
    assert_eq!(
        PersonTickSealerV1::new_with_entropy(person_key(&key), tick(), NO_ENTROPY).err(),
        Some(Refusal::EntropyUnavailable)
    );
    Ok(())
}

#[test]
fn a_tick_test_salt_comes_from_its_record() -> TestResult {
    let key = resident(0x11)?;
    let sealer = PersonTickSealerV1::with_row_salt(person_key(&key), tick())?;
    assert_eq!(sealer.salt().as_slice(), hex(TICK_TEST_SALT));
    let next = PersonTickV1 { tick: 10, ..tick() };
    let other = PersonTickSealerV1::with_row_salt(person_key(&key), next)?;
    assert_ne!(other.salt(), sealer.salt());
    Ok(())
}

#[test]
fn a_tick_key_is_not_shown() -> TestResult {
    let key = resident(0x11)?;
    let sealer = PersonTickSealerV1::new(person_key(&key), tick())?;
    assert_eq!(format!("{sealer:?}"), "PersonTickSealerV1(<redacted>)");
    let opener = PersonTickOpenerV1::new(person_key(&key), tick(), &sealer.salt())?;
    assert_eq!(format!("{opener:?}"), "PersonTickOpenerV1(<redacted>)");
    Ok(())
}
