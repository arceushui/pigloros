//! Byte-exact vectors and every refusal rule of the two forms. The expected
//! bytes were computed by a separate Python implementation of the published
//! layouts, not by this code.

use std::num::NonZeroU64;

use ciborium::Value;
use pos_core::{
    CorrelationId, EntityId, EventId, GatewayRevisionKeyV1, GatewayRevisionKindV1, KeyIdentityV1,
    KeyRoleV1, Kind, PersonRecordSaltV1, PersonRowKeyV1, Seq, TimelineEventEnvelopeInputV1,
    TimelineId, WallTime, MAX_EXPORT_SEAL_BYTES, MAX_EXPORT_SEAL_ROW_BYTES,
};
use ulid::Ulid;

use super::{content_key, info, PersonKeyV1, PersonRecordErrorV1, PersonRowV1};
use super::{MAX_PERSON_ROW_BYTES, ROW_USE};
use crate::resident::keys::ResidentKeyV1;
use crate::resident::ResidentErrorV1;
use crate::subject_ciphertext::{
    SubjectCiphertextV2, MAX_SUBJECT_CIPHERTEXT_BYTES, MAX_SUBJECT_EVENT_TYPE_BYTES,
    MAX_SUBJECT_FIELD_TAG_BYTES, MAX_SUBJECT_PUBLIC_HEADER_BYTES,
};
use crate::subject_key::{subject_owner_id, SubjectKeyUseV1};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Refusal = Result<(), PersonRecordErrorV1>;
type EventEdit = fn(&mut TimelineEventEnvelopeInputV1);

const FIELD_HEADER: &str = "8444534450310150000102030405060708090a0b0c0d0e0f6576616c7565";
const CONSENT_HEADER: &str = "
    8b44434756320250000102030405060708090a0b0c0d0e0f50101112131415161718
    191a1b1c1d1e1f0101f4f4000001";

const DATA_INFO: &str = "
    000000185069676c6f724f532e506572736f6e5265636f72642e7631000000287375
    626a6563743a30303031303230333034303530363037303830393061306230633064
    306530660000000800000000000000010000000100";
const DATA_SECRET: &str = "
    2c9035d048cf2c0c9eec80c71dd5f38d0cff02658c8352b1e14d5872b060dd133cfc
    d7baedcc36377ac919d3";
const DATA_RECORD: &str = "
    9044534443320278287375626a6563743a3030303130323033303430353036303730
    38303930613062306330643065306650000102030405060708090a0b0c0d0e0f0001
    0050202122232425262728292a2b2c2d2e2f0250404142434445464748494a4b4c4d
    4e4f6f7375626a6563742e646174612e7631016576616c75655820e6bf4f8e52a32b
    8dde63271248768be2856d3419f22fbf0e8c9092ad6ed0434f582060616263646566
    6768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f5357698282e3d4f77a
    178eb54021ec94a80e77d2";

const PURPOSE_INFO: &str = "
    000000185069676c6f724f532e506572736f6e5265636f72642e7631000000287375
    626a6563743a30303031303230333034303530363037303830393061306230633064
    306530660000000800000000000000010000000101";
const PURPOSE_SECRET: &str = "
    7f589500430f058f3167211757e4f4a721f8287af30d683ee7704f2d80ba21f2f938
    e87f4fe676218a0e2c90";
const PURPOSE_RECORD: &str = "
    9044534443320278287375626a6563743a3030303130323033303430353036303730
    38303930613062306330643065306650000102030405060708090a0b0c0d0e0f0001
    0150202122232425262728292a2b2c2d2e2f0150303132333435363738393a3b3c3d
    3e3f72636f6e73656e742e6772616e7465642e76320167707572706f73655820513d
    d9edf3114e25d2d84b53ab30c0bb572d15ecd39d483b0aaed14fbf57561258206061
    62636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f557fbc33
    0f7c97e3f2b88fe538eac67de2df9315dcf6";

const PREFERENCE_INFO: &str = "
    000000185069676c6f724f532e506572736f6e5265636f72642e7631000000287375
    626a6563743a30303031303230333034303530363037303830393061306230633064
    306530660000000800000000000000010000000102";
const PREFERENCE_SECRET: &str = "
    ead2a09d8feb04bc7d1c1792b0ea134492ff5ab9f4a0471e54ec7edcd5517d9dd2dd
    181e20a87fe71494de1d";
const PREFERENCE_RECORD: &str = "
    8b44505256310178287375626a6563743a3030303130323033303430353036303730
    38303930613062306330643065306650000102030405060708090a0b0c0d0e0f0001
    0150909192939495969798999a9b9c9d9e9f015820606162636465666768696a6b6c
    6d6e6f707172737475767778797a7b7c7d7e7f55b5351a6c02d6d20018a49652d8bd
    ea94c0fa88aa24";

const OPTION_INFO: &str = "
    000000185069676c6f724f532e506572736f6e5265636f72642e7631000000287375
    626a6563743a30303031303230333034303530363037303830393061306230633064
    306530660000000801020304050607080000000102";
const OPTION_SECRET: &str = "
    0043c4ca81e3ca15e468f830b6f7b5e0ad4de699c6cac6c33349fa6d87751cba9bb7
    eb0f17aa21a6858482d8";
const OPTION_RECORD: &str = "
    8b44505256310178287375626a6563743a3030303130323033303430353036303730
    38303930613062306330643065306650000102030405060708090a0b0c0d0e0f001b
    01020304050607080250a0a1a2a3a4a5a6a7a8a9aaabacadaeaf1903e85820606162
    636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f5556499491
    e50a776eb2b04d19da5ee291fcfaf457f5";

/// An export seal's row: the same person, epoch, salt and plaintext as the
/// Preference row, with kind 3, the seal id `b0..bf` and revision 1.
const SEAL_RECORD: &str = "
    8b44505256310178287375626a6563743a3030303130323033303430353036303730
    38303930613062306330643065306650000102030405060708090a0b0c0d0e0f0001
    0350b0b1b2b3b4b5b6b7b8b9babbbcbdbebf015820606162636465666768696a6b6c
    6d6e6f707172737475767778797a7b7c7d7e7f55b5351a6c0267a19cfbb1043476af
    a15d38bd1a84a1";

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .chars()
        .filter_map(|character| character.to_digit(16))
        .filter_map(|digit| u8::try_from(digit).ok())
        .collect();
    digits
        .chunks_exact(2)
        .map(|pair| pair[0] * 16 + pair[1])
        .collect()
}

fn run<const N: usize>(start: u8) -> [u8; N] {
    let mut value = start;
    std::array::from_fn(|_| {
        let byte = value;
        value = value.wrapping_add(1);
        byte
    })
}

fn person() -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes(run(0)))
}

fn salt() -> PersonRecordSaltV1 {
    PersonRecordSaltV1::from_stored_bytes(run(0x60))
}

fn material() -> Result<ResidentKeyV1, ResidentErrorV1> {
    ResidentKeyV1::new([0x11; 16], run(0))
}

fn person_key(material: &ResidentKeyV1) -> PersonKeyV1<'_> {
    PersonKeyV1 {
        key: material,
        person: person(),
        epoch: 1,
    }
}

fn revision(kind: GatewayRevisionKindV1, resource: u8, number: u64) -> GatewayRevisionKeyV1 {
    let number = NonZeroU64::MIN.saturating_add(number - 1);
    GatewayRevisionKeyV1::new(kind, run(resource), number)
}

fn preference() -> GatewayRevisionKeyV1 {
    revision(GatewayRevisionKindV1::Preference, 0x90, 1)
}

fn option_spec() -> GatewayRevisionKeyV1 {
    revision(GatewayRevisionKindV1::OptionSpec, 0xa0, 1000)
}

const OPTION_EPOCH: u64 = 0x0102_0304_0506_0708;

/// One Event field as its writer and reader state it.
#[derive(Clone)]
struct Field {
    key_use: SubjectKeyUseV1,
    event: TimelineEventEnvelopeInputV1,
    public_header: Vec<u8>,
    tag: String,
}

impl Field {
    fn seal(
        &self,
        key: PersonKeyV1<'_>,
        plaintext: &[u8],
    ) -> Result<SubjectCiphertextV2, PersonRecordErrorV1> {
        SubjectCiphertextV2::encrypt(
            key,
            self.key_use,
            &self.event,
            &self.public_header,
            &self.tag,
            plaintext,
        )
    }

    fn open(&self, ciphertext: &SubjectCiphertextV2, key: PersonKeyV1<'_>) -> Refusal {
        ciphertext
            .decrypt(
                key,
                self.key_use,
                &self.event,
                &self.public_header,
                &self.tag,
            )
            .map(|_| ())
    }
}

fn event(event_start: u8, seq: u64, event_type: &str) -> TimelineEventEnvelopeInputV1 {
    TimelineEventEnvelopeInputV1 {
        identity: KeyIdentityV1::new("timeline-owner", KeyRoleV1::TimelineIntegritySigning, 1),
        origin_timeline_id: TimelineId::from_ulid(Ulid::from_bytes(run(0x20))),
        event_id: EventId::from_ulid(Ulid::from_bytes(run(event_start))),
        origin_logical_seq: Seq::from_u64(seq),
        entity_id: person(),
        event_type: Kind::new(event_type),
        schema_version: 1,
        wall_time: WallTime::from_micros(1),
        causation_id: None,
        correlation_id: None,
    }
}

fn data_field() -> Field {
    Field {
        key_use: SubjectKeyUseV1::Data,
        event: event(0x40, 2, "subject.data.v1"),
        public_header: hex(FIELD_HEADER),
        tag: "value".to_owned(),
    }
}

fn purpose_field() -> Field {
    Field {
        key_use: SubjectKeyUseV1::Bootstrap,
        event: event(0x30, 1, "consent.granted.v2"),
        public_header: hex(CONSENT_HEADER),
        tag: "purpose".to_owned(),
    }
}

const DATA_PLAINTEXT: &[u8] = b"\x42\x01\x02";
const PURPOSE_PLAINTEXT: &[u8] = b"\x64demo";

fn event_vectors() -> [(Field, &'static [u8], [&'static str; 3]); 2] {
    [
        (
            data_field(),
            DATA_PLAINTEXT,
            [DATA_INFO, DATA_SECRET, DATA_RECORD],
        ),
        (
            purpose_field(),
            PURPOSE_PLAINTEXT,
            [PURPOSE_INFO, PURPOSE_SECRET, PURPOSE_RECORD],
        ),
    ]
}

fn row_vectors() -> [(u64, GatewayRevisionKeyV1, [&'static str; 3]); 2] {
    [
        (
            1,
            preference(),
            [PREFERENCE_INFO, PREFERENCE_SECRET, PREFERENCE_RECORD],
        ),
        (
            OPTION_EPOCH,
            option_spec(),
            [OPTION_INFO, OPTION_SECRET, OPTION_RECORD],
        ),
    ]
}

fn check_derivation(key: PersonKeyV1<'_>, key_use: u8, expected: [&str; 2]) -> TestResult {
    assert_eq!(info(key, key_use), hex(expected[0]));
    let (content_key, nonce) = content_key(key, key_use, &salt())?;
    assert_eq!([content_key.as_slice(), &nonce].concat(), hex(expected[1]));
    Ok(())
}

#[test]
fn event_fields_match_the_check_values() -> TestResult {
    let material = material()?;
    let key = person_key(&material);
    for (field, plaintext, [info, secret, record]) in event_vectors() {
        check_derivation(key, field.key_use.code(), [info, secret])?;
        let sealed = SubjectCiphertextV2::encrypt_with_salt(
            key,
            field.key_use,
            &field.event,
            &field.public_header,
            &field.tag,
            &salt(),
            plaintext,
        )?;
        assert_eq!(sealed.as_bytes(), hex(record));
        let read = SubjectCiphertextV2::from_bytes(&hex(record))?;
        assert_eq!(read, sealed);
        assert_eq!(read.subject_id(), person());
        assert_eq!(read.epoch(), 1);
        assert_eq!(read.key_use(), field.key_use);
        let opened = read.decrypt(
            key,
            field.key_use,
            &field.event,
            &field.public_header,
            &field.tag,
        )?;
        assert_eq!(opened.as_slice(), plaintext);
    }
    Ok(())
}

#[test]
fn an_event_field_names_the_epoch_it_was_sealed_at() -> TestResult {
    let material = material()?;
    let key = PersonKeyV1 {
        epoch: OPTION_EPOCH,
        ..person_key(&material)
    };
    let field = data_field();
    let sealed = field.seal(key, b"x")?;
    let read = SubjectCiphertextV2::from_bytes(sealed.as_bytes())?;
    assert_eq!(read.epoch(), OPTION_EPOCH);
    assert_eq!(field.open(&read, key), Ok(()));
    Ok(())
}

#[test]
fn rows_match_the_check_values() -> TestResult {
    let material = material()?;
    for (epoch, revision, [info, secret, record]) in row_vectors() {
        let key = PersonKeyV1 {
            epoch,
            ..person_key(&material)
        };
        check_derivation(key, ROW_USE, [info, secret])?;
        let sealed = PersonRowV1::encrypt_with_salt(key, revision, &salt(), b"hello")?;
        assert_eq!(sealed.as_bytes(), hex(record));
        let read = PersonRowV1::from_bytes(&hex(record))?;
        assert_eq!(read, sealed);
        assert_eq!(read.person_id(), person());
        assert_eq!(read.epoch(), epoch);
        assert_eq!(read.revision(), revision.into());
        assert_eq!(read.decrypt(key, revision)?.as_slice(), b"hello");
    }
    Ok(())
}

#[test]
fn every_changed_byte_of_an_event_field_is_refused() -> TestResult {
    let material = material()?;
    let key = person_key(&material);
    for (field, _, [_, _, record]) in event_vectors() {
        let original = hex(record);
        for index in 0..original.len() {
            for change in 1..=u8::MAX {
                let mut changed = original.clone();
                changed[index] ^= change;
                let opened = SubjectCiphertextV2::from_bytes(&changed)
                    .and_then(|ciphertext| field.open(&ciphertext, key));
                assert!(opened.is_err(), "byte {index} xor {change}");
            }
        }
    }
    Ok(())
}

#[test]
fn every_changed_byte_of_a_row_is_refused() -> TestResult {
    let material = material()?;
    for (epoch, revision, [_, _, record]) in row_vectors() {
        let key = PersonKeyV1 {
            epoch,
            ..person_key(&material)
        };
        let original = hex(record);
        for index in 0..original.len() {
            for change in 1..=u8::MAX {
                let mut changed = original.clone();
                changed[index] ^= change;
                let opened = PersonRowV1::from_bytes(&changed)
                    .and_then(|row| row.decrypt(key, revision).map(|_| ()));
                assert!(opened.is_err(), "byte {index} xor {change}");
            }
        }
    }
    Ok(())
}

const fn mismatch(ordinal: u8) -> Refusal {
    Err(PersonRecordErrorV1::ContextMismatch { ordinal })
}

const fn invalid(ordinal: u8) -> Refusal {
    Err(PersonRecordErrorV1::InvalidField { ordinal })
}

const fn exceeded(ordinal: u8) -> Refusal {
    Err(PersonRecordErrorV1::BoundsExceeded { ordinal })
}

const AUTHENTICATION: Refusal = Err(PersonRecordErrorV1::AuthenticationFailed);

#[test]
fn an_event_field_opens_only_in_its_own_context() -> TestResult {
    let material = material()?;
    let key = person_key(&material);
    let field = data_field();
    let ciphertext = SubjectCiphertextV2::from_bytes(&hex(DATA_RECORD))?;

    let next_epoch = PersonKeyV1 { epoch: 2, ..key };
    assert_eq!(field.open(&ciphertext, next_epoch), mismatch(5));
    let other = EntityId::from_ulid(Ulid::from_bytes(run(1)));
    let other_person = PersonKeyV1 {
        person: other,
        ..key
    };
    assert_eq!(field.open(&ciphertext, other_person), mismatch(3));
    let mut moved = field.clone();
    moved.event.entity_id = other;
    assert_eq!(moved.open(&ciphertext, other_person), mismatch(3));
    let other_material = ResidentKeyV1::new([0x11; 16], run(1))?;
    assert_eq!(
        field.open(&ciphertext, person_key(&other_material)),
        AUTHENTICATION
    );

    let mut purpose = field.clone();
    purpose.key_use = SubjectKeyUseV1::Bootstrap;
    assert_eq!(purpose.open(&ciphertext, key), mismatch(6));
    let edits: [(u8, EventEdit); 8] = [
        (7, |event| {
            event.origin_timeline_id = TimelineId::from_ulid(Ulid::from_bytes(run(0x21)));
        }),
        (8, |event| event.origin_logical_seq = Seq::from_u64(3)),
        (9, |event| {
            event.event_id = EventId::from_ulid(Ulid::from_bytes(run(0x41)));
        }),
        (10, |event| event.event_type = Kind::new("subject.data.v2")),
        (11, |event| event.schema_version = 2),
        (13, |event| event.wall_time = WallTime::from_micros(2)),
        (13, |event| {
            event.correlation_id = Some(CorrelationId::from_ulid(Ulid::from_bytes(run(1))));
        }),
        (13, |event| event.identity.epoch = 2),
    ];
    for (ordinal, edit) in edits {
        let mut changed = field.clone();
        edit(&mut changed.event);
        assert_eq!(changed.open(&ciphertext, key), mismatch(ordinal));
    }
    let mut other_tag = field.clone();
    other_tag.tag = "other".to_owned();
    assert_eq!(other_tag.open(&ciphertext, key), mismatch(12));
    let mut other_header = field;
    other_header.public_header.push(0);
    assert_eq!(other_header.open(&ciphertext, key), mismatch(13));
    Ok(())
}

#[test]
fn a_row_opens_only_in_its_own_context() -> TestResult {
    let material = material()?;
    let key = person_key(&material);
    let row = PersonRowV1::from_bytes(&hex(PREFERENCE_RECORD))?;
    let open = |key: PersonKeyV1<'_>, revision: GatewayRevisionKeyV1| {
        row.decrypt(key, revision).map(|_| ())
    };
    assert_eq!(open(key, preference()), Ok(()));
    let other_person = PersonKeyV1 {
        person: EntityId::from_ulid(Ulid::from_bytes(run(1))),
        ..key
    };
    assert_eq!(open(other_person, preference()), mismatch(3));
    let next_epoch = PersonKeyV1 { epoch: 2, ..key };
    assert_eq!(open(next_epoch, preference()), mismatch(5));
    for (ordinal, other) in [
        (6, revision(GatewayRevisionKindV1::OptionSpec, 0x90, 1)),
        (7, revision(GatewayRevisionKindV1::Preference, 0x91, 1)),
        (8, revision(GatewayRevisionKindV1::Preference, 0x90, 2)),
    ] {
        assert_eq!(open(key, other), mismatch(ordinal));
    }
    let other_material = ResidentKeyV1::new([0x11; 16], run(1))?;
    assert_eq!(
        open(person_key(&other_material), preference()),
        AUTHENTICATION
    );
    Ok(())
}

// A record rewritten to name another context passes the comparison with that
// context, so only authentication can refuse it. Each starts from a record that
// this code sealed, so its tag covers only what the code authenticates.

#[test]
fn a_rewritten_row_fails_authentication() -> TestResult {
    let material = material()?;
    let key = person_key(&material);
    let sealed = PersonRowV1::encrypt_with_salt(key, preference(), &salt(), b"hello")?;
    let record = sealed.as_bytes();
    let other = EntityId::from_ulid(Ulid::from_bytes(run(1)));
    let owner = Value::Text(subject_owner_id(other)?);
    let renamed = replaced(
        &replaced(record, 2, owner)?,
        3,
        Value::Bytes(other.inner().to_bytes().to_vec()),
    )?;
    let other_person = PersonKeyV1 {
        person: other,
        ..key
    };
    let next_epoch = PersonKeyV1 { epoch: 2, ..key };
    let resource = Value::Bytes(run::<16>(0x91).to_vec());
    for (bytes, key, expected) in [
        (renamed, other_person, preference()),
        (replaced(record, 5, uint(2))?, next_epoch, preference()),
        (
            replaced(record, 6, uint(2))?,
            key,
            revision(GatewayRevisionKindV1::OptionSpec, 0x90, 1),
        ),
        (
            replaced(record, 7, resource)?,
            key,
            revision(GatewayRevisionKindV1::Preference, 0x91, 1),
        ),
        (
            replaced(record, 8, uint(2))?,
            key,
            revision(GatewayRevisionKindV1::Preference, 0x90, 2),
        ),
    ] {
        let row = PersonRowV1::from_bytes(&bytes)?;
        assert_eq!(row.decrypt(key, expected).map(|_| ()), AUTHENTICATION);
    }
    Ok(())
}

#[test]
fn a_rewritten_event_field_fails_authentication() -> TestResult {
    let material = material()?;
    let key = person_key(&material);
    let field = data_field();
    let sealed = field.seal(key, DATA_PLAINTEXT)?;
    let next_epoch = PersonKeyV1 { epoch: 2, ..key };
    // Neither the HKDF info nor the context digest holds the field tag.
    let mut retagged = field.clone();
    retagged.tag = "other".to_owned();
    for (index, value, expected, key) in [
        (5, uint(2), &field, next_epoch),
        (12, Value::Text("other".to_owned()), &retagged, key),
    ] {
        let bytes = replaced(sealed.as_bytes(), index, value)?;
        let read = SubjectCiphertextV2::from_bytes(&bytes)?;
        assert_eq!(expected.open(&read, key), AUTHENTICATION, "element {index}");
    }
    Ok(())
}

#[test]
fn an_event_field_is_sealed_only_for_a_readable_context() -> TestResult {
    let material = material()?;
    let key = person_key(&material);
    let seal = |field: &Field, key| field.seal(key, b"x").map(|_| ());

    let nil = EntityId::from_ulid(Ulid::from_bytes([0; 16]));
    let mut nobody = data_field();
    nobody.event.entity_id = nil;
    let nil_key = PersonKeyV1 { person: nil, ..key };
    assert_eq!(seal(&nobody, nil_key), invalid(3));
    assert_eq!(seal(&nobody, key), mismatch(3));
    let no_epoch = PersonKeyV1 { epoch: 0, ..key };
    assert_eq!(seal(&data_field(), no_epoch), invalid(5));

    let edits: [(Refusal, EventEdit); 7] = [
        (invalid(7), |event| {
            event.origin_timeline_id = TimelineId::from_ulid(Ulid::from_bytes([0; 16]));
        }),
        (invalid(8), |event| {
            event.origin_logical_seq = Seq::from_u64(0);
        }),
        (invalid(9), |event| {
            event.event_id = EventId::from_ulid(Ulid::from_bytes([0; 16]));
        }),
        (invalid(10), |event| event.event_type = Kind::new("")),
        (exceeded(10), |event| {
            event.event_type = Kind::new("t".repeat(MAX_SUBJECT_EVENT_TYPE_BYTES + 1));
        }),
        (invalid(13), |event| {
            event.identity.role = KeyRoleV1::SubjectDataEncryption;
        }),
        (invalid(13), |event| event.identity.epoch = 0),
    ];
    for (refusal, edit) in edits {
        let mut field = data_field();
        edit(&mut field.event);
        assert_eq!(seal(&field, key), refusal);
        let read = SubjectCiphertextV2::from_bytes(&hex(DATA_RECORD))?;
        assert_eq!(field.open(&read, key), refusal);
    }

    let mut longest = data_field();
    longest.event.event_type = Kind::new("t".repeat(MAX_SUBJECT_EVENT_TYPE_BYTES));
    longest.tag = "f".repeat(MAX_SUBJECT_FIELD_TAG_BYTES);
    longest.public_header = vec![0; MAX_SUBJECT_PUBLIC_HEADER_BYTES];
    let sealed = longest.seal(key, b"x")?;
    let read = SubjectCiphertextV2::from_bytes(sealed.as_bytes())?;
    assert_eq!(longest.open(&read, key), Ok(()));

    for (field_tag, refusal) in [
        (String::new(), invalid(12)),
        ("é".to_owned(), invalid(12)),
        ("f".repeat(MAX_SUBJECT_FIELD_TAG_BYTES + 1), exceeded(12)),
    ] {
        let mut field = data_field();
        field.tag = field_tag;
        assert_eq!(seal(&field, key), refusal);
    }
    let mut long_header = data_field();
    long_header.public_header = vec![0; MAX_SUBJECT_PUBLIC_HEADER_BYTES + 1];
    assert_eq!(seal(&long_header, key), exceeded(13));
    Ok(())
}

#[test]
fn a_row_is_sealed_only_for_a_readable_context() -> TestResult {
    let material = material()?;
    let key = person_key(&material);
    let seal = |key, revision| PersonRowV1::encrypt(key, revision, b"x").map(|_| ());
    let nil = EntityId::from_ulid(Ulid::from_bytes([0; 16]));
    let nil_key = PersonKeyV1 { person: nil, ..key };
    assert_eq!(seal(nil_key, preference()), invalid(3));
    let no_epoch = PersonKeyV1 { epoch: 0, ..key };
    assert_eq!(seal(no_epoch, preference()), invalid(5));
    let no_resource =
        GatewayRevisionKeyV1::new(GatewayRevisionKindV1::Preference, [0; 16], NonZeroU64::MIN);
    assert_eq!(seal(key, no_resource), invalid(7));
    Ok(())
}

fn changed(
    record: &str,
    index: usize,
    value: Value,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    replaced(&hex(record), index, value)
}

fn replaced(
    record: &[u8],
    index: usize,
    value: Value,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut items: Value = ciborium::from_reader(record)?;
    let item = items
        .as_array_mut()
        .and_then(|items| items.get_mut(index))
        .ok_or("no such element")?;
    *item = value;
    let mut bytes = Vec::new();
    ciborium::into_writer(&items, &mut bytes)?;
    Ok(bytes)
}

fn uint(value: u64) -> Value {
    Value::Integer(value.into())
}

fn zeros(length: usize) -> Value {
    Value::Bytes(vec![0; length])
}

const UNSUPPORTED: Refusal = Err(PersonRecordErrorV1::UnsupportedVersion);

const fn encoding(ordinal: u8) -> Refusal {
    Err(PersonRecordErrorV1::InvalidEncoding { ordinal })
}

#[test]
fn an_event_field_that_breaks_a_rule_is_not_read() -> TestResult {
    let read = |bytes: &[u8]| SubjectCiphertextV2::from_bytes(bytes).map(|_| ());
    for (index, value, refusal) in [
        (0, Value::Bytes(b"SDC1".to_vec()), invalid(0)),
        (1, uint(1), UNSUPPORTED),
        (2, Value::Text("subject:".to_owned()), invalid(2)),
        (3, zeros(16), invalid(3)),
        (3, Value::Bytes(vec![1; 16]), invalid(2)),
        (4, uint(1), invalid(4)),
        (5, uint(0), invalid(5)),
        (6, uint(2), invalid(6)),
        (7, zeros(16), invalid(7)),
        (8, uint(0), invalid(8)),
        (9, zeros(16), invalid(9)),
        (10, Value::Text(String::new()), invalid(10)),
        (11, uint(1 << 32), invalid(11)),
        (12, Value::Text(String::new()), invalid(12)),
        (13, zeros(31), encoding(13)),
        (14, zeros(12), encoding(14)),
        (15, zeros(15), invalid(15)),
    ] {
        let bytes = changed(DATA_RECORD, index, value)?;
        assert_eq!(read(&bytes), refusal, "element {index}");
    }
    assert_eq!(read(&changed(DATA_RECORD, 15, zeros(16))?), Ok(()));
    let mut trailing = hex(DATA_RECORD);
    trailing.push(0);
    assert_eq!(read(&trailing), encoding(16));
    assert_eq!(read(&hex(PREFERENCE_RECORD)), encoding(16));
    Ok(())
}

#[test]
fn a_row_that_breaks_a_rule_is_not_read() -> TestResult {
    let read = |bytes: &[u8]| PersonRowV1::from_bytes(bytes).map(|_| ());
    for (index, value, refusal) in [
        (0, Value::Bytes(b"PRV2".to_vec()), invalid(0)),
        (1, uint(2), UNSUPPORTED),
        (2, Value::Text("subject:".to_owned()), invalid(2)),
        (3, zeros(16), invalid(3)),
        (4, uint(1), invalid(4)),
        (5, uint(0), invalid(5)),
        (6, uint(0), invalid(6)),
        (6, uint(4), invalid(6)),
        (6, uint(257), invalid(6)),
        (7, zeros(16), invalid(7)),
        (7, uint(1), encoding(7)),
        (8, uint(0), invalid(8)),
        (8, zeros(1), encoding(8)),
        (9, zeros(31), encoding(9)),
        (10, zeros(15), invalid(10)),
        (10, uint(0), encoding(10)),
    ] {
        let bytes = changed(PREFERENCE_RECORD, index, value)?;
        assert_eq!(read(&bytes), refusal, "element {index}");
    }
    assert_eq!(read(&changed(PREFERENCE_RECORD, 10, zeros(16))?), Ok(()));
    let mut trailing = hex(PREFERENCE_RECORD);
    trailing.push(0);
    assert_eq!(read(&trailing), encoding(11));
    assert_eq!(read(&hex(DATA_RECORD)), encoding(11));
    // The kind written as a two-byte integer.
    let mut longer = hex(PREFERENCE_RECORD);
    let kind = longer.len() - 75;
    assert_eq!(longer[kind..kind + 2], [0x01, 0x50]);
    longer.splice(kind..=kind, [0x18, 0x01]);
    assert_eq!(read(&longer), encoding(6));
    Ok(())
}

#[test]
fn an_event_field_is_at_most_256_kib() -> TestResult {
    let material = material()?;
    let key = person_key(&material);
    let field = data_field();
    let seal = |length| field.seal(key, &vec![0; length]);
    let overhead = seal(65_536)?.as_bytes().len() - 65_536;
    let largest = MAX_SUBJECT_CIPHERTEXT_BYTES - overhead;
    let sealed = seal(largest)?;
    assert_eq!(sealed.as_bytes().len(), MAX_SUBJECT_CIPHERTEXT_BYTES);
    let read = SubjectCiphertextV2::from_bytes(sealed.as_bytes())?;
    assert_eq!(field.open(&read, key), Ok(()));
    assert_eq!(seal(largest + 1).map(|_| ()), exceeded(16));
    for (length, refusal) in [
        (MAX_SUBJECT_CIPHERTEXT_BYTES, encoding(16)),
        (MAX_SUBJECT_CIPHERTEXT_BYTES + 1, exceeded(16)),
    ] {
        let read = SubjectCiphertextV2::from_bytes(&vec![0; length]);
        assert_eq!(read.map(|_| ()), refusal);
    }
    Ok(())
}

#[test]
fn a_row_is_at_most_256_kib() -> TestResult {
    let material = material()?;
    let key = person_key(&material);
    let seal = |length| PersonRowV1::encrypt(key, preference(), &vec![0; length]);
    let overhead = seal(65_536)?.as_bytes().len() - 65_536;
    let largest = MAX_PERSON_ROW_BYTES - overhead;
    let sealed = seal(largest)?;
    assert_eq!(sealed.as_bytes().len(), MAX_PERSON_ROW_BYTES);
    let read = PersonRowV1::from_bytes(sealed.as_bytes())?;
    assert_eq!(read.decrypt(key, preference())?.len(), largest);
    assert_eq!(seal(largest + 1).map(|_| ()), exceeded(11));
    for (length, refusal) in [
        (MAX_PERSON_ROW_BYTES, encoding(11)),
        (MAX_PERSON_ROW_BYTES + 1, exceeded(11)),
    ] {
        let read = PersonRowV1::from_bytes(&vec![0; length]);
        assert_eq!(read.map(|_| ()), refusal);
    }
    Ok(())
}

fn export_seal() -> PersonRowKeyV1 {
    PersonRowKeyV1::ExportSeal(run(0xb0))
}

#[test]
fn an_export_seal_row_matches_its_check_value() -> TestResult {
    let material = material()?;
    let key = person_key(&material);
    let sealed = PersonRowV1::encrypt_with_salt(key, export_seal(), &salt(), b"hello")?;
    assert_eq!(sealed.as_bytes(), hex(SEAL_RECORD));
    let read = PersonRowV1::from_bytes(&hex(SEAL_RECORD))?;
    assert_eq!(read, sealed);
    assert_eq!(read.person_id(), person());
    assert_eq!(read.epoch(), 1);
    assert_eq!(read.revision(), export_seal());
    assert_eq!(read.decrypt(key, export_seal())?.as_slice(), b"hello");

    let original = hex(SEAL_RECORD);
    for index in 0..original.len() {
        for change in 1..=u8::MAX {
            let mut changed = original.clone();
            changed[index] ^= change;
            let opened = PersonRowV1::from_bytes(&changed)
                .and_then(|row| row.decrypt(key, export_seal()).map(|_| ()));
            assert!(opened.is_err(), "byte {index} xor {change}");
        }
    }
    Ok(())
}

#[test]
fn an_export_seal_opens_only_in_its_own_context() -> TestResult {
    let material = material()?;
    let key = person_key(&material);
    let row = PersonRowV1::from_bytes(&hex(SEAL_RECORD))?;
    let open = |key: PersonKeyV1<'_>, named: PersonRowKeyV1| row.decrypt(key, named).map(|_| ());
    let same_id = revision(GatewayRevisionKindV1::Preference, 0xb0, 1);
    let other_id = PersonRowKeyV1::ExportSeal(run(0xb1));
    let other = EntityId::from_ulid(Ulid::from_bytes(run(1)));
    let other_person = PersonKeyV1 {
        person: other,
        ..key
    };
    assert_eq!(open(key, export_seal()), Ok(()));
    assert_eq!(open(key, same_id.into()), mismatch(6));
    assert_eq!(open(key, other_id), mismatch(7));
    assert_eq!(open(other_person, export_seal()), mismatch(3));
    assert_eq!(
        open(PersonKeyV1 { epoch: 2, ..key }, export_seal()),
        mismatch(5)
    );
    let preference_row = PersonRowV1::from_bytes(&hex(PREFERENCE_RECORD))?;
    let as_seal = PersonRowKeyV1::ExportSeal(run(0x90));
    assert_eq!(
        preference_row.decrypt(key, as_seal).map(|_| ()),
        mismatch(6)
    );

    // Rewritten to name the other context, only authentication refuses it.
    let owner = Value::Text(subject_owner_id(other)?);
    let renamed = replaced(
        &changed(SEAL_RECORD, 2, owner)?,
        3,
        Value::Bytes(other.inner().to_bytes().to_vec()),
    )?;
    let moved = Value::Bytes(run::<16>(0xb1).to_vec());
    for (bytes, key, named) in [
        (renamed, other_person, export_seal()),
        (changed(SEAL_RECORD, 6, uint(1))?, key, same_id.into()),
        (changed(SEAL_RECORD, 7, moved)?, key, other_id),
        (changed(PREFERENCE_RECORD, 6, uint(3))?, key, as_seal),
    ] {
        let row = PersonRowV1::from_bytes(&bytes)?;
        assert_eq!(row.decrypt(key, named).map(|_| ()), AUTHENTICATION);
    }
    Ok(())
}

#[test]
fn an_export_seal_row_that_breaks_a_rule_is_not_read_or_sealed() -> TestResult {
    let read = |bytes: &[u8]| PersonRowV1::from_bytes(bytes).map(|_| ());
    assert_eq!(read(&changed(SEAL_RECORD, 7, zeros(16))?), invalid(7));
    assert_eq!(read(&changed(SEAL_RECORD, 8, uint(0))?), invalid(8));
    assert_eq!(read(&changed(SEAL_RECORD, 8, uint(2))?), invalid(8));
    let material = material()?;
    let zero = PersonRowKeyV1::ExportSeal([0; 16]);
    let sealed = PersonRowV1::encrypt(person_key(&material), zero, b"x");
    assert_eq!(sealed.map(|_| ()), invalid(7));
    Ok(())
}

#[test]
fn an_export_seal_row_is_at_most_4_mib() -> TestResult {
    let material = material()?;
    let key = person_key(&material);
    let seal = |length| PersonRowV1::encrypt(key, export_seal(), &vec![0; length]);
    let overhead = seal(65_536)?.as_bytes().len() - 65_536;
    // The host's bound on a seal leaves room for its row.
    assert!(overhead <= MAX_EXPORT_SEAL_ROW_BYTES - MAX_EXPORT_SEAL_BYTES);
    let largest = MAX_EXPORT_SEAL_ROW_BYTES - overhead;
    let sealed = seal(largest)?;
    assert_eq!(sealed.as_bytes().len(), MAX_EXPORT_SEAL_ROW_BYTES);
    let read = PersonRowV1::from_bytes(sealed.as_bytes())?;
    assert_eq!(read.decrypt(key, export_seal())?.len(), largest);
    assert_eq!(seal(largest + 1).map(|_| ()), exceeded(11));
    let mut over = sealed.as_bytes().to_vec();
    over.push(0);
    assert_eq!(PersonRowV1::from_bytes(&over).map(|_| ()), exceeded(11));
    // A row that names a revision keeps the revision's bound.
    let above = seal(MAX_PERSON_ROW_BYTES)?;
    let renamed = replaced(above.as_bytes(), 6, uint(1))?;
    assert_eq!(PersonRowV1::from_bytes(&renamed).map(|_| ()), exceeded(11));
    Ok(())
}

#[test]
fn each_record_draws_its_own_salt() -> TestResult {
    let material = material()?;
    let key = person_key(&material);
    let field = data_field();
    let first = field.seal(key, b"hello")?;
    assert_ne!(first.as_bytes(), field.seal(key, b"hello")?.as_bytes());
    assert_eq!(field.open(&first, key), Ok(()));
    let row = PersonRowV1::encrypt(key, preference(), b"")?;
    let again = PersonRowV1::encrypt(key, preference(), b"")?;
    assert_ne!(row.as_bytes(), again.as_bytes());
    assert!(row.decrypt(key, preference())?.is_empty());

    let fail = |_: &mut [u8]| Err(getrandom::Error::UNSUPPORTED);
    let unavailable = Err(PersonRecordErrorV1::EntropyUnavailable);
    let sealed = SubjectCiphertextV2::encrypt_with_entropy(
        key,
        field.key_use,
        &field.event,
        &field.public_header,
        &field.tag,
        b"x",
        fail,
    );
    assert_eq!(sealed.map(|_| ()), unavailable);
    let sealed = PersonRowV1::encrypt_with_entropy(key, preference(), b"x", fail);
    assert_eq!(sealed.map(|_| ()), unavailable);
    Ok(())
}

#[test]
fn a_person_key_has_no_readable_form() -> TestResult {
    let material = material()?;
    let shown = format!("{:?}", person_key(&material));
    assert!(shown.contains("ResidentKeyV1(<redacted>)"), "{shown}");
    Ok(())
}
