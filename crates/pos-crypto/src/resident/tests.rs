//! Byte-exact vectors and every refusal rule of the resident formats. The
//! expected bytes were computed by a separate Python implementation of the
//! published layouts, not by this code.

mod authorization;
mod channel;
mod copy;
mod key_file;
mod record;
mod restore_record;
mod text;

use ciborium::Value;
use pos_core::{
    EntityId, ErasureReferenceV1, EventId, Hash, ResidentEndCauseV1, ResidentErasureClassV1,
    ResidentHolderV1, ResidentRoleV1, TimelineId, WallTime,
};
use ulid::Ulid;

use super::key_file::{
    ResidentBackupV1, ResidentCopyNoteV1, ResidentDeletionV1, ResidentFirstHeldV1,
    ResidentHostPartV1, ResidentKeyEntryV1, ResidentKeyFileV1, ResidentLogEntryV1,
    ResidentReceiptNoteV1, ResidentSharedPartV1,
};
use super::keys::{
    ResidentCheckingKeyV1, ResidentKeyV1, ResidentRecoveryKeyV1, ResidentSigningSeedV1,
};
use super::ResidentErrorV1;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The vectors' time T, in microseconds.
const T: u64 = 1_800_000_000_000_000;
const FILE_KEY: [u8; 32] = [0xc1; 32];
const SIGNING_SEED: [u8; 32] = [0xd1; 32];
const COPY_DIGEST: &str = "8500ae8eea70fb0b196054c2b86cef2f828718decae5db2bac0dfa01bcf1de7d";
const REQUEST_DIGEST: &str = "0d1441251bad59080c1b3b33f1a6210a41ece4d651a1d967463b5de2423cc0b5";

/// The nonce of the published key file vector, kept as vector data.
fn file_nonce() -> Result<[u8; 12], serde_json::Error> {
    serde_json::from_slice(include_bytes!(
        "../../tests/vectors/resident-key-file-nonce.json"
    ))
}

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

fn array<const N: usize>(text: &str) -> [u8; N] {
    let bytes = hex(text);
    std::array::from_fn(|index| bytes[index])
}

fn ulid(byte: u8) -> Ulid {
    Ulid::from_bytes([byte; 16])
}

/// The bytes 0 to 31.
fn counting_bytes() -> [u8; 32] {
    std::array::from_fn(|index| u8::try_from(index).unwrap_or_default())
}

fn recovery_key() -> Result<ResidentRecoveryKeyV1, ResidentErrorV1> {
    let mut bytes = counting_bytes();
    bytes[0] &= 0xf8;
    bytes[31] = (bytes[31] & 0x7f) | 0x40;
    ResidentRecoveryKeyV1::from_bytes(bytes)
}

fn checking_key() -> ResidentCheckingKeyV1 {
    ResidentSigningSeedV1::from_bytes(SIGNING_SEED).checking_key()
}

fn resident_key(id: u8, material: u8) -> Result<ResidentKeyV1, ResidentErrorV1> {
    ResidentKeyV1::new([id; 16], [material; 32])
}

fn entry(
    id: u8,
    material: u8,
    role: ResidentRoleV1,
) -> Result<ResidentKeyEntryV1, ResidentErrorV1> {
    resident_key(id, material).map(|key| ResidentKeyEntryV1 { role, key })
}

fn vector_log() -> Vec<ResidentLogEntryV1> {
    vec![
        ResidentLogEntryV1 {
            number: 2,
            time: WallTime::from_micros(T),
            deletion: ResidentDeletionV1::PermissionEnded {
                room: EntityId::from_ulid(ulid(0x55)),
                person: EntityId::from_ulid(ulid(0x66)),
                key_id: Some([0x77; 16]),
                grant_timeline: TimelineId::from_ulid(ulid(0x88)),
                grant_event: EventId::from_ulid(ulid(0x99)),
                grant_digest: Hash::from_bytes([0xaa; 32]),
                cause: ResidentEndCauseV1::Revoked,
            },
        },
        ResidentLogEntryV1 {
            number: 3,
            time: WallTime::from_micros(T + 1),
            deletion: ResidentDeletionV1::RetentionEnded {
                room: EntityId::from_ulid(ulid(0x55)),
                key_ids: vec![[0x78; 16], [0x79; 16]],
            },
        },
        ResidentLogEntryV1 {
            number: 3,
            time: WallTime::from_micros(T + 2),
            deletion: ResidentDeletionV1::Erasure {
                person: EntityId::from_ulid(ulid(0x66)),
                key_ids: Vec::new(),
                erasure_id: ulid(0xbb),
                request_digest: ErasureReferenceV1::from_digest(array(REQUEST_DIGEST)),
                class: ResidentErasureClassV1::PrivateSubjectData,
            },
        },
    ]
}

/// The key file of the published vectors.
fn vector_file() -> Result<ResidentKeyFileV1, ResidentErrorV1> {
    let shared = ResidentSharedPartV1 {
        holder: ResidentHolderV1::Gateway,
        file_id: [0x44; 16],
        number: 5,
        keys: vec![
            entry(0x11, 0xa1, ResidentRoleV1::RoomSpeech)?,
            entry(0x22, 0xa2, ResidentRoleV1::PersonSpeech)?,
        ],
        log: vector_log(),
        dropped_through: 1,
        check_code: Some([1, 2, 3, 4, 5]),
    };
    let host = ResidentHostPartV1 {
        kept_out_keys: vec![entry(0x33, 0xa3, ResidentRoleV1::RoomSpeech)?],
        handed_out: vec![[0x11; 16], [0x33; 16]],
        confirmed_copy: Some(ResidentCopyNoteV1 {
            number: 5,
            digest: array(COPY_DIGEST),
        }),
        begun_copies: Vec::new(),
        held_keys: vec![[0x11; 16], [0x22; 16]],
        first_held: [2, 3]
            .map(|number| ResidentFirstHeldV1 {
                number,
                time: WallTime::from_micros(T + 3),
            })
            .to_vec(),
        check_code_entered: true,
        receipt: Some(ResidentReceiptNoteV1 {
            number: 5,
            time: WallTime::from_micros(T + 3),
        }),
        just_restored: false,
        backup: Some(ResidentBackupV1 {
            signing_seed: ResidentSigningSeedV1::from_bytes(SIGNING_SEED),
            recovery_public_key: recovery_key()?.public_key(),
        }),
    };
    Ok(ResidentKeyFileV1 { shared, host })
}

fn to_value(bytes: &[u8]) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(ciborium::from_reader(bytes)?)
}

fn to_bytes(value: &Value) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes)?;
    Ok(bytes)
}

/// The item under `path`, a list of array indexes.
fn at<'a>(value: &'a mut Value, path: &[usize]) -> Result<&'a mut Value, &'static str> {
    path.iter().try_fold(value, |value, index| {
        value
            .as_array_mut()
            .and_then(|items| items.get_mut(*index))
            .ok_or("no such item")
    })
}

fn items<'a>(value: &'a mut Value, path: &[usize]) -> Result<&'a mut Vec<Value>, &'static str> {
    at(value, path)?.as_array_mut().ok_or("not an array")
}

fn set(value: &mut Value, path: &[usize], item: Value) -> Result<(), &'static str> {
    *at(value, path)? = item;
    Ok(())
}

fn uint(number: u64) -> Value {
    Value::Integer(number.into())
}

fn bytes_of(byte: u8, length: usize) -> Value {
    Value::Bytes(vec![byte; length])
}

type Change = Box<dyn Fn(&mut Value) -> Result<(), &'static str>>;

fn put(path: &'static [usize], item: Value) -> Change {
    Box::new(move |value| set(value, path, item.clone()))
}

fn swap(path: &'static [usize], first: usize, second: usize) -> Change {
    Box::new(move |value| {
        items(value, path)?.swap(first, second);
        Ok(())
    })
}

fn repeat(path: &'static [usize], index: usize) -> Change {
    Box::new(move |value| {
        let list = items(value, path)?;
        let item = list.get(index).cloned().ok_or("no such item")?;
        list.insert(index, item);
        Ok(())
    })
}

fn push(path: &'static [usize], item: Value) -> Change {
    Box::new(move |value| {
        items(value, path)?.push(item.clone());
        Ok(())
    })
}

fn all(changes: Vec<Change>) -> Change {
    Box::new(move |value| changes.iter().try_for_each(|change| change(value)))
}

/// The error with which a reader refuses the file that breaks the named rule.
fn expected_error(rule: &str) -> ResidentErrorV1 {
    match rule {
        "magic"
        | "version"
        | "short check code"
        | "key members"
        | "short key"
        | "unknown kind"
        | "kind of another length"
        | "Event reference members"
        | "file magic"
        | "file version"
        | "file members"
        | "host members"
        | "confirmed members"
        | "first held members"
        | "entered is no boolean"
        | "backup members" => ResidentErrorV1::InvalidEncoding,
        "entry members" => ResidentErrorV1::BoundsExceeded,
        _ => ResidentErrorV1::InvalidField,
    }
}

/// One broken rule of the shared part, as a change to `RKS1`.
fn broken_shared_rules() -> Vec<(&'static str, Change)> {
    const PERMISSION: &[usize] = &[6, 0];
    let nil_digest = pos_core::local_erasure_request_v1(Ulid::nil())
        .map(ErasureReferenceV1::digest)
        .unwrap_or_default();
    let key =
        |id: u8, role: u64| Value::Array(vec![bytes_of(id, 16), uint(role), bytes_of(0xee, 32)]);
    vec![
        ("magic", put(&[0], Value::Bytes(b"RKS2".to_vec()))),
        ("version", put(&[1], uint(2))),
        ("holder", put(&[2], uint(2))),
        ("file id of zeros", put(&[3], bytes_of(0, 16))),
        (
            "dropped through the number",
            all(vec![
                put(&[6], Value::Array(Vec::new())),
                put(&[7], uint(5)),
            ]),
        ),
        ("short check code", put(&[8], bytes_of(1, 4))),
        ("keys out of order", swap(&[5], 0, 1)),
        ("a key twice", repeat(&[5], 0)),
        ("key id of zeros", put(&[5, 0, 0], bytes_of(0, 16))),
        ("unknown role", put(&[5, 0, 1], uint(5))),
        ("provenance key in the Gateway", put(&[5, 0, 1], uint(0))),
        ("key members", push(&[5, 0], uint(0))),
        ("short key", put(&[5, 0, 2], bytes_of(1, 31))),
        ("speech key for inference", put(&[2], uint(1))),
        ("extra key role", push(&[5], key(0x12, 0))),
        ("number under the dropped one", put(&[6, 0, 0], uint(1))),
        ("number above the file's", put(&[6, 2, 0], uint(6))),
        ("log out of number order", swap(&[6], 0, 1)),
        ("log out of byte order", swap(&[6], 1, 2)),
        ("an entry twice", repeat(&[6], 0)),
        ("unknown kind", put(&[6, 0, 2], uint(4))),
        ("kind of another length", put(&[6, 0, 2], uint(2))),
        ("entry members", push(PERMISSION, uint(0))),
        ("room of zeros", put(&[6, 0, 3], bytes_of(0, 16))),
        ("person of zeros", put(&[6, 0, 4], bytes_of(0, 16))),
        ("ended key id of zeros", put(&[6, 0, 5], bytes_of(0, 16))),
        ("Timeline of zeros", put(&[6, 0, 6, 0], bytes_of(0, 16))),
        ("Event of zeros", put(&[6, 0, 6, 1], bytes_of(0, 16))),
        ("Event reference members", push(&[6, 0, 6], uint(0))),
        ("unknown cause", put(&[6, 0, 8], uint(2))),
        (
            "retention without keys",
            put(&[6, 1, 4], Value::Array(Vec::new())),
        ),
        ("retention keys out of order", swap(&[6, 1, 4], 0, 1)),
        ("retention key twice", repeat(&[6, 1, 4], 0)),
        ("erasure person of zeros", put(&[6, 2, 3], bytes_of(0, 16))),
        (
            "erasure keys out of order",
            put(
                &[6, 2, 4],
                Value::Array(vec![bytes_of(2, 16), bytes_of(1, 16)]),
            ),
        ),
        (
            "erasure id of zeros",
            all(vec![
                put(&[6, 2, 5], bytes_of(0, 16)),
                // The digest of that id, so that no other rule refuses it.
                put(&[6, 2, 6], Value::Bytes(nil_digest.to_vec())),
            ]),
        ),
        ("digest of another id", put(&[6, 2, 5], bytes_of(0xbc, 16))),
        ("unknown class", put(&[6, 2, 7], uint(2))),
        (
            "one erasure at two times",
            all(vec![repeat(&[6], 2), put(&[6, 3, 1], uint(T + 9))]),
        ),
        (
            "one erasure of two classes",
            all(vec![repeat(&[6], 2), put(&[6, 3, 7], uint(1))]),
        ),
    ]
}
