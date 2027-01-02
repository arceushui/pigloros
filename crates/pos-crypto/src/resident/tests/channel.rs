//! The messages between the Gateway and the inference service, and the files
//! handed over for a command.

mod answers;
mod files;
mod requests;

use std::fmt::Debug;
use std::num::NonZeroU64;

use ciborium::Value;
use pos_core::{
    EntityId, ErasureReferenceV1, ResidentErasureClassV1, ResidentNotedFileV1, WallTime,
};
use ulid::Ulid;

use super::{
    array, bytes_of, hex, push, put, repeat, swap, to_bytes, to_value, uint, ulid, Change,
    TestResult, REQUEST_DIGEST, T,
};
use crate::resident::channel::{
    resident_channel_frame_length_v1, resident_channel_frame_v1, MAX_RESIDENT_CHANNEL_BYTES,
};
use crate::resident::key_file::ResidentDeletionV1;
use crate::resident::ResidentErrorV1;

const LAYOUT: ResidentErrorV1 = ResidentErrorV1::InvalidEncoding;
const FIELD: ResidentErrorV1 = ResidentErrorV1::InvalidField;
const BOUND: ResidentErrorV1 = ResidentErrorV1::BoundsExceeded;

/// A document, what is changed in it and the error that refuses it.
type Refusal = (&'static str, &'static str, Change, ResidentErrorV1);

const fn room(byte: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([byte; 16]))
}

const fn at(after: u64) -> WallTime {
    WallTime::from_micros(T + after)
}

const fn noted(number: u64) -> ResidentNotedFileV1 {
    ResidentNotedFileV1 {
        file_id: [0x44; 16],
        number: NonZeroU64::new(number),
    }
}

fn retention() -> ResidentDeletionV1 {
    ResidentDeletionV1::RetentionEnded {
        room: room(0x55),
        key_ids: vec![[0x78; 16], [0x79; 16]],
    }
}

/// A deletion that only the Gateway's log can hold.
fn erasure() -> ResidentDeletionV1 {
    ResidentDeletionV1::Erasure {
        person: room(0x66),
        key_ids: vec![[0x78; 16]],
        erasure_id: ulid(0xbb),
        request_digest: ErasureReferenceV1::from_digest(array(REQUEST_DIGEST)),
        class: ResidentErasureClassV1::PrivateSubjectData,
    }
}

/// The members of an ended permission, from its kind on.
fn permission_members() -> Vec<Value> {
    vec![
        uint(1),
        bytes_of(0x55, 16),
        bytes_of(0x66, 16),
        Value::Null,
        Value::Array(vec![bytes_of(0x88, 16), bytes_of(0x99, 16)]),
        bytes_of(0xaa, 32),
        uint(0),
    ]
}

/// An ended permission behind the given numbers.
fn permission(numbers: &[u64]) -> Value {
    let mut members: Vec<Value> = numbers.iter().copied().map(uint).collect();
    members.extend(permission_members());
    Value::Array(members)
}

/// Shows that `read` refuses each changed document, each cut one and one with
/// a byte more.
fn refuses<Document: Debug + PartialEq>(
    read: impl Fn(&[u8]) -> Result<Document, ResidentErrorV1>,
    documents: &[&str],
    changes: Vec<Refusal>,
) -> TestResult {
    for (rule, document, change, error) in changes {
        let mut value = to_value(&hex(document))?;
        change(&mut value)?;
        assert_eq!(read(&to_bytes(&value)?), Err(error), "{rule}");
    }
    for document in documents {
        let bytes = hex(document);
        assert!(read(&bytes).is_ok(), "{document}");
        for length in 1..bytes.len() {
            let cut = read(&bytes[..length]);
            assert_eq!(cut, Err(LAYOUT), "{document} cut to {length}");
        }
        let longer = [bytes.as_slice(), &[0]].concat();
        assert_eq!(read(&longer), Err(LAYOUT), "{document}");
    }
    assert_eq!(read(&[]), Err(BOUND));
    Ok(())
}

#[test]
fn a_frame_is_a_length_and_the_document() {
    let framed = resident_channel_frame_v1(&[7, 8, 9]);
    assert_eq!(framed, Ok(vec![0, 0, 0, 3, 7, 8, 9]));
    assert_eq!(resident_channel_frame_v1(&[]), Err(BOUND));
    let long = vec![0; MAX_RESIDENT_CHANNEL_BYTES + 1];
    assert_eq!(resident_channel_frame_v1(&long), Err(BOUND));
}

#[test]
fn a_length_is_judged_before_the_document_is_read() {
    assert_eq!(MAX_RESIDENT_CHANNEL_BYTES, 65 * 1024 * 1024);
    for (prefix, length) in [
        ([0, 0, 0, 0], Err(BOUND)),
        ([0, 0, 0, 1], Ok(1)),
        ([0, 0, 1, 2], Ok(258)),
        ([4, 0x10, 0, 0], Ok(MAX_RESIDENT_CHANNEL_BYTES)),
        ([4, 0x10, 0, 1], Err(BOUND)),
        ([0xff; 4], Err(BOUND)),
    ] {
        assert_eq!(resident_channel_frame_length_v1(prefix), length);
    }
}
