//! What a person does, encrypted under their key: Event payloads, row records,
//! fixed columns, the rows of a Tick and the digest of a room request. Each use
//! of the person key has its own number.

mod column;
mod row;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
mod tick;

pub use column::{
    open_person_column, person_room_request_mac, seal_person_column, PersonColumnSealerV1,
    PersonColumnV1, PERSON_COLUMN_BYTES, SEALED_PERSON_COLUMN_BYTES,
};
pub use row::{
    PersonRowPlaceV1, PersonRowRecordV1, SealedRowKeyColumnV1, SealedRowKeyV1,
    MAX_PERSON_ROW_PLAINTEXT_BYTES,
};
pub use tick::{PersonTickOpenerV1, PersonTickSealerV1, PersonTickTableV1, PersonTickV1};

use pos_core::{EntityId, EventId, PersonRecordSaltV1, Seq, TimelineId};
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::person_record::{draw_salt, open_record, seal_record, PersonKeyV1, PersonRecordErrorV1};
use crate::strict_cbor::Reader;
use crate::subject_cbor;
use crate::subject_ciphertext::{nonzero, nonzero_id, MAX_SUBJECT_CIPHERTEXT_BYTES};
use crate::subject_key::{owner_string, parse_subject_owner_id, SUBJECT_OWNER_BYTES};

/// The largest opened payload of an Event.
pub const MAX_PERSON_EVENT_PAYLOAD_BYTES: usize = MAX_SUBJECT_CIPHERTEXT_BYTES;
/// The longest Event type name of a sealed payload.
pub const MAX_PERSON_EVENT_TYPE_BYTES: usize = 65_536;
/// The largest sealed form of an Event payload.
pub const MAX_PERSON_EVENT_BYTES: usize =
    MAX_HEADER_BYTES + MAX_PERSON_EVENT_TYPE_BYTES + MAX_CIPHERTEXT_BYTES;

/// Every byte of the header but the type name, with each field at its widest.
const MAX_HEADER_BYTES: usize = 168;
const PADDING_BLOCK_BYTES: usize = 128;
const LENGTH_BYTES: usize = 4;
const TAG_BYTES: usize = 16;
const MAX_CIPHERTEXT_BYTES: usize = (LENGTH_BYTES + MAX_PERSON_EVENT_PAYLOAD_BYTES)
    .next_multiple_of(PADDING_BLOCK_BYTES)
    + TAG_BYTES;

const VERSION: u64 = 1;
const EVENT_MAGIC: [u8; 4] = *b"PEV1";
const EVENT_USE: u8 = 3;
const EVENT_DOCUMENT: u8 = 13;

/// The stored coordinates of one Event, which its sealed payload is bound to.
#[derive(Clone, Copy, Debug)]
pub struct PersonEventContextV1<'a> {
    pub timeline: TimelineId,
    pub seq: Seq,
    pub event_id: EventId,
    pub entity: EntityId,
    pub event_type: &'a str,
    pub schema_version: u32,
}

impl PersonEventContextV1<'_> {
    fn check(&self) -> Result<(), PersonRecordErrorV1> {
        nonzero_id::<PersonRecordErrorV1>(self.timeline.inner().to_bytes(), 5)?;
        nonzero::<PersonRecordErrorV1>(self.seq.as_u64(), 6)?;
        nonzero_id::<PersonRecordErrorV1>(self.event_id.inner().to_bytes(), 7)?;
        nonzero_id::<PersonRecordErrorV1>(self.entity.inner().to_bytes(), 8)?;
        if self.event_type.len() > MAX_PERSON_EVENT_TYPE_BYTES {
            return Err(PersonRecordErrorV1::BoundsExceeded { ordinal: 9 });
        }
        nonzero::<PersonRecordErrorV1>(u64::from(self.schema_version), 10).map(|_| ())
    }
}

/// `PEV1`: the sealed payload of one Event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersonEventV1 {
    person: [u8; 16],
    epoch: u64,
    timeline: [u8; 16],
    seq: u64,
    event_id: [u8; 16],
    entity: [u8; 16],
    event_type: String,
    schema_version: u32,
    salt: PersonRecordSaltV1,
    ciphertext_start: usize,
    bytes: Vec<u8>,
}

impl PersonEventV1 {
    /// Pads and encrypts one payload under a salt drawn from the operating
    /// system.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::InvalidField`] for a nil person (3),
    /// epoch zero (5), a nil Timeline (5), `seq` zero (6), a nil Event (7) or
    /// entity (8) or schema version zero (10),
    /// [`PersonRecordErrorV1::BoundsExceeded`] for a type name above
    /// [`MAX_PERSON_EVENT_TYPE_BYTES`] (9) or a payload above
    /// [`MAX_PERSON_EVENT_PAYLOAD_BYTES`] (12), and an entropy or encryption
    /// error.
    pub fn seal(
        key: PersonKeyV1<'_>,
        context: &PersonEventContextV1<'_>,
        payload: &[u8],
    ) -> Result<Self, PersonRecordErrorV1> {
        Self::seal_with_entropy(key, context, payload, getrandom::fill)
    }

    /// As [`Self::seal`], but with a salt computed from the Event's
    /// coordinates, so that two equal test runs store equal bytes. Sealing two
    /// payloads for the same coordinates repeats a key and nonce.
    ///
    /// # Errors
    /// As [`Self::seal`], without the entropy error.
    #[cfg(any(test, feature = "test-support"))]
    pub fn seal_with_row_salt(
        key: PersonKeyV1<'_>,
        context: &PersonEventContextV1<'_>,
        payload: &[u8],
    ) -> Result<Self, PersonRecordErrorV1> {
        let person = key.person.inner().to_bytes();
        let salt = row_salt(&event_fields(&person, key.epoch, context, &identity_salt()));
        Self::seal_with_salt(key, context, &salt, payload)
    }

    fn seal_with_entropy(
        key: PersonKeyV1<'_>,
        context: &PersonEventContextV1<'_>,
        payload: &[u8],
        fill: fn(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Self, PersonRecordErrorV1> {
        draw_salt(fill).and_then(|salt| Self::seal_with_salt(key, context, &salt, payload))
    }

    fn seal_with_salt(
        key: PersonKeyV1<'_>,
        context: &PersonEventContextV1<'_>,
        salt: &PersonRecordSaltV1,
        payload: &[u8],
    ) -> Result<Self, PersonRecordErrorV1> {
        key.check()?;
        context.check()?;
        if payload.len() > MAX_PERSON_EVENT_PAYLOAD_BYTES {
            return Err(PersonRecordErrorV1::BoundsExceeded { ordinal: 12 });
        }
        let person = key.person.inner().to_bytes();
        let associated_data = event_fields(&person, key.epoch, context, salt);
        let bound = (EVENT_DOCUMENT, MAX_PERSON_EVENT_BYTES);
        seal_record(
            key,
            EVENT_USE,
            salt,
            associated_data,
            &padded(payload),
            bound,
        )
        .map(|(bytes, ciphertext_and_tag)| Self {
            person,
            epoch: key.epoch,
            timeline: context.timeline.inner().to_bytes(),
            seq: context.seq.as_u64(),
            event_id: context.event_id.inner().to_bytes(),
            entity: context.entity.inner().to_bytes(),
            event_type: context.event_type.to_owned(),
            schema_version: context.schema_version,
            salt: *salt,
            ciphertext_start: bytes.len() - ciphertext_and_tag.len(),
            bytes,
        })
    }

    /// Opens the payload of the Event at `context`, sealed under `key`.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::ContextMismatch`] at the first field that
    /// differs from its expected value, before anything is decrypted,
    /// [`PersonRecordErrorV1::AuthenticationFailed`] when the tag does not
    /// verify, and [`PersonRecordErrorV1::InvalidField`] (12) for a padding
    /// that no sealing writes; no plaintext is released on any error.
    pub fn open(
        &self,
        key: PersonKeyV1<'_>,
        context: &PersonEventContextV1<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, PersonRecordErrorV1> {
        let mismatch = [
            (2, self.person == key.person.inner().to_bytes()),
            (3, self.epoch == key.epoch),
            (5, self.timeline == context.timeline.inner().to_bytes()),
            (6, self.seq == context.seq.as_u64()),
            (7, self.event_id == context.event_id.inner().to_bytes()),
            (8, self.entity == context.entity.inner().to_bytes()),
            (9, self.event_type == context.event_type),
            (10, self.schema_version == context.schema_version),
        ]
        .into_iter()
        .find_map(|(ordinal, same)| (!same).then_some(ordinal));
        if let Some(ordinal) = mismatch {
            return Err(PersonRecordErrorV1::ContextMismatch { ordinal });
        }
        let associated_data = event_fields(&self.person, self.epoch, context, &self.salt);
        let sealed = &self.bytes[self.ciphertext_start..];
        open_record(key, EVENT_USE, &self.salt, &associated_data, sealed).and_then(unpadded)
    }

    /// Reads the sealed form without a key.
    ///
    /// # Errors
    /// Returns the [`PersonRecordErrorV1`] of the first oversized, malformed,
    /// noncanonical, unsupported, or invalid field.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PersonRecordErrorV1> {
        if bytes.len() > MAX_PERSON_EVENT_BYTES {
            return Err(PersonRecordErrorV1::BoundsExceeded {
                ordinal: EVENT_DOCUMENT,
            });
        }
        let mut reader = Reader::<PersonRecordErrorV1>::new(bytes);
        reader.at(EVENT_DOCUMENT);
        reader.fixed_array(13)?;
        let (person, epoch) = read_event_owner(&mut reader)?;
        let timeline = read_id(&mut reader, 5)?;
        reader.at(6);
        let seq = nonzero::<PersonRecordErrorV1>(reader.unsigned()?, 6)?;
        let event_id = read_id(&mut reader, 7)?;
        let entity = read_id(&mut reader, 8)?;
        reader.at(9);
        let event_type = reader.text(MAX_PERSON_EVENT_TYPE_BYTES)?.to_owned();
        let schema_version = read_schema_version(&mut reader)?;
        reader.at(11);
        let salt = PersonRecordSaltV1::from_stored_bytes(reader.bytes()?);
        reader.at(12);
        let sealed = reader.byte_string(MAX_CIPHERTEXT_BYTES)?.len();
        if sealed < TAG_BYTES {
            return Err(PersonRecordErrorV1::InvalidField { ordinal: 12 });
        }
        reader.at(EVENT_DOCUMENT);
        reader.finish()?;
        Ok(Self {
            person,
            epoch,
            timeline,
            seq,
            event_id,
            entity,
            event_type,
            schema_version,
            salt,
            ciphertext_start: bytes.len() - sealed,
            bytes: bytes.to_vec(),
        })
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The person whose key opens the payload.
    #[must_use]
    pub const fn person_id(&self) -> EntityId {
        EntityId::from_ulid(Ulid::from_bytes(self.person))
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// The array head and the twelve elements that a sealed payload authenticates.
fn event_fields(
    person: &[u8; 16],
    epoch: u64,
    context: &PersonEventContextV1<'_>,
    salt: &PersonRecordSaltV1,
) -> Vec<u8> {
    let mut output = vec![0x8c];
    subject_cbor::byte_string(&mut output, &EVENT_MAGIC);
    subject_cbor::unsigned(&mut output, VERSION);
    subject_cbor::text(&mut output, &owner_string(person));
    subject_cbor::unsigned(&mut output, epoch);
    subject_cbor::unsigned(&mut output, u64::from(EVENT_USE));
    subject_cbor::byte_string(&mut output, &context.timeline.inner().to_bytes());
    subject_cbor::unsigned(&mut output, context.seq.as_u64());
    subject_cbor::byte_string(&mut output, &context.event_id.inner().to_bytes());
    subject_cbor::byte_string(&mut output, &context.entity.inner().to_bytes());
    subject_cbor::text(&mut output, context.event_type);
    subject_cbor::unsigned(&mut output, u64::from(context.schema_version));
    subject_cbor::byte_string(&mut output, salt.as_slice());
    output
}

/// Elements 0 and 1 of a record: its magic and version.
fn read_magic(
    reader: &mut Reader<'_, PersonRecordErrorV1>,
    magic: [u8; 4],
) -> Result<(), PersonRecordErrorV1> {
    reader.at(0);
    if reader.bytes::<4>()? != magic {
        return Err(PersonRecordErrorV1::InvalidField { ordinal: 0 });
    }
    reader.at(1);
    if reader.unsigned()? != VERSION {
        return Err(PersonRecordErrorV1::UnsupportedVersion);
    }
    Ok(())
}

/// Elements 0 through 4 of a sealed payload: whose key, and for what use.
fn read_event_owner(
    reader: &mut Reader<'_, PersonRecordErrorV1>,
) -> Result<([u8; 16], u64), PersonRecordErrorV1> {
    read_magic(reader, EVENT_MAGIC)?;
    reader.at(2);
    let person = parse_subject_owner_id(reader.text(SUBJECT_OWNER_BYTES)?)
        .map_err(|_| PersonRecordErrorV1::InvalidField { ordinal: 2 })?;
    reader.at(3);
    let epoch = nonzero::<PersonRecordErrorV1>(reader.unsigned()?, 3)?;
    reader.at(4);
    if reader.unsigned()? != u64::from(EVENT_USE) {
        return Err(PersonRecordErrorV1::InvalidField { ordinal: 4 });
    }
    Ok((person.inner().to_bytes(), epoch))
}

fn read_id(
    reader: &mut Reader<'_, PersonRecordErrorV1>,
    ordinal: u8,
) -> Result<[u8; 16], PersonRecordErrorV1> {
    reader.at(ordinal);
    nonzero_id::<PersonRecordErrorV1>(reader.bytes()?, ordinal)
}

fn read_schema_version(
    reader: &mut Reader<'_, PersonRecordErrorV1>,
) -> Result<u32, PersonRecordErrorV1> {
    reader.at(10);
    let version = nonzero::<PersonRecordErrorV1>(reader.unsigned()?, 10)?;
    u32::try_from(version).map_err(|_| PersonRecordErrorV1::InvalidField { ordinal: 10 })
}

/// The payload's length, the payload and zeros up to the next whole block, so
/// that the stored length does not show which value was sealed.
fn padded(payload: &[u8]) -> Zeroizing<Vec<u8>> {
    let length = (LENGTH_BYTES + payload.len()).next_multiple_of(PADDING_BLOCK_BYTES);
    let mut padded = Zeroizing::new(Vec::with_capacity(length));
    // The caller has bounded the payload far below 4 GiB.
    let payload_length = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    padded.extend_from_slice(&payload_length.to_be_bytes());
    padded.extend_from_slice(payload);
    padded.resize(length, 0);
    padded
}

/// The payload inside `padded`, which must be exactly what [`padded`] writes.
fn unpadded(mut padded: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, PersonRecordErrorV1> {
    let end = padded
        .first_chunk()
        .and_then(|head| usize::try_from(u32::from_be_bytes(*head)).ok())
        .and_then(|length| length.checked_add(LENGTH_BYTES))
        .filter(|end| {
            padded.len() == end.next_multiple_of(PADDING_BLOCK_BYTES)
                && padded[*end..].iter().all(|byte| *byte == 0)
        });
    end.map(|end| {
        padded.truncate(end);
        padded.drain(..LENGTH_BYTES);
        padded
    })
    .ok_or(PersonRecordErrorV1::InvalidField { ordinal: 12 })
}

/// What stands in the salt's place in the identity of a test record's row.
#[cfg(any(test, feature = "test-support"))]
const fn identity_salt() -> PersonRecordSaltV1 {
    PersonRecordSaltV1::from_stored_bytes([0; 32])
}

/// The salt of a test record, from the fields that name its row.
#[cfg(any(test, feature = "test-support"))]
fn row_salt(identity: &[u8]) -> PersonRecordSaltV1 {
    PersonRecordSaltV1::from_stored_bytes(blake3::derive_key(
        "PiglorOS.PersonTestRowSalt.v1",
        identity,
    ))
}
