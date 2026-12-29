//! `PVL1`: all random-salt values of one row, sealed as one record.

use pos_core::{PersonRecordSaltV1, TimelineId};
use zeroize::Zeroizing;

#[cfg(any(test, feature = "test-support"))]
use super::{identity_salt, row_salt};
use super::{read_magic, TAG_BYTES, VERSION};
use crate::person_record::{content_key, draw_salt, open_record, PersonKeyV1, PersonRecordErrorV1};
use crate::strict_cbor::Reader;
use crate::subject_cbor::{self, aes_gcm_seal};
use crate::subject_ciphertext::nonzero_id;

/// The most bytes of the values of one row.
pub const MAX_PERSON_ROW_PLAINTEXT_BYTES: usize = 268_435_456;

const MAX_ROW_SEALED_BYTES: usize = MAX_PERSON_ROW_PLAINTEXT_BYTES + TAG_BYTES;

const ROW_MAGIC: [u8; 4] = *b"PVL1";
const ROW_USE: u8 = 4;
const ROW_DOCUMENT: u8 = 4;

/// One column of a row's primary key, as the store holds it.
#[derive(Clone, Copy, Debug)]
pub enum SealedRowKeyColumnV1<'a> {
    Integer(i64),
    Text(&'a str),
    Blob(&'a [u8]),
}

/// The primary key of a row as one deterministic CBOR array, which keeps a
/// sealed value from being moved to another row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedRowKeyV1(Vec<u8>);

impl SealedRowKeyV1 {
    /// Takes the primary-key columns in the order of the schema.
    #[must_use]
    pub fn new(columns: &[SealedRowKeyColumnV1<'_>]) -> Self {
        let mut output = Vec::new();
        subject_cbor::head(&mut output, 4, columns.len() as u64);
        for column in columns {
            match *column {
                SealedRowKeyColumnV1::Integer(value) => integer(&mut output, value),
                SealedRowKeyColumnV1::Text(value) => subject_cbor::text(&mut output, value),
                SealedRowKeyColumnV1::Blob(value) => subject_cbor::byte_string(&mut output, value),
            }
        }
        Self(output)
    }

    pub(super) fn as_cbor(&self) -> &[u8] {
        &self.0
    }
}

fn integer(output: &mut Vec<u8>, value: i64) {
    // CBOR writes a negative number n as the unsigned number -1 - n.
    match u64::try_from(value) {
        Ok(value) => subject_cbor::unsigned(output, value),
        Err(_) => subject_cbor::head(output, 1, value.unsigned_abs() - 1),
    }
}

/// The row that a record belongs to.
#[derive(Clone, Copy, Debug)]
pub struct PersonRowPlaceV1<'a> {
    pub timeline: TimelineId,
    pub table: &'a str,
    pub row_key: &'a SealedRowKeyV1,
}

/// `PVL1`: the encrypted columns of one row, under a salt of one write.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersonRowRecordV1 {
    pub(super) salt: PersonRecordSaltV1,
    ciphertext_start: usize,
    bytes: Vec<u8>,
}

impl PersonRowRecordV1 {
    /// Encrypts the values of one write of a row under a salt drawn from the
    /// operating system.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::InvalidField`] for a nil person (3),
    /// epoch zero (5) or a nil Timeline (5),
    /// [`PersonRecordErrorV1::BoundsExceeded`] (3) above
    /// [`MAX_PERSON_ROW_PLAINTEXT_BYTES`], and an entropy or encryption error.
    pub fn seal(
        key: PersonKeyV1<'_>,
        place: &PersonRowPlaceV1<'_>,
        values: &[u8],
    ) -> Result<Self, PersonRecordErrorV1> {
        Self::seal_with_entropy(key, place, values, getrandom::fill)
    }

    /// As [`Self::seal`], but with a salt computed from the row's place, so
    /// that two equal test runs store equal bytes. Sealing two values for the
    /// same place repeats a key and nonce.
    ///
    /// # Errors
    /// As [`Self::seal`], without the entropy error.
    #[cfg(any(test, feature = "test-support"))]
    pub fn seal_with_row_salt(
        key: PersonKeyV1<'_>,
        place: &PersonRowPlaceV1<'_>,
        values: &[u8],
    ) -> Result<Self, PersonRecordErrorV1> {
        let person = key.person.inner().to_bytes();
        let salt = row_salt(&row_fields(&person, key.epoch, place, &identity_salt()));
        Self::seal_with_salt(key, place, &salt, values)
    }

    pub(super) fn seal_with_entropy(
        key: PersonKeyV1<'_>,
        place: &PersonRowPlaceV1<'_>,
        values: &[u8],
        fill: fn(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Self, PersonRecordErrorV1> {
        draw_salt(fill).and_then(|salt| Self::seal_with_salt(key, place, &salt, values))
    }

    fn seal_with_salt(
        key: PersonKeyV1<'_>,
        place: &PersonRowPlaceV1<'_>,
        salt: &PersonRecordSaltV1,
        values: &[u8],
    ) -> Result<Self, PersonRecordErrorV1> {
        key.check()?;
        nonzero_id::<PersonRecordErrorV1>(place.timeline.inner().to_bytes(), 5)?;
        check_row_length(values.len())?;
        let person = key.person.inner().to_bytes();
        let associated_data = row_fields(&person, key.epoch, place, salt);
        let mut sealed = Zeroizing::new(Vec::with_capacity(values.len() + TAG_BYTES));
        sealed.extend_from_slice(values);
        content_key(key, ROW_USE, salt)
            .and_then(|(record_key, nonce)| {
                aes_gcm_seal(&record_key, &nonce, &associated_data, &mut sealed)
                    .ok_or(PersonRecordErrorV1::EncryptionFailed)
            })
            .map(|tag| {
                sealed.extend_from_slice(&tag);
                let mut bytes = vec![0x84];
                subject_cbor::byte_string(&mut bytes, &ROW_MAGIC);
                subject_cbor::unsigned(&mut bytes, VERSION);
                subject_cbor::byte_string(&mut bytes, salt.as_slice());
                subject_cbor::byte_string(&mut bytes, &sealed);
                Self {
                    salt: *salt,
                    ciphertext_start: bytes.len() - sealed.len(),
                    bytes,
                }
            })
    }

    /// Opens the record of the row at `place`, sealed under `key`.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::AuthenticationFailed`] for another key,
    /// person, epoch or place, and for a changed byte; no plaintext is released
    /// on any error.
    pub fn open(
        &self,
        key: PersonKeyV1<'_>,
        place: &PersonRowPlaceV1<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, PersonRecordErrorV1> {
        let person = key.person.inner().to_bytes();
        let associated_data = row_fields(&person, key.epoch, place, &self.salt);
        let sealed = &self.bytes[self.ciphertext_start..];
        open_record(key, ROW_USE, &self.salt, &associated_data, sealed)
    }

    /// Reads the sealed form without a key.
    ///
    /// # Errors
    /// Returns the [`PersonRecordErrorV1`] of the first oversized, malformed,
    /// noncanonical, unsupported, or invalid field.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PersonRecordErrorV1> {
        let mut reader = Reader::<PersonRecordErrorV1>::new(bytes);
        reader.at(ROW_DOCUMENT);
        reader.fixed_array(4)?;
        read_magic(&mut reader, ROW_MAGIC)?;
        reader.at(2);
        let salt = PersonRecordSaltV1::from_stored_bytes(reader.bytes()?);
        reader.at(3);
        let sealed = reader.byte_string(MAX_ROW_SEALED_BYTES)?.len();
        if sealed < TAG_BYTES {
            return Err(PersonRecordErrorV1::InvalidField { ordinal: 3 });
        }
        reader.at(ROW_DOCUMENT);
        reader.finish()?;
        Ok(Self {
            salt,
            ciphertext_start: bytes.len() - sealed,
            bytes: bytes.to_vec(),
        })
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub(super) const fn check_row_length(length: usize) -> Result<(), PersonRecordErrorV1> {
    if length > MAX_PERSON_ROW_PLAINTEXT_BYTES {
        return Err(PersonRecordErrorV1::BoundsExceeded { ordinal: 3 });
    }
    Ok(())
}

/// The array of the nine fields that a row record authenticates.
fn row_fields(
    person: &[u8; 16],
    epoch: u64,
    place: &PersonRowPlaceV1<'_>,
    salt: &PersonRecordSaltV1,
) -> Vec<u8> {
    let mut output = vec![0x89];
    subject_cbor::byte_string(&mut output, &ROW_MAGIC);
    subject_cbor::unsigned(&mut output, VERSION);
    subject_cbor::byte_string(&mut output, person);
    subject_cbor::unsigned(&mut output, epoch);
    subject_cbor::unsigned(&mut output, u64::from(ROW_USE));
    subject_cbor::byte_string(&mut output, &place.timeline.inner().to_bytes());
    subject_cbor::text(&mut output, place.table);
    output.extend_from_slice(place.row_key.as_cbor());
    subject_cbor::byte_string(&mut output, salt.as_slice());
    output
}
