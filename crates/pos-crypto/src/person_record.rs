//! A person's data encrypted under a key that the host holds. Every record
//! draws its own salt, and so has its own AES-256-GCM key and nonce, used once.

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

use std::num::NonZeroU64;

use pos_core::{
    EntityId, GatewayRevisionKeyV1, GatewayRevisionKindV1, PersonRecordSaltV1, PersonRowKeyV1,
    EXPORT_SEAL_PERSON_ROW_KIND_V1, MAX_EXPORT_SEAL_ROW_BYTES,
};
use thiserror::Error;
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::resident::keys::ResidentKeyV1;
use crate::resident::length_prefixed;
use crate::resident::record::{derived_content_key, ContentKey};
use crate::strict_cbor::{Reader, StrictCborError};
use crate::subject_cbor::{self, aes_gcm_open, aes_gcm_seal};
use crate::subject_ciphertext::{
    nonzero, nonzero_id, read_owner, write_owner, FieldError, MAX_SUBJECT_CIPHERTEXT_BYTES,
};
use crate::subject_key::owner_string;

/// The most bytes of a revision's row. An export seal's row has its own bound.
pub const MAX_PERSON_ROW_BYTES: usize = MAX_SUBJECT_CIPHERTEXT_BYTES;

const KEY_DOMAIN: &[u8] = b"PiglorOS.PersonRecord.v1";
const ROW_MAGIC: [u8; 4] = *b"PRV1";
const ROW_VERSION: u64 = 1;
const ROW_USE: u8 = 2;
const ROW_DOCUMENT: u8 = 11;
const TAG_BYTES: usize = 16;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum PersonRecordErrorV1 {
    #[error("invalid person record encoding at field {ordinal}")]
    InvalidEncoding { ordinal: u8 },
    #[error("person record field {ordinal} exceeds a bound")]
    BoundsExceeded { ordinal: u8 },
    #[error("invalid person record field {ordinal}")]
    InvalidField { ordinal: u8 },
    #[error("unsupported person record version")]
    UnsupportedVersion,
    #[error("person record field {ordinal} differs from its expected context")]
    ContextMismatch { ordinal: u8 },
    #[error("person record failed authentication")]
    AuthenticationFailed,
    #[error("person record entropy is unavailable")]
    EntropyUnavailable,
    #[error("person record key derivation or encryption failed")]
    EncryptionFailed,
}

impl StrictCborError for PersonRecordErrorV1 {
    fn invalid_encoding(ordinal: u8) -> Self {
        Self::InvalidEncoding { ordinal }
    }

    fn bounds_exceeded(ordinal: u8) -> Self {
        Self::BoundsExceeded { ordinal }
    }
}

impl FieldError for PersonRecordErrorV1 {
    fn invalid_field(ordinal: u8) -> Self {
        Self::InvalidField { ordinal }
    }

    fn unsupported_version() -> Self {
        Self::UnsupportedVersion
    }

    fn context_mismatch(ordinal: u8) -> Self {
        Self::ContextMismatch { ordinal }
    }
}

/// A person's data key, with the person and epoch that it belongs to.
#[derive(Clone, Copy, Debug)]
pub struct PersonKeyV1<'a> {
    pub key: &'a ResidentKeyV1,
    pub person: EntityId,
    pub epoch: u64,
}

impl PersonKeyV1<'_> {
    /// Refuses, before anything is encrypted, a person or epoch that no reader
    /// accepts.
    pub(crate) fn check(self) -> Result<(), PersonRecordErrorV1> {
        nonzero_id::<PersonRecordErrorV1>(self.person.inner().to_bytes(), 3)?;
        nonzero::<PersonRecordErrorV1>(self.epoch, 5).map(|_| ())
    }
}

/// `PRV1`: the content of one stored Preference or `OptionSpec` revision, or
/// of one export seal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersonRowV1 {
    person: [u8; 16],
    epoch: u64,
    revision: PersonRowKeyV1,
    salt: PersonRecordSaltV1,
    ciphertext_and_tag: Vec<u8>,
    bytes: Vec<u8>,
}

/// The most bytes of the row of `revision`.
const fn row_bound(revision: PersonRowKeyV1) -> usize {
    match revision {
        PersonRowKeyV1::Revision(_) => MAX_PERSON_ROW_BYTES,
        PersonRowKeyV1::ExportSeal(_) => MAX_EXPORT_SEAL_ROW_BYTES,
    }
}

impl PersonRowV1 {
    /// Encrypts one revision or export seal under a salt drawn from the
    /// operating system.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::InvalidField`] for a nil person (3),
    /// epoch zero (5) or a resource or seal id of zeros (7),
    /// [`PersonRecordErrorV1::BoundsExceeded`] at 11 for a row above 256 KiB,
    /// or above 4 MiB for an export seal, and an entropy or encryption error.
    pub fn encrypt(
        key: PersonKeyV1<'_>,
        revision: impl Into<PersonRowKeyV1>,
        plaintext: &[u8],
    ) -> Result<Self, PersonRecordErrorV1> {
        Self::encrypt_with_entropy(key, revision, plaintext, getrandom::fill)
    }

    pub(crate) fn encrypt_with_entropy(
        key: PersonKeyV1<'_>,
        revision: impl Into<PersonRowKeyV1>,
        plaintext: &[u8],
        fill: fn(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Self, PersonRecordErrorV1> {
        draw_salt(fill).and_then(|salt| Self::encrypt_with_salt(key, revision, &salt, plaintext))
    }

    /// The same salt with another plaintext would repeat a key and nonce, so no
    /// other crate may choose one.
    pub(crate) fn encrypt_with_salt(
        key: PersonKeyV1<'_>,
        revision: impl Into<PersonRowKeyV1>,
        salt: &PersonRecordSaltV1,
        plaintext: &[u8],
    ) -> Result<Self, PersonRecordErrorV1> {
        let revision = revision.into();
        key.check()?;
        nonzero_id::<PersonRecordErrorV1>(revision.resource_id(), 7)?;
        let person = key.person.inner().to_bytes();
        let associated_data = row_fields(&person, key.epoch, revision, salt);
        let bound = (ROW_DOCUMENT, row_bound(revision));
        seal_record(key, ROW_USE, salt, associated_data, plaintext, bound).map(
            |(bytes, ciphertext_and_tag)| Self {
                person,
                epoch: key.epoch,
                revision,
                salt: *salt,
                ciphertext_and_tag,
                bytes,
            },
        )
    }

    /// Opens a row that must be of the key's person and epoch and of `revision`.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::ContextMismatch`] at the first field that
    /// differs from its expected value, before anything is decrypted, and
    /// [`PersonRecordErrorV1::AuthenticationFailed`] when the tag does not
    /// verify; no plaintext is released on any error.
    pub fn decrypt(
        &self,
        key: PersonKeyV1<'_>,
        revision: impl Into<PersonRowKeyV1>,
    ) -> Result<Zeroizing<Vec<u8>>, PersonRecordErrorV1> {
        let revision = revision.into();
        let mismatch = [
            (3, self.person == key.person.inner().to_bytes()),
            (5, self.epoch == key.epoch),
            (6, self.revision.kind_code() == revision.kind_code()),
            (7, self.revision.resource_id() == revision.resource_id()),
            (8, self.revision.revision() == revision.revision()),
        ]
        .into_iter()
        .find_map(|(ordinal, same)| (!same).then_some(ordinal));
        if let Some(ordinal) = mismatch {
            return Err(PersonRecordErrorV1::ContextMismatch { ordinal });
        }
        open_record(
            key,
            ROW_USE,
            &self.salt,
            &row_fields(&self.person, self.epoch, self.revision, &self.salt),
            &self.ciphertext_and_tag,
        )
    }

    /// # Errors
    /// Returns the [`PersonRecordErrorV1`] of the first oversized, malformed,
    /// noncanonical, unsupported, or invalid field.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PersonRecordErrorV1> {
        let mut reader = Reader::<PersonRecordErrorV1>::new(bytes);
        let head = read_head(&mut reader);
        // Only a head that names an export seal raises the bound, and nothing
        // is copied before the bound is checked.
        let bound = head
            .as_ref()
            .map_or(MAX_PERSON_ROW_BYTES, |(_, _, revision)| {
                row_bound(*revision)
            });
        if bytes.len() > bound {
            return Err(PersonRecordErrorV1::BoundsExceeded {
                ordinal: ROW_DOCUMENT,
            });
        }
        let (person, epoch, revision) = head?;
        let (salt, ciphertext_and_tag) = read_sealed(&mut reader, 9, bound)?;
        Ok(Self {
            person,
            epoch,
            revision,
            salt,
            ciphertext_and_tag,
            bytes: bytes.to_vec(),
        })
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub const fn person_id(&self) -> EntityId {
        EntityId::from_ulid(Ulid::from_bytes(self.person))
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The revision or export seal that the row names, which only decryption
    /// authenticates.
    #[must_use]
    pub const fn revision(&self) -> PersonRowKeyV1 {
        self.revision
    }
}

/// The array head and the ten elements that a row authenticates.
fn row_fields(
    person: &[u8; 16],
    epoch: u64,
    revision: PersonRowKeyV1,
    salt: &PersonRecordSaltV1,
) -> Vec<u8> {
    let mut output = vec![0x8a];
    write_owner(&mut output, ROW_MAGIC, ROW_VERSION, person, epoch);
    subject_cbor::unsigned(&mut output, u64::from(revision.kind_code()));
    subject_cbor::byte_string(&mut output, &revision.resource_id());
    subject_cbor::unsigned(&mut output, revision.revision().get());
    subject_cbor::byte_string(&mut output, salt.as_slice());
    output
}

/// Elements 0 through 8 of a row.
fn read_head(
    reader: &mut Reader<'_, PersonRecordErrorV1>,
) -> Result<([u8; 16], u64, PersonRowKeyV1), PersonRecordErrorV1> {
    reader.at(ROW_DOCUMENT);
    reader.fixed_array(11)?;
    let (person, epoch) = read_owner(reader, ROW_MAGIC, ROW_VERSION)?;
    read_revision(reader).map(|revision| (person, epoch, revision))
}

fn read_revision(
    reader: &mut Reader<'_, PersonRecordErrorV1>,
) -> Result<PersonRowKeyV1, PersonRecordErrorV1> {
    let family = read_family(reader)?;
    reader.at(7);
    let resource_id = nonzero_id::<PersonRecordErrorV1>(reader.bytes()?, 7)?;
    reader.at(8);
    NonZeroU64::new(reader.unsigned()?)
        .and_then(|revision| row_key(family, resource_id, revision))
        .ok_or(PersonRecordErrorV1::InvalidField { ordinal: 8 })
}

/// The revision family that element 6 names, none for an export seal's kind.
fn read_family(
    reader: &mut Reader<'_, PersonRecordErrorV1>,
) -> Result<Option<GatewayRevisionKindV1>, PersonRecordErrorV1> {
    reader.at(6);
    let kind = reader.unsigned()?;
    if kind == u64::from(EXPORT_SEAL_PERSON_ROW_KIND_V1) {
        return Ok(None);
    }
    u8::try_from(kind)
        .ok()
        .and_then(|code| GatewayRevisionKindV1::from_code(code).ok())
        .ok_or(PersonRecordErrorV1::InvalidField { ordinal: 6 })
        .map(Some)
}

/// The row key of `family`, `resource_id` and `revision`. No family is an
/// export seal, which has one revision.
fn row_key(
    family: Option<GatewayRevisionKindV1>,
    resource_id: [u8; 16],
    revision: NonZeroU64,
) -> Option<PersonRowKeyV1> {
    family.map_or_else(
        || (revision == NonZeroU64::MIN).then_some(PersonRowKeyV1::ExportSeal(resource_id)),
        |family| {
            let key = GatewayRevisionKeyV1::new(family, resource_id, revision);
            Some(PersonRowKeyV1::Revision(key))
        },
    )
}

/// The HKDF `info` of one record: each part with its length in front.
pub(crate) fn info(key: PersonKeyV1<'_>, key_use: u8) -> Vec<u8> {
    let mut info = Vec::new();
    length_prefixed(&mut info, KEY_DOMAIN);
    let owner = owner_string(&key.person.inner().to_bytes());
    length_prefixed(&mut info, owner.as_bytes());
    length_prefixed(&mut info, &key.epoch.to_be_bytes());
    length_prefixed(&mut info, &[key_use]);
    info
}

pub(crate) fn content_key(
    key: PersonKeyV1<'_>,
    key_use: u8,
    salt: &PersonRecordSaltV1,
) -> Result<ContentKey, PersonRecordErrorV1> {
    derived_content_key(&[key.key], salt, &info(key, key_use))
        .or(Err(PersonRecordErrorV1::EncryptionFailed))
}

pub(crate) fn draw_salt(
    fill: fn(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<PersonRecordSaltV1, PersonRecordErrorV1> {
    PersonRecordSaltV1::drawn(fill).or(Err(PersonRecordErrorV1::EntropyUnavailable))
}

/// Encrypts `plaintext` and returns the whole record, which is the
/// authenticated array with the ciphertext as one more element, and the
/// ciphertext with its tag. `bound` is the ordinal that names the record in a
/// bounds refusal and the most bytes of the record.
pub(crate) fn seal_record(
    key: PersonKeyV1<'_>,
    key_use: u8,
    salt: &PersonRecordSaltV1,
    associated_data: Vec<u8>,
    plaintext: &[u8],
    (document, maximum): (u8, usize),
) -> Result<(Vec<u8>, Vec<u8>), PersonRecordErrorV1> {
    // A slice is at most `isize::MAX` bytes, so these sums cannot overflow.
    let sealed_len = plaintext.len() + TAG_BYTES;
    let mut length_head = Vec::new();
    subject_cbor::head(&mut length_head, 2, sealed_len as u64);
    if associated_data.len() + length_head.len() + sealed_len > maximum {
        return Err(PersonRecordErrorV1::BoundsExceeded { ordinal: document });
    }
    let mut sealed = Zeroizing::new([plaintext, &[0; TAG_BYTES]].concat());
    content_key(key, key_use, salt)
        .and_then(|(record_key, nonce)| {
            let body = &mut sealed[..plaintext.len()];
            aes_gcm_seal(&record_key, &nonce, &associated_data, body)
                .ok_or(PersonRecordErrorV1::EncryptionFailed)
        })
        .map(|tag| {
            sealed[plaintext.len()..].copy_from_slice(&tag);
            let mut bytes = associated_data;
            // The array head counts its members in its low bits.
            bytes[0] += 1;
            bytes.extend_from_slice(&length_head);
            bytes.extend_from_slice(&sealed);
            (bytes, sealed.to_vec())
        })
}

/// Decrypts a ciphertext that its reader has found to hold at least a tag.
pub(crate) fn open_record(
    key: PersonKeyV1<'_>,
    key_use: u8,
    salt: &PersonRecordSaltV1,
    associated_data: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PersonRecordErrorV1> {
    let split = ciphertext_and_tag.len() - TAG_BYTES;
    let mut plaintext = Zeroizing::new(ciphertext_and_tag[..split].to_vec());
    let mut tag = [0; TAG_BYTES];
    tag.copy_from_slice(&ciphertext_and_tag[split..]);
    content_key(key, key_use, salt).and_then(|(record_key, nonce)| {
        if aes_gcm_open(&record_key, &nonce, associated_data, &mut plaintext, &tag) {
            Ok(plaintext)
        } else {
            Err(PersonRecordErrorV1::AuthenticationFailed)
        }
    })
}

/// Reads the last two elements of a record, the salt and the ciphertext with
/// its tag, and the end of the input.
pub(crate) fn read_sealed(
    reader: &mut Reader<'_, PersonRecordErrorV1>,
    salt_ordinal: u8,
    maximum: usize,
) -> Result<(PersonRecordSaltV1, Vec<u8>), PersonRecordErrorV1> {
    reader.at(salt_ordinal);
    let salt = PersonRecordSaltV1::from_stored_bytes(reader.bytes()?);
    let ordinal = salt_ordinal + 1;
    reader.at(ordinal);
    let ciphertext_and_tag = reader.byte_string(maximum)?;
    if ciphertext_and_tag.len() < TAG_BYTES {
        return Err(PersonRecordErrorV1::InvalidField { ordinal });
    }
    reader.at(ordinal + 1);
    reader.finish()?;
    Ok((salt, ciphertext_and_tag.to_vec()))
}
