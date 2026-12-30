//! The fixed forms, where equal values must give equal bytes: an encrypted
//! column that SQL joins or searches, and the keyed digest of a room request.

use hkdf::Hkdf;
use pos_core::TimelineId;
use sha2::Sha256;

use super::{TAG_BYTES, VERSION};
use crate::person_record::{info, PersonKeyV1, PersonRecordErrorV1};
use crate::resident::length_prefixed;
use crate::resident::record::{derived_content_key, unsalted_key, ContentKey};
use crate::subject_cbor::{self, aes_gcm_siv_open, aes_gcm_siv_seal};

/// The bytes of a clear column value.
pub const PERSON_COLUMN_BYTES: usize = 32;
/// The bytes of a stored column value: the ciphertext and its tag.
pub const SEALED_PERSON_COLUMN_BYTES: usize = PERSON_COLUMN_BYTES + TAG_BYTES;

const COLUMN_MAGIC: [u8; 4] = *b"PDG1";
const COLUMN_USE: u8 = 5;
const ROOM_REQUEST_USE: u8 = 6;
// Neither fixed form draws anything, so each call derives the same key again.
// A column's salt and nonce come from the array that it authenticates, which
// names the person, epoch, group and, but for a location, Timeline.
const COLUMN_SALT_DOMAIN: &str = "PiglorOS.PersonColumnSalt.v1";
const COLUMN_NONCE_DOMAIN: &str = "PiglorOS.PersonColumnNonce.v1";

/// The group of a column. Columns that SQL joins share one, and a value opens
/// only in its group and, but for a location, its Timeline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersonColumnV1 {
    /// The digests of dependency nodes and of the sources of their edges.
    Node(TimelineId),
    /// The digests of counterfactual artifacts.
    Artifact(TimelineId),
    /// The fingerprint of a location message, which is searched on every
    /// Timeline of its person.
    Location,
}

impl PersonColumnV1 {
    const fn group(self) -> &'static str {
        match self {
            Self::Node(_) => "node",
            Self::Artifact(_) => "artifact",
            Self::Location => "location",
        }
    }

    const fn timeline(self) -> Option<[u8; 16]> {
        match self {
            Self::Node(timeline) | Self::Artifact(timeline) => Some(timeline.inner().to_bytes()),
            Self::Location => None,
        }
    }
}

/// What encrypts the values of one column under one person key. Making it
/// derives the column's key, so one serves every value that a command seals.
pub struct PersonColumnSealerV1 {
    /// Boxed, so that moving the sealer copies no key that zeroizing misses.
    derived: Box<ContentKey>,
    nonce: [u8; 12],
    associated_data: Vec<u8>,
}

impl PersonColumnSealerV1 {
    /// The sealer of `column` under `key`.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::InvalidField`] for a nil person (3) or
    /// epoch zero (5), and [`PersonRecordErrorV1::EncryptionFailed`].
    pub fn new(key: PersonKeyV1<'_>, column: PersonColumnV1) -> Result<Self, PersonRecordErrorV1> {
        key.check()?;
        let associated_data = column_fields(key, column);
        let nonce = column_nonce(&associated_data);
        column_key(key, column, &associated_data).map(|derived| Self {
            derived: Box::new(derived),
            nonce,
            associated_data,
        })
    }

    /// Encrypts one value. Equal values give equal bytes.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::EncryptionFailed`].
    pub fn seal(
        &self,
        value: &[u8; PERSON_COLUMN_BYTES],
    ) -> Result<[u8; SEALED_PERSON_COLUMN_BYTES], PersonRecordErrorV1> {
        let mut sealed = [0; SEALED_PERSON_COLUMN_BYTES];
        sealed[..PERSON_COLUMN_BYTES].copy_from_slice(value);
        let body = &mut sealed[..PERSON_COLUMN_BYTES];
        aes_gcm_siv_seal(&self.derived.0, &self.nonce, &self.associated_data, body)
            .ok_or(PersonRecordErrorV1::EncryptionFailed)
            .map(|tag| {
                sealed[PERSON_COLUMN_BYTES..].copy_from_slice(&tag);
                sealed
            })
    }
}

/// Encrypts one column value. Equal values of one person, epoch and column give
/// equal bytes.
///
/// # Errors
/// Returns [`PersonRecordErrorV1::InvalidField`] for a nil person (3) or epoch
/// zero (5), and [`PersonRecordErrorV1::EncryptionFailed`].
pub fn seal_person_column(
    key: PersonKeyV1<'_>,
    column: PersonColumnV1,
    value: &[u8; PERSON_COLUMN_BYTES],
) -> Result<[u8; SEALED_PERSON_COLUMN_BYTES], PersonRecordErrorV1> {
    PersonColumnSealerV1::new(key, column).and_then(|sealer| sealer.seal(value))
}

/// Opens one stored column value.
///
/// # Errors
/// Returns [`PersonRecordErrorV1::InvalidField`] for bytes that are not
/// [`SEALED_PERSON_COLUMN_BYTES`] long, and
/// [`PersonRecordErrorV1::AuthenticationFailed`] for another key, person, epoch,
/// group or Timeline, and for a changed byte.
pub fn open_person_column(
    key: PersonKeyV1<'_>,
    column: PersonColumnV1,
    sealed: &[u8],
) -> Result<[u8; PERSON_COLUMN_BYTES], PersonRecordErrorV1> {
    let sealed: &[u8; SEALED_PERSON_COLUMN_BYTES] = sealed
        .try_into()
        .map_err(|_| PersonRecordErrorV1::InvalidField { ordinal: 0 })?;
    let mut value = [0; PERSON_COLUMN_BYTES];
    value.copy_from_slice(&sealed[..PERSON_COLUMN_BYTES]);
    let mut tag = [0; TAG_BYTES];
    tag.copy_from_slice(&sealed[PERSON_COLUMN_BYTES..]);
    let associated_data = column_fields(key, column);
    column_key(key, column, &associated_data).and_then(|derived| {
        let nonce = column_nonce(&associated_data);
        if aes_gcm_siv_open(&derived.0, &nonce, &associated_data, &mut value, &tag) {
            Ok(value)
        } else {
            Err(PersonRecordErrorV1::AuthenticationFailed)
        }
    })
}

/// The HMAC-SHA-256 of a room request's digest under the person's key, so that
/// the stored digest cannot be guessed from the request.
///
/// # Errors
/// Returns [`PersonRecordErrorV1::InvalidField`] for a nil person (3) or epoch
/// zero (5), and [`PersonRecordErrorV1::EncryptionFailed`].
pub fn person_room_request_mac(
    key: PersonKeyV1<'_>,
    digest: &[u8; 32],
) -> Result<[u8; 32], PersonRecordErrorV1> {
    key.check()?;
    unsalted_key(&[key.key], &info(key, ROOM_REQUEST_USE))
        .or(Err(PersonRecordErrorV1::EncryptionFailed))
        .map(|mac_key| {
            // HKDF-Extract with a key as its salt is HMAC-SHA-256 under that key.
            let (mac, _) = Hkdf::<Sha256>::extract(Some(mac_key.as_slice()), digest);
            mac.into()
        })
}

fn column_key(
    key: PersonKeyV1<'_>,
    column: PersonColumnV1,
    fields: &[u8],
) -> Result<ContentKey, PersonRecordErrorV1> {
    let mut info = info(key, COLUMN_USE);
    length_prefixed(&mut info, column.group().as_bytes());
    if let Some(timeline) = column.timeline() {
        length_prefixed(&mut info, &timeline);
    }
    let salt = blake3::derive_key(COLUMN_SALT_DOMAIN, fields);
    derived_content_key(&[key.key], &salt, &info).or(Err(PersonRecordErrorV1::EncryptionFailed))
}

fn column_nonce(fields: &[u8]) -> [u8; 12] {
    let derived = blake3::derive_key(COLUMN_NONCE_DOMAIN, fields);
    std::array::from_fn(|index| derived[index])
}

/// The array that a fixed column authenticates.
fn column_fields(key: PersonKeyV1<'_>, column: PersonColumnV1) -> Vec<u8> {
    let timeline = column.timeline();
    let mut output = vec![0x86 + u8::from(timeline.is_some())];
    subject_cbor::byte_string(&mut output, &COLUMN_MAGIC);
    subject_cbor::unsigned(&mut output, VERSION);
    subject_cbor::byte_string(&mut output, &key.person.inner().to_bytes());
    subject_cbor::unsigned(&mut output, key.epoch);
    subject_cbor::unsigned(&mut output, u64::from(COLUMN_USE));
    subject_cbor::text(&mut output, column.group());
    if let Some(timeline) = timeline {
        subject_cbor::byte_string(&mut output, &timeline);
    }
    output
}
