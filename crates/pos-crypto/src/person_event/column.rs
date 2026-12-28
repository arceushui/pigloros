//! The fixed forms, where equal values must give equal bytes: an encrypted
//! column that SQL joins or searches, and the keyed digest of a room request.

use hkdf::Hkdf;
use pos_core::TimelineId;
use sha2::Sha256;

use super::{TAG_BYTES, VERSION};
use crate::person_record::{content_key, info, PersonKeyV1, PersonRecordErrorV1};
use crate::resident::length_prefixed;
use crate::resident::record::{derived_content_key, ContentKey};
use crate::subject_cbor::{self, aes_gcm_siv_open, aes_gcm_siv_seal};

/// The bytes of a clear column value.
pub const PERSON_COLUMN_BYTES: usize = 32;
/// The bytes of a stored column value: the ciphertext and its tag.
pub const SEALED_PERSON_COLUMN_BYTES: usize = PERSON_COLUMN_BYTES + TAG_BYTES;

const COLUMN_MAGIC: [u8; 4] = *b"PDG1";
const COLUMN_USE: u8 = 5;
const ROOM_REQUEST_USE: u8 = 6;
// Neither fixed form draws a salt. Each call derives its key again, the same
// one for a person, epoch and use, and for a column its group and Timeline.
const FIXED_SALT: [u8; 32] = [0; 32];
// AES-GCM-SIV allows a repeated nonce and then shows only that two values are
// equal, which is what a fixed column needs.
const FIXED_NONCE: [u8; 12] = [0; 12];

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
    key.check()?;
    let mut sealed = [0; SEALED_PERSON_COLUMN_BYTES];
    sealed[..PERSON_COLUMN_BYTES].copy_from_slice(value);
    column_key(key, column)
        .and_then(|derived| {
            let associated_data = column_fields(key, column);
            let body = &mut sealed[..PERSON_COLUMN_BYTES];
            aes_gcm_siv_seal(&derived.0, &FIXED_NONCE, &associated_data, body)
                .ok_or(PersonRecordErrorV1::EncryptionFailed)
        })
        .map(|tag| {
            sealed[PERSON_COLUMN_BYTES..].copy_from_slice(&tag);
            sealed
        })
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
    column_key(key, column).and_then(|derived| {
        let associated_data = column_fields(key, column);
        if aes_gcm_siv_open(&derived.0, &FIXED_NONCE, &associated_data, &mut value, &tag) {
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
    content_key(key, ROOM_REQUEST_USE, &FIXED_SALT).map(|mac_key| {
        // HKDF-Extract with a key as its salt is HMAC-SHA-256 under that key.
        let (mac, _) = Hkdf::<Sha256>::extract(Some(mac_key.0.as_slice()), digest);
        mac.into()
    })
}

fn column_key(
    key: PersonKeyV1<'_>,
    column: PersonColumnV1,
) -> Result<ContentKey, PersonRecordErrorV1> {
    let mut info = info(key, COLUMN_USE);
    length_prefixed(&mut info, column.group().as_bytes());
    if let Some(timeline) = column.timeline() {
        length_prefixed(&mut info, &timeline);
    }
    derived_content_key(&[key.key], &FIXED_SALT, &info)
        .or(Err(PersonRecordErrorV1::EncryptionFailed))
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
