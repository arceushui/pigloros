use pos_core::{EntityId, EventId, KeyRoleV1, TimelineEventEnvelopeInputV1, TimelineId};
use thiserror::Error;
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::strict_cbor::{Reader, StrictCborError};
use crate::subject_cbor::{self, ROLE, VERSION};
use crate::subject_key::{
    owner_string, parse_subject_owner_id, SubjectKeyUseV1, SubjectSubkeyV1, SUBJECT_OWNER_BYTES,
};

mod v2;

pub use v2::SubjectCiphertextV2;

pub const MAX_SUBJECT_CIPHERTEXT_BYTES: usize = 262_144;
pub const MAX_SUBJECT_PUBLIC_HEADER_BYTES: usize = 65_536;
pub const MAX_SUBJECT_EVENT_TYPE_BYTES: usize = 256;
pub const MAX_SUBJECT_FIELD_TAG_BYTES: usize = 128;
pub const MAX_SUBJECT_NONCE_COUNTER: u64 = 0xffff_ffff;

const MAGIC: [u8; 4] = *b"SDC1";
const CONTEXT_MAGIC: [u8; 4] = *b"SEC1";
const CONTEXT_DOMAIN: &[u8] = b"pigloros/subject-context/v1\0";
const TAG_BYTES: usize = 16;
const DOCUMENT: u8 = 16;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum SubjectCiphertextErrorV1 {
    #[error("invalid SDC1 encoding at field {ordinal}")]
    InvalidEncoding { ordinal: u8 },
    #[error("SDC1 field {ordinal} exceeds a V1 bound")]
    BoundsExceeded { ordinal: u8 },
    #[error("invalid SDC1 field {ordinal}")]
    InvalidField { ordinal: u8 },
    #[error("unsupported SDC1 version")]
    UnsupportedVersion,
    #[error("SDC1 field {ordinal} differs from its expected context")]
    ContextMismatch { ordinal: u8 },
    #[error("SDC1 ciphertext failed authentication")]
    AuthenticationFailed,
}

impl StrictCborError for SubjectCiphertextErrorV1 {
    fn invalid_encoding(ordinal: u8) -> Self {
        Self::InvalidEncoding { ordinal }
    }

    fn bounds_exceeded(ordinal: u8) -> Self {
        Self::BoundsExceeded { ordinal }
    }
}

/// The field refusals that every encrypted form of a subject's data shares.
pub(crate) trait FieldError: StrictCborError {
    fn invalid_field(ordinal: u8) -> Self;
    fn unsupported_version() -> Self;
    fn context_mismatch(ordinal: u8) -> Self;
}

impl FieldError for SubjectCiphertextErrorV1 {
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

#[derive(Clone, Debug, Eq, PartialEq)]
struct Header {
    subject: [u8; 16],
    epoch: u64,
    key_use: SubjectKeyUseV1,
    origin_timeline: [u8; 16],
    origin_logical_seq: u64,
    event_id: [u8; 16],
    event_type: String,
    schema_version: u32,
    field_tag: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectCiphertextV1 {
    header: Header,
    context_digest: [u8; 32],
    counter: u64,
    ciphertext_and_tag: Vec<u8>,
    bytes: Vec<u8>,
}

impl SubjectCiphertextV1 {
    /// # Errors
    /// Returns [`SubjectCiphertextErrorV1::InvalidField`] at 14 for a counter
    /// outside 1 through 2^32 - 1, [`SubjectCiphertextErrorV1::ContextMismatch`]
    /// at 3 for an Event whose entity is not the subkey's subject, the
    /// [`SubjectCiphertextErrorV1`] of an invalid Event context, field tag,
    /// or public header, and [`SubjectCiphertextErrorV1::BoundsExceeded`] at
    /// 16 when the plaintext or the encoding exceeds 256 KiB.
    pub fn encrypt(
        subkey: &SubjectSubkeyV1,
        counter: u64,
        event: &TimelineEventEnvelopeInputV1,
        public_header: &[u8],
        field_tag: &str,
        plaintext: &[u8],
    ) -> Result<Self, SubjectCiphertextErrorV1> {
        if !(1..=MAX_SUBJECT_NONCE_COUNTER).contains(&counter) {
            return Err(SubjectCiphertextErrorV1::InvalidField { ordinal: 14 });
        }
        let header = expected_header::<SubjectCiphertextErrorV1>(
            subkey.subject_id(),
            subkey.epoch(),
            subkey.key_use(),
            event,
            field_tag,
        )?;
        let context_digest = context_digest::<SubjectCiphertextErrorV1>(event, public_header)?;
        let aad = associated_data(&header, &context_digest, counter);
        // A slice is at most `isize::MAX` bytes, so these sums cannot overflow.
        let sealed_len = plaintext.len() + TAG_BYTES;
        let mut length_head = Vec::new();
        subject_cbor::head(&mut length_head, 2, sealed_len as u64);
        if aad.len() + length_head.len() + sealed_len > MAX_SUBJECT_CIPHERTEXT_BYTES {
            return Err(SubjectCiphertextErrorV1::BoundsExceeded { ordinal: DOCUMENT });
        }
        let mut ciphertext_and_tag = Vec::with_capacity(sealed_len);
        ciphertext_and_tag.extend_from_slice(plaintext);
        let key = subkey.key();
        subject_cbor::aes_gcm_seal(key, &nonce(counter), &aad, &mut ciphertext_and_tag)
            .ok_or(SubjectCiphertextErrorV1::BoundsExceeded { ordinal: DOCUMENT })
            .map(|tag| {
                ciphertext_and_tag.extend_from_slice(&tag);
                let mut bytes = aad;
                bytes[0] = 0x90;
                bytes.extend_from_slice(&length_head);
                bytes.extend_from_slice(&ciphertext_and_tag);
                Self {
                    header,
                    context_digest,
                    counter,
                    ciphertext_and_tag,
                    bytes,
                }
            })
    }

    /// # Errors
    /// Returns the [`SubjectCiphertextErrorV1`] of an invalid Event context,
    /// field tag, or public header,
    /// [`SubjectCiphertextErrorV1::ContextMismatch`] at the first field that
    /// differs from its expected value, and
    /// [`SubjectCiphertextErrorV1::AuthenticationFailed`] when the tag does
    /// not verify; no plaintext is released on any error.
    pub fn decrypt(
        &self,
        subkey: &SubjectSubkeyV1,
        event: &TimelineEventEnvelopeInputV1,
        public_header: &[u8],
        field_tag: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SubjectCiphertextErrorV1> {
        let expected = expected_header::<SubjectCiphertextErrorV1>(
            subkey.subject_id(),
            subkey.epoch(),
            subkey.key_use(),
            event,
            field_tag,
        )?;
        if let Some(ordinal) = first_mismatch(&self.header, &expected) {
            return Err(SubjectCiphertextErrorV1::ContextMismatch { ordinal });
        }
        let digest = context_digest::<SubjectCiphertextErrorV1>(event, public_header)?;
        if digest != self.context_digest {
            return Err(SubjectCiphertextErrorV1::ContextMismatch { ordinal: 13 });
        }
        let split = self.ciphertext_and_tag.len() - TAG_BYTES;
        let mut plaintext = Zeroizing::new(self.ciphertext_and_tag[..split].to_vec());
        let mut tag = [0; TAG_BYTES];
        tag.copy_from_slice(&self.ciphertext_and_tag[split..]);
        if subject_cbor::aes_gcm_open(
            subkey.key(),
            &nonce(self.counter),
            &self.associated_data(),
            plaintext.as_mut_slice(),
            &tag,
        ) {
            Ok(plaintext)
        } else {
            Err(SubjectCiphertextErrorV1::AuthenticationFailed)
        }
    }

    /// # Errors
    /// Returns the [`SubjectCiphertextErrorV1`] of the first oversized,
    /// malformed, noncanonical, unsupported, or invalid field.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SubjectCiphertextErrorV1> {
        if bytes.len() > MAX_SUBJECT_CIPHERTEXT_BYTES {
            return Err(SubjectCiphertextErrorV1::BoundsExceeded { ordinal: DOCUMENT });
        }
        let mut reader = Reader::<SubjectCiphertextErrorV1>::new(bytes);
        reader.at(DOCUMENT);
        reader.fixed_array(16)?;
        let header = read_header(&mut reader, MAGIC, VERSION)?;
        reader.at(13);
        let context_digest = reader.bytes()?;
        reader.at(14);
        let counter = read_counter(&mut reader)?;
        reader.at(15);
        let ciphertext_and_tag = reader.byte_string(MAX_SUBJECT_CIPHERTEXT_BYTES)?.to_vec();
        if ciphertext_and_tag.len() < TAG_BYTES {
            return Err(SubjectCiphertextErrorV1::InvalidField { ordinal: 15 });
        }
        reader.at(DOCUMENT);
        reader.finish()?;
        Ok(Self {
            header,
            context_digest,
            counter,
            ciphertext_and_tag,
            bytes: bytes.to_vec(),
        })
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn associated_data(&self) -> Vec<u8> {
        associated_data(&self.header, &self.context_digest, self.counter)
    }

    #[must_use]
    pub const fn subject_id(&self) -> EntityId {
        EntityId::from_ulid(Ulid::from_bytes(self.header.subject))
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.header.epoch
    }

    #[must_use]
    pub const fn key_use(&self) -> SubjectKeyUseV1 {
        self.header.key_use
    }

    #[must_use]
    pub const fn origin_timeline_id(&self) -> TimelineId {
        TimelineId::from_ulid(Ulid::from_bytes(self.header.origin_timeline))
    }

    #[must_use]
    pub const fn origin_logical_seq(&self) -> u64 {
        self.header.origin_logical_seq
    }

    #[must_use]
    pub const fn event_id(&self) -> EventId {
        EventId::from_ulid(Ulid::from_bytes(self.header.event_id))
    }

    #[must_use]
    pub fn event_type(&self) -> &str {
        &self.header.event_type
    }

    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.header.schema_version
    }

    #[must_use]
    pub fn field_tag(&self) -> &str {
        &self.header.field_tag
    }

    #[must_use]
    pub const fn context_digest(&self) -> &[u8; 32] {
        &self.context_digest
    }

    #[must_use]
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    #[must_use]
    pub fn nonce(&self) -> [u8; 12] {
        nonce(self.counter)
    }

    #[must_use]
    pub fn ciphertext_and_tag(&self) -> &[u8] {
        &self.ciphertext_and_tag
    }
}

/// Reads the first six elements of an encrypted form: magic, version, owner,
/// subject, role and epoch.
pub(crate) fn read_owner<E: FieldError>(
    reader: &mut Reader<'_, E>,
    magic: [u8; 4],
    version: u64,
) -> Result<([u8; 16], u64), E> {
    reader.at(0);
    if reader.bytes::<4>()? != magic {
        return Err(E::invalid_field(0));
    }
    reader.at(1);
    if reader.unsigned()? != version {
        return Err(E::unsupported_version());
    }
    reader.at(2);
    let owner = parse_subject_owner_id(reader.text(SUBJECT_OWNER_BYTES)?)
        .map_err(|_| E::invalid_field(2))?;
    reader.at(3);
    let subject = nonzero_id::<E>(reader.bytes()?, 3)?;
    if subject != owner.inner().to_bytes() {
        return Err(E::invalid_field(2));
    }
    reader.at(4);
    if reader.unsigned()? != u64::from(ROLE) {
        return Err(E::invalid_field(4));
    }
    reader.at(5);
    let epoch = nonzero::<E>(reader.unsigned()?, 5)?;
    Ok((subject, epoch))
}

/// Reads elements 0 through 12, which both ciphertext versions share.
fn read_header<E: FieldError>(
    reader: &mut Reader<'_, E>,
    magic: [u8; 4],
    version: u64,
) -> Result<Header, E> {
    let (subject, epoch) = read_owner(reader, magic, version)?;
    reader.at(6);
    let key_use =
        SubjectKeyUseV1::from_code(reader.unsigned()?).ok_or_else(|| E::invalid_field(6))?;
    read_event(reader, subject, epoch, key_use)
}

fn read_event<E: FieldError>(
    reader: &mut Reader<'_, E>,
    subject: [u8; 16],
    epoch: u64,
    key_use: SubjectKeyUseV1,
) -> Result<Header, E> {
    reader.at(7);
    let origin_timeline = nonzero_id::<E>(reader.bytes()?, 7)?;
    reader.at(8);
    let origin_logical_seq = nonzero::<E>(reader.unsigned()?, 8)?;
    reader.at(9);
    let event_id = nonzero_id::<E>(reader.bytes()?, 9)?;
    reader.at(10);
    let event_type = reader.text(MAX_SUBJECT_EVENT_TYPE_BYTES)?.to_owned();
    check_event_type::<E>(&event_type)?;
    reader.at(11);
    let schema_version = u32::try_from(reader.unsigned()?).map_err(|_| E::invalid_field(11))?;
    reader.at(12);
    let field_tag = reader.text(MAX_SUBJECT_FIELD_TAG_BYTES)?.to_owned();
    check_field_tag::<E>(&field_tag)?;
    Ok(Header {
        subject,
        epoch,
        key_use,
        origin_timeline,
        origin_logical_seq,
        event_id,
        event_type,
        schema_version,
        field_tag,
    })
}

fn read_counter(
    reader: &mut Reader<'_, SubjectCiphertextErrorV1>,
) -> Result<u64, SubjectCiphertextErrorV1> {
    let [a, b, c, d, counter @ ..] = reader.bytes::<12>()?;
    let counter = u64::from_be_bytes(counter);
    if [a, b, c, d] == [0; 4] && (1..=MAX_SUBJECT_NONCE_COUNTER).contains(&counter) {
        Ok(counter)
    } else {
        Err(SubjectCiphertextErrorV1::InvalidField { ordinal: 14 })
    }
}

fn expected_header<E: FieldError>(
    subject: EntityId,
    epoch: u64,
    key_use: SubjectKeyUseV1,
    event: &TimelineEventEnvelopeInputV1,
    field_tag: &str,
) -> Result<Header, E> {
    if event.entity_id != subject {
        return Err(E::context_mismatch(3));
    }
    let header = Header {
        subject: event.entity_id.inner().to_bytes(),
        epoch,
        key_use,
        origin_timeline: event.origin_timeline_id.inner().to_bytes(),
        origin_logical_seq: event.origin_logical_seq.as_u64(),
        event_id: event.event_id.inner().to_bytes(),
        event_type: event.event_type.as_str().to_owned(),
        schema_version: event.schema_version,
        field_tag: field_tag.to_owned(),
    };
    validate_header(&header).map(|()| header)
}

fn validate_header<E: FieldError>(header: &Header) -> Result<(), E> {
    nonzero_id::<E>(header.origin_timeline, 7)?;
    nonzero::<E>(header.origin_logical_seq, 8)?;
    nonzero_id::<E>(header.event_id, 9)?;
    check_event_type::<E>(&header.event_type)?;
    check_field_tag(&header.field_tag)
}

pub(crate) fn nonzero_id<E: FieldError>(id: [u8; 16], ordinal: u8) -> Result<[u8; 16], E> {
    if id == [0; 16] {
        Err(E::invalid_field(ordinal))
    } else {
        Ok(id)
    }
}

pub(crate) fn nonzero<E: FieldError>(value: u64, ordinal: u8) -> Result<u64, E> {
    if value == 0 {
        Err(E::invalid_field(ordinal))
    } else {
        Ok(value)
    }
}

fn check_event_type<E: FieldError>(event_type: &str) -> Result<(), E> {
    if event_type.len() > MAX_SUBJECT_EVENT_TYPE_BYTES {
        Err(E::bounds_exceeded(10))
    } else if event_type.is_empty() {
        Err(E::invalid_field(10))
    } else {
        Ok(())
    }
}

fn check_field_tag<E: FieldError>(field_tag: &str) -> Result<(), E> {
    if field_tag.len() > MAX_SUBJECT_FIELD_TAG_BYTES {
        Err(E::bounds_exceeded(12))
    } else if field_tag.is_empty() || !field_tag.is_ascii() {
        Err(E::invalid_field(12))
    } else {
        Ok(())
    }
}

fn first_mismatch(found: &Header, expected: &Header) -> Option<u8> {
    [
        (3, found.subject == expected.subject),
        (5, found.epoch == expected.epoch),
        (6, found.key_use == expected.key_use),
        (7, found.origin_timeline == expected.origin_timeline),
        (8, found.origin_logical_seq == expected.origin_logical_seq),
        (9, found.event_id == expected.event_id),
        (10, found.event_type == expected.event_type),
        (11, found.schema_version == expected.schema_version),
        (12, found.field_tag == expected.field_tag),
    ]
    .into_iter()
    .find_map(|(ordinal, same)| (!same).then_some(ordinal))
}

fn context_digest<E: FieldError>(
    event: &TimelineEventEnvelopeInputV1,
    public_header: &[u8],
) -> Result<[u8; 32], E> {
    let identity = &event.identity;
    if identity.role != KeyRoleV1::TimelineIntegritySigning || identity.epoch == 0 {
        return Err(E::invalid_field(13));
    }
    if public_header.len() > MAX_SUBJECT_PUBLIC_HEADER_BYTES {
        return Err(E::bounds_exceeded(13));
    }
    let mut context = Vec::new();
    context.push(0x8f);
    subject_cbor::byte_string(&mut context, &CONTEXT_MAGIC);
    subject_cbor::unsigned(&mut context, VERSION);
    subject_cbor::text(&mut context, identity.owner_id.as_str());
    subject_cbor::byte_string(&mut context, &event.origin_timeline_id.inner().to_bytes());
    subject_cbor::byte_string(&mut context, &event.event_id.inner().to_bytes());
    subject_cbor::unsigned(&mut context, event.origin_logical_seq.as_u64());
    subject_cbor::byte_string(&mut context, &event.entity_id.inner().to_bytes());
    subject_cbor::text(&mut context, event.event_type.as_str());
    subject_cbor::unsigned(&mut context, u64::from(event.schema_version));
    subject_cbor::unsigned(&mut context, event.wall_time.as_micros());
    optional_id(&mut context, event.causation_id.map(|id| id.inner()));
    optional_id(&mut context, event.correlation_id.map(|id| id.inner()));
    subject_cbor::unsigned(&mut context, u64::from(identity.role.code()));
    subject_cbor::unsigned(&mut context, identity.epoch);
    subject_cbor::byte_string(&mut context, public_header);
    let mut hasher = blake3::Hasher::new();
    hasher.update(CONTEXT_DOMAIN);
    hasher.update(&context);
    Ok(*hasher.finalize().as_bytes())
}

fn optional_id(output: &mut Vec<u8>, id: Option<Ulid>) {
    let Some(id) = id else {
        output.push(0xf6);
        return;
    };
    subject_cbor::byte_string(output, &id.to_bytes());
}

/// Writes the first six elements of an encrypted form.
pub(crate) fn write_owner(
    output: &mut Vec<u8>,
    magic: [u8; 4],
    version: u64,
    subject: &[u8; 16],
    epoch: u64,
) {
    subject_cbor::byte_string(output, &magic);
    subject_cbor::unsigned(output, version);
    subject_cbor::text(output, &owner_string(subject));
    subject_cbor::byte_string(output, subject);
    subject_cbor::unsigned(output, u64::from(ROLE));
    subject_cbor::unsigned(output, epoch);
}

/// The 15-element array head and elements 0 through 13, which both ciphertext
/// versions share.
fn header_fields(
    magic: [u8; 4],
    version: u64,
    header: &Header,
    context_digest: &[u8; 32],
) -> Vec<u8> {
    let mut output = Vec::new();
    output.push(0x8f);
    write_owner(&mut output, magic, version, &header.subject, header.epoch);
    subject_cbor::unsigned(&mut output, u64::from(header.key_use.code()));
    subject_cbor::byte_string(&mut output, &header.origin_timeline);
    subject_cbor::unsigned(&mut output, header.origin_logical_seq);
    subject_cbor::byte_string(&mut output, &header.event_id);
    subject_cbor::text(&mut output, &header.event_type);
    subject_cbor::unsigned(&mut output, u64::from(header.schema_version));
    subject_cbor::text(&mut output, &header.field_tag);
    subject_cbor::byte_string(&mut output, context_digest);
    output
}

fn associated_data(header: &Header, context_digest: &[u8; 32], counter: u64) -> Vec<u8> {
    let mut output = header_fields(MAGIC, VERSION, header, context_digest);
    subject_cbor::byte_string(&mut output, &nonce(counter));
    output
}

fn nonce(counter: u64) -> [u8; 12] {
    let [_, _, _, _, nonce @ ..] = u128::from(counter).to_be_bytes();
    nonce
}
