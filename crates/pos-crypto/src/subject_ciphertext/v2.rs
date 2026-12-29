//! `SDC2`: `SDC1` under a key that the host holds, with a salt per record where
//! `SDC1` has a counter nonce.

use pos_core::{EntityId, EventId, PersonRecordSaltV1, TimelineEventEnvelopeInputV1, TimelineId};
use ulid::Ulid;
use zeroize::Zeroizing;

use super::{
    context_digest, expected_header, first_mismatch, header_fields, read_header, Header, DOCUMENT,
    MAX_SUBJECT_CIPHERTEXT_BYTES,
};
use crate::person_record::{
    draw_salt, open_record, read_sealed, seal_record, PersonKeyV1, PersonRecordErrorV1,
};
use crate::strict_cbor::Reader;
use crate::subject_cbor;
use crate::subject_key::SubjectKeyUseV1;

const MAGIC: [u8; 4] = *b"SDC2";
const VERSION: u64 = 2;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectCiphertextV2 {
    header: Header,
    context_digest: [u8; 32],
    salt: PersonRecordSaltV1,
    ciphertext_and_tag: Vec<u8>,
    bytes: Vec<u8>,
}

impl SubjectCiphertextV2 {
    /// Encrypts one Event field under a salt drawn from the operating system.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::InvalidField`] for a nil person (3) or
    /// epoch zero (5), [`PersonRecordErrorV1::ContextMismatch`] at 3 for an
    /// Event whose entity is not the key's person, the error of an invalid
    /// Event context, field tag, or public header,
    /// [`PersonRecordErrorV1::BoundsExceeded`] at 16 when the encoding exceeds
    /// 256 KiB, and an entropy or encryption error.
    pub fn encrypt(
        key: PersonKeyV1<'_>,
        key_use: SubjectKeyUseV1,
        event: &TimelineEventEnvelopeInputV1,
        public_header: &[u8],
        field_tag: &str,
        plaintext: &[u8],
    ) -> Result<Self, PersonRecordErrorV1> {
        Self::encrypt_with_entropy(
            key,
            key_use,
            event,
            public_header,
            field_tag,
            plaintext,
            getrandom::fill,
        )
    }

    pub(crate) fn encrypt_with_entropy(
        key: PersonKeyV1<'_>,
        key_use: SubjectKeyUseV1,
        event: &TimelineEventEnvelopeInputV1,
        public_header: &[u8],
        field_tag: &str,
        plaintext: &[u8],
        fill: fn(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Self, PersonRecordErrorV1> {
        draw_salt(fill).and_then(|salt| {
            Self::encrypt_with_salt(
                key,
                key_use,
                event,
                public_header,
                field_tag,
                &salt,
                plaintext,
            )
        })
    }

    /// The same salt with another plaintext would repeat a key and nonce, so no
    /// other crate may choose one.
    pub(crate) fn encrypt_with_salt(
        key: PersonKeyV1<'_>,
        key_use: SubjectKeyUseV1,
        event: &TimelineEventEnvelopeInputV1,
        public_header: &[u8],
        field_tag: &str,
        salt: &PersonRecordSaltV1,
        plaintext: &[u8],
    ) -> Result<Self, PersonRecordErrorV1> {
        key.check()?;
        let header = expected_header::<PersonRecordErrorV1>(
            key.person, key.epoch, key_use, event, field_tag,
        )?;
        let context_digest = context_digest::<PersonRecordErrorV1>(event, public_header)?;
        let associated_data = associated_data(&header, &context_digest, salt);
        seal_record(
            key,
            key_use.code(),
            salt,
            associated_data,
            plaintext,
            (DOCUMENT, MAX_SUBJECT_CIPHERTEXT_BYTES),
        )
        .map(|(bytes, ciphertext_and_tag)| Self {
            header,
            context_digest,
            salt: *salt,
            ciphertext_and_tag,
            bytes,
        })
    }

    /// # Errors
    /// Returns the [`PersonRecordErrorV1`] of an invalid Event context, field
    /// tag, or public header, [`PersonRecordErrorV1::ContextMismatch`] at the
    /// first field that differs from its expected value, before anything is
    /// decrypted, and [`PersonRecordErrorV1::AuthenticationFailed`] when the
    /// tag does not verify; no plaintext is released on any error.
    pub fn decrypt(
        &self,
        key: PersonKeyV1<'_>,
        key_use: SubjectKeyUseV1,
        event: &TimelineEventEnvelopeInputV1,
        public_header: &[u8],
        field_tag: &str,
    ) -> Result<Zeroizing<Vec<u8>>, PersonRecordErrorV1> {
        let expected = expected_header::<PersonRecordErrorV1>(
            key.person, key.epoch, key_use, event, field_tag,
        )?;
        if let Some(ordinal) = first_mismatch(&self.header, &expected) {
            return Err(PersonRecordErrorV1::ContextMismatch { ordinal });
        }
        let digest = context_digest::<PersonRecordErrorV1>(event, public_header)?;
        if digest != self.context_digest {
            return Err(PersonRecordErrorV1::ContextMismatch { ordinal: 13 });
        }
        open_record(
            key,
            key_use.code(),
            &self.salt,
            &associated_data(&self.header, &self.context_digest, &self.salt),
            &self.ciphertext_and_tag,
        )
    }

    /// # Errors
    /// Returns the [`PersonRecordErrorV1`] of the first oversized, malformed,
    /// noncanonical, unsupported, or invalid field.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PersonRecordErrorV1> {
        if bytes.len() > MAX_SUBJECT_CIPHERTEXT_BYTES {
            return Err(PersonRecordErrorV1::BoundsExceeded { ordinal: DOCUMENT });
        }
        let mut reader = Reader::<PersonRecordErrorV1>::new(bytes);
        reader.at(DOCUMENT);
        reader.fixed_array(16)?;
        let header = read_header(&mut reader, MAGIC, VERSION)?;
        reader.at(13);
        let context_digest = reader.bytes()?;
        let (salt, ciphertext_and_tag) =
            read_sealed(&mut reader, 14, MAX_SUBJECT_CIPHERTEXT_BYTES)?;
        Ok(Self {
            header,
            context_digest,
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
    pub fn ciphertext_and_tag(&self) -> &[u8] {
        &self.ciphertext_and_tag
    }
}

fn associated_data(
    header: &Header,
    context_digest: &[u8; 32],
    salt: &PersonRecordSaltV1,
) -> Vec<u8> {
    let mut output = header_fields(MAGIC, VERSION, header, context_digest);
    subject_cbor::byte_string(&mut output, salt.as_slice());
    output
}
