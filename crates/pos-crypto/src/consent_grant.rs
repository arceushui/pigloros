use pos_core::{consent::MAX_PURPOSE_BYTES, ConsentGrantPolicyV1, EntityId};
use thiserror::Error;
use ulid::Ulid;

use crate::person_record::PersonRecordErrorV1;
use crate::strict_cbor::{Reader, StrictCborError};
use crate::subject_cbor;
use crate::subject_ciphertext::{
    SubjectCiphertextErrorV1, SubjectCiphertextV1, SubjectCiphertextV2,
    MAX_SUBJECT_CIPHERTEXT_BYTES,
};
use crate::subject_key::SubjectKeyUseV1;

pub const MAX_CONSENT_GRANT_BYTES: usize = 262_144;
pub const CONSENT_GRANTED_V1_EVENT_TYPE: &str = "consent.granted.v1";
const MAGIC: [u8; 4] = *b"CGV1";
/// The definite array head, the four-byte string head and the magic of the
/// purpose form under a host-held key.
const PERSON_PURPOSE_PREFIX: &[u8] = b"\x90\x44SDC2";
const PURPOSE_DIGEST_CONTEXT: &str = "pigloros/consent-grant-purpose/v1";
// Canonical CBOR text of at most 128 UTF-8 bytes has at most a two-byte
// string head; AES-GCM appends its full 16-byte tag.
const MAX_SEALED_PURPOSE_BYTES: usize = MAX_PURPOSE_BYTES + 2 + 16;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ConsentGrantErrorV1 {
    #[error("invalid CGV1 encoding")]
    InvalidEncoding,
    #[error("CGV1 bound exceeded")]
    BoundsExceeded,
    #[error("invalid CGV1 policy or context")]
    InvalidPolicy,
    #[error(transparent)]
    Ciphertext(#[from] SubjectCiphertextErrorV1),
    #[error(transparent)]
    PersonCiphertext(#[from] PersonRecordErrorV1),
}

impl StrictCborError for ConsentGrantErrorV1 {
    fn invalid_encoding(_: u8) -> Self {
        Self::InvalidEncoding
    }

    fn bounds_exceeded(_: u8) -> Self {
        Self::BoundsExceeded
    }
}

/// # Errors
/// Rejects nil IDs, unknown modality bits, an unsupported geographic
/// floor, or a zero grant sequence.
pub fn consent_policy_public_header(
    policy: &ConsentGrantPolicyV1,
) -> Result<Vec<u8>, ConsentGrantErrorV1> {
    validate_policy(policy).map(|()| encode_header(policy))
}

fn validate_policy(policy: &ConsentGrantPolicyV1) -> Result<(), ConsentGrantErrorV1> {
    policy
        .validate()
        .map_err(|_| ConsentGrantErrorV1::InvalidPolicy)
}

/// The encrypted purpose of one consent grant, under the key of its writer.
///
/// The two forms are told apart by their magic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConsentPurposeCiphertextV1 {
    /// `SDC1`, under a subkey of an owner signing store's subject key.
    Owner(SubjectCiphertextV1),
    /// `SDC2`, under the person key that the host holds.
    Person(SubjectCiphertextV2),
}

/// The fields of either form that bind it to its grant.
struct BoundPurposeV1<'a> {
    subject_id: EntityId,
    origin_logical_seq: u64,
    key_use: SubjectKeyUseV1,
    event_type: &'a str,
    schema_version: u32,
    field_tag: &'a str,
    sealed_len: usize,
    bytes: &'a [u8],
}

impl ConsentPurposeCiphertextV1 {
    fn from_bytes(bytes: &[u8]) -> Result<Self, ConsentGrantErrorV1> {
        if bytes.starts_with(PERSON_PURPOSE_PREFIX) {
            Ok(Self::Person(SubjectCiphertextV2::from_bytes(bytes)?))
        } else {
            Ok(Self::Owner(SubjectCiphertextV1::from_bytes(bytes)?))
        }
    }

    fn bound(&self) -> BoundPurposeV1<'_> {
        match self {
            Self::Owner(purpose) => BoundPurposeV1 {
                subject_id: purpose.subject_id(),
                origin_logical_seq: purpose.origin_logical_seq(),
                key_use: purpose.key_use(),
                event_type: purpose.event_type(),
                schema_version: purpose.schema_version(),
                field_tag: purpose.field_tag(),
                sealed_len: purpose.ciphertext_and_tag().len(),
                bytes: purpose.as_bytes(),
            },
            Self::Person(purpose) => BoundPurposeV1 {
                subject_id: purpose.subject_id(),
                origin_logical_seq: purpose.origin_logical_seq(),
                key_use: purpose.key_use(),
                event_type: purpose.event_type(),
                schema_version: purpose.schema_version(),
                field_tag: purpose.field_tag(),
                sealed_len: purpose.ciphertext_and_tag().len(),
                bytes: purpose.as_bytes(),
            },
        }
    }
}

fn validate_purpose(
    policy: &ConsentGrantPolicyV1,
    purpose: &BoundPurposeV1<'_>,
) -> Result<(), ConsentGrantErrorV1> {
    let grant = (policy.subject_id, policy.grant_seq);
    if (purpose.subject_id, purpose.origin_logical_seq) != grant
        || purpose.key_use != SubjectKeyUseV1::Bootstrap
        || purpose.event_type != CONSENT_GRANTED_V1_EVENT_TYPE
        || purpose.schema_version != 1
        || purpose.field_tag != "purpose"
        || purpose.sealed_len < 1 + 16
    {
        return Err(ConsentGrantErrorV1::InvalidPolicy);
    }
    if purpose.sealed_len > MAX_SEALED_PURPOSE_BYTES {
        return Err(ConsentGrantErrorV1::BoundsExceeded);
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsentGrantPayloadV1 {
    policy: ConsentGrantPolicyV1,
    purpose: ConsentPurposeCiphertextV1,
    bytes: Vec<u8>,
}

impl ConsentGrantPayloadV1 {
    /// # Errors
    /// Rejects invalid policy, a purpose too short to contain even an empty
    /// CBOR text value, oversized purpose, and a mismatch with the subject,
    /// origin sequence, use, Event type, schema or field tag of either
    /// purpose form.
    pub fn new(
        policy: ConsentGrantPolicyV1,
        purpose: ConsentPurposeCiphertextV1,
    ) -> Result<Self, ConsentGrantErrorV1> {
        validate_policy(&policy)?;
        let bound = purpose.bound();
        validate_purpose(&policy, &bound)?;
        let mut bytes = vec![0x8d];
        encode_parties(&mut bytes, &policy);
        subject_cbor::byte_string(&mut bytes, bound.bytes);
        encode_permissions(&mut bytes, &policy);
        Ok(Self {
            policy,
            purpose,
            bytes,
        })
    }

    /// # Errors
    /// Rejects malformed, noncanonical, oversized or inconsistent CGV1, SDC1
    /// or SDC2 fields. Event authentication and purpose plaintext validation remain
    /// the consuming host's responsibility.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ConsentGrantErrorV1> {
        if bytes.len() > MAX_CONSENT_GRANT_BYTES {
            return Err(ConsentGrantErrorV1::BoundsExceeded);
        }
        let mut reader = Reader::<ConsentGrantErrorV1>::new(bytes);
        reader.fixed_array(13)?;
        if reader.bytes::<4>()? != MAGIC || reader.unsigned()? != 1 {
            return Err(ConsentGrantErrorV1::InvalidPolicy);
        }
        let subject_id = EntityId::from_ulid(Ulid::from_bytes(reader.bytes()?));
        let grantee_id = EntityId::from_ulid(Ulid::from_bytes(reader.bytes()?));
        let purpose_digest = reader.bytes::<32>()?;
        let purpose = ConsentPurposeCiphertextV1::from_bytes(
            reader.byte_string(MAX_SUBJECT_CIPHERTEXT_BYTES)?,
        )?;
        let policy = ConsentGrantPolicyV1 {
            subject_id,
            grantee_id,
            purpose_digest,
            modalities: u8::try_from(reader.unsigned()?)
                .map_err(|_| ConsentGrantErrorV1::InvalidPolicy)?,
            min_geo_resolution: u8::try_from(reader.unsigned()?)
                .map_err(|_| ConsentGrantErrorV1::InvalidPolicy)?,
            fork_permitted: reader.boolean()?,
            export_permitted: reader.boolean()?,
            retention_days: u16::try_from(reader.unsigned()?)
                .map_err(|_| ConsentGrantErrorV1::InvalidPolicy)?,
            expiry_secs: u32::try_from(reader.unsigned()?)
                .map_err(|_| ConsentGrantErrorV1::InvalidPolicy)?,
            grant_seq: reader.unsigned()?,
        };
        reader.finish()?;
        Self::new(policy, purpose)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn public_header(&self) -> Vec<u8> {
        encode_header(&self.policy)
    }

    #[must_use]
    pub const fn policy(&self) -> &ConsentGrantPolicyV1 {
        &self.policy
    }

    #[must_use]
    pub const fn encrypted_purpose(&self) -> &ConsentPurposeCiphertextV1 {
        &self.purpose
    }
}

fn encode_header(policy: &ConsentGrantPolicyV1) -> Vec<u8> {
    let mut bytes = vec![0x8c];
    encode_parties(&mut bytes, policy);
    encode_permissions(&mut bytes, policy);
    bytes
}

fn encode_parties(bytes: &mut Vec<u8>, policy: &ConsentGrantPolicyV1) {
    subject_cbor::byte_string(bytes, &MAGIC);
    subject_cbor::unsigned(bytes, 1);
    subject_cbor::byte_string(bytes, &policy.subject_id.inner().to_bytes());
    subject_cbor::byte_string(bytes, &policy.grantee_id.inner().to_bytes());
    subject_cbor::byte_string(bytes, &policy.purpose_digest);
}

fn encode_permissions(bytes: &mut Vec<u8>, policy: &ConsentGrantPolicyV1) {
    subject_cbor::unsigned(bytes, u64::from(policy.modalities));
    subject_cbor::unsigned(bytes, u64::from(policy.min_geo_resolution));
    bytes.push(if policy.fork_permitted { 0xf5 } else { 0xf4 });
    bytes.push(if policy.export_permitted { 0xf5 } else { 0xf4 });
    subject_cbor::unsigned(bytes, u64::from(policy.retention_days));
    subject_cbor::unsigned(bytes, u64::from(policy.expiry_secs));
    subject_cbor::unsigned(bytes, policy.grant_seq);
}

/// # Errors
/// Rejects a purpose over the 128 UTF-8 byte bound.
pub fn consent_purpose_plaintext(purpose: &str) -> Result<Vec<u8>, ConsentGrantErrorV1> {
    if purpose.len() > MAX_PURPOSE_BYTES {
        return Err(ConsentGrantErrorV1::BoundsExceeded);
    }
    let mut bytes = Vec::new();
    subject_cbor::text(&mut bytes, purpose);
    Ok(bytes)
}

#[must_use]
pub fn consent_purpose_digest(
    subject_id: EntityId,
    grantee_id: EntityId,
    purpose_plaintext: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(PURPOSE_DIGEST_CONTEXT);
    hasher.update(&subject_id.inner().to_bytes());
    hasher.update(&grantee_id.inner().to_bytes());
    hasher.update(purpose_plaintext);
    *hasher.finalize().as_bytes()
}
