//! The CGV1 consent grant payload and its complete clear-policy header.
//!
//! A structurally decoded payload is not an authenticated grant. The host
//! must verify its committed Event and coordinates before restoring policy,
//! and authorize the exact key before reading purpose. This codec neither
//! issues capabilities nor decrypts purpose; locked or destroyed purpose
//! cannot change the clear policy it represents.

use pos_core::{consent::MAX_PURPOSE_BYTES, EntityId};
use thiserror::Error;
use ulid::Ulid;

use crate::strict_cbor::{Reader, StrictCborError};
use crate::subject_cbor;
use crate::subject_ciphertext::{
    SubjectCiphertextErrorV1, SubjectCiphertextV1, MAX_SUBJECT_CIPHERTEXT_BYTES,
};
use crate::subject_key::SubjectKeyUseV1;

/// The complete containing Event payload bound.
pub const MAX_CONSENT_GRANT_BYTES: usize = 262_144;
/// The Event type whose exact payload is CGV1.
pub const CONSENT_GRANTED_V1_EVENT_TYPE: &str = "consent.granted.v1";
const MAGIC: [u8; 4] = *b"CGV1";
const PURPOSE_DIGEST_CONTEXT: &str = "pigloros/consent-grant-purpose/v1";
// Canonical CBOR text of at most 128 UTF-8 bytes has at most a two-byte
// string head; AES-GCM appends its full 16-byte tag.
const MAX_SEALED_PURPOSE_BYTES: usize = MAX_PURPOSE_BYTES + 2 + 16;

/// A closed, payload-free CGV1 failure.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ConsentGrantErrorV1 {
    /// Wrong type, noncanonical CBOR, cardinality or trailing bytes.
    #[error("invalid CGV1 encoding")]
    InvalidEncoding,
    /// The payload or encrypted purpose exceeds its schema bound.
    #[error("CGV1 bound exceeded")]
    BoundsExceeded,
    /// Wrong magic/version, invalid policy, or inconsistent SDC1 context.
    #[error("invalid CGV1 policy or context")]
    InvalidPolicy,
    /// The nested SDC1 envelope is structurally invalid.
    #[error(transparent)]
    Ciphertext(#[from] SubjectCiphertextErrorV1),
}

impl StrictCborError for ConsentGrantErrorV1 {
    fn invalid_encoding(_: u8) -> Self {
        Self::InvalidEncoding
    }

    fn bounds_exceeded(_: u8) -> Self {
        Self::BoundsExceeded
    }
}

/// The clear fields of a grant. These values alone confer no authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsentGrantPolicyV1 {
    /// The non-nil subject and committed Event entity.
    pub subject_id: EntityId,
    /// The non-nil grantee.
    pub grantee_id: EntityId,
    /// The unkeyed digest of the purpose plaintext, see [`consent_purpose_digest`].
    pub purpose_digest: [u8; 32],
    /// The four modality bits.
    pub modalities: u8,
    /// 0 = no floor, 1 = the ADR-026 geographic floor.
    pub min_geo_resolution: u8,
    /// Whether the grant permits a Fork.
    pub fork_permitted: bool,
    /// Whether the grant permits export.
    pub export_permitted: bool,
    /// 0 remains session-only.
    pub retention_days: u16,
    /// 0 remains no expiry.
    pub expiry_secs: u32,
    /// The positive committed logical sequence and first-commit origin sequence.
    pub grant_seq: u64,
}

impl ConsentGrantPolicyV1 {
    /// Encode all twelve clear fields, omitting only encrypted purpose.
    /// Use these exact bytes as SDC1's public header before encryption.
    ///
    /// # Errors
    /// Rejects nil IDs, unknown modality bits, an unsupported geographic
    /// floor, or a zero grant sequence.
    pub fn public_header(&self) -> Result<Vec<u8>, ConsentGrantErrorV1> {
        self.validate().map(|()| encode_header(self))
    }

    fn validate(&self) -> Result<(), ConsentGrantErrorV1> {
        if self.subject_id.inner().to_bytes() == [0; 16]
            || self.grantee_id.inner().to_bytes() == [0; 16]
            || self.modalities & !0x0f != 0
            || self.min_geo_resolution > 1
            || self.grant_seq == 0
        {
            Err(ConsentGrantErrorV1::InvalidPolicy)
        } else {
            Ok(())
        }
    }
}

/// One canonical CGV1 grant payload and its structurally valid SDC1 purpose.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsentGrantPayloadV1 {
    policy: ConsentGrantPolicyV1,
    purpose: SubjectCiphertextV1,
    bytes: Vec<u8>,
}

impl ConsentGrantPayloadV1 {
    /// Construct the exact payload from validated clear policy and ciphertext.
    /// Purpose plaintext must separately be a canonical CBOR text string of
    /// at most 128 UTF-8 bytes; this checks the possible ciphertext length.
    ///
    /// # Errors
    /// Rejects invalid policy, a purpose too short to contain even an empty
    /// CBOR text value, oversized purpose, and a mismatch with the SDC1
    /// subject, origin sequence, use, Event type, schema or field tag.
    pub fn new(
        policy: ConsentGrantPolicyV1,
        purpose: SubjectCiphertextV1,
    ) -> Result<Self, ConsentGrantErrorV1> {
        policy.validate()?;
        if purpose.subject_id() != policy.subject_id
            || purpose.origin_logical_seq() != policy.grant_seq
            || purpose.key_use() != SubjectKeyUseV1::Bootstrap
            || purpose.event_type() != CONSENT_GRANTED_V1_EVENT_TYPE
            || purpose.schema_version() != 1
            || purpose.field_tag() != "purpose"
            || purpose.ciphertext_and_tag().len() < 1 + 16
        {
            return Err(ConsentGrantErrorV1::InvalidPolicy);
        }
        if purpose.ciphertext_and_tag().len() > MAX_SEALED_PURPOSE_BYTES {
            return Err(ConsentGrantErrorV1::BoundsExceeded);
        }
        let mut bytes = vec![0x8d];
        encode_parties(&mut bytes, &policy);
        subject_cbor::byte_string(&mut bytes, purpose.as_bytes());
        encode_permissions(&mut bytes, &policy);
        Ok(Self {
            policy,
            purpose,
            bytes,
        })
    }

    /// Decode exactly one canonical payload without keys or authority access.
    /// No allocation of attacker-selected bytes precedes the payload bound.
    ///
    /// # Errors
    /// Rejects malformed, noncanonical, oversized or inconsistent CGV1/SDC1
    /// fields. Event authentication and purpose plaintext validation remain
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
        let purpose =
            SubjectCiphertextV1::from_bytes(reader.byte_string(MAX_SUBJECT_CIPHERTEXT_BYTES)?)?;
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

    /// The exact canonical containing Event payload.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Every clear field as a twelve-field definite array.
    #[must_use]
    pub fn public_header(&self) -> Vec<u8> {
        encode_header(&self.policy)
    }

    /// The clear policy, which is independent of purpose availability.
    #[must_use]
    pub const fn policy(&self) -> &ConsentGrantPolicyV1 {
        &self.policy
    }

    /// The structurally parsed purpose envelope. This access authenticates
    /// neither the Event nor the purpose and releases no plaintext.
    #[must_use]
    pub const fn encrypted_purpose(&self) -> &SubjectCiphertextV1 {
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

/// The canonical CBOR text string of `purpose`, the exact plaintext that
/// SDC1 encrypts for a grant.
///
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

/// The clear digest of a grant's purpose plaintext.
///
/// It is BLAKE3 key derivation over the subject, the grantee and the
/// canonical CBOR text string of the purpose. It is unkeyed, so a reader of
/// the store can test guessed purposes against it; a reader that decrypts the
/// purpose recomputes it and treats a mismatch as an integrity failure.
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
