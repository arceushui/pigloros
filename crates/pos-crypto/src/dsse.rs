use crate::jcs::JsonV1;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};

pub const IN_TOTO_PAYLOAD_TYPE_V1: &str = "application/vnd.in-toto+json";

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DsseParseErrorV1 {
    #[error("DSSE envelope exceeds its byte bound")]
    Oversized,
    #[error("DSSE envelope is not one canonical single-signature envelope")]
    Malformed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DsseSignatureErrorV1 {
    #[error("DSSE key id does not name the verifying key")]
    KeyIdMismatch,
    #[error("DSSE signature does not verify over the PAE")]
    InvalidSignature,
}

#[must_use]
pub fn pae_v1(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(payload_type.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload);
    out
}

#[must_use]
pub fn key_id_v1(key: &VerifyingKey) -> [u8; 32] {
    *blake3::hash(key.as_bytes()).as_bytes()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DsseEnvelopeV1 {
    payload_type: String,
    payload: Vec<u8>,
    key_id: [u8; 32],
    signature: [u8; 64],
}

impl DsseEnvelopeV1 {
    #[must_use]
    pub fn sign(payload_type: &str, payload: Vec<u8>, key: &SigningKey) -> Self {
        let signature = key.sign(&pae_v1(payload_type, &payload)).to_bytes();
        Self {
            payload_type: payload_type.to_owned(),
            payload,
            key_id: key_id_v1(&key.verifying_key()),
            signature,
        }
    }

    #[must_use]
    pub fn to_canonical_json(&self) -> Vec<u8> {
        JsonV1::object([
            ("payload", JsonV1::Text(STANDARD.encode(&self.payload))),
            ("payloadType", JsonV1::text(&self.payload_type)),
            (
                "signatures",
                JsonV1::Array(vec![JsonV1::object([
                    (
                        "keyid",
                        JsonV1::Text(blake3::Hash::from_bytes(self.key_id).to_hex().to_string()),
                    ),
                    ("sig", JsonV1::Text(STANDARD.encode(self.signature))),
                ])]),
            ),
        ])
        .canonical()
    }

    /// # Errors
    /// Returns [`DsseParseErrorV1::Oversized`] before parsing when `bytes` is longer than
    /// `max_bytes`, and [`DsseParseErrorV1::Malformed`] for any other envelope that is not the
    /// exact canonical encoding of one single-signature envelope.
    pub fn from_canonical_json(bytes: &[u8], max_bytes: usize) -> Result<Self, DsseParseErrorV1> {
        if bytes.len() > max_bytes {
            return Err(DsseParseErrorV1::Oversized);
        }
        JsonV1::parse_canonical(bytes)
            .and_then(Self::from_value)
            .filter(|envelope| envelope.to_canonical_json() == bytes)
            .ok_or(DsseParseErrorV1::Malformed)
    }

    fn from_value(value: JsonV1) -> Option<Self> {
        let [payload, payload_type, signatures] =
            value.into_members(["payload", "payloadType", "signatures"])?;
        let [signature]: [JsonV1; 1] = signatures.into_array()?.try_into().ok()?;
        let [key_id, signature] = signature.into_members(["keyid", "sig"])?;
        Some(Self {
            payload_type: payload_type.into_text()?,
            payload: decode_base64(payload)?,
            key_id: *blake3::Hash::from_hex(key_id.into_text()?).ok()?.as_bytes(),
            signature: decode_base64(signature)?.try_into().ok()?,
        })
    }

    #[must_use]
    pub fn has_payload_type(&self, payload_type: &str) -> bool {
        self.payload_type == payload_type
    }

    #[must_use]
    pub const fn payload(&self) -> &[u8] {
        self.payload.as_slice()
    }

    #[must_use]
    pub const fn key_id(&self) -> &[u8; 32] {
        &self.key_id
    }

    /// # Errors
    /// Returns [`DsseSignatureErrorV1::KeyIdMismatch`] when the key id is not the BLAKE3 digest
    /// of `key`, and [`DsseSignatureErrorV1::InvalidSignature`] when the signature does not
    /// verify strictly over the PAE.
    pub fn verify(&self, key: &VerifyingKey) -> Result<(), DsseSignatureErrorV1> {
        if key_id_v1(key) != self.key_id {
            return Err(DsseSignatureErrorV1::KeyIdMismatch);
        }
        key.verify_strict(
            &pae_v1(&self.payload_type, &self.payload),
            &Signature::from_bytes(&self.signature),
        )
        .map_err(|_| DsseSignatureErrorV1::InvalidSignature)
    }
}

fn decode_base64(value: JsonV1) -> Option<Vec<u8>> {
    value
        .into_text()
        .and_then(|text| STANDARD.decode(text).ok())
}
