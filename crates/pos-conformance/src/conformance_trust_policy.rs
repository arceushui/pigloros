//! The CTP1 conformance trust policy of ADR-062 Revision 8 section 5.2 (K-B, slice G2, #1237).
//!
//! TPS1 trust roots carry no role, so the role-separated roots of the conformance trust seam live
//! in a separate record bound to the TPS1 snapshot it extends. TPS1
//! and the ADR-058 preflight are unchanged. A CTP1 record is the exact deterministic-CBOR array
//!
//! ```text
//! [ "CTP1", 1, policy_id, epoch, previous_policy_digest / null, trust_policy_snapshot_digest,
//!   [evaluator-release public key, ...], [report-signing public key, ...],
//!   [history-signing public key, ...], [trap-reproduction public key, ...],
//!   [non-interference-evidence public key, ...], revocation_set_root / null,
//!   minimum_evaluator_protocol_version, offline_valid_through,
//!   next_operator_public_key / null, operator_signature ]
//! ```
//!
//! Each root list holds 32-byte Ed25519 verifying keys in strictly ascending byte order, and no
//! key is a root of more than one role. A root's key id is the DSSE key id, the BLAKE3 digest of
//! the key. The revocations are one CSN1 set, named by its root node and null when nothing is
//! revoked. `next_operator_public_key`, when present, is the key that signs the next epoch and is
//! a root of no role.
//! `offline_valid_through` is exact `YYYY-MM-DDTHH:MM:SSZ` UTC text. The operator signs the
//! domain `PiglorOS.CTP1.operator-signature.v1\0` followed by the canonical array of the first
//! fifteen fields.

use crate::ConformanceTrustRoleV1;
use ciborium::value::Value;
use ed25519_dalek::{Signature, VerifyingKey};
use std::io::Cursor;

/// Magic of the CTP1 conformance trust policy record.
pub const CONFORMANCE_TRUST_POLICY_MAGIC_V1: &str = "CTP1";
/// Largest encoded CTP1 record (1 MiB, inclusive).
pub const MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1: usize = 1024 * 1024;
/// Most roots in each role's list.
pub const MAX_CONFORMANCE_TRUST_ROOTS_V1: usize = crate::TPS1_MAX_TRUST_ROOTS;

const FIELD_COUNT: u8 = 16;
const MAX_IDENTIFIER_BYTES: usize = 128;
const MAX_SEMANTIC_VERSION_BYTES: usize = 64;
const MAX_NESTING_DEPTH: u8 = 2;
/// The largest list, checked again by `validate`; a longer one is refused before decoding.
const MAX_ARRAY_ITEMS: u64 = MAX_CONFORMANCE_TRUST_ROOTS_V1 as u64;
const OPERATOR_SIGNATURE_DOMAIN_V1: &[u8] = b"PiglorOS.CTP1.operator-signature.v1\0";

/// Closed errors of the CTP1 codec and validator.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ConformanceTrustPolicyContractErrorV1 {
    /// The bytes are malformed, not canonical, trailing, or use a forbidden CBOR item.
    #[error("invalid CTP1 conformance trust policy encoding")]
    InvalidEncoding,
    /// The magic or record version is not CTP1 version 1.
    #[error("unsupported CTP1 conformance trust policy version")]
    UnsupportedSchemaVersion,
    /// A value or the encoded record is outside its bound.
    #[error("CTP1 conformance trust policy field is out of bounds")]
    FieldOutOfBounds,
    /// A root list is not strictly ascending.
    #[error("CTP1 conformance trust policy lists are not canonical")]
    NonCanonicalOrder,
    /// One key is a root of more than one role.
    #[error("CTP1 conformance trust policy key is a root of more than one role")]
    RootRoleConflict,
}

/// One CTP1 conformance trust policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceTrustPolicyV1 {
    pub policy_id: String,
    pub epoch: u64,
    pub previous_policy_digest: Option<[u8; 32]>,
    pub trust_policy_snapshot_digest: [u8; 32],
    pub evaluator_release_roots: Vec<[u8; 32]>,
    pub report_signing_roots: Vec<[u8; 32]>,
    pub history_signing_roots: Vec<[u8; 32]>,
    pub trap_reproduction_roots: Vec<[u8; 32]>,
    pub non_interference_evidence_roots: Vec<[u8; 32]>,
    /// The root node of the CSN1 revocation set, or `None` when nothing is revoked.
    pub revocation_set_root: Option<[u8; 32]>,
    /// The lowest admitted evaluator protocol version. The publication store refuses a report
    /// whose signed evaluator release carries a lower protocol version, when publishing and
    /// when verifying. The trust admission port itself receives no version.
    pub minimum_evaluator_protocol_version: String,
    pub offline_valid_through: String,
    /// The operator key that signs the next epoch, when the operator key is handed over.
    pub next_operator_public_key: Option<[u8; 32]>,
    pub operator_signature: [u8; 64],
}

impl ConformanceTrustPolicyV1 {
    /// The roots of `role`.
    #[must_use]
    pub fn roots(&self, role: ConformanceTrustRoleV1) -> &[[u8; 32]] {
        match role {
            ConformanceTrustRoleV1::EvaluatorRelease => &self.evaluator_release_roots,
            ConformanceTrustRoleV1::ReportSigning => &self.report_signing_roots,
            ConformanceTrustRoleV1::HistorySigning => &self.history_signing_roots,
            ConformanceTrustRoleV1::TrapReproduction => &self.trap_reproduction_roots,
            ConformanceTrustRoleV1::NonInterferenceEvidence => {
                &self.non_interference_evidence_roots
            }
        }
    }

    /// Validate every bound, list order and the role separation of the roots.
    ///
    /// # Errors
    /// Returns the closed error of the first violation.
    pub fn validate(&self) -> Result<(), ConformanceTrustPolicyContractErrorV1> {
        let roots = ConformanceTrustRoleV1::ALL.map(|role| self.roots(role));
        let next = self.next_operator_public_key;
        if !crate::identifier(&self.policy_id, MAX_IDENTIFIER_BYTES)
            || self.epoch == 0
            || roots
                .iter()
                .any(|list| list.len() > MAX_CONFORMANCE_TRUST_ROOTS_V1)
            || roots
                .iter()
                .flat_map(|list| list.iter())
                .chain(&next)
                .any(|key| VerifyingKey::from_bytes(key).is_err())
            || !crate::semantic_version(
                &self.minimum_evaluator_protocol_version,
                MAX_SEMANTIC_VERSION_BYTES,
                None,
            )
            || crate::parse_offline_valid_through_v1(&self.offline_valid_through).is_err()
        {
            return Err(ConformanceTrustPolicyContractErrorV1::FieldOutOfBounds);
        }
        if !roots.iter().all(|list| crate::strictly_ordered(list)) {
            return Err(ConformanceTrustPolicyContractErrorV1::NonCanonicalOrder);
        }
        let shared = roots.iter().enumerate().any(|(index, list)| {
            list.iter().any(|key| {
                roots[index + 1..]
                    .iter()
                    .any(|later| later.binary_search(key).is_ok())
            })
        });
        if shared || next.is_some_and(|key| self.holds_root(&key)) {
            return Err(ConformanceTrustPolicyContractErrorV1::RootRoleConflict);
        }
        Ok(())
    }

    /// Whether `key` is a root of any role.
    pub(crate) fn holds_root(&self, key: &[u8; 32]) -> bool {
        ConformanceTrustRoleV1::ALL
            .iter()
            .any(|role| self.roots(*role).binary_search(key).is_ok())
    }

    /// The exact Ed25519 message the operator signs: the domain, then the canonical array of
    /// fields 0 through 14.
    ///
    /// # Errors
    /// Returns the validation error when the policy is invalid.
    pub fn operator_signature_message_v1(
        &self,
    ) -> Result<Vec<u8>, ConformanceTrustPolicyContractErrorV1> {
        self.validate().map(|()| {
            let mut message = OPERATOR_SIGNATURE_DOMAIN_V1.to_vec();
            self.encode_into(&mut message, FIELD_COUNT - 1);
            message
        })
    }

    /// Whether the operator signature verifies under `operator_key`.
    #[must_use]
    pub fn has_operator_signature(&self, operator_key: &VerifyingKey) -> bool {
        self.operator_signature_message_v1().is_ok_and(|message| {
            operator_key
                .verify_strict(&message, &Signature::from_bytes(&self.operator_signature))
                .is_ok()
        })
    }

    /// Encode the policy as its canonical CTP1 bytes.
    ///
    /// # Errors
    /// Returns the validation error when the policy is invalid.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, ConformanceTrustPolicyContractErrorV1> {
        self.validate().map(|()| {
            let mut bytes = Vec::new();
            self.encode_into(&mut bytes, FIELD_COUNT);
            bytes
        })
    }

    /// Decode and validate exact canonical CTP1 bytes.
    ///
    /// # Errors
    /// Returns the closed error for oversized, malformed, non-canonical or invalid records.
    pub fn from_canonical_cbor(
        bytes: &[u8],
    ) -> Result<Self, ConformanceTrustPolicyContractErrorV1> {
        if bytes.len() > MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1 {
            return Err(ConformanceTrustPolicyContractErrorV1::FieldOutOfBounds);
        }
        crate::preflight_array_cbor(bytes, MAX_NESTING_DEPTH, MAX_ARRAY_ITEMS, true).map_err(
            |error| match error {
                crate::CborPreflightError::InvalidEncoding => {
                    ConformanceTrustPolicyContractErrorV1::InvalidEncoding
                }
                crate::CborPreflightError::FieldOutOfBounds => {
                    ConformanceTrustPolicyContractErrorV1::FieldOutOfBounds
                }
            },
        )?;
        let value: Value = ciborium::from_reader(Cursor::new(bytes))
            .map_err(|_| ConformanceTrustPolicyContractErrorV1::InvalidEncoding)?;
        let policy = decode_policy(value)?;
        if policy.to_canonical_cbor()? == bytes {
            Ok(policy)
        } else {
            Err(ConformanceTrustPolicyContractErrorV1::InvalidEncoding)
        }
    }

    /// Write the first `fields` fields as one canonical array.
    fn encode_into(&self, out: &mut Vec<u8>, fields: u8) {
        head(out, 4, u64::from(fields));
        text(out, CONFORMANCE_TRUST_POLICY_MAGIC_V1);
        head(out, 0, 1);
        text(out, &self.policy_id);
        head(out, 0, self.epoch);
        optional_byte_string(out, self.previous_policy_digest);
        byte_string(out, &self.trust_policy_snapshot_digest);
        for role in ConformanceTrustRoleV1::ALL {
            let list = self.roots(role);
            head(out, 4, list.len() as u64);
            for value in list {
                byte_string(out, value);
            }
        }
        optional_byte_string(out, self.revocation_set_root);
        text(out, &self.minimum_evaluator_protocol_version);
        text(out, &self.offline_valid_through);
        optional_byte_string(out, self.next_operator_public_key);
        if fields == FIELD_COUNT {
            byte_string(out, &self.operator_signature);
        }
    }
}

/// Write one shortest-form CBOR head.
fn head(out: &mut Vec<u8>, major: u8, value: u64) {
    let be = value.to_be_bytes();
    let (additional, width) = match value {
        0..=23 => (be[7], 0),
        24..=0xff => (24, 1),
        0x100..=0xffff => (25, 2),
        0x1_0000..=0xffff_ffff => (26, 4),
        _ => (27, 8),
    };
    out.push((major << 5) + additional);
    out.extend_from_slice(&be[8 - width..]);
}

fn text(out: &mut Vec<u8>, value: &str) {
    head(out, 3, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

fn byte_string(out: &mut Vec<u8>, value: &[u8]) {
    head(out, 2, value.len() as u64);
    out.extend_from_slice(value);
}

/// Write a 32-byte string, or null when there is none.
fn optional_byte_string(out: &mut Vec<u8>, value: Option<[u8; 32]>) {
    match value {
        Some(value) => byte_string(out, &value),
        None => out.push(0xf6),
    }
}

fn decode_policy(
    value: Value,
) -> Result<ConformanceTrustPolicyV1, ConformanceTrustPolicyContractErrorV1> {
    let fields: [Value; FIELD_COUNT as usize] = into_array(value)?
        .try_into()
        .map_err(|_| ConformanceTrustPolicyContractErrorV1::InvalidEncoding)?;
    let [magic, version, policy_id, epoch, previous, rest @ ..] = fields;
    let [snapshot, evaluator_roots, report_roots, history_roots, trap_roots, rest @ ..] = rest;
    let [evidence_roots, revocation_root, minimum_version, valid_through, rest @ ..] = rest;
    let [next_operator, signature] = rest;
    if into_text(magic)? != CONFORMANCE_TRUST_POLICY_MAGIC_V1 || uint(&version)? != 1 {
        return Err(ConformanceTrustPolicyContractErrorV1::UnsupportedSchemaVersion);
    }
    Ok(ConformanceTrustPolicyV1 {
        policy_id: into_text(policy_id)?,
        epoch: uint(&epoch)?,
        previous_policy_digest: into_optional(previous)?,
        trust_policy_snapshot_digest: into_fixed(snapshot)?,
        evaluator_release_roots: into_digests(evaluator_roots)?,
        report_signing_roots: into_digests(report_roots)?,
        history_signing_roots: into_digests(history_roots)?,
        trap_reproduction_roots: into_digests(trap_roots)?,
        non_interference_evidence_roots: into_digests(evidence_roots)?,
        revocation_set_root: into_optional(revocation_root)?,
        minimum_evaluator_protocol_version: into_text(minimum_version)?,
        offline_valid_through: into_text(valid_through)?,
        next_operator_public_key: into_optional(next_operator)?,
        operator_signature: into_fixed(signature)?,
    })
}

fn into_optional(value: Value) -> Result<Option<[u8; 32]>, ConformanceTrustPolicyContractErrorV1> {
    match value {
        Value::Null => Ok(None),
        value => into_fixed(value).map(Some),
    }
}

fn into_array(value: Value) -> Result<Vec<Value>, ConformanceTrustPolicyContractErrorV1> {
    match value {
        Value::Array(values) => Ok(values),
        _ => Err(ConformanceTrustPolicyContractErrorV1::InvalidEncoding),
    }
}

fn into_text(value: Value) -> Result<String, ConformanceTrustPolicyContractErrorV1> {
    match value {
        Value::Text(text) => Ok(text),
        _ => Err(ConformanceTrustPolicyContractErrorV1::InvalidEncoding),
    }
}

fn uint(value: &Value) -> Result<u64, ConformanceTrustPolicyContractErrorV1> {
    match value {
        Value::Integer(integer) => u64::try_from(*integer)
            .map_err(|_| ConformanceTrustPolicyContractErrorV1::InvalidEncoding),
        _ => Err(ConformanceTrustPolicyContractErrorV1::InvalidEncoding),
    }
}

fn into_fixed<const N: usize>(
    value: Value,
) -> Result<[u8; N], ConformanceTrustPolicyContractErrorV1> {
    match value {
        Value::Bytes(bytes) => bytes
            .try_into()
            .map_err(|_| ConformanceTrustPolicyContractErrorV1::InvalidEncoding),
        _ => Err(ConformanceTrustPolicyContractErrorV1::InvalidEncoding),
    }
}

fn into_digests(value: Value) -> Result<Vec<[u8; 32]>, ConformanceTrustPolicyContractErrorV1> {
    into_array(value)?.into_iter().map(into_fixed).collect()
}
