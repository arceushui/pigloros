//! Authenticated canonical CBOR fixture executor declarations (`FED1`).
//!
//! Decodes and verifies the `FED1` record independently against a caller-pinned
//! `TrustPolicyOperatorAnchor` and the authenticated `TPS1` and `SIM1` digests.

use ciborium::value::Value;

use crate::evaluator::FixtureExecutorV1;
use crate::evaluator_protocol::{
    array, array_values, decode_canonical_with_limit, encode_with_limit, fixed_bytes, text, uint,
    valid_identifier, valid_semantic_version, ProtocolError, SubjectAdapterKind,
};
use crate::profile::ProviderKey;
use crate::signed_bundle::TrustPolicyOperatorAnchor;

/// Maximum encoded byte length of a `FED1` document (1 MiB).
pub const MAX_DECLARATION_BYTES: usize = 1_048_576;

const MAX_EXECUTORS: usize = 64;
const MAX_CAPABILITIES: usize = 256;
const FAMILY_COUNT: usize = 7;
const SELF_DIGEST_DOMAIN: &[u8] = b"PiglorOS.FED1.self-digest.v1\0";
const OPERATOR_SIGNATURE_DOMAIN: &[u8] = b"PiglorOS.FED1.operator-signature.v1\0";

/// Closed `FED1` decoding and authentication failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ExecutorDeclarationError {
    /// Canonical CBOR decoding failed.
    #[error("executor declaration encoding is invalid")]
    InvalidEncoding,
    /// Tag or schema version is not supported.
    #[error("executor declaration version is unsupported")]
    UnsupportedVersion,
    /// A document, list, identifier, version, code, or digest violated its bound.
    #[error("executor declaration field exceeds its bound")]
    FieldOutOfBounds,
    /// Executors or capabilities were not strictly ascending in bytewise order.
    #[error("executor declaration entries are not in canonical order")]
    NonCanonicalOrder,
    /// The `FED1` self-digest did not match its canonical unsigned fields.
    #[error("executor declaration digest is invalid")]
    DigestMismatch,
    /// The Ed25519 operator signature failed strict verification.
    #[error("executor declaration signature is invalid")]
    SignatureInvalid,
    /// The authenticated `TPS1` or `SIM1` digest did not match the declaration.
    #[error("executor declaration does not match the evaluation authority")]
    AuthorityMismatch,
}

impl From<ProtocolError> for ExecutorDeclarationError {
    fn from(value: ProtocolError) -> Self {
        match value {
            ProtocolError::UnsupportedVersion => Self::UnsupportedVersion,
            ProtocolError::FieldOutOfBounds => Self::FieldOutOfBounds,
            ProtocolError::NonCanonicalOrder => Self::NonCanonicalOrder,
            ProtocolError::DigestMismatch => Self::DigestMismatch,
            ProtocolError::InvalidEncoding => Self::InvalidEncoding,
        }
    }
}

/// Verified `FED1` executor declarations bound to one `TPS1` and one `SIM1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedExecutorDeclarations {
    /// Authenticated `TPS1` raw BLAKE3-256 digest.
    pub trust_policy_digest: [u8; 32],
    /// Admitted `SIM1` manifest BLAKE3-256 digest.
    pub sim1_digest: [u8; 32],
    /// Verified executor declarations in canonical wire order.
    pub executors: Vec<FixtureExecutorV1>,
    /// Verified `FED1` self-digest.
    pub self_digest: [u8; 32],
}

/// Decode, validate, and authenticate canonical CBOR `FED1` bytes.
///
/// # Errors
/// Returns a closed [`ExecutorDeclarationError`] when the input is malformed,
/// noncanonical, out of bounds, unsigned by `operator`, or bound to a different
/// `TPS1` or `SIM1` digest.
pub fn decode_and_verify(
    bytes: &[u8],
    operator: &TrustPolicyOperatorAnchor,
    expected_trust_policy_digest: [u8; 32],
    expected_sim1_digest: [u8; 32],
) -> Result<VerifiedExecutorDeclarations, ExecutorDeclarationError> {
    let value = decode_canonical_with_limit(bytes, MAX_DECLARATION_BYTES)?;
    let fields = array(&value, 7)?;
    if text(&fields[0])? != "FED1" || uint(&fields[1])? != 1 {
        return Err(ExecutorDeclarationError::UnsupportedVersion);
    }
    let trust_policy_digest = nonzero_digest(&fields[2])?;
    let sim1_digest = nonzero_digest(&fields[3])?;
    let executors = decode_executors(&fields[4])?;
    let self_digest = nonzero_digest(&fields[5])?;
    let operator_signature = fixed_bytes::<64>(&fields[6])?;

    let unsigned = Value::Array(fields[..5].to_vec());
    encode_with_limit(&unsigned, MAX_DECLARATION_BYTES)
        .map_err(ExecutorDeclarationError::from)
        .and_then(|unsigned_bytes| {
            if compute_self_digest(&unsigned_bytes) != self_digest {
                return Err(ExecutorDeclarationError::DigestMismatch);
            }
            let message = signature_message(self_digest);
            if !operator.verify_strict(&message, &operator_signature) {
                return Err(ExecutorDeclarationError::SignatureInvalid);
            }
            if trust_policy_digest != expected_trust_policy_digest
                || sim1_digest != expected_sim1_digest
            {
                return Err(ExecutorDeclarationError::AuthorityMismatch);
            }
            Ok(VerifiedExecutorDeclarations {
                trust_policy_digest,
                sim1_digest,
                executors,
                self_digest,
            })
        })
}

fn decode_executors(value: &Value) -> Result<Vec<FixtureExecutorV1>, ExecutorDeclarationError> {
    let items = array_values(value)?;
    if items.is_empty() || items.len() > MAX_EXECUTORS {
        return Err(ExecutorDeclarationError::FieldOutOfBounds);
    }
    let mut executors = Vec::with_capacity(items.len());
    for item in items {
        let executor = decode_executor(item)?;
        if executors
            .last()
            .is_some_and(|previous| executor_order_key(previous) >= executor_order_key(&executor))
        {
            return Err(ExecutorDeclarationError::NonCanonicalOrder);
        }
        executors.push(executor);
    }
    Ok(executors)
}

fn decode_executor(value: &Value) -> Result<FixtureExecutorV1, ExecutorDeclarationError> {
    let fields = array(value, 8)?;
    let provider_id = decode_identifier(&fields[0])?;
    let contract_version = decode_semver(&fields[1])?;
    let abi_major =
        u16::try_from(uint(&fields[2])?).map_err(|_| ExecutorDeclarationError::FieldOutOfBounds)?;
    let abi_minor =
        u16::try_from(uint(&fields[3])?).map_err(|_| ExecutorDeclarationError::FieldOutOfBounds)?;
    let subject_adapter = SubjectAdapterKind::from_code(uint(&fields[4])?)
        .ok_or(ExecutorDeclarationError::FieldOutOfBounds)?;
    let schema_digests = decode_schema_digests(&fields[5])?;
    let implementation_digest = nonzero_digest(&fields[6])?;
    let capability_ids = decode_capabilities(&fields[7])?;
    Ok(FixtureExecutorV1 {
        provider: ProviderKey {
            provider_id,
            contract_version,
            abi_major,
            abi_minor,
        },
        subject_adapter,
        schema_digests,
        implementation_digest,
        capability_ids,
    })
}

fn decode_identifier(value: &Value) -> Result<String, ExecutorDeclarationError> {
    let raw = text(value)?;
    if valid_identifier(raw) {
        Ok(raw.to_owned())
    } else {
        Err(ExecutorDeclarationError::FieldOutOfBounds)
    }
}

fn decode_semver(value: &Value) -> Result<String, ExecutorDeclarationError> {
    let raw = text(value)?;
    if valid_semantic_version(raw, None) {
        Ok(raw.to_owned())
    } else {
        Err(ExecutorDeclarationError::FieldOutOfBounds)
    }
}

fn decode_schema_digests(
    value: &Value,
) -> Result<[[u8; 32]; FAMILY_COUNT], ExecutorDeclarationError> {
    let items = array(value, FAMILY_COUNT)?;
    let mut digests = [[0; 32]; FAMILY_COUNT];
    for (slot, item) in digests.iter_mut().zip(items) {
        *slot = nonzero_digest(item)?;
    }
    Ok(digests)
}

fn decode_capabilities(value: &Value) -> Result<Vec<String>, ExecutorDeclarationError> {
    let items = array_values(value)?;
    if items.len() > MAX_CAPABILITIES {
        return Err(ExecutorDeclarationError::FieldOutOfBounds);
    }
    let mut capabilities = Vec::with_capacity(items.len());
    for item in items {
        let capability = decode_identifier(item)?;
        if capabilities
            .last()
            .is_some_and(|previous: &String| previous.as_bytes() >= capability.as_bytes())
        {
            return Err(ExecutorDeclarationError::NonCanonicalOrder);
        }
        capabilities.push(capability);
    }
    Ok(capabilities)
}

fn nonzero_digest(value: &Value) -> Result<[u8; 32], ExecutorDeclarationError> {
    let digest = fixed_bytes::<32>(value)?;
    if digest == [0; 32] {
        Err(ExecutorDeclarationError::FieldOutOfBounds)
    } else {
        Ok(digest)
    }
}

const fn executor_order_key(executor: &FixtureExecutorV1) -> (&[u8], &[u8], u16, u16, u64) {
    (
        executor.provider.provider_id.as_bytes(),
        executor.provider.contract_version.as_bytes(),
        executor.provider.abi_major,
        executor.provider.abi_minor,
        executor.subject_adapter.code(),
    )
}

fn compute_self_digest(unsigned_cbor: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SELF_DIGEST_DOMAIN);
    hasher.update(unsigned_cbor);
    *hasher.finalize().as_bytes()
}

fn signature_message(self_digest: [u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(OPERATOR_SIGNATURE_DOMAIN.len() + 32);
    message.extend_from_slice(OPERATOR_SIGNATURE_DOMAIN);
    message.extend_from_slice(&self_digest);
    message
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;
    use crate::signed_bundle::DEPLOYMENT_OPERATOR_ROLE;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn sample_executor(provider_id: &str, adapter: SubjectAdapterKind) -> FixtureExecutorV1 {
        FixtureExecutorV1 {
            provider: ProviderKey {
                provider_id: provider_id.to_owned(),
                contract_version: "2.2.0".to_owned(),
                abi_major: 0,
                abi_minor: 0,
            },
            subject_adapter: adapter,
            schema_digests: [
                [0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32], [0x55; 32], [0x66; 32], [0x77; 32],
            ],
            implementation_digest: [0xaa; 32],
            capability_ids: vec!["cap.alpha".to_owned(), "cap.beta".to_owned()],
        }
    }

    fn executor_value(executor: &FixtureExecutorV1) -> Value {
        Value::Array(vec![
            Value::Text(executor.provider.provider_id.clone()),
            Value::Text(executor.provider.contract_version.clone()),
            Value::Integer(executor.provider.abi_major.into()),
            Value::Integer(executor.provider.abi_minor.into()),
            Value::Integer(executor.subject_adapter.code().into()),
            Value::Array(
                executor
                    .schema_digests
                    .iter()
                    .map(|digest| Value::Bytes(digest.to_vec()))
                    .collect(),
            ),
            Value::Bytes(executor.implementation_digest.to_vec()),
            Value::Array(
                executor
                    .capability_ids
                    .iter()
                    .map(|cap| Value::Text(cap.clone()))
                    .collect(),
            ),
        ])
    }

    fn sign_unsigned_fields(
        unsigned_fields: Vec<Value>,
        signing_key: &SigningKey,
    ) -> TestResult<Vec<u8>> {
        let unsigned = Value::Array(unsigned_fields.clone());
        let unsigned_bytes = encode_with_limit(&unsigned, MAX_DECLARATION_BYTES)?;
        let self_digest = compute_self_digest(&unsigned_bytes);
        let signature = signing_key.sign(&signature_message(self_digest));
        let mut all = unsigned_fields;
        all.push(Value::Bytes(self_digest.to_vec()));
        all.push(Value::Bytes(signature.to_bytes().to_vec()));
        Ok(encode_with_limit(
            &Value::Array(all),
            MAX_DECLARATION_BYTES,
        )?)
    }

    fn valid_unsigned_fields(
        tps1_digest: [u8; 32],
        sim1_digest: [u8; 32],
        executors: &[FixtureExecutorV1],
    ) -> Vec<Value> {
        vec![
            Value::Text("FED1".to_owned()),
            Value::Integer(1.into()),
            Value::Bytes(tps1_digest.to_vec()),
            Value::Bytes(sim1_digest.to_vec()),
            Value::Array(executors.iter().map(executor_value).collect()),
        ]
    }

    fn anchor(signing_key: &SigningKey) -> TestResult<TrustPolicyOperatorAnchor> {
        Ok(TrustPolicyOperatorAnchor::new(
            DEPLOYMENT_OPERATOR_ROLE,
            signing_key.verifying_key().to_bytes(),
        )?)
    }

    #[test]
    fn valid_fed1_round_trips_and_verifies() -> TestResult {
        let key = SigningKey::from_bytes(&[7; 32]);
        let tps1 = [0x12; 32];
        let sim1 = [0x34; 32];
        let first = sample_executor(
            "pigloros.fixture.gateway-client-conformance",
            SubjectAdapterKind::PublicGatewayProtocol,
        );
        let second = sample_executor(
            "pigloros.fixture.plugin-conformance",
            SubjectAdapterKind::PublicPluginProtocol,
        );
        let bytes = sign_unsigned_fields(
            valid_unsigned_fields(tps1, sim1, &[first.clone(), second.clone()]),
            &key,
        )?;
        let verified = decode_and_verify(&bytes, &anchor(&key)?, tps1, sim1)?;
        assert_eq!(verified.trust_policy_digest, tps1);
        assert_eq!(verified.sim1_digest, sim1);
        assert_eq!(verified.executors, vec![first, second]);
        assert_ne!(verified.self_digest, [0; 32]);
        Ok(())
    }

    #[test]
    fn accepts_exact_executor_and_capability_bounds() -> TestResult {
        let key = SigningKey::from_bytes(&[7; 32]);
        let op = anchor(&key)?;
        let tps1 = [0x12; 32];
        let sim1 = [0x34; 32];

        let max_executors: Vec<FixtureExecutorV1> = (0..MAX_EXECUTORS)
            .map(|index| {
                let mut ex = sample_executor(
                    &format!("pigloros.fixture.p{index:03}"),
                    SubjectAdapterKind::PublicPluginProtocol,
                );
                if index == 0 {
                    ex.capability_ids = (0..MAX_CAPABILITIES)
                        .map(|cap| format!("cap.{cap:03}"))
                        .collect();
                }
                ex
            })
            .collect();
        let bytes = sign_unsigned_fields(valid_unsigned_fields(tps1, sim1, &max_executors), &key)?;
        let verified = decode_and_verify(&bytes, &op, tps1, sim1)?;
        assert_eq!(verified.executors.len(), MAX_EXECUTORS);
        assert_eq!(verified.executors[0].capability_ids.len(), MAX_CAPABILITIES);
        Ok(())
    }

    #[test]
    fn rejects_wrong_tag_version_and_malformed_encoding() -> TestResult {
        let key = SigningKey::from_bytes(&[7; 32]);
        let op = anchor(&key)?;
        let tps1 = [0x12; 32];
        let sim1 = [0x34; 32];
        assert_eq!(
            decode_and_verify(&[0xff], &op, tps1, sim1),
            Err(ExecutorDeclarationError::InvalidEncoding)
        );
        let mut wrong_tag = valid_unsigned_fields(
            tps1,
            sim1,
            &[sample_executor(
                "p",
                SubjectAdapterKind::PublicPluginProtocol,
            )],
        );
        wrong_tag[0] = Value::Text("FED2".to_owned());
        let bytes = sign_unsigned_fields(wrong_tag, &key)?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, sim1),
            Err(ExecutorDeclarationError::UnsupportedVersion)
        );
        let mut wrong_version = valid_unsigned_fields(
            tps1,
            sim1,
            &[sample_executor(
                "p",
                SubjectAdapterKind::PublicPluginProtocol,
            )],
        );
        wrong_version[1] = Value::Integer(2.into());
        let bytes = sign_unsigned_fields(wrong_version, &key)?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, sim1),
            Err(ExecutorDeclarationError::UnsupportedVersion)
        );
        Ok(())
    }

    #[test]
    fn rejects_oversized_and_malformed_top_level_shapes() -> TestResult {
        let key = SigningKey::from_bytes(&[7; 32]);
        let op = anchor(&key)?;
        let tps1 = [0x12; 32];
        let sim1 = [0x34; 32];
        let ex = sample_executor(
            "pigloros.fixture.plugin",
            SubjectAdapterKind::PublicPluginProtocol,
        );

        assert_eq!(
            decode_and_verify(&vec![0_u8; MAX_DECLARATION_BYTES + 1], &op, tps1, sim1),
            Err(ExecutorDeclarationError::FieldOutOfBounds)
        );

        for bad_top in [
            Value::Array(vec![Value::Text("FED1".to_owned())]),
            Value::Array(vec![
                Value::Integer(0.into()),
                Value::Integer(1.into()),
                Value::Bytes(tps1.to_vec()),
                Value::Bytes(sim1.to_vec()),
                Value::Array(vec![executor_value(&ex)]),
                Value::Bytes(vec![1; 32]),
                Value::Bytes(vec![2; 64]),
            ]),
            Value::Array(vec![
                Value::Text("FED1".to_owned()),
                Value::Text("1".to_owned()),
                Value::Bytes(tps1.to_vec()),
                Value::Bytes(sim1.to_vec()),
                Value::Array(vec![executor_value(&ex)]),
                Value::Bytes(vec![1; 32]),
                Value::Bytes(vec![2; 64]),
            ]),
            Value::Array(vec![
                Value::Text("FED1".to_owned()),
                Value::Integer(1.into()),
                Value::Bytes(tps1.to_vec()),
                Value::Bytes(sim1.to_vec()),
                Value::Text("not-array".to_owned()),
                Value::Bytes(vec![1; 32]),
                Value::Bytes(vec![2; 64]),
            ]),
            Value::Array(vec![
                Value::Text("FED1".to_owned()),
                Value::Integer(1.into()),
                Value::Bytes(tps1.to_vec()),
                Value::Bytes(sim1.to_vec()),
                Value::Array(vec![executor_value(&ex)]),
                Value::Bytes(vec![1; 32]),
                Value::Bytes(vec![2; 32]),
            ]),
        ] {
            let bytes = encode_with_limit(&bad_top, MAX_DECLARATION_BYTES)?;
            assert_eq!(
                decode_and_verify(&bytes, &op, tps1, sim1),
                Err(ExecutorDeclarationError::InvalidEncoding)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_zero_digests_executor_count_and_entry_shapes() -> TestResult {
        let key = SigningKey::from_bytes(&[7; 32]);
        let op = anchor(&key)?;
        let tps1 = [0x12; 32];
        let sim1 = [0x34; 32];
        let ex = sample_executor(
            "pigloros.fixture.plugin",
            SubjectAdapterKind::PublicPluginProtocol,
        );

        let bytes = sign_unsigned_fields(
            valid_unsigned_fields([0; 32], sim1, std::slice::from_ref(&ex)),
            &key,
        )?;
        assert_eq!(
            decode_and_verify(&bytes, &op, [0; 32], sim1),
            Err(ExecutorDeclarationError::FieldOutOfBounds)
        );
        let bytes = sign_unsigned_fields(
            valid_unsigned_fields(tps1, [0; 32], std::slice::from_ref(&ex)),
            &key,
        )?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, [0; 32]),
            Err(ExecutorDeclarationError::FieldOutOfBounds)
        );
        let mut zero_self = valid_unsigned_fields(tps1, sim1, std::slice::from_ref(&ex));
        zero_self.push(Value::Bytes(vec![0; 32]));
        zero_self.push(Value::Bytes(vec![1; 64]));
        let bytes = encode_with_limit(&Value::Array(zero_self), MAX_DECLARATION_BYTES)?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, sim1),
            Err(ExecutorDeclarationError::FieldOutOfBounds)
        );

        let bytes = sign_unsigned_fields(valid_unsigned_fields(tps1, sim1, &[]), &key)?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, sim1),
            Err(ExecutorDeclarationError::FieldOutOfBounds)
        );
        let too_many_executors: Vec<FixtureExecutorV1> = (0..=MAX_EXECUTORS)
            .map(|index| {
                sample_executor(
                    &format!("pigloros.fixture.p{index:03}"),
                    SubjectAdapterKind::PublicPluginProtocol,
                )
            })
            .collect();
        let bytes =
            sign_unsigned_fields(valid_unsigned_fields(tps1, sim1, &too_many_executors), &key)?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, sim1),
            Err(ExecutorDeclarationError::FieldOutOfBounds)
        );
        let bytes = sign_unsigned_fields(
            valid_unsigned_fields(tps1, sim1, &[ex.clone(), ex.clone()]),
            &key,
        )?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, sim1),
            Err(ExecutorDeclarationError::NonCanonicalOrder)
        );

        for mutate in [
            |entry: &mut Vec<Value>| {
                entry.pop();
            },
            |entry: &mut Vec<Value>| entry[0] = Value::Integer(1.into()),
            |entry: &mut Vec<Value>| entry[1] = Value::Integer(1.into()),
            |entry: &mut Vec<Value>| entry[2] = Value::Text("0".to_owned()),
            |entry: &mut Vec<Value>| entry[3] = Value::Text("0".to_owned()),
            |entry: &mut Vec<Value>| entry[4] = Value::Text("2".to_owned()),
            |entry: &mut Vec<Value>| entry[5] = Value::Array(vec![Value::Bytes(vec![1; 32])]),
            |entry: &mut Vec<Value>| entry[6] = Value::Bytes(vec![1; 16]),
            |entry: &mut Vec<Value>| entry[7] = Value::Text("not-array".to_owned()),
            |entry: &mut Vec<Value>| entry[7] = Value::Array(vec![Value::Integer(1.into())]),
        ] {
            let mut fields = valid_unsigned_fields(tps1, sim1, std::slice::from_ref(&ex));
            if let Value::Array(ref mut entries) = fields[4] {
                if let Value::Array(ref mut entry) = entries[0] {
                    mutate(entry);
                }
            }
            let bytes = sign_unsigned_fields(fields, &key)?;
            assert_eq!(
                decode_and_verify(&bytes, &op, tps1, sim1),
                Err(ExecutorDeclarationError::InvalidEncoding)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_field_bounds_and_capability_violations() -> TestResult {
        let key = SigningKey::from_bytes(&[7; 32]);
        let op = anchor(&key)?;
        let tps1 = [0x12; 32];
        let sim1 = [0x34; 32];
        let ex = sample_executor(
            "pigloros.fixture.plugin",
            SubjectAdapterKind::PublicPluginProtocol,
        );

        let mut bad_id = ex.clone();
        bad_id.provider.provider_id = "BAD_ID".to_owned();
        let bytes = sign_unsigned_fields(valid_unsigned_fields(tps1, sim1, &[bad_id]), &key)?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, sim1),
            Err(ExecutorDeclarationError::FieldOutOfBounds)
        );

        let mut bad_ver = ex.clone();
        bad_ver.provider.contract_version = "not-semver".to_owned();
        let bytes = sign_unsigned_fields(valid_unsigned_fields(tps1, sim1, &[bad_ver]), &key)?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, sim1),
            Err(ExecutorDeclarationError::FieldOutOfBounds)
        );

        let mut zero_schema = ex.clone();
        zero_schema.schema_digests[3] = [0; 32];
        let bytes = sign_unsigned_fields(valid_unsigned_fields(tps1, sim1, &[zero_schema]), &key)?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, sim1),
            Err(ExecutorDeclarationError::FieldOutOfBounds)
        );

        let mut zero_impl = ex.clone();
        zero_impl.implementation_digest = [0; 32];
        let bytes = sign_unsigned_fields(valid_unsigned_fields(tps1, sim1, &[zero_impl]), &key)?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, sim1),
            Err(ExecutorDeclarationError::FieldOutOfBounds)
        );

        for (field_index, bad_val) in [
            (2_usize, u64::from(u16::MAX) + 1),
            (3_usize, u64::from(u16::MAX) + 1),
            (4_usize, 99),
        ] {
            let mut fields = valid_unsigned_fields(tps1, sim1, std::slice::from_ref(&ex));
            if let Value::Array(ref mut entries) = fields[4] {
                if let Value::Array(ref mut entry) = entries[0] {
                    entry[field_index] = Value::Integer(bad_val.into());
                }
            }
            let bytes = sign_unsigned_fields(fields, &key)?;
            assert_eq!(
                decode_and_verify(&bytes, &op, tps1, sim1),
                Err(ExecutorDeclarationError::FieldOutOfBounds)
            );
        }

        let mut bad_cap = ex.clone();
        bad_cap.capability_ids = vec!["BAD_CAP".to_owned()];
        let bytes = sign_unsigned_fields(valid_unsigned_fields(tps1, sim1, &[bad_cap]), &key)?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, sim1),
            Err(ExecutorDeclarationError::FieldOutOfBounds)
        );

        let mut unsorted_caps = ex.clone();
        unsorted_caps.capability_ids = vec!["cap.b".to_owned(), "cap.a".to_owned()];
        let bytes =
            sign_unsigned_fields(valid_unsigned_fields(tps1, sim1, &[unsorted_caps]), &key)?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, sim1),
            Err(ExecutorDeclarationError::NonCanonicalOrder)
        );

        let mut dup_caps = ex.clone();
        dup_caps.capability_ids = vec!["cap.a".to_owned(), "cap.a".to_owned()];
        let bytes = sign_unsigned_fields(valid_unsigned_fields(tps1, sim1, &[dup_caps]), &key)?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, sim1),
            Err(ExecutorDeclarationError::NonCanonicalOrder)
        );

        let mut too_many_caps = ex;
        too_many_caps.capability_ids = (0..=MAX_CAPABILITIES)
            .map(|index| format!("cap.{index:03}"))
            .collect();
        let bytes =
            sign_unsigned_fields(valid_unsigned_fields(tps1, sim1, &[too_many_caps]), &key)?;
        assert_eq!(
            decode_and_verify(&bytes, &op, tps1, sim1),
            Err(ExecutorDeclarationError::FieldOutOfBounds)
        );
        Ok(())
    }

    #[test]
    fn rejects_digest_signature_and_authority_mismatches() -> TestResult {
        let key = SigningKey::from_bytes(&[7; 32]);
        let wrong_key = SigningKey::from_bytes(&[8; 32]);
        let tps1 = [0x12; 32];
        let sim1 = [0x34; 32];
        let ex = sample_executor(
            "pigloros.fixture.plugin",
            SubjectAdapterKind::PublicPluginProtocol,
        );
        let unsigned_fields = valid_unsigned_fields(tps1, sim1, &[ex]);

        let mut wrong_digest = unsigned_fields.clone();
        let fake_digest = [0xee; 32];
        let sig = key.sign(&signature_message(fake_digest));
        wrong_digest.push(Value::Bytes(fake_digest.to_vec()));
        wrong_digest.push(Value::Bytes(sig.to_bytes().to_vec()));
        let bytes = encode_with_limit(&Value::Array(wrong_digest), MAX_DECLARATION_BYTES)?;
        assert_eq!(
            decode_and_verify(&bytes, &anchor(&key)?, tps1, sim1),
            Err(ExecutorDeclarationError::DigestMismatch)
        );

        let valid_bytes = sign_unsigned_fields(unsigned_fields, &key)?;
        assert_eq!(
            decode_and_verify(&valid_bytes, &anchor(&wrong_key)?, tps1, sim1),
            Err(ExecutorDeclarationError::SignatureInvalid)
        );

        assert_eq!(
            decode_and_verify(&valid_bytes, &anchor(&key)?, [0x99; 32], sim1),
            Err(ExecutorDeclarationError::AuthorityMismatch)
        );
        assert_eq!(
            decode_and_verify(&valid_bytes, &anchor(&key)?, tps1, [0x99; 32]),
            Err(ExecutorDeclarationError::AuthorityMismatch)
        );
        Ok(())
    }

    #[test]
    fn protocol_error_mapping_covers_all_variants() {
        assert_eq!(
            ExecutorDeclarationError::from(ProtocolError::UnsupportedVersion),
            ExecutorDeclarationError::UnsupportedVersion
        );
        assert_eq!(
            ExecutorDeclarationError::from(ProtocolError::FieldOutOfBounds),
            ExecutorDeclarationError::FieldOutOfBounds
        );
        assert_eq!(
            ExecutorDeclarationError::from(ProtocolError::NonCanonicalOrder),
            ExecutorDeclarationError::NonCanonicalOrder
        );
        assert_eq!(
            ExecutorDeclarationError::from(ProtocolError::DigestMismatch),
            ExecutorDeclarationError::DigestMismatch
        );
        assert_eq!(
            ExecutorDeclarationError::from(ProtocolError::InvalidEncoding),
            ExecutorDeclarationError::InvalidEncoding
        );
    }
}
