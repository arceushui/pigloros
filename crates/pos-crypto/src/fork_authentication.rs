use std::{io::Cursor, ops::RangeInclusive};

use ciborium::value::Value;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use pos_core::{
    fork_admission_authority::{
        ForkAdmissionHostRecordV1, ForkAdmissionInitializeChallengeV1, ForkAdmissionOpenChallengeV1,
    },
    fork_authentication::{
        principal_digest_v1, AuthenticatedPrincipalEvidenceV1, AuthenticatedPrincipalRecordV1,
        ForkAuthenticationPolicyV1,
    },
    ForkAdmissionHostCommandV1, ForkAdmissionRecoveryProofV1, OwnerIdV1, PublicKey, Signature,
    MAX_FORK_ADMISSION_INITIALIZE_CHALLENGE_BYTES_V1 as FAI1_BYTES,
    MAX_FORK_ADMISSION_OPEN_CHALLENGE_BYTES_V1 as FAO1_BYTES,
    MAX_FORK_ADMISSION_RECOVERY_COMMAND_BYTES_V1 as FRC1_BYTES,
    MAX_FORK_CREATE_COMMAND_BYTES_V1 as MAX_FCC1_BYTES,
    MAX_PRINCIPAL_OWNER_COMMAND_BYTES_V1 as MAX_POC1_BYTES,
};
use thiserror::Error;
use zeroize::Zeroize;

const ADAPTER_DOMAIN: &[u8] = b"pigloros/authenticated-principal-result/v1";
const INITIALIZE_DOMAIN: &[u8] = b"pigloros/fork-admission-host-bootstrap/v1";
const OPEN_DOMAIN: &[u8] = b"pigloros/fork-admission-host-open/v1";
const COMMAND_DOMAIN: &[u8] = b"pigloros/fork-admission-host-command/v1";
const RECOVERY_DOMAIN: &[u8] = b"pigloros/fork-admission-recovery/v1";

const FIRST_PAYLOAD_FIELD: usize = 2;
const FAI1_FIELDS: usize = 6;
const FAI1_HOST_KEY: usize = 4;
const FAO1_FIELDS: usize = 5;
const COMMAND_EVIDENCE_DIGEST: usize = 5;
const COMMAND_PRINCIPAL_DIGEST: usize = 6;
const POC1_FIELDS: usize = 8;
const POC1_OWNER: usize = 7;
const FCC1_FIELDS: usize = 14;
const FCC1_PARENT_TIMELINE: usize = 7;
const FCC1_FOLD_CURSOR: usize = 8;
const FCC1_TICK_BOUNDARY: usize = 9;
const FCC1_DESCRIPTOR_HASH: usize = 10;
const FCC1_COMPOSITION_HASH: usize = 11;
const FCC1_ATTRIBUTION_REQUIRED: usize = 12;
const FCC1_CHILD_NAME: usize = 13;
const FRC1_FIELDS: usize = 6;
const FRC1_OPERATION_KIND: usize = 4;
const FRC1_OPERATION_ID: usize = 5;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ForkAuthenticationSignatureErrorV1 {
    #[error("Fork authentication signing seed is invalid")]
    InvalidSeed,
    #[error("Fork authentication policy does not authorize the evidence")]
    PolicyMismatch,
    #[error("Fork authentication verification key is invalid")]
    InvalidVerifyingKey,
    #[error("Fork authentication signature is invalid")]
    InvalidSignature,
    #[error("Fork authentication record is invalid")]
    InvalidRecord,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedAuthenticatedPrincipalEvidenceV1(AuthenticatedPrincipalEvidenceV1);

impl VerifiedAuthenticatedPrincipalEvidenceV1 {
    #[must_use]
    pub const fn evidence(&self) -> &AuthenticatedPrincipalEvidenceV1 {
        &self.0
    }
}

/// # Errors
/// Rejects missing or insufficient adapter policy, a malformed or small-order
/// (weak) verification key, and any signature that is not a strict Ed25519
/// signature over the exact canonical APR1 bytes.
pub fn verify_authenticated_principal_evidence_v1(
    policy: &ForkAuthenticationPolicyV1,
    evidence: AuthenticatedPrincipalEvidenceV1,
) -> Result<VerifiedAuthenticatedPrincipalEvidenceV1, ForkAuthenticationSignatureErrorV1> {
    let record = evidence.record();
    policy
        .adapter(&record.adapter_id)
        .filter(|adapter| {
            record.assurance >= adapter.minimum_assurance
                && adapter.registry_bindings.contains(&record.registry_binding)
        })
        .ok_or(ForkAuthenticationSignatureErrorV1::PolicyMismatch)
        .and_then(|adapter| {
            VerifyingKey::from_bytes(&adapter.verifying_key)
                .map_err(|_| ForkAuthenticationSignatureErrorV1::InvalidVerifyingKey)
        })
        .and_then(|verifying_key| {
            record
                .to_canonical_cbor()
                .map_err(|_| ForkAuthenticationSignatureErrorV1::InvalidRecord)
                .and_then(|record_bytes| {
                    verify_signature(
                        &verifying_key,
                        ADAPTER_DOMAIN,
                        &record_bytes,
                        evidence.signature(),
                    )
                })
        })
        .map(|()| VerifiedAuthenticatedPrincipalEvidenceV1(evidence))
}

/// # Errors
/// Rejects invalid canonical encoding, host key, or signature.
pub fn verify_fork_admission_initialize_v1(
    challenge: &ForkAdmissionInitializeChallengeV1,
    signature: &Signature,
) -> Result<(), ForkAuthenticationSignatureErrorV1> {
    VerifyingKey::from_bytes(challenge.host_verifying_key().as_bytes())
        .map_err(|_| ForkAuthenticationSignatureErrorV1::InvalidVerifyingKey)
        .and_then(|key| {
            verify_signature(
                &key,
                INITIALIZE_DOMAIN,
                &challenge.canonical_bytes(),
                signature.as_bytes(),
            )
        })
}

/// # Errors
/// Rejects unequal store or policy binding, invalid canonical encoding, host
/// key, or signature.
pub fn verify_fork_admission_open_v1(
    host: &ForkAdmissionHostRecordV1,
    challenge: &ForkAdmissionOpenChallengeV1,
    signature: &Signature,
) -> Result<(), ForkAuthenticationSignatureErrorV1> {
    require(
        host.store_id() == challenge.store_id()
            && host.authentication_policy_digest() == challenge.authentication_policy_digest(),
    )
    .map_err(|_| ForkAuthenticationSignatureErrorV1::PolicyMismatch)
    .and_then(|()| {
        VerifyingKey::from_bytes(host.host_verifying_key().as_bytes())
            .map_err(|_| ForkAuthenticationSignatureErrorV1::InvalidVerifyingKey)
    })
    .and_then(|key| {
        verify_signature(
            &key,
            OPEN_DOMAIN,
            &challenge.canonical_bytes(),
            signature.as_bytes(),
        )
    })
}

/// # Errors
/// Rejects an invalid host key or a signature that was produced for another
/// purpose, command, or authentication evidence.
pub fn verify_fork_admission_host_command_v1(
    host_key: PublicKey,
    command: &ForkAdmissionHostCommandV1,
) -> Result<(), ForkAuthenticationSignatureErrorV1> {
    VerifyingKey::from_bytes(host_key.as_bytes())
        .map_err(|_| ForkAuthenticationSignatureErrorV1::InvalidVerifyingKey)
        .and_then(|key| {
            verify_signature(
                &key,
                COMMAND_DOMAIN,
                &[command.command_bytes(), command.evidence_bytes()].concat(),
                command.signature().as_bytes(),
            )
        })
}

/// # Errors
/// Rejects an invalid host key or a signature made for another domain or
/// recovery command.
pub fn verify_fork_admission_recovery_proof_v1(
    host_key: PublicKey,
    proof: &ForkAdmissionRecoveryProofV1,
) -> Result<(), ForkAuthenticationSignatureErrorV1> {
    VerifyingKey::from_bytes(host_key.as_bytes())
        .map_err(|_| ForkAuthenticationSignatureErrorV1::InvalidVerifyingKey)
        .and_then(|key| {
            verify_signature(
                &key,
                RECOVERY_DOMAIN,
                &proof.command_bytes(),
                proof.signature().as_bytes(),
            )
        })
}

struct SeedSigningKeyV1 {
    signing_key: Box<SigningKey>,
    public_key: [u8; 32],
}

impl SeedSigningKeyV1 {
    fn from_seed(mut seed: [u8; 32]) -> Result<Self, ForkAuthenticationSignatureErrorV1> {
        if seed == [0; 32] {
            seed.zeroize();
            return Err(ForkAuthenticationSignatureErrorV1::InvalidSeed);
        }
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self {
            public_key: signing_key.verifying_key().to_bytes(),
            signing_key: Box::new(signing_key),
        })
    }

    fn sign(&self, domain: &[u8], parts: &[&[u8]]) -> Signature {
        Signature::from_bytes(self.signing_key.sign(&preimage(domain, parts)).to_bytes())
    }
}

pub struct ForkAuthenticationAdapterSigningKeyV1(SeedSigningKeyV1);

impl ForkAuthenticationAdapterSigningKeyV1 {
    /// # Errors
    /// Rejects the all-zero seed.
    pub fn from_seed(seed: [u8; 32]) -> Result<Self, ForkAuthenticationSignatureErrorV1> {
        SeedSigningKeyV1::from_seed(seed).map(Self)
    }

    #[must_use]
    pub const fn public_key(&self) -> [u8; 32] {
        self.0.public_key
    }

    /// # Errors
    /// Rejects an APR1 that fails its core structural validation.
    pub fn sign_authenticated_principal(
        &self,
        record: AuthenticatedPrincipalRecordV1,
    ) -> Result<AuthenticatedPrincipalEvidenceV1, ForkAuthenticationSignatureErrorV1> {
        record
            .validate()
            .map_err(|_| ForkAuthenticationSignatureErrorV1::InvalidRecord)
            .and_then(|()| {
                record
                    .to_canonical_cbor()
                    .map_err(|_| ForkAuthenticationSignatureErrorV1::InvalidRecord)
            })
            .and_then(|record_bytes| {
                let signature = self.0.sign(ADAPTER_DOMAIN, &[&record_bytes]);
                AuthenticatedPrincipalEvidenceV1::new(record, *signature.as_bytes())
                    .map_err(|_| ForkAuthenticationSignatureErrorV1::InvalidRecord)
            })
    }
}

pub struct ForkHostSigningKeyV1(SeedSigningKeyV1);

impl ForkHostSigningKeyV1 {
    /// # Errors
    /// Rejects the all-zero seed.
    pub fn from_seed(seed: [u8; 32]) -> Result<Self, ForkAuthenticationSignatureErrorV1> {
        SeedSigningKeyV1::from_seed(seed).map(Self)
    }

    #[must_use]
    pub const fn public_key(&self) -> [u8; 32] {
        self.0.public_key
    }

    /// # Errors
    /// Rejects a noncanonical or structurally invalid FAI1 payload.
    pub fn sign_initialize(
        &self,
        challenge: &[u8],
    ) -> Result<Signature, ForkAuthenticationSignatureErrorV1> {
        validate_fai1(challenge, &self.0.public_key)
            .map(|()| self.0.sign(INITIALIZE_DOMAIN, &[challenge]))
    }

    /// # Errors
    /// Rejects a noncanonical or structurally invalid FAO1 payload.
    pub fn sign_open(
        &self,
        challenge: &[u8],
    ) -> Result<Signature, ForkAuthenticationSignatureErrorV1> {
        validate_fao1(challenge).map(|()| self.0.sign(OPEN_DOMAIN, &[challenge]))
    }

    /// # Errors
    /// Rejects malformed/noncanonical command bytes. The typed evidence cannot
    /// be constructed without an earlier FAP1 policy and Ed25519 check.
    pub fn sign_command(
        &self,
        command: &[u8],
        evidence: &VerifiedAuthenticatedPrincipalEvidenceV1,
    ) -> Result<Signature, ForkAuthenticationSignatureErrorV1> {
        validate_command(command, evidence)
            .and_then(|()| {
                evidence
                    .evidence()
                    .to_canonical_cbor()
                    .map_err(|_| ForkAuthenticationSignatureErrorV1::InvalidRecord)
            })
            .map(|evidence_bytes| self.0.sign(COMMAND_DOMAIN, &[command, &evidence_bytes]))
    }

    /// # Errors
    /// Rejects a noncanonical or structurally invalid FRC1 payload.
    pub fn sign_recovery(
        &self,
        command: &[u8],
    ) -> Result<Signature, ForkAuthenticationSignatureErrorV1> {
        validate_frc1(command).map(|()| self.0.sign(RECOVERY_DOMAIN, &[command]))
    }
}

fn preimage(domain: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut preimage =
        Vec::with_capacity(domain.len() + parts.iter().map(|part| part.len()).sum::<usize>());
    preimage.extend_from_slice(domain);
    for part in parts {
        preimage.extend_from_slice(part);
    }
    preimage
}

fn verify_signature(
    verifying_key: &VerifyingKey,
    domain: &[u8],
    payload: &[u8],
    signature: &[u8; 64],
) -> Result<(), ForkAuthenticationSignatureErrorV1> {
    // A small-order key admits signatures over arbitrary messages, so it can
    // never be a pinned Fork-authentication identity.
    if verifying_key.is_weak() {
        Err(ForkAuthenticationSignatureErrorV1::InvalidVerifyingKey)
    } else {
        verifying_key
            .verify_strict(
                &preimage(domain, &[payload]),
                &ed25519_dalek::Signature::from_bytes(signature),
            )
            .map_err(|_| ForkAuthenticationSignatureErrorV1::InvalidSignature)
    }
}

const fn require(valid: bool) -> Result<(), ForkAuthenticationSignatureErrorV1> {
    if valid {
        Ok(())
    } else {
        Err(ForkAuthenticationSignatureErrorV1::InvalidRecord)
    }
}

fn canonical_array(
    bytes: &[u8],
    lengths: &RangeInclusive<usize>,
    marker: &str,
    fields: usize,
) -> Result<Vec<Value>, ForkAuthenticationSignatureErrorV1> {
    Some(bytes)
        .filter(|bytes| lengths.contains(&bytes.len()))
        .and_then(decode_exact)
        .and_then(|value| value.into_array().ok())
        .filter(|values| {
            values.len() == fields
                && matches!(values.first(), Some(Value::Text(value)) if value == marker)
                && matches!(values.get(1), Some(Value::Integer(value)) if *value == 1.into())
        })
        .filter(|values| {
            let mut encoded = Vec::with_capacity(bytes.len());
            ciborium::into_writer(&Value::Array(values.clone()), &mut encoded)
                .is_ok_and(|()| encoded == bytes)
        })
        .ok_or(ForkAuthenticationSignatureErrorV1::InvalidRecord)
}

fn decode_exact(bytes: &[u8]) -> Option<Value> {
    let mut cursor = Cursor::new(bytes);
    ciborium::from_reader(&mut cursor)
        .ok()
        .filter(|_| cursor.position() == bytes.len() as u64)
}

fn fixed_nonzero(value: &Value, length: usize) -> bool {
    matches!(value, Value::Bytes(bytes) if bytes.len() == length && bytes.iter().any(|byte| *byte != 0))
}

fn all_fixed_nonzero(values: &[Value]) -> bool {
    values.iter().all(|value| fixed_nonzero(value, 32))
}

fn bytes_equal(value: &Value, expected: &[u8]) -> bool {
    matches!(value, Value::Bytes(bytes) if bytes.as_slice() == expected)
}

fn bounded_text(value: &Value) -> bool {
    matches!(value, Value::Text(text) if (1..=128).contains(&text.len()) && !text.contains('\0'))
}

fn unsigned(value: &Value) -> Option<u64> {
    match value {
        Value::Integer(value) => u64::try_from(*value).ok(),
        _ => None,
    }
}

fn validate_fai1(
    bytes: &[u8],
    host_public_key: &[u8; 32],
) -> Result<(), ForkAuthenticationSignatureErrorV1> {
    canonical_array(bytes, &(FAI1_BYTES..=FAI1_BYTES), "FAI1", FAI1_FIELDS).and_then(|values| {
        require(
            all_fixed_nonzero(&values[FIRST_PAYLOAD_FIELD..])
                && bytes_equal(&values[FAI1_HOST_KEY], host_public_key),
        )
    })
}

fn validate_fao1(bytes: &[u8]) -> Result<(), ForkAuthenticationSignatureErrorV1> {
    canonical_array(bytes, &(FAO1_BYTES..=FAO1_BYTES), "FAO1", FAO1_FIELDS)
        .and_then(|values| require(all_fixed_nonzero(&values[FIRST_PAYLOAD_FIELD..])))
}

fn validate_command(
    bytes: &[u8],
    evidence: &VerifiedAuthenticatedPrincipalEvidenceV1,
) -> Result<(), ForkAuthenticationSignatureErrorV1> {
    poc1_values(bytes)
        .or_else(|_| fcc1_values(bytes))
        .and_then(|values| require(binds_evidence(&values, evidence)))
}

fn poc1_values(bytes: &[u8]) -> Result<Vec<Value>, ForkAuthenticationSignatureErrorV1> {
    canonical_array(bytes, &(0..=MAX_POC1_BYTES), "POC1", POC1_FIELDS).and_then(|values| {
        require(
            all_fixed_nonzero(&values[FIRST_PAYLOAD_FIELD..=COMMAND_PRINCIPAL_DIGEST])
                && matches!(
                    &values[POC1_OWNER],
                    Value::Text(owner) if OwnerIdV1::new(owner.as_str()).is_ok()
                ),
        )
        .map(|()| values)
    })
}

fn fcc1_values(bytes: &[u8]) -> Result<Vec<Value>, ForkAuthenticationSignatureErrorV1> {
    canonical_array(bytes, &(0..=MAX_FCC1_BYTES), "FCC1", FCC1_FIELDS).and_then(|values| {
        require(
            all_fixed_nonzero(&values[FIRST_PAYLOAD_FIELD..=COMMAND_PRINCIPAL_DIGEST])
                && matches!(
                    &values[FCC1_PARENT_TIMELINE],
                    Value::Bytes(parent) if parent.len() == 16
                )
                && matches!(
                    (unsigned(&values[FCC1_FOLD_CURSOR]), unsigned(&values[FCC1_TICK_BOUNDARY])),
                    (Some(cursor), Some(boundary)) if cursor == boundary
                )
                && fixed_nonzero(&values[FCC1_DESCRIPTOR_HASH], 32)
                && fixed_nonzero(&values[FCC1_COMPOSITION_HASH], 32)
                && matches!(
                    &values[FCC1_ATTRIBUTION_REQUIRED],
                    Value::Integer(flag) if *flag == 0.into() || *flag == 1.into()
                )
                && bounded_text(&values[FCC1_CHILD_NAME]),
        )
        .map(|()| values)
    })
}

fn binds_evidence(values: &[Value], evidence: &VerifiedAuthenticatedPrincipalEvidenceV1) -> bool {
    evidence
        .evidence()
        .digest()
        .is_ok_and(|digest| bytes_equal(&values[COMMAND_EVIDENCE_DIGEST], digest.as_bytes()))
        && principal_digest_v1(&evidence.evidence().record().principal)
            .is_ok_and(|digest| bytes_equal(&values[COMMAND_PRINCIPAL_DIGEST], digest.as_bytes()))
}

fn validate_frc1(bytes: &[u8]) -> Result<(), ForkAuthenticationSignatureErrorV1> {
    canonical_array(bytes, &(FRC1_BYTES..=FRC1_BYTES), "FRC1", FRC1_FIELDS).and_then(|values| {
        require(
            all_fixed_nonzero(&values[FIRST_PAYLOAD_FIELD..FRC1_OPERATION_KIND])
                && matches!(
                    &values[FRC1_OPERATION_KIND],
                    Value::Integer(kind) if *kind == 1.into() || *kind == 2.into()
                )
                && fixed_nonzero(&values[FRC1_OPERATION_ID], 32),
        )
    })
}
