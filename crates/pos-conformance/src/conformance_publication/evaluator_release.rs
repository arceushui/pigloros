//! The signed evaluator-release attestation.
//!
//! The payload is an in-toto Statement v1 in RFC 8785 canonical JSON, the payload of one DSSE
//! envelope signed by an `EvaluatorRelease` key of the CTP1 trust policy:
//!
//! ```text
//! {"_type":"https://in-toto.io/Statement/v1",
//!  "predicate":{"build_provenance_digest":<hex>,"evaluator_protocol_digest":<hex>,
//!               "evaluator_protocol_version":<semantic version>,
//!               "evaluator_source_digest":<hex>,
//!               "schema":"PiglorOS.ConformanceEvaluatorReleasePredicate.v1"},
//!  "predicateType":"https://piglor.com/pigloros/attestation/conformance-evaluator-release/v1",
//!  "subject":[{"digest":{"blake3":<hex>,"sha256":<hex>},"name":"evaluator-binary"}]}
//! ```
//!
//! The subject is the evaluator binary by its BLAKE3 and SHA-256 digest. A report is published
//! only when its evaluator binary has such a statement from an admitted key, the statement
//! repeats the evaluator digests of the report, and its protocol version is not below the
//! CTP1 `minimum_evaluator_protocol_version`.

use super::ConformancePublicationErrorV1;
use crate::conformance_trust_admission::{
    ConformanceKeyRefusalV1, ConformanceTrustAdmissionPortV1, ConformanceTrustRoleV1,
};
use crate::semantic_version_precedence;
use crate::{
    decode_hex_digest, hex_digest, ConformanceReportV1, ConformanceTrustAdmissionV1,
    IN_TOTO_STATEMENT_TYPE_V1,
};
use pos_core::{KeyIdentityV1, KeyRegistryErrorV1, KeyRegistrySigningPortV1, KeyRoleV1};
use pos_crypto::dsse::{
    DsseEnvelopeV1, DsseParseErrorV1, DsseSignatureErrorV1, IN_TOTO_PAYLOAD_TYPE_V1,
};
use pos_crypto::jcs::JsonV1;
use pos_crypto::key_roles::{sign_dsse_for_registered_role, SigningKeyMaterial};
use sha2::{Digest as _, Sha256};
use std::cmp::Ordering;

/// The `predicateType` of the evaluator-release predicate.
pub const EVALUATOR_RELEASE_PREDICATE_TYPE_V1: &str =
    "https://piglor.com/pigloros/attestation/conformance-evaluator-release/v1";
/// The predicate `schema` value.
pub const EVALUATOR_RELEASE_PREDICATE_SCHEMA_V1: &str =
    "PiglorOS.ConformanceEvaluatorReleasePredicate.v1";
/// The name of the one subject.
pub const EVALUATOR_RELEASE_SUBJECT_NAME_V1: &str = "evaluator-binary";
/// The largest evaluator-release envelope (64 KiB, inclusive).
pub const MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1: usize = 65_536;

const MAX_VERSION_BYTES: usize = 64;
const PREDICATE_KEYS: [&str; 5] = [
    "build_provenance_digest",
    "evaluator_protocol_digest",
    "evaluator_protocol_version",
    "evaluator_source_digest",
    "schema",
];

/// The release identity an evaluator-release statement signs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvaluatorReleaseV1 {
    /// The digest of the evaluator protocol the binary implements.
    pub protocol_digest: [u8; 32],
    /// The semantic version of that protocol.
    pub protocol_version: String,
    /// The digest of the evaluator source.
    pub source_digest: [u8; 32],
    /// The digest of the evaluator build provenance.
    pub build_provenance_digest: [u8; 32],
}

/// Why an evaluator-release statement was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum EvaluatorReleaseErrorV1 {
    /// The envelope is oversized or not one canonical single-signature envelope.
    #[error("evaluator release refused at bounded parse: {0}")]
    BoundedParse(DsseParseErrorV1),
    /// The `payloadType` is not `application/vnd.in-toto+json`.
    #[error("evaluator release payloadType is not in-toto JSON")]
    PayloadType,
    /// The key was not admitted for evaluator releases.
    #[error("evaluator release key was not admitted: {0:?}")]
    KeyAdmission(ConformanceKeyRefusalV1),
    /// The signature does not verify with the admitted key.
    #[error("evaluator release signature refused: {0}")]
    Signature(DsseSignatureErrorV1),
    /// The payload is not the exact Statement and predicate shape.
    #[error("evaluator release Statement shape is invalid")]
    StatementShape,
    /// The subject digest differs from the digest of the evaluator binary.
    #[error("evaluator release subject digest does not match the evaluator binary")]
    SubjectDigest,
    /// Signing only: the protocol version is not a semantic version.
    #[error("evaluator release protocol version is not a semantic version")]
    InvalidRelease,
    /// Signing only: the key registry refused the signing identity.
    #[error("evaluator release signing was refused: {0}")]
    Signing(KeyRegistryErrorV1),
}

/// An evaluator-release statement that passed every verification step.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedEvaluatorReleaseV1 {
    release: EvaluatorReleaseV1,
    key_id: [u8; 32],
}

impl VerifiedEvaluatorReleaseV1 {
    /// The signed release identity.
    #[must_use]
    pub const fn release(&self) -> &EvaluatorReleaseV1 {
        &self.release
    }

    /// The key id of the admitted signer.
    #[must_use]
    pub const fn key_id(&self) -> &[u8; 32] {
        &self.key_id
    }
}

/// Sign the release of the exact evaluator binary with the registered
/// `ConformanceEvaluatorSigning` key `identity` and return the canonical envelope.
///
/// # Errors
/// Returns [`EvaluatorReleaseErrorV1::InvalidRelease`] when the protocol version is not a
/// semantic version, and [`EvaluatorReleaseErrorV1::Signing`] when `identity` is not a
/// `ConformanceEvaluatorSigning` identity or the registry refuses it.
pub fn sign_evaluator_release_v1<R: KeyRegistrySigningPortV1>(
    evaluator_binary: &[u8],
    release: &EvaluatorReleaseV1,
    registry: &mut R,
    signing_key: &SigningKeyMaterial,
    identity: KeyIdentityV1,
) -> Result<Vec<u8>, EvaluatorReleaseErrorV1> {
    if identity.role != KeyRoleV1::ConformanceEvaluatorSigning {
        return Err(EvaluatorReleaseErrorV1::Signing(
            KeyRegistryErrorV1::SigningPurposeMismatch,
        ));
    }
    if !valid_version(&release.protocol_version) {
        return Err(EvaluatorReleaseErrorV1::InvalidRelease);
    }
    sign_dsse_for_registered_role(
        registry,
        signing_key,
        identity,
        IN_TOTO_PAYLOAD_TYPE_V1,
        statement_value(evaluator_binary, release).canonical(),
    )
    .map(|envelope| envelope.to_canonical_json())
    .map_err(EvaluatorReleaseErrorV1::Signing)
}

/// Verify an evaluator-release envelope over the exact evaluator binary: bounded parse,
/// `payloadType`, key admission for the evaluator-release role, signature, Statement shape and
/// subject digests.
///
/// # Errors
/// Returns the closed [`EvaluatorReleaseErrorV1`] of the first step that fails.
pub fn verify_evaluator_release_v1(
    envelope: &[u8],
    trust: &dyn ConformanceTrustAdmissionPortV1,
    evaluator_binary: &[u8],
) -> Result<VerifiedEvaluatorReleaseV1, EvaluatorReleaseErrorV1> {
    let envelope =
        DsseEnvelopeV1::from_canonical_json(envelope, MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1)
            .map_err(EvaluatorReleaseErrorV1::BoundedParse)?;
    if !envelope.has_payload_type(IN_TOTO_PAYLOAD_TYPE_V1) {
        return Err(EvaluatorReleaseErrorV1::PayloadType);
    }
    let key = trust
        .admit_key(ConformanceTrustRoleV1::EvaluatorRelease, envelope.key_id())
        .map_err(EvaluatorReleaseErrorV1::KeyAdmission)?;
    envelope
        .verify(&key)
        .map_err(EvaluatorReleaseErrorV1::Signature)?;
    let (subject, release) =
        parse_statement(envelope.payload()).ok_or(EvaluatorReleaseErrorV1::StatementShape)?;
    if subject != subject_digests(evaluator_binary) {
        return Err(EvaluatorReleaseErrorV1::SubjectDigest);
    }
    Ok(VerifiedEvaluatorReleaseV1 {
        release,
        key_id: *envelope.key_id(),
    })
}

/// Verify the release statement of a report's evaluator binary under `admission`, and require
/// it to repeat the evaluator digests of the report and a protocol version not below the
/// policy minimum.
pub(super) fn verify_release_for_report(
    envelope: &[u8],
    admission: &ConformanceTrustAdmissionV1,
    evaluator_binary: &[u8],
    report: &ConformanceReportV1,
) -> Result<(), ConformancePublicationErrorV1> {
    let verified = verify_evaluator_release_v1(envelope, admission, evaluator_binary)
        .map_err(ConformancePublicationErrorV1::EvaluatorRelease)?;
    let release = verified.release();
    if [
        release.protocol_digest,
        release.source_digest,
        release.build_provenance_digest,
    ] != [
        report.evaluator_protocol_digest,
        report.evaluator_source_digest,
        report.evaluator_build_provenance_digest,
    ] {
        return Err(ConformancePublicationErrorV1::EvaluatorReleaseMismatch);
    }
    if semantic_version_precedence(
        &release.protocol_version,
        &admission.policy().minimum_evaluator_protocol_version,
    ) == Ordering::Less
    {
        return Err(ConformancePublicationErrorV1::EvaluatorProtocolBelowMinimum);
    }
    Ok(())
}

fn valid_version(version: &str) -> bool {
    crate::semantic_version(version, MAX_VERSION_BYTES, None)
}

fn subject_digests(evaluator_binary: &[u8]) -> [[u8; 32]; 2] {
    [
        *blake3::hash(evaluator_binary).as_bytes(),
        Sha256::digest(evaluator_binary).into(),
    ]
}

fn statement_value(evaluator_binary: &[u8], release: &EvaluatorReleaseV1) -> JsonV1 {
    let [blake3_digest, sha256_digest] = subject_digests(evaluator_binary);
    let subject = JsonV1::object([
        (
            "digest",
            JsonV1::object([
                ("blake3", JsonV1::Text(hex_digest(&blake3_digest))),
                ("sha256", JsonV1::Text(hex_digest(&sha256_digest))),
            ]),
        ),
        ("name", JsonV1::text(EVALUATOR_RELEASE_SUBJECT_NAME_V1)),
    ]);
    let predicate = JsonV1::object([
        (
            "build_provenance_digest",
            JsonV1::Text(hex_digest(&release.build_provenance_digest)),
        ),
        (
            "evaluator_protocol_digest",
            JsonV1::Text(hex_digest(&release.protocol_digest)),
        ),
        (
            "evaluator_protocol_version",
            JsonV1::text(&release.protocol_version),
        ),
        (
            "evaluator_source_digest",
            JsonV1::Text(hex_digest(&release.source_digest)),
        ),
        (
            "schema",
            JsonV1::text(EVALUATOR_RELEASE_PREDICATE_SCHEMA_V1),
        ),
    ]);
    JsonV1::object([
        ("_type", JsonV1::text(IN_TOTO_STATEMENT_TYPE_V1)),
        ("predicate", predicate),
        (
            "predicateType",
            JsonV1::text(EVALUATOR_RELEASE_PREDICATE_TYPE_V1),
        ),
        ("subject", JsonV1::Array(vec![subject])),
    ])
}

fn parse_statement(payload: &[u8]) -> Option<([[u8; 32]; 2], EvaluatorReleaseV1)> {
    let [statement_type, predicate, predicate_type, subjects] = JsonV1::parse_canonical(payload)?
        .into_members([
        "_type",
        "predicate",
        "predicateType",
        "subject",
    ])?;
    let [provenance, protocol_digest, protocol_version, source, schema] =
        predicate.into_members(PREDICATE_KEYS)?;
    let fixed = statement_type == JsonV1::text(IN_TOTO_STATEMENT_TYPE_V1)
        && predicate_type == JsonV1::text(EVALUATOR_RELEASE_PREDICATE_TYPE_V1)
        && schema == JsonV1::text(EVALUATOR_RELEASE_PREDICATE_SCHEMA_V1);
    let version = protocol_version
        .into_text()
        .filter(|text| valid_version(text));
    if !fixed {
        return None;
    }
    let [item]: [JsonV1; 1] = subjects.into_array()?.try_into().ok()?;
    let [digest, name] = item.into_members(["digest", "name"])?;
    if name != JsonV1::text(EVALUATOR_RELEASE_SUBJECT_NAME_V1) {
        return None;
    }
    let [blake3_hex, sha256_hex] = digest.into_members(["blake3", "sha256"])?;
    Some((
        [hex_value(blake3_hex)?, hex_value(sha256_hex)?],
        EvaluatorReleaseV1 {
            protocol_digest: hex_value(protocol_digest)?,
            protocol_version: version?,
            source_digest: hex_value(source)?,
            build_provenance_digest: hex_value(provenance)?,
        },
    ))
}

fn hex_value(value: JsonV1) -> Option<[u8; 32]> {
    value.into_text().as_deref().and_then(decode_hex_digest)
}
