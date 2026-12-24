//! The CPI1 report index entry of the conformance publication store.
//!
//! A CPI1 record is the exact deterministic-CBOR array
//!
//! ```text
//! [ "CPI1", 1, report_digest, attestation_object, subject_object, profile_digest,
//!   fixture_bundle_object, evaluator_object, evaluator_release_object, limitations_object,
//!   [trust_policy_object, ...],
//!   [trust_snapshot_object, ...], signer_key_id, [claim_layer, ...], evidence_class,
//!   lifecycle_ceiling, record_digest ]
//! ```
//!
//! The trust policy objects are the CTP1 chain, oldest first, and the trust snapshot objects the
//! distinct TPS1 snapshots it binds, in chain order. The claim layers are strictly
//! ascending CPF1 wire codes. The only evidence class is Local-relaxation engineering
//! evidence and the only lifecycle ceiling is Candidate, so a Stable or hosted label cannot be
//! represented. The record is a store-internal format, not a wire value of the conformance
//! records.

use super::{PublishedObjectKindV1, PublishedObjectV1, MAX_PUBLISHED_TRUST_POLICIES_V1};
use crate::{
    ClaimLayerV1, ConformanceGovernanceErrorV1 as Error, GovernanceEncoder, GovernanceRecordV1,
};
use ciborium::value::Value;

/// Magic of the CPI1 report index entry.
pub const CONFORMANCE_PUBLICATION_INDEX_MAGIC_V1: &str = "CPI1";

/// The evidence class of a published report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceClassV1 {
    /// Engineering evidence from a local relaxation, not hosted conformance (wire code 0).
    LocalRelaxationEngineeringEvidence,
}

impl EvidenceClassV1 {
    const fn from_wire_code(code: u64) -> Option<Self> {
        match code {
            Self::WIRE_CODE => Some(Self::LocalRelaxationEngineeringEvidence),
            _ => None,
        }
    }

    const WIRE_CODE: u64 = 0;
}

/// The highest lifecycle a published report can support.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleCeilingV1 {
    /// Candidate (wire code 0).
    Candidate,
}

impl LifecycleCeilingV1 {
    const fn from_wire_code(code: u64) -> Option<Self> {
        match code {
            Self::WIRE_CODE => Some(Self::Candidate),
            _ => None,
        }
    }

    const WIRE_CODE: u64 = 0;
}

/// One CPI1 report index entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformancePublicationIndexV1 {
    pub report_digest: [u8; 32],
    pub attestation_object: [u8; 32],
    pub subject_object: [u8; 32],
    pub profile_digest: [u8; 32],
    pub fixture_bundle_object: [u8; 32],
    pub evaluator_object: [u8; 32],
    pub evaluator_release_object: [u8; 32],
    pub limitations_object: [u8; 32],
    pub trust_policy_objects: Vec<[u8; 32]>,
    pub trust_snapshot_objects: Vec<[u8; 32]>,
    pub signer_key_id: [u8; 32],
    pub claim_layers: Vec<ClaimLayerV1>,
    pub evidence_class: EvidenceClassV1,
    pub lifecycle_ceiling: LifecycleCeilingV1,
    pub record_digest: [u8; 32],
}

impl ConformancePublicationIndexV1 {
    /// The record digest recomputed over fields 0 through 14.
    #[must_use]
    pub fn computed_record_digest(&self) -> [u8; 32] {
        crate::governance_record_digest(self)
    }

    /// Validate every field rule and the record digest.
    ///
    /// # Errors
    /// Returns the closed error of the first violation.
    pub fn validate(&self) -> Result<(), Error> {
        crate::governance_validate(self)
    }

    /// Encode the index entry as its canonical CPI1 bytes.
    ///
    /// # Errors
    /// Returns the validation error when the entry is invalid.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, Error> {
        crate::governance_encode(self)
    }

    /// Decode and validate exact canonical CPI1 bytes.
    ///
    /// # Errors
    /// Returns the closed error for oversized, malformed, non-canonical or invalid entries.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, Error> {
        crate::governance_decode(bytes)
    }

    /// Whether it names one to the maximum trust policies, and one to as many trust snapshots.
    fn has_bounded_trust_objects(&self) -> bool {
        let policies = self.trust_policy_objects.len();
        (1..=MAX_PUBLISHED_TRUST_POLICIES_V1).contains(&policies)
            && (1..=policies).contains(&self.trust_snapshot_objects.len())
    }

    /// Every object the entry names, in publication order: the attestation, the four bound
    /// subjects, the evaluator release, the limitations, the CTP1 chain and its TPS1 snapshots.
    pub(crate) fn objects(&self) -> Vec<PublishedObjectV1> {
        let object = |kind, name| PublishedObjectV1 { kind, name };
        [
            object(
                PublishedObjectKindV1::ReportAttestation,
                self.attestation_object,
            ),
            object(PublishedObjectKindV1::SubjectArtifact, self.subject_object),
            object(PublishedObjectKindV1::Profile, self.profile_digest),
            object(
                PublishedObjectKindV1::FixtureBundle,
                self.fixture_bundle_object,
            ),
            object(
                PublishedObjectKindV1::EvaluatorBinary,
                self.evaluator_object,
            ),
            object(
                PublishedObjectKindV1::EvaluatorRelease,
                self.evaluator_release_object,
            ),
            object(PublishedObjectKindV1::Limitations, self.limitations_object),
        ]
        .into_iter()
        .chain(
            self.trust_policy_objects
                .iter()
                .map(|name| object(PublishedObjectKindV1::TrustPolicy, *name)),
        )
        .chain(
            self.trust_snapshot_objects
                .iter()
                .map(|name| object(PublishedObjectKindV1::TrustSnapshot, *name)),
        )
        .collect()
    }
}

/// Each value as a 32-byte digest.
fn fixed_digests<const N: usize>(values: [Value; N]) -> Result<[[u8; 32]; N], Error> {
    let mut digests = [[0; 32]; N];
    for (slot, value) in digests.iter_mut().zip(values) {
        *slot = crate::governance_fixed(value)?;
    }
    Ok(digests)
}

impl GovernanceRecordV1 for ConformancePublicationIndexV1 {
    const MAGIC: &'static str = CONFORMANCE_PUBLICATION_INDEX_MAGIC_V1;
    const DOMAIN: &'static [u8] = b"PiglorOS.ConformancePublicationIndex.v1";
    const BODY_FIELDS: u64 = 14;

    fn encode_body(&self, encoder: &mut GovernanceEncoder) {
        encoder.bytes(&self.report_digest);
        encoder.bytes(&self.attestation_object);
        encoder.bytes(&self.subject_object);
        encoder.bytes(&self.profile_digest);
        encoder.bytes(&self.fixture_bundle_object);
        encoder.bytes(&self.evaluator_object);
        encoder.bytes(&self.evaluator_release_object);
        encoder.bytes(&self.limitations_object);
        encoder.digests(&self.trust_policy_objects);
        encoder.digests(&self.trust_snapshot_objects);
        encoder.bytes(&self.signer_key_id);
        encoder.open_array(self.claim_layers.len());
        for layer in &self.claim_layers {
            encoder.uint(u64::from(layer.wire_code()));
        }
        encoder.uint(EvidenceClassV1::WIRE_CODE);
        encoder.uint(LifecycleCeilingV1::WIRE_CODE);
    }

    fn decode_body(body: Vec<Value>, record_digest: [u8; 32]) -> Result<Self, Error> {
        let [report, attestation, subject, profile, bundle, evaluator, rest @ ..] =
            crate::governance_fields::<14>(body)?;
        let [release, limitations, policies, snapshots, signer, layers, class, ceiling] = rest;
        let [report_digest, attestation_object, subject_object, profile_digest, fixture_bundle_object, evaluator_object, evaluator_release_object, limitations_object] =
            fixed_digests([
                report,
                attestation,
                subject,
                profile,
                bundle,
                evaluator,
                release,
                limitations,
            ])?;
        Ok(Self {
            report_digest,
            attestation_object,
            subject_object,
            profile_digest,
            fixture_bundle_object,
            evaluator_object,
            evaluator_release_object,
            limitations_object,
            trust_policy_objects: crate::governance_digests(policies)?,
            trust_snapshot_objects: crate::governance_digests(snapshots)?,
            signer_key_id: crate::governance_fixed(signer)?,
            claim_layers: crate::governance_array(layers)?
                .iter()
                .map(|layer| crate::governance_code(layer, crate::governance_claim_layer))
                .collect::<Result<_, _>>()?,
            evidence_class: crate::governance_code(&class, EvidenceClassV1::from_wire_code)?,
            lifecycle_ceiling: crate::governance_code(
                &ceiling,
                LifecycleCeilingV1::from_wire_code,
            )?,
            record_digest,
        })
    }

    fn stored_record_digest(&self) -> [u8; 32] {
        self.record_digest
    }

    fn check(&self) -> Result<(), Error> {
        if !self.has_bounded_trust_objects() || self.claim_layers.is_empty() {
            Err(Error::FieldOutOfBounds)
        } else if crate::strictly_ordered(&self.claim_layers) {
            Ok(())
        } else {
            Err(Error::NonCanonicalOrder)
        }
    }
}
