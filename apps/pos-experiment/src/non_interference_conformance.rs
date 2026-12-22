//! The knowledge non-interference subject of the independent evaluator.
//!
//! The subject artifact is one signed `NIR1` report. The composition root
//! supplies the report bytes, its 192 `NIA1` execution artifacts and the
//! trusted keys; [`NonInterferenceSubjectV1::new()`] accepts them only when
//! the independent `pos-reference` verifier does. No subject is executed by an
//! attempt: the verified evidence is read back through the exported-artifact
//! seam of [`evaluate`](pos_reference::evaluator::evaluate).
//!
//! The evidence shows only whether the public outputs matched in every
//! execution, so the positive family is the only one declared. The evaluator
//! records every other family as not executed.
//!
//! Results are Local-relaxation engineering evidence, not hosted conformance.

use pos_reference::evaluator::{
    AdapterError, CaseAttempt, FixtureExecutorV1, ResourceUsage, SubjectAdapter,
    SubjectObservation, SubjectResult,
};
use pos_reference::evaluator_domain::{ClaimLayer, FixtureFamily};
use pos_reference::evaluator_protocol::SubjectAdapterKind;
use pos_reference::profile::ProviderKey;
use pos_reference::{verify_non_interference_report_v1, IndependentNonInterferenceReportErrorV1};

/// The provider whose positive fixture the subject answers.
pub const PROVIDER_ID: &str = "pigloros.fixture.knowledge-non-interference";

/// The contract version of that provider.
pub const CONTRACT_VERSION: &str = "1.0.0";

/// The ABI major version of the provider contract.
pub const ABI_MAJOR: u16 = 1;

/// The ABI minor version of the provider contract.
pub const ABI_MINOR: u16 = 0;

/// The one fixture capability the positive family needs.
pub const CAPABILITY_ID: &str = "read-public-bundle";

/// The BLAKE3 digest of the provider's positive schema member.
const POSITIVE_SCHEMA_DIGEST: [u8; 32] = [
    0x3c, 0x03, 0x9e, 0xa4, 0xd2, 0xf2, 0x9b, 0x91, 0xfd, 0x1c, 0x35, 0xc6, 0xff, 0x2e, 0x80, 0xdb,
    0x97, 0xf0, 0x21, 0x29, 0x5a, 0xbc, 0x64, 0x8f, 0xde, 0xab, 0xfa, 0xfd, 0xc5, 0xae, 0x72, 0xc5,
];

/// One verified `NIR1` report, reached as an exported artifact.
#[derive(Clone, Copy, Debug)]
pub struct NonInterferenceSubjectV1 {
    report_digest: [u8; 32],
    all_equal: bool,
}

impl NonInterferenceSubjectV1 {
    /// Verify `report` over its execution artifacts and keep its verdict.
    ///
    /// The subject artifact digest is the BLAKE3 of the exact `report` bytes.
    ///
    /// # Errors
    /// Returns the independent verifier's refusal of a malformed, incomplete,
    /// untrusted or incorrectly signed report or execution artifact.
    pub fn new(
        report: &[u8],
        trusted_signer_public_key: &[u8; 32],
        trusted_executor_public_keys: &[[u8; 32]],
        execution_artifacts: &[Vec<u8>],
    ) -> Result<Self, IndependentNonInterferenceReportErrorV1> {
        verify_non_interference_report_v1(
            report,
            trusted_signer_public_key,
            trusted_executor_public_keys,
            execution_artifacts,
        )
        .map(|all_equal| Self {
            report_digest: *blake3::hash(report).as_bytes(),
            all_equal,
        })
    }

    /// The executor declaration the composition root hands to the evaluator.
    ///
    /// It pins only the positive family's schema, so no attempt of another
    /// family reaches the subject.
    #[must_use]
    pub fn executor_declaration(&self) -> FixtureExecutorV1 {
        let mut schema_digests = [[0; 32]; 7];
        schema_digests[usize::from(FixtureFamily::Positive.code())] = POSITIVE_SCHEMA_DIGEST;
        FixtureExecutorV1 {
            provider: ProviderKey {
                provider_id: PROVIDER_ID.to_owned(),
                contract_version: CONTRACT_VERSION.to_owned(),
                abi_major: ABI_MAJOR,
                abi_minor: ABI_MINOR,
            },
            subject_adapter: SubjectAdapterKind::ExportedArtifact,
            schema_digests,
            implementation_digest: self.report_digest,
            capability_ids: vec![CAPABILITY_ID.to_owned()],
        }
    }

    /// The provider's canonical output record for the positive case.
    fn positive_record(&self, case_id: &str) -> Vec<u8> {
        let mut bytes = serde_json::to_vec(&serde_json::json!({
            "case_id": case_id,
            "claim_layer": "knowledge-non-interference",
            "family": "positive",
            "oracle": {"kind": "canonical-output"},
            "output": {
                "public_outputs_equal": self.all_equal,
                "secret_observations_absent": self.all_equal,
            },
        }))
        .unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }
}

impl SubjectAdapter for NonInterferenceSubjectV1 {
    fn kind(&self) -> SubjectAdapterKind {
        SubjectAdapterKind::ExportedArtifact
    }

    fn subject_artifact_digest(&self) -> [u8; 32] {
        self.report_digest
    }

    fn execute(&mut self, attempt: &CaseAttempt) -> Result<SubjectObservation, AdapterError> {
        let declared = attempt.claim_layer == ClaimLayer::KnowledgeNonInterference
            && attempt.family == FixtureFamily::Positive
            && blake3::hash(&attempt.schema.bytes).as_bytes() == &POSITIVE_SCHEMA_DIGEST;
        let result = if declared {
            SubjectResult::Output(self.positive_record(&attempt.case_id))
        } else {
            SubjectResult::Unavailable
        };
        Ok(SubjectObservation {
            result,
            usage: ResourceUsage::default(),
        })
    }
}
