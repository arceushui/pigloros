//! The keys of the store manifest and the digests a published report is found by.
//!
//! | Space | Key | Value |
//! |---|---|---|
//! | 0 | `0 \|\| 0 \|\| profile digest` | newest CHS1 segment digest |
//! | 1 | `1 \|\| 0 \|\| report digest` | CPI1 digest |
//! | 2 | `2 \|\| artifact kind \|\| artifact digest` | CRM1 digest |
//! | 3 | `3 \|\| field code \|\| referenced digest \|\| report digest` | CPI1 digest |

use super::ConformancePublicationIndexV1;
use crate::{
    CaseOutcomeV1, ConformanceArtifactKindV1, ConformanceReportV1, ImplementationIdentityV1,
    IndependenceEvidenceV1,
};
use std::collections::BTreeSet;

pub(super) const PROFILE_SPACE: u8 = 0;
pub(super) const REPORT_SPACE: u8 = 1;
pub(super) const TOMBSTONE_SPACE: u8 = 2;
pub(super) const REFERENCE_SPACE: u8 = 3;

/// The field codes of space 3. A code is never reused; a new digest field takes the next one.
pub(super) const REFERENCE_CODES: std::ops::RangeInclusive<u8> = 0..=24;

fn key(space: u8, tag: u8, digest: &[u8; 32]) -> Vec<u8> {
    let mut key = vec![space, tag];
    key.extend_from_slice(digest);
    key
}

pub(super) fn profile_key(profile_digest: &[u8; 32]) -> Vec<u8> {
    key(PROFILE_SPACE, 0, profile_digest)
}

pub(super) fn report_key(report_digest: &[u8; 32]) -> Vec<u8> {
    key(REPORT_SPACE, 0, report_digest)
}

pub(super) fn tombstone_key(kind: ConformanceArtifactKindV1, digest: &[u8; 32]) -> Vec<u8> {
    key(TOMBSTONE_SPACE, kind.wire_code().to_le_bytes()[0], digest)
}

/// The prefix of the space 3 keys of the reports that bind `digest` under `code`.
pub(super) fn reference_prefix(code: u8, digest: &[u8; 32]) -> Vec<u8> {
    key(REFERENCE_SPACE, code, digest)
}

/// The space 3 keys of a report, one for each distinct code and digest.
///
/// `snapshot` is the TPS1 digest the CTP1 policy of the index binds.
pub(super) fn reference_keys(
    report: &ConformanceReportV1,
    index: &ConformancePublicationIndexV1,
    snapshot: [u8; 32],
) -> Vec<Vec<u8>> {
    references(report, index, snapshot)
        .into_iter()
        .map(|(code, digest)| {
            let mut key = reference_prefix(code, &digest);
            key.extend_from_slice(&index.report_digest);
            key
        })
        .collect()
}

/// Every digest a report and its index bind, with its field code.
///
/// The records are taken apart field by field, so that a new field does not compile until it is
/// either given a code or named as holding no digest.
fn references(
    report: &ConformanceReportV1,
    index: &ConformancePublicationIndexV1,
    snapshot: [u8; 32],
) -> BTreeSet<(u8, [u8; 32])> {
    let ConformanceReportV1 {
        report_id: _,
        subject_artifact_digest,
        profile_digest,
        normative_spec_digest,
        execution_profile_digest,
        fixture_bundle_digest,
        evaluator_source_digest,
        evaluator_binary_digest,
        evaluator_protocol_digest,
        implementation,
        independence,
        cases,
        passed: _,
        failed: _,
        skipped: _,
        unavailable: _,
        not_applicable: _,
        replay_claim: _,
        redaction_state: _,
        limitations_digest,
        evaluator_build_provenance_digest,
        report_digest: _,
    } = report;
    let ImplementationIdentityV1 {
        implementation_id: _,
        source_digest,
        build_digest,
        binary_digest,
        public_contract_digest,
        organization_id: _,
    } = implementation;
    let IndependenceEvidenceV1 {
        technical_independent: _,
        authorship_independent: _,
        organizational_independent: _,
        declaration_digest,
        shared_code_audit_digest,
        reviewer_ids: _,
    } = independence;
    let mut references = BTreeSet::from([
        (0, index.attestation_object),
        (1, *subject_artifact_digest),
        (2, *profile_digest),
        (3, *normative_spec_digest),
        (4, *execution_profile_digest),
        (5, *fixture_bundle_digest),
        (6, *evaluator_source_digest),
        (7, *evaluator_binary_digest),
        (8, *evaluator_protocol_digest),
        (9, *limitations_digest),
        (10, *evaluator_build_provenance_digest),
        (11, index.evaluator_release_object),
        (12, *source_digest),
        (13, *build_digest),
        (14, *binary_digest),
        (15, *public_contract_digest),
        (16, *declaration_digest),
        (17, *shared_code_audit_digest),
        (23, index.trust_policy_object),
        (24, snapshot),
    ]);
    for case in cases {
        let CaseOutcomeV1 {
            case_id: _,
            fixture_digest,
            execution_profile_digest,
            mode: _,
            claim_layer: _,
            outcome: _,
            first_coordinate: _,
            expected_digest,
            actual_digest,
            expected_error: _,
            actual_error: _,
            replay_claim: _,
            redaction_state: _,
            provenance_digest,
        } = case;
        references.extend([
            (18, *fixture_digest),
            (19, *execution_profile_digest),
            (22, *provenance_digest),
        ]);
        references.extend(expected_digest.map(|digest| (20, digest)));
        references.extend(actual_digest.map(|digest| (21, digest)));
    }
    references
}

#[cfg(test)]
mod tests {
    use super::{
        profile_key, reference_keys, reference_prefix, report_key, tombstone_key, REFERENCE_CODES,
    };
    use crate::conformance_publication::{
        ConformancePublicationIndexV1, EvidenceClassV1, LifecycleCeilingV1,
    };
    use crate::{
        CaseOutcomeStatusV1, CaseOutcomeV1, ClaimLayerV1, ConformanceArtifactKindV1,
        ConformanceReportV1, ExecutionModeV1, ImplementationIdentityV1, IndependenceEvidenceV1,
        RedactionStateV1, ReplayClaimV1,
    };

    /// A digest of one repeated byte.
    const fn of(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    /// A report and index whose digest in field code `n` is `n` repeated.
    fn records() -> (ConformanceReportV1, ConformancePublicationIndexV1) {
        let case = CaseOutcomeV1 {
            case_id: "case".to_owned(),
            fixture_digest: of(18),
            execution_profile_digest: of(19),
            mode: ExecutionModeV1::Local,
            claim_layer: ClaimLayerV1::ArtifactIntegrity,
            outcome: CaseOutcomeStatusV1::Pass,
            first_coordinate: None,
            expected_digest: Some(of(20)),
            actual_digest: Some(of(21)),
            expected_error: None,
            actual_error: None,
            replay_claim: ReplayClaimV1::Exact,
            redaction_state: RedactionStateV1::None,
            provenance_digest: of(22),
        };
        let report = ConformanceReportV1 {
            report_id: [0; 16],
            subject_artifact_digest: of(1),
            profile_digest: of(2),
            normative_spec_digest: of(3),
            execution_profile_digest: of(4),
            fixture_bundle_digest: of(5),
            evaluator_source_digest: of(6),
            evaluator_binary_digest: of(7),
            evaluator_protocol_digest: of(8),
            implementation: ImplementationIdentityV1 {
                implementation_id: "implementation".to_owned(),
                source_digest: of(12),
                build_digest: of(13),
                binary_digest: of(14),
                public_contract_digest: of(15),
                organization_id: None,
            },
            independence: IndependenceEvidenceV1 {
                technical_independent: true,
                authorship_independent: true,
                organizational_independent: false,
                declaration_digest: of(16),
                shared_code_audit_digest: of(17),
                reviewer_ids: Vec::new(),
            },
            cases: vec![case.clone(), case],
            passed: 2,
            failed: 0,
            skipped: 0,
            unavailable: 0,
            not_applicable: 0,
            replay_claim: ReplayClaimV1::Exact,
            redaction_state: RedactionStateV1::None,
            limitations_digest: of(9),
            evaluator_build_provenance_digest: of(10),
            report_digest: of(99),
        };
        let index = ConformancePublicationIndexV1 {
            report_digest: of(99),
            attestation_object: of(0),
            subject_object: of(1),
            profile_digest: of(2),
            fixture_bundle_object: of(5),
            evaluator_object: of(7),
            evaluator_release_object: of(11),
            limitations_object: of(9),
            build_provenance_object: of(10),
            trust_policy_object: of(23),
            signer_key_id: of(50),
            claim_layers: vec![ClaimLayerV1::ArtifactIntegrity],
            evidence_class: EvidenceClassV1::LocalRelaxationEngineeringEvidence,
            lifecycle_ceiling: LifecycleCeilingV1::Candidate,
            record_digest: of(0),
        };
        (report, index)
    }

    #[test]
    fn every_digest_field_has_its_own_code_and_a_repeat_gives_one_key() {
        let (report, index) = records();
        let expected: Vec<Vec<u8>> = REFERENCE_CODES
            .map(|code| {
                let mut key = vec![3, code];
                key.extend_from_slice(&of(code));
                key.extend_from_slice(&of(99));
                key
            })
            .collect();
        assert_eq!(expected.len(), 25);
        assert_eq!(reference_keys(&report, &index, of(24)), expected);
    }

    #[test]
    fn an_absent_case_digest_gives_no_key() {
        let (mut report, index) = records();
        for case in &mut report.cases {
            case.expected_digest = None;
            case.actual_digest = None;
        }
        assert_eq!(reference_keys(&report, &index, of(24)).len(), 23);
    }

    #[test]
    fn each_space_has_its_own_key_shape() {
        let digest = of(7);
        let shaped = |space: u8, tag: u8| [&[space, tag][..], &digest].concat();
        assert_eq!(profile_key(&digest), shaped(0, 0));
        assert_eq!(report_key(&digest), shaped(1, 0));
        for (kind, code) in [
            (ConformanceArtifactKindV1::ConformanceProfile, 1),
            (ConformanceArtifactKindV1::FixtureBundle, 2),
            (ConformanceArtifactKindV1::EvaluatorBinary, 6),
            (ConformanceArtifactKindV1::Report, 7),
        ] {
            assert_eq!(tombstone_key(kind, &digest), shaped(2, code));
        }
        assert_eq!(reference_prefix(5, &digest), shaped(3, 5));
    }
}
