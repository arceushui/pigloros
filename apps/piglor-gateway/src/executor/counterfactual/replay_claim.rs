//! The replay claim of a Fork under a deterministic profile.
//!
//! The host starts from `exact` and evaluates one required artifact: the
//! parent history through the cut. Every other input of a Fork has a check of
//! its own.

use pos_conformance::ReplayClaimV1;
use pos_core::{
    ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
    ArtifactTransitionRuleV1, ErasureArtifactClassV1, ErasureErrorV1, ErasureReferenceV1,
    ErasureReplayClaimV1, RegisteredArtifactV1, ReplayClaimEvaluationV1, ReplayClaimEvaluatorV1,
};
use pos_runtime::{export_owner_ref_v1, SubjectExportClassV1};

/// The evaluation of the parent history that `parent_cut_digest` names, in
/// `state`: retained only when that digest was just read.
///
/// # Errors
/// The evaluator's refusal, which one artifact without a key role cannot
/// cause.
pub fn parent_history_evaluation(
    parent_cut_digest: [u8; 32],
    state: ArtifactStateV1,
) -> Result<ReplayClaimEvaluationV1, ErasureErrorV1> {
    let owner = export_owner_ref_v1(SubjectExportClassV1::Events);
    let history = ArtifactClaimInputV1 {
        registration: RegisteredArtifactV1::new(
            ErasureArtifactClassV1::TimelineReplay,
            ErasureReferenceV1::from_digest(parent_cut_digest),
            ArtifactDataClassV1::PrivateSubjectData,
            None,
            ErasureReferenceV1::from_digest(owner),
            ArtifactOptionalityV1::Required,
            ArtifactTransitionRuleV1::Remove,
        ),
        current_claim: ErasureReplayClaimV1::Exact,
        state,
    };
    ReplayClaimEvaluatorV1::evaluate(ErasureReplayClaimV1::Exact, &[history])
}

/// The requested claim of a plan whose parent cut digest was just read.
#[must_use]
pub fn requested_claim(parent_cut_digest: [u8; 32]) -> ReplayClaimV1 {
    parent_history_evaluation(parent_cut_digest, ArtifactStateV1::Retained)
        .map_or(ReplayClaimV1::UnverifiableArtifactsMissing, |evaluation| {
            ReplayClaimV1::Exact.after_artifact_evaluation(&evaluation)
        })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    const CUT: [u8; 32] = [0x6c; 32];

    #[test]
    fn a_parent_history_that_was_read_keeps_the_exact_claim() -> Result<(), ErasureErrorV1> {
        assert_eq!(requested_claim(CUT), ReplayClaimV1::Exact);
        let evaluation = parent_history_evaluation(CUT, ArtifactStateV1::Retained)?;
        assert_eq!(evaluation.replay_claim(), ErasureReplayClaimV1::Exact);
        let artifacts: Vec<_> = evaluation
            .artifacts()
            .iter()
            .map(|artifact| (artifact.artifact_class(), artifact.artifact_digest()))
            .collect();
        let history = ErasureReferenceV1::from_digest(CUT);
        assert_eq!(
            artifacts,
            vec![(ErasureArtifactClassV1::TimelineReplay, history)]
        );
        Ok(())
    }

    #[test]
    fn a_parent_history_that_is_missing_cannot_be_verified() -> Result<(), ErasureErrorV1> {
        let evaluation = parent_history_evaluation(CUT, ArtifactStateV1::MissingParentCut)?;
        assert_eq!(
            evaluation.replay_claim(),
            ErasureReplayClaimV1::UnverifiableArtifactsMissing
        );
        Ok(())
    }
}
