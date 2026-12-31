use pos_core::{
    ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
    ArtifactTransitionRuleV1, ErasureAcknowledgementOutcomeV1, ErasureAcknowledgementProvenanceV1,
    ErasureArtifactTransitionV1, ErasureErrorV1, ErasureInventoryCategoryV1,
    ErasureInventoryResultV1, ErasureLifecycleV1, ErasureObligationV1, ErasureReceiptInputV1,
    ErasureReceiptInventoriesV1, ErasureRecordedProgressV1, ErasureReferenceV1,
    ErasureReplayClaimV1, ErasureRequestV1, ErasureRetryAdmissionInputV1, ErasureRetryAdmissionV1,
    LocalErasureDisclosureV1, LocalErasureOwnerResultV1, LocalErasureSignatureV1,
    RegisteredArtifactV1, ReplayClaimEvaluatorV1, LOCAL_ERASURE_ATTEMPT_WINDOW_V1,
};

use super::authority::LocalErasureAuthorityV1;
use super::freeze::{data_class, LOCAL_FREEZE_POSITION};
use super::{LOCAL_ERASURE_AUTO_RETRY_MAX_V1, LOCAL_ERASURE_POLICY_REFERENCE_V1};
use crate::ErasureAuthorityReadViewV1;

const CORE_FILLED: ErasureReferenceV1 = ErasureReferenceV1::from_digest([0; 32]);

const NO_DISCLOSURE: ErasureReferenceV1 = ErasureReferenceV1::from_digest([0; 32]);

fn positively_acknowledged(
    progress: &ErasureRecordedProgressV1,
    obligation: ErasureReferenceV1,
) -> bool {
    progress.effective.iter().any(|acknowledgement| {
        acknowledgement.obligation() == obligation
            && acknowledgement.outcome() == ErasureAcknowledgementOutcomeV1::Acknowledged
    })
}

fn has_transient_negative(
    view: &dyn ErasureAuthorityReadViewV1,
    progress: &ErasureRecordedProgressV1,
) -> bool {
    progress
        .effective
        .iter()
        .filter(|acknowledgement| {
            acknowledgement.outcome() == ErasureAcknowledgementOutcomeV1::Negative
        })
        .any(|acknowledgement| {
            view.retained_object(acknowledgement.evidence())
                .and_then(|bytes| LocalErasureSignatureV1::from_canonical_cbor(&bytes).ok())
                .and_then(|signature| view.retained_object(signature.signed_digest))
                .and_then(|bytes| LocalErasureOwnerResultV1::from_canonical_cbor(&bytes).ok())
                .is_some_and(|result| result.error == Some(ErasureErrorV1::ReplicaTimeout))
        })
}

fn class_rule(ack_class: &str, positive: bool) -> Option<(ArtifactTransitionRuleV1, bool)> {
    match ack_class {
        "key-registry" => Some((ArtifactTransitionRuleV1::Remove, false)),
        "artifact-store" | "managed-report" | "client-cache-signal" => {
            Some((ArtifactTransitionRuleV1::RedactViews, false))
        }
        "export-recipient" | "local-replica" => {
            Some((ArtifactTransitionRuleV1::PreserveExact, false))
        }
        "host-record" | "local-backup-inventory" => {
            Some((ArtifactTransitionRuleV1::PreserveExact, true))
        }
        other => revision_class_rule(other).or_else(|| payload_class_rule(other, positive)),
    }
}

fn payload_class_rule(ack_class: &str, positive: bool) -> Option<(ArtifactTransitionRuleV1, bool)> {
    (ack_class == "timeline-payload").then_some(if positive {
        (ArtifactTransitionRuleV1::RetainStructure, false)
    } else {
        (ArtifactTransitionRuleV1::PreserveExact, true)
    })
}

fn revision_class_rule(ack_class: &str) -> Option<(ArtifactTransitionRuleV1, bool)> {
    (ack_class == "gateway-revision").then_some((ArtifactTransitionRuleV1::RetainStructure, true))
}

const fn attempt_due(ordinal: u64, transient: bool) -> bool {
    ordinal == 0 || (ordinal <= LOCAL_ERASURE_AUTO_RETRY_MAX_V1 && transient)
}

impl LocalErasureAuthorityV1 {
    pub(super) fn next_attempt(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        erq1: &ErasureRequestV1,
        progress: &ErasureRecordedProgressV1,
    ) -> Result<Option<(ErasureRetryAdmissionV1, Vec<u8>)>, ErasureErrorV1> {
        let ordinal = progress.completed_attempt_count;
        let transient = ordinal != 0 && has_transient_negative(view, progress);
        if !attempt_due(ordinal, transient) {
            return Ok(None);
        }
        let unresolved = progress
            .obligations
            .iter()
            .filter(|obligation| !positively_acknowledged(progress, obligation.reference()))
            .copied()
            .collect::<Vec<_>>();
        progress
            .latest_receipt
            .as_ref()
            .map_or_else(
                || Some((LOCAL_FREEZE_POSITION + 1, erq1.horizon_position())),
                |receipt| {
                    receipt
                        .issue_position()
                        .checked_add(1)
                        .and_then(|admitted| {
                            admitted
                                .checked_add(LOCAL_ERASURE_ATTEMPT_WINDOW_V1)
                                .map(|deadline| (admitted, deadline))
                        })
                },
            )
            .zip(self.bundle_reference)
            .ok_or(ErasureErrorV1::PolicyConflict)
            .and_then(|((admitted_position, deadline_position), trust)| {
                ErasureRetryAdmissionV1::new(ErasureRetryAdmissionInputV1 {
                    request: erq1.reference(),
                    attempt_ordinal: ordinal,
                    source_receipt: progress
                        .latest_receipt
                        .as_ref()
                        .map(pos_core::ErasureReceiptV1::receipt_digest),
                    unresolved_obligations: unresolved
                        .iter()
                        .map(ErasureObligationV1::reference)
                        .collect(),
                    command_identities: unresolved
                        .iter()
                        .map(ErasureObligationV1::command_identity)
                        .collect(),
                    policy: erq1.policy(),
                    trust,
                    admitted_position,
                    deadline_position,
                    authorization_provenance: erq1.authorization(),
                })
            })
            .and_then(|admission| {
                self.bundle
                    .to_canonical_cbor()
                    .map(|bundle| Some((admission, bundle)))
            })
    }

    pub(super) fn receipt_input(
        &self,
        erq1: &ErasureRequestV1,
        progress: &ErasureRecordedProgressV1,
    ) -> Result<(ErasureReceiptInputV1, Vec<Vec<u8>>), ErasureErrorV1> {
        let data_class = data_class(erq1.scope());
        progress
            .active
            .as_ref()
            .ok_or(ErasureErrorV1::PolicyConflict)
            .and_then(|attempt| {
                progress
                    .obligations
                    .iter()
                    .map(|obligation| self.inventory_row(progress, obligation, data_class))
                    .collect::<Result<Vec<_>, _>>()
                    .map(|rows| {
                        let complete = progress.obligations.iter().all(|obligation| {
                            positively_acknowledged(progress, obligation.reference())
                        });
                        let executed = u64::try_from(attempt.unresolved_obligations().len())
                            .unwrap_or(u64::MAX);
                        let (lifecycle, issue_position) = if complete {
                            (
                                ErasureLifecycleV1::Complete,
                                attempt.admitted_position().saturating_add(executed),
                            )
                        } else {
                            (
                                ErasureLifecycleV1::PartialFailure,
                                attempt.deadline_position(),
                            )
                        };
                        receipt_of(rows, lifecycle, issue_position)
                    })
            })
    }

    fn inventory_row(
        &self,
        progress: &ErasureRecordedProgressV1,
        obligation: &ErasureObligationV1,
        data_class: ArtifactDataClassV1,
    ) -> Result<(ErasureInventoryResultV1, Option<Vec<u8>>), ErasureErrorV1> {
        let acknowledgement = progress
            .effective
            .iter()
            .find(|acknowledgement| acknowledgement.obligation() == obligation.reference());
        let target = obligation.target();
        let positive = positively_acknowledged(progress, obligation.reference());
        let state = if positive {
            ArtifactStateV1::TransitionApplied
        } else {
            ArtifactStateV1::Retained
        };
        self.bundle
            .owners
            .iter()
            .find(|row| row.owner_ref == obligation.owner())
            .and_then(|row| class_rule(&row.ack_class, positive).map(|rule| (row, rule)))
            .ok_or(ErasureErrorV1::ScopeInvalid)
            .and_then(|(row, (transition_rule, discloses))| {
                ReplayClaimEvaluatorV1::evaluate(
                    ErasureReplayClaimV1::Exact,
                    &[ArtifactClaimInputV1 {
                        registration: RegisteredArtifactV1::new(
                            target.artifact_class,
                            obligation.reference(),
                            data_class,
                            // `evaluate` ignores key role; only destruction diagnostics inspect key dependencies.
                            None,
                            obligation.owner(),
                            ArtifactOptionalityV1::Required,
                            transition_rule,
                        ),
                        current_claim: ErasureReplayClaimV1::Exact,
                        state,
                    }],
                )
                .and_then(|evaluation| {
                    discloses
                        .then(|| LocalErasureDisclosureV1 {
                            ack_class: row.ack_class.clone(),
                            policy: LOCAL_ERASURE_POLICY_REFERENCE_V1,
                        })
                        .map(|disclosure| {
                            disclosure.to_canonical_cbor().and_then(|bytes| {
                                disclosure.reference().map(|reference| (reference, bytes))
                            })
                        })
                        .transpose()
                        .map(|disclosure| (evaluation.replay_claim(), disclosure))
                })
            })
            .map(|(to, disclosure)| {
                (
                    ErasureInventoryResultV1 {
                        category: obligation.category(),
                        target,
                        transition: ErasureArtifactTransitionV1 {
                            from: ErasureReplayClaimV1::Exact,
                            to,
                            reason: obligation.command_identity(),
                            owner: obligation.owner(),
                            acknowledgements: acknowledgement
                                .map_or(CORE_FILLED, ErasureAcknowledgementProvenanceV1::evidence),
                            provenance: obligation.reference(),
                        },
                        retained_disclosure: disclosure
                            .as_ref()
                            .map_or(NO_DISCLOSURE, |(reference, _)| *reference),
                    },
                    disclosure.map(|(_, bytes)| bytes),
                )
            })
    }
}

fn receipt_of(
    rows: Vec<(ErasureInventoryResultV1, Option<Vec<u8>>)>,
    lifecycle: ErasureLifecycleV1,
    issue_position: u64,
) -> (ErasureReceiptInputV1, Vec<Vec<u8>>) {
    let mut inventories = ErasureReceiptInventoriesV1 {
        artifacts: Vec::new(),
        keys: Vec::new(),
        replicas: Vec::new(),
        backups: Vec::new(),
    };
    let mut disclosures = Vec::new();
    for (row, disclosure) in rows {
        match row.category {
            ErasureInventoryCategoryV1::Artifact => inventories.artifacts.push(row),
            ErasureInventoryCategoryV1::Key => inventories.keys.push(row),
            ErasureInventoryCategoryV1::Replica => inventories.replicas.push(row),
            ErasureInventoryCategoryV1::Backup => inventories.backups.push(row),
        }
        disclosures.extend(disclosure);
    }
    disclosures.sort_unstable();
    disclosures.dedup();
    (
        ErasureReceiptInputV1 {
            request: CORE_FILLED,
            terminal_state: CORE_FILLED,
            coordinator: CORE_FILLED,
            lifecycle,
            freeze_position: 0,
            acknowledgements: Vec::new(),
            frozen_targets: Vec::new(),
            pending_owners: Vec::new(),
            failed_owners: Vec::new(),
            inventories,
            replay_claim: ErasureReplayClaimV1::Exact,
            policy: CORE_FILLED,
            trust: CORE_FILLED,
            provenance: CORE_FILLED,
            issue_position,
            signature: CORE_FILLED,
            receipt_digest: CORE_FILLED,
        },
        disclosures,
    )
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::erasure_local_authority::LOCAL_ERASURE_CLASSIFICATION_V1;

    #[test]
    fn every_classified_acknowledgement_class_has_a_rule() {
        for (_, _, _, ack_class) in LOCAL_ERASURE_CLASSIFICATION_V1 {
            assert!(class_rule(ack_class, false).is_some(), "{ack_class}");
        }
        assert_eq!(
            class_rule("key-registry", true),
            Some((ArtifactTransitionRuleV1::Remove, false))
        );
        for always_negative in ["host-record", "local-backup-inventory"] {
            assert_eq!(
                class_rule(always_negative, false),
                Some((ArtifactTransitionRuleV1::PreserveExact, true))
            );
        }
        assert_eq!(
            class_rule("timeline-payload", false),
            Some((ArtifactTransitionRuleV1::PreserveExact, true))
        );
        assert_eq!(
            class_rule("timeline-payload", true),
            Some((ArtifactTransitionRuleV1::RetainStructure, false))
        );
        assert_eq!(class_rule("unclassified", false), None);
        assert_eq!(
            class_rule("gateway-revision", true),
            Some((ArtifactTransitionRuleV1::RetainStructure, true))
        );
        assert_eq!(revision_class_rule("other"), None);
    }

    #[test]
    fn only_attempt_0_and_three_transient_retries_are_due() {
        assert!(attempt_due(0, false));
        for ordinal in 1..=LOCAL_ERASURE_AUTO_RETRY_MAX_V1 {
            assert!(attempt_due(ordinal, true), "{ordinal}");
            assert!(!attempt_due(ordinal, false), "{ordinal}");
        }
        assert_eq!(LOCAL_ERASURE_AUTO_RETRY_MAX_V1, 3);
        assert!(!attempt_due(LOCAL_ERASURE_AUTO_RETRY_MAX_V1 + 1, true));
    }
}
