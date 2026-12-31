#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

//! Public regression coverage for the Wave 8 evidence wire contract.

use pos_conformance::*;
use std::collections::BTreeMap;

fn executed_non_interference_matrix() -> Vec<NonInterferenceCaseV1> {
    execute_wave8_non_interference_matrix([1; 32], |run| {
        let Some(profile) = non_interference_capture_profiles_v1()
            .into_iter()
            .find(|profile| profile.fixture_id == run.subject.fixture_id)
        else {
            return Err(NonInterferenceExecutionErrorV1::CaptureUnavailable);
        };
        normalize_non_interference_capture_v1(
            run.subject.fixture_id,
            NonInterferenceRawCaptureV1 {
                surface_names: profile.surface_names.clone(),
                authoritative: profile
                    .surface_names
                    .iter()
                    .map(|_| run.subject.permitted_input.to_vec())
                    .collect(),
                public: profile
                    .surface_names
                    .iter()
                    .map(|_| b"public".to_vec())
                    .collect(),
                operational: profile
                    .surface_normalizations
                    .iter()
                    .copied()
                    .map(test_raw_operational)
                    .collect(),
                unexpected_network_accesses: 0,
                provenance_digest: [8; 32],
            },
        )
    })
    .unwrap_or_default()
}

fn test_raw_operational(
    normalization: NonInterferenceNormalizationV1,
) -> NonInterferenceRawOperationalV1 {
    match normalization {
        NonInterferenceNormalizationV1::CategoryCountDigest => {
            NonInterferenceRawOperationalV1::CategoryCountDigest {
                category: 1,
                count: 1,
                digest: [7; 32],
                excluded_sensitive: Vec::new(),
            }
        }
        NonInterferenceNormalizationV1::CountClass => NonInterferenceRawOperationalV1::CountClass {
            class: 1,
            count: 1,
            excluded_sensitive: Vec::new(),
        },
        NonInterferenceNormalizationV1::CategoryCount => {
            NonInterferenceRawOperationalV1::CategoryCount {
                category: 1,
                count: 1,
                excluded_sensitive: Vec::new(),
            }
        }
        NonInterferenceNormalizationV1::CategoryCountPaddedLength => {
            NonInterferenceRawOperationalV1::CategoryCountPaddedLength {
                category: 1,
                count: 1,
                padded_length: 64,
                excluded_sensitive: Vec::new(),
            }
        }
        NonInterferenceNormalizationV1::OmitOperational => {
            NonInterferenceRawOperationalV1::OmitOperational {
                excluded_sensitive: Vec::new(),
            }
        }
        NonInterferenceNormalizationV1::ByteExact => {
            NonInterferenceRawOperationalV1::ByteExact(b"operational".to_vec())
        }
    }
}

#[derive(Clone, Copy)]
enum EvidenceField {
    Magic,
    Version,
    Manifest,
    Contract,
}

impl EvidenceField {
    const fn index(self) -> usize {
        match self {
            Self::Magic => 0,
            Self::Version => 1,
            Self::Manifest => 2,
            Self::Contract => 10,
        }
    }
}

#[derive(Clone, Copy)]
enum ManifestField {
    ExecutionProfile,
}

impl ManifestField {
    const fn index(self) -> usize {
        match self {
            Self::ExecutionProfile => 14,
        }
    }
}

#[derive(Clone, Copy)]
enum ReportField {
    FollowOnCounts,
    Digest,
}

impl ReportField {
    const fn index(self) -> usize {
        match self {
            Self::FollowOnCounts => 20,
            Self::Digest => 21,
        }
    }
}

#[derive(Clone, Copy)]
enum VerificationField {
    FirstError,
    CheckedArtifactCount,
    ResultDigest,
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn replace_canonical_u8(bytes: &[u8], value: u8) -> Vec<u8> {
    let mut noncanonical = bytes.to_vec();
    let magic = EVIDENCE_ENVELOPE_MAGIC_V1.as_bytes();
    let magic_start = noncanonical
        .windows(magic.len())
        .position(|candidate| candidate == magic)
        .unwrap_or_else(|| std::panic::resume_unwind(Box::new("evidence magic is absent")));
    let value_index = magic_start + magic.len();
    assert_eq!(noncanonical[value_index], value);
    noncanonical.splice(value_index..=value_index, [0x18, value]);
    noncanonical
}

impl VerificationField {
    const fn index(self) -> usize {
        match self {
            Self::FirstError => 14,
            Self::CheckedArtifactCount => 15,
            Self::ResultDigest => 17,
        }
    }
}

#[derive(Clone, Copy)]
enum VerificationErrorField {
    Code,
}

impl VerificationErrorField {
    const fn index(self) -> usize {
        match self {
            Self::Code => 0,
        }
    }
}

fn public_evidence_fixture() -> MoatProofEvidenceV1 {
    MoatProofEvidenceV1 {
        format_version: EVIDENCE_FORMAT_V1,
        manifest: ReproManifestV1 {
            format_version: EVIDENCE_FORMAT_V1,
            input_digest: [1; 32],
            execution_mode: ExecutionModeV1::Local,
            fork_cut_seq: Some(2),
            seed: 7,
            resource_limit: 100,
            network_enabled: false,
            reproducibility_class: ReproducibilityClassV1::ProfileRecomputation,
            execution_profile: "deterministic-v1".to_owned(),
            execution_profile_digest: [3; 32],
            trust_policy_snapshot_digest: [4; 32],
            artifact_closure_digest: [5; 32],
            evaluator_digest: [6; 32],
            replay_claim: ReplayClaimV1::Exact,
            plugin_versions: BTreeMap::from([("world".to_owned(), "1".to_owned())]),
            scenario_room_digest: [4; 32],
            scheduler_digest: [9; 32],
            budget_digest: [10; 32],
        },
        authoritative_events: vec![
            AuthoritativeEventV1 {
                seq: 1,
                tick: 1,
                entity: "body".to_owned(),
                event_type: "world.observation.v1".to_owned(),
                payload_digest: [1; 32],
                causation_seq: None,
            },
            AuthoritativeEventV1 {
                seq: 2,
                tick: 1,
                entity: "agent".to_owned(),
                event_type: "proof.agent.reaction.v1".to_owned(),
                payload_digest: [2; 32],
                causation_seq: Some(1),
            },
            AuthoritativeEventV1 {
                seq: 3,
                tick: 2,
                entity: "host".to_owned(),
                event_type: "experiment.lifecycle.consent-closed.v1".to_owned(),
                payload_digest: [7; 32],
                causation_seq: None,
            },
        ],
        projections: vec![ProjectionEvidenceV1 {
            reducer: "world".to_owned(),
            entity: "body".to_owned(),
            state: serde_json::json!({"x": 1}),
        }],
        causal_trace: vec![CausalTraceEntryV1 {
            cause_seq: 1,
            effect_seq: 2,
            relation: "physical_to_agent".to_owned(),
            visibility: "operator".to_owned(),
            dependency_class: DependencyClassV1::EndogenousRecomputed,
        }],
        structural_causal_trace: Vec::new(),
        uncertainty: vec![UncertaintyV1 {
            label: "agent_confidence".to_owned(),
            lower: 0.4,
            upper: 0.6,
            confidence: 0.9,
        }],
        participant_views: vec![ParticipantViewV1 {
            participant: "operator".to_owned(),
            visible_event_types: vec!["world.observation.v1".to_owned()],
            hidden_event_types: vec![
                "private.note".to_owned(),
                "proof.agent.reaction.v1".to_owned(),
                "experiment.lifecycle.consent-closed.v1".to_owned(),
            ],
            visible_events: vec![ParticipantEventV1 {
                seq: 1,
                event_type: "world.observation.v1".to_owned(),
                payload_digest: [1; 32],
            }],
        }],
        plugin_failures: Vec::new(),
        host_closure: HostClosureAuditV1 {
            subject: "subject".to_owned(),
            requested_after_seq: 1,
            effective_after_seq: 3,
            closure_event_seq: 3,
            closure_event_type: "experiment.lifecycle.consent-closed.v1".to_owned(),
            closure_payload_digest: [7; 32],
            halted_at_tick_boundary: true,
        },
        contract: proof_contract_fixture(),
    }
}

fn unsigned_executed_evidence_fixture() -> MoatProofEvidenceV1 {
    let mut evidence = public_evidence_fixture();
    evidence.contract.non_interference_status = NonInterferenceExecutionStatusV1::Executed;
    evidence.contract.non_interference = executed_non_interference_matrix();
    evidence
}

#[test]
fn unsigned_executed_public_evidence_is_rejected_by_the_independent_fork_verifier() {
    let serialized = ok(serde_json::to_string(&unsigned_executed_evidence_fixture()));
    let mut baseline: serde_json::Value = ok(serde_json::from_str(&serialized));
    let mut counterfactual = baseline.clone();
    baseline["manifest"]["fork_cut_seq"] = serde_json::json!(1);
    counterfactual["manifest"]["fork_cut_seq"] = serde_json::json!(1);
    baseline["authoritative_events"] = serde_json::json!([
        event_json(1, "body", "world.observation.v1", 1, None),
        event_json(2, "agent", "proof.agent.reaction.v1", 2, Some(1)),
        event_json(3, "society", "society.signal", 3, Some(2)),
    ]);
    counterfactual["authoritative_events"] = serde_json::json!([
        event_json(1, "body", "world.observation.v1", 1, None),
        event_json(2, "operator", "world.action.v1", 24, Some(1)),
        event_json(3, "body", "world.observation.v1", 25, Some(2)),
        event_json(4, "agent", "proof.agent.reaction.v1", 26, Some(3)),
        event_json(5, "society", "society.signal", 27, Some(4)),
    ]);
    let baseline_json = baseline.to_string();
    let counterfactual_json = counterfactual.to_string();
    let result =
        pos_reference::verify_fork_json(&baseline_json, &counterfactual_json, "world.action.v1");
    assert!(
        matches!(
            &result,
            Err(pos_reference::ReferenceError::InvalidForkEvidence(
                "signed non-interference execution evidence is required"
            ))
        ),
        "unexpected verification result: {result:?}"
    );
}

fn event_json(
    seq: u64,
    entity: &str,
    event_type: &str,
    digest: u8,
    causation_seq: Option<u64>,
) -> serde_json::Value {
    serde_json::json!({
        "seq": seq,
        "tick": seq,
        "entity": entity,
        "event_type": event_type,
        "payload_digest": vec![digest; 32],
        "causation_seq": causation_seq,
    })
}

fn artifact_evaluation(
    transition_rule: pos_core::ArtifactTransitionRuleV1,
    enclosing_claim: pos_core::ErasureReplayClaimV1,
) -> pos_core::ReplayClaimEvaluationV1 {
    use pos_core::{
        ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
        ErasureArtifactClassV1, ErasureReferenceV1, RegisteredArtifactV1, ReplayClaimEvaluatorV1,
    };

    let inputs = [
        (ErasureArtifactClassV1::ReproManifest, 71),
        (ErasureArtifactClassV1::CausalTrace, 72),
        (ErasureArtifactClassV1::Export, 73),
        (ErasureArtifactClassV1::ForkOrSnapshot, 74),
    ]
    .into_iter()
    .map(|(artifact_class, digest_byte)| ArtifactClaimInputV1 {
        registration: RegisteredArtifactV1::new(
            artifact_class,
            ErasureReferenceV1::from_digest([digest_byte; 32]),
            ArtifactDataClassV1::PrivateSubjectData,
            None,
            ErasureReferenceV1::from_digest([72; 32]),
            ArtifactOptionalityV1::Required,
            transition_rule,
        ),
        current_claim: enclosing_claim,
        state: ArtifactStateV1::TransitionApplied,
    })
    .collect::<Vec<_>>();
    ok(ReplayClaimEvaluatorV1::evaluate(enclosing_claim, &inputs))
}

#[test]
fn incomplete_artifact_closure_is_rejected_before_evidence_mutation() {
    use pos_core::{
        ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
        ArtifactTransitionRuleV1, ErasureArtifactClassV1, ErasureReferenceV1, ErasureReplayClaimV1,
        RegisteredArtifactV1, ReplayClaimEvaluatorV1,
    };

    let mut evidence = public_evidence_fixture();
    let original = evidence.clone();
    let incomplete = ok(ReplayClaimEvaluatorV1::evaluate(
        ErasureReplayClaimV1::Exact,
        &[ArtifactClaimInputV1 {
            registration: RegisteredArtifactV1::new(
                ErasureArtifactClassV1::CausalTrace,
                ErasureReferenceV1::from_digest([71; 32]),
                ArtifactDataClassV1::PrivateSubjectData,
                None,
                ErasureReferenceV1::from_digest([72; 32]),
                ArtifactOptionalityV1::Required,
                ArtifactTransitionRuleV1::PreserveExact,
            ),
            current_claim: ErasureReplayClaimV1::Exact,
            state: ArtifactStateV1::Retained,
        }],
    ));

    assert_eq!(
        evidence.apply_artifact_evaluation(&incomplete),
        Err(EvidenceError::IncompleteArtifactClosure)
    );
    assert_eq!(evidence, original);
}

#[test]
fn structural_evidence_export_replaces_causal_labels_with_minimized_edges() {
    use pos_core::ArtifactTransitionRuleV1;

    let mut evidence = public_evidence_fixture();
    let original_contract_digest = evidence.contract.counterfactual.contract_digest;
    evidence.causal_trace[0].relation = "deleted-subject-label".to_owned();
    evidence.causal_trace[0].visibility = "deleted-private-audience".to_owned();
    let evaluation = artifact_evaluation(
        ArtifactTransitionRuleV1::RetainStructure,
        pos_core::ErasureReplayClaimV1::Exact,
    );

    ok(evidence.apply_artifact_evaluation(&evaluation));

    assert!(evidence.causal_trace.is_empty());
    assert_eq!(evidence.structural_causal_trace.len(), 1);
    assert_eq!(
        evidence.manifest.replay_claim,
        ReplayClaimV1::StructuralOnly
    );
    assert_eq!(
        evidence.contract.counterfactual.replay_claim,
        ReplayClaimV1::StructuralOnly
    );
    assert_ne!(
        evidence.contract.counterfactual.contract_digest,
        original_contract_digest
    );
    assert_eq!(
        evidence.contract.counterfactual.contract_digest,
        ok(evidence.contract.counterfactual.calculated_digest())
    );
    let json = ok(evidence.to_json());
    let cbor = ok(evidence.to_canonical_cbor());
    assert!(!json.contains("deleted-subject-label"));
    assert!(!json.contains("deleted-private-audience"));
    assert!(!String::from_utf8_lossy(&cbor).contains("deleted-subject-label"));
    assert!(!String::from_utf8_lossy(&cbor).contains("deleted-private-audience"));
    assert_eq!(ok(MoatProofEvidenceV1::from_json(&json)), evidence);
    assert_eq!(
        ok(MoatProofEvidenceV1::from_canonical_cbor(&cbor)),
        evidence
    );
    assert_eq!(verify_evidence(&evidence), Ok(()));
}

#[test]
fn redacted_view_export_removes_protected_causal_labels() {
    let mut evidence = public_evidence_fixture();
    evidence.causal_trace[0].relation = "deleted-subject-label".to_owned();
    evidence.causal_trace[0].visibility = "deleted-private-audience".to_owned();
    let evaluation = artifact_evaluation(
        pos_core::ArtifactTransitionRuleV1::RedactViews,
        pos_core::ErasureReplayClaimV1::Exact,
    );

    ok(evidence.apply_artifact_evaluation(&evaluation));

    assert_eq!(
        evidence.manifest.replay_claim,
        ReplayClaimV1::ExactAuthoritativeWithRedactedViews
    );
    assert_eq!(evidence.causal_trace[0].relation, "redacted");
    assert_eq!(evidence.causal_trace[0].visibility, "redacted");
    assert!(evidence.structural_causal_trace.is_empty());
    let json = ok(evidence.to_json());
    let cbor = ok(evidence.to_canonical_cbor());
    assert!(!json.contains("deleted-subject-label"));
    assert!(!json.contains("deleted-private-audience"));
    assert!(!String::from_utf8_lossy(&cbor).contains("deleted-subject-label"));
    assert!(!String::from_utf8_lossy(&cbor).contains("deleted-private-audience"));
    assert_eq!(verify_evidence(&evidence), Ok(()));
}

#[test]
fn incompatible_profile_remains_orthogonal_to_structural_and_view_redaction() {
    use pos_core::{ArtifactTransitionRuleV1, ErasureReplayClaimV1};

    let mut retained = public_evidence_fixture();
    let retained_evaluation = artifact_evaluation(
        ArtifactTransitionRuleV1::PreserveExact,
        ErasureReplayClaimV1::IncompatibleProfile,
    );
    ok(retained.apply_artifact_evaluation(&retained_evaluation));
    assert_eq!(
        retained.manifest.replay_claim,
        ReplayClaimV1::IncompatibleProfile
    );
    assert_eq!(retained.causal_trace.len(), 1);
    assert!(retained.structural_causal_trace.is_empty());
    assert_eq!(verify_evidence(&retained), Ok(()));

    let mut structural = public_evidence_fixture();
    let structural_evaluation = artifact_evaluation(
        ArtifactTransitionRuleV1::RetainStructure,
        ErasureReplayClaimV1::IncompatibleProfile,
    );
    ok(structural.apply_artifact_evaluation(&structural_evaluation));
    assert_eq!(
        structural.manifest.replay_claim,
        ReplayClaimV1::IncompatibleProfile
    );
    assert!(structural.causal_trace.is_empty());
    assert_eq!(structural.structural_causal_trace.len(), 1);
    assert_eq!(verify_evidence(&structural), Ok(()));
    assert!(structural.to_canonical_cbor().is_ok());

    let mut redacted = public_evidence_fixture();
    let redacted_evaluation = artifact_evaluation(
        ArtifactTransitionRuleV1::RedactViews,
        ErasureReplayClaimV1::IncompatibleProfile,
    );
    ok(redacted.apply_artifact_evaluation(&redacted_evaluation));
    assert_eq!(
        redacted.manifest.replay_claim,
        ReplayClaimV1::IncompatibleProfile
    );
    assert_eq!(redacted.causal_trace[0].relation, "redacted");
    assert_eq!(redacted.causal_trace[0].visibility, "redacted");
    assert_eq!(verify_evidence(&redacted), Ok(()));
    assert!(redacted.to_canonical_cbor().is_ok());

    let mut missing = public_evidence_fixture();
    let missing_evaluation = artifact_evaluation(
        ArtifactTransitionRuleV1::Remove,
        ErasureReplayClaimV1::IncompatibleProfile,
    );
    ok(missing.apply_artifact_evaluation(&missing_evaluation));
    assert_eq!(
        missing.manifest.replay_claim,
        ReplayClaimV1::IncompatibleProfile
    );
    assert!(missing.causal_trace.is_empty());
    assert_eq!(missing.structural_causal_trace.len(), 1);
    assert_eq!(verify_evidence(&missing), Ok(()));
}

#[test]
fn public_serializers_reject_contradictory_structural_evidence() {
    let mut evidence = public_evidence_fixture();
    evidence.manifest.replay_claim = ReplayClaimV1::StructuralOnly;
    evidence.contract.counterfactual.replay_claim = ReplayClaimV1::StructuralOnly;
    ok(evidence.contract.counterfactual.refresh_digest());

    expect_err(&evidence.to_json());
    expect_err(&evidence.to_canonical_cbor());
}

#[test]
fn missing_artifacts_never_produce_an_exact_verification_outcome() {
    let mut evidence = public_evidence_fixture();
    let evaluation = artifact_evaluation(
        pos_core::ArtifactTransitionRuleV1::Remove,
        pos_core::ErasureReplayClaimV1::Exact,
    );
    ok(evidence.apply_artifact_evaluation(&evaluation));

    let result = ok(evidence.to_verification_result());

    assert_eq!(
        result.verification_outcome,
        VerificationOutcomeV1::UnverifiableArtifactsMissing
    );
    assert_eq!(
        result.replay_claim,
        ReplayClaimV1::UnverifiableArtifactsMissing
    );
    assert_eq!(result.authoritative_result_digest, None);
    assert_eq!(result.checked_artifact_count, 5);
    assert_eq!(
        result.first_error.as_ref().map(|error| error.code),
        Some(SafeErrorCodeV1::ClosureIncomplete)
    );
    let encoded = ok(result.to_canonical_cbor());
    assert_eq!(
        ok(VerificationResultV1::from_canonical_cbor(&encoded)),
        result
    );

    let mut structural_result = result;
    structural_result.replay_claim = ReplayClaimV1::StructuralOnly;
    structural_result.result_digest = ok(structural_result.digest());
    let encoded = ok(structural_result.to_canonical_cbor());
    assert_eq!(
        ok(VerificationResultV1::from_canonical_cbor(&encoded)),
        structural_result
    );
}

#[test]
fn incompatible_profile_produces_a_typed_non_exact_verification_outcome() {
    let mut evidence = public_evidence_fixture();
    evidence.manifest.replay_claim = ReplayClaimV1::IncompatibleProfile;
    evidence.contract.counterfactual.replay_claim = ReplayClaimV1::IncompatibleProfile;
    ok(evidence.contract.counterfactual.refresh_digest());

    let result = ok(evidence.to_verification_result());

    assert_eq!(
        result.verification_outcome,
        VerificationOutcomeV1::IncompatibleProfile
    );
    assert_eq!(result.replay_claim, ReplayClaimV1::IncompatibleProfile);
    assert_eq!(result.authoritative_result_digest, None);
    assert_eq!(
        result.first_error.as_ref().map(|error| error.code),
        Some(SafeErrorCodeV1::ProfileUnsupported)
    );
}

fn authorization_fixtures() -> (
    FixturePrincipalRefV1,
    FixtureCapabilityGrantV1,
    FixtureAuthorizationDecisionV1,
) {
    let principal = FixturePrincipalRefV1 {
        principal_id: "principal:operator".to_owned(),
        participant_id: "operator".to_owned(),
        subject_id: None,
        trust_domain: "test".to_owned(),
    };
    let grant = FixtureCapabilityGrantV1 {
        grant_id: "grant:operator".to_owned(),
        principal_id: principal.principal_id.clone(),
        capability: "observe".to_owned(),
        resource: "room".to_owned(),
        consent_epoch: 0,
        policy_digest: [3; 32],
    };
    let decision = FixtureAuthorizationDecisionV1 {
        principal_id: principal.principal_id.clone(),
        resource: "room".to_owned(),
        operation: "observe".to_owned(),
        allowed: true,
        reason: "test".to_owned(),
        consent_epoch: 0,
        grant_digest: [4; 32],
        decision_digest: [5; 32],
    };
    (principal, grant, decision)
}

fn counterfactual_fixture() -> CounterfactualContractV1 {
    let node = DependencyNodeV1 {
        tick: 1,
        scheduler_position: 0,
        owner_id: "body".to_owned(),
        output_ordinal: 0,
        schema_id: schema_id_for_event_type("world.observation.v1"),
        artifact_digest: [1; 32],
    };
    let frontier = RecomputationFrontierV1 {
        frontier_id: [1; 16],
        plan_digest: [2; 32],
        parent_cut_digest: [3; 32],
        dependency_graph_digest: [4; 32],
        intervention_seed_nodes: vec![node.clone()],
        affected_nodes: vec![node.clone()],
        owner_frontiers: vec![OwnerFrontierV1 {
            owner_id: "body".to_owned(),
            earliest_tick: 1,
            earliest_scheduler_position: 0,
            earliest_output_ordinal: 0,
            cause_node_digests: vec![[1; 32]],
        }],
        global_frontier_tick: 1,
        global_frontier_scheduler_position: 0,
        unknown_edge_policy: UnknownEdgePolicyV1::Reject,
        unknown_edge_coordinates: Vec::new(),
        endogenous_suffix_end_tick: 1,
        classification_bundle_digest: [5; 32],
        provenance_digest: [6; 32],
        frontier_digest: [7; 32],
        sealed_prefix: false,
    };
    let invalidation = SuffixInvalidationV1 {
        invalidation_id: [2; 16],
        plan_digest: [2; 32],
        fork_id: [3; 16],
        prior_generation: 0,
        new_generation: 1,
        frontier_digest: [7; 32],
        invalid_start: node.clone(),
        invalid_end: node.clone(),
        invalid_artifacts: vec![InvalidArtifactV1 {
            artifact_class: "event".to_owned(),
            schema_id: node.schema_id,
            artifact_digest: [1; 32],
            producer: node,
            prior_generation: 0,
            reason: SuffixInvalidationReasonV1::NewIntervention,
        }],
        invalid_checkpoint_digests: Vec::new(),
        invalid_projection_digests: Vec::new(),
        retained_exogenous_digests: vec![[8; 32]],
        reason: SuffixInvalidationReasonV1::NewIntervention,
        commit_timeline_id: [12; 16],
        commit_tick: 1,
        commit_seq: 1,
        provenance_digest: [9; 32],
        invalidation_digest: [10; 32],
    };
    let mut contract = CounterfactualContractV1 {
        fork_id: [3; 16],
        prior_generation: 0,
        generation: 1,
        intervention: None,
        dependencies: vec![InputDependencyV1 {
            consumer: DependencyNodeV1 {
                tick: 1,
                scheduler_position: 0,
                owner_id: "body".to_owned(),
                output_ordinal: 0,
                schema_id: schema_id_for_event_type("world.observation.v1"),
                artifact_digest: [1; 32],
            },
            source: DependencyNodeV1 {
                tick: 0,
                scheduler_position: 0,
                owner_id: "scenario-room".to_owned(),
                output_ordinal: 0,
                schema_id: schema_id_for_event_type("scenario.input.v1"),
                artifact_digest: [0; 32],
            },
            dependency_class: DependencyClassV1::EndogenousRecomputed,
            authorization_digest: [4; 32],
            provenance_digest: [5; 32],
        }],
        frontier,
        invalidation,
        recomputed_event_seqs: vec![2],
        retained_exogenous_digests: vec![[8; 32]],
        replay_claim: ReplayClaimV1::Exact,
        contract_digest: [0; 32],
    };
    ok(contract.refresh_digest());
    contract
}

fn proof_contract_fixture() -> Wave8ProofContractV1 {
    let (principal, grant, decision) = authorization_fixtures();
    Wave8ProofContractV1 {
        scenario_room: ScenarioRoomFixtureV1 {
            room_id: "room".to_owned(),
            input_digest: [1; 32],
            horizon_ticks: 1,
            random_seed: 1,
            network_enabled: false,
            exogenous_digests: vec![[2; 32]],
            fixed_policy_digests: vec![[3; 32]],
            principals: vec![principal.clone()],
            grants: vec![grant.clone()],
            room_digest: [4; 32],
        },
        plugin_boundary: wave8_plugin_boundary(),
        knowledge_snapshots: vec![KnowledgeSnapshotV1 {
            participant_id: "operator".to_owned(),
            principal,
            grant,
            authorization: decision.clone(),
            tick: 1,
            visible_event_seqs: vec![1],
            visible_event_digests: vec![[1; 32]],
            hidden_event_types: vec!["proof.agent.reaction.v1".to_owned()],
            consent_epoch: 0,
            snapshot_digest: [14; 32],
        }],
        authorization_decisions: vec![decision],
        counterfactual: counterfactual_fixture(),
        atomicity: vec![TickAtomicityV1 {
            tick: 1,
            fork_generation: 1,
            staged_event_count: 1,
            committed_event_count: 1,
            state_digest_before: [1; 32],
            state_digest_after: [2; 32],
            committed: true,
            failure_class: None,
        }],
        non_interference_status:
            pos_conformance::NonInterferenceExecutionStatusV1::NotExecutedCaptureUnavailable,
        non_interference: Vec::new(),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn expect_err<T, E: std::fmt::Debug>(value: &Result<T, E>) {
    if value.is_ok() {
        std::panic::resume_unwind(Box::new("expected a rejected coverage value"));
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn encode_value(value: &ciborium::Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    if let Err(error) = ciborium::into_writer(value, &mut bytes) {
        std::panic::resume_unwind(Box::new(format!("test value encoding failed: {error}")));
    }
    bytes
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn decode_value(bytes: Vec<u8>) -> ciborium::Value {
    fixture_ok(
        "decode canonical CBOR fixture value",
        ciborium::from_reader(std::io::Cursor::new(bytes)),
    )
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn fixture_ok<T, E: std::fmt::Debug>(context: &str, value: Result<T, E>) -> T {
    value.unwrap_or_else(|error| {
        std::panic::resume_unwind(Box::new(format!("{context}: {error:?}")))
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn array_fields(value: ciborium::Value, context: &str) -> Vec<ciborium::Value> {
    match value {
        ciborium::Value::Array(fields) => fields,
        other => std::panic::resume_unwind(Box::new(format!(
            "{context}: expected CBOR array, found {other:?}"
        ))),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn cloned_array_fields(value: &ciborium::Value, context: &str) -> Vec<ciborium::Value> {
    value
        .as_array()
        .unwrap_or_else(|| {
            std::panic::resume_unwind(Box::new(format!(
                "{context}: expected CBOR array, found {value:?}"
            )))
        })
        .clone()
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn replace_field(
    value: ciborium::Value,
    index: usize,
    replacement: ciborium::Value,
) -> ciborium::Value {
    let mut fields = array_fields(value, "replace top-level fixture field");
    fields[index] = replacement;
    ciborium::Value::Array(fields)
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn replace_nested_field(
    value: ciborium::Value,
    outer: usize,
    inner: usize,
    replacement: ciborium::Value,
) -> ciborium::Value {
    let mut fields = array_fields(value, "replace outer fixture field");
    let nested = fields.remove(outer);
    fields.insert(outer, replace_field(nested, inner, replacement));
    ciborium::Value::Array(fields)
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn append_retired_contract_field(evidence: &ciborium::Value) -> ciborium::Value {
    let mut evidence_fields = cloned_array_fields(evidence, "decode evidence fixture structure");
    let mut contract_fields = cloned_array_fields(
        &evidence_fields[EvidenceField::Contract.index()],
        "decode proof-contract fixture structure",
    );
    contract_fields.insert(
        6,
        ciborium::Value::Text(CONFORMANCE_REPORT_MAGIC_V1.to_owned()),
    );
    evidence_fields[EvidenceField::Contract.index()] = ciborium::Value::Array(contract_fields);
    ciborium::Value::Array(evidence_fields)
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn ok<T, E: std::fmt::Debug>(value: Result<T, E>) -> T {
    value.unwrap_or_else(|error| {
        std::panic::resume_unwind(Box::new(format!("unexpected coverage error: {error:?}")))
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn structural_paths(value: &ciborium::Value, path: &mut Vec<usize>, paths: &mut Vec<Vec<usize>>) {
    if let ciborium::Value::Array(fields) = value {
        for (index, field) in fields.iter().enumerate() {
            path.push(index);
            paths.push(path.clone());
            structural_paths(field, path, paths);
            path.pop();
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn replace_at_path(
    value: &mut ciborium::Value,
    path: &[usize],
    replacement: ciborium::Value,
) -> ciborium::Value {
    let mut current = value;
    for index in &path[..path.len() - 1] {
        current = &mut current
            .as_array_mut()
            .unwrap_or_else(|| std::panic::resume_unwind(Box::new("array path changed")))[*index];
    }
    let field = &mut current
        .as_array_mut()
        .unwrap_or_else(|| std::panic::resume_unwind(Box::new("array path changed")))
        [path[path.len() - 1]];
    std::mem::replace(field, replacement)
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn value_at_path<'a>(value: &'a ciborium::Value, path: &[usize]) -> &'a ciborium::Value {
    let mut current = value;
    for index in path {
        current = &current
            .as_array()
            .unwrap_or_else(|| std::panic::resume_unwind(Box::new("array path changed")))[*index];
    }
    current
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn scalar_replacements(value: &ciborium::Value) -> Vec<ciborium::Value> {
    let mut replacements = vec![
        ciborium::Value::Null,
        ciborium::Value::Bool(false),
        ciborium::Value::Integer(0_u64.into()),
        ciborium::Value::Bytes(Vec::new()),
        ciborium::Value::Text(String::new()),
        ciborium::Value::Array(Vec::new()),
    ];
    replacements.extend(match value {
        ciborium::Value::Integer(_) => (0_u64..=13)
            .chain([u64::from(u16::MAX), u64::from(u32::MAX), u64::MAX])
            .map(|value| ciborium::Value::Integer(value.into()))
            .collect(),
        ciborium::Value::Bytes(_) => [0_usize, 15, 16, 31, 32, 33, 128, 129]
            .into_iter()
            .map(|length| ciborium::Value::Bytes(vec![0xff; length]))
            .collect(),
        ciborium::Value::Text(_) => [
            "",
            "unknown",
            "local",
            "air_gapped",
            "verified_exact",
            "resource_limit_exceeded",
        ]
        .into_iter()
        .map(|value| ciborium::Value::Text(value.to_owned()))
        .collect(),
        ciborium::Value::Bool(_) => {
            vec![ciborium::Value::Bool(false), ciborium::Value::Bool(true)]
        }
        ciborium::Value::Null => vec![
            ciborium::Value::Integer(0_u64.into()),
            ciborium::Value::Bytes(vec![0; 32]),
        ],
        ciborium::Value::Array(values) => {
            let mut replacements = vec![ciborium::Value::Array(Vec::new())];
            if let Some(first) = values.first() {
                replacements.push(ciborium::Value::Array(vec![first.clone(); 65]));
            }
            replacements
        }
        _ => Vec::new(),
    });
    replacements
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn exercise_scalar_boundaries<T, E>(
    value: &ciborium::Value,
    decode: impl Fn(&[u8]) -> Result<T, E>,
    encode: impl Fn(&T) -> Result<Vec<u8>, E>,
    should_exercise: impl Fn(usize, &[usize]) -> bool,
) -> usize {
    let mut paths = Vec::new();
    structural_paths(value, &mut Vec::new(), &mut paths);
    let mut exercised = 0_usize;
    let mut mutant = value.clone();
    for (_, path) in paths
        .into_iter()
        .enumerate()
        .filter(|(index, path)| should_exercise(*index, path))
    {
        let original = value_at_path(value, &path).clone();
        for replacement in scalar_replacements(&original) {
            if replacement == original {
                continue;
            }
            let displaced = replace_at_path(&mut mutant, &path, replacement);
            let bytes = encode_value(&mutant);
            if let Ok(canonical) = decode(&bytes).and_then(|decoded| encode(&decoded)) {
                drop(decode(&canonical));
            }
            drop(replace_at_path(&mut mutant, &path, displaced));
            exercised += 1;
        }
    }
    assert_eq!(
        mutant, *value,
        "scalar mutation helper must restore its input"
    );
    exercised
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn evidence_with_optional_record_variants() -> MoatProofEvidenceV1 {
    let mut evidence = public_evidence_fixture();
    configure_intervention_events(&mut evidence);
    configure_failed_atomicity(&mut evidence);
    configure_counterfactual_intervention(&mut evidence);
    evidence
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn configure_intervention_events(evidence: &mut MoatProofEvidenceV1) {
    evidence.manifest.fork_cut_seq = Some(1);
    evidence.authoritative_events[1].tick = 2;
    "world.action.v1".clone_into(&mut evidence.authoritative_events[1].event_type);
    evidence.authoritative_events[1].payload_digest = [24; 32];
    let mut closure = evidence
        .authoritative_events
        .pop()
        .unwrap_or_else(|| std::panic::resume_unwind(Box::new("closure Event fixture is absent")));
    evidence.authoritative_events.push(AuthoritativeEventV1 {
        seq: 3,
        tick: 2,
        entity: "society".to_owned(),
        event_type: "society.signal".to_owned(),
        payload_digest: [27; 32],
        causation_seq: Some(2),
    });
    closure.seq = 4;
    closure.tick = 3;
    evidence.authoritative_events.push(closure);
    "intervention_to_physics".clone_into(&mut evidence.causal_trace[0].relation);
    evidence.causal_trace.push(CausalTraceEntryV1 {
        cause_seq: 2,
        effect_seq: 3,
        relation: "agent_to_society".to_owned(),
        visibility: "public".to_owned(),
        dependency_class: DependencyClassV1::EndogenousRecomputed,
    });
    "world.action.v1".clone_into(&mut evidence.participant_views[0].hidden_event_types[1]);
    evidence.participant_views[0]
        .hidden_event_types
        .push("society.signal".to_owned());
    evidence.contract.knowledge_snapshots[0].hidden_event_types =
        vec!["world.action.v1".to_owned(), "society.signal".to_owned()];
    evidence.host_closure.effective_after_seq = 4;
    evidence.host_closure.closure_event_seq = 4;
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn configure_failed_atomicity(evidence: &mut MoatProofEvidenceV1) {
    evidence.plugin_failures = vec![
        PluginFailureV1 {
            plugin: "crashing-plugin".to_owned(),
            class: PluginFailureClassV1::PluginCrash,
            tick: 1,
            committed: false,
            staged_event_count: 1,
            committed_event_count: 0,
            state_digest_before: [21; 32],
            state_digest_after: [21; 32],
            sibling_step_count: 2,
        },
        PluginFailureV1 {
            plugin: "bounded-plugin".to_owned(),
            class: PluginFailureClassV1::ResourceExhaustion,
            tick: 2,
            committed: false,
            staged_event_count: 3,
            committed_event_count: 0,
            state_digest_before: [22; 32],
            state_digest_after: [22; 32],
            sibling_step_count: 4,
        },
    ];
    evidence.contract.atomicity = vec![
        TickAtomicityV1 {
            tick: 1,
            fork_generation: 1,
            staged_event_count: 1,
            committed_event_count: 0,
            state_digest_before: [21; 32],
            state_digest_after: [21; 32],
            committed: false,
            failure_class: Some(PluginFailureClassV1::PluginCrash),
        },
        TickAtomicityV1 {
            tick: 2,
            fork_generation: 1,
            staged_event_count: 3,
            committed_event_count: 0,
            state_digest_before: [22; 32],
            state_digest_after: [22; 32],
            committed: false,
            failure_class: Some(PluginFailureClassV1::ResourceExhaustion),
        },
    ];
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn dependency_node(
    tick: u64,
    scheduler_position: u32,
    owner_id: &str,
    event_type: &str,
    artifact_digest: [u8; 32],
) -> DependencyNodeV1 {
    DependencyNodeV1 {
        tick,
        scheduler_position,
        owner_id: owner_id.to_owned(),
        output_ordinal: 0,
        schema_id: schema_id_for_event_type(event_type),
        artifact_digest,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn configure_counterfactual_intervention(evidence: &mut MoatProofEvidenceV1) {
    let action_node = dependency_node(2, 0, "agent", "world.action.v1", [24; 32]);
    let society_node = dependency_node(2, 3, "society", "society.signal", [27; 32]);
    let observation_node = dependency_node(1, 1, "body", "world.observation.v1", [1; 32]);
    let zero_node = evidence.contract.counterfactual.dependencies[0]
        .source
        .clone();
    let dependency = |consumer: DependencyNodeV1,
                      source: DependencyNodeV1,
                      dependency_class: DependencyClassV1| InputDependencyV1 {
        consumer,
        source,
        dependency_class,
        authorization_digest: [4; 32],
        provenance_digest: [5; 32],
    };
    let counterfactual = &mut evidence.contract.counterfactual;
    counterfactual.intervention = Some(InterventionV1 {
        intervention_id: [23; 16],
        target: "body".to_owned(),
        operation: "set_velocity".to_owned(),
        value_digest: [24; 32],
        effective_tick: 2,
        ordinal: 0,
        principal_id: "principal:operator".to_owned(),
        capability: "intervene".to_owned(),
        consent_epoch: 0,
        provenance_digest: [25; 32],
    });
    counterfactual.dependencies = vec![
        dependency(
            observation_node,
            zero_node,
            DependencyClassV1::EndogenousRecomputed,
        ),
        dependency(
            action_node.clone(),
            dependency_node(1, 1, "body", "world.observation.v1", [1; 32]),
            DependencyClassV1::InterventionAssigned,
        ),
        dependency(
            society_node.clone(),
            action_node.clone(),
            DependencyClassV1::EndogenousRecomputed,
        ),
    ];
    counterfactual.frontier.intervention_seed_nodes = vec![action_node];
    counterfactual.frontier.affected_nodes = vec![society_node.clone()];
    counterfactual.frontier.owner_frontiers = vec![OwnerFrontierV1 {
        owner_id: "society".to_owned(),
        earliest_tick: 2,
        earliest_scheduler_position: 3,
        earliest_output_ordinal: 0,
        cause_node_digests: vec![[24; 32]],
    }];
    counterfactual.frontier.global_frontier_tick = 2;
    counterfactual.frontier.global_frontier_scheduler_position = 3;
    counterfactual.frontier.endogenous_suffix_end_tick = 2;
    counterfactual.invalidation.invalid_start = society_node.clone();
    counterfactual.invalidation.invalid_end = society_node.clone();
    counterfactual.invalidation.invalid_artifacts = vec![InvalidArtifactV1 {
        artifact_class: "event".to_owned(),
        schema_id: society_node.schema_id,
        artifact_digest: society_node.artifact_digest,
        producer: society_node,
        prior_generation: 0,
        reason: SuffixInvalidationReasonV1::NewIntervention,
    }];
    counterfactual.recomputed_event_seqs = vec![3];
    ok(counterfactual.refresh_digest());
}

#[cfg_attr(coverage_nightly, coverage(off))]
const fn safe_error_codes() -> [SafeErrorCodeV1; 14] {
    [
        SafeErrorCodeV1::InvalidEncoding,
        SafeErrorCodeV1::UnsupportedVersion,
        SafeErrorCodeV1::FieldOutOfBounds,
        SafeErrorCodeV1::NonCanonicalOrder,
        SafeErrorCodeV1::DigestMismatch,
        SafeErrorCodeV1::SignatureInvalid,
        SafeErrorCodeV1::TrustRootUnknown,
        SafeErrorCodeV1::TrustSnapshotRollback,
        SafeErrorCodeV1::ArtifactRevoked,
        SafeErrorCodeV1::ClosureIncomplete,
        SafeErrorCodeV1::ProfileClassMismatch,
        SafeErrorCodeV1::ProfileUnsupported,
        SafeErrorCodeV1::ProvenanceMissing,
        SafeErrorCodeV1::ResourceLimitExceeded,
    ]
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn divergence_report() -> DivergenceReportV1 {
    let mut report = DivergenceReportV1 {
        request_digest: [1; 32],
        manifest_digest: [2; 32],
        execution_profile_digest: [3; 32],
        fixture_digest: Some([4; 32]),
        evaluator_digest: [5; 32],
        reproducibility_class: ReproducibilityClassV1::ProfileRecomputation,
        replay_claim: ReplayClaimV1::Exact,
        location_kind: DivergenceLocationKindV1::TimelineSeq,
        timeline_or_worldcut_id: [6; 16],
        timeline_seq_or_cut_ordinal: 7,
        tick: 8,
        scheduler_position: Some(9),
        driver_or_plugin_id: Some("world".to_owned()),
        output_ordinal: Some(10),
        mismatch_kind: DivergenceMismatchKindV1::CanonicalBytes,
        expected: DigestSizeV1 {
            digest: Some([11; 32]),
            size: Some(12),
        },
        actual: DigestSizeV1 {
            digest: Some([13; 32]),
            size: Some(14),
        },
        prior_matching_checkpoint_digest: Some([15; 32]),
        follow_on_counts: vec![
            FollowOnMismatchV1 {
                kind: DivergenceMismatchKindV1::Artifact,
                count: 1,
            },
            FollowOnMismatchV1 {
                kind: DivergenceMismatchKindV1::SchemaOrUpcaster,
                count: 2,
            },
        ],
        report_digest: [0; 32],
    };
    report.report_digest = ok(report.digest());
    report
}

#[test]
fn public_consent_audit_codec_round_trips_and_rejects_each_field_type() -> Result<(), &'static str>
{
    let audit = ConsentAuditV1 {
        subject: "gateway-subject".to_owned(),
        requested_after_seq: 10,
        effective_after_seq: 11,
        revocation_event_seq: 12,
        revocation_event_type: "consent.revoked.v1".to_owned(),
        revocation_payload_digest: [13; 32],
        halted_at_tick_boundary: true,
    };
    let encoded = strict_codec::encode_consent(&audit);
    assert_eq!(ok(strict_codec::decode_consent(&encoded)), audit);

    let ciborium::Value::Array(fields) = encoded else {
        return Err("the public consent codec did not emit its closed array shape");
    };
    let mut malformed = vec![ciborium::Value::Array(fields[..6].to_vec())];
    for index in 0..fields.len() {
        let mut changed = fields.clone();
        changed[index] = ciborium::Value::Null;
        malformed.push(ciborium::Value::Array(changed));
    }
    for value in malformed {
        expect_err(&strict_codec::decode_consent(&value));
    }
    Ok(())
}

#[test]
fn exported_record_entrypoints_are_exercised_from_an_instrumented_test() {
    let boundary = wave8_plugin_boundary();
    assert_eq!(boundary.validate(), Ok(()));

    let mut invalid_boundary = boundary.clone();
    invalid_boundary.manifest_digest = [1; 32];
    assert_eq!(
        invalid_boundary.validate(),
        Err(PluginBoundaryError::ManifestDigestMismatch)
    );
    invalid_boundary.manifest_digest = boundary.manifest_digest;
    invalid_boundary.release_digest = [1; 32];
    assert_eq!(
        invalid_boundary.validate(),
        Err(PluginBoundaryError::ReleaseDigestMismatch)
    );

    let evidence = public_evidence_fixture();
    assert!(evidence.digest().is_ok());
    let evidence_bytes = ok(evidence.to_canonical_cbor());
    assert_eq!(
        ok(MoatProofEvidenceV1::from_canonical_cbor(&evidence_bytes)),
        evidence
    );
    let verification = evidence.to_verification_result();
    assert!(verification.is_ok());
    let verification = verification.map(|result| {
        assert_eq!(result.provenance_digest, ok(evidence.digest()));
        assert!(result.digest().is_ok());
        result.to_canonical_cbor()
    });
    assert!(verification.is_ok());

    let mut report = DivergenceReportV1 {
        request_digest: [1; 32],
        manifest_digest: [2; 32],
        execution_profile_digest: [3; 32],
        fixture_digest: Some([4; 32]),
        evaluator_digest: [5; 32],
        reproducibility_class: ReproducibilityClassV1::ProfileRecomputation,
        replay_claim: ReplayClaimV1::Exact,
        location_kind: DivergenceLocationKindV1::TimelineSeq,
        timeline_or_worldcut_id: [6; 16],
        timeline_seq_or_cut_ordinal: 7,
        tick: 8,
        scheduler_position: Some(9),
        driver_or_plugin_id: Some("world".to_owned()),
        output_ordinal: Some(10),
        mismatch_kind: DivergenceMismatchKindV1::CanonicalBytes,
        expected: DigestSizeV1 {
            digest: Some([11; 32]),
            size: Some(12),
        },
        actual: DigestSizeV1 {
            digest: Some([13; 32]),
            size: Some(14),
        },
        prior_matching_checkpoint_digest: Some([15; 32]),
        follow_on_counts: vec![FollowOnMismatchV1 {
            kind: DivergenceMismatchKindV1::Artifact,
            count: 1,
        }],
        report_digest: [0; 32],
    };
    report.report_digest = fixture_ok("compute divergence report digest", report.digest());
    let report_bytes = fixture_ok(
        "encode divergence report fixture",
        report.to_canonical_cbor(),
    );
    fixture_ok(
        "decode divergence report fixture",
        DivergenceReportV1::from_canonical_cbor(&report_bytes),
    );
}

#[test]
fn public_comparisons_classify_each_authoritative_difference() -> Result<(), pos_core::CoreError> {
    let left = public_evidence_fixture();
    let mut right = left.clone();

    assert_eq!(compare(&left, &right)?.divergence, DivergenceClassV1::None);
    assert_eq!(
        compare_authoritative_outputs(&left, &right)?.divergence,
        DivergenceClassV1::None
    );

    right.manifest.seed += 1;
    assert_eq!(
        compare(&left, &right)?.divergence,
        DivergenceClassV1::Metadata
    );

    right = left.clone();
    right.authoritative_events[0].payload_digest = [31; 32];
    assert_eq!(
        compare_authoritative_outputs(&left, &right)?.divergence,
        DivergenceClassV1::AuthoritativeEvents
    );

    right = left.clone();
    right.projections[0].state = serde_json::json!({"changed": true});
    assert_eq!(
        compare_authoritative_outputs(&left, &right)?.divergence,
        DivergenceClassV1::Projections
    );

    right = left.clone();
    right.causal_trace[0].relation = "derived".to_owned();
    assert_eq!(
        compare(&left, &right)?.divergence,
        DivergenceClassV1::CausalTrace
    );

    right = left.clone();
    right.uncertainty[0].confidence = 0.8;
    assert_eq!(
        compare(&left, &right)?.divergence,
        DivergenceClassV1::Observability
    );
    Ok(())
}

#[test]
fn malformed_canonical_records_reach_closed_decoder_boundaries() {
    let evidence = public_evidence_fixture();
    let canonical = ok(evidence.to_canonical_cbor());
    expect_err(&MoatProofEvidenceV1::from_canonical_cbor(
        &replace_canonical_u8(&canonical, 1),
    ));
    expect_err(&MoatProofEvidenceV1::from_canonical_cbor(&encode_value(
        &ciborium::Value::Map(Vec::new()),
    )));
    let mut invalid_closure = evidence.clone();
    invalid_closure.host_closure.closure_event_type = "other".to_owned();
    expect_err(&verify_evidence(&invalid_closure));
    let mut overstated_counterfactual = evidence.clone();
    overstated_counterfactual.manifest.replay_claim = ReplayClaimV1::StructuralOnly;
    overstated_counterfactual.structural_causal_trace = overstated_counterfactual
        .causal_trace
        .iter()
        .map(CausalTraceEntryV1::structural)
        .collect();
    overstated_counterfactual.causal_trace.clear();
    assert_eq!(
        verify_evidence(&overstated_counterfactual),
        Err(EvidenceError::InvalidDependencyGraph)
    );
    let value = decode_value(ok(evidence.to_canonical_cbor()));
    let mut short_evidence = cloned_array_fields(&value, "decode evidence fixture structure");
    drop(short_evidence.pop());
    expect_err(&MoatProofEvidenceV1::from_canonical_cbor(&encode_value(
        &ciborium::Value::Array(short_evidence),
    )));
    let mut exhaustive_fields =
        cloned_array_fields(&value, "decode evidence fixture for exhaustive mutation");
    let mut exhaustive_contract = cloned_array_fields(
        &exhaustive_fields[EvidenceField::Contract.index()],
        "decode proof contract for exhaustive mutation",
    );
    exhaustive_contract[6] = ciborium::Value::Integer(1_u64.into());
    exhaustive_contract[7] = ciborium::Value::Array(
        executed_non_interference_matrix()
            .iter()
            .map(|case| decode_value(ok(case.to_canonical_cbor())))
            .collect(),
    );
    exhaustive_fields[EvidenceField::Contract.index()] =
        ciborium::Value::Array(exhaustive_contract);
    let exhaustive_value = ciborium::Value::Array(exhaustive_fields);
    let mut paths = Vec::new();
    structural_paths(&exhaustive_value, &mut Vec::new(), &mut paths);
    assert!(paths.len() > 512);
    // Every path is mutated and restored on one of four copies at once; each copy must come
    // back equal to its input.
    let exhaustive_value = &exhaustive_value;
    std::thread::scope(|scope| {
        for chunk in paths.chunks(paths.len().div_ceil(4)) {
            scope.spawn(move || {
                let mut mutant = exhaustive_value.clone();
                for path in chunk {
                    let displaced = replace_at_path(
                        &mut mutant,
                        path,
                        ciborium::Value::Tag(u64::MAX, Box::new(ciborium::Value::Null)),
                    );
                    expect_err(&MoatProofEvidenceV1::from_canonical_cbor(&encode_value(
                        &mutant,
                    )));
                    drop(replace_at_path(&mut mutant, path, displaced));
                }
                assert_eq!(
                    &mutant, exhaustive_value,
                    "tag mutation helper must restore its input"
                );
            });
        }
    });
    expect_err(&MoatProofEvidenceV1::from_canonical_cbor(&encode_value(
        &replace_field(
            value.clone(),
            EvidenceField::Magic.index(),
            ciborium::Value::Text("wrong".to_owned()),
        ),
    )));
    expect_err(&MoatProofEvidenceV1::from_canonical_cbor(&encode_value(
        &replace_field(
            value.clone(),
            EvidenceField::Version.index(),
            ciborium::Value::Integer(99_u64.into()),
        ),
    )));
    expect_err(&MoatProofEvidenceV1::from_canonical_cbor(&encode_value(
        &replace_nested_field(
            value,
            EvidenceField::Manifest.index(),
            ManifestField::ExecutionProfile.index(),
            ciborium::Value::Text("wrong".to_owned()),
        ),
    )));
}

#[test]
fn malformed_verification_results_reach_closed_decoder_boundaries() {
    let result = ok(public_evidence_fixture().to_verification_result());
    let result_value = decode_value(ok(result.to_canonical_cbor()));
    assert!(
        exercise_scalar_boundaries(
            &result_value,
            VerificationResultV1::from_canonical_cbor,
            VerificationResultV1::to_canonical_cbor,
            |_, _| true,
        ) > 100
    );
    expect_err(&VerificationResultV1::from_canonical_cbor(&encode_value(
        &replace_field(
            result_value.clone(),
            VerificationField::ResultDigest.index(),
            ciborium::Value::Bytes(vec![0; 32]),
        ),
    )));

    let mut invalid_semantics = result;
    invalid_semantics.checked_artifact_count = 65_537;
    invalid_semantics.result_digest = ok(invalid_semantics.digest());
    let invalid_semantics_value = replace_field(
        replace_field(
            result_value,
            VerificationField::CheckedArtifactCount.index(),
            ciborium::Value::Integer(65_537_u64.into()),
        ),
        VerificationField::ResultDigest.index(),
        ciborium::Value::Bytes(invalid_semantics.result_digest.to_vec()),
    );
    expect_err(&VerificationResultV1::from_canonical_cbor(&encode_value(
        &invalid_semantics_value,
    )));
}

#[test]
fn malformed_divergence_reports_reach_closed_decoder_boundaries() {
    let mut report = DivergenceReportV1 {
        request_digest: [1; 32],
        manifest_digest: [2; 32],
        execution_profile_digest: [3; 32],
        fixture_digest: Some([4; 32]),
        evaluator_digest: [5; 32],
        reproducibility_class: ReproducibilityClassV1::ProfileRecomputation,
        replay_claim: ReplayClaimV1::Exact,
        location_kind: DivergenceLocationKindV1::TimelineSeq,
        timeline_or_worldcut_id: [6; 16],
        timeline_seq_or_cut_ordinal: 7,
        tick: 8,
        scheduler_position: Some(9),
        driver_or_plugin_id: Some("world".to_owned()),
        output_ordinal: Some(10),
        mismatch_kind: DivergenceMismatchKindV1::CanonicalBytes,
        expected: DigestSizeV1 {
            digest: Some([11; 32]),
            size: Some(12),
        },
        actual: DigestSizeV1 {
            digest: Some([13; 32]),
            size: Some(14),
        },
        prior_matching_checkpoint_digest: Some([15; 32]),
        follow_on_counts: vec![FollowOnMismatchV1 {
            kind: DivergenceMismatchKindV1::Artifact,
            count: 1,
        }],
        report_digest: [0; 32],
    };
    report.report_digest = ok(report.digest());
    let report_value = decode_value(ok(report.to_canonical_cbor()));
    assert!(
        exercise_scalar_boundaries(
            &report_value,
            DivergenceReportV1::from_canonical_cbor,
            DivergenceReportV1::to_canonical_cbor,
            |_, _| true,
        ) > 100
    );
    expect_err(&DivergenceReportV1::from_canonical_cbor(&encode_value(
        &replace_field(
            report_value.clone(),
            ReportField::Digest.index(),
            ciborium::Value::Bytes(vec![0; 32]),
        ),
    )));

    report
        .follow_on_counts
        .push(report.follow_on_counts[0].clone());
    report.report_digest = ok(report.digest());
    let ciborium::Value::Array(report_fields) = &report_value else {
        std::panic::resume_unwind(Box::new("divergence report root is not an array"));
    };
    let ciborium::Value::Array(mut duplicated_counts) =
        report_fields[ReportField::FollowOnCounts.index()].clone()
    else {
        std::panic::resume_unwind(Box::new("follow-on counts are not an array"));
    };
    duplicated_counts.push(duplicated_counts[0].clone());
    let invalid_semantics_value = replace_field(
        replace_field(
            report_value,
            ReportField::FollowOnCounts.index(),
            ciborium::Value::Array(duplicated_counts),
        ),
        ReportField::Digest.index(),
        ciborium::Value::Bytes(report.report_digest.to_vec()),
    );
    expect_err(&DivergenceReportV1::from_canonical_cbor(&encode_value(
        &invalid_semantics_value,
    )));

    report.driver_or_plugin_id = Some("x".repeat(20_000));
    expect_err(&report.to_canonical_cbor());
}

#[test]
fn public_moat_proof_contract_excludes_cnr1_and_rejects_the_retired_field() {
    let evidence = public_evidence_fixture();
    let json = ok(serde_json::to_value(&evidence));
    let contract = json
        .get("contract")
        .and_then(serde_json::Value::as_object)
        .unwrap_or_else(|| std::panic::resume_unwind(Box::new("proof contract is absent")));
    assert!(!contract.contains_key("conformance_report"));

    let encoded = decode_value(ok(evidence.to_canonical_cbor()));
    let evidence_fields = cloned_array_fields(&encoded, "decode evidence fixture structure");
    let contract_fields = cloned_array_fields(
        &evidence_fields[EvidenceField::Contract.index()],
        "decode proof-contract fixture structure",
    );
    assert_eq!(contract_fields.len(), 8);

    let retired_shape = append_retired_contract_field(&encoded);
    expect_err(&MoatProofEvidenceV1::from_canonical_cbor(&encode_value(
        &retired_shape,
    )));

    let mut trailing_contract_fields = contract_fields;
    trailing_contract_fields.push(ciborium::Value::Text(
        CONFORMANCE_REPORT_MAGIC_V1.to_owned(),
    ));
    let mut trailing_evidence_fields = cloned_array_fields(
        &encoded,
        "decode evidence fixture structure for trailing field",
    );
    trailing_evidence_fields[EvidenceField::Contract.index()] =
        ciborium::Value::Array(trailing_contract_fields);
    expect_err(&MoatProofEvidenceV1::from_canonical_cbor(&encode_value(
        &ciborium::Value::Array(trailing_evidence_fields),
    )));
}

#[test]
fn non_interference_execution_status_cannot_turn_missing_or_placeholder_results_into_a_pass() {
    let unsigned_executed = unsigned_executed_evidence_fixture();
    assert_eq!(
        verify_evidence(&unsigned_executed),
        Err(EvidenceError::InvalidNonInterferenceMatrix)
    );

    let mut evidence = public_evidence_fixture();
    evidence.contract.non_interference = executed_non_interference_matrix();
    assert!(verify_evidence(&evidence).is_err());

    evidence.contract.non_interference.clear();
    assert!(verify_evidence(&evidence).is_ok());

    evidence.contract.non_interference_status =
        pos_conformance::NonInterferenceExecutionStatusV1::Executed;
    assert!(verify_evidence(&evidence).is_err());

    let encoded = decode_value(ok(public_evidence_fixture().to_canonical_cbor()));
    let mut evidence_fields = cloned_array_fields(&encoded, "decode evidence fixture structure");
    let mut contract_fields = cloned_array_fields(
        &evidence_fields[EvidenceField::Contract.index()],
        "decode proof-contract fixture structure",
    );
    contract_fields[6] = ciborium::Value::Integer(2_u64.into());
    evidence_fields[EvidenceField::Contract.index()] = ciborium::Value::Array(contract_fields);
    expect_err(&MoatProofEvidenceV1::from_canonical_cbor(&encode_value(
        &ciborium::Value::Array(evidence_fields),
    )));
}

#[test]
fn public_evidence_decoder_maps_each_non_interference_status_code_to_its_variant() {
    let encoded = decode_value(ok(public_evidence_fixture().to_canonical_cbor()));
    for (code, expected) in [
        (
            0_u64,
            NonInterferenceExecutionStatusV1::NotExecutedCaptureUnavailable,
        ),
        (1_u64, NonInterferenceExecutionStatusV1::Executed),
    ] {
        let mut evidence_fields =
            cloned_array_fields(&encoded, "decode evidence fixture structure");
        let mut contract_fields = cloned_array_fields(
            &evidence_fields[EvidenceField::Contract.index()],
            "decode proof-contract fixture structure",
        );
        contract_fields[6] = ciborium::Value::Integer(code.into());
        evidence_fields[EvidenceField::Contract.index()] = ciborium::Value::Array(contract_fields);
        let decoded = ok(MoatProofEvidenceV1::from_canonical_cbor(&encode_value(
            &ciborium::Value::Array(evidence_fields),
        )));
        assert_eq!(decoded.contract.non_interference_status, expected);
    }
}

#[test]
fn public_evidence_decoder_closes_scalar_and_length_boundaries_even_structural_paths() {
    let evidence = evidence_with_optional_record_variants();
    let value = decode_value(ok(evidence.to_canonical_cbor()));
    assert!(
        exercise_scalar_boundaries(
            &value,
            MoatProofEvidenceV1::from_canonical_cbor,
            MoatProofEvidenceV1::to_canonical_cbor,
            |index, _| index.is_multiple_of(2),
        ) > 0
    );
}

#[test]
fn public_evidence_decoder_closes_scalar_and_length_boundaries_odd_structural_paths() {
    let evidence = evidence_with_optional_record_variants();
    let value = decode_value(ok(evidence.to_canonical_cbor()));
    assert!(
        exercise_scalar_boundaries(
            &value,
            MoatProofEvidenceV1::from_canonical_cbor,
            MoatProofEvidenceV1::to_canonical_cbor,
            |index, _| !index.is_multiple_of(2),
        ) > 0
    );
}

#[test]
#[cfg_attr(coverage_nightly, coverage(off))]
fn public_record_variants_round_trip_at_the_wire_seam() {
    let evidence = evidence_with_optional_record_variants();
    let encoded = ok(evidence.to_canonical_cbor());
    assert_eq!(
        ok(MoatProofEvidenceV1::from_canonical_cbor(&encoded)),
        evidence
    );

    let base = ok(public_evidence_fixture().to_verification_result());
    let outcomes = [
        VerificationOutcomeV1::VerifiedExact,
        VerificationOutcomeV1::Diverged,
        VerificationOutcomeV1::InvalidManifest,
        VerificationOutcomeV1::UnverifiableArtifactsMissing,
        VerificationOutcomeV1::IncompatibleProfile,
        VerificationOutcomeV1::ResourceLimitExceeded,
    ];
    for (outcome, code) in outcomes.into_iter().zip(safe_error_codes()) {
        let mut result = base.clone();
        result.verification_outcome = outcome;
        match outcome {
            VerificationOutcomeV1::VerifiedExact => {}
            VerificationOutcomeV1::Diverged => {
                result.authoritative_result_digest = None;
                result.divergence_report_digest = Some([26; 32]);
            }
            VerificationOutcomeV1::InvalidManifest
            | VerificationOutcomeV1::ResourceLimitExceeded => {
                result.authoritative_result_digest = None;
                result.first_error = Some(VerificationErrorV1 {
                    code,
                    field_ordinal: Some(1),
                    canonical_coordinate: Some(vec![2, 3]),
                    related_digest: Some([27; 32]),
                });
            }
            VerificationOutcomeV1::UnverifiableArtifactsMissing => {
                result.replay_claim = ReplayClaimV1::StructuralOnly;
                result.authoritative_result_digest = None;
                result.first_error = Some(VerificationErrorV1 {
                    code,
                    field_ordinal: Some(1),
                    canonical_coordinate: Some(vec![2, 3]),
                    related_digest: Some([27; 32]),
                });
            }
            VerificationOutcomeV1::IncompatibleProfile => {
                result.replay_claim = ReplayClaimV1::IncompatibleProfile;
                result.authoritative_result_digest = None;
                result.first_error = Some(VerificationErrorV1 {
                    code,
                    field_ordinal: Some(1),
                    canonical_coordinate: Some(vec![2, 3]),
                    related_digest: Some([27; 32]),
                });
            }
        }
        result.result_digest = ok(result.digest());
        let encoded = ok(result.to_canonical_cbor());
        assert_eq!(
            ok(VerificationResultV1::from_canonical_cbor(&encoded)),
            result
        );
    }
}

#[test]
fn public_record_rejections_cover_semantic_boundaries() {
    let mut invalid_evidence = public_evidence_fixture();
    invalid_evidence.format_version += 1;
    expect_err(&invalid_evidence.to_verification_result());

    let evidence = public_evidence_fixture();
    assert!(evidence.to_verification_result_cbor().is_ok());
    let result = ok(evidence.to_verification_result());
    for mutate in [
        |value: &mut VerificationResultV1| value.checked_artifact_count = 65_537,
        |value: &mut VerificationResultV1| value.provenance_digest = [0; 32],
        |value: &mut VerificationResultV1| value.result_digest = [0; 32],
    ] {
        let mut invalid = result.clone();
        mutate(&mut invalid);
        expect_err(&invalid.to_canonical_cbor());
    }
    let mut overstated = result.clone();
    overstated.replay_claim = ReplayClaimV1::StructuralOnly;
    overstated.result_digest = ok(overstated.digest());
    expect_err(&overstated.to_canonical_cbor());
    let mut oversized_coordinate = result.clone();
    oversized_coordinate.verification_outcome = VerificationOutcomeV1::InvalidManifest;
    oversized_coordinate.authoritative_result_digest = None;
    oversized_coordinate.first_error = Some(VerificationErrorV1 {
        code: SafeErrorCodeV1::InvalidEncoding,
        field_ordinal: Some(1),
        canonical_coordinate: Some(vec![0; 129]),
        related_digest: None,
    });
    oversized_coordinate.result_digest = ok(oversized_coordinate.digest());
    expect_err(&oversized_coordinate.to_canonical_cbor());

    let result_value = decode_value(ok(result.to_canonical_cbor()));
    let negative_count = replace_field(
        result_value,
        VerificationField::CheckedArtifactCount.index(),
        ciborium::Value::Integer((-1_i64).into()),
    );
    expect_err(&VerificationResultV1::from_canonical_cbor(&encode_value(
        &negative_count,
    )));
    let mut trailing_result = ok(result.to_canonical_cbor());
    trailing_result.push(0);
    expect_err(&VerificationResultV1::from_canonical_cbor(&trailing_result));

    let mut error_result = result;
    error_result.verification_outcome = VerificationOutcomeV1::InvalidManifest;
    error_result.authoritative_result_digest = None;
    error_result.first_error = Some(VerificationErrorV1 {
        code: SafeErrorCodeV1::InvalidEncoding,
        field_ordinal: None,
        canonical_coordinate: None,
        related_digest: None,
    });
    error_result.result_digest = ok(error_result.digest());
    let error_value = decode_value(ok(error_result.to_canonical_cbor()));
    let invalid_safe_error = replace_nested_field(
        error_value,
        VerificationField::FirstError.index(),
        VerificationErrorField::Code.index(),
        ciborium::Value::Integer(14_u64.into()),
    );
    expect_err(&VerificationResultV1::from_canonical_cbor(&encode_value(
        &invalid_safe_error,
    )));

    let report = divergence_report();
    let invalid_reports: [fn(&mut DivergenceReportV1); 8] = [
        |value| value.timeline_seq_or_cut_ordinal = u64::MAX,
        |value| value.tick = u64::MAX,
        |value| value.scheduler_position = Some(u32::MAX),
        |value| value.output_ordinal = Some(u32::MAX),
        |value| value.driver_or_plugin_id = Some(String::new()),
        |value| value.report_digest = [0; 32],
        |value| value.follow_on_counts = vec![value.follow_on_counts[0].clone(); 33],
        |value| value.follow_on_counts[0].count = 0,
    ];
    for mutate in invalid_reports {
        let mut invalid = report.clone();
        mutate(&mut invalid);
        let encoded = ok(invalid.to_canonical_cbor());
        expect_err(&DivergenceReportV1::from_canonical_cbor(&encoded));
    }
    let mut duplicate_kind = report.clone();
    duplicate_kind
        .follow_on_counts
        .push(duplicate_kind.follow_on_counts[0].clone());
    duplicate_kind.report_digest = ok(duplicate_kind.digest());
    let encoded = ok(duplicate_kind.to_canonical_cbor());
    expect_err(&DivergenceReportV1::from_canonical_cbor(&encoded));
    let mut trailing_report = ok(report.to_canonical_cbor());
    trailing_report.push(0);
    expect_err(&DivergenceReportV1::from_canonical_cbor(&trailing_report));
}
