//! Sealed retained community lifecycle persistence (ADR-128 §4, ADR-129 §3).
//!
//! Store owns the community key vault, native metadata envelopes and the
//! bootstrap of a protected domain. The domain itself evaluates its current
//! metadata-service authority over its own persisted grant chain (ADR-129
//! §3, "the concrete owner obtains current metadata-only service
//! authority"), and the Supervisor host-composition module coordinates it
//! (ADR-133). Nothing here exposes raw keys, material,
//! records, State or the backing store.

#[cfg(target_os = "linux")]
mod adoption;
mod attestation;
mod context_guard;
#[cfg(target_os = "linux")]
mod current_view_head;
mod erasure_budget;
mod extractor;
#[cfg(target_os = "linux")]
mod initialize;
mod initializer;
mod lifecycle_authority;
mod memory_domain;
mod metadata_authority;
mod native_graph;
mod observation;
#[cfg(target_os = "linux")]
mod pass_abort;
#[cfg(target_os = "linux")]
mod pass_candidate;
#[cfg(target_os = "linux")]
mod pass_commit;
mod pass_install;
#[cfg(target_os = "linux")]
mod pass_pipeline;
mod pass_planner;
#[cfg(target_os = "linux")]
mod pass_publish;
#[cfg(target_os = "linux")]
mod pass_record;
#[cfg(target_os = "linux")]
mod pass_seal;
#[cfg(target_os = "linux")]
mod pass_state;
#[cfg(target_os = "linux")]
mod pass_transaction;
#[cfg(target_os = "linux")]
mod pass_writer;
mod planner;
mod private_hash;
mod protection;
#[cfg(target_os = "linux")]
mod quarantine;
mod sealer;
mod store_domain;
#[cfg(target_os = "linux")]
mod trap_retention;
mod vault;

#[cfg(target_os = "linux")]
pub use adoption::{CommunityAdoptedMemberV1, CommunityAdoptionV1};
pub use context_guard::ContextCallV1;
pub use extractor::{
    prepare_community_artifact_batch_v1, prepare_community_pass_control_batch_v1,
    CommunityArtifactBatchFormV1, CommunityArtifactBatchInputV1, CommunityArtifactBatchV1,
    CommunityArtifactRecordInputV1, CommunityControlBatchInputV1, CommunityObservationBatchInputV1,
    CommunityPassBatchInputV1, CommunityPassControlBatchInputV1, CommunityRetainedRecordV1,
    CommunityRetainedSourceV1,
};
#[cfg(target_os = "linux")]
pub use initialize::{
    CommunityInitializationContextV1, CommunityInitializationReceiptV1, CommunityInitializeCallV1,
};
pub use initializer::CommunityInitializerOwnerV1;
pub use lifecycle_authority::{
    CommunityAdministrativeActionV1, CommunityAdministrativeOperationV1,
    CommunityAdministrativeRequestV1, CommunityAuthorityAdmissionV1, CommunityAuthorityCallV1,
    CommunityLifecycleAuthorityInputV1, CommunityLifecycleAuthorityV1, CommunityMemberActionV1,
};
pub use memory_domain::{
    CommunityBootstrapRequestV1, CommunityDomainBindingV1, CommunityDomainOpenedV1,
    MemoryCommunityDomainV1,
};
pub use metadata_authority::{
    metadata_resource, CommunityMetadataAuthorityInputV1, CommunityMetadataAuthorityV1,
};
pub use native_graph::{
    CommunityAssembledRecordV1, CommunityInitializationGraphInputV1,
    CommunityInitializationGraphV1, CommunityInitializationMemberV1,
};
#[cfg(target_os = "linux")]
pub use observation::CommunityMintedReserveV1;
pub use observation::{
    prepare_community_observation_v1, CommunityObservationAuthorityInputV1,
    CommunityObservationAuthorityV1, CommunityObservationBindingsV1,
    CommunityObservationConsumerV1, CommunityObservationCutV1, CommunityObservationEventV1,
    CommunityObservationEvidenceInputV1, CommunityObservationEvidenceV1,
    CommunityObservationGroupV1, CommunityObservationInstallationV1,
    CommunityObservationMaterializationInputV1, CommunityObservationMaterializationV1,
    CommunityObservationPassV1, CommunityObservationProtectedSourcesV1,
    CommunityObservationProtectedV1, CommunityObservationQuoteV1, CommunityObservationRecordsV1,
    CommunityObservationSourceKeyV1, CommunityObservationSourcesV1,
    CommunityObservationStageInputV1, CommunityObservationUnionKeyV1, CommunityStagedObservationV1,
    CommunityStagedRecordV1,
};
#[cfg(target_os = "linux")]
pub use pass_abort::{
    CommunityObservedFailureV1, CommunityPassAbortCallV1, CommunityPassAbortFailureCallV1,
    CommunityPassAbortFailureInputV1, CommunityPassAbortFailureV1, CommunityPassAbortReceiptV1,
    CommunityPassAbortScopeV1,
};
#[cfg(target_os = "linux")]
pub use pass_candidate::{
    community_pass_node_ordinal_v1, CommunityCandidateRecordV1, CommunityPassCandidateInputV1,
    CommunityPassCandidateV1, CommunityPassEvidenceV1, CommunityPassHostV1,
    CommunityPassMemberInputV1, CommunityPassNodeSlotV1, CommunityPassPriorV1,
    CommunityPassProgressV1, CommunityPassWorkerOutputV1, CommunityRecordKeyV1,
    CommunityRecordProducerV1, CommunityRetainedMemberV1,
};
#[cfg(target_os = "linux")]
pub use pass_commit::{
    build_commit_records, CommunityCommitFactsV1, CommunityCommitRecordNameV1,
    CommunityCommitRecordsV1,
};
pub use pass_install::{
    community_reservation_horizons_v1, community_reuse_horizon_v1,
    community_roster_quarantine_keys_v1, install_community_pass_profile_v1,
    CommunityOwnerHorizonsV1, CommunityReservationHorizonsV1,
};
#[cfg(target_os = "linux")]
pub use pass_pipeline::{
    CommunityAssembledPassV1, CommunityDrivenPassV1, CommunityFinishBatchSuppliedV1,
    CommunityFinishCandidateV1, CommunityFinishCommitSuppliedV1, CommunityFinishCommitV1,
    CommunityFinishMemberSuppliedV1, CommunityFinishSuppliedV1, CommunityPassMemberSuppliedV1,
    CommunityPassMintedSuppliedV1, CommunityPassObservationSuppliedV1, CommunityPassRunFactsV1,
    CommunityPassSuppliedV1,
};
#[cfg(target_os = "linux")]
#[cfg(any(test, feature = "test-support"))]
pub use pass_pipeline::{CommunityFixtureFailureV1, CommunityFixtureWorkerV1};
#[cfg(target_os = "linux")]
pub use pass_pipeline::{
    CommunityPassAbortInputV1, CommunityPassAbortRefusalV1, CommunityPassAuthorityV1,
    CommunityPassFinishPlaintextsV1, CommunityPassFinishV1, CommunityPassPlanInputV1,
    CommunityPassReserveV1, CommunityPassRunOutcomeV1, CommunityPassRunV1,
    CommunityPassWorkFailureV1, CommunityPassWorkerV1, CommunityWorkerFailureV1,
    CommunityWorkerLimitsV1, CommunityWorkerRequestV1,
};
pub use pass_planner::{
    plan_community_pass_v1, CommunityPassDueV1, CommunityPassInstallationV1,
    CommunityPassMemberViewV1, CommunityPassMintedQuoteV1, CommunityPassObservationUseV1,
    CommunityPassPlanV1, CommunityPassQuotedV1, CommunityPassRequestV1, CommunityPassStepInputsV1,
    CommunityPassViewV1,
};
#[cfg(target_os = "linux")]
pub use pass_publish::{
    CommunityObservationPublicationV1, CommunityOriginalReserveV1, CommunityReservePublicationV1,
};
#[cfg(target_os = "linux")]
pub use pass_record::{
    CommunityPassCountsV1, CommunityPassMemberDigestsV1, CommunityPassStatusV1,
    CommunityReservedPassV1, CommunityTraceCohortsV1,
};
#[cfg(target_os = "linux")]
pub use pass_seal::{
    CommunityAnnotationPlanV1, CommunitySealCandidateV1, CommunitySealInputV1,
    CommunitySealInvocationV1, CommunitySealRetainedV1, CommunitySealedPassV1,
    CommunityStagedSealV1,
};
#[cfg(target_os = "linux")]
pub use pass_transaction::{
    CommunityCommitAuthorityV1, CommunityCommitEffectsV1, CommunityCommitMetadataV1,
    CommunityCommitPlaintextsV1, CommunityOpenedRecordsV1, CommunityPassCommitCallV1,
    CommunityPassCommitReceiptV1, CommunityStagedPassCommitV1,
};
#[cfg(target_os = "linux")]
pub use pass_writer::{
    community_reserve_selection_v1, CommunityCommitInputV1, CommunityMintedObservationV1,
    CommunityReserveInputV1, CommunityReservePassFactsV1, CommunityStagedAbortV1,
    CommunityStagedCommitV1, CommunityStagedReserveV1,
};
pub use planner::{
    CommunityInitializationAuthorityV1, CommunityInitializationBindingsV1,
    CommunityInitializationEvidenceInputV1, CommunityInitializationInstallationV1,
    CommunityInitializationPlannerV1, CommunityInitializationRecordsV1,
    CommunityInitializationViewV1, CommunityInitializeFormV1,
};
pub use protection::{
    CommunityArtifactProtectorV1, CommunityProtectedRecordV1, CommunityProtectionCohortV1,
    CommunityRecordEvidenceV1,
};
#[cfg(target_os = "linux")]
pub use quarantine::{
    CommunityPreExecutionFailureInputV1, CommunityPreExecutionFailureV1,
    CommunityPreExecutionTrustV1, CommunityQuarantineContextV1, CommunityQuarantineReceiptV1,
    CommunityQuarantineResetCallV1, CommunityResetTrustEvidenceV1, CommunitySetReasonCallV1,
};
#[cfg(target_os = "linux")]
pub use trap_retention::{
    CommunityTrapInputNotRetainedCauseV1, CommunityTrapInputNotRetainedV1,
    COMMUNITY_TRAP_INPUT_DEFAULT_BOUND_BYTES_V1, COMMUNITY_TRAP_INPUT_MAXIMUM_BOUND_BYTES_V1,
};
