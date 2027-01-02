#![forbid(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

//! `pos-runtime` — the Wave 3 plugin host.
//!
//! This is the single wiring point for all kernel extension kinds.
//! It connects the `Plugin` port (pos-core) to the `EventStore` + `ProjectionRegistry`
//! infrastructure (pos-store + pos-state), and enforces the determinism contract
//! via the `Recorder`.
//!
//! # Architecture
//!
//! ```text
//! Plugin (pos-core trait)
//!   ├── Capability  → PluginRegistry validates + stores
//!   ├── Reducer     → ProjectionRegistry::register
//!   ├── Driver      → Runtime::step() calls per tick
//!   └── event schemas → SchemaRegistry validates payloads
//!
//! Recorder (this crate)
//!   ├── Live mode  → records nondeterministic outputs as events
//!   └── Replay mode → reads outputs from event log (bit-exact)
//! ```
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod authorization_cache;
pub mod community_plugin_host;
pub mod composition;
pub mod composition_fallback;
pub mod counterfactual;
pub mod decision_preview;
pub mod driver;
pub mod erasure_authority_view;
pub mod erasure_host;
#[cfg(target_os = "linux")]
pub mod erasure_local_authority;
pub mod error;
pub mod measured_process_image;
pub mod output_admission;
pub mod recorder;
pub mod registry;
pub mod reviewed_policy;
pub mod scenario_room;
pub mod scheduled_admission_host;
pub mod scheduler;
pub mod schema;
pub mod staged_executor;
pub mod subject_export;
pub mod trusted_clock;
pub mod world_profile;
pub mod world_replay;

#[cfg(any(test, feature = "test-support"))]
pub use authorization_cache::AuthorizationCacheCountsV1;
pub use authorization_cache::AuthorizationCacheKeyV1;
pub use composition::{
    community_pin_v1, AdmittedCompositionV1, AdmittedManifestPolicySourceV1,
    DomainImplementationKindV1, ManifestRegistrationErrorV1, ManifestSlotErrorV1, ManifestSlotV1,
    ModelClosureV1, PluginAvailabilityV1, PluginComposition, PluginCompositionErrorV1,
    PluginExecutionModeV1, PluginIsolationV1, PluginPinFieldV1, PluginPinV1, PluginRegistrationV1,
    RegisteredEventSchema, RegisteredModel, RegisteredPlugin, RequiredPluginCompositionV1,
    RequiredPluginV1, ResolvedPluginCompositionV1, ResolvedPluginV1, MAX_MANIFEST_SLOT_BYTES_V1,
    MAX_REQUIRED_PLUGINS_V1,
};
pub use composition_fallback::{
    FallbackCandidateFactsV1, FallbackDeclarationV1, FallbackDeclareErrorV1,
    FallbackDriverSettingsV1, FallbackDriverShellV1, FallbackEntryFactsV1,
    FallbackExecutionFactsV1, FallbackHostFactsV1, FallbackHostGrantsV1, FallbackRegistryFactsV1,
    FallbackTriggerCauseV1, FallbackValidationFieldV1, InvalidFallbackPolicyV1,
};
pub use counterfactual::host_ports::{
    CounterfactualEventReadPortV1, CounterfactualHostPortsV1,
    CounterfactualInterventionValueReadPortV1, NoInterventionValuesV1,
};
pub use decision_preview::{
    match_score_v1, ComputedRecommendationV1, MatchScoreErrorV1, OptionScoreV1, PreferenceWeightV1,
    PreviewClaimKeyV1, PreviewClaimV1, PreviewFailureCodeV1, PreviewOptionV1, PreviewOutcomeV1,
    PreviewPayloadErrorV1, PreviewRequestV1, PreviewResultV1, PreviewRevisionRefV1,
    RecommendationV1, MATCH_SCORE_FUNCTION_ID_V1, MAX_MATCH_WEIGHT_MICRO_V1, MAX_OPTION_TAGS_V1,
    MAX_PREFERENCE_WEIGHTS_V1, MAX_PREVIEW_CLAIM_BYTES_V1, MAX_PREVIEW_OPTIONS_V1,
    MIN_PREVIEW_OPTIONS_V1, PREVIEW_REQUEST_EVENT_TYPE_V1, PREVIEW_REQUEST_SCHEMA_VERSION_V1,
    PREVIEW_RESULT_EVENT_TYPE_V1, TOSS_UP_MARGIN_MICRO_V1,
};
pub use driver::{
    CommittedForkHandoff, DeclaredOutputV1, DirectInputRefV1, Driver, DriverRecoveryEvidence,
    ObservationView, ProjectionKey, RecoveryEvent, RecoveryEventHeader, SnapshotAnchor, StepOutput,
    TimelineHistorySegment,
};
pub use erasure_authority_view::{
    ErasureAuthorityReadViewV1, ErasureRecordedScopeV1, ErasureViewListErrorV1,
};
pub use erasure_host::{
    export_logical_history_v1, ClosedErasureCoordinatorAuthorityV1, ConsentSnapshotReadErrorV1,
    ErasureCommandSenderV1, ErasureCoordinatorAuthorityV1, ErasureCoordinatorCompositionV1,
    ErasureExecutionHostV1, ErasureFenceReadyV1, ErasureHostStatusV1, ErasureReadSenderV1,
    ExportPersonKeyV1, ExportRevisionRowV1, LocalErasureAdmittedV1,
    LocalErasureSubmissionBindingV1, LocalErasureSubmissionV1, LocalErasureSubmitErrorV1,
    LocalFreezePreparationV1, LocationRefusalV1, OpenedDataHoldV1, PersonDataSupportV1,
};
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub use erasure_host::{
    ConsentRevocationJournalV1, GatewayRevocationSignerErrorV1, GatewayRevocationSignerV1,
};
#[cfg(target_os = "linux")]
pub use erasure_host::{LocalErasureClassCountV1, LocalErasureProjectionV1};
#[cfg(target_os = "linux")]
pub use erasure_local_authority::{
    compiled_local_erasure_policy_v1, local_erasure_execution_binding_v1,
    local_erasure_signer_rotation_v1, LocalErasureAdvanceV1, LocalErasureClassificationRowV1,
    LocalErasureCompositionErrorV1, LocalErasureCompositionInputsV1, LocalErasureDriverV1,
    LocalErasureExecutorV1, LocalErasureRotationRefusalV1, LocalErasureSignerRotationV1,
    LocalErasureSignerV1, LocalErasureSigningRequestV1, LocalErasureStepV1, LocalErasureSweepV1,
    LOCAL_ERASURE_AUTO_RETRY_MAX_V1, LOCAL_ERASURE_CLASSIFICATION_COUNT_V1,
    LOCAL_ERASURE_CLASSIFICATION_V1, LOCAL_ERASURE_EXECUTOR_ID_V1,
    LOCAL_ERASURE_EXECUTOR_VERSION_DIGEST_V1, LOCAL_ERASURE_EXECUTOR_VERSION_V1,
    LOCAL_ERASURE_MAX_REPREPARE_V1, LOCAL_ERASURE_POLICY_REFERENCE_V1,
    LOCAL_ERASURE_QUOTA_ATTEMPTS_V1, LOCAL_ERASURE_STORE_REQUEST_RESERVE_V1,
};
pub use error::{
    ActionRejectionOriginV1, ActionSubmissionError, RuntimeError, WorldInstallationErrorV1,
};
pub use measured_process_image::MeasuredProcessImageV1;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
#[doc(hidden)]
pub use output_admission::install_test_host_execution_profile_v1;
pub use output_admission::{
    validate_output_policy_artifacts_v1, OutputAdmissionErrorV1, OutputAdmissionV1,
    OutputPolicyBindingV1, OutputPolicyClosureV1, OutputPolicySourceV1,
    MAX_OUTPUT_POLICY_CLOSURE_BYTES_V1,
};
pub use pos_state::{
    DetachedProjectionCandidateV1, InitialStateV1, ProjectionCandidateErrorV1,
    ProtectedProjectionProviderV1, RecordedConsumerV1,
};
pub use recorder::{RecordedOutput, Recorder, RunMode};
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use registry::is_reviewed_staged_factory;
pub use registry::{
    fold_detached_candidate_v1, recover_local_cut_owner_retry_v1,
    recover_manifest_owner_admission_retry_v1, AuthorizedDriverViewV1, AuthorizedViewAuthorityV1,
    CatalogueDriverV1, ClosedAdapterTranscriptV1, FallbackSwapRefusalV1, HostCatalogueEntryV1,
    HostFoldEntryV1, HostProjectionProviderV1, HumanActionAdmissionErrorV1, HumanActionAdmissionV1,
    HumanActionReceiptV1, InstalledPluginFactoryV1, InstalledPluginProductV1, LocalAdapterErrorV1,
    LocalAdapterIdempotencyKeyV1, LocalAdapterProviderResponseV1, LocalAdapterProviderV1,
    LocalAdapterSessionV1, ManifestRosterBuildErrorV1, NoActionApproverV1, OperationContext,
    PluginRegistry, PluginRunInputsV1, PreparedRegistrationV1, ScheduledDriverBindingV1,
    ScheduledPassAdmissionV1, ScheduledProfileErrorV1, StagedGrowthBoundV1,
    StagedReducerAdmissionErrorV1, StagedReducerAdmissionV1, EMPTY_CONFIGURATION_DETAILS_V1,
};
pub use reviewed_policy::{
    canonical_plugin_configuration_v1, host_artifact_hash_v1, implementation_artifact_hash_v1,
    installed_plugin_role_v1, reviewed_retention_policy_bytes_v1,
    reviewed_retention_policy_hash_v1, ReviewedPolicyArtifactErrorV1,
    MAX_PLUGIN_CONFIGURATION_ARTIFACT_BYTES_V1, MAX_PLUGIN_CONFIGURATION_DETAILS_BYTES_V1,
    MAX_PLUGIN_IMPLEMENTATION_ARTIFACT_BYTES_V1,
};
pub use scenario_room::{
    RoomCorrelationIdV1, RoomInitialConditionV1, RoomKeyBackupV1, RoomParticipantKindV1,
    RoomParticipantV1, RoomPluginEvidenceV1, RoomPluginRefV1, RoomPluginTrustV1, RoomRuleV1,
    ScenarioRoomCatalogueV1, ScenarioRoomDescriptorV1, ScenarioRoomErrorV1, ScenarioRoomFieldV1,
    ScenarioRoomInputV1, ScenarioRoomLimitV1, MAX_ROOM_DESCRIPTOR_BYTES_V1,
    MAX_ROOM_INITIAL_CONDITIONS_V1, MAX_ROOM_PARTICIPANTS_V1, MAX_ROOM_PLUGINS_V1,
    MAX_ROOM_RULES_V1, MAX_ROOM_SAFE_INTEGER_V1, MAX_ROOM_TICKS_V1,
    SCENARIO_ROOM_SCHEMA_VERSION_V1,
};
#[cfg(feature = "local-admission-host")]
pub use scheduled_admission_host::LocalScheduledAdmissionHostV1;
pub use scheduled_admission_host::{ScheduledAdmissionPortsV1, ScheduledAdmissionStoreV1};
pub use scheduler::TickScheduler;
pub use schema::SchemaRegistry;
#[cfg(feature = "test-support")]
pub use staged_executor::ScriptedGuardWaitV1;
pub use staged_executor::{
    check_handoff_reserve, require_staged_release, teardown_signal, ExecutorHealthV1, GuardWaitV1,
    GuardedFoldWindowV1, StagedFoldErrorV1, StagedFoldExecutorV1, StagedFoldPlanV1,
    GUARD_RELEASE_LATE_SIGNAL, MAX_STAGED_INPUT_BYTES_V1, MEASURED_PREPARE_BOUND_V1,
    MEASURED_TEARDOWN_BOUND_V1, STAGED_ACCOUNTING_PASS_BOUND_V1, STAGED_FOLD_DEADLINE_V1,
    STAGED_FOLD_WORKER_NAME_V1, STAGED_HANDOFF_DEADLINE_V1,
};
pub use subject_export::replay_records::{
    decode_export_claim_v3, decode_export_manifest_v3, decode_export_replay_records_v1,
    decode_export_seal_v1, encode_export_claim_v3, encode_export_manifest_v3,
    encode_export_replay_records_v1, encode_export_seal_v1, evaluate_export_manifest_v3,
    export_manifest_digest_v3, export_manifest_signature_payload_v1, export_record_digest_v1,
    export_replay_records_claim_input_v1, export_replay_records_ref_v1, ExportExpectedFormV1,
    ExportManifestMemberV3, ExportManifestV3, ExportReplayEntryV1, ExportReplayRecordsV1,
    ExportReplayReducersV1, ExportReplayReleaseV1, ExportReplaySharedV1, ExportSealResultV1,
    ExportSealV1, ExportSkipReasonV1, ExportSkippedTimelineV1, ExportTrustContinuityV1,
    EXPORT_REPLAY_LICENCE_V1, EXPORT_REPLAY_TIME_LIMIT_V1, MAX_EXPORT_PLUGIN_VERSIONS_V1,
    MAX_EXPORT_REPLAY_MANIFEST_BYTES_V1, MAX_EXPORT_REPLAY_READ_BYTES_V1,
    MAX_EXPORT_REPLAY_RECORDS_BYTES_V1, MAX_EXPORT_SEAL_BYTES_V1,
};
#[cfg(target_os = "linux")]
pub use subject_export::replay_records::{export_replay_records_v1, ExportReplayMemberV1};
pub use subject_export::{
    decode_export_ensemble_member_v1, decode_export_events_member_v1,
    decode_export_revision_member_v1, encode_export_ensemble_member_v1,
    encode_export_events_member_v1, encode_export_revision_member_v1, export_claim_code_v1,
    export_claim_entity_v1, export_claim_input_v1, export_class_code_v1, export_class_name_v1,
    export_cut_digest_v1, export_ensemble_row_len_v1, export_ensemble_rows_from_v1,
    export_event_read_cost_v1, export_event_row_len_v1, export_event_rows_from_v1,
    export_event_rows_v1, export_idempotency_key_digest_v1, export_lifecycle_v1,
    export_manifest_ref_v1, export_member_digest_v1, export_member_ref_v1, export_member_state_v1,
    export_owner_ref_v1, export_source_class_v1, export_state_code_v1,
    export_successor_correlation_v1, export_timeline_digest_v1, subject_export_claim_key_v1,
    subject_export_provenance_digest_v1, subject_export_request_digest_v1, ExportClaimRevisionV1,
    ExportClaimTimelineV1, ExportClaimV3, ExportDataSourceV1, ExportDisclosedEventV1,
    ExportEnsembleHeadV1, ExportEnsembleMemberV1, ExportEnsembleRowV1, ExportEnsembleWithheldV1,
    ExportEvaluationV1, ExportEvaluatorRowV1, ExportEventRowV1, ExportEventsHeadV1,
    ExportEventsMemberV1, ExportForkPointV1, ExportIncludeV1, ExportKeptEventV1,
    ExportManifestRowV1, ExportMemberContentV1, ExportMemberEvaluationV1, ExportMemberWriterV1,
    ExportPartPositionV1, ExportPositionV1, ExportProvenanceInputV1, ExportReadBudgetV1,
    ExportReadErrorV1, ExportRevisionContentV1, ExportRevisionMemberV1, ExportSeriesV1,
    ExportSignedContextV1, ExportWithheldReasonV1, ExportWrittenMemberV1, SubjectExportClassV1,
    SubjectExportErrorV1, SubjectExportLifecycleV1, SubjectExportMemberFactV1,
    EXPORT_ARTIFACT_CLASSES_V1, EXPORT_ARTIFACT_STATES_V1, EXPORT_CLASSES_V1,
    EXPORT_MEMBER_FACTS_V1, EXPORT_MEMBER_STATES_V1, EXPORT_OPTIONALITIES_V1,
    EXPORT_READ_CALL_BYTES_V1, EXPORT_READ_CHUNK_EVENTS_V1, EXPORT_READ_EVENT_OVERHEAD_V1,
    EXPORT_REPLAY_CLAIMS_V1, EXPORT_TRANSITION_RULES_V1, MAX_EXPORT_BYTES_V1,
    MAX_EXPORT_CLAIM_BYTES_V1, MAX_EXPORT_DATA_MEMBERS_V1, MAX_EXPORT_MANIFEST_BYTES_V1,
    MAX_EXPORT_MEMBERS_V1, MAX_EXPORT_MEMBER_BYTES_V1, MAX_EXPORT_MODE_PROFILES_V1,
    MAX_EXPORT_PART_READ_BYTES_V1, MAX_EXPORT_READ_BYTES_V1, SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1,
    SUBJECT_EXPORT_REQUEST_SCHEMA_VERSION_V1, SUBJECT_EXPORT_VOLUME_EVENT_TYPE_V1,
};
pub use trusted_clock::handoff;
pub use world_profile::HostWorldProfileV1;
pub use world_replay::{
    PreparedWorldReplayReadV1, VerifiedWorldReplayV1, WorldReplayForkSourceV1,
    WorldReplayReadIntentV1, WorldReplayUseV1, WorldReplayVerificationErrorV1,
    WorldReplayVerifierV1,
};

// Length-framed hashing shared by the output-admission and staged-catalogue identities: each field
// goes in behind its little-endian `u64` length, so adjacent fields cannot run together.
fn hash_framed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let bytes_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&bytes_len.to_le_bytes());
    hasher.update(bytes);
}
