#![cfg(any(test, feature = "test-support"))]
//! The one-line delegations of the host store ports: each is one guarded call.

use std::{collections::BTreeSet, num::NonZeroUsize};

use crate::person_seal::PersonKeyAtV1;

use pos_core::{
    AdapterCallReservationOutcomeV1, AdapterCallReservationV1, AdapterRecordingSessionV1,
    AdapterRecordingStoreErrorV1, AppendDedupKey, AppendDedupScope, AppendIdentity, AppendIntent,
    AppendOrDuplicateOutcome, ArtifactRegistrationCatalogRowV1,
    ArtifactRegistrationPersistenceErrorV1, AuthorityCommitOutcomeV1, AuthorityMutationPermitV1,
    AuthorityPersistenceBindingV1, AuthorityPersistenceErrorV1, CanonicalBytes, CapabilityGrantV1,
    CapabilityRevocationV1, ConsentAppendPermit, CoreError, CounterfactualBasisV1,
    CounterfactualFactsV1, CounterfactualGenerationReceiptV1, CounterfactualInvalidationCommandV1,
    CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1, CounterfactualTickOutcomeV1,
    DependencyEdgeRecordV1, DependencyNodeRecordV1, DependencyPageRequestV1, DependencyPageV1,
    EntityId, ErasedSubjectContentV1, ErasureAdmissionsStateV1, ErasureCasOutcomeV1,
    ErasureContainmentGateV1, ErasureErrorV1, ErasureForkRecoveryV1,
    ErasureInventoryPersistencePortV1, ErasurePersistenceInventorySnapshotV1,
    ErasureProtectedEffectDispositionV1, ErasureProtectedEffectIntervalV1, ErasureRecoveryLimitsV1,
    ErasureReferenceV1, ErasureStateV1, ErasureTopologyTransitionPermitV1,
    ErasureVerifiedInventoryV1, Event, EventDraft, EventId, EventReadBounds, ExportSealDraftV1,
    ExportSealErasurePermitV1, ExportSealErrorV1, ExportSealStateV1, FactualCutV1,
    FactualFoldCursorV1, FactualFoldWindowV1, FactualHeadV1, FactualNextSegmentV1,
    FactualOwnerIdV1, ForkAdmissionHostCommandV1, ForkAdmissionHostRecordV1,
    ForkAdmissionInitializeChallengeV1, ForkAdmissionOpenChallengeV1,
    ForkAdmissionOperationResultV1, ForkAdmissionRecordV1, ForkAdmissionRecoveryProofV1,
    ForkAppendSourceIdentityV1, ForkClassifierSourceV1, ForkGenerationV1, GatewayModeBindPermitV1,
    GatewayModeBindingErrorV1, GatewayModeBindingHistoryEntryV1, GatewayModeBindingRecordV1,
    GatewayModeMigrationPermitV1, GatewayModeProfileRefV1, GatewayModeRotationPermitV1,
    GatewayRevisionCommitV1, GatewayRevisionDraftV1, GatewayRevisionErasurePermitV1,
    GatewayRevisionErrorV1, GatewayRevisionKeyV1, GatewayRevisionStateV1,
    GatewayRevisionTombstoneV1, Hash, KeyDestructionOutcomeV1, KeyDestructionRequestV1,
    KeyIdentityV1, KeyRegistryStateV1, OwnerConsentPermitV1, OwnerIdV1, PersistedAuthorityV1,
    PipelineAdmissionBasisV1, PipelineAdmissionFenceV1, PipelineAttemptIdV1, PipelineDraftBatchV1,
    PipelineOutcomeV1, PipelineReceiptLookupV1, PreparedErasureCasV1, PreparedErasureForkBatchV1,
    PreparedErasureRecoveryErrorV1, PublicKey, PurgeOutcome, Seq, SeqRange, Signature,
    StoredErasureManifestV1, TickDependencyRecordV1, Timeline, TimelineId, TimelineMeta, WallTime,
};

use pos_conformance::PluginTrustPolicyAnchorV1;
use pos_crypto::plugin_manifest::VerifiedPluginReleaseSignatureV1;
use pos_crypto::plugin_trust::{
    ValidatedPluginManifestProjectionV1, VerifiedPluginTrustEvidenceV1,
};
use pos_plugin_content::ValidatedPluginBundleContentV1;

use super::super::{
    Arc, ForkAppendSourcePermitV1, ForkClassifierRegistrarPermitV1, ForkEventSuffixV1, NonZeroU64,
};
use super::{QualifiedHostStoreV1, SpanKindV1, SqliteStore};
#[cfg(target_os = "linux")]
use crate::plugin_trust_registry::{
    ActivationEventInputV1, ActiveReleaseV1, AdmittedPluginReleaseReceiptV1,
    CurrentReleaseEvaluationV1, PluginRollbackReceiptV1, PluginTrustLedgerRowV1,
    PluginTrustPolicyRegistryErrorV1, PluginTrustPolicyRegistryV1, PolicyAdvanceOutcomeV1,
    ProvisionOutcomeV1, RetainedPolicyStateV1, RetainedReleaseDecisionV1, TrustEvaluationPointV1,
    TrustedUtcSecondV1,
};
use crate::{
    ClassifiedCounterfactualErrorV1, ClassifiedTickAuthorityV1, ForkAdmissionAuthorityErrorV1,
    ForkAdmissionAuthoritySessionV1, ForkClassifiedAppendReceiptV1,
    ForkClassifierRegistrationReceiptV1, ForkDeliveryClaimOutcomeV1, ForkDeliveryClaimV1,
    ForkDeliveryExecutionV1, ForkDeliveryJournalErrorV1, ForkDeliveryStartupOutcomeV1,
    ForkDeliveryTupleV1, ForkEventAuthorityErrorV1, ForkReplayAuthorityEvidenceV1,
    ForkReplayAuthorityReadErrorV1, ForkReplayAuthorityReadPortV1, ForkReplayLineageReadErrorV1,
    ForkReplayReadBudgetV1, ForkReplayRequirementV1,
};

macro_rules! delegate_fn {
    ($trait:path; $(#[$meta:meta])* shared $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty) => {
        $(#[$meta])*
        fn $name(&self $(, $arg: $ty)*) -> $ret {
            self.call(|store| <SqliteStore as $trait>::$name(store $(, $arg)*))
        }
    };
    ($trait:path; $(#[$meta:meta])* exclusive $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty) => {
        $(#[$meta])*
        fn $name(&mut self $(, $arg: $ty)*) -> $ret {
            self.call(|store| <SqliteStore as $trait>::$name(store $(, $arg)*))
        }
    };
}

macro_rules! delegate {
    ($($trait:path => {
        $($(#[$meta:meta])* $kind:ident $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*
        $(@ $($extra:item)*)?
    })*) => {$(
        impl $trait for QualifiedHostStoreV1 {
            $(delegate_fn! { $trait; $(#[$meta])* $kind $name($($arg: $ty),*) -> $ret })*
            $($($extra)*)?
        }
    )*};
}

delegate! {
    pos_core::EventStore => {
        exclusive commit_artifact_registration_batch(batch: pos_core::PreparedArtifactRegistrationBatchV1) -> Result< pos_core::ArtifactRegistrationCommitOutcomeV1, pos_core::ArtifactRegistrationPersistenceErrorV1, >;
        shared read_artifact_registration(owner_id: &OwnerIdV1, registration_address: Hash) -> Result<Option<ArtifactRegistrationCatalogRowV1>, ArtifactRegistrationPersistenceErrorV1>;
        shared artifact_registrations_for_timeline(timeline: TimelineId, max: usize) -> Result<Vec<ArtifactRegistrationCatalogRowV1>, ArtifactRegistrationPersistenceErrorV1>;
        exclusive adapter_recording_open_session(session: AdapterRecordingSessionV1) -> Result<(), AdapterRecordingStoreErrorV1>;
        exclusive adapter_recording_reserve_call(owner_reference: Hash, run_operation_id: Hash, reservation: AdapterCallReservationV1) -> Result<AdapterCallReservationOutcomeV1, AdapterRecordingStoreErrorV1>;
        exclusive adapter_recording_complete_call(owner_reference: Hash, run_operation_id: Hash, global_call_index: u64, output_bytes: Vec<u8>) -> Result<(), AdapterRecordingStoreErrorV1>;
        exclusive adapter_recording_close_session(owner_reference: Hash, run_operation_id: Hash) -> Result<Vec<u8>, AdapterRecordingStoreErrorV1>;
        shared adapter_recording_read_closed_session(owner_reference: Hash, run_operation_id: Hash) -> Result<Option<Vec<u8>>, AdapterRecordingStoreErrorV1>;
        exclusive adapter_recording_abort_session(owner_reference: Hash, run_operation_id: Hash) -> Result<(), AdapterRecordingStoreErrorV1>;
        exclusive bind_erasure_gate(gate: Arc<ErasureContainmentGateV1>) -> Result<(), CoreError>;
        exclusive bind_consent_authority(permit: ConsentAppendPermit) -> Result<(), CoreError>;
        exclusive bind_owner_consent_permit(permit: OwnerConsentPermitV1) -> Result<(), CoreError>;
        exclusive create_timeline(name: &str) -> Result<Timeline, CoreError>;
        exclusive create_timeline_for_host_transition_with_meta(permit: &ErasureTopologyTransitionPermitV1, meta: TimelineMeta) -> Result<Timeline, CoreError>;
        exclusive append(timeline: TimelineId, drafts: &[EventDraft]) -> Result<Vec<Event>, CoreError>;
        shared load_key_registry() -> Result<Option<KeyRegistryStateV1>, CoreError>;
        exclusive save_key_registry(registry: &KeyRegistryStateV1) -> Result<(), CoreError>;
        exclusive initialize_timeline_with_key_registry(name: &str, expected_registry: &KeyRegistryStateV1) -> Result<Timeline, CoreError>;
        exclusive initialize_timeline_with_key_registry_for_host_transition_with_meta(permit: &ErasureTopologyTransitionPermitV1, meta: &TimelineMeta, expected_registry: &KeyRegistryStateV1) -> Result<(Timeline, bool), CoreError>;
        exclusive append_signed_authorized(timeline: TimelineId, expected_registry: &KeyRegistryStateV1, create_event: &mut dyn FnMut(&KeyRegistryStateV1, Seq) -> Result<Event, CoreError>) -> Result<(), CoreError>;
        exclusive append_timeline_signed_authorized(timeline: TimelineId, expected_registry: &KeyRegistryStateV1, draft: EventDraft, identity: KeyIdentityV1, material_digest: Hash, public_verification_key: pos_core::PublicKey, sign: &mut dyn FnMut( &mut KeyRegistryStateV1, &pos_core::TimelineEventEnvelopeV1, &CanonicalBytes, ) -> Result<pos_core::Signature, CoreError>) -> Result<Event, CoreError>;
        exclusive begin_key_registry_destruction(request: KeyDestructionRequestV1) -> Result<(pos_core::KeyDestructionBeginOutcomeV1, KeyRegistryStateV1), CoreError>;
        exclusive complete_key_registry_destruction(request: KeyDestructionRequestV1, deletion_receipt: Hash) -> Result<(KeyDestructionOutcomeV1, KeyRegistryStateV1), CoreError>;
        exclusive append_bounded(timeline: TimelineId, drafts: &[EventDraft], max_owned_events: u64) -> Result<Option<Vec<Event>>, CoreError>;
        exclusive append_unshared_consent_revocation(timeline: TimelineId, drafts: &[EventDraft], permit: ConsentAppendPermit, cleanup_scope: AppendDedupScope) -> Result<Vec<Event>, CoreError>;
        exclusive append_or_duplicate(timeline: TimelineId, identity: AppendIdentity, admitted_at: WallTime, draft: EventDraft) -> Result<AppendOrDuplicateOutcome, CoreError>;
        exclusive purge_expired_append_identities(now: WallTime) -> Result<usize, CoreError>;
        exclusive append_intent_or_duplicate(timeline: TimelineId, identity: AppendIdentity, intent: AppendIntent) -> Result<AppendOrDuplicateOutcome, CoreError>;
        exclusive append_intent_or_duplicate_bounded(timeline: TimelineId, identity: AppendIdentity, intent: AppendIntent, max_owned_events: u64) -> Result<Option<AppendOrDuplicateOutcome>, CoreError>;
        shared read_event_by_id(timeline: TimelineId, event_id: EventId) -> Result<Option<Event>, CoreError>;
        exclusive purge_expired_append_identities_bounded(limit: std::num::NonZeroUsize) -> Result<PurgeOutcome, CoreError>;
        exclusive remove_append_identities(scope: AppendDedupScope) -> Result<usize, CoreError>;
        exclusive remove_append_identities_bounded(scope: AppendDedupScope, limit: std::num::NonZeroUsize) -> Result<PurgeOutcome, CoreError>;
        exclusive pending_append_identity_cleanup() -> Result<Option<AppendDedupScope>, CoreError>;
        shared read(timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError>;
        shared read_bounded(timeline: TimelineId, range: SeqRange, bounds: EventReadBounds) -> Result<Vec<Event>, CoreError>;
        shared read_own(timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError>;
        exclusive fork(parent: TimelineId, at_seq: Seq, name: &str) -> Result<Timeline, CoreError>;
        exclusive fork_for_host_transition_with_meta(permit: &ErasureTopologyTransitionPermitV1, parent: TimelineId, at_seq: Seq, meta: TimelineMeta) -> Result<Timeline, CoreError>;
        shared list_timelines() -> Result<Vec<Timeline>, CoreError>;
        shared list_subject_timeline_scope_for_host(permit: &pos_core::HostTimelineReadPermitV1, owner: pos_core::EntityId, excluded: &[TimelineId], from: Option<TimelineId>, maximum: usize) -> Result<Vec<pos_core::HostTimelineScopeRowV1>, CoreError>;
        shared read_export_claim_by_entity(timeline: TimelineId, entity: pos_core::EntityId) -> Result<Option<Event>, CoreError>;
        shared read_export_claim_by_correlation(timeline: TimelineId, correlation: pos_core::CorrelationId) -> Result<Option<Event>, CoreError>;
        shared count_export_requests(timeline: TimelineId, maximum: usize) -> Result<usize, CoreError>;
        shared root_timeline_count_bounded(maximum: usize) -> Result<usize, CoreError>;
        shared get_timeline(id: TimelineId) -> Result<Option<Timeline>, CoreError>;
        shared get_timeline_for_host_transition(permit: &ErasureTopologyTransitionPermitV1, id: TimelineId) -> Result<Option<Timeline>, CoreError>;
        shared find_timeline_by_name_for_host_transition(permit: &ErasureTopologyTransitionPermitV1, name: &str) -> Result<Option<Timeline>, CoreError>;
        shared logical_head(id: TimelineId) -> Result<Seq, CoreError>;
        exclusive create_timeline_with_meta(meta: TimelineMeta) -> Result<Timeline, CoreError>;
        exclusive append_committed(timeline: TimelineId, events: &[Event]) -> Result<(), CoreError>;
        exclusive delete_timeline(id: TimelineId) -> Result<(), CoreError>;
        shared chain_hash_at(timeline: TimelineId, at_seq: Seq) -> Result<pos_core::Hash, CoreError>;
        exclusive import_committed(meta: TimelineMeta, events: &[Event]) -> Result<Timeline, CoreError>;
    }
    pos_core::ErasureInventoryPersistencePortV1 => {
        exclusive complete_erasure_inventory_snapshot(maximum_requests: usize) -> Result<ErasurePersistenceInventorySnapshotV1, ErasureErrorV1>;
        exclusive complete_erasure_inventory_snapshot_with_limits(limits: ErasureRecoveryLimitsV1) -> Result<ErasurePersistenceInventorySnapshotV1, ErasureErrorV1>;
        exclusive erasure_authority_snapshot_with_limits(limits: ErasureRecoveryLimitsV1, export_targets: &[ErasureReferenceV1]) -> Result<pos_core::ErasureAuthoritySnapshotV1, ErasureErrorV1>;
        exclusive retain_erasure_object(canonical: &[u8], max_bytes: usize) -> Result<ErasureReferenceV1, ErasureErrorV1>;
        exclusive commit_local_owner_effect(prepared: pos_core::PreparedLocalOwnerEffectV1) -> Result<ErasureReferenceV1, ErasureErrorV1>;
        shared redaction_generation() -> Result<u64, ErasureErrorV1>;
        exclusive erasure_store_identity() -> Result<Option<Hash>, ErasureErrorV1>;
        exclusive init_erasure_store_identity(id: Hash) -> Result<Hash, ErasureErrorV1>;
        exclusive sweep_unreferenced_erasure_objects(tags: &[&str], keep: &[ErasureReferenceV1], max: usize) -> Result<usize, ErasureErrorV1>;
        exclusive retained_erasure_objects(tag: &str, max: usize) -> Result<Vec<Vec<u8>>, ErasureErrorV1>;
        exclusive recipient_export_publications(timelines: &[TimelineId], max: usize) -> Result<Vec<pos_core::RecipientExportPublicationRowV1>, ErasureErrorV1>;
        exclusive begin_recipient_export_withdrawal(export_id: [u8; 16], grantee_owner: &pos_core::OwnerIdV1) -> Result<pos_core::RecipientExportWithdrawalStateV1, ErasureErrorV1>;
        exclusive delete_recipient_export_ciphertext(export_id: [u8; 16]) -> Result<pos_core::RecipientExportWithdrawalBindingV1, ErasureErrorV1>;
        exclusive recipient_export_by_target(target: ErasureReferenceV1, timelines: &[TimelineId]) -> Result<Option<([u8; 16], pos_core::OwnerIdV1)>, ErasureErrorV1>;
        @
        fn begin_protected_effect_interval(
            &self,
        ) -> Result<ErasureProtectedEffectIntervalV1, ErasureErrorV1> {
            self.opening(
                SpanKindV1::Interval,
                |store| {
                    <SqliteStore as ErasureInventoryPersistencePortV1>::begin_protected_effect_interval(
                        store,
                    )
                },
                |outcome| matches!(outcome, Ok(ErasureProtectedEffectIntervalV1::Owned)),
            )
        }
        fn finish_protected_effect_interval(
            &self,
            interval: ErasureProtectedEffectIntervalV1,
            disposition: ErasureProtectedEffectDispositionV1,
        ) -> Result<(), ErasureErrorV1> {
            self.closing(
                SpanKindV1::Interval,
                |store| {
                    <SqliteStore as ErasureInventoryPersistencePortV1>::finish_protected_effect_interval(
                        store,
                        interval,
                        disposition,
                    )
                },
                interval == ErasureProtectedEffectIntervalV1::Owned,
            )
        }
    }
    pos_core::ErasureForkPersistencePortV1 => {
        exclusive commit_fork_admission(permit: &ErasureTopologyTransitionPermitV1, admission: PreparedErasureForkBatchV1) -> Result<ErasureCasOutcomeV1, ErasureErrorV1>;
        exclusive recover_fork_admission(operation: ErasureReferenceV1, successor_inventory: &ErasureVerifiedInventoryV1) -> Result<Option<ErasureForkRecoveryV1>, ErasureErrorV1>;
        shared fork_admission_child(operation: ErasureReferenceV1) -> Result<Option<TimelineId>, ErasureErrorV1>;
    }
    pos_core::ErasurePersistencePortV1 => {
        shared read_manifest(request: ErasureReferenceV1) -> Result<Option<StoredErasureManifestV1>, ErasureErrorV1>;
        shared read_object(reference: ErasureReferenceV1) -> Result<Vec<u8>, ErasureErrorV1>;
        shared read_effect(manifest: ErasureReferenceV1) -> Result<pos_core::ErasureCasEffectV1, ErasureErrorV1>;
        shared effect_manifest(subject: ErasureReferenceV1) -> Result<Option<ErasureReferenceV1>, ErasureErrorV1>;
        shared attempt_page_ref(request: ErasureReferenceV1, ordinal: u64) -> Result<Option<ErasureReferenceV1>, ErasureErrorV1>;
        shared attempt_index_count(request: ErasureReferenceV1) -> Result<u64, ErasureErrorV1>;
        shared scope_node_ref(request: ErasureReferenceV1, ordinal: u64) -> Result<Option<ErasureReferenceV1>, ErasureErrorV1>;
        shared scope_index_count(request: ErasureReferenceV1) -> Result<u64, ErasureErrorV1>;
        shared administrative_resolution_ref(request: ErasureReferenceV1, ordinal: u64) -> Result<Option<ErasureReferenceV1>, ErasureErrorV1>;
        shared administrative_resolution_index_count(request: ErasureReferenceV1) -> Result<u64, ErasureErrorV1>;
        shared recovery_error_refs(request: ErasureReferenceV1) -> Result<Vec<ErasureReferenceV1>, ErasureErrorV1>;
        exclusive append_recovery_error(object: PreparedErasureRecoveryErrorV1) -> Result<(), ErasureErrorV1>;
        exclusive compare_and_swap(mutation: PreparedErasureCasV1) -> Result<ErasureCasOutcomeV1, ErasureErrorV1>;
    }
    crate::ForkAdmissionAuthorityBootstrapPortV1 => {
        exclusive begin_fork_admission_initialize(host_key: PublicKey, policy_digest: Hash) -> Result<ForkAdmissionInitializeChallengeV1, ForkAdmissionAuthorityErrorV1>;
        exclusive finalize_fork_admission_initialize(challenge: &ForkAdmissionInitializeChallengeV1, signature: &Signature) -> Result<ForkAdmissionHostRecordV1, ForkAdmissionAuthorityErrorV1>;
        shared fork_admission_host_record() -> Result<ForkAdmissionHostRecordV1, ForkAdmissionAuthorityErrorV1>;
        exclusive begin_fork_admission_open(host_key: PublicKey, policy_digest: Hash) -> Result<ForkAdmissionOpenChallengeV1, ForkAdmissionAuthorityErrorV1>;
        exclusive finalize_fork_admission_open(challenge: &ForkAdmissionOpenChallengeV1, signature: &Signature) -> Result<ForkAdmissionAuthoritySessionV1, ForkAdmissionAuthorityErrorV1>;
        exclusive advance_fork_admission_wall_fence(session: &ForkAdmissionAuthoritySessionV1) -> Result<(), ForkAdmissionAuthorityErrorV1>;
    }
    crate::ForkAdmissionAuthorityPortV1 => {
        exclusive execute_fork_admission_command(session: &ForkAdmissionAuthoritySessionV1, policy: &pos_core::fork_authentication::ForkAuthenticationPolicyV1, command: &ForkAdmissionHostCommandV1) -> Result<ForkAdmissionOperationResultV1, pos_core::ForkAdmissionErrorV1>;
        exclusive execute_fork_admission_command_in_topology_transition(context: &pos_core::ErasureAdmittedForkContextV1<'_>, session: &ForkAdmissionAuthoritySessionV1, policy: &pos_core::fork_authentication::ForkAuthenticationPolicyV1, command: &ForkAdmissionHostCommandV1) -> Result<ForkAdmissionOperationResultV1, pos_core::ForkAdmissionErrorV1>;
        exclusive recover_fork_admission_command(session: &ForkAdmissionAuthoritySessionV1, proof: &ForkAdmissionRecoveryProofV1) -> Result<ForkAdmissionOperationResultV1, pos_core::ForkAdmissionErrorV1>;
    }
    crate::ForkAdmissionDeliveryJournalPortV1 => {
        exclusive claim_fork_delivery(session: &ForkAdmissionAuthoritySessionV1, tuple: ForkDeliveryTupleV1) -> Result<ForkDeliveryClaimOutcomeV1, ForkDeliveryJournalErrorV1>;
        exclusive cancel_pending_fork_delivery(session: &ForkAdmissionAuthoritySessionV1, claim: ForkDeliveryClaimV1) -> Result<(), ForkDeliveryJournalErrorV1>;
        exclusive execute_claimed_fork_delivery(session: &ForkAdmissionAuthoritySessionV1, policy: &pos_core::ForkAuthenticationPolicyV1, claim: ForkDeliveryClaimV1, command: &ForkAdmissionHostCommandV1) -> Result<ForkDeliveryExecutionV1, ForkDeliveryJournalErrorV1>;
        exclusive execute_claimed_fork_delivery_in_topology_transition(context: &pos_core::ErasureAdmittedForkContextV1<'_>, session: &ForkAdmissionAuthoritySessionV1, policy: &pos_core::ForkAuthenticationPolicyV1, claim: ForkDeliveryClaimV1, command: &ForkAdmissionHostCommandV1) -> Result<ForkDeliveryExecutionV1, ForkDeliveryJournalErrorV1>;
        exclusive recover_fork_delivery(session: &ForkAdmissionAuthoritySessionV1, tuple: ForkDeliveryTupleV1, proof: &ForkAdmissionRecoveryProofV1, current_principal_digest: Hash) -> Result<ForkAdmissionOperationResultV1, ForkDeliveryJournalErrorV1>;
        exclusive mark_fork_delivery_uncertain(session: &ForkAdmissionAuthoritySessionV1, claim: ForkDeliveryClaimV1) -> Result<(), ForkDeliveryJournalErrorV1>;
        exclusive mark_fork_delivery_delivered(session: &ForkAdmissionAuthoritySessionV1, claim: ForkDeliveryClaimV1) -> Result<(), ForkDeliveryJournalErrorV1>;
        exclusive reconcile_fork_delivery_journal(session: &ForkAdmissionAuthoritySessionV1) -> Result<Vec<ForkDeliveryTupleV1>, ForkDeliveryJournalErrorV1>;
        exclusive reconcile_fork_delivery_startup(session: &ForkAdmissionAuthoritySessionV1, tuple: ForkDeliveryTupleV1, proof: &ForkAdmissionRecoveryProofV1) -> Result<ForkDeliveryStartupOutcomeV1, ForkDeliveryJournalErrorV1>;
        exclusive purge_expired_fork_delivery(session: &ForkAdmissionAuthoritySessionV1, tuple: ForkDeliveryTupleV1) -> Result<(), ForkDeliveryJournalErrorV1>;
    }
    crate::ForkEventProvenanceAuthorityPortV1 => {
        exclusive register_classifier(session: &ForkAdmissionAuthoritySessionV1, permit: &ForkClassifierRegistrarPermitV1, operation_id: Hash, child_timeline_id: TimelineId) -> Result<ForkClassifierRegistrationReceiptV1, ForkEventAuthorityErrorV1>;
        exclusive append_classified(session: &ForkAdmissionAuthoritySessionV1, permit: &ForkAppendSourcePermitV1, operation_id: Hash, draft: EventDraft) -> Result<ForkClassifiedAppendReceiptV1, ForkEventAuthorityErrorV1>;
        shared recover_classified_append(session: &ForkAdmissionAuthoritySessionV1, permit: &ForkAppendSourcePermitV1, operation_id: Hash, draft: &EventDraft) -> Result<Option<ForkClassifiedAppendReceiptV1>, ForkEventAuthorityErrorV1>;
        shared read_fork_event_suffix(child_timeline_id: TimelineId, from_logical_seq: u64) -> Result<ForkEventSuffixV1, ForkEventAuthorityErrorV1>;
    }
    crate::ForkEventPermitIssuerPortV1 => {
        shared read_validated_local_fork_admission(child_timeline_id: TimelineId) -> Result<ForkAdmissionRecordV1, ForkEventAuthorityErrorV1>;
        shared preflight_fork_classifier_profile(profile_sources: &[ForkClassifierSourceV1]) -> Result<(), ForkEventAuthorityErrorV1>;
        shared issue_classifier_registrar_permit(issuer: &crate::fork_event_authority::ForkEventPermitIssuerV1, session: &ForkAdmissionAuthoritySessionV1, child_timeline_id: TimelineId, source: ForkClassifierSourceV1) -> Result<ForkClassifierRegistrarPermitV1, ForkEventAuthorityErrorV1>;
        shared issue_append_source_permit(issuer: &crate::fork_event_authority::ForkEventPermitIssuerV1, session: &ForkAdmissionAuthoritySessionV1, child_timeline_id: TimelineId, selected_source: &ForkClassifierSourceV1, source: ForkAppendSourceIdentityV1) -> Result<ForkAppendSourcePermitV1, ForkEventAuthorityErrorV1>;
    }
    pos_core::AuthorityPersistencePortV1 => {
        exclusive bind_authority_persistence(binding: AuthorityPersistenceBindingV1) -> Result<(), AuthorityPersistenceErrorV1>;
        exclusive issue_capability_grant(permit: AuthorityMutationPermitV1, grant: &CapabilityGrantV1) -> Result<AuthorityCommitOutcomeV1, AuthorityPersistenceErrorV1>;
        exclusive revoke_capability_grant(permit: AuthorityMutationPermitV1, revocation: &CapabilityRevocationV1) -> Result<AuthorityCommitOutcomeV1, AuthorityPersistenceErrorV1>;
        shared load_authority(leaf_grant_id: Hash) -> Result<PersistedAuthorityV1, AuthorityPersistenceErrorV1>;
        exclusive record_authorization_denial(permit: pos_core::AuthorizationDenialPermitV1) -> Result<(), AuthorityPersistenceErrorV1>;
        shared load_authorization_denials(after: u64, limit: usize) -> Result<Vec<(u64, pos_core::AuthorizationDenialEvidenceV1)>, AuthorityPersistenceErrorV1>;
    }
    pos_core::PipelineAdmissionFencePublisherV1 => {
        exclusive set_pipeline_admission_fence(timeline: TimelineId, fence: PipelineAdmissionFenceV1) -> Result<(), CoreError>;
        shared pipeline_admission_fence(timeline: TimelineId) -> Result<Option<PipelineAdmissionFenceV1>, CoreError>;
    }
    pos_core::PipelineAdmissionPortV1 => {
        exclusive admit_pipeline_batch(basis: &PipelineAdmissionBasisV1) -> Result<PipelineOutcomeV1, CoreError>;
        exclusive lookup_pipeline_receipt(timeline: TimelineId, key: AppendDedupKey, attempt_id: PipelineAttemptIdV1) -> Result<PipelineReceiptLookupV1, CoreError>;
        exclusive purge_expired_pipeline_receipts_bounded(limit: NonZeroUsize) -> Result<PurgeOutcome, CoreError>;
    }
    PluginTrustPolicyRegistryV1 => {
        exclusive provision(anchor: &PluginTrustPolicyAnchorV1, tps1_bytes: &[u8]) -> Result<ProvisionOutcomeV1, PluginTrustPolicyRegistryErrorV1>;
        exclusive admit(anchor: &PluginTrustPolicyAnchorV1, tps1_bytes: &[u8], evidence: &VerifiedPluginTrustEvidenceV1, projection: &ValidatedPluginManifestProjectionV1, proofs: (&VerifiedPluginReleaseSignatureV1, &ValidatedPluginBundleContentV1), point: TrustEvaluationPointV1, activation: ActivationEventInputV1) -> Result<AdmittedPluginReleaseReceiptV1, PluginTrustPolicyRegistryErrorV1>;
        exclusive rollback(anchor: &PluginTrustPolicyAnchorV1, tps1_bytes: &[u8], evidence: &VerifiedPluginTrustEvidenceV1, target: &ValidatedPluginManifestProjectionV1, proofs: (&VerifiedPluginReleaseSignatureV1, &ValidatedPluginBundleContentV1), point: TrustEvaluationPointV1, activation: ActivationEventInputV1) -> Result<PluginRollbackReceiptV1, PluginTrustPolicyRegistryErrorV1>;
        exclusive advance_policy(anchor: &PluginTrustPolicyAnchorV1, tps1_bytes: &[u8], evidence: &VerifiedPluginTrustEvidenceV1, trusted_utc: TrustedUtcSecondV1, tick: u64) -> Result<PolicyAdvanceOutcomeV1, PluginTrustPolicyRegistryErrorV1>;
        shared retained_release_decision(scope: &str, pmf1_digest: [u8; 32]) -> Result<Option<RetainedReleaseDecisionV1>, PluginTrustPolicyRegistryErrorV1>;
        shared active_release(scope: &str, plugin_id: &str) -> Result<Option<ActiveReleaseV1>, PluginTrustPolicyRegistryErrorV1>;
        shared retained_policy_state(scope: &str) -> Result<RetainedPolicyStateV1, PluginTrustPolicyRegistryErrorV1>;
        shared ledger(scope: &str) -> Result<Vec<PluginTrustLedgerRowV1>, PluginTrustPolicyRegistryErrorV1>;
        shared evaluate_current_release(anchor: &PluginTrustPolicyAnchorV1, tps1_bytes: &[u8], evidence: &VerifiedPluginTrustEvidenceV1, projection: &ValidatedPluginManifestProjectionV1, trusted_utc: TrustedUtcSecondV1, tick: u64) -> Result<CurrentReleaseEvaluationV1, PluginTrustPolicyRegistryErrorV1>;
        shared evaluate_retained_release(scope: &str, ptr1_histories: &[&[u8]], prv1_histories: &[&[u8]], projection: &ValidatedPluginManifestProjectionV1, trusted_utc: TrustedUtcSecondV1, tick: u64) -> Result<CurrentReleaseEvaluationV1, PluginTrustPolicyRegistryErrorV1>;
    }
    pos_core::GatewayModeBindingPortV1 => {
        exclusive bind_empty_store_mode(permit: GatewayModeBindPermitV1) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1>;
        exclusive attach_mode_binding(expected: &GatewayModeProfileRefV1) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1>;
        exclusive rotate_mode(permit: GatewayModeRotationPermitV1) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1>;
        exclusive migrate_mode(permit: GatewayModeMigrationPermitV1) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1>;
        shared load_mode_binding() -> Result<Option<GatewayModeBindingRecordV1>, GatewayModeBindingErrorV1>;
        shared load_mode_binding_history() -> Result<Vec<GatewayModeBindingHistoryEntryV1>, GatewayModeBindingErrorV1>;
        shared load_commit_epoch(timeline: TimelineId, local_seq: Seq) -> Result<Option<NonZeroU64>, GatewayModeBindingErrorV1>;
        shared load_commit_epochs(timeline: TimelineId, first: Seq, last: Seq) -> Result<BTreeSet<NonZeroU64>, GatewayModeBindingErrorV1>;
    }
    crate::ForkReplayAuthorityReadPortV1 => {
        shared fork_replay_logical_head(timeline_id: TimelineId, effective_max_fork_depth: usize, budget: &mut ForkReplayReadBudgetV1<'_>) -> Result<pos_core::Seq, ForkReplayLineageReadErrorV1>;
        shared read_fork_replay_events(timeline_id: TimelineId, range: pos_core::SeqRange, bounds: pos_core::EventReadBounds, budget: &mut ForkReplayReadBudgetV1<'_>) -> Result<Vec<pos_core::Event>, ForkReplayLineageReadErrorV1>;
        shared read_fork_replay_lineage_node(timeline_id: pos_core::TimelineId, depth: usize, effective_max_fork_depth: usize, budget: &mut ForkReplayReadBudgetV1<'_>) -> Result<Option<crate::ForkReplayLineageNodeV1>, ForkReplayLineageReadErrorV1>;
        shared validate_fork_replay_authority(requirement: &ForkReplayRequirementV1, budget: &mut ForkReplayReadBudgetV1<'_>) -> Result<ForkReplayAuthorityEvidenceV1, ForkReplayAuthorityReadErrorV1>;
        @
        fn begin_fork_replay_read_interval(
            &self,
            budget: &mut ForkReplayReadBudgetV1<'_>,
        ) -> Result<ErasureProtectedEffectIntervalV1, ForkReplayLineageReadErrorV1> {
            self.opening(
                SpanKindV1::Interval,
                |store| {
                    <SqliteStore as ForkReplayAuthorityReadPortV1>::begin_fork_replay_read_interval(
                        store, budget,
                    )
                },
                |outcome| matches!(outcome, Ok(ErasureProtectedEffectIntervalV1::Owned)),
            )
        }
    }
    pos_core::ErasureAdmissionsPortV1 => {
        shared erasure_admissions() -> Result<ErasureAdmissionsStateV1, CoreError>;
        exclusive set_erasure_admissions(state: ErasureAdmissionsStateV1) -> Result<ErasureAdmissionsStateV1, CoreError>;
    }
    pos_core::ResidentKeyStorePortV1 => {
        exclusive assign_resident_key(key_id: [u8; 16], assignment: pos_core::ResidentKeyAssignmentV1, kept_out_of_copy: bool, highest_time_read: WallTime) -> Result<(), pos_core::ResidentKeyStoreErrorV1>;
        exclusive begin_resident_key_destruction(key_id: [u8; 16], reason: pos_core::ResidentDestructionReasonV1) -> Result<(), pos_core::ResidentKeyStoreErrorV1>;
        exclusive finish_resident_key_destruction(key_id: [u8; 16]) -> Result<(), pos_core::ResidentKeyStoreErrorV1>;
        exclusive record_resident_key_lost(key_id: [u8; 16]) -> Result<(), pos_core::ResidentKeyStoreErrorV1>;
        exclusive erase_resident_key(key_id: [u8; 16]) -> Result<(), pos_core::ResidentKeyStoreErrorV1>;
        exclusive assign_resident_person_key(key_id: [u8; 16], person: EntityId, material_digest: Hash, highest_time_read: WallTime) -> Result<u64, pos_core::ResidentKeyStoreErrorV1>;
        exclusive begin_resident_person_key_destruction(key_id: [u8; 16], destruction: pos_core::ResidentPersonDestructionV1) -> Result<(), pos_core::ResidentKeyStoreErrorV1>;
        exclusive finish_resident_person_key_destruction(key_id: [u8; 16]) -> Result<(), pos_core::ResidentKeyStoreErrorV1>;
        exclusive record_resident_person_key_lost(key_id: [u8; 16]) -> Result<usize, pos_core::ResidentKeyStoreErrorV1>;
        exclusive tombstone_resident_person_revisions(key_id: [u8; 16]) -> Result<usize, pos_core::ResidentKeyStoreErrorV1>;
        shared resident_key(key_id: [u8; 16]) -> Result<Option<pos_core::ResidentKeyRowV1>, pos_core::ResidentKeyStoreErrorV1>;
        shared resident_keys(holder: pos_core::ResidentHolderV1, state: pos_core::ResidentKeyStateV1) -> Result<Vec<pos_core::ResidentKeyRowV1>, pos_core::ResidentKeyStoreErrorV1>;
        exclusive note_resident_key_file(holder: pos_core::ResidentHolderV1, note: &pos_core::ResidentFileNoteV1) -> Result<(), pos_core::ResidentKeyStoreErrorV1>;
        shared resident_key_files(holder: pos_core::ResidentHolderV1) -> Result<Vec<pos_core::ResidentNotedFileV1>, pos_core::ResidentKeyStoreErrorV1>;
        shared resident_highest_time() -> Result<WallTime, pos_core::ResidentKeyStoreErrorV1>;
        shared resident_freeze_time(request: pos_core::ErasureReferenceV1) -> Result<Option<WallTime>, pos_core::ResidentKeyStoreErrorV1>;
        exclusive raise_resident_highest_time(time: WallTime) -> Result<(), pos_core::ResidentKeyStoreErrorV1>;
        exclusive note_resident_withdrawal(withdrawn: &pos_core::ResidentWithdrawnV1) -> Result<(), pos_core::ResidentKeyStoreErrorV1>;
        exclusive note_resident_erasure_to_repeat(note: &pos_core::ResidentRepeatNoteV1) -> Result<(), pos_core::ResidentKeyStoreErrorV1>;
        exclusive end_resident_erasure_to_repeat(request: pos_core::ErasureReferenceV1) -> Result<(), pos_core::ResidentKeyStoreErrorV1>;
        exclusive end_resident_room_retention(room: EntityId) -> Result<pos_core::ResidentRetentionEndV1, pos_core::ResidentKeyStoreErrorV1>;
        exclusive append_resident_grant_ending(timeline: TimelineId, draft: &EventDraft, room: EntityId, cause: pos_core::ResidentEndCauseV1, permit: ConsentAppendPermit, cleanup_scope: AppendDedupScope) -> Result<Vec<Event>, CoreError>;
        shared resident_stored_erasure(request: pos_core::ErasureReferenceV1) -> Result<Option<pos_core::ResidentStoredErasureV1>, pos_core::ResidentKeyStoreErrorV1>;
        shared resident_start_facts(query: &pos_core::ResidentStartQueryV1) -> Result<pos_core::ResidentStartFactsV1, pos_core::ResidentKeyStoreErrorV1>;
        exclusive apply_resident_start(actions: &pos_core::ResidentStartActionsV1) -> Result<(), pos_core::ResidentKeyStoreErrorV1>;
    }
    pos_core::ResidentPersonErasurePortV1 => {
        shared resident_person_key(identity: KeyIdentityV1) -> Result<Option<pos_core::ResidentKeyRowV1>, pos_core::ResidentKeyStoreErrorV1>;
        exclusive begin_resident_person_erasure(identity: KeyIdentityV1, request: pos_core::ErasureReferenceV1, authorization: Hash) -> Result<pos_core::ResidentPersonErasureStepV1, pos_core::ResidentKeyStoreErrorV1>;
    }
    pos_core::LocalReplicaResidualPortV1 => {
        exclusive purge_local_replica_residue() -> Result<(), ErasureErrorV1>;
    }
    pos_core::CounterfactualStorePortV1 => {
        exclusive publish_counterfactual_facts(fork: TimelineId, facts: CounterfactualFactsV1) -> Result<ForkGenerationV1, CounterfactualStoreErrorV1>;
        exclusive commit_counterfactual_invalidation(command: &CounterfactualInvalidationCommandV1) -> Result<CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1>;
        exclusive append_counterfactual_tick(fork: TimelineId, expected: &CounterfactualBasisV1, drafts: &PipelineDraftBatchV1) -> Result<CounterfactualTickOutcomeV1, CounterfactualStoreErrorV1>;
        shared current_fork_generation(fork: TimelineId) -> Result<ForkGenerationV1, CounterfactualStoreErrorV1>;
        shared current_counterfactual_basis(fork: TimelineId) -> Result<CounterfactualBasisV1, CounterfactualStoreErrorV1>;
        shared committed_generation_receipt(at: ForkGenerationV1) -> Result<Option<CounterfactualGenerationReceiptV1>, CounterfactualStoreErrorV1>;
        shared last_committed_tick(at: ForkGenerationV1) -> Result<Option<u64>, CounterfactualStoreErrorV1>;
        shared read_generation_artifact(at: ForkGenerationV1, artifact_digest: Hash) -> Result<Option<Vec<u8>>, CounterfactualStoreErrorV1>;
    }
    pos_core::ExportSealPortV1 => {
        exclusive commit_export_seal(draft: ExportSealDraftV1) -> Result<(), ExportSealErrorV1>;
        shared load_export_seal_of(seal_id: [u8; 16], subject: EntityId) -> Result<Option<ExportSealStateV1>, ExportSealErrorV1>;
        shared export_seals_of_subject(subject: EntityId, maximum: usize) -> Result<Vec<[u8; 16]>, ExportSealErrorV1>;
        exclusive erase_subject_content(revisions: Vec<GatewayRevisionErasurePermitV1>, seals: Vec<ExportSealErasurePermitV1>) -> Result<ErasedSubjectContentV1, ExportSealErrorV1>;
    }
    pos_core::GatewayRevisionPortV1 => {
        exclusive commit_gateway_revision(draft: GatewayRevisionDraftV1) -> Result<GatewayRevisionCommitV1, GatewayRevisionErrorV1>;
        exclusive gateway_revision_of_request(draft: &GatewayRevisionDraftV1) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1>;
        shared load_gateway_revision(key: GatewayRevisionKeyV1) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1>;
        shared load_gateway_revision_of(key: GatewayRevisionKeyV1, subject: EntityId) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1>;
        shared gateway_revisions_of_subject(subject: EntityId, maximum: usize) -> Result<Vec<GatewayRevisionKeyV1>, GatewayRevisionErrorV1>;
        exclusive erase_gateway_revision(permit: GatewayRevisionErasurePermitV1) -> Result<Option<GatewayRevisionTombstoneV1>, GatewayRevisionErrorV1>;
        exclusive erase_gateway_revisions(permits: Vec<GatewayRevisionErasurePermitV1>) -> Result<Vec<Option<GatewayRevisionTombstoneV1>>, GatewayRevisionErrorV1>;
    }
    crate::ClassifiedCounterfactualStorePortV1 => {
        exclusive commit_classified_counterfactual_invalidation(command: &CounterfactualInvalidationCommandV1, record: &TickDependencyRecordV1, authority: &ClassifiedTickAuthorityV1<'_>, operation_base: Hash) -> Result<CounterfactualInvalidationOutcomeV1, ClassifiedCounterfactualErrorV1>;
        exclusive append_classified_counterfactual_tick(fork: TimelineId, expected: &CounterfactualBasisV1, drafts: &PipelineDraftBatchV1, record: &TickDependencyRecordV1, authority: &ClassifiedTickAuthorityV1<'_>, operation_base: Hash) -> Result<CounterfactualTickOutcomeV1, ClassifiedCounterfactualErrorV1>;
    }
    pos_core::CounterfactualDependencyReadPortV1 => {
        shared read_dependency_nodes(request: &DependencyPageRequestV1) -> Result<DependencyPageV1<DependencyNodeRecordV1>, CounterfactualStoreErrorV1>;
        shared read_dependency_edges(request: &DependencyPageRequestV1) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, CounterfactualStoreErrorV1>;
        shared count_dependency_edges(scope: pos_core::DependencyReadScopeV1) -> Result<u64, CounterfactualStoreErrorV1>;
        shared read_sealed_prefix(timeline: TimelineId, through_tick: u64, digests: &[Hash]) -> Result<Option<pos_core::SealedPrefixV1>, CounterfactualStoreErrorV1>;
    }
    pos_core::FactualPrefixReadPortV1 => {
        shared last_committed_factual_tick(timeline: TimelineId) -> Result<FactualHeadV1, CoreError>;
        shared cut_tick_at(timeline: TimelineId, seq: Seq) -> Result<FactualCutV1, CoreError>;
        shared nodes_for_committed_events(timeline: TimelineId, seqs: &[Seq]) -> Result<Vec<Option<DependencyNodeRecordV1>>, CoreError>;
        shared nodes_by_digest(timeline: TimelineId, digests: &[Hash]) -> Result<Vec<Option<pos_core::factual_dependency::BoundFactualNodeV1>>, CoreError>;
        shared last_step_node(timeline: TimelineId, owner: &FactualOwnerIdV1) -> Result<Option<DependencyNodeRecordV1>, CoreError>;
        shared next_factual_segment(timeline: TimelineId) -> Result<FactualNextSegmentV1, CoreError>;
        shared fold_cursor(timeline: TimelineId) -> Result<Option<FactualFoldCursorV1>, CoreError>;
        shared fold_window(timeline: TimelineId, after: Seq, through: Seq) -> Result<FactualFoldWindowV1, CoreError>;
    }

    pos_core::ErasureStateResolverV1 => {
        shared resolve_state(digest: ErasureReferenceV1) -> Result<Option<ErasureStateV1>, ErasureErrorV1>;
    }

    pos_core::CounterfactualDependencyRecordingPortV1 => {
        exclusive commit_counterfactual_invalidation_with_dependencies(command: &CounterfactualInvalidationCommandV1, record: &TickDependencyRecordV1) -> Result<CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1>;
        exclusive append_counterfactual_tick_with_dependencies(fork: TimelineId, expected: &CounterfactualBasisV1, drafts: &PipelineDraftBatchV1, record: &TickDependencyRecordV1) -> Result<CounterfactualTickOutcomeV1, CounterfactualStoreErrorV1>;
    }
    pos_core::ServedPersonKeysPortV1 => {
        exclusive serve_person_keys(service: Option<Arc<dyn pos_core::PersonSealPortV1>>) -> Result<(), CoreError>;
    }
}

impl QualifiedHostStoreV1 {
    /// [`SqliteStore::stored_rows_page`] in one guarded call.
    ///
    /// # Errors
    /// Returns the error of the read, or of a call refused before it began.
    pub fn stored_rows_page(
        &self,
        timeline: TimelineId,
        after: Option<&[u8]>,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<crate::StoredRowsPageV1, CoreError> {
        self.call(|store| store.stored_rows_page(timeline, after, max_rows, max_bytes))
    }

    /// [`SqliteStore::person_key_epochs`] in one guarded call.
    ///
    /// # Errors
    /// Returns the error of the read, or of a call refused before it began.
    pub fn person_key_epochs(
        &self,
    ) -> Result<std::collections::BTreeMap<pos_core::EntityId, u64>, CoreError> {
        self.call(|store| store.person_key_epochs())
    }

    /// [`SqliteStore::recorded_timeline_owner`] in one guarded call.
    ///
    /// # Errors
    /// Returns the error of the read, or of a call refused before it began.
    pub fn recorded_timeline_owner(
        &self,
        permit: &pos_core::HostTimelineReadPermitV1,
        timeline: TimelineId,
    ) -> Result<Option<pos_core::EntityId>, CoreError> {
        self.call(|store| store.recorded_timeline_owner(permit, timeline))
    }

    /// [`SqliteStore::timeline_person_key`] in one guarded call.
    ///
    /// # Errors
    /// Returns the error of the read, or of a call refused before it began.
    pub fn timeline_person_key(
        &self,
        permit: &pos_core::HostTimelineReadPermitV1,
        timeline: TimelineId,
    ) -> Result<Option<PersonKeyAtV1>, CoreError> {
        self.call(|store| store.timeline_person_key(permit, timeline))
    }

    /// [`SqliteStore::timeline_ids_with_name_prefix`] in one guarded call.
    ///
    /// # Errors
    /// Returns the error of the read, or of a call refused before it began.
    pub fn timeline_ids_with_name_prefix(
        &self,
        permit: &pos_core::HostTimelineReadPermitV1,
        prefix: &str,
    ) -> Result<Vec<TimelineId>, CoreError> {
        self.call(|store| store.timeline_ids_with_name_prefix(permit, prefix))
    }
}

impl pos_core::ConsentGrantAppendPortV1 for QualifiedHostStoreV1 {
    fn append_consent_grant(
        &mut self,
        _grant: &pos_core::ConsentGrantAppendV1<'_>,
        _build: &mut pos_core::ConsentGrantBuildV1<'_>,
        _sign: &mut pos_core::ConsentGrantSignV1<'_>,
    ) -> Result<Event, CoreError> {
        Err(CoreError::Storage(
            "an owner signing store takes no consent grant here".to_owned(),
        ))
    }
}
