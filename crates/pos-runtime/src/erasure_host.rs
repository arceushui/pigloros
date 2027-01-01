//! Single-owner execution boundary for erasure-protected store operations.

mod consent_grants;
mod consent_revocation;
mod consent_snapshot;
mod consent_snapshot_sender;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
mod fence_frozen;
mod fence_ready;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub use consent_revocation::{
    ConsentRevocationJournalV1, GatewayRevocationSignerErrorV1, GatewayRevocationSignerV1,
};
pub use consent_snapshot::ConsentSnapshotReadErrorV1;
pub use person_data::{OpenedDataHoldV1, PersonDataSupportV1};
pub use pos_store::sqlite::erasure_fence_ready::ErasureFenceReadyV1;
pub use qualified_store::ErasureHostCloseErrorV1;
pub use subject_export_pins::{ExportPersonKeyV1, ExportRevisionRowV1};
pub use subject_export_reads::export_logical_history_v1;
#[cfg(target_os = "linux")]
mod local_lifecycle;
#[cfg(target_os = "linux")]
mod local_owner;
#[cfg(target_os = "linux")]
mod local_projection;
mod person_data;
mod qualified_store;
mod revision_fence;
mod signed_range_read;
mod subject_export_pins;
mod subject_export_reads;
#[cfg(any(test, feature = "test-support"))]
mod test_person_keys;
mod world_replay_read;

#[cfg(target_os = "linux")]
pub use local_projection::{LocalErasureClassCountV1, LocalErasureProjectionV1};

use std::sync::atomic::AtomicBool;
use std::{cell::RefCell, rc::Rc, sync::Arc};

use crate::authorization_cache::{AuthorizationCacheKeyV1, AuthorizationCacheV1};
use crate::counterfactual::host_ports::CounterfactualHostPortsV1;
use crate::erasure_authority_view::{
    export_read_error, registration_read_error, ErasureAuthorityReadViewV1,
    ErasureAuthoritySnapshotViewV1, ErasureAuthorityStoreReadsV1, ErasureRecordedScopeV1,
    ErasureViewListErrorV1, HostAuthorityViewV1, VIEW_LIST_MAX,
};

#[cfg(target_os = "linux")]
use pos_core::ErasureRecordedProgressV1;
use pos_core::{
    geo_admission::{GeoLocationAdmissionOutcome, GeoLocationAdmissionRequestV1},
    store::{
        AppendDedupScope, AppendIdentity, AppendIntent, AppendOrDuplicateOutcome, EventReadBounds,
        PurgeOutcome, SeqRange,
    },
    AuthorityEvaluatorV1, AuthorityRegistrySnapshotV1, AuthorizationDecisionV1,
    AuthorizationRequestV1, ConsentAppendPermit, ConsentAuthority, CoreError,
    ErasureAcknowledgementProvenanceV1, ErasureAcknowledgementV1,
    ErasureAdministrativeResolutionV1, ErasureAtomicFreezeResultV1,
    ErasureAttemptQuotaReservationV1, ErasureAuthorizationDecisionV1, ErasureCasEffectV1,
    ErasureCasOutcomeV1, ErasureContainmentGateV1, ErasureCoordinatorPortV1,
    ErasureCoordinatorStateMachineV1, ErasureCorrectionProvenanceV1, ErasureDestructionCommandV1,
    ErasureErrorV1, ErasureForkAdmissionInputV1, ErasureForkPersistencePortV1,
    ErasureForkRecoveryV1, ErasureForkScopeRequirementV1, ErasureFreezeAdmissionEvidenceV1,
    ErasureFreezeAuthorizationEvidenceV1, ErasureFreezeAuthorizationVerifierV1, ErasureGate,
    ErasureHostErrorV1, ErasureInventoryObservationV1, ErasureInventoryPersistencePortV1,
    ErasurePersistenceInventorySnapshotV1, ErasurePersistencePortV1,
    ErasureProtectedEffectDispositionV1, ErasureProtectedEffectIntervalV1,
    ErasureProtectedOperationV1, ErasureReceiptInputV1, ErasureReceiptV1,
    ErasureRecoveryAuthorizationVerifierV1, ErasureRecoveryLimitsV1, ErasureReferenceV1,
    ErasureRequestV1, ErasureRetryAdmissionV1, ErasureScopeExtensionV1, ErasureStateResolverV1,
    ErasureStateTransitionV1, ErasureStateV1, ErasureTopologyTransitionPermitV1,
    ErasureVerifiedEmptyInventoryQueryV1, ErasureVerifiedInventoryQueryV1,
    ErasureVerifiedInventoryV1, ErasureVerifiedStateQueryV1, ErasureVerifiedStateV1,
    ErasureVerifiedTopologyObservationV1, Event, EventDraft, EventId, ForkAdmissionErrorV1,
    ForkAdmissionHostCommandV1, ForkAdmissionOperationResultV1, ForkAdmissionRecoveryProofV1,
    ForkAuthenticationPolicyV1, ForkClassifierSourceV1, Hash, KeyDestructionBeginOutcomeV1,
    KeyDestructionOutcomeV1, KeyDestructionRequestV1, KeyRegistryStateV1, OwnTracksIngressInputV1,
    PersistedAuthorityV1, PreparedErasureCasV1, PreparedErasureRecoveryErrorV1,
    PreparedOwnTracksIngressV1, Seq, StoredErasureManifestV1, Timeline, TimelineId, TimelineMeta,
    TimelineMode, WallTime,
};
use pos_core::{
    local_erasure_body_digest_v1, local_erasure_id_v1, local_erasure_request_v1,
    local_erasure_requester_v1, local_erasure_subject_v1, EntityId, ErasureAdmissionsStateV1,
    ErasureRequestInputV1, ErasureScopeV1, LocalErasureAdmissionV1, LocalErasureAuthorizationV1,
    LocalErasureIdempotencyV1, LocalErasureSelectorV1, PrincipalRefV1,
    ERASURE_RETAINED_OBJECT_MAX_BYTES_V1, LOCAL_ERASURE_ATTEMPT_WINDOW_V1,
};
use pos_store::factual_segment_plan::SegmentRolloverV1;
#[cfg(target_os = "linux")]
use pos_store::plugin_trust_registry::PluginTrustPolicyRegistryV1;
use pos_store::{
    ForkAdmissionAuthorityBootstrapPortV1, ForkAdmissionAuthorityPortV1,
    ForkAdmissionAuthoritySessionV1, ForkAdmissionDeliveryJournalPortV1,
    ForkClassifierRegistrationReceiptV1, ForkDeliveryClaimOutcomeV1, ForkDeliveryClaimV1,
    ForkDeliveryExecutionV1, ForkDeliveryJournalErrorV1, ForkDeliveryStartupOutcomeV1,
    ForkDeliveryTupleV1, ForkEventAuthorityErrorV1, ForkEventPermitIssuerPortV1,
    ForkEventPermitIssuerV1, ForkEventProvenanceAuthorityPortV1, ForkReplayAuthorityEvidenceV1,
    ForkReplayAuthorityReadPortV1, ForkReplayReadBudgetV1, StoreConfig,
};
use std::num::NonZeroUsize;

use crate::{
    PreparedWorldReplayReadV1, VerifiedWorldReplayV1, WorldReplayReadIntentV1, WorldReplayUseV1,
    WorldReplayVerificationErrorV1, WorldReplayVerifierV1,
};
use pos_core::WorldReplayClosureV1;

#[cfg(test)]
use pos_core::PreparedErasureForkBatchV1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostStateV1 {
    Closed,
    Ready {
        generation: ErasureReferenceV1,
        maximum_requests: usize,
        request_count: usize,
    },
    Poisoned,
}

/// Payload-free recovery status for an erasure execution host.
///
/// This status is safe to expose from health and minimized-status endpoints:
/// it carries no request, subject, selector, scope, or event data. A `Ready`
/// host may still report containment denials for individual protected
/// operations after `AccessFrozen`; status describes host recovery, not the
/// lifecycle of any one request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErasureHostStatusV1 {
    /// Complete verified recovery has not been installed.
    Closed,
    /// Complete verified recovery is installed and the host accepts commands.
    Ready,
    /// A persistence or publication boundary became uncertain; the host is
    /// permanently fail-closed until restarted from durable evidence.
    Poisoned,
}

#[derive(Clone, Copy)]
struct IdentifiedForkContext<'a> {
    operation: ErasureReferenceV1,
    parent: TimelineId,
    at_seq: Seq,
    name: &'a str,
    current_generation: ErasureReferenceV1,
    maximum_requests: usize,
    current_inventory: &'a ErasureVerifiedInventoryV1,
    authority: &'a dyn ErasureCoordinatorAuthorityV1,
    coordinator: ErasureReferenceV1,
}

struct IdentifiedForkTransitionInput<'a> {
    context: IdentifiedForkContext<'a>,
    child: &'a TimelineMeta,
    recovered: Option<ErasureForkRecoveryV1>,
}

struct SingleUseVerifiedInventoryQueryV1(Option<ErasureVerifiedInventoryV1>);

/// How an admitted Fork transition recomputes its successor inventory.
struct AdmittedForkSuccessorSourceV1 {
    maximum_requests: usize,
    /// `None` when no request is active: the verified-empty topology query.
    coordinator: Option<(Arc<dyn ErasureCoordinatorAuthorityV1>, ErasureReferenceV1)>,
}

type AdmittedForkResultV1 = Result<ForkAdmissionOperationResultV1, ForkAdmissionErrorV1>;

type ClaimedForkDeliveryResultV1 = Result<ForkDeliveryExecutionV1, ForkDeliveryJournalErrorV1>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UnaffectedTopologyTransitionError {
    Host(ErasureHostErrorV1),
    Erasure(ErasureErrorV1),
    RejectedAsAffected,
    UncertainPersistence,
    NeverBegan,
    #[cfg(test)]
    RollbackFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CandidateInventoryVerificationV1 {
    NotVerified,
    Verified,
}

struct TopologyTransitionResultV1 {
    timeline: Timeline,
    #[cfg(test)]
    created: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TransitionFailureV1 {
    Host(ErasureHostErrorV1),
    Erasure(ErasureErrorV1),
    ErasureBeforeCommit(ErasureErrorV1),
}

impl ErasureVerifiedInventoryQueryV1 for SingleUseVerifiedInventoryQueryV1 {
    fn verified_inventory(
        &mut self,
        _maximum_requests: usize,
    ) -> Result<ErasureVerifiedInventoryV1, pos_core::ErasureErrorV1> {
        self.0
            .take()
            .ok_or(pos_core::ErasureErrorV1::ProvenanceMissing)
    }

    fn verified_inventory_with_limits(
        &mut self,
        _limits: ErasureRecoveryLimitsV1,
    ) -> Result<ErasureVerifiedInventoryV1, pos_core::ErasureErrorV1> {
        self.0
            .take()
            .ok_or(pos_core::ErasureErrorV1::ProvenanceMissing)
    }
}

/// The resident key rows of a host store.
trait ResidentKeyStoreAccessV1 {
    fn resident_key_store(&mut self) -> &mut dyn pos_core::ResidentKeyStorePortV1;
}

impl<T: pos_core::ResidentKeyStorePortV1> ResidentKeyStoreAccessV1 for T {
    fn resident_key_store(&mut self) -> &mut dyn pos_core::ResidentKeyStorePortV1 {
        self
    }
}

trait ErasureHostStore:
    crate::ScheduledAdmissionStoreV1
    + ResidentKeyStoreAccessV1
    + person_data::PersonDataStoreV1
    + pos_core::GatewayModeBindingPortV1
    + pos_core::GatewayRevisionPortV1
    + pos_core::ExportSealPortV1
    + pos_core::ResidentPersonErasurePortV1
    + ErasureInventoryPersistencePortV1
    + ErasureForkPersistencePortV1
    + ErasurePersistencePortV1
    + ForkAdmissionAuthorityBootstrapPortV1
    + ForkAdmissionAuthorityPortV1
    + ForkAdmissionDeliveryJournalPortV1
    + ForkEventPermitIssuerPortV1
    + ForkEventProvenanceAuthorityPortV1
    + ForkReplayAuthorityReadPortV1
    + pos_core::LocalReplicaResidualPortV1
    + pos_core::ErasureAdmissionsPortV1
    + fence_ready::ErasureFenceReadyPortV1
    + consent_snapshot::ConsentSnapshotPortV1
    + consent_revocation::ConsentRevocationJournalPortV1
    + pos_core::ConsentGrantAppendPortV1
    + qualified_store::QualifiedStorePortV1
    + CounterfactualHostPortsV1
{
    fn initialize_timeline_with_key_registry_for_host_transition_result_with_meta(
        &mut self,
        permit: &ErasureTopologyTransitionPermitV1,
        meta: &TimelineMeta,
        expected_registry: &KeyRegistryStateV1,
    ) -> Result<TopologyTransitionResultV1, CoreError>;
}

impl<T> ErasureHostStore for T
where
    T: crate::ScheduledAdmissionStoreV1
        + ResidentKeyStoreAccessV1
        + person_data::PersonDataStoreV1
        + pos_core::GatewayModeBindingPortV1
        + pos_core::GatewayRevisionPortV1
        + pos_core::ExportSealPortV1
        + pos_core::ResidentPersonErasurePortV1
        + ErasureInventoryPersistencePortV1
        + ErasureForkPersistencePortV1
        + ErasurePersistencePortV1
        + ForkAdmissionAuthorityBootstrapPortV1
        + ForkAdmissionAuthorityPortV1
        + ForkAdmissionDeliveryJournalPortV1
        + ForkEventPermitIssuerPortV1
        + ForkEventProvenanceAuthorityPortV1
        + ForkReplayAuthorityReadPortV1
        + pos_core::LocalReplicaResidualPortV1
        + pos_core::ErasureAdmissionsPortV1
        + fence_ready::ErasureFenceReadyPortV1
        + consent_snapshot::ConsentSnapshotPortV1
        + consent_revocation::ConsentRevocationJournalPortV1
        + pos_core::ConsentGrantAppendPortV1
        + qualified_store::QualifiedStorePortV1
        + CounterfactualHostPortsV1,
{
    fn initialize_timeline_with_key_registry_for_host_transition_result_with_meta(
        &mut self,
        permit: &ErasureTopologyTransitionPermitV1,
        meta: &TimelineMeta,
        expected_registry: &KeyRegistryStateV1,
    ) -> Result<TopologyTransitionResultV1, CoreError> {
        let (timeline, created) = pos_core::store::EventStore::
            initialize_timeline_with_key_registry_for_host_transition_with_meta(
                self,
                permit,
                meta,
                expected_registry,
            )?;
        #[cfg(test)]
        return Ok(TopologyTransitionResultV1 { timeline, created });
        #[cfg(not(test))]
        {
            let _ = created;
            Ok(TopologyTransitionResultV1 { timeline })
        }
    }
}

/// A standard host store that also carries the Plugin trust policy registry (ADR-061 revision 8
/// decision 5).
///
/// The registry port and its store implementations are Linux only while this module is not, so
/// the registry cannot be a supertrait of [`ErasureHostStore`]: the standard variant of
/// [`OwnedErasureStoreV1`] boxes this trait on Linux and the plain host store elsewhere.
#[cfg(target_os = "linux")]
trait ErasureHostRegistryStore: ErasureHostStore + PluginTrustPolicyRegistryV1 {}

#[cfg(target_os = "linux")]
impl<T> ErasureHostRegistryStore for T where T: ErasureHostStore + PluginTrustPolicyRegistryV1 {}

/// The object type of the standard owned store.
#[cfg(target_os = "linux")]
type HostStoreObjectV1 = dyn ErasureHostRegistryStore;
/// The object type of the standard owned store.
#[cfg(not(target_os = "linux"))]
type HostStoreObjectV1 = dyn ErasureHostStore;

/// Replaceable host authority used by the erasure coordinator.
///
/// Implementations are Plugins at the runtime composition boundary: they
/// authenticate Principal, capability, policy, trust, topology, quota, and
/// external-destruction evidence. They never receive or own the durable
/// [`pos_core::store::EventStore`] or any signing key; every method receives
/// only a read-only snapshot view (ADR-136 companion §2.4). The execution host
/// joins this authority with its one private adapter when it invokes the core
/// state machine.
pub trait ErasureCoordinatorAuthorityV1: Send + Sync {
    /// Validate the #187-owned authorization evidence of one atomic freeze.
    ///
    /// # Errors
    /// Returns a closed authorization, policy, trust, or evidence error.
    fn validate_freeze_authorization_with_view(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        admission: &ErasureFreezeAdmissionEvidenceV1,
        authorization: &ErasureFreezeAuthorizationEvidenceV1,
    ) -> Result<(), ErasureErrorV1>;

    /// Validate one recovered future-Fork scope extension.
    ///
    /// # Errors
    /// Returns a closed lineage, authorization, or provenance error.
    fn validate_scope_extension_with_view(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        extension: &ErasureScopeExtensionV1,
    ) -> Result<(), ErasureErrorV1>;

    /// Validate one recovered administrative resolution.
    ///
    /// # Errors
    /// Returns a closed authorization, policy, trust, or provenance error.
    fn validate_administrative_resolution_with_view(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        resolution: &ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1>;

    /// Validate one recovered attempt admission (ERRA1) of `request`.
    ///
    /// Recovery calls it once for each recovered attempt. It re-verifies
    /// what the admission bound, not the admission-time fences.
    ///
    /// # Errors
    /// Returns a closed authorization, policy, trust, or provenance error.
    fn validate_attempt_with_view(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        request: &ErasureRequestV1,
        admission: &ErasureRetryAdmissionV1,
    ) -> Result<(), ErasureErrorV1>;

    /// Validate one recovered owner acknowledgement and its evidence.
    ///
    /// Recovery calls it once for each recovered acknowledgement.
    ///
    /// # Errors
    /// Returns a closed owner, evidence, trust, or provenance error.
    fn validate_acknowledgement_with_view(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1>;

    /// Validate one recovered receipt of the attempt `attempt` admitted.
    ///
    /// Recovery calls it once for each completed attempt.
    ///
    /// # Errors
    /// Returns a closed policy, trust, signature, or provenance error.
    fn validate_receipt_with_view(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        attempt: &ErasureRetryAdmissionV1,
        receipt: &ErasureReceiptV1,
    ) -> Result<(), ErasureErrorV1>;

    /// Resolve one manifest revision against the authoritative Timeline/Fork topology.
    ///
    /// # Errors
    /// Returns a closed topology, policy, trust, or provenance error.
    fn verified_topology_observation(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        request: ErasureReferenceV1,
        manifest_digest: ErasureReferenceV1,
    ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1>;

    /// Resolve one topology observation after a durable root/Fork candidate
    /// has been allocated. The full metadata lets the authority attest the
    /// exact prospective Fork relation, not only its new topology member ID.
    ///
    /// # Errors
    /// Returns a closed topology, policy, trust, or provenance error.
    fn verified_topology_observation_for_candidate(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: ErasureReferenceV1,
        _manifest_digest: ErasureReferenceV1,
        _candidate: &TimelineMeta,
    ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    /// Authenticate a newly submitted erasure request.
    ///
    /// # Errors
    /// Returns a closed Principal, capability, policy, or trust error.
    fn authenticate(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        request: &ErasureRequestV1,
    ) -> Result<(), ErasureErrorV1>;

    /// Authenticate an authorization or rejection decision.
    ///
    /// # Errors
    /// Returns a closed authorization, policy, trust, or provenance error.
    fn admit_authorization(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        request: ErasureReferenceV1,
        provenance: ErasureReferenceV1,
        decision: ErasureAuthorizationDecisionV1,
    ) -> Result<(), ErasureErrorV1>;

    /// Authenticate a corrected request against its rejected predecessor.
    ///
    /// # Errors
    /// Returns a closed authorization, policy, trust, or provenance error.
    fn admit_corrected_submission(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        request: &ErasureRequestV1,
        correction: &ErasureCorrectionProvenanceV1,
    ) -> Result<(), ErasureErrorV1>;

    /// Resolve and authenticate one atomic access-freeze admission.
    ///
    /// # Errors
    /// Returns a closed scope, authorization, policy, trust, or evidence error.
    fn admit_atomic_freeze(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        request: ErasureReferenceV1,
        requested: &ErasureStateTransitionV1,
    ) -> Result<ErasureAtomicFreezeResultV1, ErasureErrorV1>;

    /// Authenticate one future-Fork scope extension.
    ///
    /// # Errors
    /// Returns a closed lineage, authorization, or provenance error.
    fn admit_scope_extension(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        extension: &ErasureScopeExtensionV1,
    ) -> Result<(), ErasureErrorV1>;

    /// Authenticate a complete future-Fork admission.
    ///
    /// # Errors
    /// Returns a closed lineage, scope, authorization, or generation error.
    fn admit_fork_scope_extension(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        extension: &ErasureScopeExtensionV1,
        input: &ErasureForkAdmissionInputV1,
    ) -> Result<(), ErasureErrorV1>;

    /// Resolve the canonical scope reference assigned to a preallocated child.
    ///
    /// # Errors
    /// Returns a closed lineage, scope, policy, trust, or provenance error.
    fn resolve_fork_child_scope(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        parent: TimelineId,
        child: &TimelineMeta,
    ) -> Result<ErasureReferenceV1, ErasureErrorV1>;

    /// Construct one authority-owned ERSE1 candidate for a verified request.
    ///
    /// # Errors
    /// Returns a closed lineage, scope, authorization, or provenance error.
    fn resolve_fork_scope_extension(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        requirement: ErasureForkScopeRequirementV1,
        input: &ErasureForkAdmissionInputV1,
    ) -> Result<ErasureScopeExtensionV1, ErasureErrorV1>;

    /// Authenticate an administrative recovery resolution.
    ///
    /// # Errors
    /// Returns a closed authorization, policy, trust, or provenance error.
    fn admit_administrative_resolution(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        resolution: &ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1>;

    /// Deliver idempotent destruction commands through the selected Plugin.
    ///
    /// # Errors
    /// Returns a closed delivery or external-system error.
    fn dispatch_destruction(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        request: ErasureReferenceV1,
        commands: &[ErasureDestructionCommandV1],
    ) -> Result<(), ErasureErrorV1>;

    /// Authenticate and reserve quota for one destruction attempt.
    ///
    /// # Errors
    /// Returns a closed authorization, quota, policy, or trust error.
    fn admit_attempt(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        admission: &ErasureRetryAdmissionV1,
    ) -> Result<ErasureAttemptQuotaReservationV1, ErasureErrorV1>;

    /// Authenticate an owner acknowledgement and its evidence.
    ///
    /// # Errors
    /// Returns a closed owner, evidence, authorization, or provenance error.
    fn admit_acknowledgement(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1>;

    /// Authenticate receipt policy, trust, and signature commitments.
    ///
    /// # Errors
    /// Returns a closed policy, trust, signature, or provenance error.
    fn admit_receipt(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        input: &ErasureReceiptInputV1,
    ) -> Result<(), ErasureErrorV1>;
}

/// A deliberately closed authority used when a deployment has not supplied
/// its host-trusted authority Plugin yet.
///
/// This is not an authorization implementation and it must not be used to
/// recover a non-empty store.  It exists so every production composition root
/// can still pass an explicit authority composition while preserving the
/// fail-closed behavior required by ADR-060: empty stores can be proven empty,
/// but any request, lifecycle admission, or topology observation is rejected
/// with a closed provenance error.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClosedErasureCoordinatorAuthorityV1;

impl ErasureCoordinatorAuthorityV1 for ClosedErasureCoordinatorAuthorityV1 {
    fn validate_freeze_authorization_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _admission: &ErasureFreezeAdmissionEvidenceV1,
        _authorization: &ErasureFreezeAuthorizationEvidenceV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn validate_scope_extension_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _extension: &ErasureScopeExtensionV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn validate_administrative_resolution_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _resolution: &ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn validate_attempt_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: &ErasureRequestV1,
        _admission: &ErasureRetryAdmissionV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn validate_acknowledgement_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn validate_receipt_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _attempt: &ErasureRetryAdmissionV1,
        _receipt: &ErasureReceiptV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn verified_topology_observation(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: ErasureReferenceV1,
        _manifest_digest: ErasureReferenceV1,
    ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn authenticate(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: &ErasureRequestV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn admit_authorization(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: ErasureReferenceV1,
        _provenance: ErasureReferenceV1,
        _decision: ErasureAuthorizationDecisionV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn admit_corrected_submission(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: &ErasureRequestV1,
        _correction: &ErasureCorrectionProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn admit_atomic_freeze(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: ErasureReferenceV1,
        _requested: &ErasureStateTransitionV1,
    ) -> Result<ErasureAtomicFreezeResultV1, ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn admit_scope_extension(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _extension: &ErasureScopeExtensionV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn admit_fork_scope_extension(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _extension: &ErasureScopeExtensionV1,
        _input: &ErasureForkAdmissionInputV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn resolve_fork_child_scope(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _parent: TimelineId,
        _child: &TimelineMeta,
    ) -> Result<ErasureReferenceV1, ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn resolve_fork_scope_extension(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _requirement: ErasureForkScopeRequirementV1,
        _input: &ErasureForkAdmissionInputV1,
    ) -> Result<ErasureScopeExtensionV1, ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn admit_administrative_resolution(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _resolution: &ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn dispatch_destruction(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: ErasureReferenceV1,
        _commands: &[ErasureDestructionCommandV1],
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn admit_attempt(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _admission: &ErasureRetryAdmissionV1,
    ) -> Result<ErasureAttemptQuotaReservationV1, ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn admit_acknowledgement(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }

    fn admit_receipt(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _input: &ErasureReceiptInputV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
    }
}

/// The authority and coordinator identity selected by one production
/// composition root.
///
/// Recovery is deliberately configured as one value so a Gateway, CLI,
/// experiment, or ledger cannot accidentally pair an authority Plugin with a
/// different coordinator identity.  A root without a configured provider uses
/// [`Self::closed`] explicitly; that closed composition is allowed to succeed
/// only for a positively verified empty inventory.
#[derive(Clone)]
pub struct ErasureCoordinatorCompositionV1 {
    authority: Arc<dyn ErasureCoordinatorAuthorityV1>,
    coordinator: ErasureReferenceV1,
    world_replay_verifier: Option<Arc<dyn WorldReplayVerifierV1>>,
    local_submission: Option<LocalErasureSubmissionBindingV1>,
    segment_rollover: SegmentRolloverV1,
}

/// What the host needs to build a Local erasure submission (ADR-136 §6).
///
/// It holds the Local Principal root grant and its authority Timeline, the
/// verified bundle's registry digest, the compiled policy and its
/// request-head reserve, and the Local authority's preparation seam. Only a
/// verified Local composition carries it.
#[derive(Clone)]
pub struct LocalErasureSubmissionBindingV1 {
    pub(crate) principal_grant: Hash,
    pub(crate) authority_timeline: TimelineId,
    pub(crate) authority_registry_digest: ErasureReferenceV1,
    pub(crate) policy: ErasureReferenceV1,
    pub(crate) store_request_reserve: u64,
    pub(crate) preparation: Arc<dyn LocalErasurePreparationV1>,
    /// `CA(ELB1)` of the verified bundle, the trust a submission binds.
    pub(crate) trust: ErasureReferenceV1,
    /// The verified bundle's owner rows, which name the acknowledgement
    /// class of each obligation.
    #[cfg(target_os = "linux")]
    pub(crate) owners: Vec<pos_core::LocalErasureOwnerRowV1>,
}

/// What the Local authority prepares for one freeze: the `CA(ERFA1-AUTH)`
/// body digest a purpose-0 ELS1 must sign and the objects to retain before
/// the freeze commits, or `None` when the freeze commits
/// `Rejected(ScopeInvalid)` without a signature.
pub(crate) type PreparedFreezeV1 = Option<(ErasureReferenceV1, Vec<Vec<u8>>)>;

/// The pure Local erasure evaluations the host asks of the Local authority
/// besides the authority trait (ADR-136 §5 and §6). They read only the
/// host-built view.
pub(crate) trait LocalErasurePreparationV1: Send + Sync {
    /// Authenticate a prospective request of the Principal `principal_ref`
    /// as `actor` against the root grant at the current chain head. The
    /// host answers no replay, runs no per-subject check and retains
    /// nothing before this passes.
    ///
    /// # Errors
    /// `Unauthorized` for a Principal, actor or root grant the authority
    /// would not admit.
    fn authenticate_submission(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        principal_ref: ErasureReferenceV1,
        actor: EntityId,
    ) -> Result<(), ErasureErrorV1>;

    /// Whether new admissions are open. Closed admissions refuse a fresh
    /// request but not the exact replay of an installed one.
    ///
    /// # Errors
    /// `TrustSnapshotInvalid` once the installed TPS1 or the bundle has
    /// expired.
    fn submissions_open(&self) -> Result<(), ErasureErrorV1>;

    /// Whether the closure of an authenticated prospective request of
    /// `actor` for `scope` fits the 4,096-target bound on this snapshot.
    ///
    /// # Errors
    /// The closed read error of the closure.
    fn submission_fits(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        actor: EntityId,
        scope: ErasureScopeV1,
    ) -> Result<bool, ErasureErrorV1>;

    /// The ERFA1-AUTH body digest the freeze of `request` admits on this
    /// view, which a purpose-0 ELS1 must sign, and the objects to retain
    /// before the freeze commits; `None` when the freeze commits
    /// `Rejected(ScopeInvalid)` without a signature.
    fn prepare_freeze(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        request: ErasureReferenceV1,
    ) -> Result<PreparedFreezeV1, ErasureErrorV1>;

    /// The attempt of the frozen request `erq1` that is due now, with the
    /// ELB1 bytes it pins, which must be retained before its admission;
    /// `None` when no attempt is due. `progress` has no active attempt.
    ///
    /// # Errors
    /// The closed error of an attempt that cannot be built.
    #[cfg(target_os = "linux")]
    fn prepare_attempt(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        erq1: &ErasureRequestV1,
        progress: &ErasureRecordedProgressV1,
    ) -> Result<Option<(ErasureRetryAdmissionV1, Vec<u8>)>, ErasureErrorV1>;

    /// The receipt input that closes the active attempt of `progress`, the
    /// progress of `erq1`, and the ELD1 disclosures it names, which must be
    /// retained before it is finalized.
    ///
    /// # Errors
    /// The closed error of a receipt that cannot be built.
    #[cfg(target_os = "linux")]
    fn prepare_receipt(
        &self,
        erq1: &ErasureRequestV1,
        progress: &ErasureRecordedProgressV1,
    ) -> Result<(ErasureReceiptInputV1, Vec<Vec<u8>>), ErasureErrorV1>;

    /// Whether `state` holds its subject's one active erasure on this view:
    /// it is pre-terminal or has an active attempt, unless that attempt is
    /// pinned to a bundle the installed TPS1 revokes.
    fn holds_subject(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        state: &ErasureVerifiedStateV1,
    ) -> bool;

    /// The `ERSUB1` subject of `actor` under the Local Principal this view
    /// installs.
    ///
    /// # Errors
    /// `Unauthorized` when the view holds no Local Principal root grant the
    /// authority would admit.
    fn actor_subject(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        actor: EntityId,
    ) -> Result<ErasureReferenceV1, ErasureErrorV1>;
}

/// What the Local freeze of one request needs (ADR-136 §5; owner decision
/// Q11 on #1431).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalFreezePreparationV1 {
    /// A purpose-0 ELS1 must sign this `CA(ERFA1-AUTH)` body digest before
    /// the freeze names it as its provenance.
    Sign(ErasureReferenceV1),
    /// The closure is over its bound or holds a cell without an ELP1 row:
    /// the freeze commits `Rejected(ScopeInvalid)` under the request's own
    /// `CA(ERAZ1)`, without a signature.
    CommitsRejection,
}

/// What the attempts of a frozen request need next.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum LocalAttemptPreparationV1 {
    /// An attempt is active: its outbox runs, then its receipt issues.
    Active,
    /// This attempt is due, and the ELB1 it pins is retained. Boxed only
    /// to keep the variants a similar size.
    Dispatch(Box<ErasureRetryAdmissionV1>),
    /// No attempt is due.
    Idle,
}

/// What one store command of a dispatched owner command came to.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LocalOwnerRunV1<R = pos_core::ErasureOwnerResultV1> {
    /// The command's durable owner result.
    Ran(R),
    /// Held back with nothing committed for it: a refused key step, or a
    /// command that waits for one.
    Held,
    /// A paged check read one page and has pages left.
    Unfinished,
}

/// An owner step either made its result durable or is held back.
#[cfg(target_os = "linux")]
impl<R> From<Option<R>> for LocalOwnerRunV1<R> {
    fn from(result: Option<R>) -> Self {
        result.map_or(Self::Held, Self::Ran)
    }
}

/// The receipt that closes one active attempt, ready to sign.
#[cfg(target_os = "linux")]
pub(crate) struct LocalReceiptPreparationV1 {
    /// The receipt input; its `signature` is still core-filled.
    pub(crate) input: ErasureReceiptInputV1,
    /// `CA(ERCB1)` of the receipt finalize commits for `input`, the digest
    /// a purpose-2 ELS1 signs.
    pub(crate) body: ErasureReferenceV1,
}

/// One Local erasure submission from the Gateway (ADR-136 §6).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalErasureSubmissionV1 {
    /// The authenticated Local Principal.
    pub principal: PrincipalRefV1,
    /// The acting entity.
    pub actor: EntityId,
    /// The requested scope class.
    pub scope: ErasureScopeV1,
    /// The digest of the request's Idempotency-Key.
    pub idempotency_key_digest: ErasureReferenceV1,
    /// The digest of the Gateway execution-mode profile of the binding
    /// the request is submitted under.
    pub mode_profile: ErasureReferenceV1,
    /// The store binding epoch of that binding, at least 1.
    pub binding_epoch: u64,
}

/// One admitted Local erasure request: a fresh submission or the exact
/// replay of an installed one (ADR-136 §7).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalErasureAdmittedV1 {
    /// The request's `erasure_id`.
    pub erasure_id: ulid::Ulid,
    /// The request's current ERS1 state.
    pub state: ErasureStateV1,
    /// `CA(ELP1)`, the policy its ERQ1 pins.
    pub policy: ErasureReferenceV1,
    /// The ELADM1 retained at its submission; a replay answers the same.
    pub admission: LocalErasureAdmissionV1,
}

/// The typed refusals of [`ErasureCommandSenderV1::submit_local_erasure`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalErasureSubmitErrorV1 {
    /// Another request of the subject has not reached its first receipt or
    /// has an active attempt; retryable.
    Concurrent,
    /// The subject has used its lifetime request quota.
    QuotaExhausted,
    /// The closure on the submission snapshot exceeds 4,096 targets
    /// (ADR-136 Q10); no request was written.
    ScopeTooLarge,
    /// New admissions are closed because the installed TPS1 or the bundle
    /// has expired (owner decision D3 of 2026-11-18 on #1413); only the
    /// exact replay of an installed request is still answered.
    AdmissionsClosed,
    /// The operator closed new admissions with the durable store record
    /// that `piglor-gateway erasure-admissions close` writes (ADR-136
    /// follow-up F3, #1408). Only the exact replay of an installed request
    /// is still answered; every admitted request still freezes and
    /// completes.
    OperatorClosed,
    /// The host has no Local erasure composition (D9).
    Unserved,
    /// The host refused or failed the submission.
    Host(ErasureHostErrorV1),
}

impl From<ErasureHostErrorV1> for LocalErasureSubmitErrorV1 {
    fn from(error: ErasureHostErrorV1) -> Self {
        Self::Host(error)
    }
}

impl From<LocalSubjectRefusalV1> for LocalErasureSubmitErrorV1 {
    fn from(refusal: LocalSubjectRefusalV1) -> Self {
        match refusal {
            LocalSubjectRefusalV1::Concurrent => Self::Concurrent,
            LocalSubjectRefusalV1::QuotaExhausted => Self::QuotaExhausted,
        }
    }
}

/// The records the host builds for one Local submission.
struct LocalSubmissionRecordsV1 {
    /// The `erasure_id` the request derives from.
    erasure_id: ulid::Ulid,
    request: ErasureRequestV1,
    /// ERAZ1, ELSEL1 and ELIDEM1, retained before the submission.
    objects: [Vec<u8>; 3],
    /// The submitting Principal's `principal_ref`.
    principal_ref: ErasureReferenceV1,
    /// The Local Principal's actor count `A`.
    actors: usize,
}

impl LocalSubmissionRecordsV1 {
    /// Build ERAZ1, ELSEL1, ELIDEM1 and ERQ1 for `submission` from the root
    /// grant chain `authority` (ADR-136 §4).
    fn prepare(
        submission: &LocalErasureSubmissionV1,
        binding: &LocalErasureSubmissionBindingV1,
        authority: &PersistedAuthorityV1,
    ) -> Result<Self, ErasureErrorV1> {
        let actor = submission.actor;
        local_principal_reference(&submission.principal).and_then(|principal_ref| {
            local_erasure_id_v1(principal_ref, actor, submission.idempotency_key_digest)
                .and_then(|erasure_id| {
                    local_erasure_request_v1(erasure_id).map(|request| (erasure_id, request))
                })
                .and_then(|(erasure_id, request)| {
                    local_erasure_subject_v1(principal_ref, actor).and_then(|subject| {
                        local_erasure_body_digest_v1(submission.scope).map(|body_digest| {
                            (
                                erasure_id,
                                LocalErasureAuthorizationV1 {
                                    principal_ref,
                                    actor_entity: actor,
                                    operation: LOCAL_ERASURE_REQUEST_OPERATION.to_owned(),
                                    authority_registry_digest: binding.authority_registry_digest,
                                    authority_chain: binding.authority_timeline,
                                    chain_head_position: authority.head_position().as_u64(),
                                    revocation_epoch: authority.revocation_epoch(),
                                    erq1_request: request,
                                },
                                LocalErasureSelectorV1 { subject },
                                LocalErasureIdempotencyV1 {
                                    idempotency_key_digest: submission.idempotency_key_digest,
                                    body_digest,
                                },
                            )
                        })
                    })
                })
                .and_then(|(erasure_id, authorization, selector, idempotency)| {
                    Self::encode(
                        submission,
                        binding,
                        principal_ref,
                        &authorization,
                        &selector,
                        &idempotency,
                    )
                    .map(|encoded| (erasure_id, encoded))
                })
                .map(|(erasure_id, (request, objects))| Self {
                    erasure_id,
                    request,
                    objects,
                    principal_ref,
                    actors: authority
                        .chain()
                        .grants()
                        .last()
                        .map_or(0, |grant| grant.scope().actor_entity_ids().len()),
                })
        })
    }

    /// Encode ERAZ1, ELSEL1 and ELIDEM1, and build the ERQ1 that names them.
    fn encode(
        submission: &LocalErasureSubmissionV1,
        binding: &LocalErasureSubmissionBindingV1,
        principal_ref: ErasureReferenceV1,
        authorization: &LocalErasureAuthorizationV1,
        selector: &LocalErasureSelectorV1,
        idempotency: &LocalErasureIdempotencyV1,
    ) -> Result<(ErasureRequestV1, [Vec<u8>; 3]), ErasureErrorV1> {
        authorization
            .to_canonical_cbor()
            .and_then(|eraz1| selector.to_canonical_cbor().map(|elsel1| [eraz1, elsel1]))
            .and_then(|[eraz1, elsel1]| {
                idempotency
                    .to_canonical_cbor()
                    .map(|elidem1| [eraz1, elsel1, elidem1])
            })
            .and_then(|objects| {
                selector
                    .reference()
                    .and_then(|selector| {
                        local_erasure_requester_v1(principal_ref)
                            .map(|requester| (selector, requester))
                    })
                    .and_then(|(selector, requester)| {
                        authorization
                            .reference()
                            .map(|authorization| (selector, requester, authorization))
                    })
                    .and_then(|(selector_reference, requester, authorization_reference)| {
                        idempotency.reference().and_then(|provenance| {
                            ErasureRequestV1::new(ErasureRequestInputV1 {
                                request: authorization.erq1_request,
                                subject: selector.subject,
                                scope: submission.scope,
                                selectors: vec![selector_reference],
                                requester,
                                authorization: authorization_reference,
                                policy: binding.policy,
                                request_position: 0,
                                horizon_position: LOCAL_ERASURE_ATTEMPT_WINDOW_V1,
                                provenance,
                            })
                        })
                    })
                    .map(|request| (request, objects))
            })
    }
}

/// The Gateway operation an ERAZ1 authorizes (ADR-136 §3).
pub(crate) const LOCAL_ERASURE_REQUEST_OPERATION: &str = "erasure.request";

/// The retained-object tag of ELADM1, the submission binding of one
/// request (owner decision D5 on #1413).
const LOCAL_ERASURE_ADMISSION_TAG: &str = "ELADM1";

/// `principal_ref`: the ADR-099 digest of the Local Principal (owner
/// decision Q1 of 2026-11-16 on #1403).
pub(crate) fn local_principal_reference(
    principal: &PrincipalRefV1,
) -> Result<ErasureReferenceV1, ErasureErrorV1> {
    pos_core::fork_authentication::principal_digest_v1(principal)
        .map(|digest| ErasureReferenceV1::from_digest(*digest.as_bytes()))
        .map_err(|_| ErasureErrorV1::Unauthorized)
}

/// Why one subject may not submit another request (ADR-136 §6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LocalSubjectRefusalV1 {
    /// Another request of the subject is pre-terminal.
    Concurrent,
    /// The subject's requests already reach its quota.
    QuotaExhausted,
}

/// The ADR-136 §6 admission checks of one more request of `subject`.
///
/// Over the installed requests, no request of the subject may `hold` it
/// (be pre-terminal or have an active attempt), and the subject must have
/// fewer requests than its lifetime quota
/// `floor((maximum_requests - reserve) / A)`. The scan stops at the first
/// request that holds the subject; `holds` decides, so a state it cannot
/// read still holds it.
pub(crate) fn local_subject_admission<'state>(
    states: impl Iterator<Item = &'state ErasureVerifiedStateV1>,
    subject: ErasureReferenceV1,
    (maximum_requests, reserve, actors): (usize, u64, usize),
    holds: impl Fn(&ErasureVerifiedStateV1) -> bool,
) -> Result<(), LocalSubjectRefusalV1> {
    let mut count = 0_u64;
    for state in states.filter(|state| state.request().subject() == subject) {
        if holds(state) {
            return Err(LocalSubjectRefusalV1::Concurrent);
        }
        count += 1;
    }
    let quota = u64::try_from(maximum_requests)
        .ok()
        .and_then(|maximum| maximum.checked_sub(reserve))
        .zip(u64::try_from(actors).ok())
        .and_then(|(available, actors)| available.checked_div(actors))
        .unwrap_or(0);
    if count >= quota {
        Err(LocalSubjectRefusalV1::QuotaExhausted)
    } else {
        Ok(())
    }
}

impl ErasureCoordinatorCompositionV1 {
    /// Bind one host-trusted authority Plugin to its coordinator identity.
    ///
    /// # Errors
    /// Returns [`ErasureErrorV1::ProvenanceMissing`] when the coordinator
    /// identity is zero.
    pub fn new(
        authority: Arc<dyn ErasureCoordinatorAuthorityV1>,
        coordinator: ErasureReferenceV1,
    ) -> Result<Self, ErasureErrorV1> {
        if coordinator.digest() == [0; 32] {
            return Err(ErasureErrorV1::ProvenanceMissing);
        }
        Ok(Self {
            authority,
            coordinator,
            world_replay_verifier: None,
            local_submission: None,
            segment_rollover: SegmentRolloverV1::Active,
        })
    }

    /// Open the store with `rollover` for its factual dependency segments;
    /// rollover is active unless a host chooses otherwise.
    #[must_use]
    pub const fn with_segment_rollover(mut self, rollover: SegmentRolloverV1) -> Self {
        self.segment_rollover = rollover;
        self
    }

    /// The chosen segment rollover, for a test of a host's choice.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn segment_rollover(&self) -> SegmentRolloverV1 {
        self.segment_rollover
    }

    /// The composed authority, for public tests that evaluate it directly
    /// over a host-built view.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn authority(&self) -> &dyn ErasureCoordinatorAuthorityV1 {
        self.authority.as_ref()
    }

    /// Bind the Local erasure submission inputs of a verified Local
    /// composition.
    #[cfg(target_os = "linux")]
    pub(crate) fn with_local_submission(
        mut self,
        binding: LocalErasureSubmissionBindingV1,
    ) -> Self {
        self.local_submission = Some(binding);
        self
    }

    /// Install the native World Replay verifier for this composition root.
    ///
    /// The verifier is the only component allowed to mint the opaque
    /// [`VerifiedWorldReplayV1`] capability.  A composition without one
    /// remains intentionally closed for World Replay, even when its erasure
    /// inventory is otherwise ready.
    #[must_use]
    pub fn with_world_replay_verifier(mut self, verifier: Arc<dyn WorldReplayVerifierV1>) -> Self {
        self.world_replay_verifier = Some(verifier);
        self
    }

    /// Construct an explicitly closed composition for a deployment that has
    /// not configured its authority Plugin yet.
    ///
    /// The composition is suitable only for proving an empty store.  Any
    /// non-empty recovery or lifecycle operation fails closed until the host
    /// replaces this authority with a real, independently trusted provider.
    #[must_use]
    pub fn closed() -> Self {
        Self {
            authority: Arc::new(ClosedErasureCoordinatorAuthorityV1),
            coordinator: ErasureReferenceV1::from_digest([0xee; 32]),
            world_replay_verifier: None,
            local_submission: None,
            segment_rollover: SegmentRolloverV1::Active,
        }
    }

    const fn coordinator(&self) -> ErasureReferenceV1 {
        self.coordinator
    }

    fn world_replay_verifier(&self) -> Option<Arc<dyn WorldReplayVerifierV1>> {
        self.world_replay_verifier.clone()
    }
}

struct HostedCoordinatorPortV1<'host> {
    store: RefCell<&'host mut dyn ErasureHostStore>,
    authority: &'host dyn ErasureCoordinatorAuthorityV1,
    topology_candidate: Option<TimelineMeta>,
    limits: ErasureRecoveryLimitsV1,
    /// The authority view of the current store snapshot; cleared by every
    /// durable write through this port.
    view: RefCell<Option<Rc<ErasureAuthoritySnapshotViewV1>>>,
    /// The host's installed verified inventory, for a lifecycle command; none
    /// while the host recovers.
    inventory: Option<Arc<ErasureVerifiedInventoryV1>>,
}

impl ErasureAuthorityStoreReadsV1 for RefCell<&mut dyn ErasureHostStore> {
    fn retained_object(&self, reference: ErasureReferenceV1) -> Option<Vec<u8>> {
        self.try_borrow()
            .ok()
            .and_then(|store| store.read_object(reference).ok())
    }

    fn local_principal_authority(&self, grant: Hash) -> Option<PersistedAuthorityV1> {
        self.try_borrow()
            .ok()
            .and_then(|store| store.load_authority(grant).ok())
    }

    fn recorded_scope(
        &self,
        request: ErasureReferenceV1,
    ) -> Result<Option<ErasureRecordedScopeV1>, ErasureErrorV1> {
        self.try_borrow()
            .ok()
            .ok_or(ErasureErrorV1::ProvenanceMissing)
            .and_then(|store| {
                pos_core::ErasureRecordedScopeReadV1::recorded_scope(&**store, request)
            })
    }

    fn active_attempt(
        &self,
        request: ErasureReferenceV1,
    ) -> Result<Option<ErasureRetryAdmissionV1>, ErasureErrorV1> {
        self.try_borrow()
            .ok()
            .ok_or(ErasureErrorV1::ProvenanceMissing)
            .and_then(|store| {
                pos_core::ErasureRecordedAttemptReadV1::recorded_active_attempt(&**store, request)
            })
    }

    fn frozen_trust(
        &self,
        request: ErasureReferenceV1,
    ) -> Result<Option<ErasureReferenceV1>, ErasureErrorV1> {
        self.try_borrow()
            .ok()
            .ok_or(ErasureErrorV1::ProvenanceMissing)
            .and_then(|store| {
                pos_core::ErasureRecordedAttemptReadV1::recorded_obligation_trust(&**store, request)
            })
    }

    fn artifact_registrations(
        &self,
        timeline: TimelineId,
    ) -> Result<Vec<pos_core::ArtifactRegistrationCatalogRowV1>, ErasureViewListErrorV1> {
        self.try_borrow()
            .ok()
            .ok_or(ErasureViewListErrorV1::Read(
                ErasureErrorV1::ProvenanceMissing,
            ))
            .and_then(|store| {
                pos_core::EventStore::artifact_registrations_for_timeline(
                    &**store,
                    timeline,
                    VIEW_LIST_MAX,
                )
                .map_err(registration_read_error)
            })
    }

    fn recipient_export_publications(
        &self,
        timelines: &[TimelineId],
    ) -> Result<Vec<pos_core::RecipientExportPublicationRowV1>, ErasureViewListErrorV1> {
        self.try_borrow_mut()
            .ok()
            .ok_or(ErasureViewListErrorV1::Read(
                ErasureErrorV1::ProvenanceMissing,
            ))
            .and_then(|mut store| {
                store
                    .recipient_export_publications(timelines, VIEW_LIST_MAX)
                    .map_err(export_read_error)
            })
    }

    fn key_registry(&self) -> Result<Option<pos_core::KeyRegistryStateV1>, ErasureErrorV1> {
        self.try_borrow()
            .ok()
            .and_then(|store| store.load_key_registry().ok())
            .ok_or(ErasureErrorV1::ProvenanceMissing)
    }

    fn gateway_revision_keys(
        &self,
        actor: pos_core::EntityId,
    ) -> Result<Vec<pos_core::GatewayRevisionKeyV1>, ErasureViewListErrorV1> {
        self.try_borrow()
            .ok()
            .and_then(|store| {
                pos_core::GatewayRevisionPortV1::gateway_revisions_of_subject(
                    &**store,
                    actor,
                    pos_core::GATEWAY_REVISION_ERASURE_MAX_V1,
                )
                .ok()
            })
            .ok_or(ErasureViewListErrorV1::Read(
                ErasureErrorV1::ProvenanceMissing,
            ))
    }

    fn export_seal_ids(
        &self,
        actor: pos_core::EntityId,
    ) -> Result<Vec<[u8; 16]>, ErasureViewListErrorV1> {
        self.try_borrow()
            .ok()
            .and_then(|store| {
                pos_core::ExportSealPortV1::export_seals_of_subject(
                    &**store,
                    actor,
                    pos_core::EXPORT_SEALS_PER_SUBJECT_MAX_V1,
                )
                .ok()
            })
            .ok_or(ErasureViewListErrorV1::Read(
                ErasureErrorV1::ProvenanceMissing,
            ))
    }
}

impl<'host> HostedCoordinatorPortV1<'host> {
    fn new(
        store: &'host mut dyn ErasureHostStore,
        authority: &'host dyn ErasureCoordinatorAuthorityV1,
        limits: ErasureRecoveryLimitsV1,
    ) -> Self {
        Self {
            store: RefCell::new(store),
            authority,
            topology_candidate: None,
            limits,
            view: RefCell::new(None),
            inventory: None,
        }
    }

    /// Give the authority view the host's installed verified inventory.
    fn with_verified_inventory(mut self, inventory: Arc<ErasureVerifiedInventoryV1>) -> Self {
        self.inventory = Some(inventory);
        self
    }

    /// Observe one request's topology through the authority, for the pending
    /// topology candidate when there is one.
    fn request_topology_observation(
        &self,
        request: ErasureReferenceV1,
        manifest: ErasureReferenceV1,
    ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
        self.authority_view().and_then(|view| {
            self.topology_candidate.as_ref().map_or_else(
                || {
                    self.authority
                        .verified_topology_observation(&view, request, manifest)
                },
                |candidate| {
                    self.authority.verified_topology_observation_for_candidate(
                        &view, request, manifest, candidate,
                    )
                },
            )
        })
    }

    /// The read-only authority view of the current store snapshot, whose
    /// object and authority reads run inside this host command.
    fn authority_view(&self) -> Result<HostAuthorityViewV1<'_>, ErasureErrorV1> {
        let cached = self.view.borrow().clone();
        cached
            .map_or_else(
                || {
                    self.store
                        .borrow_mut()
                        .erasure_authority_snapshot_with_limits(self.limits, &[])
                        .map(|snapshot| {
                            let view = Rc::new(ErasureAuthoritySnapshotViewV1::new(
                                snapshot,
                                self.limits.maximum_requests(),
                                self.inventory.clone(),
                            ));
                            *self.view.borrow_mut() = Some(Rc::clone(&view));
                            view
                        })
                },
                Ok,
            )
            .map(|snapshot| HostAuthorityViewV1::attached(snapshot, &self.store))
    }

    fn with_topology_candidate(mut self, candidate: &TimelineMeta) -> Self {
        self.topology_candidate = Some(candidate.clone());
        self
    }

    fn complete_erasure_inventory_observation_with_limits_impl(
        &self,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<ErasureInventoryObservationV1, ErasureErrorV1> {
        let snapshot = self
            .store
            .borrow_mut()
            .complete_erasure_inventory_snapshot_with_limits(limits)?;
        let mut request_heads = Vec::new();
        request_heads
            .try_reserve(snapshot.request_heads().len())
            .map_err(|_| ErasureErrorV1::ScopeInvalid)
            .and_then(|()| {
                request_heads.extend_from_slice(snapshot.request_heads());
                let mut topology = Vec::new();
                topology
                    .try_reserve(snapshot.topology().len())
                    .map_err(|_| ErasureErrorV1::ScopeInvalid)
                    .and_then(|()| {
                        topology.extend_from_slice(snapshot.topology());
                        if let Some(candidate) = self.topology_candidate.as_ref() {
                            if let Err(index) = topology.binary_search(&candidate.id) {
                                topology
                                    .try_reserve(1)
                                    .map_err(|_| ErasureErrorV1::ScopeInvalid)?;
                                topology.insert(index, candidate.id);
                            }
                        }
                        let mut request_topology = Vec::new();
                        request_topology
                            .try_reserve(request_heads.len())
                            .map_err(|_| ErasureErrorV1::ScopeInvalid)
                            .and_then(|()| {
                                for (request, manifest) in &request_heads {
                                    let topology_observation = self
                                        .request_topology_observation(*request, *manifest)?
                                        .ok_or(ErasureErrorV1::ProvenanceMissing)?;
                                    if topology_observation
                                        .bindings()
                                        .len()
                                        .checked_add(topology_observation.unaffected().len())
                                        != Some(topology.len())
                                    {
                                        return Err(ErasureErrorV1::ProvenanceMissing);
                                    }
                                    request_topology.push((*request, topology_observation));
                                }
                                Ok(ErasureInventoryObservationV1::new(
                                    request_heads,
                                    topology,
                                    request_topology,
                                ))
                            })
                    })
            })
    }
}

impl ErasureStateResolverV1 for HostedCoordinatorPortV1<'_> {
    fn resolve_state(
        &self,
        digest: ErasureReferenceV1,
    ) -> Result<Option<ErasureStateV1>, ErasureErrorV1> {
        self.store.borrow().resolve_state(digest)
    }
}

impl ErasurePersistencePortV1 for HostedCoordinatorPortV1<'_> {
    fn read_manifest(
        &self,
        request: ErasureReferenceV1,
    ) -> Result<Option<StoredErasureManifestV1>, ErasureErrorV1> {
        self.store.borrow().read_manifest(request)
    }

    fn read_object(&self, reference: ErasureReferenceV1) -> Result<Vec<u8>, ErasureErrorV1> {
        self.store.borrow().read_object(reference)
    }

    fn read_effect(
        &self,
        manifest: ErasureReferenceV1,
    ) -> Result<ErasureCasEffectV1, ErasureErrorV1> {
        self.store.borrow().read_effect(manifest)
    }

    fn effect_manifest(
        &self,
        subject: ErasureReferenceV1,
    ) -> Result<Option<ErasureReferenceV1>, ErasureErrorV1> {
        self.store.borrow().effect_manifest(subject)
    }

    fn attempt_page_ref(
        &self,
        request: ErasureReferenceV1,
        ordinal: u64,
    ) -> Result<Option<ErasureReferenceV1>, ErasureErrorV1> {
        self.store.borrow().attempt_page_ref(request, ordinal)
    }

    fn attempt_index_count(&self, request: ErasureReferenceV1) -> Result<u64, ErasureErrorV1> {
        self.store.borrow().attempt_index_count(request)
    }

    fn scope_node_ref(
        &self,
        request: ErasureReferenceV1,
        ordinal: u64,
    ) -> Result<Option<ErasureReferenceV1>, ErasureErrorV1> {
        self.store.borrow().scope_node_ref(request, ordinal)
    }

    fn scope_index_count(&self, request: ErasureReferenceV1) -> Result<u64, ErasureErrorV1> {
        self.store.borrow().scope_index_count(request)
    }

    fn administrative_resolution_ref(
        &self,
        request: ErasureReferenceV1,
        ordinal: u64,
    ) -> Result<Option<ErasureReferenceV1>, ErasureErrorV1> {
        self.store
            .borrow()
            .administrative_resolution_ref(request, ordinal)
    }

    fn administrative_resolution_index_count(
        &self,
        request: ErasureReferenceV1,
    ) -> Result<u64, ErasureErrorV1> {
        self.store
            .borrow()
            .administrative_resolution_index_count(request)
    }

    fn recovery_error_refs(
        &self,
        request: ErasureReferenceV1,
    ) -> Result<Vec<ErasureReferenceV1>, ErasureErrorV1> {
        self.store.borrow().recovery_error_refs(request)
    }

    fn append_recovery_error(
        &mut self,
        object: PreparedErasureRecoveryErrorV1,
    ) -> Result<(), ErasureErrorV1> {
        self.view.get_mut().take();
        self.store.get_mut().append_recovery_error(object)
    }

    fn compare_and_swap(
        &mut self,
        mutation: PreparedErasureCasV1,
    ) -> Result<ErasureCasOutcomeV1, ErasureErrorV1> {
        self.view.get_mut().take();
        self.store.get_mut().compare_and_swap(mutation)
    }
}

impl ErasureFreezeAuthorizationVerifierV1 for HostedCoordinatorPortV1<'_> {
    fn validate_freeze_authorization(
        &self,
        admission: &ErasureFreezeAdmissionEvidenceV1,
        authorization: &ErasureFreezeAuthorizationEvidenceV1,
    ) -> Result<(), ErasureErrorV1> {
        self.authority_view().and_then(|view| {
            self.authority
                .validate_freeze_authorization_with_view(&view, admission, authorization)
        })
    }
}

impl ErasureRecoveryAuthorizationVerifierV1 for HostedCoordinatorPortV1<'_> {
    fn validate_scope_extension(
        &self,
        extension: &ErasureScopeExtensionV1,
    ) -> Result<(), ErasureErrorV1> {
        self.authority_view().and_then(|view| {
            self.authority
                .validate_scope_extension_with_view(&view, extension)
        })
    }

    fn validate_administrative_resolution(
        &self,
        resolution: &ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1> {
        self.authority_view().and_then(|view| {
            self.authority
                .validate_administrative_resolution_with_view(&view, resolution)
        })
    }

    fn validate_attempt_admission(
        &self,
        request: &ErasureRequestV1,
        admission: &ErasureRetryAdmissionV1,
    ) -> Result<(), ErasureErrorV1> {
        self.authority_view().and_then(|view| {
            self.authority
                .validate_attempt_with_view(&view, request, admission)
        })
    }

    fn validate_acknowledgement(
        &self,
        acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        self.authority_view().and_then(|view| {
            self.authority
                .validate_acknowledgement_with_view(&view, acknowledgement)
        })
    }

    fn validate_receipt(
        &self,
        attempt: &ErasureRetryAdmissionV1,
        receipt: &ErasureReceiptV1,
    ) -> Result<(), ErasureErrorV1> {
        self.authority_view().and_then(|view| {
            self.authority
                .validate_receipt_with_view(&view, attempt, receipt)
        })
    }
}

impl ErasureCoordinatorPortV1 for HostedCoordinatorPortV1<'_> {
    fn complete_erasure_inventory_observation(
        &self,
        maximum_requests: usize,
    ) -> Result<ErasureInventoryObservationV1, ErasureErrorV1> {
        ErasureRecoveryLimitsV1::from_maximum_requests(maximum_requests)
            .and_then(|limits| self.complete_erasure_inventory_observation_with_limits(limits))
    }

    fn complete_erasure_inventory_observation_with_limits(
        &self,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<ErasureInventoryObservationV1, ErasureErrorV1> {
        self.complete_erasure_inventory_observation_with_limits_impl(limits)
    }

    fn verified_topology_observation(
        &self,
        request: ErasureReferenceV1,
        manifest_digest: ErasureReferenceV1,
    ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
        self.authority_view().and_then(|view| {
            self.authority
                .verified_topology_observation(&view, request, manifest_digest)
        })
    }

    fn authenticate(&self, request: &ErasureRequestV1) -> Result<(), ErasureErrorV1> {
        self.authority_view()
            .and_then(|view| self.authority.authenticate(&view, request))
    }

    fn admit_authorization(
        &self,
        request: ErasureReferenceV1,
        provenance: ErasureReferenceV1,
        decision: ErasureAuthorizationDecisionV1,
    ) -> Result<(), ErasureErrorV1> {
        self.authority_view().and_then(|view| {
            self.authority
                .admit_authorization(&view, request, provenance, decision)
        })
    }

    fn admit_corrected_submission(
        &self,
        request: &ErasureRequestV1,
        correction: &ErasureCorrectionProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        self.authority_view().and_then(|view| {
            self.authority
                .admit_corrected_submission(&view, request, correction)
        })
    }

    fn admit_atomic_freeze(
        &self,
        request: ErasureReferenceV1,
        requested: &ErasureStateTransitionV1,
    ) -> Result<ErasureAtomicFreezeResultV1, ErasureErrorV1> {
        self.authority_view().and_then(|view| {
            self.authority
                .admit_atomic_freeze(&view, request, requested)
        })
    }

    fn admit_scope_extension(
        &self,
        extension: &ErasureScopeExtensionV1,
    ) -> Result<(), ErasureErrorV1> {
        self.authority_view()
            .and_then(|view| self.authority.admit_scope_extension(&view, extension))
    }

    fn admit_fork_scope_extension(
        &self,
        extension: &ErasureScopeExtensionV1,
        input: &ErasureForkAdmissionInputV1,
    ) -> Result<(), ErasureErrorV1> {
        self.authority_view().and_then(|view| {
            self.authority
                .admit_fork_scope_extension(&view, extension, input)
        })
    }

    fn admit_administrative_resolution(
        &self,
        resolution: &ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1> {
        self.authority_view().and_then(|view| {
            self.authority
                .admit_administrative_resolution(&view, resolution)
        })
    }

    fn dispatch_destruction(
        &self,
        request: ErasureReferenceV1,
        commands: &[ErasureDestructionCommandV1],
    ) -> Result<(), ErasureErrorV1> {
        self.authority_view().and_then(|view| {
            self.authority
                .dispatch_destruction(&view, request, commands)
        })
    }

    fn admit_attempt(
        &self,
        admission: &ErasureRetryAdmissionV1,
    ) -> Result<ErasureAttemptQuotaReservationV1, ErasureErrorV1> {
        self.authority_view()
            .and_then(|view| self.authority.admit_attempt(&view, admission))
    }

    fn admit_acknowledgement(
        &self,
        acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        self.authority_view()
            .and_then(|view| self.authority.admit_acknowledgement(&view, acknowledgement))
    }

    fn admit_receipt(&self, input: &ErasureReceiptInputV1) -> Result<(), ErasureErrorV1> {
        self.authority_view()
            .and_then(|view| self.authority.admit_receipt(&view, input))
    }
}

#[derive(Clone)]
enum HostedCoordinatorCommandV1 {
    Submission(HostedSubmissionCommandV1),
    Retry(HostedRetryCommandV1),
    Resolution(HostedResolutionCommandV1),
}

#[derive(Clone)]
enum HostedSubmissionCommandV1 {
    Submit {
        request: ErasureRequestV1,
        provenance: ErasureReferenceV1,
    },
    Authorize {
        request: ErasureReferenceV1,
        provenance: ErasureReferenceV1,
    },
    Freeze {
        request: ErasureReferenceV1,
        transition: ErasureStateTransitionV1,
    },
}

#[derive(Clone)]
enum HostedRetryCommandV1 {
    Reject {
        request: ErasureReferenceV1,
        provenance: ErasureReferenceV1,
    },
    SubmitCorrected {
        request: ErasureRequestV1,
        correction: ErasureCorrectionProvenanceV1,
    },
    DispatchAttempt {
        request: ErasureReferenceV1,
        admission: ErasureRetryAdmissionV1,
    },
}

#[derive(Clone)]
enum HostedResolutionCommandV1 {
    Acknowledge {
        request: ErasureReferenceV1,
        acknowledgement: ErasureAcknowledgementV1,
    },
    AdministrativeResolution {
        request: ErasureReferenceV1,
        resolution: ErasureAdministrativeResolutionV1,
    },
}

impl HostedCoordinatorCommandV1 {
    const fn submit(request: ErasureRequestV1, provenance: ErasureReferenceV1) -> Self {
        Self::Submission(HostedSubmissionCommandV1::Submit {
            request,
            provenance,
        })
    }

    const fn authorize(request: ErasureReferenceV1, provenance: ErasureReferenceV1) -> Self {
        Self::Submission(HostedSubmissionCommandV1::Authorize {
            request,
            provenance,
        })
    }

    const fn freeze(request: ErasureReferenceV1, transition: ErasureStateTransitionV1) -> Self {
        Self::Submission(HostedSubmissionCommandV1::Freeze {
            request,
            transition,
        })
    }

    const fn reject(request: ErasureReferenceV1, provenance: ErasureReferenceV1) -> Self {
        Self::Retry(HostedRetryCommandV1::Reject {
            request,
            provenance,
        })
    }

    const fn submit_corrected(
        request: ErasureRequestV1,
        correction: ErasureCorrectionProvenanceV1,
    ) -> Self {
        Self::Retry(HostedRetryCommandV1::SubmitCorrected {
            request,
            correction,
        })
    }

    const fn dispatch_attempt(
        request: ErasureReferenceV1,
        admission: ErasureRetryAdmissionV1,
    ) -> Self {
        Self::Retry(HostedRetryCommandV1::DispatchAttempt { request, admission })
    }

    const fn acknowledge(
        request: ErasureReferenceV1,
        acknowledgement: ErasureAcknowledgementV1,
    ) -> Self {
        Self::Resolution(HostedResolutionCommandV1::Acknowledge {
            request,
            acknowledgement,
        })
    }

    const fn administrative_resolution(
        request: ErasureReferenceV1,
        resolution: ErasureAdministrativeResolutionV1,
    ) -> Self {
        Self::Resolution(HostedResolutionCommandV1::AdministrativeResolution {
            request,
            resolution,
        })
    }

    fn execute(
        self,
        coordinator: &mut ErasureCoordinatorStateMachineV1<HostedCoordinatorPortV1<'_>>,
    ) -> Result<ErasureStateV1, ErasureErrorV1> {
        match self {
            Self::Submission(command) => HostedSubmissionCommandV1::execute(command, coordinator),
            Self::Retry(command) => HostedRetryCommandV1::execute(command, coordinator),
            Self::Resolution(command) => HostedResolutionCommandV1::execute(command, coordinator),
        }
    }
}

impl HostedSubmissionCommandV1 {
    fn execute(
        self,
        coordinator: &mut ErasureCoordinatorStateMachineV1<HostedCoordinatorPortV1<'_>>,
    ) -> Result<ErasureStateV1, ErasureErrorV1> {
        match self {
            Self::Submit {
                request,
                provenance,
            } => coordinator.submit(request, provenance),
            Self::Authorize {
                request,
                provenance,
            } => coordinator.authorize(request, provenance),
            Self::Freeze {
                request,
                transition,
            } => coordinator.freeze_inventory(request, &transition),
        }
    }
}

impl HostedRetryCommandV1 {
    fn execute(
        self,
        coordinator: &mut ErasureCoordinatorStateMachineV1<HostedCoordinatorPortV1<'_>>,
    ) -> Result<ErasureStateV1, ErasureErrorV1> {
        match self {
            Self::Reject {
                request,
                provenance,
            } => coordinator.reject(request, provenance),
            Self::SubmitCorrected {
                request,
                correction,
            } => coordinator.submit_corrected(request, correction),
            Self::DispatchAttempt { request, admission } => {
                coordinator.dispatch_attempt(request, &admission)
            }
        }
    }
}

impl HostedResolutionCommandV1 {
    fn execute(
        self,
        coordinator: &mut ErasureCoordinatorStateMachineV1<HostedCoordinatorPortV1<'_>>,
    ) -> Result<ErasureStateV1, ErasureErrorV1> {
        match self {
            Self::Acknowledge {
                request,
                acknowledgement,
            } => coordinator.acknowledge(request, acknowledgement),
            Self::AdministrativeResolution {
                request,
                resolution,
            } => coordinator.resolve_administratively(request, &resolution),
        }
    }
}

trait ErasureGatewayHostStore:
    ErasureHostStore
    + pos_core::geo_admission::GeoLocationAdmissionStore
    + pos_core::OwnTracksIngressStore
{
}

impl<T> ErasureGatewayHostStore for T where
    T: ErasureHostStore
        + pos_core::geo_admission::GeoLocationAdmissionStore
        + pos_core::OwnTracksIngressStore
{
}

enum OwnedErasureStoreV1 {
    Standard(Box<HostStoreObjectV1>),
    Gateway(Box<dyn ErasureGatewayHostStore>),
}

impl OwnedErasureStoreV1 {
    fn host_store(&mut self) -> &mut dyn ErasureHostStore {
        match self {
            Self::Standard(store) => store.as_mut(),
            Self::Gateway(store) => store.as_mut(),
        }
    }

    fn host_store_ref(&self) -> &dyn ErasureHostStore {
        match self {
            Self::Standard(store) => store.as_ref(),
            Self::Gateway(store) => store.as_ref(),
        }
    }

    fn close(self) -> Result<(), ErasureHostCloseErrorV1> {
        match self {
            Self::Standard(store) => store.close_store(),
            Self::Gateway(store) => store.close_store(),
        }
    }

    fn gateway_store(&mut self) -> Result<&mut dyn ErasureGatewayHostStore, ErasureHostErrorV1> {
        match self {
            Self::Gateway(store) => Ok(store.as_mut()),
            Self::Standard(_) => Err(ErasureHostErrorV1::AuthorizationDenied),
        }
    }

    /// The Plugin trust policy registry of a standard store; a Gateway store has none.
    #[cfg(all(target_os = "linux", any(test, feature = "local-admission-host")))]
    fn registry_store(
        &mut self,
    ) -> Result<&mut dyn PluginTrustPolicyRegistryV1, ErasureHostErrorV1> {
        match self {
            Self::Standard(store) => {
                let registry: &mut dyn PluginTrustPolicyRegistryV1 = store.as_mut();
                Ok(registry)
            }
            Self::Gateway(_) => Err(ErasureHostErrorV1::AuthorizationDenied),
        }
    }
}

fn open_host_store(
    config: StoreConfig,
    rollover: SegmentRolloverV1,
) -> Result<Box<HostStoreObjectV1>, CoreError> {
    match config {
        StoreConfig::Memory => Ok(Box::new(memory_host_store(rollover))),
        StoreConfig::Sqlite { path } => {
            sqlite_host_store(pos_store::sqlite::SqliteStore::open(&path), rollover)
                .map(|store| Box::new(store) as Box<HostStoreObjectV1>)
        }
        StoreConfig::SqliteInMemory => {
            sqlite_host_store(pos_store::sqlite::SqliteStore::open_in_memory(), rollover)
                .map(|store| Box::new(store) as Box<HostStoreObjectV1>)
        }
    }
}

/// A new Memory store for a host, with its choice of segment rollover.
fn memory_host_store(rollover: SegmentRolloverV1) -> pos_store::memory::MemoryStore {
    pos_store::memory::MemoryStore::new().with_segment_rollover(rollover)
}

/// An opened `SQLite` store for a host, with its choice of segment rollover.
fn sqlite_host_store(
    opened: Result<pos_store::sqlite::SqliteStore, CoreError>,
    rollover: SegmentRolloverV1,
) -> Result<pos_store::sqlite::SqliteStore, CoreError> {
    opened.map(|store| store.with_segment_rollover(rollover))
}

const fn is_leased(permit: &ConsentAppendPermit) -> bool {
    matches!(
        permit.origin(),
        pos_core::ConsentAuthorityOriginV1::Leased(_)
    )
}

/// The child of a committed FCC1 delivery, or `None` for every other outcome.
fn committed_fork_child(execution: &ForkDeliveryExecutionV1) -> Option<TimelineId> {
    match execution {
        ForkDeliveryExecutionV1::Committed(result) => match result.as_ref() {
            ForkAdmissionOperationResultV1::Fork(receipt) => Some(receipt.child_id),
            ForkAdmissionOperationResultV1::PrincipalOwner(_) => None,
        },
        ForkDeliveryExecutionV1::Rejected(_) | ForkDeliveryExecutionV1::Uncertain => None,
    }
}

fn open_gateway_host_store(
    config: StoreConfig,
    rollover: SegmentRolloverV1,
) -> Result<Box<dyn ErasureGatewayHostStore>, CoreError> {
    match config {
        StoreConfig::Memory => Ok(Box::new(memory_host_store(rollover))),
        StoreConfig::Sqlite { path } => {
            sqlite_host_store(pos_store::sqlite::SqliteStore::open(&path), rollover)
                .map(|store| Box::new(store) as Box<dyn ErasureGatewayHostStore>)
        }
        StoreConfig::SqliteInMemory => {
            sqlite_host_store(pos_store::sqlite::SqliteStore::open_in_memory(), rollover)
                .map(|store| Box::new(store) as Box<dyn ErasureGatewayHostStore>)
        }
    }
}

/// Host-owned store and erasure gate with no raw adapter escape hatch.
///
/// Callers receive either a mutation-capable [`ErasureCommandSenderV1`] or a
/// read-only [`ErasureReadSenderV1`]. Both borrow the one host mutably, which
/// gives synchronous callers one logical command order. Async composition
/// roots place this host behind their existing single-consumer command queue.
pub struct ErasureExecutionHostV1 {
    store: OwnedErasureStoreV1,
    gate: Arc<ErasureContainmentGateV1>,
    authorization_cache: AuthorizationCacheV1,
    authority: Option<Arc<dyn ErasureCoordinatorAuthorityV1>>,
    coordinator: Option<ErasureReferenceV1>,
    world_replay_verifier: Option<Arc<dyn WorldReplayVerifierV1>>,
    local_submission: Option<LocalErasureSubmissionBindingV1>,
    inventory: Option<Arc<ErasureVerifiedInventoryV1>>,
    recovery_limits: ErasureRecoveryLimitsV1,
    state: HostStateV1,
    fence_readiness: Option<pos_store::sqlite::erasure_fence_ready::ErasureFenceReadyV1>,
    consent_read_authority: Option<ConsentAuthority>,
    consent_read_required: bool,
    /// The key file step of a person key's destruction, if the host has one.
    resident_key_file: Option<Arc<dyn pos_core::ResidentKeyFilePortV1>>,
    /// The Timelines whose opened data a run holds.
    opened_data: person_data::OpenedDataHoldsV1,
    /// Where the unfinished `timeline-payload` checks stand.
    #[cfg(target_os = "linux")]
    payload_checks: local_owner::timeline_payload::PayloadChecksV1,
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    consent_revocation_signer: Option<GatewayRevocationSignerV1>,
    #[cfg(test)]
    fail_inventory_publication: bool,
}

mod inventory_currency;

impl ErasureExecutionHostV1 {
    /// Convert a legacy request-only ceiling into bounded recovery limits.
    ///
    /// # Errors
    /// Returns [`ErasureHostErrorV1::RecoveryUnavailable`] for an invalid ceiling.
    #[cfg(test)]
    fn legacy_recovery_limits(
        maximum_requests: usize,
    ) -> Result<ErasureRecoveryLimitsV1, ErasureHostErrorV1> {
        ErasureRecoveryLimitsV1::from_maximum_requests(maximum_requests)
            .map_err(|_| ErasureHostErrorV1::RecoveryUnavailable)
    }

    fn poison(&mut self) {
        self.gate.poison();
        self.authorization_cache = AuthorizationCacheV1::new();
        self.state = HostStateV1::Poisoned;
        self.inventory = None;
        self.fence_readiness = None;
    }

    /// The authorization cache's hit, miss and eviction counts since the host
    /// opened or was last poisoned: the read-only `test-support` seam of the
    /// ADR-059 cache row `NI-CACHE-002` (owner note
    /// `ADR-062_R8_NonInterference_Operations`, decision 2). It exposes no
    /// key, decision or latency.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn authorization_cache_counts(&self) -> crate::AuthorizationCacheCountsV1 {
        self.authorization_cache.counts()
    }

    /// Return the payload-free recovery status for health/minimized-status
    /// consumers.
    #[must_use]
    pub const fn status(&self) -> ErasureHostStatusV1 {
        match self.state {
            HostStateV1::Closed => ErasureHostStatusV1::Closed,
            HostStateV1::Ready { .. } => ErasureHostStatusV1::Ready,
            HostStateV1::Poisoned => ErasureHostStatusV1::Poisoned,
        }
    }

    /// Bind an owned store to one fail-closed gate.
    ///
    /// # Errors
    /// Returns [`ErasureHostErrorV1::AdapterFailure`] when the adapter refuses
    /// the unique host gate binding.
    fn new_closed(store: Box<HostStoreObjectV1>) -> Result<Self, ErasureHostErrorV1> {
        Self::new_closed_store(OwnedErasureStoreV1::Standard(store))
    }

    /// Bind an owned Gateway-capable store to one fail-closed gate.
    ///
    /// # Errors
    /// Returns [`ErasureHostErrorV1::AdapterFailure`] when the adapter refuses
    /// the unique host gate binding.
    fn new_gateway_closed(
        store: Box<dyn ErasureGatewayHostStore>,
    ) -> Result<Self, ErasureHostErrorV1> {
        Self::new_closed_store(OwnedErasureStoreV1::Gateway(store))
    }

    fn new_closed_store(mut store: OwnedErasureStoreV1) -> Result<Self, ErasureHostErrorV1> {
        let gate = Arc::new(ErasureContainmentGateV1::new_fail_closed());
        if store
            .host_store()
            .bind_erasure_gate(Arc::clone(&gate))
            .is_err()
        {
            store.close().ok();
            return Err(ErasureHostErrorV1::AdapterFailure);
        }
        Ok(Self {
            store,
            gate,
            authorization_cache: AuthorizationCacheV1::new(),
            authority: None,
            coordinator: None,
            world_replay_verifier: None,
            local_submission: None,
            inventory: None,
            recovery_limits: ErasureRecoveryLimitsV1::compiled_maximum(),
            state: HostStateV1::Closed,
            fence_readiness: None,
            consent_read_authority: None,
            consent_read_required: false,
            resident_key_file: None,
            opened_data: person_data::OpenedDataHoldsV1::default(),
            #[cfg(target_os = "linux")]
            payload_checks: local_owner::timeline_payload::PayloadChecksV1::new(),
            #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
            consent_revocation_signer: None,
            #[cfg(test)]
            fail_inventory_publication: false,
        })
    }

    /// Open and recover an exclusively owned store only when its durable
    /// erasure inventory is verified empty.
    ///
    /// The adapter never crosses this boundary as an `EventStore`; callers
    /// receive only the recovered host and its bounded command capabilities.
    ///
    /// # Errors
    /// Returns a closed adapter or recovery error before any sender is issued.
    pub fn open_verified_empty(
        config: StoreConfig,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        let store = open_host_store(config, SegmentRolloverV1::Active)
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
        Self::recover_verified_empty_with_limits(store, limits)
    }

    /// Open an existing `SQLite` store read-only and recover it only when its
    /// complete durable erasure inventory is verified empty.
    ///
    /// # Errors
    /// Returns a closed adapter or recovery error before any sender is issued.
    pub fn open_read_only_verified_empty(
        path: &str,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        pos_store::sqlite::SqliteStore::open_read_only(path)
            .map(|store| Box::new(store) as Box<HostStoreObjectV1>)
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)
            .and_then(|store| Self::recover_verified_empty_with_limits(store, limits))
    }

    /// Open one store with an explicit authority composition.
    ///
    /// This is the required production composition-root entry point. The
    /// caller must supply a host-trusted provider, or the explicit
    /// [`ErasureCoordinatorCompositionV1::closed`] composition when the
    /// deployment is intentionally limited to proven-empty stores.
    ///
    /// # Errors
    /// Returns a closed adapter or recovery error before any sender is issued.
    pub fn open_with_authority(
        config: StoreConfig,
        composition: &ErasureCoordinatorCompositionV1,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        let store = open_host_store(config, composition.segment_rollover)
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
        Self::recover_with_composition(store, composition, limits)
    }

    /// Recover an exclusively owned, prepopulated nonproduction Memory fixture.
    ///
    /// # Errors
    /// Retains the normal composition's complete inventory and gate checks.
    #[cfg(any(test, feature = "test-support"))]
    pub fn recover_memory_fixture_with_authority(
        store: pos_store::memory::MemoryStore,
        composition: &ErasureCoordinatorCompositionV1,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        store
            .detach_fixture_gate_for_host()
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)
            .and_then(|store| Self::recover_with_composition(Box::new(store), composition, limits))
    }

    /// Recover a prepopulated nonproduction Memory fixture with the Gateway
    /// capability set, so that geographic admission reaches it.
    ///
    /// # Errors
    /// Fails closed unless the fixture's erasure inventory is verified empty.
    #[cfg(any(test, feature = "test-support"))]
    pub fn recover_memory_gateway_fixture(
        store: pos_store::memory::MemoryStore,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        store
            .detach_fixture_gate_for_host()
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)
            .and_then(|store| {
                Self::recover_verified_empty_gateway_with_limits(Box::new(store), limits)
            })
    }

    /// Recover a nonproduction `SQLite` fixture with native fault observers.
    ///
    /// # Errors
    /// Retains the normal composition's complete inventory and gate checks.
    #[cfg(any(test, feature = "test-support"))]
    pub fn recover_sqlite_fixture_with_authority(
        store: pos_store::sqlite::SqliteStore,
        composition: &ErasureCoordinatorCompositionV1,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        Self::recover_with_composition(Box::new(store), composition, limits)
    }

    /// Recover one store after installing its explicit authority composition.
    ///
    /// # Errors
    /// Returns a closed adapter or recovery error before host publication.
    fn recover_with_composition(
        store: Box<HostStoreObjectV1>,
        composition: &ErasureCoordinatorCompositionV1,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        let mut host = Self::new_closed(store)?;
        host.authority = Some(Arc::clone(&composition.authority));
        host.coordinator = Some(composition.coordinator());
        host.world_replay_verifier = composition.world_replay_verifier();
        host.local_submission
            .clone_from(&composition.local_submission);
        if let Err(error) = host.install_inventory_from_coordinator_with_limits(limits) {
            host.close().ok();
            return Err(error);
        }
        Ok(host)
    }

    /// Open one read-only `SQLite` store with an explicit authority
    /// composition. Production roots must use this entry point.
    ///
    /// # Errors
    /// Returns a closed adapter or recovery error before any sender is issued.
    pub fn open_read_only_with_authority(
        path: &str,
        composition: &ErasureCoordinatorCompositionV1,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        pos_store::sqlite::SqliteStore::open_read_only(path)
            .map(|store| Box::new(store) as Box<HostStoreObjectV1>)
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)
            .and_then(|store| Self::recover_with_composition(store, composition, limits))
    }

    /// Open and recover a Gateway-capable exclusively owned store only when
    /// its durable erasure inventory is verified empty.
    ///
    /// # Errors
    /// Returns a closed adapter or recovery error before any sender is issued.
    pub fn open_gateway_verified_empty(
        config: StoreConfig,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        let store = open_gateway_host_store(config, SegmentRolloverV1::Active)
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
        Self::recover_verified_empty_gateway_with_limits(store, limits)
    }

    /// Open one Gateway-capable store with an explicit authority composition.
    /// Production Gateway roots must use this entry point.
    ///
    /// # Errors
    /// Returns a closed adapter or recovery error before any sender is issued.
    pub fn open_gateway_with_authority(
        config: StoreConfig,
        composition: &ErasureCoordinatorCompositionV1,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        let store = open_gateway_host_store(config, composition.segment_rollover)
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
        Self::recover_gateway_with_composition(store, composition, limits)
    }

    /// Recover one Gateway store after installing its authority composition.
    ///
    /// # Errors
    /// Returns a closed adapter or recovery error before host publication.
    fn recover_gateway_with_composition(
        store: Box<dyn ErasureGatewayHostStore>,
        composition: &ErasureCoordinatorCompositionV1,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        let mut host = Self::new_gateway_closed(store)?;
        host.authority = Some(Arc::clone(&composition.authority));
        host.coordinator = Some(composition.coordinator());
        host.world_replay_verifier = composition.world_replay_verifier();
        host.local_submission
            .clone_from(&composition.local_submission);
        host.install_inventory_from_coordinator_with_limits(limits)
            .map(|_| host)
    }

    /// Clone the host's read-only containment view for consumers sequenced by
    /// this host. The returned trait object cannot publish or replace gate
    /// state; the host remains the sole owner of those operations.
    #[must_use]
    pub fn containment_gate(&self) -> Arc<dyn ErasureGate> {
        self.gate.clone()
    }

    /// Mark one Timeline access-frozen in this host's containment gate.
    ///
    /// This is available only to test targets. Production hosts derive
    /// frozen scope from verified coordinator state instead.
    #[cfg(any(test, feature = "test-support"))]
    pub fn freeze_timeline_for_test(&self, timeline: TimelineId) {
        self.gate.freeze_timeline_for_test(timeline);
    }

    /// Lift that freeze again, as a rejected erasure request does.
    ///
    /// This is available only to test targets.
    #[cfg(any(test, feature = "test-support"))]
    pub fn lift_timeline_freeze_for_test(&self, timeline: TimelineId) {
        self.gate.lift_timeline_freeze_for_test(timeline);
    }

    /// Borrow the owned store's ADR-106 bootstrap port.
    ///
    /// The composition root provisions FAH1 and opens the one
    /// Fork-admission session of this host's adapter through it. The port
    /// cannot read or change Timelines, Events, or erasure state.
    pub fn fork_admission_bootstrap(&mut self) -> &mut dyn ForkAdmissionAuthorityBootstrapPortV1 {
        self.store.host_store()
    }

    /// Borrow the owned store's ADR-134 Gateway mode-binding port.
    ///
    /// The Gateway composition root binds or attaches this host's one adapter
    /// instance through it before the adapter's first write, so every append
    /// the host makes carries the process epoch. The port cannot read or
    /// change Timelines, Events, or erasure state.
    pub fn gateway_mode_binding(&mut self) -> &mut dyn pos_core::GatewayModeBindingPortV1 {
        self.store.host_store()
    }

    /// Run the read-only ADR-099 revision 11 FCP1 preflight on the owned
    /// store: every durable FCS1 of the fixed registrar must be exactly one
    /// of `profile_sources` (ADR-109 revision 12, startup step 2a).
    ///
    /// It writes no record and needs no gate.
    ///
    /// # Errors
    /// Returns the adapter's preflight error, as stated per adapter on
    /// [`ForkEventPermitIssuerPortV1::preflight_fork_classifier_profile`].
    pub fn preflight_fork_classifier_profile(
        &mut self,
        profile_sources: &[ForkClassifierSourceV1],
    ) -> Result<(), ForkEventAuthorityErrorV1> {
        self.store
            .host_store()
            .preflight_fork_classifier_profile(profile_sources)
    }

    /// Register the profile-selected classifier of one committed admitted
    /// Fork through the store's private permit bridge (ADR-099 revision 11
    /// section 3; ADR-109 revision 12).
    ///
    /// The store rereads the validated FAR1 of `child_timeline_id`; `select`
    /// maps its room revision descriptor hash to the one activation-profile
    /// FCS1, and an absent row fails with no fallback. The registrar permit
    /// is issued by `issuer` for `session` and consumed at once; it never
    /// leaves this call. Registration writes only classifier authority
    /// records, so it runs on the owned adapter without the gate fence.
    ///
    /// # Errors
    /// Returns `Unauthenticated` when no profile row is selected or the
    /// issuer, session, or FAR1 does not authorize the permit, and the store's
    /// closed authority error otherwise.
    pub fn register_fork_classifier(
        &mut self,
        (issuer, session): (&ForkEventPermitIssuerV1, &ForkAdmissionAuthoritySessionV1),
        operation_id: Hash,
        child_timeline_id: TimelineId,
        select: impl FnOnce(Hash) -> Option<ForkClassifierSourceV1>,
    ) -> Result<ForkClassifierRegistrationReceiptV1, ForkEventAuthorityErrorV1> {
        let store = self.store.host_store();
        store
            .read_validated_local_fork_admission(child_timeline_id)
            .and_then(|admission| {
                select(admission.input().room_revision_descriptor_hash)
                    .ok_or(ForkEventAuthorityErrorV1::Unauthenticated)
            })
            .and_then(|source| {
                store.issue_classifier_registrar_permit(issuer, session, child_timeline_id, source)
            })
            .and_then(|permit| {
                store.register_classifier(session, &permit, operation_id, child_timeline_id)
            })
    }

    /// Execute one authenticated ADR-106 FAC1 against the owned store
    /// (ADR-106 revision 3).
    ///
    /// While this host is Ready, an FCC1 runs inside the gate topology
    /// transition. The store receives an opaque context that binds the
    /// transition permit, the installed generation, the FCC1 operation ID and
    /// parent, and a parent verdict computed under the held fence. The
    /// successor inventory that classifies the child is published before the
    /// receipt returns. A POC1, or an FCC1 while the host cannot enter a
    /// transition, uses the store's unfenced method, which returns only an
    /// exact committed result or a definite `ErasureContainmentUnavailable`
    /// for a new Fork.
    ///
    /// # Errors
    /// Returns a closed ADR-106 error. A definite rejection leaves the host
    /// and its installed inventory unchanged. An uncertain commit or a failed
    /// successor publication poisons the host and returns
    /// `StorageIndeterminate`; FRP1 then recovers the exact result.
    pub fn execute_fork_admission_command(
        &mut self,
        session: &ForkAdmissionAuthoritySessionV1,
        policy: &ForkAuthenticationPolicyV1,
        command: &ForkAdmissionHostCommandV1,
    ) -> AdmittedForkResultV1 {
        let transition = command
            .validated_command_facts()
            .fork_target()
            .zip(self.admitted_fork_successor_source())
            .and_then(|(target, source)| {
                self.execute_admitted_fork_transition(target, &source, session, policy, command)
            });
        // A POC1, a host that is not Ready, or a gate that refused to start
        // the transition uses the unfenced method: only an exact committed
        // result or a definite rejection.
        transition.unwrap_or_else(|| {
            self.store
                .host_store()
                .execute_fork_admission_command(session, policy, command)
        })
    }

    /// Reconcile one lookup-only FRP1 against the owned store.
    ///
    /// FRP1 needs no gate, permit, context, or visibility check (ADR-106
    /// revision 3), so it stays available while this host is closed or
    /// poisoned, including after a post-commit publication failure.
    ///
    /// # Errors
    /// Returns the store's closed FRP1 error, such as `OperationMissing`.
    pub fn recover_fork_admission_command(
        &mut self,
        session: &ForkAdmissionAuthoritySessionV1,
        proof: &ForkAdmissionRecoveryProofV1,
    ) -> AdmittedForkResultV1 {
        self.store
            .host_store()
            .recover_fork_admission_command(session, proof)
    }

    /// Execute one claimed ADR-109 delivery of a signed FAC1 against the owned
    /// store (ADR-106 revision 4; ADR-109 revision 9, Decision 2).
    ///
    /// While this host is Ready, an FCC1 runs the store's permit-bearing
    /// delivery method inside the gate topology transition, so the FAC1 and
    /// its Pending disposition share one write transaction under the held
    /// fence. The successor inventory that classifies a committed child is
    /// published before the result returns. A POC1, or an FCC1 while the host
    /// cannot enter a transition, uses the store's unfenced delivery method,
    /// which returns only an exact committed result or a definite rejection
    /// for a new Fork.
    ///
    /// # Errors
    /// Returns the store's closed journal error. A definite rejection leaves
    /// the host and its installed inventory unchanged. When a commit is
    /// followed by a failed successor publication or verification, the host
    /// is poisoned and the result is `Uncertain`, never `Committed`. Any other
    /// indeterminate outcome poisons the host only when the FAC1 portion may
    /// have been written.
    pub fn execute_claimed_fork_delivery(
        &mut self,
        session: &ForkAdmissionAuthoritySessionV1,
        policy: &ForkAuthenticationPolicyV1,
        claim: ForkDeliveryClaimV1,
        command: &ForkAdmissionHostCommandV1,
    ) -> ClaimedForkDeliveryResultV1 {
        let transition = command
            .validated_command_facts()
            .fork_target()
            .zip(self.admitted_fork_successor_source())
            .and_then(|(target, source)| {
                self.execute_claimed_fork_delivery_transition(
                    target,
                    &source,
                    (session, policy),
                    claim,
                    command,
                )
            });
        // A POC1, a host that is not Ready, or a gate that refused to start
        // the transition uses the unfenced delivery method.
        transition.unwrap_or_else(|| {
            self.store
                .host_store()
                .execute_claimed_fork_delivery(session, policy, claim, command)
        })
    }

    /// Claim one ADR-109 delivery tuple in the owned store's journal.
    ///
    /// # Errors
    /// Returns the store's closed journal error.
    pub fn claim_fork_delivery(
        &mut self,
        session: &ForkAdmissionAuthoritySessionV1,
        tuple: ForkDeliveryTupleV1,
    ) -> Result<ForkDeliveryClaimOutcomeV1, ForkDeliveryJournalErrorV1> {
        self.store.host_store().claim_fork_delivery(session, tuple)
    }

    /// Delete a fenced Pending delivery after a definite pre-FAC1 failure.
    ///
    /// # Errors
    /// Returns the store's closed journal error, such as `Fenced`.
    pub fn cancel_pending_fork_delivery(
        &mut self,
        session: &ForkAdmissionAuthoritySessionV1,
        claim: ForkDeliveryClaimV1,
    ) -> Result<(), ForkDeliveryJournalErrorV1> {
        self.store
            .host_store()
            .cancel_pending_fork_delivery(session, claim)
    }

    /// Recover a retained delivery through a lookup-only FRP1, which needs no
    /// gate (ADR-106 revision 3), so it stays available while this host is
    /// closed or poisoned.
    ///
    /// # Errors
    /// Returns the store's closed journal error.
    pub fn recover_fork_delivery(
        &mut self,
        session: &ForkAdmissionAuthoritySessionV1,
        tuple: ForkDeliveryTupleV1,
        proof: &ForkAdmissionRecoveryProofV1,
        current_principal_digest: Hash,
    ) -> Result<ForkAdmissionOperationResultV1, ForkDeliveryJournalErrorV1> {
        self.store.host_store().recover_fork_delivery(
            session,
            tuple,
            proof,
            current_principal_digest,
        )
    }

    /// Fence a committed delivery owner after a failed response write.
    ///
    /// # Errors
    /// Returns the store's closed journal error.
    pub fn mark_fork_delivery_uncertain(
        &mut self,
        session: &ForkAdmissionAuthoritySessionV1,
        claim: ForkDeliveryClaimV1,
    ) -> Result<(), ForkDeliveryJournalErrorV1> {
        self.store
            .host_store()
            .mark_fork_delivery_uncertain(session, claim)
    }

    /// Record a completely written delivery response.
    ///
    /// # Errors
    /// Returns the store's closed journal error.
    pub fn mark_fork_delivery_delivered(
        &mut self,
        session: &ForkAdmissionAuthoritySessionV1,
        claim: ForkDeliveryClaimV1,
    ) -> Result<(), ForkDeliveryJournalErrorV1> {
        self.store
            .host_store()
            .mark_fork_delivery_delivered(session, claim)
    }

    /// Enumerate retained Pending and Uncertain delivery tuples.
    ///
    /// # Errors
    /// Returns the store's closed journal error.
    pub fn reconcile_fork_delivery_journal(
        &mut self,
        session: &ForkAdmissionAuthoritySessionV1,
    ) -> Result<Vec<ForkDeliveryTupleV1>, ForkDeliveryJournalErrorV1> {
        self.store
            .host_store()
            .reconcile_fork_delivery_journal(session)
    }

    /// Reconcile one abandoned delivery tuple at startup with a host-signed
    /// FRP1; this is fence-free like every FRP1 lookup.
    ///
    /// # Errors
    /// Returns the store's closed journal error.
    pub fn reconcile_fork_delivery_startup(
        &mut self,
        session: &ForkAdmissionAuthoritySessionV1,
        tuple: ForkDeliveryTupleV1,
        proof: &ForkAdmissionRecoveryProofV1,
    ) -> Result<ForkDeliveryStartupOutcomeV1, ForkDeliveryJournalErrorV1> {
        self.store
            .host_store()
            .reconcile_fork_delivery_startup(session, tuple, proof)
    }

    /// Delete one exact Delivered tuple after host-owned retention expiry.
    ///
    /// # Errors
    /// Returns the store's closed journal error.
    pub fn purge_expired_fork_delivery(
        &mut self,
        session: &ForkAdmissionAuthoritySessionV1,
        tuple: ForkDeliveryTupleV1,
    ) -> Result<(), ForkDeliveryJournalErrorV1> {
        self.store
            .host_store()
            .purge_expired_fork_delivery(session, tuple)
    }

    /// Run one claimed FCC1 delivery inside the gate topology transition, or
    /// return `None` when the gate refuses to start it (nothing ran).
    fn execute_claimed_fork_delivery_transition(
        &mut self,
        (operation_id, parent): (Hash, TimelineId),
        source: &AdmittedForkSuccessorSourceV1,
        (session, policy): (
            &ForkAdmissionAuthoritySessionV1,
            &ForkAuthenticationPolicyV1,
        ),
        claim: ForkDeliveryClaimV1,
        command: &ForkAdmissionHostCommandV1,
    ) -> Option<ClaimedForkDeliveryResultV1> {
        let gate = Arc::clone(&self.gate);
        let limits = self.recovery_limits;
        let mut outcome = None;
        let publication = {
            let mut transition = |permit: &ErasureTopologyTransitionPermitV1| {
                let context = gate.admitted_fork_context(permit, operation_id, parent);
                let result = self
                    .store
                    .host_store()
                    .execute_claimed_fork_delivery_in_topology_transition(
                        &context, session, policy, claim, command,
                    );
                // Only a committed Fork has a successor. Every other outcome
                // fails the callback, so the gate keeps its installed
                // inventory and the host stays Ready.
                let successor = result
                    .as_ref()
                    .ok()
                    .and_then(committed_fork_child)
                    .ok_or(ErasureErrorV1::ProvenanceMissing)
                    .and_then(|child| self.admitted_fork_successor(permit, source, child, limits));
                outcome = Some((result, context.nothing_written()));
                successor.map(|inventory| (inventory, ()))
            };
            gate.install_from_verified_inventory_transition(&mut transition)
        };
        outcome.map(|(result, nothing_written)| {
            self.finish_claimed_fork_delivery(
                result,
                publication,
                (source.maximum_requests, limits),
                nothing_written,
            )
        })
    }

    /// Publish the verified successor of a committed claimed delivery
    /// (ADR-106 revision 4, item 2).
    ///
    /// A failed gate publication or post-publication verification after a
    /// commit poisons the host and returns `Uncertain`, so no child
    /// identifier is released before the gate publishes it; the journal row
    /// is already Uncertain and FRP1 recovers the receipt. Otherwise the host
    /// is poisoned only by an indeterminate outcome whose FAC1 portion may
    /// have been written (`nothing_written` is false).
    fn finish_claimed_fork_delivery(
        &mut self,
        result: ClaimedForkDeliveryResultV1,
        publication: Result<(ErasureVerifiedInventoryV1, ()), pos_core::ErasureContainmentErrorV1>,
        (maximum_requests, limits): (usize, ErasureRecoveryLimitsV1),
        nothing_written: bool,
    ) -> ClaimedForkDeliveryResultV1 {
        let finished = match result {
            Ok(ForkDeliveryExecutionV1::Committed(committed)) => Ok(publication
                .map_err(ErasureHostErrorV1::from)
                .and_then(|(inventory, ())| self.verify_published_inventory(inventory, limits))
                .map_or(ForkDeliveryExecutionV1::Uncertain, |inventory| {
                    self.install_ready_inventory(inventory, maximum_requests);
                    ForkDeliveryExecutionV1::Committed(committed)
                })),
            other => other,
        };
        if matches!(
            finished,
            Ok(ForkDeliveryExecutionV1::Uncertain)
                | Err(ForkDeliveryJournalErrorV1::StorageIndeterminate)
        ) && !nothing_written
        {
            self.poison();
        }
        finished
    }

    /// Return how an admitted Fork transition would publish its successor,
    /// or `None` when this host cannot enter a topology transition.
    fn admitted_fork_successor_source(&self) -> Option<AdmittedForkSuccessorSourceV1> {
        let (_, maximum_requests, inventory) = self.ready_state().ok()?;
        if inventory.request_count() == 0 {
            return Some(AdmittedForkSuccessorSourceV1 {
                maximum_requests,
                coordinator: None,
            });
        }
        self.authority
            .clone()
            .zip(self.coordinator)
            .map(|coordinator| AdmittedForkSuccessorSourceV1 {
                maximum_requests,
                coordinator: Some(coordinator),
            })
    }

    /// Run one FCC1 inside the gate topology transition, or return `None`
    /// when the gate refuses to start it (nothing ran).
    fn execute_admitted_fork_transition(
        &mut self,
        (operation_id, parent): (Hash, TimelineId),
        source: &AdmittedForkSuccessorSourceV1,
        session: &ForkAdmissionAuthoritySessionV1,
        policy: &ForkAuthenticationPolicyV1,
        command: &ForkAdmissionHostCommandV1,
    ) -> Option<AdmittedForkResultV1> {
        let gate = Arc::clone(&self.gate);
        let limits = self.recovery_limits;
        let mut outcome = None;
        let publication = {
            let mut transition = |permit: &ErasureTopologyTransitionPermitV1| {
                let context = gate.admitted_fork_context(permit, operation_id, parent);
                let result = self
                    .store
                    .host_store()
                    .execute_fork_admission_command_in_topology_transition(
                        &context, session, policy, command,
                    );
                // A definite rejection fails the callback, so the gate keeps
                // its installed inventory and the host stays Ready.
                let successor = if let Ok(ForkAdmissionOperationResultV1::Fork(receipt)) = &result {
                    self.admitted_fork_successor(permit, source, receipt.child_id, limits)
                } else {
                    Err(ErasureErrorV1::ProvenanceMissing)
                };
                outcome = Some((result, context.nothing_written()));
                successor.map(|inventory| (inventory, ()))
            };
            gate.install_from_verified_inventory_transition(&mut transition)
        };
        outcome.map(|(result, nothing_written)| {
            self.finish_admitted_fork(
                result,
                publication,
                (source.maximum_requests, limits),
                nothing_written,
            )
        })
    }

    /// Recompute the verified successor inventory after the adapter commit,
    /// so the child is classified before the gate publishes it.
    fn admitted_fork_successor(
        &mut self,
        permit: &ErasureTopologyTransitionPermitV1,
        source: &AdmittedForkSuccessorSourceV1,
        child: TimelineId,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<ErasureVerifiedInventoryV1, ErasureErrorV1> {
        let Some((authority, coordinator)) = source.coordinator.as_ref() else {
            return self
                .store
                .host_store()
                .complete_erasure_inventory_snapshot_with_limits(limits)
                .and_then(|snapshot| {
                    ErasureVerifiedEmptyInventoryQueryV1::new(snapshot)
                        .verified_inventory_with_limits(limits)
                });
        };
        self.store
            .host_store()
            .get_timeline_for_host_transition(permit, child)
            .ok()
            .flatten()
            .ok_or(ErasureErrorV1::ProvenanceMissing)
            .and_then(|child| {
                let port = HostedCoordinatorPortV1::new(
                    self.store.host_store(),
                    authority.as_ref(),
                    limits,
                )
                .with_topology_candidate(&child.meta);
                ErasureCoordinatorStateMachineV1::new(port, *coordinator)
                    .verified_inventory_with_limits(limits)
            })
    }

    /// Publish the verified successor of a committed admitted Fork.
    ///
    /// Only an uncertain commit or publication poisons the host. A definite
    /// rejection, including an indeterminate storage error after which the
    /// adapter's write boundary never opened or was rolled back
    /// (`nothing_written`), leaves it Ready with its installed inventory. A failed gate
    /// publication and a failed post-publication verification are one
    /// uncertain-publication outcome.
    fn finish_admitted_fork(
        &mut self,
        result: AdmittedForkResultV1,
        publication: Result<(ErasureVerifiedInventoryV1, ()), pos_core::ErasureContainmentErrorV1>,
        (maximum_requests, limits): (usize, ErasureRecoveryLimitsV1),
        nothing_written: bool,
    ) -> AdmittedForkResultV1 {
        let finished = result.and_then(|result| {
            publication
                .map_err(ErasureHostErrorV1::from)
                .and_then(|(inventory, ())| self.verify_published_inventory(inventory, limits))
                .map(|inventory| {
                    self.install_ready_inventory(inventory, maximum_requests);
                    result
                })
                .map_err(|_| ForkAdmissionErrorV1::StorageIndeterminate)
        });
        if matches!(finished, Err(ForkAdmissionErrorV1::StorageIndeterminate)) && !nothing_written {
            self.poison();
        }
        finished
    }

    /// Give the host the key file step that an erasure of a person key needs.
    /// Without it such a key command is refused before it writes anything.
    pub fn bind_resident_key_file(&mut self, key_file: Arc<dyn pos_core::ResidentKeyFilePortV1>) {
        self.resident_key_file = Some(key_file);
    }

    /// Hand the store the service that holds person keys, or `None` on a
    /// host without a key file.
    ///
    /// A starting host calls this once, before it claims any run, so that the
    /// store never writes or reads a person's content without the service
    /// that the host has.
    ///
    /// # Errors
    /// [`ErasureHostErrorV1::AdapterFailure`] when the store refuses it.
    pub fn serve_person_keys(
        &mut self,
        service: Option<Arc<dyn pos_core::PersonSealPortV1>>,
    ) -> Result<(), ErasureHostErrorV1> {
        self.store
            .host_store()
            .hand_person_keys(service)
            .ok()
            .ok_or(ErasureHostErrorV1::AdapterFailure)
    }

    /// The keyed digest that stands for the plain digest of a room request
    /// under `person`'s key of `epoch`, or of their highest epoch without one,
    /// with that key's epoch.
    ///
    /// # Errors
    /// [`ErasureHostErrorV1::AccessFrozen`] for a key that is not active, else
    /// the payload-free error of a key that cannot be used.
    pub fn room_request_mac(
        &mut self,
        person: EntityId,
        epoch: Option<u64>,
        digest: &[u8; 32],
    ) -> Result<(u64, [u8; 32]), ErasureHostErrorV1> {
        self.store
            .host_store()
            .room_request_mac(person, epoch, digest)
            .map_store_error()
    }

    /// What the host's store does with what a person wrote.
    #[must_use]
    pub fn person_data_support(&mut self) -> PersonDataSupportV1 {
        self.store.host_store().person_data_support()
    }

    /// Say that a run now holds opened data of `timeline` in memory, until
    /// the returned value is dropped.
    ///
    /// An erasure that takes the Timeline meanwhile records its person key as
    /// pending, leaves the key in its key file and sets `stop`, so that the
    /// run drops the data.
    #[must_use]
    pub fn hold_opened_data(
        &self,
        timeline: TimelineId,
        stop: Arc<AtomicBool>,
    ) -> OpenedDataHoldV1 {
        self.opened_data.hold(timeline, stop)
    }

    /// Say that a run now holds data opened under `person`'s key in memory,
    /// until the returned value is dropped.
    ///
    /// A key step of that person meanwhile records their key as pending,
    /// leaves it in its key file and sets `stop`, as
    /// [`Self::hold_opened_data`] does for a Timeline.
    #[must_use]
    pub fn hold_opened_person_data(
        &self,
        person: EntityId,
        stop: Arc<AtomicBool>,
    ) -> OpenedDataHoldV1 {
        self.opened_data.hold_person(person, stop)
    }

    /// Bind the independently owned consent authority before Gateway commands
    /// enter the host command stream.
    ///
    /// # Errors
    /// Returns a payload-free host error while recovery is unavailable or when
    /// the owned adapter rejects the authority binding.
    pub fn bind_consent_authority(
        &mut self,
        permit: ConsentAppendPermit,
    ) -> Result<(), ErasureHostErrorV1> {
        self.ready_generation()?;
        self.consent_read_required = is_leased(&permit);
        self.store
            .host_store()
            .bind_consent_authority(permit)
            .map_store_error()
    }

    /// Install one complete inventory before any protected sender is granted.
    ///
    /// # Errors
    /// Returns a closed recovery error and leaves the host closed when the
    /// query fails or the candidate inventory cannot be published.
    #[cfg(test)]
    fn install_inventory<Q: ErasureVerifiedInventoryQueryV1 + ?Sized>(
        &mut self,
        query: &mut Q,
        maximum_requests: usize,
    ) -> Result<ErasureReferenceV1, ErasureHostErrorV1> {
        self.install_inventory_with_limits(query, Self::legacy_recovery_limits(maximum_requests)?)
    }

    /// Install one verified inventory with deployment recovery ceilings.
    ///
    /// # Errors
    /// Returns a closed recovery error when verification or publication fails.
    fn install_inventory_with_limits<Q: ErasureVerifiedInventoryQueryV1 + ?Sized>(
        &mut self,
        query: &mut Q,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<ErasureReferenceV1, ErasureHostErrorV1> {
        if self.state == HostStateV1::Poisoned {
            return Err(ErasureHostErrorV1::RecoveryUnavailable);
        }
        self.state = HostStateV1::Closed;
        self.inventory = None;
        self.fence_readiness = None;
        let Ok(inventory) = query
            .verified_inventory_with_limits(limits)
            .and_then(|inventory| self.verify_ready_inventory(inventory, limits))
        else {
            self.poison_unless_busy();
            return Err(ErasureHostErrorV1::RecoveryUnavailable);
        };
        self.publish_inventory_with_limits(inventory, limits)
    }

    #[cfg(test)]
    fn install_inventory_from_coordinator(
        &mut self,
        maximum_requests: usize,
    ) -> Result<ErasureReferenceV1, ErasureHostErrorV1> {
        self.install_inventory_from_coordinator_with_limits(Self::legacy_recovery_limits(
            maximum_requests,
        )?)
    }

    /// Install the coordinator-owned inventory with deployment recovery ceilings.
    ///
    /// # Errors
    /// Returns a closed recovery error when recovery or publication fails.
    fn install_inventory_from_coordinator_with_limits(
        &mut self,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<ErasureReferenceV1, ErasureHostErrorV1> {
        let inventory = self.read_coordinator_inventory(limits)?;
        let mut query = SingleUseVerifiedInventoryQueryV1(Some(inventory));
        self.install_inventory_with_limits(&mut query, limits)
    }

    fn read_coordinator_inventory(
        &mut self,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<ErasureVerifiedInventoryV1, ErasureHostErrorV1> {
        let authority = self
            .authority
            .clone()
            .ok_or(ErasureHostErrorV1::AuthorizationDenied)?;
        let coordinator = self
            .coordinator
            .ok_or(ErasureHostErrorV1::AuthorizationDenied)?;
        let port =
            HostedCoordinatorPortV1::new(self.store.host_store(), authority.as_ref(), limits);
        let mut state_machine = ErasureCoordinatorStateMachineV1::new(port, coordinator);
        state_machine
            .verified_inventory_with_limits(limits)
            .map_err(map_erasure_error)
    }

    fn verify_current_inventory(
        &mut self,
        inventory: ErasureVerifiedInventoryV1,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<ErasureVerifiedInventoryV1, ErasureErrorV1> {
        let snapshot = self
            .store
            .host_store()
            .complete_erasure_inventory_snapshot_with_limits(limits)?;
        if snapshot.generation() == inventory.generation() {
            Ok(inventory)
        } else {
            Err(ErasureErrorV1::ProvenanceMissing)
        }
    }

    fn verify_published_inventory(
        &mut self,
        inventory: ErasureVerifiedInventoryV1,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<ErasureVerifiedInventoryV1, ErasureHostErrorV1> {
        self.verify_current_inventory(inventory, limits)
            .map_err(|error| {
                self.poison();
                map_erasure_error(error)
            })
    }

    /// Borrow the mutation-capable sender for the installed generation.
    ///
    /// A moved store baseline is re-installed first.
    ///
    /// # Errors
    /// Returns [`ErasureHostErrorV1::RecoveryUnavailable`] while closed without a
    /// re-install to make, when the re-install or the baseline question is
    /// refused as busy, and after a failure that poisoned the host. The call
    /// whose re-install failed returns the error of that failure.
    pub fn command_sender(&mut self) -> Result<ErasureCommandSenderV1<'_>, ErasureHostErrorV1> {
        let generation = self.current_generation()?;
        Ok(ErasureCommandSenderV1 {
            host: self,
            generation,
            #[cfg(target_os = "linux")]
            export_publications: None,
        })
    }

    /// Borrow the read-only sender for the installed generation.
    ///
    /// A moved store baseline is re-installed first.
    ///
    /// # Errors
    /// Returns [`ErasureHostErrorV1::RecoveryUnavailable`] while closed without a
    /// re-install to make, when the re-install or the baseline question is
    /// refused as busy, and after a failure that poisoned the host. The call
    /// whose re-install failed returns the error of that failure.
    pub fn read_sender(&mut self) -> Result<ErasureReadSenderV1<'_>, ErasureHostErrorV1> {
        let generation = self.current_generation()?;
        Ok(ErasureReadSenderV1 {
            host: self,
            generation,
        })
    }

    /// Run one closure on the Plugin trust policy registry of the owned store (ADR-061
    /// revision 8 decision 5).
    ///
    /// The receiver is the host, not the public command sender: the sender is what every holder
    /// of the host gets, and this method hands out the registry's `admit`, `rollback`,
    /// `provision` and `advance_policy`, so it is crate private and `CommunityEvaluationWorldV1`
    /// is its only caller. Like `with_scheduled_admission` it checks the generation before it
    /// runs the closure; the host has no sender generation, so it checks the one it has
    /// installed (a closed host is `RecoveryUnavailable`). The closure sees the registry only
    /// as the port, and the borrow cannot outlive it.
    ///
    /// # Errors
    /// Returns `RecoveryUnavailable` or `StaleGeneration` for a host that is not ready, and
    /// `AuthorizationDenied` for a Gateway store, which has no registry; the closure runs only
    /// on success.
    ///
    /// The in-crate use is the positive half (the `registry_facade` tests and the evaluation
    /// world); this doctest is the negative half, compiled outside the crate and only where
    /// the method exists.
    #[cfg_attr(
        all(target_os = "linux", feature = "local-admission-host"),
        doc = "\n```compile_fail,E0624\nfn probe(host: &mut pos_runtime::ErasureExecutionHostV1) {\n    \
               let _ = host.with_plugin_trust_registry(|_| ());\n}\n```"
    )]
    #[cfg(all(target_os = "linux", any(test, feature = "local-admission-host")))]
    pub(crate) fn with_plugin_trust_registry<T>(
        &mut self,
        operation: impl FnOnce(&mut dyn PluginTrustPolicyRegistryV1) -> T,
    ) -> Result<T, ErasureHostErrorV1> {
        self.ready_generation()
            .and_then(|generation| self.ensure_generation(generation))?;
        self.store.registry_store().map(operation)
    }

    fn ready_generation(&self) -> Result<ErasureReferenceV1, ErasureHostErrorV1> {
        self.ready_state().map(|(generation, _, _)| generation)
    }

    fn ready_state(
        &self,
    ) -> Result<(ErasureReferenceV1, usize, Arc<ErasureVerifiedInventoryV1>), ErasureHostErrorV1>
    {
        let HostStateV1::Ready {
            generation,
            maximum_requests,
            request_count,
        } = self.state
        else {
            return Err(ErasureHostErrorV1::RecoveryUnavailable);
        };
        if self.gate.inventory_generation() != Ok(generation) {
            return Err(ErasureHostErrorV1::RecoveryUnavailable);
        }
        let inventory = self.ready_inventory(generation, request_count)?;
        Ok((generation, maximum_requests, inventory))
    }

    fn ready_inventory(
        &self,
        generation: ErasureReferenceV1,
        request_count: usize,
    ) -> Result<Arc<ErasureVerifiedInventoryV1>, ErasureHostErrorV1> {
        let inventory = self
            .inventory
            .as_ref()
            .filter(|inventory| inventory.generation() == generation)
            .cloned()
            .ok_or(ErasureHostErrorV1::RecoveryUnavailable)?;
        if inventory.request_count() != request_count {
            return Err(ErasureHostErrorV1::RecoveryUnavailable);
        }
        Ok(inventory)
    }

    fn check_generation(
        &mut self,
        expected: ErasureReferenceV1,
    ) -> Result<(ErasureReferenceV1, Arc<ErasureVerifiedInventoryV1>), ErasureHostErrorV1> {
        match self.ready_state() {
            Ok((current, _, inventory)) if current == expected => Ok((current, inventory)),
            Ok(_) => Err(ErasureHostErrorV1::StaleGeneration),
            Err(error) => {
                self.poison();
                Err(error)
            }
        }
    }

    fn ensure_generation(
        &mut self,
        expected: ErasureReferenceV1,
    ) -> Result<(), ErasureHostErrorV1> {
        self.check_generation(expected).map(|_| ())
    }

    fn ensure_generation_with_inventory(
        &mut self,
        expected: ErasureReferenceV1,
    ) -> Result<Arc<ErasureVerifiedInventoryV1>, ErasureHostErrorV1> {
        self.check_generation(expected)
            .map(|(_, inventory)| inventory)
    }

    fn with_store_fence<T>(
        &mut self,
        generation: ErasureReferenceV1,
        timeline: TimelineId,
        operation: ErasureProtectedOperationV1,
        mut effect: impl FnMut(&mut dyn ErasureHostStore) -> Result<T, CoreError>,
    ) -> Result<T, ErasureHostErrorV1> {
        self.ensure_generation(generation)?;
        let gate = Arc::clone(&self.gate);
        let mut result = None;
        let fence_result = {
            let mut fenced_effect = || {
                result = Some(effect(self.store.host_store()).map_store_error());
            };
            gate.with_fence(timeline, operation, &mut fenced_effect)
                .map_err(ErasureHostErrorV1::from)
        };
        fence_result?;
        result.unwrap_or(Err(ErasureHostErrorV1::RecoveryUnavailable))
    }

    /// Publish a verified inventory after enforcing deployment recovery ceilings.
    ///
    /// # Errors
    /// Returns a closed recovery error when the candidate cannot be published.
    fn publish_inventory_with_limits(
        &mut self,
        inventory: ErasureVerifiedInventoryV1,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<ErasureReferenceV1, ErasureHostErrorV1> {
        let request_count = inventory.request_count();
        let retained_inventory = Arc::new(inventory);
        let publication = self
            .gate
            .install_verified_inventory(Arc::clone(&retained_inventory), limits)
            .map_err(ErasureHostErrorV1::from);
        #[cfg(test)]
        let publication = self.maybe_fail_inventory_publication(publication);
        let generation = match publication {
            Ok(generation) => generation,
            Err(error) => {
                self.poison();
                return Err(error);
            }
        };
        self.inventory = Some(retained_inventory);
        self.authorization_cache = AuthorizationCacheV1::new();
        self.recovery_limits = limits;
        self.state = HostStateV1::Ready {
            generation,
            maximum_requests: limits.maximum_requests(),
            request_count,
        };
        Ok(generation)
    }

    #[cfg(test)]
    const fn maybe_fail_inventory_publication(
        &self,
        publication: Result<ErasureReferenceV1, ErasureHostErrorV1>,
    ) -> Result<ErasureReferenceV1, ErasureHostErrorV1> {
        if self.fail_inventory_publication {
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        } else {
            publication
        }
    }

    fn apply_root_topology_change(
        &mut self,
        candidate: Timeline,
        change: impl FnMut(
            &ErasureTopologyTransitionPermitV1,
            &mut dyn ErasureHostStore,
            &Timeline,
        ) -> Result<TopologyTransitionResultV1, CoreError>,
    ) -> Result<(Timeline, ErasureReferenceV1), ErasureHostErrorV1> {
        self.apply_unaffected_topology_change(None, move |_, _| Ok(candidate.clone()), change)
    }

    fn verify_unaffected_topology_candidate(
        &mut self,
        request_count: usize,
        limits: ErasureRecoveryLimitsV1,
        candidate: &TimelineMeta,
        current_inventory: &ErasureVerifiedInventoryV1,
    ) -> Result<ErasureVerifiedInventoryV1, ErasureErrorV1> {
        if request_count == 0 {
            let snapshot = self
                .store
                .host_store()
                .complete_erasure_inventory_snapshot_with_limits(limits)?;
            if snapshot.generation() != current_inventory.generation() {
                return Err(ErasureErrorV1::StaleGeneration);
            }
            let mut topology = snapshot.topology().to_vec();
            if let Err(index) = topology.binary_search(&candidate.id) {
                topology.insert(index, candidate.id);
            }
            let candidate_snapshot = ErasurePersistenceInventorySnapshotV1::new_with_limits(
                snapshot.request_heads().to_vec(),
                topology,
                limits,
            )?;
            return ErasureVerifiedEmptyInventoryQueryV1::new(candidate_snapshot)
                .verified_inventory_with_limits(limits);
        }
        let authority = self.authority.clone().ok_or(ErasureErrorV1::Unauthorized)?;
        let coordinator = self.coordinator.ok_or(ErasureErrorV1::Unauthorized)?;
        let candidate_inventory = {
            let port =
                HostedCoordinatorPortV1::new(self.store.host_store(), authority.as_ref(), limits)
                    .with_topology_candidate(candidate);
            let mut state_machine = ErasureCoordinatorStateMachineV1::new(port, coordinator);
            state_machine.verified_inventory_with_limits(limits)?
        };
        let current_durable_inventory = {
            let port =
                HostedCoordinatorPortV1::new(self.store.host_store(), authority.as_ref(), limits);
            let mut state_machine = ErasureCoordinatorStateMachineV1::new(port, coordinator);
            state_machine.verified_inventory_with_limits(limits)?
        };
        if current_durable_inventory.generation() != current_inventory.generation() {
            return Err(ErasureErrorV1::StaleGeneration);
        }
        Ok(candidate_inventory)
    }

    #[cfg(test)]
    fn rollback_unaffected_topology_timeline(
        &mut self,
        timeline: &Timeline,
        timeline_was_created: bool,
    ) -> Result<(), UnaffectedTopologyTransitionError> {
        if timeline_was_created
            && self
                .store
                .host_store()
                .delete_timeline(timeline.id())
                .is_err()
        {
            return Err(UnaffectedTopologyTransitionError::RollbackFailed);
        }
        Ok(())
    }

    fn prepare_unaffected_topology_transition<F>(
        &mut self,
        current_inventory: &ErasureVerifiedInventoryV1,
        preflight: &mut impl FnMut(
            &ErasureTopologyTransitionPermitV1,
            &mut dyn ErasureHostStore,
        ) -> Result<Timeline, ErasureHostErrorV1>,
        change: &mut F,
        permit: &ErasureTopologyTransitionPermitV1,
        limits: ErasureRecoveryLimitsV1,
        candidate_verification: &mut CandidateInventoryVerificationV1,
    ) -> Result<
        (ErasureVerifiedInventoryV1, TopologyTransitionResultV1),
        UnaffectedTopologyTransitionError,
    >
    where
        F: FnMut(
            &ErasureTopologyTransitionPermitV1,
            &mut dyn ErasureHostStore,
            &Timeline,
        ) -> Result<TopologyTransitionResultV1, CoreError>,
    {
        let request_count = current_inventory.request_count();
        let candidate_timeline = preflight(permit, self.store.host_store())
            .map_err(UnaffectedTopologyTransitionError::Host)?;
        let candidate = match self.verify_unaffected_topology_candidate(
            request_count,
            limits,
            &candidate_timeline.meta,
            current_inventory,
        ) {
            Ok(candidate) => {
                *candidate_verification = CandidateInventoryVerificationV1::Verified;
                candidate
            }
            Err(error) => return Err(self.verification_failure(error)),
        };
        current_inventory
            .validate_frozen_membership_successor(&candidate)
            .map_err(UnaffectedTopologyTransitionError::Erasure)?;
        if request_count != 0 {
            match candidate.require_unaffected_topology(candidate_timeline.id()) {
                Ok(()) => {}
                Err(ErasureErrorV1::PolicyConflict) => {
                    return Err(UnaffectedTopologyTransitionError::RejectedAsAffected);
                }
                Err(error) => return Err(UnaffectedTopologyTransitionError::Erasure(error)),
            }
        }
        let transition = match change(permit, self.store.host_store(), &candidate_timeline) {
            Ok(transition) => transition,
            Err(error) => return Err(change_failure(&error)),
        };
        if transition.timeline.meta != candidate_timeline.meta {
            return Err(UnaffectedTopologyTransitionError::UncertainPersistence);
        }
        #[cfg(test)]
        if self.fail_inventory_publication {
            self.rollback_unaffected_topology_timeline(&transition.timeline, transition.created)?;
            return Err(UnaffectedTopologyTransitionError::Erasure(
                ErasureErrorV1::ProvenanceMissing,
            ));
        }
        Ok((candidate, transition))
    }

    fn require_unaffected_topology_preconditions(
        &self,
        inventory: &ErasureVerifiedInventoryV1,
        parent: Option<TimelineId>,
    ) -> Result<(), ErasureHostErrorV1> {
        if let Some(parent) = parent {
            inventory
                .require_unaffected_topology(parent)
                .map_err(map_erasure_error)?;
        }
        if inventory.request_count() != 0
            && (self.authority.is_none() || self.coordinator.is_none())
        {
            return Err(ErasureHostErrorV1::AuthorizationDenied);
        }
        Ok(())
    }

    fn apply_unaffected_topology_change(
        &mut self,
        parent: Option<TimelineId>,
        mut preflight: impl FnMut(
            &ErasureTopologyTransitionPermitV1,
            &mut dyn ErasureHostStore,
        ) -> Result<Timeline, ErasureHostErrorV1>,
        mut change: impl FnMut(
            &ErasureTopologyTransitionPermitV1,
            &mut dyn ErasureHostStore,
            &Timeline,
        ) -> Result<TopologyTransitionResultV1, CoreError>,
    ) -> Result<(Timeline, ErasureReferenceV1), ErasureHostErrorV1> {
        let (_generation, maximum_requests, inventory) = self.ready_state()?;
        self.require_unaffected_topology_preconditions(&inventory, parent)?;
        let limits = self.recovery_limits;
        let gate = Arc::clone(&self.gate);
        let mut transition_failure = None;
        let mut candidate_verification = CandidateInventoryVerificationV1::NotVerified;
        let mut fenced_preflight =
            |permit: &ErasureTopologyTransitionPermitV1, store: &mut dyn ErasureHostStore| {
                if let Some(parent) = parent {
                    store
                        .get_timeline_for_host_transition(permit, parent)
                        .map_store_error()?
                        .ok_or(ErasureHostErrorV1::RecoveryUnavailable)?;
                }
                preflight(permit, store)
            };
        let publication = {
            let mut fenced_transition = |permit: &ErasureTopologyTransitionPermitV1| match self
                .prepare_unaffected_topology_transition(
                    &inventory,
                    &mut fenced_preflight,
                    &mut change,
                    permit,
                    limits,
                    &mut candidate_verification,
                ) {
                Ok(result) => Ok(result),
                Err(
                    failure @ (UnaffectedTopologyTransitionError::Host(_)
                    | UnaffectedTopologyTransitionError::NeverBegan),
                ) => {
                    transition_failure = Some(failure);
                    Err(ErasureErrorV1::ProvenanceMissing)
                }
                Err(UnaffectedTopologyTransitionError::Erasure(error)) => {
                    transition_failure = Some(UnaffectedTopologyTransitionError::Erasure(error));
                    Err(error)
                }
                Err(UnaffectedTopologyTransitionError::RejectedAsAffected) => {
                    transition_failure =
                        Some(UnaffectedTopologyTransitionError::RejectedAsAffected);
                    Err(ErasureErrorV1::PolicyConflict)
                }
                Err(UnaffectedTopologyTransitionError::UncertainPersistence) => {
                    transition_failure =
                        Some(UnaffectedTopologyTransitionError::UncertainPersistence);
                    Err(ErasureErrorV1::ReceiptCommitFailed)
                }
                #[cfg(test)]
                Err(UnaffectedTopologyTransitionError::RollbackFailed) => {
                    transition_failure = Some(UnaffectedTopologyTransitionError::RollbackFailed);
                    Err(ErasureErrorV1::ReceiptCommitFailed)
                }
            };
            gate.install_from_verified_inventory_transition(&mut fenced_transition)
        };
        match publication {
            Ok((inventory, transition)) => {
                let inventory = self.verify_published_inventory(inventory, limits)?;
                let generation = self.install_ready_inventory(inventory, maximum_requests);
                self.recovery_limits = limits;
                Ok((transition.timeline, generation))
            }
            Err(publication_error) => match transition_failure {
                Some(UnaffectedTopologyTransitionError::Host(error)) => {
                    if candidate_verification == CandidateInventoryVerificationV1::Verified
                        && error == ErasureHostErrorV1::RecoveryUnavailable
                    {
                        self.poison();
                    }
                    Err(error)
                }
                Some(
                    failure @ (UnaffectedTopologyTransitionError::RejectedAsAffected
                    | UnaffectedTopologyTransitionError::NeverBegan),
                ) => Err(definite_refusal(failure)),
                Some(UnaffectedTopologyTransitionError::UncertainPersistence) => {
                    self.poison();
                    Err(ErasureHostErrorV1::AdapterFailure)
                }
                #[cfg(test)]
                Some(UnaffectedTopologyTransitionError::RollbackFailed) => {
                    self.poison();
                    Err(ErasureHostErrorV1::RecoveryUnavailable)
                }
                Some(UnaffectedTopologyTransitionError::Erasure(error)) => {
                    self.poison();
                    Err(map_erasure_error(error))
                }
                None => {
                    self.poison();
                    Err(publication_error.into())
                }
            },
        }
    }

    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn apply_fork_batch(
        &mut self,
        permit: &ErasureTopologyTransitionPermitV1,
        admission: PreparedErasureForkBatchV1,
    ) -> Result<(Timeline, ErasureVerifiedInventoryV1), ErasureHostErrorV1> {
        let (current_generation, _, current_inventory) = self.ready_state()?;
        let expected_generation = admission.expected_inventory_generation();
        let successor = admission.successor_inventory().clone();
        let successor_generation = successor.generation();
        if current_generation != expected_generation && current_generation != successor_generation {
            return Err(ErasureHostErrorV1::StaleGeneration);
        }
        let child = Timeline::new(admission.child().clone());
        let outcome = self
            .store
            .host_store()
            .commit_fork_admission(permit, admission)
            .map_err(map_erasure_error)?;
        match (current_generation == expected_generation, outcome) {
            (true, ErasureCasOutcomeV1::Applied) => Ok((child, successor)),
            (false, ErasureCasOutcomeV1::ExactRetry) => Ok((child, (*current_inventory).clone())),
            (true, ErasureCasOutcomeV1::ExactRetry) | (false, ErasureCasOutcomeV1::Applied) => {
                self.poison();
                Err(ErasureHostErrorV1::RecoveryUnavailable)
            }
        }
    }

    fn apply_identified_fork(
        &mut self,
        operation: ErasureReferenceV1,
        parent: TimelineId,
        at_seq: Seq,
        name: &str,
    ) -> Result<(Timeline, ErasureReferenceV1), ErasureHostErrorV1> {
        let (current_generation, maximum_requests, current_inventory) = self.ready_state()?;
        let authority = self
            .authority
            .clone()
            .ok_or(ErasureHostErrorV1::AuthorizationDenied)?;
        let coordinator = self
            .coordinator
            .ok_or(ErasureHostErrorV1::AuthorizationDenied)?;
        let input = IdentifiedForkContext {
            operation,
            parent,
            at_seq,
            name,
            current_generation,
            maximum_requests,
            current_inventory: &current_inventory,
            authority: authority.as_ref(),
            coordinator,
        };
        self.apply_identified_fork_with_recovery(&input)
    }

    fn apply_identified_fork_with_recovery(
        &mut self,
        input: &IdentifiedForkContext<'_>,
    ) -> Result<(Timeline, ErasureReferenceV1), ErasureHostErrorV1> {
        let gate = Arc::clone(&self.gate);
        let mut transition_failure = None;
        let publication = {
            let mut fenced_transition = |permit: &ErasureTopologyTransitionPermitV1| {
                let (child, recovered) = match self.recover_identified_fork_child(permit, input) {
                    Ok(result) => result,
                    Err(error) => {
                        transition_failure = Some(TransitionFailureV1::Host(error));
                        return Err(ErasureErrorV1::ProvenanceMissing);
                    }
                };
                let transition = IdentifiedForkTransitionInput {
                    context: *input,
                    child: &child,
                    recovered,
                };
                let result = self.run_identified_fork_transition(&transition, permit);
                if let Err(error) = result {
                    if transition_failure.is_none() {
                        transition_failure = Some(TransitionFailureV1::ErasureBeforeCommit(error));
                    }
                }
                result
            };
            gate.install_from_verified_inventory_transition(&mut fenced_transition)
        };
        match publication {
            Ok((inventory, timeline)) => {
                let generation = self.install_ready_inventory(inventory, input.maximum_requests);
                Ok((timeline, generation))
            }
            Err(error) => Err(self.handle_transition_failure(
                transition_failure,
                error.into(),
                self.recovery_limits,
            )),
        }
    }

    fn recover_identified_fork_child(
        &mut self,
        permit: &ErasureTopologyTransitionPermitV1,
        input: &IdentifiedForkContext<'_>,
    ) -> Result<(TimelineMeta, Option<ErasureForkRecoveryV1>), ErasureHostErrorV1> {
        let recovered = match self
            .store
            .host_store()
            .recover_fork_admission(input.operation, input.current_inventory)
        {
            Ok(recovered) => recovered,
            Err(ErasureErrorV1::StaleGeneration) => {
                return Err(ErasureHostErrorV1::StaleGeneration);
            }
            Err(error) => {
                self.poison();
                return Err(map_erasure_error(error));
            }
        };
        if let Some(recovered_child) = recovered.as_ref().map(ErasureForkRecoveryV1::child) {
            if recovered_child.mode != TimelineMode::Historical
                || recovered_child.name.as_deref() != Some(input.name)
                || recovered_child.fork_point != Some((input.parent, input.at_seq))
            {
                return Err(ErasureHostErrorV1::Conflict);
            }
        }
        let parent_owner = if let Some(parent) = self
            .store
            .host_store()
            .get_timeline_for_host_transition(permit, input.parent)
            .map_store_error()?
        {
            parent.meta.owner
        } else {
            let (_, _, inventory) = self.ready_state()?;
            if inventory.request_count() != 0 {
                return Err(ErasureHostErrorV1::Conflict);
            }
            return Err(ErasureHostErrorV1::RecoveryUnavailable);
        };
        let child = match recovered.as_ref().map(ErasureForkRecoveryV1::child) {
            Some(recovered_child) if recovered_child.owner == parent_owner => {
                recovered_child.clone()
            }
            Some(_) => return Err(ErasureHostErrorV1::Conflict),
            None => TimelineMeta {
                id: TimelineId::new(),
                mode: TimelineMode::Historical,
                name: Some(input.name.to_owned()),
                owner: parent_owner,
                fork_point: Some((input.parent, input.at_seq)),
            },
        };
        Ok((child, recovered))
    }

    fn run_identified_fork_transition(
        &mut self,
        input: &IdentifiedForkTransitionInput<'_>,
        permit: &ErasureTopologyTransitionPermitV1,
    ) -> Result<(ErasureVerifiedInventoryV1, Timeline), ErasureErrorV1> {
        self.host_authority_view().and_then(|view| {
            if let Some(recovered) = input.recovered.as_ref() {
                return Self::recover_identified_fork(&view, input, recovered);
            }
            self.prepare_identified_fork(&view, input, permit)
        })
    }

    /// The read-only authority view of this ready host's current store
    /// snapshot: the same view the host passes into every authority method
    /// (ADR-136 companion §2.6).
    ///
    /// Only the host builds a view, so a caller can evaluate an authority
    /// over the store's real evidence but can never hand it fabricated
    /// evidence.
    ///
    /// # Errors
    /// Returns [`ErasureHostErrorV1::RecoveryUnavailable`] for a host that is
    /// not ready, or the payload-free error of an unreadable snapshot.
    pub fn authority_view(
        &mut self,
    ) -> Result<impl ErasureAuthorityReadViewV1 + use<>, ErasureHostErrorV1> {
        self.ready_state()
            .and_then(|_| self.host_authority_view().map_err(map_erasure_error))
    }

    /// The read-only authority view of the current store snapshot, for an
    /// authority call made outside the coordinator port.
    fn host_authority_view(&mut self) -> Result<HostAuthorityViewV1<'static>, ErasureErrorV1> {
        let maximum_requests = self.recovery_limits.maximum_requests();
        let inventory = self.inventory.clone();
        self.store
            .host_store()
            .erasure_authority_snapshot_with_limits(self.recovery_limits, &[])
            .map(|snapshot| {
                HostAuthorityViewV1::detached(ErasureAuthoritySnapshotViewV1::new(
                    snapshot,
                    maximum_requests,
                    inventory,
                ))
            })
    }

    fn recover_identified_fork(
        view: &dyn ErasureAuthorityReadViewV1,
        input: &IdentifiedForkTransitionInput<'_>,
        recovered: &ErasureForkRecoveryV1,
    ) -> Result<(ErasureVerifiedInventoryV1, Timeline), ErasureErrorV1> {
        let recovered_child = recovered.child();
        if recovered_child.mode != input.child.mode
            || recovered_child.name != input.child.name
            || recovered_child.owner != input.child.owner
            || recovered_child.fork_point != input.child.fork_point
        {
            return Err(ErasureErrorV1::PolicyConflict);
        }
        let retry_child = recovered_child.clone();
        let child_scope = input.context.authority.resolve_fork_child_scope(
            view,
            input.context.parent,
            &retry_child,
        )?;
        if child_scope != recovered.child_scope() {
            return Err(ErasureErrorV1::PolicyConflict);
        }
        let retry_input = ErasureForkAdmissionInputV1 {
            operation: input.context.operation,
            expected_inventory_generation: recovered.expected_inventory_generation(),
            child_scope,
            child: retry_child,
        };
        let stale_error = |error| {
            if input.context.current_generation == recovered.successor_generation() {
                error
            } else {
                ErasureErrorV1::StaleGeneration
            }
        };
        let requirements = input
            .context
            .current_inventory
            .fork_retry_scope_requirements(
                input.context.parent,
                recovered_child.id,
                recovered.child_scope(),
            )
            .map_err(stale_error)?;
        for requirement in requirements {
            let requirement = requirement.map_err(stale_error)?;
            let extension = input.context.authority.resolve_fork_scope_extension(
                view,
                requirement.requirement(),
                &retry_input,
            )?;
            if extension != *requirement.extension() {
                return Err(ErasureErrorV1::PolicyConflict);
            }
        }
        Ok((
            input.context.current_inventory.clone(),
            Timeline::new(recovered_child.clone()),
        ))
    }

    /// Prepare every ERSE1 admission of one fork and commit them in one batch.
    ///
    /// `view` is read once and stays fixed for the whole fork transition. That
    /// meets the "read after every durable write" contract: the loop only
    /// prepares (`prepare_fork_admission` returns an uncommitted mutation),
    /// and the one durable write is `commit_fork_admission` after it, bound to
    /// the transition's expected inventory generation.
    fn prepare_identified_fork(
        &mut self,
        view: &dyn ErasureAuthorityReadViewV1,
        input: &IdentifiedForkTransitionInput<'_>,
        permit: &ErasureTopologyTransitionPermitV1,
    ) -> Result<(ErasureVerifiedInventoryV1, Timeline), ErasureErrorV1> {
        let requirements = input
            .context
            .current_inventory
            .fork_scope_requirements(input.context.parent)?;
        let child_scope = input.context.authority.resolve_fork_child_scope(
            view,
            input.context.parent,
            input.child,
        )?;
        let admission_input = ErasureForkAdmissionInputV1 {
            operation: input.context.operation,
            expected_inventory_generation: input.context.current_generation,
            child_scope,
            child: input.child.clone(),
        };
        let admissions = {
            let port = HostedCoordinatorPortV1::new(
                self.store.host_store(),
                input.context.authority,
                self.recovery_limits,
            );
            let mut state_machine =
                ErasureCoordinatorStateMachineV1::new(port, input.context.coordinator);
            requirements
                .into_iter()
                .map(|requirement| {
                    input
                        .context
                        .authority
                        .resolve_fork_scope_extension(view, requirement, &admission_input)
                        .and_then(|extension| {
                            state_machine.prepare_fork_admission(
                                requirement.request(),
                                extension,
                                admission_input.clone(),
                            )
                        })
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        let batch = input
            .context
            .current_inventory
            .clone()
            .prepare_fork_batch(admission_input, admissions)?;
        let successor = batch.successor_inventory().clone();
        match self
            .store
            .host_store()
            .commit_fork_admission(permit, batch)?
        {
            ErasureCasOutcomeV1::Applied => Ok((successor, Timeline::new(input.child.clone()))),
            ErasureCasOutcomeV1::ExactRetry => Err(ErasureErrorV1::ReceiptCommitFailed),
        }
    }

    fn apply_coordinator_transition<T>(
        &mut self,
        mut transition: impl FnMut(
            &mut ErasureCoordinatorStateMachineV1<HostedCoordinatorPortV1<'_>>,
        ) -> Result<T, ErasureErrorV1>,
    ) -> Result<(T, ErasureReferenceV1), ErasureHostErrorV1> {
        let (_, maximum_requests, installed) = self.ready_state()?;
        let limits = self.recovery_limits;
        let authority = self
            .authority
            .clone()
            .ok_or(ErasureHostErrorV1::AuthorizationDenied)?;
        let coordinator = self
            .coordinator
            .ok_or(ErasureHostErrorV1::AuthorizationDenied)?;
        let gate = Arc::clone(&self.gate);
        let mut transition_failure = None;
        let publication = {
            let mut fenced_transition = |_permit: &ErasureTopologyTransitionPermitV1| {
                let port = HostedCoordinatorPortV1::new(
                    self.store.host_store(),
                    authority.as_ref(),
                    limits,
                )
                .with_verified_inventory(Arc::clone(&installed));
                let mut state_machine = ErasureCoordinatorStateMachineV1::new(port, coordinator);
                match transition(&mut state_machine).and_then(|result| {
                    state_machine
                        .verified_inventory_with_limits(limits)
                        .map(|inventory| (result, inventory))
                }) {
                    Ok((result, inventory)) => Ok((inventory, result)),
                    Err(error) => {
                        transition_failure = Some(TransitionFailureV1::Erasure(error));
                        Err(error)
                    }
                }
            };
            gate.install_from_verified_inventory_transition(&mut fenced_transition)
        };
        let (inventory, result) = match publication {
            Ok(publication) => publication,
            Err(error) => {
                return Err(self.handle_transition_failure(
                    transition_failure,
                    error.into(),
                    limits,
                ));
            }
        };
        let generation = self.install_ready_inventory(inventory, maximum_requests);
        Ok((result, generation))
    }

    fn install_ready_inventory(
        &mut self,
        inventory: ErasureVerifiedInventoryV1,
        maximum_requests: usize,
    ) -> ErasureReferenceV1 {
        let generation = inventory.generation();
        let request_count = inventory.request_count();
        self.inventory = Some(Arc::new(inventory));
        self.state = HostStateV1::Ready {
            generation,
            maximum_requests,
            request_count,
        };
        generation
    }

    fn handle_transition_failure(
        &mut self,
        transition_failure: Option<TransitionFailureV1>,
        publication_error: ErasureHostErrorV1,
        limits: ErasureRecoveryLimitsV1,
    ) -> ErasureHostErrorV1 {
        let mapped = map_transition_failure(transition_failure, publication_error);
        if self.preserves_transition_failure(transition_failure, limits) {
            return mapped;
        }
        self.poison();
        mapped
    }

    fn preserves_transition_failure(
        &mut self,
        transition_failure: Option<TransitionFailureV1>,
        limits: ErasureRecoveryLimitsV1,
    ) -> bool {
        match transition_failure {
            Some(
                TransitionFailureV1::Host(ErasureHostErrorV1::StaleGeneration)
                | TransitionFailureV1::ErasureBeforeCommit(ErasureErrorV1::StaleGeneration),
            ) => self
                .install_inventory_from_coordinator_with_limits(limits)
                .is_ok(),
            Some(TransitionFailureV1::Host(_)) => true,
            Some(TransitionFailureV1::ErasureBeforeCommit(error))
                if is_non_poisoning_transition_error(error) =>
            {
                true
            }
            Some(TransitionFailureV1::Erasure(error))
                if is_non_poisoning_transition_error(error) =>
            {
                self.install_inventory_from_coordinator_with_limits(limits)
                    .is_ok()
            }
            _ => false,
        }
    }

    fn apply_coordinator_command(
        &mut self,
        command: &HostedCoordinatorCommandV1,
    ) -> Result<(ErasureStateV1, ErasureReferenceV1), ErasureHostErrorV1> {
        self.apply_coordinator_transition(|state_machine| command.clone().execute(state_machine))
    }

    fn apply_finalize_command(
        &mut self,
        request: ErasureReferenceV1,
        input: &ErasureReceiptInputV1,
    ) -> Result<(ErasureReceiptV1, ErasureReferenceV1), ErasureHostErrorV1> {
        self.apply_coordinator_transition(|state_machine| {
            state_machine.finalize(request, input.clone())
        })
    }

    /// Recover a new store only when its complete durable request set is empty.
    ///
    /// # Errors
    /// A non-empty request set, failed adapter snapshot, or rejected gate
    /// binding fails closed. Production recovery for a non-empty set enters
    /// through [`Self::open_with_authority`].
    #[cfg(test)]
    fn recover_verified_empty(
        store: Box<HostStoreObjectV1>,
        maximum_requests: usize,
    ) -> Result<Self, ErasureHostErrorV1> {
        Self::recover_verified_empty_with_limits(
            store,
            Self::legacy_recovery_limits(maximum_requests)?,
        )
    }

    /// Recover one exclusively owned store under deployment recovery ceilings.
    ///
    /// # Errors
    /// Returns a closed adapter or recovery error before host publication.
    fn recover_verified_empty_with_limits(
        mut store: Box<HostStoreObjectV1>,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        let inventory = store
            .complete_erasure_inventory_snapshot_with_limits(limits)
            .and_then(|snapshot| {
                ErasureVerifiedEmptyInventoryQueryV1::new(snapshot)
                    .verified_inventory_with_limits(limits)
            })
            .map_err(|_| ErasureHostErrorV1::RecoveryUnavailable)?;
        let mut query = SingleUseVerifiedInventoryQueryV1(Some(inventory));
        Self::recover_from_verified_query_with_limits(store, &mut query, limits)
    }

    /// Recover a store from one complete, independently verified inventory.
    ///
    /// The host compares the opaque inventory generation with a fresh complete
    /// snapshot from the exact store it owns before publishing the gate or
    /// granting a sender. A stale, omitted, or cross-store query therefore
    /// leaves the host permanently closed.
    ///
    /// # Errors
    /// Returns a closed recovery or adapter error when gate binding, inventory
    /// verification, current-store matching, or publication fails.
    #[cfg(test)]
    fn recover_from_verified_query<Q: ErasureVerifiedInventoryQueryV1 + ?Sized>(
        store: Box<HostStoreObjectV1>,
        query: &mut Q,
        maximum_requests: usize,
    ) -> Result<Self, ErasureHostErrorV1> {
        Self::recover_from_verified_query_with_limits(
            store,
            query,
            Self::legacy_recovery_limits(maximum_requests)?,
        )
    }

    /// Recover one store from a verified query under deployment recovery ceilings.
    ///
    /// # Errors
    /// Returns a closed adapter or recovery error before host publication.
    fn recover_from_verified_query_with_limits<Q: ErasureVerifiedInventoryQueryV1 + ?Sized>(
        store: Box<HostStoreObjectV1>,
        query: &mut Q,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        let mut host = Self::new_closed(store)?;
        host.install_inventory_with_limits(query, limits)?;
        Ok(host)
    }

    /// Recover a Gateway-capable store only when its durable request set is empty.
    ///
    /// # Errors
    /// A non-empty request set, failed adapter snapshot, or rejected gate
    /// binding fails closed.
    #[cfg(test)]
    fn recover_verified_empty_gateway(
        store: Box<dyn ErasureGatewayHostStore>,
        maximum_requests: usize,
    ) -> Result<Self, ErasureHostErrorV1> {
        Self::recover_verified_empty_gateway_with_limits(
            store,
            Self::legacy_recovery_limits(maximum_requests)?,
        )
    }

    /// Recover one Gateway store under deployment recovery ceilings.
    ///
    /// # Errors
    /// Returns a closed adapter or recovery error before host publication.
    fn recover_verified_empty_gateway_with_limits(
        mut store: Box<dyn ErasureGatewayHostStore>,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        let inventory = store
            .complete_erasure_inventory_snapshot_with_limits(limits)
            .and_then(|snapshot| {
                ErasureVerifiedEmptyInventoryQueryV1::new(snapshot)
                    .verified_inventory_with_limits(limits)
            })
            .map_err(|_| ErasureHostErrorV1::RecoveryUnavailable)?;
        let mut query = SingleUseVerifiedInventoryQueryV1(Some(inventory));
        Self::recover_gateway_from_verified_query_with_limits(store, &mut query, limits)
    }

    /// Recover a Gateway-capable store from one complete verified inventory.
    ///
    /// # Errors
    /// Returns a closed recovery or adapter error under the same current-store
    /// generation checks as [`Self::open_with_authority`].
    #[cfg(test)]
    fn recover_gateway_from_verified_query<Q: ErasureVerifiedInventoryQueryV1 + ?Sized>(
        store: Box<dyn ErasureGatewayHostStore>,
        query: &mut Q,
        maximum_requests: usize,
    ) -> Result<Self, ErasureHostErrorV1> {
        Self::recover_gateway_from_verified_query_with_limits(
            store,
            query,
            Self::legacy_recovery_limits(maximum_requests)?,
        )
    }

    /// Recover one Gateway store from a verified query under deployment ceilings.
    ///
    /// # Errors
    /// Returns a closed adapter or recovery error before host publication.
    fn recover_gateway_from_verified_query_with_limits<
        Q: ErasureVerifiedInventoryQueryV1 + ?Sized,
    >(
        store: Box<dyn ErasureGatewayHostStore>,
        query: &mut Q,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        let mut host = Self::new_gateway_closed(store)?;
        host.install_inventory_with_limits(query, limits)?;
        Ok(host)
    }
}

/// Mutation-capable, generation-bound host sender.
pub struct ErasureCommandSenderV1<'host> {
    host: &'host mut ErasureExecutionHostV1,
    generation: ErasureReferenceV1,
    /// The recipient-export publications this sender last scanned, by
    /// `ELXR1` target and keyed by the scope they were scanned for: one scan
    /// per scope and sender, so one per replay pass (ADR-138 §5).
    #[cfg(target_os = "linux")]
    export_publications: Option<local_owner::ExportPublicationsV1>,
}

impl ErasureCommandSenderV1<'_> {
    /// Fence one authorization decision on a single Timeline.
    ///
    /// This is single-Timeline on purpose. It evaluates caller-supplied
    /// authority and consent records and reads no stitched Fork content, so
    /// ancestor gating belongs to the gated reads that produced those records.
    fn with_authorization_fence<T>(
        &mut self,
        target_timeline: TimelineId,
        request: &AuthorizationRequestV1,
        mut effect: impl FnMut(&mut Self) -> T,
    ) -> Result<T, ErasureHostErrorV1> {
        let mut result = Err(ErasureHostErrorV1::RecoveryUnavailable);
        let mut authority_result = Ok(());
        let mut consent_result = Ok(());
        self.with_protected_effect_fence(
            target_timeline,
            ErasureProtectedOperationV1::Read,
            &mut |sender| {
                authority_result = sender.with_protected_effect_fence(
                    request.authority_timeline(),
                    ErasureProtectedOperationV1::Read,
                    &mut |sender| {
                        if let Some(consent_timeline) = request.consent_timeline() {
                            consent_result = sender.with_protected_effect_fence(
                                consent_timeline,
                                ErasureProtectedOperationV1::Read,
                                &mut |sender| result = Ok(effect(sender)),
                            );
                        } else {
                            result = Ok(effect(sender));
                        }
                    },
                );
            },
        )?;
        authority_result?;
        consent_result?;
        result
    }

    /// Cache one freshly evaluated active decision under the installed host
    /// generation and the resource, authority, and consent Timeline fences.
    ///
    /// The key is an opaque lookup handle. Callers cannot choose its generation
    /// or insert a decision made outside this protected host command.
    ///
    /// # Errors
    /// Returns a payload-free host error when either Timeline is unavailable.
    pub fn cache_authorization(
        &mut self,
        target_timeline: TimelineId,
        request: &AuthorizationRequestV1,
        authority: &PersistedAuthorityV1,
        registry: &AuthorityRegistrySnapshotV1,
    ) -> Result<Option<AuthorizationCacheKeyV1>, ErasureHostErrorV1> {
        self.with_authorization_fence(target_timeline, request, |sender| {
            let decision = AuthorityEvaluatorV1::authorize(request, authority.chain(), registry);
            sender.host.authorization_cache.insert_active(
                target_timeline,
                decision,
                request,
                authority,
                registry,
                sender.generation,
            )
        })
    }

    /// Return a cached decision only after a fresh evaluation inside the
    /// current host fence. A stale or denied entry is evicted before exposure.
    ///
    /// # Errors
    /// Returns a payload-free host error when either Timeline is unavailable.
    pub fn cached_authorization(
        &mut self,
        key: &AuthorizationCacheKeyV1,
        at_time: WallTime,
        at_position: Seq,
        request: &AuthorizationRequestV1,
        authority: &PersistedAuthorityV1,
        registry: &AuthorityRegistrySnapshotV1,
    ) -> Result<Option<AuthorizationDecisionV1>, ErasureHostErrorV1> {
        let result = self.with_authorization_fence(key.target_timeline(), request, |sender| {
            sender
                .host
                .authorization_cache
                .get(
                    key,
                    at_time,
                    at_position,
                    request,
                    authority,
                    registry,
                    sender.generation,
                )
                .cloned()
        });
        if result.is_err() {
            self.host.authorization_cache.evict(key);
        }
        result
    }

    /// Evict all cached decisions derived from a revoked grant, including
    /// decisions reached through descendant delegations.
    pub fn invalidate_cached_grant(&mut self, grant_id: Hash) -> usize {
        self.host.authorization_cache.invalidate_grant(grant_id)
    }

    /// Evict all cached decisions derived from a revoked consent reference.
    pub fn invalidate_cached_consent(&mut self, consent_reference: Hash) -> usize {
        self.host
            .authorization_cache
            .invalidate_consent(consent_reference)
    }

    /// Evict stale revocation epochs for one authority Timeline.
    pub fn retain_cached_revocation_epoch(
        &mut self,
        authority_timeline: TimelineId,
        current_epoch: u64,
    ) -> usize {
        self.host
            .authorization_cache
            .retain_revocation_epoch(authority_timeline, current_epoch)
    }

    fn apply_state_command(
        &mut self,
        command: &HostedCoordinatorCommandV1,
    ) -> Result<ErasureStateV1, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let (state, generation) = self.host.apply_coordinator_command(command)?;
        self.generation = generation;
        Ok(state)
    }

    fn apply_receipt_command(
        &mut self,
        request: ErasureReferenceV1,
        input: &ErasureReceiptInputV1,
    ) -> Result<ErasureReceiptV1, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let (receipt, generation) = self.host.apply_finalize_command(request, input)?;
        self.generation = generation;
        Ok(receipt)
    }

    /// Run one protected effect while retaining the host's current Tick
    /// Boundary fence for its complete execution.
    ///
    /// Nested store and Plugin operations reauthorize against the same gate
    /// state without releasing the outer fence. The callback receives only
    /// this generation-bound sender, never the owned `EventStore` adapter.
    ///
    /// # Errors
    /// Returns a payload-free host error when this sender is stale or the
    /// protected operation is frozen or unavailable.
    pub fn with_protected_effect_fence(
        &mut self,
        timeline: TimelineId,
        operation: ErasureProtectedOperationV1,
        effect: &mut dyn FnMut(&mut Self),
    ) -> Result<(), ErasureHostErrorV1> {
        with_sender_protected_effect_fence(self, timeline, operation, effect)
    }

    /// Read one Timeline's metadata inside a larger host command fence.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn timeline(
        &mut self,
        timeline: TimelineId,
    ) -> Result<Option<Timeline>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        pos_core::EventStore::get_timeline(self.host.store.host_store_ref(), timeline)
            .map_store_error()
    }

    /// Read one Timeline's Logical Head inside a larger host command fence.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn logical_head(&mut self, timeline: TimelineId) -> Result<Seq, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation).and_then(|()| {
            self.host
                .store
                .host_store()
                .logical_head(timeline)
                .map_store_error()
        })
    }

    /// Read one Event by durable identifier inside a larger host command
    /// fence.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn event_by_id(
        &mut self,
        timeline: TimelineId,
        event: EventId,
    ) -> Result<Option<Event>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation).and_then(|()| {
            self.host
                .store
                .host_store()
                .read_event_by_id(timeline, event)
                .map_store_error()
        })
    }

    /// Create a root Timeline and publish its successor inventory generation.
    ///
    /// A new root is positively checked against the complete inventory before
    /// its successor generation is published. Active requests therefore remain
    /// safe when the new root is proven unaffected.
    ///
    /// # Errors
    /// Returns a payload-free host error. If persistence succeeds but successor
    /// publication fails, the host is poisoned and no further sender is issued.
    pub fn create_timeline(&mut self, name: &str) -> Result<Timeline, ErasureHostErrorV1> {
        self.create_root(TimelineMeta::root(name))
    }

    /// Create a root Timeline owned by `owner` and publish its successor
    /// inventory generation, exactly as [`Self::create_timeline`] does.
    ///
    /// The owner is recorded at creation (ADR-136 §1): a Local erasure of
    /// `owner` selects the root and every Fork of it that inherits the
    /// owner, while the root stays unaffected for a request frozen before it
    /// existed.
    ///
    /// # Errors
    /// Returns [`ErasureHostErrorV1::Conflict`] from the freeze of an
    /// erasure of `owner` until their person key is destroyed, else the
    /// payload-free host errors of [`Self::create_timeline`].
    pub fn create_owned_timeline(
        &mut self,
        name: &str,
        owner: EntityId,
    ) -> Result<Timeline, ErasureHostErrorV1> {
        self.create_root(TimelineMeta::root_owned(name, owner))
    }

    /// Create the root Timeline `id`, named `name` and owned by `owner`,
    /// and publish its successor inventory generation (ADR-141 P6).
    ///
    /// The root is positively checked as [`Self::create_owned_timeline`]
    /// checks a fresh root, so it is outside every request frozen before it
    /// existed. Unlike [`Self::open_root_timeline`] it never returns a
    /// recorded Timeline: when the store already holds `id` it refuses before
    /// the candidate is verified, publishes nothing and leaves the host and
    /// this sender usable.
    ///
    /// # Errors
    /// Returns [`ErasureHostErrorV1::Conflict`] when the store already holds
    /// `id`, else the errors of [`Self::create_owned_timeline`].
    pub fn create_owned_root_with_id(
        &mut self,
        id: TimelineId,
        name: &str,
        owner: EntityId,
    ) -> Result<Timeline, ErasureHostErrorV1> {
        let candidate = Timeline::new(TimelineMeta {
            id,
            mode: TimelineMode::Live,
            name: Some(name.to_owned()),
            owner: Some(owner),
            fork_point: None,
        });
        self.host
            .ensure_generation(self.generation)
            .and_then(|()| self.refuse_fenced_owner(owner))
            .and_then(|()| {
                self.host.apply_unaffected_topology_change(
                    None,
                    |permit, store| {
                        store
                            .get_timeline_for_host_transition(permit, id)
                            .map_store_error()
                            .and_then(|recorded| {
                                recorded.map_or_else(
                                    || Ok(candidate.clone()),
                                    |_| Err(ErasureHostErrorV1::Conflict),
                                )
                            })
                    },
                    |permit, store, candidate| {
                        store
                            .create_timeline_for_host_transition_with_meta(
                                permit,
                                candidate.meta.clone(),
                            )
                            .map(|timeline| TopologyTransitionResultV1 {
                                timeline,
                                #[cfg(test)]
                                created: true,
                            })
                    },
                )
            })
            .map(|(timeline, generation)| {
                self.generation = generation;
                timeline
            })
    }

    /// Create the fresh root `meta` through the positively checked root
    /// topology transition.
    fn create_root(&mut self, meta: TimelineMeta) -> Result<Timeline, ErasureHostErrorV1> {
        self.host
            .ensure_generation(self.generation)
            .and_then(|()| {
                meta.owner
                    .map_or(Ok(()), |owner| self.refuse_fenced_owner(owner))
            })?;
        let candidate = Timeline::new(meta);
        let (timeline, generation) =
            self.host
                .apply_root_topology_change(candidate, |permit, store, candidate| {
                    store
                        .create_timeline_for_host_transition_with_meta(
                            permit,
                            candidate.meta.clone(),
                        )
                        .map(|timeline| TopologyTransitionResultV1 {
                            timeline,
                            #[cfg(test)]
                            created: true,
                        })
                })?;
        self.generation = generation;
        Ok(timeline)
    }

    /// Whether the store records the Timeline `id` at all, by identity: the
    /// complete inventory this sender's generation installed lists every
    /// durable Timeline and Fork, whatever its erasure classification.
    ///
    /// The lookup is a bounded search of that inventory. It reveals only
    /// whether the identity exists, also for a Timeline a fence would refuse
    /// to read, and reads nothing of any Timeline.
    ///
    /// # Errors
    /// Returns a payload-free host error for a stale sender or an
    /// unavailable host.
    pub fn records_timeline(&mut self, id: TimelineId) -> Result<bool, ErasureHostErrorV1> {
        self.host
            .ensure_generation_with_inventory(self.generation)
            .map(|inventory| inventory.records_timeline(id))
    }

    /// Open the root Timeline `id`: create it, named `name`, when the store
    /// holds no Timeline `id`, else return the recorded one unchanged. Either
    /// way the successor inventory generation is published, exactly as
    /// [`Self::create_timeline`] publishes it.
    ///
    /// A host-owned record keeps a well-known identity this way: a client
    /// creates root Timelines only through [`Self::create_timeline`] and
    /// [`Self::create_owned_timeline`], whose identities are fresh, so it can
    /// never claim `id` first.
    ///
    /// # Errors
    /// Returns a payload-free host error. If persistence succeeds but successor
    /// publication fails, the host is poisoned and no further sender is issued.
    pub fn open_root_timeline(
        &mut self,
        id: TimelineId,
        name: &str,
    ) -> Result<Timeline, ErasureHostErrorV1> {
        self.host
            .ensure_generation(self.generation)
            .and_then(|()| {
                self.host.apply_unaffected_topology_change(
                    None,
                    |permit, store| {
                        store
                            .get_timeline_for_host_transition(permit, id)
                            .map_store_error()
                            .map(|recorded| {
                                recorded.unwrap_or_else(|| {
                                    Timeline::new(TimelineMeta {
                                        id,
                                        mode: TimelineMode::Live,
                                        name: Some(name.to_owned()),
                                        owner: None,
                                        fork_point: None,
                                    })
                                })
                            })
                    },
                    |permit, store, candidate| {
                        store
                            .get_timeline_for_host_transition(permit, id)
                            .and_then(|recorded| {
                                recorded.map_or_else(
                                    || {
                                        store
                                            .create_timeline_for_host_transition_with_meta(
                                                permit,
                                                candidate.meta.clone(),
                                            )
                                            .map(|timeline| TopologyTransitionResultV1 {
                                                timeline,
                                                #[cfg(test)]
                                                created: true,
                                            })
                                    },
                                    |timeline| {
                                        Ok(TopologyTransitionResultV1 {
                                            timeline,
                                            #[cfg(test)]
                                            created: false,
                                        })
                                    },
                                )
                            })
                    },
                )
            })
            .map(|(timeline, generation)| {
                self.generation = generation;
                timeline
            })
    }

    /// Initialize a ledger Timeline and its durable signing registry through
    /// the host-owned topology transition.
    ///
    /// # Errors
    /// Returns a payload-free host error and poisons the host if persistence
    /// succeeds but successor inventory publication fails.
    pub fn initialize_timeline_with_key_registry(
        &mut self,
        name: &str,
        expected_registry: &KeyRegistryStateV1,
    ) -> Result<Timeline, ErasureHostErrorV1> {
        let inventory = self
            .host
            .ensure_generation_with_inventory(self.generation)?;
        let (timeline, generation) = self.host.apply_unaffected_topology_change(
            None,
            |permit, store| {
                let existing = store
                    .find_timeline_by_name_for_host_transition(permit, name)
                    .map_store_error()?;
                if let Some(existing) = existing {
                    if inventory.request_count() != 0 {
                        inventory
                            .require_unaffected_topology(existing.id())
                            .map_err(map_erasure_error)?;
                    }
                    Ok(existing)
                } else {
                    Ok(Timeline::new(TimelineMeta::root(name)))
                }
            },
            |permit, store, candidate| {
                store.initialize_timeline_with_key_registry_for_host_transition_result_with_meta(
                    permit,
                    &candidate.meta,
                    expected_registry,
                )
            },
        )?;
        self.generation = generation;
        Ok(timeline)
    }

    /// Fork a Timeline and publish its successor inventory generation.
    ///
    /// An ordinary Fork is admitted only when the complete inventory proves
    /// that every active request is unaffected by that parent. A Fork which
    /// needs ERSE1 extensions must use the identified atomic admission seam.
    ///
    /// # Errors
    /// Returns a payload-free host error and fails closed if successor
    /// inventory publication cannot complete.
    pub fn fork_timeline(
        &mut self,
        parent: TimelineId,
        at_seq: Seq,
        name: &str,
    ) -> Result<Timeline, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let (timeline, generation) = self.host.apply_unaffected_topology_change(
            Some(parent),
            move |permit, store| {
                let parent_timeline = store
                    .get_timeline_for_host_transition(permit, parent)
                    .map_store_error()?
                    .ok_or(ErasureHostErrorV1::RecoveryUnavailable)?;
                Ok(Timeline::new(parent_timeline.meta.owner.map_or_else(
                    || TimelineMeta::forked_from(parent, at_seq, name),
                    |owner| TimelineMeta::forked_from_owned(parent, at_seq, name, owner),
                )))
            },
            |permit, store, candidate| {
                store
                    .fork_for_host_transition_with_meta(
                        permit,
                        parent,
                        at_seq,
                        candidate.meta.clone(),
                    )
                    .map(|timeline| TopologyTransitionResultV1 {
                        timeline,
                        #[cfg(test)]
                        created: true,
                    })
            },
        )?;
        self.generation = generation;
        Ok(timeline)
    }

    /// Create or exactly recover one identified Fork while atomically
    /// extending every applicable active erasure scope.
    ///
    /// The host derives the complete extension requirement set from its opaque
    /// verified inventory. Its configured authority Plugin resolves child
    /// scope and ERSE1 candidates, the core coordinator validates every
    /// candidate, and the adapter commits the child plus all extensions in one
    /// transaction before the successor fence becomes visible.
    ///
    /// # Errors
    /// Returns a payload-free authorization, lineage, scope, conflict,
    /// adapter, or recovery error. An uncertain commit/publication result
    /// permanently poisons this host instance.
    pub fn fork_timeline_identified(
        &mut self,
        operation: ErasureReferenceV1,
        parent: TimelineId,
        at_seq: Seq,
        name: &str,
    ) -> Result<Timeline, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let (timeline, generation) = self
            .host
            .apply_identified_fork(operation, parent, at_seq, name)?;
        self.generation = generation;
        Ok(timeline)
    }

    /// Commit a complete-set future-Fork batch and publish its successor fence.
    ///
    /// The adapter persists every required ERSE1 mutation and the child under
    /// one atomic boundary. The already verified successor inventory becomes
    /// visible before this method returns the child. Replaying the same batch
    /// after a lost reply returns the same child without another write.
    ///
    /// # Errors
    /// Returns a payload-free stale, conflict, recovery, or adapter error. A
    /// post-commit publication failure permanently poisons this host instance.
    #[cfg(test)]
    pub(crate) fn commit_fork_admission(
        &mut self,
        admission: &PreparedErasureForkBatchV1,
    ) -> Result<Timeline, ErasureHostErrorV1> {
        self.commit_fork_admission_impl(admission)
    }

    #[cfg(test)]
    fn commit_fork_admission_impl(
        &mut self,
        admission: &PreparedErasureForkBatchV1,
    ) -> Result<Timeline, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let gate = Arc::clone(&self.host.gate);
        let mut transition_failure = None;
        let publication = {
            let mut fenced_transition = |permit: &ErasureTopologyTransitionPermitV1| match self
                .host
                .apply_fork_batch(permit, admission.clone())
            {
                Ok((timeline, inventory)) => Ok((inventory, timeline)),
                Err(error) => {
                    transition_failure = Some(error);
                    Err(ErasureErrorV1::ProvenanceMissing)
                }
            };
            gate.install_from_verified_inventory_transition(&mut fenced_transition)
        };
        match (transition_failure, publication) {
            (Some(error), _) => Err(error),
            (None, Ok((inventory, timeline))) => {
                let generation = inventory.generation();
                let request_count = inventory.request_count();
                self.host.inventory = Some(Arc::new(inventory));
                self.host.state = HostStateV1::Ready {
                    generation,
                    maximum_requests: self.host.recovery_limits.maximum_requests(),
                    request_count,
                };
                self.generation = generation;
                Ok(timeline)
            }
            (None, Err(error)) => Err(error.into()),
        }
    }

    /// Authenticate and submit one erasure request through the host-owned
    /// coordinator and publish the successor complete inventory atomically.
    ///
    /// # Errors
    /// Returns a payload-free authorization, conflict, adapter, or recovery
    /// error and poisons an uncertain persistence/publication outcome.
    pub fn submit_erasure_request(
        &mut self,
        request: ErasureRequestV1,
        provenance: ErasureReferenceV1,
    ) -> Result<ErasureStateV1, ErasureHostErrorV1> {
        self.apply_state_command(&HostedCoordinatorCommandV1::submit(request, provenance))
    }

    /// The operator's admissions record, as it refuses a fresh request.
    fn operator_admission(&mut self) -> Result<(), LocalErasureSubmitErrorV1> {
        self.host
            .store
            .host_store()
            .erasure_admissions()
            .map_err(|_| LocalErasureSubmitErrorV1::Host(ErasureHostErrorV1::AdapterFailure))
            .and_then(|admissions| match admissions {
                ErasureAdmissionsStateV1::Open => Ok(()),
                ErasureAdmissionsStateV1::Closed => Err(LocalErasureSubmitErrorV1::OperatorClosed),
            })
    }

    /// Whether a fresh erasure request would be admitted at the moment, for
    /// the operator's status.
    ///
    /// # Errors
    /// Returns [`LocalErasureSubmitErrorV1::OperatorClosed`] while the
    /// operator's admissions record is closed,
    /// [`LocalErasureSubmitErrorV1::AdmissionsClosed`] once the installed
    /// TPS1 or the bundle has expired,
    /// [`LocalErasureSubmitErrorV1::Unserved`] on a host without a Local
    /// composition, and a payload-free host error for a stale sender or an
    /// unreadable record.
    pub fn local_erasure_admission(&mut self) -> Result<(), LocalErasureSubmitErrorV1> {
        let preparation = self
            .host
            .local_submission
            .as_ref()
            .map(|binding| Arc::clone(&binding.preparation))
            .ok_or(LocalErasureSubmitErrorV1::Unserved)?;
        self.host.ensure_generation(self.generation)?;
        self.operator_admission().and_then(|()| {
            preparation
                .submissions_open()
                .map_err(|_| LocalErasureSubmitErrorV1::AdmissionsClosed)
        })
    }

    /// Submit one Local erasure request (ADR-136 §6).
    ///
    /// The host derives the `erasure_id` from the Principal, the actor and
    /// the Idempotency-Key digest. The authority first authenticates the
    /// Principal and actor against the root grant at the current chain
    /// head, so a caller it would not admit learns nothing of any request
    /// or subject. A request with that id already installed then answers
    /// its state and its retained ELADM1 when its ELIDEM1 binds the same
    /// body, and is a conflict otherwise; this exact replay is answered even
    /// once new admissions have closed, since expiry and the operator's
    /// admissions record (#1408) close new admissions only. A fresh request
    /// needs the operator's record open and new admissions open, must pass the
    /// per-subject checks against the installed inventory, and the
    /// authority must find the closure within its bound; only then does the
    /// host retain its ERAZ1, ELSEL1, ELIDEM1 and ELADM1, build ERQ1 and
    /// submit it, and the authority re-checks all of it from its view. The
    /// ELADM1 binds the active bundle and the submission's execution-mode
    /// binding (owner decision D5 of 2026-11-18 on #1413); one a crash left
    /// before the ERQ1 committed is reused, so an `erasure_id` has one. A
    /// refused submission retains nothing.
    ///
    /// # Errors
    /// Returns [`LocalErasureSubmitErrorV1::Unserved`] on a host without a
    /// Local composition, [`LocalErasureSubmitErrorV1::OperatorClosed`]
    /// for a fresh request while the operator's admissions record is
    /// closed, [`LocalErasureSubmitErrorV1::AdmissionsClosed`]
    /// for a fresh request once the installed TPS1 or the bundle has
    /// expired, [`LocalErasureSubmitErrorV1::Concurrent`] while another
    /// request of the subject is pre-terminal or has an active attempt,
    /// unless that attempt, or the freeze of a request without one, pins a
    /// revoked bundle,
    /// [`LocalErasureSubmitErrorV1::QuotaExhausted`] once the subject's
    /// quota is used, [`LocalErasureSubmitErrorV1::ScopeTooLarge`] for a
    /// closure over its bound, and otherwise a payload-free host error: a
    /// host without a Local Principal record, and a Principal, actor or
    /// root grant the authority does not authorize at the chain head,
    /// refuse with [`ErasureHostErrorV1::AuthorizationDenied`]; an
    /// Idempotency-Key reused for another body, a retained-only scope, or a
    /// binding epoch of zero is a [`ErasureHostErrorV1::Conflict`]; an
    /// installed request without its ELADM1 is
    /// [`ErasureHostErrorV1::RecoveryUnavailable`]; and an admissions
    /// record that cannot be read refuses a fresh request with
    /// [`ErasureHostErrorV1::AdapterFailure`].
    pub fn submit_local_erasure(
        &mut self,
        submission: &LocalErasureSubmissionV1,
    ) -> Result<LocalErasureAdmittedV1, LocalErasureSubmitErrorV1> {
        let binding = self
            .host
            .local_submission
            .clone()
            .ok_or(LocalErasureSubmitErrorV1::Unserved)?;
        let (installed, records) = self
            .host
            .ensure_generation(self.generation)
            .and_then(|()| self.host.ready_state())
            .and_then(|(_, _, installed)| {
                self.host
                    .store
                    .host_store()
                    .load_authority(binding.principal_grant)
                    .map_err(|_| ErasureHostErrorV1::AuthorizationDenied)
                    .and_then(|authority| {
                        LocalSubmissionRecordsV1::prepare(submission, &binding, &authority)
                            .map_err(map_erasure_error)
                    })
                    .map(|records| (installed, records))
            })?;
        let limits = (
            self.host.recovery_limits.maximum_requests(),
            binding.store_request_reserve,
            records.actors,
        );
        let preparation = &binding.preparation;
        let request = &records.request;
        // The operator's admissions record (#1408). It is read here, before
        // the view borrows the host, and applied only after the exact-replay
        // check below, so a replay keeps its normal answer while admissions
        // are closed. A record that cannot be read fails closed for a fresh
        // request as `AdapterFailure`: of the existing host errors, it is
        // the payload-free error of an owned store adapter that failed,
        // which is exactly what happened; the request is not frozen,
        // conflicting or unauthorized, and the recovered inventory is still
        // sound. The Gateway answers it as a retryable `503`.
        let operator = self.operator_admission();
        // `Some` is the answer to an exact replay, with the policy its
        // installed ERQ1 pins; `None` admits a fresh request whose records
        // may now be retained.
        let replayed = self
            .with_local_view(Arc::clone(&installed), |view| {
                preparation.authenticate_submission(
                    view,
                    records.principal_ref,
                    submission.actor,
                )?;
                if let Some(state) = installed
                    .states()
                    .find(|state| state.request().reference() == request.reference())
                {
                    return Ok((state.request().provenance() == request.provenance())
                        .then(|| Some((state.state().clone(), state.request().policy())))
                        .ok_or(LocalErasureSubmitErrorV1::Host(
                            ErasureHostErrorV1::Conflict,
                        )));
                }
                if let Err(refusal) = operator {
                    return Ok(Err(refusal));
                }
                if preparation.submissions_open().is_err() {
                    return Ok(Err(LocalErasureSubmitErrorV1::AdmissionsClosed));
                }
                if let Err(refusal) = local_subject_admission(
                    view.verified_requests().into_iter(),
                    request.subject(),
                    limits,
                    |state| preparation.holds_subject(view, state),
                ) {
                    return Ok(Err(refusal.into()));
                }
                preparation
                    .submission_fits(view, submission.actor, submission.scope)
                    .map(|fits| {
                        fits.then_some(None)
                            .ok_or(LocalErasureSubmitErrorV1::ScopeTooLarge)
                    })
            })
            .map_err(LocalErasureSubmitErrorV1::from)
            .and_then(std::convert::identity)?;
        let retained = self.local_admission(request.reference())?;
        if let Some((state, policy)) = replayed {
            return retained
                .ok_or(LocalErasureSubmitErrorV1::Host(
                    ErasureHostErrorV1::RecoveryUnavailable,
                ))
                .map(|admission| LocalErasureAdmittedV1 {
                    erasure_id: records.erasure_id,
                    state,
                    policy,
                    admission,
                });
        }
        self.submit_fresh_local(submission, binding.trust, records, retained)
    }

    /// Retain the records of a fresh Local submission, with `retained`, the
    /// ELADM1 a crash left for it, or else a new one, and submit its ERQ1.
    fn submit_fresh_local(
        &mut self,
        submission: &LocalErasureSubmissionV1,
        trust: ErasureReferenceV1,
        records: LocalSubmissionRecordsV1,
        retained: Option<LocalErasureAdmissionV1>,
    ) -> Result<LocalErasureAdmittedV1, LocalErasureSubmitErrorV1> {
        let admission = retained.unwrap_or_else(|| LocalErasureAdmissionV1 {
            request: records.request.reference(),
            trust,
            mode_profile: submission.mode_profile,
            binding_epoch: submission.binding_epoch,
        });
        let eladm1 = admission
            .to_canonical_cbor()
            .map_err(|error| LocalErasureSubmitErrorV1::Host(map_erasure_error(error)))?;
        records
            .objects
            .iter()
            .chain(std::iter::once(&eladm1))
            .try_for_each(|object| {
                self.host
                    .store
                    .host_store()
                    .retain_erasure_object(object, ERASURE_RETAINED_OBJECT_MAX_BYTES_V1)
                    .map(drop)
            })
            .map_err(|error| LocalErasureSubmitErrorV1::Host(map_erasure_error(error)))?;
        let policy = records.request.policy();
        let provenance = records.request.provenance();
        self.submit_erasure_request(records.request, provenance)
            .map_err(LocalErasureSubmitErrorV1::Host)
            .map(|state| LocalErasureAdmittedV1 {
                erasure_id: records.erasure_id,
                state,
                policy,
                admission,
            })
    }

    /// The ELADM1 retained for `request`, if any. Only the host retains
    /// ELADM1 records, at most one per `erasure_id`, so the scan is bounded
    /// by the request-head limit. Every retained ELADM1 must decode: a
    /// record that does not may be this request's, so the read fails closed
    /// rather than treat it as absent and retain a second one. A corrupt
    /// ELADM1 is store corruption only the host can cause, and it closes
    /// every submission and every `getErasure` projection of the host until
    /// the store is repaired; recovery and the driver never read ELADM1.
    ///
    /// # Errors
    /// The payload-free error of a failed or over-limit read, and
    /// [`ErasureHostErrorV1::RecoveryUnavailable`] for a retained ELADM1
    /// that does not decode.
    pub(crate) fn local_admission(
        &mut self,
        request: ErasureReferenceV1,
    ) -> Result<Option<LocalErasureAdmissionV1>, ErasureHostErrorV1> {
        let maximum = self.host.recovery_limits.maximum_requests();
        self.host
            .store
            .host_store()
            .retained_erasure_objects(LOCAL_ERASURE_ADMISSION_TAG, maximum)
            .map_err(map_erasure_error)
            .and_then(|objects| {
                objects
                    .iter()
                    .map(|bytes| LocalErasureAdmissionV1::from_canonical_cbor(bytes))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| ErasureHostErrorV1::RecoveryUnavailable)
            })
            .map(|admissions| {
                admissions
                    .into_iter()
                    .find(|admission| admission.request == request)
            })
    }

    /// Prepare the access freeze of one Local erasure request (ADR-136 §5;
    /// owner decision Q11 on #1431).
    ///
    /// The Local authority recomputes the freeze the current snapshot admits.
    /// When it admits one, the result is
    /// [`LocalFreezePreparationV1::Sign`] with `CA(ERFA1-AUTH)`, the body a
    /// purpose-0 ELS1 must sign, and the host first retains the bundle,
    /// lineage-rule, installed TPS1 and bundle-signature records the freeze
    /// will reference. The signed ELS1 is then retained and named as the
    /// provenance of [`Self::freeze_access`]. A closure over its bound is
    /// [`LocalFreezePreparationV1::CommitsRejection`]: `freeze_access`
    /// commits it as `Rejected(ScopeInvalid)` under the request's own ERAZ1,
    /// without a signature, and nothing is retained.
    ///
    /// # Errors
    /// [`ErasureHostErrorV1::AuthorizationDenied`] on a host without a Local
    /// composition; otherwise the payload-free error of a freeze the
    /// authority would neither admit nor commit as a rejection.
    pub fn prepare_local_freeze(
        &mut self,
        request: ErasureReferenceV1,
    ) -> Result<LocalFreezePreparationV1, ErasureHostErrorV1> {
        self.local_freeze_preparation(request)
            .and_then(|(preparation, objects)| {
                objects
                    .iter()
                    .try_for_each(|object| {
                        self.host
                            .store
                            .host_store()
                            .retain_erasure_object(object, ERASURE_RETAINED_OBJECT_MAX_BYTES_V1)
                            .map(drop)
                    })
                    .map(|()| preparation)
                    .map_err(map_erasure_error)
            })
    }

    /// The freeze preparation of `request` on a fresh snapshot and the
    /// objects it retains, without retaining them: what
    /// [`Self::prepare_local_freeze`] retains, and what the Local signer
    /// re-derives before it signs a purpose-0 ELS1.
    pub(crate) fn local_freeze_preparation(
        &mut self,
        request: ErasureReferenceV1,
    ) -> Result<(LocalFreezePreparationV1, Vec<Vec<u8>>), ErasureHostErrorV1> {
        self.host
            .local_submission
            .clone()
            .ok_or(ErasureHostErrorV1::AuthorizationDenied)
            .and_then(|binding| {
                self.host
                    .ensure_generation(self.generation)
                    .and_then(|()| self.host.ready_state())
                    .and_then(|(_, _, installed)| {
                        self.with_local_view(installed, |view| {
                            binding.preparation.prepare_freeze(view, request)
                        })
                    })
            })
            .map(|prepared| {
                prepared.map_or(
                    (LocalFreezePreparationV1::CommitsRejection, Vec::new()),
                    |(digest, objects)| (LocalFreezePreparationV1::Sign(digest), objects),
                )
            })
    }

    /// Evaluate the Local authority's preparation seam over a view of the
    /// current store snapshot whose reads run inside this host command.
    fn with_local_view<T>(
        &mut self,
        installed: Arc<ErasureVerifiedInventoryV1>,
        evaluate: impl FnOnce(&dyn ErasureAuthorityReadViewV1) -> Result<T, ErasureErrorV1>,
    ) -> Result<T, ErasureHostErrorV1> {
        let limits = self.host.recovery_limits;
        let authority = self.host.authority.clone();
        authority
            .ok_or(ErasureErrorV1::Unauthorized)
            .and_then(|authority| {
                HostedCoordinatorPortV1::new(
                    self.host.store.host_store(),
                    authority.as_ref(),
                    limits,
                )
                .with_verified_inventory(installed)
                .authority_view()
                .and_then(|view| evaluate(&view))
            })
            .map_err(map_erasure_error)
    }

    /// Authenticate and persist an authorization decision through the
    /// host-owned coordinator, then publish its successor inventory atomically.
    ///
    /// # Errors
    /// Returns a payload-free authorization, conflict, adapter, or recovery
    /// error and poisons an uncertain persistence/publication outcome.
    pub fn authorize_erasure_request(
        &mut self,
        request: ErasureReferenceV1,
        provenance: ErasureReferenceV1,
    ) -> Result<ErasureStateV1, ErasureHostErrorV1> {
        self.apply_state_command(&HostedCoordinatorCommandV1::authorize(request, provenance))
    }

    /// Atomically persist an admitted access freeze and publish the successor
    /// complete inventory before any protected operation can reauthorize.
    ///
    /// Scope, applicability, Principal/capability, policy, trust, and evidence
    /// are resolved by the host's configured authority Plugin. The Plugin
    /// never receives the durable adapter; the core coordinator performs the
    /// CAS through the same store exclusively owned by this host.
    ///
    /// # Errors
    /// Returns a payload-free authorization, conflict, adapter, or recovery
    /// error. Any uncertain CAS/publication outcome permanently poisons this
    /// host instance.
    pub fn freeze_access(
        &mut self,
        request: ErasureReferenceV1,
        transition: &ErasureStateTransitionV1,
    ) -> Result<ErasureStateV1, ErasureHostErrorV1> {
        self.apply_state_command(&HostedCoordinatorCommandV1::freeze(
            request,
            transition.clone(),
        ))
    }

    /// Reject one submitted erasure request through the host-owned coordinator.
    ///
    /// Rejection is a pre-freeze lifecycle decision. The command remains
    /// generation-bound and publishes the successor inventory before returning
    /// the new state.
    ///
    /// # Errors
    /// Returns a payload-free authorization, conflict, adapter, or recovery
    /// error and poisons an uncertain persistence/publication outcome.
    pub fn reject_erasure_request(
        &mut self,
        request: ErasureReferenceV1,
        provenance: ErasureReferenceV1,
    ) -> Result<ErasureStateV1, ErasureHostErrorV1> {
        self.apply_state_command(&HostedCoordinatorCommandV1::reject(request, provenance))
    }

    /// Submit a corrected replacement for a previously rejected request.
    ///
    /// The correction provenance remains inside the coordinator command so the
    /// rejected predecessor and its authorization evidence are checked before
    /// any new ERQ1 state is persisted.
    ///
    /// # Errors
    /// Returns a payload-free authorization, conflict, adapter, or recovery
    /// error and poisons an uncertain persistence/publication outcome.
    pub fn submit_corrected_erasure_request(
        &mut self,
        request: ErasureRequestV1,
        correction: ErasureCorrectionProvenanceV1,
    ) -> Result<ErasureStateV1, ErasureHostErrorV1> {
        self.apply_state_command(&HostedCoordinatorCommandV1::submit_corrected(
            request, correction,
        ))
    }

    /// Admit and dispatch one durable destruction attempt.
    ///
    /// The coordinator persists the idempotent outbox admission before the
    /// authority Plugin receives the destruction commands. Exact retries remain
    /// available through the same generation-bound host sender.
    ///
    /// # Errors
    /// Returns a payload-free authorization, conflict, adapter, or recovery
    /// error and poisons an uncertain persistence/publication outcome.
    pub fn dispatch_erasure_destruction(
        &mut self,
        request: ErasureReferenceV1,
        admission: &ErasureRetryAdmissionV1,
    ) -> Result<ErasureStateV1, ErasureHostErrorV1> {
        self.apply_state_command(&HostedCoordinatorCommandV1::dispatch_attempt(
            request,
            admission.clone(),
        ))
    }

    /// Persist one owner acknowledgement for the active destruction attempt.
    ///
    /// The acknowledgement is checked against the recovered obligation and
    /// active attempt before the successor inventory is published.
    ///
    /// # Errors
    /// Returns a payload-free authorization, conflict, adapter, or recovery
    /// error and poisons an uncertain persistence/publication outcome.
    pub fn acknowledge_erasure(
        &mut self,
        request: ErasureReferenceV1,
        acknowledgement: ErasureAcknowledgementV1,
    ) -> Result<ErasureStateV1, ErasureHostErrorV1> {
        self.apply_state_command(&HostedCoordinatorCommandV1::acknowledge(
            request,
            acknowledgement,
        ))
    }

    /// Append one authenticated administrative recovery resolution.
    ///
    /// Resolution evidence is validated by the configured authority Plugin and
    /// committed through the same host-owned coordinator fence.
    ///
    /// # Errors
    /// Returns a payload-free authorization, conflict, adapter, or recovery
    /// error and poisons an uncertain persistence/publication outcome.
    pub fn resolve_erasure_administratively(
        &mut self,
        request: ErasureReferenceV1,
        resolution: &ErasureAdministrativeResolutionV1,
    ) -> Result<ErasureStateV1, ErasureHostErrorV1> {
        self.apply_state_command(&HostedCoordinatorCommandV1::administrative_resolution(
            request,
            resolution.clone(),
        ))
    }

    /// Commit and return one payload-free terminal ERC1 receipt.
    ///
    /// Receipt construction and admission stay inside the host-owned
    /// coordinator fence. The returned receipt is therefore derived from the
    /// successor inventory that was published for this sender generation.
    ///
    /// # Errors
    /// Returns a payload-free authorization, conflict, adapter, or recovery
    /// error and poisons an uncertain persistence/publication outcome.
    pub fn finalize_erasure_request(
        &mut self,
        request: ErasureReferenceV1,
        input: &ErasureReceiptInputV1,
    ) -> Result<ErasureReceiptV1, ErasureHostErrorV1> {
        self.apply_receipt_command(request, input)
    }

    /// The ERC1 [`Self::finalize_erasure_request`] would commit for `input`.
    ///
    /// Core builds it with finalize's own normalization over the installed
    /// generation's committed record, so a signer can sign the exact ERCB1
    /// that finalize later admits (ADR-136 §5 purpose 2). Byte equality holds
    /// only for an input finalize accepts: the preview runs no receipt
    /// admission, so the signer still learns from finalize whether the signed
    /// receipt was admitted.
    ///
    /// Nothing is admitted, written, retained or published. The read takes
    /// no transition fence: it relies on this sender's exclusive `&mut`
    /// borrow of the single-writer host, so no command can commit between
    /// its recovery and its result. A refused preview never poisons the host;
    /// like every sender command, the generation check still closes a host
    /// whose gate diverged from its installed inventory.
    ///
    /// # Errors
    /// Returns a payload-free stale-generation, authorization, conflict or
    /// recovery error.
    pub fn preview_erasure_receipt(
        &mut self,
        request: ErasureReferenceV1,
        input: &ErasureReceiptInputV1,
    ) -> Result<ErasureReceiptV1, ErasureHostErrorV1> {
        let limits = self.host.recovery_limits;
        let composition = self.host.authority.clone().zip(self.host.coordinator);
        self.host
            .ensure_generation_with_inventory(self.generation)
            .and_then(|installed| {
                composition
                    .ok_or(ErasureHostErrorV1::AuthorizationDenied)
                    .and_then(|(authority, coordinator)| {
                        let port = HostedCoordinatorPortV1::new(
                            self.host.store.host_store(),
                            authority.as_ref(),
                            limits,
                        )
                        .with_verified_inventory(installed);
                        ErasureCoordinatorStateMachineV1::new(port, coordinator)
                            .preview_receipt(request, input.clone())
                            .map_err(map_erasure_error)
                    })
            })
    }

    /// Recover the original durable Fork result after a lost reply or restart.
    ///
    /// This operation never allocates a child or writes ERSE1 evidence. A
    /// missing operation returns `None`; corrupt or incomplete adapter evidence
    /// fails closed through the recovery capability.
    ///
    /// # Errors
    /// Returns only payload-free host errors for stale sender state, corrupt
    /// durable evidence, or an unavailable adapter.
    pub fn recover_fork_admission(
        &mut self,
        operation: ErasureReferenceV1,
    ) -> Result<Option<ErasureForkRecoveryV1>, ErasureHostErrorV1> {
        self.recover_fork_admission_impl(operation)
    }

    /// Read the child Timeline named by the stored admission receipt of one
    /// Fork operation.
    ///
    /// The read consults only the receipt, so it answers after the parent or
    /// child has been frozen or erased and after a restart. A missing receipt
    /// returns `None`. A store error is returned payload-free and never
    /// poisons the host; the generation check poisons only a host that is
    /// already not ready.
    ///
    /// # Errors
    /// Returns a payload-free stale-generation, unready-host or adapter error.
    pub fn fork_admission_child(
        &mut self,
        operation: ErasureReferenceV1,
    ) -> Result<Option<TimelineId>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store_ref()
            .fork_admission_child(operation)
            .map_err(map_erasure_error)
    }

    fn recover_fork_admission_impl(
        &mut self,
        operation: ErasureReferenceV1,
    ) -> Result<Option<ErasureForkRecoveryV1>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let (_, _, inventory) = self.host.ready_state()?;
        match self
            .host
            .store
            .host_store()
            .recover_fork_admission(operation, &inventory)
        {
            Ok(result) => Ok(result),
            Err(ErasureErrorV1::StaleGeneration) => Err(ErasureHostErrorV1::StaleGeneration),
            Err(error) => {
                self.host.poison();
                Err(map_erasure_error(error))
            }
        }
    }

    /// Run one host-only ADR-021 scheduled-admission operation on the owned
    /// store.
    ///
    /// The closure receives the owned store only as
    /// [`crate::ScheduledAdmissionPortsV1`]: the admitted-batch,
    /// admission-fence, and authority-persistence ports. That view has no
    /// `EventStore` supertrait, so the closure cannot raw-append, create, or
    /// Fork a Timeline outside the fenced admission path, and the borrow
    /// cannot outlive the closure. Each adapter operation serializes under
    /// the store's own bound erasure fence. Adapter errors, including an
    /// unknown commit outcome, reach the caller unchanged.
    ///
    /// # Errors
    /// Returns a payload-free host error for a stale or unavailable sender.
    pub fn with_scheduled_admission<T>(
        &mut self,
        operation: impl FnOnce(&mut dyn crate::ScheduledAdmissionPortsV1) -> T,
    ) -> Result<T, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation).map(|()| {
            let ports: &mut dyn crate::ScheduledAdmissionPortsV1 = self.host.store.host_store();
            operation(ports)
        })
    }

    /// Run one counterfactual command on the owned store, inside the Fork's
    /// containment fence.
    ///
    /// The closure receives the owned store only as
    /// [`CounterfactualHostPortsV1`]: the counterfactual store, dependency and
    /// prefix ports plus two Event Store reads, with no raw append, Fork or
    /// Timeline creation. The borrow cannot outlive the closure, and `timeline`
    /// is the Fork Timeline the command writes. The closure's value is
    /// returned unchanged and never poisons the host; a panic poisons the host
    /// and then continues to unwind.
    ///
    /// # Errors
    /// Returns a payload-free host error for a stale or unavailable sender,
    /// `AccessFrozen` for a frozen Fork Timeline, and `RecoveryUnavailable`
    /// when containment cannot be established. The closure does not run in
    /// any of those cases.
    pub fn with_counterfactual_store<T>(
        &mut self,
        timeline: TimelineId,
        operation: impl FnOnce(&mut dyn CounterfactualHostPortsV1) -> T,
    ) -> Result<T, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let gate = Arc::clone(&self.host.gate);
        let lent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            gate.with_fence_value(timeline, ErasureProtectedOperationV1::Append, || {
                let ports: &mut dyn CounterfactualHostPortsV1 = self.host.store.host_store();
                operation(ports)
            })
        }));
        lent.unwrap_or_else(|payload| {
            self.host.poison();
            std::panic::resume_unwind(payload)
        })
        .map_err(ErasureHostErrorV1::from)
    }

    /// Run one Gateway revision operation (#304) on the owned store.
    ///
    /// The closure receives the owned store only as
    /// [`pos_core::GatewayRevisionPortV1`], so it can commit, load or erase
    /// Gateway-managed revisions and nothing else; the borrow cannot outlive
    /// the closure. Revisions live outside every Timeline, so no Timeline
    /// erasure fence applies; the sender's generation still must be current.
    /// On a host with a Local erasure composition, a commit of a subject
    /// that one of its erasure requests holds at or past the access freeze
    /// is refused with `SubjectFrozen`, and with `Unavailable` when that
    /// cannot be read.
    ///
    /// # Errors
    /// Returns a payload-free host error for a stale or unavailable sender.
    pub fn with_gateway_revisions<T>(
        &mut self,
        operation: impl FnOnce(&mut dyn pos_core::GatewayRevisionPortV1) -> T,
    ) -> Result<T, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation).map(|()| {
            let mut port = revision_fence::FencedRevisionPortV1::new(self);
            operation(&mut port)
        })
    }

    /// Run one export seal operation on the owned store.
    ///
    /// The closure receives the owned store only as
    /// [`pos_core::ExportSealPortV1`], and the borrow cannot outlive it. A
    /// seal is fenced as a revision is: no Timeline erasure fence applies, and
    /// a commit of a subject that an erasure request holds at or past the
    /// access freeze is refused with `SubjectFrozen`, and with `Unavailable`
    /// when that cannot be read.
    ///
    /// # Errors
    /// Returns a payload-free host error for a stale or unavailable sender.
    pub fn with_export_seals<T>(
        &mut self,
        operation: impl FnOnce(&mut dyn pos_core::ExportSealPortV1) -> T,
    ) -> Result<T, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation).map(|()| {
            let mut port = revision_fence::FencedRevisionPortV1::new(self);
            operation(&mut port)
        })
    }

    /// Append authoritative Events inside the installed erasure fence.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn append(
        &mut self,
        timeline: TimelineId,
        drafts: &[EventDraft],
    ) -> Result<Vec<Event>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .append(timeline, drafts)
            .map_store_error()
    }

    /// Persist a durable key-registry replacement inside one Timeline's
    /// protected-effect fence.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn save_key_registry(
        &mut self,
        timeline: TimelineId,
        registry: &KeyRegistryStateV1,
    ) -> Result<(), ErasureHostErrorV1> {
        self.host.with_store_fence(
            self.generation,
            timeline,
            ErasureProtectedOperationV1::Append,
            |store| store.save_key_registry(registry),
        )
    }

    /// Atomically recheck the durable signing registry and append its signed
    /// Event inside the same protected-effect fence.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn append_signed_authorized(
        &mut self,
        timeline: TimelineId,
        expected_registry: &KeyRegistryStateV1,
        create_event: &mut dyn FnMut(&KeyRegistryStateV1, Seq) -> Result<Event, CoreError>,
    ) -> Result<(), ErasureHostErrorV1> {
        self.host.with_store_fence(
            self.generation,
            timeline,
            ErasureProtectedOperationV1::Append,
            |store| store.append_signed_authorized(timeline, expected_registry, create_event),
        )
    }

    /// Finalize and commit a Timeline envelope signature inside the protected
    /// append fence and the store's registry transaction.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn append_timeline_signed_authorized(
        &mut self,
        timeline: TimelineId,
        expected_registry: &KeyRegistryStateV1,
        draft: &EventDraft,
        identity: pos_core::KeyIdentityV1,
        material_digest: pos_core::Hash,
        public_verification_key: pos_core::PublicKey,
        sign: &mut dyn FnMut(
            &mut KeyRegistryStateV1,
            &pos_core::TimelineEventEnvelopeV1,
            &pos_core::CanonicalBytes,
        ) -> Result<pos_core::Signature, CoreError>,
    ) -> Result<Event, ErasureHostErrorV1> {
        self.host.with_store_fence(
            self.generation,
            timeline,
            ErasureProtectedOperationV1::Append,
            |store| {
                store.append_timeline_signed_authorized(
                    timeline,
                    expected_registry,
                    draft.clone(),
                    identity,
                    material_digest,
                    public_verification_key,
                    sign,
                )
            },
        )
    }

    /// Persist the pending phase of signing-key destruction inside the
    /// ledger Timeline's protected-effect fence.
    ///
    /// # Errors
    /// Returns only payload-free host errors. A person key that has a resident
    /// key row is refused: it changes only together with that row.
    pub fn begin_key_registry_destruction(
        &mut self,
        timeline: TimelineId,
        request: KeyDestructionRequestV1,
    ) -> Result<(KeyDestructionBeginOutcomeV1, KeyRegistryStateV1), ErasureHostErrorV1> {
        self.host.with_store_fence(
            self.generation,
            timeline,
            ErasureProtectedOperationV1::Append,
            |store| store.begin_key_registry_destruction(request),
        )
    }

    /// Persist the final signing-key tombstone inside the ledger Timeline's
    /// protected-effect fence.
    ///
    /// # Errors
    /// Returns only payload-free host errors. A person key that has a resident
    /// key row is refused.
    pub fn complete_key_registry_destruction(
        &mut self,
        timeline: TimelineId,
        request: KeyDestructionRequestV1,
        deletion_receipt: Hash,
    ) -> Result<(KeyDestructionOutcomeV1, KeyRegistryStateV1), ErasureHostErrorV1> {
        self.host.with_store_fence(
            self.generation,
            timeline,
            ErasureProtectedOperationV1::Append,
            |store| store.complete_key_registry_destruction(request, deletion_receipt),
        )
    }

    /// Atomically append Events when they fit the owned-event ceiling.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn append_bounded(
        &mut self,
        timeline: TimelineId,
        drafts: &[EventDraft],
        maximum: u64,
    ) -> Result<Option<Vec<Event>>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .append_bounded(timeline, drafts, maximum)
            .map_store_error()
    }

    /// Append a consent revocation and its cleanup marker atomically.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn append_unshared_consent_revocation(
        &mut self,
        timeline: TimelineId,
        drafts: &[EventDraft],
        permit: ConsentAppendPermit,
        cleanup_scope: AppendDedupScope,
    ) -> Result<Vec<Event>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .append_unshared_consent_revocation(timeline, drafts, permit, cleanup_scope)
            .map_store_error()
    }

    /// Append an identified intent or return its exact prior admission.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn append_intent_or_duplicate_bounded(
        &mut self,
        timeline: TimelineId,
        identity: AppendIdentity,
        intent: AppendIntent,
        maximum: u64,
    ) -> Result<Option<AppendOrDuplicateOutcome>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .append_intent_or_duplicate_bounded(timeline, identity, intent, maximum)
            .map_store_error()
    }

    /// Remove one bounded batch of expired append identities.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn purge_expired_append_identities_bounded(
        &mut self,
        limit: NonZeroUsize,
    ) -> Result<PurgeOutcome, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .purge_expired_append_identities_bounded(limit)
            .map_store_error()
    }

    /// Remove one bounded batch of append identities for a revoked scope.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn remove_append_identities_bounded(
        &mut self,
        scope: AppendDedupScope,
        limit: NonZeroUsize,
    ) -> Result<PurgeOutcome, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .remove_append_identities_bounded(scope, limit)
            .map_store_error()
    }

    /// Return the next durable append-identity cleanup marker.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn pending_append_identity_cleanup(
        &mut self,
    ) -> Result<Option<AppendDedupScope>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .pending_append_identity_cleanup()
            .map_store_error()
    }

    /// Prepare minimized `OwnTracks` ingress through the owned Gateway store.
    ///
    /// The inner error is the store's final refusal of the sender.
    ///
    /// # Errors
    /// Returns a payload-free error when the sender is stale, the store lacks
    /// the Gateway capability set, or the store fails.
    pub fn prepare_owntracks_ingress(
        &mut self,
        input: OwnTracksIngressInputV1,
    ) -> Result<Result<PreparedOwnTracksIngressV1, LocationRefusalV1>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        location_answer(
            self.host
                .store
                .gateway_store()?
                .prepare_owntracks_ingress(input),
        )
    }

    /// Admit one minimized geographic observation inside the erasure fence.
    ///
    /// The inner error is the store's final refusal of the observation.
    ///
    /// # Errors
    /// Returns a payload-free error when the sender is stale, the store lacks
    /// the Gateway capability set, the Timeline is access-frozen or the store
    /// fails.
    pub fn admit_geo_location(
        &mut self,
        request: GeoLocationAdmissionRequestV1,
    ) -> Result<Result<GeoLocationAdmissionOutcome, LocationRefusalV1>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let store = self.host.store.gateway_store()?;
        self.host
            .gate
            .with_fence_value(
                request.timeline(),
                ErasureProtectedOperationV1::Append,
                || location_answer(store.admit_geo_location(request)),
            )
            .map_err(ErasureHostErrorV1::from)
            .and_then(std::convert::identity)
    }
}

/// Read-only, generation-bound host sender used by Replay and query paths.
pub struct ErasureReadSenderV1<'host> {
    host: &'host mut ErasureExecutionHostV1,
    generation: ErasureReferenceV1,
}

impl ErasureReadSenderV1<'_> {
    /// Select immutable installed policy before native ancestry or head reads.
    ///
    /// The result binds this exact installed verifier allocation but grants no
    /// verified claim or permission to release State (ADR-118).
    ///
    /// # Errors
    /// Rejects stale generations, uncovered selections, absent owners and
    /// invalid or unsupported finite profiles before Store access.
    pub fn prepare_world_replay_read(
        &mut self,
        closure: &WorldReplayClosureV1,
        intent: WorldReplayReadIntentV1,
    ) -> Result<PreparedWorldReplayReadV1, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        if closure.inventory_generation() != Hash::from_bytes(self.generation.digest()) {
            return Err(ErasureHostErrorV1::StaleGeneration);
        }
        if !intent.is_covered_by(closure) {
            return Err(ErasureHostErrorV1::Conflict);
        }
        let owner = self
            .host
            .world_replay_verifier
            .clone()
            .ok_or(ErasureHostErrorV1::AuthorizationDenied)?;
        let (bounds, limits) = owner
            .read_profile(closure, &intent, self.generation)
            .map_err(map_world_replay_verification_error)?;
        PreparedWorldReplayReadV1::new(closure, intent, self.generation, owner, bounds, limits)
            .map_err(map_world_replay_verification_error)
    }

    fn require_prepared_world_replay(
        &mut self,
        prepared: &PreparedWorldReplayReadV1,
        budget: &mut ForkReplayReadBudgetV1<'_>,
    ) -> Result<(), ErasureHostErrorV1> {
        budget
            .check_time()
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
        self.host.ensure_generation(self.generation)?;
        if prepared.generation() != self.generation {
            return Err(ErasureHostErrorV1::StaleGeneration);
        }
        if prepared.fork_read_limits() != budget.limits()
            || !self
                .host
                .world_replay_verifier
                .as_ref()
                .is_some_and(|owner| Arc::ptr_eq(owner, prepared.owner()))
        {
            return Err(ErasureHostErrorV1::Conflict);
        }
        Ok(())
    }

    /// Admit an observed use only through the retained prepared owner.
    ///
    /// # Errors
    /// A refused budget wins over stale/foreign preparation. Rejects any
    /// changed closure, selection, capability binding or prepared policy.
    pub fn admit_prepared_world_replay(
        &mut self,
        prepared: &PreparedWorldReplayReadV1,
        closure: &WorldReplayClosureV1,
        requested_use: &WorldReplayUseV1,
        budget: &mut ForkReplayReadBudgetV1<'_>,
    ) -> Result<VerifiedWorldReplayV1, ErasureHostErrorV1> {
        self.require_prepared_world_replay(prepared, budget)?;
        if prepared.closure_digest() != closure.digest()
            || !prepared.intent().matches_use(requested_use)
        {
            return Err(ErasureHostErrorV1::Conflict);
        }
        let result = verify_world_replay_with_owner(
            prepared.owner().as_ref(),
            closure,
            requested_use,
            self.generation,
        );
        budget
            .check_time()
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
        result.and_then(|verified| {
            if verified.read_bounds() == prepared.read_bounds()
                && verified.fork_read_limits() == prepared.fork_read_limits()
            {
                Ok(verified)
            } else {
                Err(ErasureHostErrorV1::Conflict)
            }
        })
    }

    /// Observe the actual logical head on the prepared operation's ledger.
    ///
    /// # Errors
    /// Rejects refused, stale or foreign preparation, native visibility/depth
    /// failures and a requested range outside the observed logical head.
    pub fn observe_world_replay_use(
        &mut self,
        prepared: &PreparedWorldReplayReadV1,
        budget: &mut ForkReplayReadBudgetV1<'_>,
    ) -> Result<WorldReplayUseV1, ErasureHostErrorV1> {
        self.require_prepared_world_replay(prepared, budget)?;
        let cap = prepared
            .read_bounds()
            .max_fork_depth()
            .min(budget.limits().max_fork_depth_per_traversal());
        let result = self.host.store.host_store().fork_replay_logical_head(
            prepared.intent().timeline_id(),
            cap,
            budget,
        );
        budget
            .check_time()
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
        let head = result.map_err(map_fork_replay_lineage_error)?;
        let intent = prepared.intent();
        let result = WorldReplayUseV1::new(
            intent.timeline_id(),
            intent.operation(),
            intent.range(),
            head,
            intent.consumer_ids().to_vec(),
            intent.requested_optional_view_roots().to_vec(),
        )
        .map_err(map_world_replay_verification_error);
        budget
            .check_time()
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
        result
    }

    /// Read a page only while the host still owns the expected inventory generation.
    ///
    /// The expected digest is a cursor comparison, never authority to choose or
    /// install a gate. The returned digest comes from the installed host state.
    ///
    /// # Errors
    /// Returns [`ErasureHostErrorV1::StaleGeneration`] for a stale cursor and
    /// the ordinary protected-read error for a denied or unavailable Timeline.
    pub fn read_bounded_at_generation(
        &mut self,
        timeline: TimelineId,
        range: SeqRange,
        bounds: EventReadBounds,
        expected: Option<ErasureReferenceV1>,
    ) -> Result<(Vec<Event>, ErasureReferenceV1), ErasureHostErrorV1> {
        if expected.is_some_and(|expected| expected != self.generation) {
            return Err(ErasureHostErrorV1::StaleGeneration);
        }
        self.read_bounded(timeline, range, bounds)
            .map(|events| (events, self.generation))
    }

    /// Verify one structural World Replay closure through the installed host
    /// owner and bind the result to this sender's inventory generation.
    ///
    /// The caller supplies structural input plus the exact intended protected
    /// use. Exact native disposition, dependency closure, source-head coverage,
    /// lease time, and owner authority remain inside the installed verifier. A
    /// closed composition has no verifier and therefore cannot issue a
    /// protected-use result.
    ///
    /// # Errors
    /// Returns [`ErasureHostErrorV1::StaleGeneration`] when the closure was
    /// recorded against another inventory generation, so the caller can
    /// re-record it and retry; otherwise a payload-free host error when the
    /// request is not covered by the closure, or the verifier is absent,
    /// rejects the closure, or observes a stale generation.
    pub fn admit_world_replay(
        &mut self,
        closure: &WorldReplayClosureV1,
        requested_use: &WorldReplayUseV1,
    ) -> Result<VerifiedWorldReplayV1, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        if closure.inventory_generation() != Hash::from_bytes(self.generation.digest()) {
            return Err(ErasureHostErrorV1::StaleGeneration);
        }
        if !requested_use.is_covered_by(closure) {
            return Err(ErasureHostErrorV1::Conflict);
        }
        let verification_owner = self
            .host
            .world_replay_verifier
            .clone()
            .ok_or(ErasureHostErrorV1::AuthorizationDenied)?;
        verify_world_replay_with_owner(
            verification_owner.as_ref(),
            closure,
            requested_use,
            self.generation,
        )
    }

    /// Validate the complete owner-selected Fork classification and its exact
    /// attribution requirements inside the caller's protected interval.
    ///
    /// # Errors
    /// Fails closed on stale capabilities, incomplete classifications, native
    /// evidence failure, or exhaustion of the shared operation budget.
    pub fn validate_world_replay_forks(
        &mut self,
        capability: &VerifiedWorldReplayV1,
        budget: &mut ForkReplayReadBudgetV1<'_>,
    ) -> Result<Vec<ForkReplayAuthorityEvidenceV1>, ErasureHostErrorV1> {
        budget
            .check_time()
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
        self.host.ensure_generation(self.generation)?;
        if capability.inventory_generation() != self.generation
            || capability.fork_source_profile().is_none()
            || capability.fork_read_limits() != budget.limits()
        {
            return Err(ErasureHostErrorV1::Conflict);
        }
        let Some(sources) = capability.fork_sources() else {
            // This variant is minted only by the installed owner, which
            // attests an ordinary complete history without attribution.
            return if capability.fork_requirements().is_empty() {
                Ok(Vec::new())
            } else {
                Err(ErasureHostErrorV1::Conflict)
            };
        };
        let mut next = Some(capability.timeline_id());
        let mut head = capability.requested_use().source_logical_head();
        let mut required_index = 0;
        let effective_max_fork_depth = capability
            .read_bounds()
            .max_fork_depth()
            .min(budget.limits().max_fork_depth_per_traversal());
        for (depth, source) in sources.iter().enumerate() {
            budget
                .check_time()
                .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
            if next != Some(source.timeline_id()) {
                return Err(ErasureHostErrorV1::Conflict);
            }
            for previous in &sources[..depth] {
                budget
                    .check_time()
                    .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
                let duplicate = previous.timeline_id() == source.timeline_id();
                budget
                    .check_time()
                    .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
                if duplicate {
                    return Err(ErasureHostErrorV1::Conflict);
                }
            }
            if let Some(required) = source.required_attribution() {
                if required.publication_logical_head() != head
                    || capability.fork_requirements().get(required_index) != Some(&required)
                {
                    return Err(ErasureHostErrorV1::Conflict);
                }
                required_index += 1;
            }
            let timeline = self.host.store.host_store().read_fork_replay_lineage_node(
                source.timeline_id(),
                depth,
                effective_max_fork_depth,
                budget,
            );
            budget
                .check_time()
                .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
            let timeline = timeline
                .map_err(map_fork_replay_lineage_error)?
                .ok_or(ErasureHostErrorV1::Conflict)?;
            if timeline.timeline_id() != &source.timeline_id() {
                return Err(ErasureHostErrorV1::Conflict);
            }
            next = if let Some((parent, cut)) = timeline.fork_point() {
                budget
                    .charge_bytes(24)
                    .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
                head = *cut;
                Some(*parent)
            } else {
                None
            };
        }
        budget
            .check_time()
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
        if next.is_some() || required_index != capability.fork_requirements().len() {
            return Err(ErasureHostErrorV1::Conflict);
        }
        let mut evidence = Vec::new();
        for requirement in capability.fork_requirements() {
            let verified = self
                .host
                .store
                .host_store()
                .validate_fork_replay_authority(requirement, budget)
                .map_err(map_fork_replay_authority_error)?;
            evidence.push(verified);
        }
        Ok(evidence)
    }

    /// Recover one authoritative, payload-free ERS1 state through the
    /// coordinator that owns this host's installed generation.
    ///
    /// The query is deliberately exposed only from the host read seam: callers
    /// cannot provide a raw persistence resolver or bypass the configured
    /// authority and installed-generation ownership. The sender holds an
    /// exclusive host borrow for the query, so the captured generation cannot
    /// become stale during this call.
    ///
    /// # Errors
    /// Returns a payload-free recovery, authorization, or adapter error.
    pub fn erasure_state(
        &mut self,
        request: ErasureReferenceV1,
    ) -> Result<Option<ErasureVerifiedStateV1>, ErasureHostErrorV1> {
        let Some((authority, coordinator)) = self.host.authority.clone().zip(self.host.coordinator)
        else {
            return Err(ErasureHostErrorV1::AuthorizationDenied);
        };
        let state = {
            let port = HostedCoordinatorPortV1::new(
                self.host.store.host_store(),
                authority.as_ref(),
                self.host.recovery_limits,
            );
            let mut state_machine = ErasureCoordinatorStateMachineV1::new(port, coordinator);
            ErasureVerifiedStateQueryV1::verified_state(&mut state_machine, request)
                .map_err(map_erasure_error)?
        };
        Ok(state)
    }

    /// Recover one request's validated ERS1 history through the host-owned
    /// coordinator and persistence boundary.
    ///
    /// The current state is recovered through the configured authority first;
    /// each predecessor is then resolved only through the same host store and
    /// validated against its successor before it is returned. Callers cannot
    /// ask for an arbitrary digest or bypass the request binding.
    ///
    /// # Errors
    /// Returns a payload-free recovery, provenance, or adapter error when the
    /// chain cannot be verified.
    pub fn erasure_state_history(
        &mut self,
        request: ErasureReferenceV1,
    ) -> Result<Option<Vec<ErasureStateV1>>, ErasureHostErrorV1> {
        let Some(current) = self.erasure_state(request)? else {
            return Ok(None);
        };
        let mut history = vec![current.state().clone()];
        let mut successor = current.state().clone();
        while let Some(predecessor_digest) = successor.previous_state() {
            let predecessor = self
                .host
                .store
                .host_store()
                .resolve_state(predecessor_digest)
                .map_err(map_erasure_error)?
                .ok_or(ErasureHostErrorV1::RecoveryUnavailable)?;
            successor
                .validate_predecessor(&predecessor)
                .map_err(map_erasure_error)?;
            history.push(predecessor.clone());
            successor = predecessor;
        }
        Ok(Some(history))
    }

    /// Run one read-only protected effect while retaining the host's current
    /// Tick Boundary fence and inventory generation for its complete
    /// execution.
    ///
    /// Nested store and projection operations reauthorize against the same
    /// gate state without releasing the outer fence. The callback receives
    /// only this read-only generation-bound sender.
    ///
    /// # Errors
    /// Returns a payload-free host error when this sender is stale or the
    /// protected operation is frozen or unavailable.
    pub fn with_protected_effect_fence(
        &mut self,
        timeline: TimelineId,
        operation: ErasureProtectedOperationV1,
        effect: &mut dyn FnMut(&mut Self),
    ) -> Result<(), ErasureHostErrorV1> {
        with_sender_protected_effect_fence(self, timeline, operation, effect)
    }

    /// Return one Timeline's Fork ancestry, nearest first, under the current
    /// inventory generation.
    ///
    /// The chain comes from the host store through [`pos_core::fork_ancestry()`].
    ///
    /// # Errors
    /// Returns only payload-free host errors, including the closed erasure
    /// error when a member's own `Read` is denied.
    pub fn fork_ancestry(
        &mut self,
        timeline: TimelineId,
    ) -> Result<Vec<TimelineMeta>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        pos_core::fork_ancestry(&*self.host.store.host_store(), timeline).map_store_error()
    }

    /// Run one read-only protected effect over a Timeline's stitched history.
    ///
    /// The effect runs under `timeline`'s fence only while every scope in its
    /// Fork ancestry, from [`Self::fork_ancestry`], also permits `operation`
    /// (ADR-021 Revision 4 Decision 3). It does not run when any contributing
    /// scope denies.
    ///
    /// The inner `with_fork_ancestry_fence` fence nests on the same Timeline
    /// inside this sender's own protected-effect fence, relying on the gate's
    /// re-entrant fence. Chain construction goes through `get_timeline`, which
    /// is always `Read`-fenced, so an ancestor that permits one operation but
    /// denies `Read` over-denies; this fails closed.
    ///
    /// # Errors
    /// Returns the payload-free host errors of
    /// [`Self::with_protected_effect_fence`], or the closed erasure error of
    /// the first denying scope.
    pub fn with_protected_ancestry_fence(
        &mut self,
        timeline: TimelineId,
        operation: ErasureProtectedOperationV1,
        effect: &mut dyn FnMut(&mut Self),
    ) -> Result<(), ErasureHostErrorV1> {
        let ancestry = self.fork_ancestry(timeline)?;
        let gate = Arc::clone(&self.host.gate);
        let mut decision = Err(pos_core::ErasureContainmentErrorV1::RecoveryUnavailable);
        let mut gated = |sender: &mut Self| {
            decision = pos_core::with_fork_ancestry_fence(
                &*gate,
                timeline,
                &ancestry,
                operation,
                &mut || effect(sender),
            );
        };
        with_sender_protected_effect_fence(self, timeline, operation, &mut gated)
            .and_then(|()| decision.map_err(ErasureHostErrorV1::from))
    }

    /// Read a bounded Timeline range under the current inventory generation.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn read_bounded(
        &mut self,
        timeline: TimelineId,
        range: SeqRange,
        bounds: EventReadBounds,
    ) -> Result<Vec<Event>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        pos_core::EventStore::read_bounded(
            self.host.store.host_store_ref(),
            timeline,
            range,
            bounds,
        )
        .map_store_error()
    }

    /// Read one Event by its durable identifier under the current generation.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn event_by_id(
        &mut self,
        timeline: TimelineId,
        event: EventId,
    ) -> Result<Option<Event>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .read_event_by_id(timeline, event)
            .map_store_error()
    }

    /// Read one Timeline's metadata under the current inventory generation.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn timeline(
        &mut self,
        timeline: TimelineId,
    ) -> Result<Option<Timeline>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        pos_core::EventStore::get_timeline(self.host.store.host_store_ref(), timeline)
            .map_store_error()
    }

    /// Return where `seq` cuts one Timeline's factual Ticks.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn cut_tick_at(
        &mut self,
        timeline: TimelineId,
        seq: Seq,
    ) -> Result<pos_core::FactualCutV1, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let store = self.host.store.host_store_ref();
        pos_core::FactualPrefixReadPortV1::cut_tick_at(store, timeline, seq).map_store_error()
    }

    /// Load the durable signing registry under the installed inventory
    /// generation.
    ///
    /// The registry may exist before its first associated Timeline is created,
    /// so this operation is generation-bound rather than Timeline-bound.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn key_registry(&mut self) -> Result<Option<KeyRegistryStateV1>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let result = self
            .host
            .store
            .host_store()
            .load_key_registry()
            .map_store_error();
        result
    }

    /// List only Timelines classified by the installed inventory generation.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn timelines(&mut self) -> Result<Vec<Timeline>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .list_timelines()
            .map_store_error()
    }

    /// Count visible root Timelines without exceeding `maximum + 1`.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn root_timeline_count_bounded(
        &mut self,
        maximum: usize,
    ) -> Result<usize, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .root_timeline_count_bounded(maximum)
            .map_store_error()
    }

    /// Count the visible root Timelines other than the host-owned roots
    /// `host_roots`, without exceeding `maximum + 1`.
    ///
    /// `host_roots` names distinct root identities that only the host
    /// creates and that hold no geographic evidence, such as a consent
    /// Timeline or the Erasure Host Timeline; each the installed inventory
    /// records is left out of the count, and one it does not record changes
    /// nothing. A client root ceiling therefore never counts them.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn client_root_timeline_count_bounded(
        &mut self,
        maximum: usize,
        host_roots: &[TimelineId],
    ) -> Result<usize, ErasureHostErrorV1> {
        self.host
            .ensure_generation_with_inventory(self.generation)
            .map(|inventory| {
                host_roots
                    .iter()
                    .filter(|&&root| inventory.records_timeline(root))
                    .count()
            })
            .and_then(|recorded| {
                self.host
                    .store
                    .host_store()
                    .root_timeline_count_bounded(maximum.saturating_add(recorded))
                    .map_store_error()
                    .map(|count| count.saturating_sub(recorded))
            })
    }

    /// The Erasure Host Timeline of this store
    /// ([`pos_core::local_erasure_host_timeline_v1`] of its erasure store
    /// identity), or `None` while the store records no identity.
    ///
    /// The identity is write-once, so a recorded Erasure Host Timeline never
    /// changes. The read reveals only the derived Timeline identity.
    ///
    /// # Errors
    /// Returns a payload-free host error for a stale sender or an
    /// unreadable identity.
    pub fn local_erasure_host_timeline(
        &mut self,
    ) -> Result<Option<TimelineId>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation).and_then(|()| {
            self.host
                .store
                .host_store()
                .erasure_store_identity()
                .and_then(|identity| {
                    identity
                        .map(|identity| {
                            pos_core::local_erasure_host_timeline_v1(
                                ErasureReferenceV1::from_digest(*identity.as_bytes()),
                            )
                        })
                        .transpose()
                })
                .map_err(map_erasure_error)
        })
    }

    /// Return the logical head of one inventory-classified Timeline.
    ///
    /// # Errors
    /// Returns only payload-free host errors.
    pub fn logical_head(&mut self, timeline: TimelineId) -> Result<Seq, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .logical_head(timeline)
            .map_store_error()
    }

    /// Return the protected logical head used by geographic admission.
    ///
    /// # Errors
    /// Returns a payload-free error when the sender is stale, the store lacks
    /// the Gateway capability set, or the protected head cannot be read.
    pub fn protected_logical_head(
        &mut self,
        timeline: TimelineId,
    ) -> Result<Seq, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let result = match &mut self.host.store {
            OwnedErasureStoreV1::Standard(store) => store.logical_head(timeline),
            OwnedErasureStoreV1::Gateway(store) => store.protected_logical_head(timeline),
        };
        result.map_store_error()
    }

    /// Return the head a location of `subject` would be written after.
    ///
    /// The inner error refuses anyone but the Timeline's owner, so only the
    /// owner learns that it is frozen.
    ///
    /// # Errors
    /// Returns a payload-free error when the sender is stale, the store lacks
    /// the Gateway capability set, the Timeline is access-frozen or the store
    /// fails.
    pub fn location_writer_head(
        &mut self,
        timeline: TimelineId,
        subject: EntityId,
    ) -> Result<Result<Seq, LocationRefusalV1>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        location_answer(
            self.host
                .store
                .gateway_store()?
                .location_writer_head(timeline, subject),
        )
    }
}

fn verify_world_replay_with_owner(
    owner: &dyn WorldReplayVerifierV1,
    closure: &WorldReplayClosureV1,
    requested_use: &WorldReplayUseV1,
    generation: ErasureReferenceV1,
) -> Result<VerifiedWorldReplayV1, ErasureHostErrorV1> {
    let capability = owner
        .verify(closure, requested_use, generation)
        .map_err(map_world_replay_verification_error)?;
    let closure_digest = closure.digest();
    if capability.closure_digest() != closure_digest
        || capability.timeline_id() != closure.timeline_id()
        || capability.source_head() != closure.source_head()
        || capability.inventory_generation() != generation
        || capability.requested_use() != requested_use
        || !capability.has_finite_read_bounds()
    {
        Err(ErasureHostErrorV1::Conflict)
    } else {
        Ok(capability)
    }
}

const fn map_fork_replay_lineage_error(
    error: pos_store::ForkReplayLineageReadErrorV1,
) -> ErasureHostErrorV1 {
    match error {
        pos_store::ForkReplayLineageReadErrorV1::Read(error) => {
            map_fork_replay_authority_error(error)
        }
        pos_store::ForkReplayLineageReadErrorV1::AccessFrozen => ErasureHostErrorV1::AccessFrozen,
        pos_store::ForkReplayLineageReadErrorV1::ContainmentUnavailable => {
            ErasureHostErrorV1::RecoveryUnavailable
        }
    }
}

const fn map_fork_replay_authority_error(
    error: pos_store::ForkReplayAuthorityReadErrorV1,
) -> ErasureHostErrorV1 {
    match error {
        pos_store::ForkReplayAuthorityReadErrorV1::Erased => ErasureHostErrorV1::AccessFrozen,
        pos_store::ForkReplayAuthorityReadErrorV1::KeyUnavailable => {
            ErasureHostErrorV1::RecoveryUnavailable
        }
        _ => ErasureHostErrorV1::AdapterFailure,
    }
}

const fn map_world_replay_verification_error(
    error: WorldReplayVerificationErrorV1,
) -> ErasureHostErrorV1 {
    match error {
        WorldReplayVerificationErrorV1::RequestMismatch => ErasureHostErrorV1::Conflict,
        WorldReplayVerificationErrorV1::StaleGeneration => ErasureHostErrorV1::StaleGeneration,
        WorldReplayVerificationErrorV1::MissingVerifier
        | WorldReplayVerificationErrorV1::EvidenceUnavailable
        | WorldReplayVerificationErrorV1::ClaimUnavailable => {
            ErasureHostErrorV1::AuthorizationDenied
        }
    }
}

trait ProtectedEffectSender {
    fn host(&mut self) -> &mut ErasureExecutionHostV1;
    fn generation(&self) -> ErasureReferenceV1;
}

impl ProtectedEffectSender for ErasureCommandSenderV1<'_> {
    fn host(&mut self) -> &mut ErasureExecutionHostV1 {
        self.host
    }

    fn generation(&self) -> ErasureReferenceV1 {
        self.generation
    }
}

impl ProtectedEffectSender for ErasureReadSenderV1<'_> {
    fn host(&mut self) -> &mut ErasureExecutionHostV1 {
        self.host
    }

    fn generation(&self) -> ErasureReferenceV1 {
        self.generation
    }
}

fn with_sender_protected_effect_fence<S: ProtectedEffectSender>(
    sender: &mut S,
    timeline: TimelineId,
    operation: ErasureProtectedOperationV1,
    effect: &mut dyn FnMut(&mut S),
) -> Result<(), ErasureHostErrorV1> {
    let generation = sender.generation();
    sender.host().ensure_generation(generation)?;
    let interval = sender
        .host()
        .begin_current_protected_effect_interval(generation)?;
    let gate = Arc::clone(&sender.host().gate);
    let fence_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut fenced_effect = || effect(sender);
        gate.with_fence(timeline, operation, &mut fenced_effect)
            .map_err(ErasureHostErrorV1::from)
    }));
    let fence_result = match fence_result {
        Ok(result) => result,
        Err(payload) => {
            let _rollback_result = finish_protected_effect_interval(
                sender.host(),
                interval,
                ErasureProtectedEffectDispositionV1::Rollback,
            );
            sender.host().poison();
            std::panic::resume_unwind(payload);
        }
    };
    let disposition = if fence_result.is_ok() {
        ErasureProtectedEffectDispositionV1::Commit
    } else {
        ErasureProtectedEffectDispositionV1::Rollback
    };
    finish_protected_effect_interval(sender.host(), interval, disposition)?;
    fence_result?;
    let generation = sender.generation();
    sender.host().ensure_generation(generation)
}

impl ErasureExecutionHostV1 {
    fn verification_failure(&mut self, error: ErasureErrorV1) -> UnaffectedTopologyTransitionError {
        if self.store.host_store().take_store_busy() {
            UnaffectedTopologyTransitionError::NeverBegan
        } else {
            UnaffectedTopologyTransitionError::Erasure(error)
        }
    }
}

fn change_failure(error: &CoreError) -> UnaffectedTopologyTransitionError {
    if matches!(error, CoreError::StoreBusy) {
        UnaffectedTopologyTransitionError::NeverBegan
    } else if is_uncertain_persistence_error(error) {
        UnaffectedTopologyTransitionError::UncertainPersistence
    } else {
        UnaffectedTopologyTransitionError::Host(ErasureHostErrorV1::from(error))
    }
}

const fn definite_refusal(failure: UnaffectedTopologyTransitionError) -> ErasureHostErrorV1 {
    if matches!(
        failure,
        UnaffectedTopologyTransitionError::RejectedAsAffected
    ) {
        ErasureHostErrorV1::Conflict
    } else {
        ErasureHostErrorV1::RecoveryUnavailable
    }
}

fn finish_protected_effect_interval(
    host: &mut ErasureExecutionHostV1,
    interval: ErasureProtectedEffectIntervalV1,
    disposition: ErasureProtectedEffectDispositionV1,
) -> Result<(), ErasureHostErrorV1> {
    let result = host
        .store
        .host_store()
        .finish_protected_effect_interval(interval, disposition);
    match result {
        Ok(()) => Ok(()),
        Err(error) => {
            host.poison();
            Err(map_erasure_error(error))
        }
    }
}

const fn is_uncertain_persistence_error(error: &CoreError) -> bool {
    matches!(error, CoreError::StorageOutcomeUnknown(_))
}

trait MapStoreErrorV1<T> {
    fn map_store_error(self) -> Result<T, ErasureHostErrorV1>;
}

impl<T> MapStoreErrorV1<T> for Result<T, CoreError> {
    fn map_store_error(self) -> Result<T, ErasureHostErrorV1> {
        self.map_err(|error| ErasureHostErrorV1::from(&error))
    }
}

/// Why the owned store refused a location for good: a retry cannot change it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocationRefusalV1 {
    /// No active pairing matches the sender's credential.
    Unauthenticated,
    /// The pairing's consent, the recorded person or the Timeline does not
    /// permit the location.
    NotPermitted,
}

/// Keep the store's refusal of a location apart from a failure worth retrying.
fn location_answer<T>(
    result: Result<T, CoreError>,
) -> Result<Result<T, LocationRefusalV1>, ErasureHostErrorV1> {
    match result {
        Ok(value) => Ok(Ok(value)),
        Err(CoreError::GeographicAdmissionAuthenticationFailed) => {
            Ok(Err(LocationRefusalV1::Unauthenticated))
        }
        Err(CoreError::GeographicAdmissionValidationFailed) => {
            Ok(Err(LocationRefusalV1::NotPermitted))
        }
        Err(error) => Err(ErasureHostErrorV1::from(&error)),
    }
}

#[derive(Clone, Copy)]
struct ErasureErrorDispositionV1 {
    host_error: ErasureHostErrorV1,
    preserves_ready_host: bool,
}

const fn erasure_error_disposition(error: ErasureErrorV1) -> ErasureErrorDispositionV1 {
    let host_error = erasure_error_host_error(error);
    ErasureErrorDispositionV1 {
        host_error,
        preserves_ready_host: !matches!(host_error, ErasureHostErrorV1::AdapterFailure),
    }
}

const fn erasure_error_host_error(error: ErasureErrorV1) -> ErasureHostErrorV1 {
    match error {
        ErasureErrorV1::StaleGeneration => ErasureHostErrorV1::StaleGeneration,
        ErasureErrorV1::Unauthorized => ErasureHostErrorV1::AuthorizationDenied,
        ErasureErrorV1::ScopeInvalid | ErasureErrorV1::PolicyConflict => {
            ErasureHostErrorV1::Conflict
        }
        ErasureErrorV1::InvalidEncoding
        | ErasureErrorV1::UnsupportedVersion
        | ErasureErrorV1::AccessFreezeFailed
        | ErasureErrorV1::TrustSnapshotInvalid
        | ErasureErrorV1::ProvenanceMissing => ErasureHostErrorV1::RecoveryUnavailable,
        ErasureErrorV1::KeyRegistryUnavailable
        | ErasureErrorV1::KeyDestructionFailed
        | ErasureErrorV1::ArtifactDeletionFailed
        | ErasureErrorV1::ReplicaTimeout
        | ErasureErrorV1::ReplicaNegativeAcknowledgement
        | ErasureErrorV1::BackupInventoryIncomplete
        | ErasureErrorV1::BackupDeletionPending
        | ErasureErrorV1::ReceiptCommitFailed => ErasureHostErrorV1::AdapterFailure,
    }
}

const fn map_erasure_error(error: ErasureErrorV1) -> ErasureHostErrorV1 {
    erasure_error_disposition(error).host_error
}

const fn map_transition_failure(
    transition_failure: Option<TransitionFailureV1>,
    publication_error: ErasureHostErrorV1,
) -> ErasureHostErrorV1 {
    match transition_failure {
        Some(TransitionFailureV1::Host(error)) => error,
        Some(
            TransitionFailureV1::Erasure(error) | TransitionFailureV1::ErasureBeforeCommit(error),
        ) => map_erasure_error(error),
        None => publication_error,
    }
}

const fn is_non_poisoning_transition_error(error: ErasureErrorV1) -> bool {
    erasure_error_disposition(error).preserves_ready_host
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    mod revision_keys;
    mod world_replay_boundaries;

    use pos_core::trusted_clock::ScriptedGuardMonotonicSourceV1;
    use pos_core::{
        geo_admission::GeoLocationAdmissionInputV1, AppendDedupKey, CanonicalBytes,
        ConsentAuthority, ConsentAuthorityOriginV1, ConsentRevokedV1, EntityId,
        ErasureAcknowledgementOutcomeV1, ErasureAcknowledgementProvenanceInputV1,
        ErasureAdministrativeResolutionActionV1, ErasureAdministrativeResolutionInputV1,
        ErasureApplicabilityDecisionV1, ErasureArtifactClassV1,
        ErasureAtomicFreezeAdmissionInputV1, ErasureAtomicFreezeAdmissionV1,
        ErasureCorrectionProvenanceInputV1, ErasureForkAdmissionInputV1,
        ErasureFreezeAdmissionEvidenceInputV1, ErasureFreezeApplicabilityRowV1,
        ErasureFreezeAuthorizationEvidenceInputV1, ErasureInventoryCategoryV1, ErasureKeyRoleV1,
        ErasureObligationSetInputV1, ErasureObligationSetV1, ErasurePersistenceInventorySnapshotV1,
        ErasureReceiptInventoriesV1, ErasureRequiredTargetV1, ErasureRetryAdmissionInputV1,
        ErasureScopeCommitmentInputV1, ErasureScopeCommitmentV1, ErasureScopeExtensionInputV1,
        EventStore, Kind, TimelineMeta, TimelineMode,
    };

    use pos_store::memory::MemoryStore;
    use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
    use std::{cell::Cell, time::Duration};
    const fn reference(seed: u8) -> ErasureReferenceV1 {
        ErasureReferenceV1::from_digest([seed; 32])
    }

    /// A composition keeps segment rollover on until its host switches it
    /// off, and each host store takes the choice.
    #[test]
    fn a_host_store_takes_the_composition_segment_rollover(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let closed = ErasureCoordinatorCompositionV1::closed();
        assert_eq!(closed.segment_rollover(), SegmentRolloverV1::Active);
        for rollover in [SegmentRolloverV1::Off, SegmentRolloverV1::Active] {
            let composition = closed.clone().with_segment_rollover(rollover);
            assert_eq!(composition.segment_rollover(), rollover);
            let memory = memory_host_store(rollover);
            assert_eq!(memory.segment_rollover_for_test(), rollover);
            let opened = pos_store::sqlite::SqliteStore::open_in_memory();
            let sqlite = sqlite_host_store(opened, rollover)?;
            assert_eq!(sqlite.segment_rollover_for_test(), rollover);
            for config in [StoreConfig::Memory, StoreConfig::SqliteInMemory] {
                let limits = ErasureRecoveryLimitsV1::compiled_maximum();
                let standard = ErasureExecutionHostV1::open_with_authority(
                    config.clone(),
                    &composition,
                    limits,
                )?
                .segment_rollover_for_test();
                let gateway = ErasureExecutionHostV1::open_gateway_with_authority(
                    config,
                    &composition,
                    limits,
                )?
                .segment_rollover_for_test();
                assert_eq!([standard, gateway], [rollover; 2]);
            }
        }
        Ok(())
    }

    fn empty_authority_view() -> Result<HostAuthorityViewV1<'static>, ErasureErrorV1> {
        ErasurePersistenceInventorySnapshotV1::new(Vec::new(), Vec::new(), 1)
            .and_then(|inventory| {
                pos_core::ErasureAuthoritySnapshotV1::new(inventory, Vec::new(), None, Vec::new())
            })
            .map(|snapshot| {
                HostAuthorityViewV1::detached(ErasureAuthoritySnapshotViewV1::new(
                    snapshot, 1, None,
                ))
            })
    }

    fn verified_empty_inventory(
        snapshot: ErasurePersistenceInventorySnapshotV1,
        maximum_requests: usize,
    ) -> Result<ErasureVerifiedInventoryV1, ErasureErrorV1> {
        ErasureVerifiedEmptyInventoryQueryV1::new(snapshot).verified_inventory(maximum_requests)
    }

    const FOREIGN_CLOSURE_DIGEST: Hash = Hash::from_bytes([1; 32]);
    const FOREIGN_SOURCE_HEAD: Hash = Hash::from_bytes([2; 32]);

    #[derive(Clone, Copy)]
    enum WorldReplayVerifierModeV1 {
        Exact,
        Reject(WorldReplayVerificationErrorV1),
        WrongDigest,
        WrongTimeline,
        WrongSourceHead,
        WrongGeneration,
        WrongUse,
        UnboundedRead,
    }

    impl WorldReplayVerifierV1 for WorldReplayVerifierModeV1 {
        #[cfg_attr(coverage_nightly, coverage(on))]
        fn read_profile(
            &self,
            _closure: &WorldReplayClosureV1,
            _intent: &WorldReplayReadIntentV1,
            _generation: ErasureReferenceV1,
        ) -> Result<
            (EventReadBounds, pos_store::ForkReplayReadLimitsV1),
            WorldReplayVerificationErrorV1,
        > {
            if let Self::Reject(error) = self {
                return Err(*error);
            }
            let bounds = if matches!(self, Self::UnboundedRead) {
                EventReadBounds::new(usize::MAX, usize::MAX, usize::MAX, usize::MAX)
            } else {
                EventReadBounds::new_with_total_bytes_and_elapsed(
                    65_536, 128, 8, 65_536, 67_108_864, 30_000_000,
                )
            };
            Ok((
                bounds,
                test_ok(pos_store::ForkReplayReadLimitsV1::new(
                    8,
                    1_024,
                    262_144,
                    256 * 1024 * 1024,
                    30_000_000,
                )),
            ))
        }

        #[cfg_attr(coverage_nightly, coverage(on))]
        fn verify(
            &self,
            closure: &WorldReplayClosureV1,
            requested_use: &WorldReplayUseV1,
            inventory_generation: ErasureReferenceV1,
        ) -> Result<VerifiedWorldReplayV1, WorldReplayVerificationErrorV1> {
            let limits = test_ok(pos_store::ForkReplayReadLimitsV1::new(
                8,
                1_024,
                262_144,
                256 * 1024 * 1024,
                30_000_000,
            ));
            match self {
                Self::Exact => Ok(crate::world_replay::test_verified_world_replay(
                    closure,
                    requested_use,
                    inventory_generation,
                    pos_core::ErasureReplayClaimV1::Exact,
                    limits,
                )),
                Self::Reject(error) => Err(*error),
                Self::WrongDigest => {
                    Ok(crate::world_replay::test_verified_world_replay_with_fields(
                        FOREIGN_CLOSURE_DIGEST,
                        closure.timeline_id(),
                        closure.source_head(),
                        requested_use.clone(),
                        inventory_generation,
                        pos_core::ErasureReplayClaimV1::Exact,
                        limits,
                    ))
                }
                Self::WrongTimeline => {
                    Ok(crate::world_replay::test_verified_world_replay_with_fields(
                        closure.digest(),
                        TimelineId::new(),
                        closure.source_head(),
                        requested_use.clone(),
                        inventory_generation,
                        pos_core::ErasureReplayClaimV1::Exact,
                        limits,
                    ))
                }
                Self::WrongSourceHead => {
                    Ok(crate::world_replay::test_verified_world_replay_with_fields(
                        closure.digest(),
                        closure.timeline_id(),
                        FOREIGN_SOURCE_HEAD,
                        requested_use.clone(),
                        inventory_generation,
                        pos_core::ErasureReplayClaimV1::Exact,
                        limits,
                    ))
                }
                Self::WrongGeneration => {
                    Ok(crate::world_replay::test_verified_world_replay_with_fields(
                        closure.digest(),
                        closure.timeline_id(),
                        closure.source_head(),
                        requested_use.clone(),
                        reference(1),
                        pos_core::ErasureReplayClaimV1::Exact,
                        limits,
                    ))
                }
                Self::WrongUse => {
                    let wrong_use = test_ok(WorldReplayUseV1::new(
                        requested_use.timeline_id(),
                        ErasureProtectedOperationV1::Snapshot,
                        requested_use.range(),
                        requested_use.source_logical_head(),
                        requested_use.consumer_ids().to_vec(),
                        Vec::new(),
                    ));
                    Ok(crate::world_replay::test_verified_world_replay(
                        closure,
                        &wrong_use,
                        inventory_generation,
                        pos_core::ErasureReplayClaimV1::Exact,
                        limits,
                    ))
                }
                Self::UnboundedRead => Ok(
                    crate::world_replay::test_verified_world_replay_with_fields_and_bounds(
                        closure.digest(),
                        closure.timeline_id(),
                        closure.source_head(),
                        requested_use.clone(),
                        inventory_generation,
                        pos_core::ErasureReplayClaimV1::Exact,
                        (
                            EventReadBounds::new(usize::MAX, usize::MAX, usize::MAX, usize::MAX),
                            limits,
                        ),
                    ),
                ),
            }
        }
    }

    fn replay_use(closure: &WorldReplayClosureV1) -> WorldReplayUseV1 {
        test_ok(WorldReplayUseV1::new(
            closure.timeline_id(),
            ErasureProtectedOperationV1::Read,
            pos_core::store::SeqRange::all(),
            pos_core::Seq::ZERO,
            vec!["count".to_owned()],
            Vec::new(),
        ))
    }

    fn test_ok<T, E: std::fmt::Debug>(value: Result<T, E>) -> T {
        value.unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!("unexpected fixture error: {error:?}")))
        })
    }

    fn world_replay_host(
        mode: WorldReplayVerifierModeV1,
    ) -> (ErasureExecutionHostV1, WorldReplayClosureV1) {
        let composition =
            ErasureCoordinatorCompositionV1::closed().with_world_replay_verifier(Arc::new(mode));
        let host = test_ok(ErasureExecutionHostV1::open_with_authority(
            StoreConfig::Memory,
            &composition,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        ));
        let generation = test_ok(host.gate.inventory_generation());
        let closure = test_ok(
            WorldReplayClosureV1::test_fixture_with_inventory_generation(Hash::from_bytes(
                generation.digest(),
            )),
        );
        (host, closure)
    }

    // Ordinary fixture helpers live here so the tests/ exporter filter cannot hide them.
    #[cfg_attr(coverage_nightly, coverage(on))]
    fn intent_for(requested: &WorldReplayUseV1) -> WorldReplayReadIntentV1 {
        test_ok(WorldReplayReadIntentV1::new(
            requested.timeline_id(),
            requested.operation(),
            requested.range(),
            requested.consumer_ids().to_vec(),
            requested.requested_optional_view_roots().to_vec(),
        ))
    }

    #[cfg_attr(coverage_nightly, coverage(on))]
    fn replay_fault_host(fault: FaultModeV1) -> (ErasureExecutionHostV1, WorldReplayClosureV1) {
        let composition = ErasureCoordinatorCompositionV1::closed()
            .with_world_replay_verifier(Arc::new(WorldReplayVerifierModeV1::Exact));
        let mut host = test_ok(ErasureExecutionHostV1::recover_with_composition(
            Box::new(fault_store(fault)),
            &composition,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        ));
        let root = {
            let mut sender = test_ok(host.command_sender());
            let root = test_ok(sender.create_timeline("replay boundary")).id();
            test_ok(sender.append(
                root,
                &[EventDraft::new(
                    EntityId::new(),
                    Kind::new("host.fixture"),
                    CanonicalBytes::from_vec(Vec::new()),
                )],
            ));
            root
        };
        let generation = test_ok(host.gate.inventory_generation());
        let closure = test_ok(
            WorldReplayClosureV1::test_fixture_for_timeline_with_inventory_generation(
                root,
                Hash::from_bytes(generation.digest()),
            ),
        );
        (host, closure)
    }

    const GOOD_MARK: Duration = Duration::from_millis(1);

    struct LineageFixture {
        host: ErasureExecutionHostV1,
        prepared: PreparedWorldReplayReadV1,
        classified: VerifiedWorldReplayV1,
    }

    impl LineageFixture {
        #[cfg_attr(coverage_nightly, coverage(on))]
        fn new() -> Self {
            let (mut host, _) = world_replay_host(WorldReplayVerifierModeV1::Exact);
            let (root, child) = {
                let mut commands = test_ok(host.command_sender());
                let root = test_ok(commands.create_timeline("budget root")).id();
                let child = test_ok(commands.fork_timeline(root, Seq::ZERO, "budget child")).id();
                (root, child)
            };
            let generation = test_ok(host.gate.inventory_generation());
            let closure = test_ok(
                WorldReplayClosureV1::test_fixture_for_timeline_with_inventory_generation(
                    child,
                    Hash::from_bytes(generation.digest()),
                ),
            );
            let requested = replay_use(&closure);
            let mut sender = test_ok(host.read_sender());
            let prepared =
                test_ok(sender.prepare_world_replay_read(&closure, intent_for(&requested)));
            let verified = test_ok(sender.admit_world_replay(&closure, &requested));
            let sources = [child, root]
                .map(|timeline| test_ok(crate::WorldReplayForkSourceV1::new(timeline, None)));
            // Classify the ordinary Fork explicitly to exercise complete native
            // traversal, without inventing imported authority or adapter failures.
            let classified = crate::world_replay::test_verified_world_replay_with_fork_attribution(
                verified,
                Some(Hash::from_bytes([0xda; 32])),
                sources.to_vec(),
                Vec::new(),
                prepared.fork_read_limits(),
            );
            Self {
                host,
                prepared,
                classified,
            }
        }

        #[cfg_attr(coverage_nightly, coverage(on))]
        fn validate(
            &mut self,
            budget: &mut ForkReplayReadBudgetV1<'_>,
        ) -> Result<(), ErasureHostErrorV1> {
            let mut result = Err(ErasureHostErrorV1::Conflict);
            let mut sender = test_ok(self.host.read_sender());
            let fenced = sender.with_protected_ancestry_fence(
                self.classified.timeline_id(),
                ErasureProtectedOperationV1::Read,
                &mut |sender| {
                    result = sender
                        .validate_world_replay_forks(&self.classified, budget)
                        .map(|evidence| assert!(evidence.is_empty()));
                },
            );
            fenced.and(result)
        }

        #[cfg_attr(coverage_nightly, coverage(on))]
        fn fence(
            &mut self,
            budget: &mut ForkReplayReadBudgetV1<'_>,
            callbacks: &Cell<usize>,
            installed: &Cell<bool>,
        ) -> Result<(), ErasureHostErrorV1> {
            test_ok(self.host.read_sender()).with_world_replay_read_fence(
                &[&self.prepared],
                budget,
                |_, _| {
                    callbacks.set(callbacks.get() + 1);
                    Ok(())
                },
                |(), verdict| {
                    callbacks.set(callbacks.get() + 1);
                    verdict?;
                    installed.set(true);
                    Ok(())
                },
            )
        }
    }

    #[cfg_attr(coverage_nightly, coverage(on))]
    fn clock_for(good_marks: Option<usize>, bad_mark: Duration) -> ScriptedGuardMonotonicSourceV1 {
        let script = good_marks.map_or_else(
            || vec![GOOD_MARK],
            |marks| {
                // g0 and ledger construction remain healthy. After refusal the
                // good mark stays queued: repeated refusals and unchanged sample
                // counts prove the latched ledger never reads the clock again.
                std::iter::repeat_n(GOOD_MARK, marks + 2)
                    .chain([bad_mark, GOOD_MARK])
                    .collect()
            },
        );
        ScriptedGuardMonotonicSourceV1::new(script)
    }

    #[test]
    fn prepared_replay_admission_binds_owner_values_and_checks_refusal_first() {
        use pos_core::trusted_clock::{GuardMonotonicSourceV1, ScriptedGuardMonotonicSourceV1};
        use std::time::Duration;

        let (mut host, closure) = world_replay_host(WorldReplayVerifierModeV1::Exact);
        let requested = replay_use(&closure);
        let intent = test_ok(WorldReplayReadIntentV1::new(
            requested.timeline_id(),
            requested.operation(),
            requested.range(),
            requested.consumer_ids().to_vec(),
            requested.requested_optional_view_roots().to_vec(),
        ));
        let prepared = test_ok(
            test_ok(host.read_sender()).prepare_world_replay_read(&closure, intent.clone()),
        );
        assert_eq!(prepared.intent(), &intent);
        let mut clock = ScriptedGuardMonotonicSourceV1::new([Duration::ZERO]);
        let start = clock.mark();
        let mut budget = test_ok(ForkReplayReadBudgetV1::new(
            prepared.fork_read_limits(),
            start,
            &mut clock,
        ));
        let verified = test_ok(test_ok(host.read_sender()).admit_prepared_world_replay(
            &prepared,
            &closure,
            &requested,
            &mut budget,
        ));
        assert_eq!(verified.read_bounds(), prepared.read_bounds());
        assert_eq!(verified.fork_read_limits(), prepared.fork_read_limits());
        let (mut foreign, _) = world_replay_host(WorldReplayVerifierModeV1::Exact);
        assert_eq!(
            test_ok(foreign.gate.inventory_generation()),
            prepared.generation()
        );
        let mut reads = test_ok(foreign.read_sender());
        assert_eq!(
            reads.admit_prepared_world_replay(&prepared, &closure, &requested, &mut budget),
            Err(ErasureHostErrorV1::Conflict)
        );
        assert!(budget
            .charge_bytes(prepared.fork_read_limits().max_native_bytes() + 1)
            .is_err());
        reads.generation = reference(1);
        assert_eq!(
            reads.admit_prepared_world_replay(&prepared, &closure, &requested, &mut budget),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
    }

    #[test]
    fn replay_profile_preparation_rejects_unknown_selection_and_invalid_policy() {
        for mode in [
            WorldReplayVerifierModeV1::Reject(WorldReplayVerificationErrorV1::EvidenceUnavailable),
            WorldReplayVerifierModeV1::UnboundedRead,
        ] {
            let (mut host, closure) = world_replay_host(mode);
            let intent = test_ok(WorldReplayReadIntentV1::new(
                closure.timeline_id(),
                ErasureProtectedOperationV1::Read,
                SeqRange::all(),
                vec!["count".to_owned()],
                Vec::new(),
            ));
            assert!(test_ok(host.read_sender())
                .prepare_world_replay_read(&closure, intent)
                .is_err());
        }
        let (mut host, closure) = world_replay_host(WorldReplayVerifierModeV1::Exact);
        for (timeline, consumer) in [
            (TimelineId::new(), "count"),
            (closure.timeline_id(), "unknown"),
        ] {
            let intent = test_ok(WorldReplayReadIntentV1::new(
                timeline,
                ErasureProtectedOperationV1::Read,
                SeqRange::all(),
                vec![consumer.to_owned()],
                Vec::new(),
            ));
            assert_eq!(
                test_ok(host.read_sender())
                    .prepare_world_replay_read(&closure, intent)
                    .err(),
                Some(ErasureHostErrorV1::Conflict)
            );
        }
    }

    #[test]
    fn world_replay_admission_binds_the_installed_verifier_and_generation() {
        let mut absent_host = test_ok(ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        ));
        let absent_generation = test_ok(absent_host.gate.inventory_generation());
        let absent_closure = test_ok(
            WorldReplayClosureV1::test_fixture_with_inventory_generation(Hash::from_bytes(
                absent_generation.digest(),
            )),
        );
        let mut absent_reads = test_ok(absent_host.read_sender());
        let absent_use = replay_use(&absent_closure);
        assert_eq!(
            absent_reads.admit_world_replay(&absent_closure, &absent_use),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );

        for (mode, expected) in [
            (
                WorldReplayVerifierModeV1::Reject(WorldReplayVerificationErrorV1::MissingVerifier),
                ErasureHostErrorV1::AuthorizationDenied,
            ),
            (
                WorldReplayVerifierModeV1::Reject(
                    WorldReplayVerificationErrorV1::EvidenceUnavailable,
                ),
                ErasureHostErrorV1::AuthorizationDenied,
            ),
            (
                WorldReplayVerifierModeV1::Reject(WorldReplayVerificationErrorV1::StaleGeneration),
                ErasureHostErrorV1::StaleGeneration,
            ),
            (
                WorldReplayVerifierModeV1::Reject(WorldReplayVerificationErrorV1::ClaimUnavailable),
                ErasureHostErrorV1::AuthorizationDenied,
            ),
            (
                WorldReplayVerifierModeV1::Reject(WorldReplayVerificationErrorV1::RequestMismatch),
                ErasureHostErrorV1::Conflict,
            ),
        ] {
            let (mut host, closure) = world_replay_host(mode);
            let mut reads = test_ok(host.read_sender());
            let requested_use = replay_use(&closure);
            assert_eq!(
                reads.admit_world_replay(&closure, &requested_use),
                Err(expected)
            );
        }

        let (mut host, closure) = world_replay_host(WorldReplayVerifierModeV1::Exact);
        let generation = test_ok(host.gate.inventory_generation());
        let mut reads = test_ok(host.read_sender());
        let requested_use = replay_use(&closure);
        let capability = test_ok(reads.admit_world_replay(&closure, &requested_use));
        assert_eq!(capability.closure_digest(), closure.digest());
        assert_eq!(capability.inventory_generation(), generation);

        let wrong_timeline_use = test_ok(WorldReplayUseV1::new(
            TimelineId::new(),
            ErasureProtectedOperationV1::Read,
            pos_core::store::SeqRange::all(),
            pos_core::Seq::ZERO,
            vec!["count".to_owned()],
            Vec::new(),
        ));
        assert_eq!(
            reads.admit_world_replay(&closure, &wrong_timeline_use),
            Err(ErasureHostErrorV1::Conflict)
        );
        let unknown_consumer_use = test_ok(WorldReplayUseV1::new(
            closure.timeline_id(),
            ErasureProtectedOperationV1::Read,
            pos_core::store::SeqRange::all(),
            pos_core::Seq::ZERO,
            vec!["unknown".to_owned()],
            Vec::new(),
        ));
        assert_eq!(
            reads.admit_world_replay(&closure, &unknown_consumer_use),
            Err(ErasureHostErrorV1::Conflict)
        );

        let bad_generation = test_ok(
            WorldReplayClosureV1::test_fixture_with_inventory_generation(Hash::from_bytes([2; 32])),
        );
        assert_eq!(
            reads.admit_world_replay(&bad_generation, &replay_use(&bad_generation)),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
    }

    #[test]
    fn world_replay_admission_rejects_each_mismatched_verifier_binding() {
        for mode in [
            WorldReplayVerifierModeV1::WrongDigest,
            WorldReplayVerifierModeV1::WrongTimeline,
            WorldReplayVerifierModeV1::WrongSourceHead,
            WorldReplayVerifierModeV1::WrongGeneration,
            WorldReplayVerifierModeV1::WrongUse,
            WorldReplayVerifierModeV1::UnboundedRead,
        ] {
            let (mut host, closure) = world_replay_host(mode);
            let mut reads = test_ok(host.read_sender());
            assert_eq!(
                reads.admit_world_replay(&closure, &replay_use(&closure)),
                Err(ErasureHostErrorV1::Conflict)
            );
        }
    }

    #[test]
    fn world_replay_admission_rejects_a_stale_sender_before_verification() {
        let (mut host, closure) = world_replay_host(WorldReplayVerifierModeV1::Exact);
        let current = test_ok(host.gate.inventory_generation());
        let stale = reference(1);
        assert_ne!(stale, current);
        let mut reads = ErasureReadSenderV1 {
            host: &mut host,
            generation: stale,
        };
        assert_eq!(
            reads.admit_world_replay(&closure, &replay_use(&closure)),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
    }

    #[cfg_attr(coverage_nightly, coverage(on))]
    fn root_lineage_capability(
        host: &ErasureExecutionHostV1,
        root: TimelineId,
        limits: pos_store::ForkReplayReadLimitsV1,
    ) -> VerifiedWorldReplayV1 {
        let generation = test_ok(host.gate.inventory_generation());
        let closure = test_ok(
            WorldReplayClosureV1::test_fixture_for_timeline_with_inventory_generation(
                root,
                Hash::from_bytes(generation.digest()),
            ),
        );
        let verified = crate::world_replay::test_verified_world_replay(
            &closure,
            &replay_use(&closure),
            generation,
            pos_core::ErasureReplayClaimV1::Exact,
            limits,
        );
        crate::world_replay::test_verified_world_replay_with_fork_attribution(
            verified,
            Some(Hash::from_bytes([0xda; 32])),
            vec![test_ok(crate::WorldReplayForkSourceV1::new(root, None))],
            Vec::new(),
            limits,
        )
    }

    #[test]
    fn fork_lineage_native_errors_and_post_read_clock_refusals_keep_their_precedence() {
        use pos_core::trusted_clock::{GuardMonotonicSourceV1, ScriptedGuardMonotonicSourceV1};
        use pos_store::{
            ForkReplayAuthorityReadErrorV1 as ReadError,
            ForkReplayLineageReadErrorV1 as LineageError, ForkReplayReadLimitsV1,
        };
        use std::{sync::atomic::Ordering, time::Duration};

        let limits = test_ok(ForkReplayReadLimitsV1::new(8, 128, 512, 16_384, 1_000_000));
        for (native_error, native_mapping) in [
            (
                LineageError::Read(ReadError::Unavailable),
                ErasureHostErrorV1::AdapterFailure,
            ),
            (
                LineageError::Read(ReadError::CorruptAuthority),
                ErasureHostErrorV1::AdapterFailure,
            ),
            (
                LineageError::Read(ReadError::StorageUnavailable),
                ErasureHostErrorV1::AdapterFailure,
            ),
            (LineageError::AccessFrozen, ErasureHostErrorV1::AccessFrozen),
            (
                LineageError::Read(ReadError::Erased),
                ErasureHostErrorV1::AccessFrozen,
            ),
            (
                LineageError::Read(ReadError::KeyUnavailable),
                ErasureHostErrorV1::RecoveryUnavailable,
            ),
            (
                LineageError::ContainmentUnavailable,
                ErasureHostErrorV1::RecoveryUnavailable,
            ),
        ] {
            for post_read_mark in [
                Duration::from_millis(1),
                Duration::from_secs(2),
                Duration::ZERO,
            ] {
                // Only the native fault is injected. Recovery, topology,
                // inventory binding and the held ancestry interval are real.
                let store = fault_store(FaultModeV1::ForkReplayLineageError(native_error));
                let calls = Arc::clone(&store.lineage_read_calls);
                let mut host = test_ok(ErasureExecutionHostV1::recover_with_composition(
                    Box::new(store),
                    &ErasureCoordinatorCompositionV1::closed(),
                    ErasureRecoveryLimitsV1::compiled_maximum(),
                ));
                let root = test_ok(test_ok(host.command_sender()).create_timeline("lineage")).id();
                let capability = root_lineage_capability(&host, root, limits);
                // g0, ledger creation, validation entry and source entry are
                // all at 1ms; only the mandatory post-read sample changes.
                // The following good mark proves refusal stays latched.
                let mut clock = ScriptedGuardMonotonicSourceV1::new(
                    std::iter::repeat_n(Duration::from_millis(1), 4)
                        .chain([post_read_mark, Duration::from_millis(1)]),
                );
                let start = clock.mark();
                let mut budget = test_ok(ForkReplayReadBudgetV1::new(limits, start, &mut clock));
                let mut reads = test_ok(host.read_sender());
                let mut result = Ok(Vec::new());
                test_ok(reads.with_protected_ancestry_fence(
                    root,
                    ErasureProtectedOperationV1::Read,
                    &mut |sender| {
                        result = sender.validate_world_replay_forks(&capability, &mut budget);
                    },
                ));
                assert_eq!(calls.load(Ordering::SeqCst), 1);
                let clock_valid = post_read_mark == Duration::from_millis(1);
                let expected = if clock_valid {
                    native_mapping
                } else {
                    ErasureHostErrorV1::AdapterFailure
                };
                assert_eq!(result.map(|_| ()), Err(expected));
                assert_eq!(budget.remaining_native_bytes(), limits.max_native_bytes());
                assert_eq!(budget.check_time().is_ok(), clock_valid);
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FaultModeV1 {
        StoreBusy,
        CreateBusy,
        CloseRetained,
        BeginProtectedEffect,
        FinishProtectedEffect,
        BindGate,
        InventorySnapshot,
        NonemptyRequestInventory,
        NonemptyInventory,
        MisreportInitialExactRetry,
        MisreportExactRetry,
        MisreportStaleRecoveryGeneration,
        StaleRecovery,
        ForkRecoveryOverride,
        ForkCommit,
        ForkReceiptLookup,
        Recovery,
        EventStore,
        DeleteTimeline,
        TransitionLookup,
        SecondTransitionLookup,
        SecondTransitionMissing,
        MissingTransitionTimeline,
        MismatchedTopologyMetadata,
        DeliveryIndeterminate,
        DeliveryJournalIndeterminate,
        DeliveryMisreportedOwner,
        PersonKeys,
        ForkReplayLineageError(pos_store::ForkReplayLineageReadErrorV1),
        ForkReplayLineageCycle,
        ForkReplayLineageSubstitute,
        ForkReplayLineageMissing,
        ForkReplayHeadError(pos_store::ForkReplayLineageReadErrorV1),
        ForkReplayOversizedHead,
        ForkReplayEventsError(pos_store::ForkReplayLineageReadErrorV1),
        ForkReplayEventCount,
        ForkReplayEventSequence,
        BeginForkReplayPanic,
        ExportScanFailure,
        ExportScanRow,
        RedactionGeneration,
        ConsentSnapshotBusy,
        ConsentSnapshotSkipsRead,
        CounterfactualOutcomeUnknown,
        Passthrough,
    }

    type TimelineCreatedHookV1 = Arc<dyn Fn(TimelineId) + Send + Sync>;

    /// What a second writer did to the store, as the host's store port reports it.
    struct CurrencyControlV1 {
        moved: AtomicBool,
        probe: AtomicU8,
        stale_begins: AtomicUsize,
        fail_begin_after_stale: AtomicBool,
        snapshots_until_refusal: AtomicUsize,
        busy: AtomicBool,
        add_timeline: AtomicBool,
        second_writer_root: TimelineId,
    }

    impl Default for CurrencyControlV1 {
        fn default() -> Self {
            Self {
                moved: AtomicBool::new(false),
                probe: AtomicU8::new(PROBE_ANSWERS),
                stale_begins: AtomicUsize::new(0),
                fail_begin_after_stale: AtomicBool::new(false),
                snapshots_until_refusal: AtomicUsize::new(usize::MAX),
                busy: AtomicBool::new(false),
                add_timeline: AtomicBool::new(false),
                second_writer_root: TimelineId::new(),
            }
        }
    }

    const PROBE_ANSWERS: u8 = 0;
    const PROBE_BUSY: u8 = 1;
    const PROBE_QUARANTINED: u8 = 2;

    struct FaultStoreV1 {
        inner: MemoryStore,
        fault: FaultModeV1,
        currency: Arc<CurrencyControlV1>,
        resolve_control: Arc<ResolveStateControlV1>,
        timeline_created_hook: Option<TimelineCreatedHookV1>,
        transition_lookup_calls: Arc<std::sync::atomic::AtomicUsize>,
        lineage_read_calls: Arc<std::sync::atomic::AtomicUsize>,
        inventory_snapshot_calls: usize,
        authority_snapshot_calls: usize,
        export_scan_calls: usize,
        export_lookup_calls: usize,
        fork_recovery_override: Option<ErasureForkRecoveryV1>,
    }

    #[derive(Clone, Copy)]
    enum ResolveStateFaultV1 {
        Adapter {
            requested: ErasureReferenceV1,
            occurrence: usize,
        },
        Missing {
            requested: ErasureReferenceV1,
            occurrence: usize,
        },
        Wrong {
            requested: ErasureReferenceV1,
            replacement: ErasureReferenceV1,
            seen: bool,
        },
    }

    #[derive(Clone, Copy)]
    enum ResolveStateFaultOutcomeV1 {
        Adapter,
        Missing,
        Wrong(ErasureReferenceV1),
    }

    #[derive(Clone, Copy)]
    enum ResolveStateOccurrenceFaultV1 {
        Adapter {
            requested: ErasureReferenceV1,
            occurrence: usize,
        },
        Missing {
            requested: ErasureReferenceV1,
            occurrence: usize,
        },
    }

    struct ResolveStateControlV1 {
        fault: std::sync::Mutex<Option<ResolveStateFaultV1>>,
    }

    impl ResolveStateFaultV1 {
        const fn occurrence(self) -> Option<ResolveStateOccurrenceFaultV1> {
            match self {
                Self::Adapter {
                    requested,
                    occurrence,
                } => Some(ResolveStateOccurrenceFaultV1::Adapter {
                    requested,
                    occurrence,
                }),
                Self::Missing {
                    requested,
                    occurrence,
                } => Some(ResolveStateOccurrenceFaultV1::Missing {
                    requested,
                    occurrence,
                }),
                Self::Wrong { .. } => None,
            }
        }

        const fn reset(self) -> Self {
            match self {
                Self::Wrong {
                    requested,
                    replacement,
                    ..
                } => Self::Wrong {
                    requested,
                    replacement,
                    seen: false,
                },
                other => other,
            }
        }
    }

    impl ResolveStateOccurrenceFaultV1 {
        fn next_occurrence(self, digest: ErasureReferenceV1) -> Option<usize> {
            match self {
                Self::Adapter {
                    requested,
                    occurrence,
                }
                | Self::Missing {
                    requested,
                    occurrence,
                } => (requested == digest).then_some(occurrence.saturating_sub(1)),
            }
        }
        const fn with_occurrence(self, occurrence: usize) -> ResolveStateFaultV1 {
            match self {
                Self::Adapter { requested, .. } => ResolveStateFaultV1::Adapter {
                    requested,
                    occurrence,
                },
                Self::Missing { requested, .. } => ResolveStateFaultV1::Missing {
                    requested,
                    occurrence,
                },
            }
        }

        const fn fault_outcome(self) -> ResolveStateFaultOutcomeV1 {
            match self {
                Self::Adapter { .. } => ResolveStateFaultOutcomeV1::Adapter,
                Self::Missing { .. } => ResolveStateFaultOutcomeV1::Missing,
            }
        }
    }

    impl ResolveStateControlV1 {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                fault: std::sync::Mutex::new(None),
            })
        }

        fn set_fault(&self, fault: ResolveStateFaultV1) {
            if let Ok(mut configured) = self.fault.lock() {
                *configured = Some(fault.reset());
            }
        }

        fn outcome(&self, digest: ErasureReferenceV1) -> Option<ResolveStateFaultOutcomeV1> {
            let Ok(mut configured) = self.fault.lock() else {
                return None;
            };
            let fault = (*configured)?;
            if let Some(occurrence_fault) = fault.occurrence() {
                if let Some(remaining) = occurrence_fault.next_occurrence(digest) {
                    if remaining == 0 {
                        *configured = None;
                        return Some(occurrence_fault.fault_outcome());
                    }
                    *configured = Some(occurrence_fault.with_occurrence(remaining));
                    return None;
                }
            }
            if let ResolveStateFaultV1::Wrong {
                requested,
                replacement,
                seen,
            } = fault
            {
                if requested != digest {
                    return None;
                }
                if seen {
                    return Some(ResolveStateFaultOutcomeV1::Wrong(replacement));
                }
                *configured = Some(ResolveStateFaultV1::Wrong {
                    requested,
                    replacement,
                    seen: true,
                });
            }
            None
        }
    }

    impl pos_core::PipelineAdmissionPortV1 for FaultStoreV1 {
        fn admit_pipeline_batch(
            &mut self,
            basis: &pos_core::PipelineAdmissionBasisV1,
        ) -> Result<pos_core::PipelineOutcomeV1, CoreError> {
            pos_core::PipelineAdmissionPortV1::admit_pipeline_batch(&mut self.inner, basis)
        }

        fn purge_expired_pipeline_receipts_bounded(
            &mut self,
            limit: NonZeroUsize,
        ) -> Result<pos_core::store::PurgeOutcome, CoreError> {
            pos_core::PipelineAdmissionPortV1::purge_expired_pipeline_receipts_bounded(
                &mut self.inner,
                limit,
            )
        }

        fn lookup_pipeline_receipt(
            &mut self,
            timeline: TimelineId,
            key: pos_core::AppendDedupKey,
            attempt_id: pos_core::PipelineAttemptIdV1,
        ) -> Result<pos_core::PipelineReceiptLookupV1, CoreError> {
            pos_core::PipelineAdmissionPortV1::lookup_pipeline_receipt(
                &mut self.inner,
                timeline,
                key,
                attempt_id,
            )
        }
    }

    impl pos_core::FactualPrefixReadPortV1 for FaultStoreV1 {
        fn last_committed_factual_tick(
            &self,
            timeline: TimelineId,
        ) -> Result<pos_core::FactualHeadV1, CoreError> {
            pos_core::FactualPrefixReadPortV1::last_committed_factual_tick(&self.inner, timeline)
        }

        fn cut_tick_at(
            &self,
            timeline: TimelineId,
            seq: pos_core::Seq,
        ) -> Result<pos_core::FactualCutV1, CoreError> {
            pos_core::FactualPrefixReadPortV1::cut_tick_at(&self.inner, timeline, seq)
        }

        fn nodes_for_committed_events(
            &self,
            timeline: TimelineId,
            seqs: &[pos_core::Seq],
        ) -> Result<Vec<Option<pos_core::DependencyNodeRecordV1>>, CoreError> {
            pos_core::FactualPrefixReadPortV1::nodes_for_committed_events(
                &self.inner,
                timeline,
                seqs,
            )
        }

        fn nodes_by_digest(
            &self,
            timeline: TimelineId,
            digests: &[pos_core::Hash],
        ) -> Result<Vec<Option<pos_core::factual_dependency::BoundFactualNodeV1>>, CoreError>
        {
            pos_core::FactualPrefixReadPortV1::nodes_by_digest(&self.inner, timeline, digests)
        }

        fn last_step_node(
            &self,
            timeline: TimelineId,
            owner: &pos_core::FactualOwnerIdV1,
        ) -> Result<Option<pos_core::DependencyNodeRecordV1>, CoreError> {
            pos_core::FactualPrefixReadPortV1::last_step_node(&self.inner, timeline, owner)
        }

        fn next_factual_segment(
            &self,
            timeline: TimelineId,
        ) -> Result<pos_core::FactualNextSegmentV1, CoreError> {
            pos_core::FactualPrefixReadPortV1::next_factual_segment(&self.inner, timeline)
        }

        fn fold_cursor(
            &self,
            timeline: TimelineId,
        ) -> Result<Option<pos_core::FactualFoldCursorV1>, CoreError> {
            pos_core::FactualPrefixReadPortV1::fold_cursor(&self.inner, timeline)
        }

        fn fold_window(
            &self,
            timeline: TimelineId,
            after: pos_core::Seq,
            through: pos_core::Seq,
        ) -> Result<pos_core::FactualFoldWindowV1, CoreError> {
            pos_core::FactualPrefixReadPortV1::fold_window(&self.inner, timeline, after, through)
        }
    }

    impl FaultStoreV1 {
        /// Refuse the snapshot the control says to refuse, and otherwise let a
        /// snapshot absorb what the second writer did.
        fn observe_second_writer(&self) -> Result<(), ErasureErrorV1> {
            let remaining = &self.currency.snapshots_until_refusal;
            if remaining
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_err()
            {
                return Err(ErasureErrorV1::ProvenanceMissing);
            }
            self.currency.moved.store(false, Ordering::SeqCst);
            Ok(())
        }

        /// Report the root the second writer added, once it did.
        fn with_second_writer_root(
            &self,
            snapshot: ErasurePersistenceInventorySnapshotV1,
            limits: ErasureRecoveryLimitsV1,
        ) -> Result<ErasurePersistenceInventorySnapshotV1, ErasureErrorV1> {
            if !self.currency.add_timeline.load(Ordering::SeqCst) {
                return Ok(snapshot);
            }
            let mut topology = snapshot.topology().to_vec();
            topology.push(self.currency.second_writer_root);
            topology.sort_unstable();
            ErasurePersistenceInventorySnapshotV1::new_with_limits(
                snapshot.request_heads().to_vec(),
                topology,
                limits,
            )
        }

        fn counterfactual_outcome_is_unknown(&self) -> bool {
            self.fault == FaultModeV1::CounterfactualOutcomeUnknown
        }
    }

    impl pos_core::CounterfactualStorePortV1 for FaultStoreV1 {
        fn publish_counterfactual_facts(
            &mut self,
            fork: TimelineId,
            facts: pos_core::CounterfactualFactsV1,
        ) -> Result<pos_core::ForkGenerationV1, pos_core::CounterfactualStoreErrorV1> {
            pos_core::CounterfactualStorePortV1::publish_counterfactual_facts(
                &mut self.inner,
                fork,
                facts,
            )
        }

        fn commit_counterfactual_invalidation(
            &mut self,
            command: &pos_core::CounterfactualInvalidationCommandV1,
        ) -> Result<
            pos_core::CounterfactualInvalidationOutcomeV1,
            pos_core::CounterfactualStoreErrorV1,
        > {
            if self.counterfactual_outcome_is_unknown() {
                return Err(pos_core::CounterfactualStoreErrorV1::OutcomeUnknown);
            }
            pos_core::CounterfactualStorePortV1::commit_counterfactual_invalidation(
                &mut self.inner,
                command,
            )
        }

        fn append_counterfactual_tick(
            &mut self,
            fork: TimelineId,
            expected: &pos_core::CounterfactualBasisV1,
            drafts: &pos_core::PipelineDraftBatchV1,
        ) -> Result<pos_core::CounterfactualTickOutcomeV1, pos_core::CounterfactualStoreErrorV1>
        {
            if self.counterfactual_outcome_is_unknown() {
                return Err(pos_core::CounterfactualStoreErrorV1::OutcomeUnknown);
            }
            pos_core::CounterfactualStorePortV1::append_counterfactual_tick(
                &mut self.inner,
                fork,
                expected,
                drafts,
            )
        }

        fn current_fork_generation(
            &self,
            fork: TimelineId,
        ) -> Result<pos_core::ForkGenerationV1, pos_core::CounterfactualStoreErrorV1> {
            pos_core::CounterfactualStorePortV1::current_fork_generation(&self.inner, fork)
        }

        fn current_counterfactual_basis(
            &self,
            fork: TimelineId,
        ) -> Result<pos_core::CounterfactualBasisV1, pos_core::CounterfactualStoreErrorV1> {
            pos_core::CounterfactualStorePortV1::current_counterfactual_basis(&self.inner, fork)
        }

        fn committed_generation_receipt(
            &self,
            at: pos_core::ForkGenerationV1,
        ) -> Result<
            Option<pos_core::CounterfactualGenerationReceiptV1>,
            pos_core::CounterfactualStoreErrorV1,
        > {
            pos_core::CounterfactualStorePortV1::committed_generation_receipt(&self.inner, at)
        }

        fn last_committed_tick(
            &self,
            at: pos_core::ForkGenerationV1,
        ) -> Result<Option<u64>, pos_core::CounterfactualStoreErrorV1> {
            pos_core::CounterfactualStorePortV1::last_committed_tick(&self.inner, at)
        }

        fn read_generation_artifact(
            &self,
            at: pos_core::ForkGenerationV1,
            artifact_digest: pos_core::Hash,
        ) -> Result<Option<Vec<u8>>, pos_core::CounterfactualStoreErrorV1> {
            pos_core::CounterfactualStorePortV1::read_generation_artifact(
                &self.inner,
                at,
                artifact_digest,
            )
        }
    }

    impl pos_core::CounterfactualDependencyRecordingPortV1 for FaultStoreV1 {
        fn commit_counterfactual_invalidation_with_dependencies(
            &mut self,
            command: &pos_core::CounterfactualInvalidationCommandV1,
            record: &pos_core::TickDependencyRecordV1,
        ) -> Result<
            pos_core::CounterfactualInvalidationOutcomeV1,
            pos_core::CounterfactualStoreErrorV1,
        > {
            if self.counterfactual_outcome_is_unknown() {
                return Err(pos_core::CounterfactualStoreErrorV1::OutcomeUnknown);
            }
            pos_core::CounterfactualDependencyRecordingPortV1::
                commit_counterfactual_invalidation_with_dependencies(
                    &mut self.inner,
                    command,
                    record,
                )
        }

        fn append_counterfactual_tick_with_dependencies(
            &mut self,
            fork: TimelineId,
            expected: &pos_core::CounterfactualBasisV1,
            drafts: &pos_core::PipelineDraftBatchV1,
            record: &pos_core::TickDependencyRecordV1,
        ) -> Result<pos_core::CounterfactualTickOutcomeV1, pos_core::CounterfactualStoreErrorV1>
        {
            if self.counterfactual_outcome_is_unknown() {
                return Err(pos_core::CounterfactualStoreErrorV1::OutcomeUnknown);
            }
            pos_core::CounterfactualDependencyRecordingPortV1::
                append_counterfactual_tick_with_dependencies(
                    &mut self.inner,
                    fork,
                    expected,
                    drafts,
                    record,
                )
        }
    }

    impl pos_store::ClassifiedCounterfactualStorePortV1 for FaultStoreV1 {
        fn commit_classified_counterfactual_invalidation(
            &mut self,
            command: &pos_core::CounterfactualInvalidationCommandV1,
            record: &pos_core::TickDependencyRecordV1,
            authority: &pos_store::ClassifiedTickAuthorityV1<'_>,
            operation_base: pos_core::Hash,
        ) -> Result<
            pos_core::CounterfactualInvalidationOutcomeV1,
            pos_store::ClassifiedCounterfactualErrorV1,
        > {
            if self.counterfactual_outcome_is_unknown() {
                return Err(pos_store::ClassifiedCounterfactualErrorV1::Store(
                    pos_core::CounterfactualStoreErrorV1::OutcomeUnknown,
                ));
            }
            pos_store::ClassifiedCounterfactualStorePortV1::
                commit_classified_counterfactual_invalidation(
                    &mut self.inner,
                    command,
                    record,
                    authority,
                    operation_base,
                )
        }

        fn append_classified_counterfactual_tick(
            &mut self,
            fork: TimelineId,
            expected: &pos_core::CounterfactualBasisV1,
            drafts: &pos_core::PipelineDraftBatchV1,
            record: &pos_core::TickDependencyRecordV1,
            authority: &pos_store::ClassifiedTickAuthorityV1<'_>,
            operation_base: pos_core::Hash,
        ) -> Result<pos_core::CounterfactualTickOutcomeV1, pos_store::ClassifiedCounterfactualErrorV1>
        {
            if self.counterfactual_outcome_is_unknown() {
                return Err(pos_store::ClassifiedCounterfactualErrorV1::Store(
                    pos_core::CounterfactualStoreErrorV1::OutcomeUnknown,
                ));
            }
            pos_store::ClassifiedCounterfactualStorePortV1::append_classified_counterfactual_tick(
                &mut self.inner,
                fork,
                expected,
                drafts,
                record,
                authority,
                operation_base,
            )
        }
    }

    impl pos_core::CounterfactualDependencyReadPortV1 for FaultStoreV1 {
        fn read_sealed_prefix(
            &self,
            timeline: pos_core::TimelineId,
            through_tick: u64,
            digests: &[pos_core::Hash],
        ) -> Result<Option<pos_core::SealedPrefixV1>, pos_core::CounterfactualStoreErrorV1>
        {
            pos_core::CounterfactualDependencyReadPortV1::read_sealed_prefix(
                &self.inner,
                timeline,
                through_tick,
                digests,
            )
        }

        fn read_dependency_nodes(
            &self,
            request: &pos_core::DependencyPageRequestV1,
        ) -> Result<
            pos_core::DependencyPageV1<pos_core::DependencyNodeRecordV1>,
            pos_core::CounterfactualStoreErrorV1,
        > {
            pos_core::CounterfactualDependencyReadPortV1::read_dependency_nodes(
                &self.inner,
                request,
            )
        }

        fn read_dependency_edges(
            &self,
            request: &pos_core::DependencyPageRequestV1,
        ) -> Result<
            pos_core::DependencyPageV1<pos_core::DependencyEdgeRecordV1>,
            pos_core::CounterfactualStoreErrorV1,
        > {
            pos_core::CounterfactualDependencyReadPortV1::read_dependency_edges(
                &self.inner,
                request,
            )
        }

        fn count_dependency_edges(
            &self,
            scope: pos_core::DependencyReadScopeV1,
        ) -> Result<u64, pos_core::CounterfactualStoreErrorV1> {
            pos_core::CounterfactualDependencyReadPortV1::count_dependency_edges(&self.inner, scope)
        }
    }

    impl pos_core::PipelineAdmissionFencePublisherV1 for FaultStoreV1 {
        fn set_pipeline_admission_fence(
            &mut self,
            timeline: TimelineId,
            fence: pos_core::PipelineAdmissionFenceV1,
        ) -> Result<(), CoreError> {
            pos_core::PipelineAdmissionFencePublisherV1::set_pipeline_admission_fence(
                &mut self.inner,
                timeline,
                fence,
            )
        }

        fn pipeline_admission_fence(
            &self,
            timeline: TimelineId,
        ) -> Result<Option<pos_core::PipelineAdmissionFenceV1>, CoreError> {
            pos_core::PipelineAdmissionFencePublisherV1::pipeline_admission_fence(
                &self.inner,
                timeline,
            )
        }
    }

    impl pos_core::AuthorityPersistencePortV1 for FaultStoreV1 {
        fn bind_authority_persistence(
            &mut self,
            binding: pos_core::AuthorityPersistenceBindingV1,
        ) -> Result<(), pos_core::AuthorityPersistenceErrorV1> {
            pos_core::AuthorityPersistencePortV1::bind_authority_persistence(
                &mut self.inner,
                binding,
            )
        }

        fn issue_capability_grant(
            &mut self,
            permit: pos_core::AuthorityMutationPermitV1,
            grant: &pos_core::CapabilityGrantV1,
        ) -> Result<pos_core::AuthorityCommitOutcomeV1, pos_core::AuthorityPersistenceErrorV1>
        {
            pos_core::AuthorityPersistencePortV1::issue_capability_grant(
                &mut self.inner,
                permit,
                grant,
            )
        }

        fn revoke_capability_grant(
            &mut self,
            permit: pos_core::AuthorityMutationPermitV1,
            revocation: &pos_core::CapabilityRevocationV1,
        ) -> Result<pos_core::AuthorityCommitOutcomeV1, pos_core::AuthorityPersistenceErrorV1>
        {
            pos_core::AuthorityPersistencePortV1::revoke_capability_grant(
                &mut self.inner,
                permit,
                revocation,
            )
        }

        fn load_authority(
            &self,
            leaf_grant_id: Hash,
        ) -> Result<PersistedAuthorityV1, pos_core::AuthorityPersistenceErrorV1> {
            pos_core::AuthorityPersistencePortV1::load_authority(&self.inner, leaf_grant_id)
        }

        fn record_authorization_denial(
            &mut self,
            permit: pos_core::AuthorizationDenialPermitV1,
        ) -> Result<(), pos_core::AuthorityPersistenceErrorV1> {
            pos_core::AuthorityPersistencePortV1::record_authorization_denial(
                &mut self.inner,
                permit,
            )
        }

        fn load_authorization_denials(
            &self,
            from: u64,
            limit: usize,
        ) -> Result<
            Vec<(u64, pos_core::AuthorizationDenialEvidenceV1)>,
            pos_core::AuthorityPersistenceErrorV1,
        > {
            pos_core::AuthorityPersistencePortV1::load_authorization_denials(
                &self.inner,
                from,
                limit,
            )
        }
    }

    impl pos_core::EventStore for FaultStoreV1 {
        fn bind_erasure_gate(
            &mut self,
            gate: Arc<ErasureContainmentGateV1>,
        ) -> Result<(), CoreError> {
            if self.fault == FaultModeV1::BindGate {
                Err(CoreError::Storage("fault bind".to_owned()))
            } else {
                self.inner.bind_erasure_gate(gate)
            }
        }

        fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError> {
            if self.fault == FaultModeV1::EventStore {
                Err(CoreError::Storage("fault create".to_owned()))
            } else {
                self.inner.create_timeline(name)
            }
        }

        fn create_timeline_for_host_transition_with_meta(
            &mut self,
            permit: &ErasureTopologyTransitionPermitV1,
            meta: TimelineMeta,
        ) -> Result<Timeline, CoreError> {
            if self.fault == FaultModeV1::EventStore {
                Err(CoreError::Storage("fault create".to_owned()))
            } else if self.fault == FaultModeV1::CreateBusy {
                Err(CoreError::StoreBusy)
            } else {
                let timeline = self
                    .inner
                    .create_timeline_for_host_transition_with_meta(permit, meta)?;
                if let Some(hook) = &self.timeline_created_hook {
                    hook(timeline.id());
                }
                Ok(timeline)
            }
        }

        fn append(
            &mut self,
            timeline: TimelineId,
            drafts: &[EventDraft],
        ) -> Result<Vec<Event>, CoreError> {
            if self.fault == FaultModeV1::EventStore {
                Err(CoreError::Storage("fault append".to_owned()))
            } else {
                self.inner.append(timeline, drafts)
            }
        }

        fn read(&self, timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError> {
            if self.fault == FaultModeV1::EventStore {
                Err(CoreError::Storage("fault read".to_owned()))
            } else {
                self.inner.read(timeline, range)
            }
        }

        fn read_event_by_id(
            &self,
            timeline: TimelineId,
            event_id: EventId,
        ) -> Result<Option<Event>, CoreError> {
            if self.fault == FaultModeV1::EventStore {
                Err(CoreError::Storage("fault event lookup".to_owned()))
            } else {
                self.inner.read_event_by_id(timeline, event_id)
            }
        }

        fn fork(
            &mut self,
            parent: TimelineId,
            at_seq: Seq,
            name: &str,
        ) -> Result<Timeline, CoreError> {
            if self.fault == FaultModeV1::EventStore {
                Err(CoreError::Storage("fault fork".to_owned()))
            } else {
                self.inner.fork(parent, at_seq, name)
            }
        }

        fn fork_for_host_transition_with_meta(
            &mut self,
            permit: &ErasureTopologyTransitionPermitV1,
            parent: TimelineId,
            at_seq: Seq,
            meta: TimelineMeta,
        ) -> Result<Timeline, CoreError> {
            if self.fault == FaultModeV1::EventStore {
                Err(CoreError::Storage("fault fork".to_owned()))
            } else {
                let mut meta = meta;
                if self.fault == FaultModeV1::MismatchedTopologyMetadata {
                    meta.name = Some("adapter-substituted-fork-name".to_owned());
                }
                self.inner
                    .fork_for_host_transition_with_meta(permit, parent, at_seq, meta)
            }
        }

        fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
            if self.fault == FaultModeV1::EventStore {
                Err(CoreError::Storage("fault list".to_owned()))
            } else {
                self.inner.list_timelines()
            }
        }

        fn delete_timeline(&mut self, id: TimelineId) -> Result<(), CoreError> {
            if matches!(
                self.fault,
                FaultModeV1::EventStore | FaultModeV1::DeleteTimeline
            ) {
                Err(CoreError::Storage("fault delete".to_owned()))
            } else {
                self.inner.delete_timeline(id)
            }
        }

        fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
            if self.fault == FaultModeV1::EventStore {
                Err(CoreError::Storage("fault timeline".to_owned()))
            } else {
                self.inner.get_timeline(id)
            }
        }

        fn get_timeline_for_host_transition(
            &self,
            permit: &ErasureTopologyTransitionPermitV1,
            id: TimelineId,
        ) -> Result<Option<Timeline>, CoreError> {
            if matches!(
                self.fault,
                FaultModeV1::SecondTransitionLookup | FaultModeV1::SecondTransitionMissing
            ) && self
                .transition_lookup_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                == 1
            {
                if self.fault == FaultModeV1::SecondTransitionLookup {
                    return Err(CoreError::Storage(
                        "second transition lookup failed".to_owned(),
                    ));
                }
                return Ok(None);
            }
            if matches!(
                self.fault,
                FaultModeV1::EventStore | FaultModeV1::TransitionLookup
            ) {
                Err(CoreError::Storage(
                    "fault transition timeline lookup".to_owned(),
                ))
            } else if self.fault == FaultModeV1::MissingTransitionTimeline {
                self.inner
                    .get_timeline_for_host_transition(permit, id)
                    .map(|_| None)
            } else {
                self.inner.get_timeline_for_host_transition(permit, id)
            }
        }

        fn find_timeline_by_name_for_host_transition(
            &self,
            permit: &ErasureTopologyTransitionPermitV1,
            name: &str,
        ) -> Result<Option<Timeline>, CoreError> {
            if self.fault == FaultModeV1::EventStore {
                return Err(CoreError::Storage(
                    "fault transition name lookup".to_owned(),
                ));
            }
            self.inner
                .find_timeline_by_name_for_host_transition(permit, name)
        }

        fn load_key_registry(&self) -> Result<Option<KeyRegistryStateV1>, CoreError> {
            if self.fault == FaultModeV1::EventStore {
                Err(CoreError::Storage("fault key registry".to_owned()))
            } else {
                self.inner.load_key_registry()
            }
        }

        fn initialize_timeline_with_key_registry_for_host_transition_with_meta(
            &mut self,
            permit: &ErasureTopologyTransitionPermitV1,
            meta: &TimelineMeta,
            expected_registry: &KeyRegistryStateV1,
        ) -> Result<(Timeline, bool), CoreError> {
            if self.fault == FaultModeV1::EventStore {
                Err(CoreError::Storage("fault ledger initialization".to_owned()))
            } else {
                self.inner
                    .initialize_timeline_with_key_registry_for_host_transition_with_meta(
                        permit,
                        meta,
                        expected_registry,
                    )
            }
        }
    }

    impl person_data::PersonDataStoreV1 for FaultStoreV1 {
        fn person_data_support(&self) -> PersonDataSupportV1 {
            person_data::PersonDataStoreV1::person_data_support(&self.inner)
        }

        fn hand_person_keys(
            &mut self,
            service: Option<Arc<dyn pos_core::PersonSealPortV1>>,
        ) -> Result<(), CoreError> {
            if self.fault == FaultModeV1::PersonKeys {
                Err(CoreError::Storage("no person keys".to_owned()))
            } else {
                person_data::PersonDataStoreV1::hand_person_keys(&mut self.inner, service)
            }
        }

        #[cfg(target_os = "linux")]
        fn stored_rows_page(
            &self,
            timeline: TimelineId,
            after: Option<&[u8]>,
            max_rows: usize,
            max_bytes: usize,
        ) -> Result<pos_store::StoredRowsPageV1, CoreError> {
            person_data::PersonDataStoreV1::stored_rows_page(
                &self.inner,
                timeline,
                after,
                max_rows,
                max_bytes,
            )
        }

        fn person_key_epochs(
            &self,
        ) -> Result<std::collections::BTreeMap<EntityId, u64>, CoreError> {
            person_data::PersonDataStoreV1::person_key_epochs(&self.inner)
        }

        fn timeline_ids_with_name_prefix(
            &self,
            permit: &pos_core::HostTimelineReadPermitV1,
            prefix: &str,
        ) -> Result<Vec<TimelineId>, CoreError> {
            person_data::PersonDataStoreV1::timeline_ids_with_name_prefix(
                &self.inner,
                permit,
                prefix,
            )
        }

        fn recorded_timeline_owner(
            &self,
            permit: &pos_core::HostTimelineReadPermitV1,
            timeline: TimelineId,
        ) -> Result<Option<EntityId>, CoreError> {
            person_data::PersonDataStoreV1::recorded_timeline_owner(&self.inner, permit, timeline)
        }

        fn timeline_person_key(
            &self,
            permit: &pos_core::HostTimelineReadPermitV1,
            timeline: TimelineId,
        ) -> Result<Option<pos_store::person_seal::PersonKeyAtV1>, CoreError> {
            person_data::PersonDataStoreV1::timeline_person_key(&self.inner, permit, timeline)
        }

        fn room_request_mac(
            &self,
            person: EntityId,
            epoch: Option<u64>,
            digest: &[u8; 32],
        ) -> Result<(u64, [u8; 32]), CoreError> {
            person_data::PersonDataStoreV1::room_request_mac(&self.inner, person, epoch, digest)
        }
    }

    impl ResidentKeyStoreAccessV1 for FaultStoreV1 {
        fn resident_key_store(&mut self) -> &mut dyn pos_core::ResidentKeyStorePortV1 {
            &mut self.inner
        }
    }

    impl pos_core::ResidentPersonErasurePortV1 for FaultStoreV1 {
        fn resident_person_key(
            &self,
            identity: pos_core::KeyIdentityV1,
        ) -> Result<Option<pos_core::ResidentKeyRowV1>, pos_core::ResidentKeyStoreErrorV1> {
            pos_core::ResidentPersonErasurePortV1::resident_person_key(&self.inner, identity)
        }

        fn begin_resident_person_erasure(
            &mut self,
            identity: pos_core::KeyIdentityV1,
            request: ErasureReferenceV1,
            authorization: Hash,
        ) -> Result<pos_core::ResidentPersonErasureStepV1, pos_core::ResidentKeyStoreErrorV1>
        {
            pos_core::ResidentPersonErasurePortV1::begin_resident_person_erasure(
                &mut self.inner,
                identity,
                request,
                authorization,
            )
        }
    }

    impl pos_core::LocalReplicaResidualPortV1 for FaultStoreV1 {
        fn purge_local_replica_residue(&mut self) -> Result<(), ErasureErrorV1> {
            pos_core::LocalReplicaResidualPortV1::purge_local_replica_residue(&mut self.inner)
        }
    }

    impl pos_core::ErasureAdmissionsPortV1 for FaultStoreV1 {
        fn erasure_admissions(&self) -> Result<pos_core::ErasureAdmissionsStateV1, CoreError> {
            pos_core::ErasureAdmissionsPortV1::erasure_admissions(&self.inner)
        }

        fn set_erasure_admissions(
            &mut self,
            state: pos_core::ErasureAdmissionsStateV1,
        ) -> Result<pos_core::ErasureAdmissionsStateV1, CoreError> {
            pos_core::ErasureAdmissionsPortV1::set_erasure_admissions(&mut self.inner, state)
        }
    }

    impl super::fence_ready::ErasureFenceReadyPortV1 for FaultStoreV1 {
        fn reconcile_fence_rows_for_ready(
            &mut self,
            _inventory: &ErasureVerifiedInventoryV1,
        ) -> Result<
            pos_store::sqlite::erasure_fence_ready::ErasureFenceReadyV1,
            pos_store::sqlite::erasure_fence_ready::ErasureFenceNotReadyV1,
        > {
            Ok(pos_store::sqlite::erasure_fence_ready::ErasureFenceReadyV1::NoFenceTable)
        }

        #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
        fn timeline_has_fence_rows(&self, _timeline: TimelineId) -> Result<bool, CoreError> {
            Ok(false)
        }

        #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
        fn plant_fence_row_for_test(
            &self,
            _timeline: TimelineId,
            _lifecycle_code: i64,
        ) -> Result<(), CoreError> {
            Ok(())
        }

        #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
        fn plant_malformed_fence_row_for_test(
            &self,
            _timeline: TimelineId,
            _lifecycle_code: i64,
        ) -> Result<(), CoreError> {
            Ok(())
        }
    }

    impl pos_core::ConsentGrantAppendPortV1 for FaultStoreV1 {
        fn append_consent_grant(
            &mut self,
            grant: &pos_core::ConsentGrantAppendV1<'_>,
            build: &mut pos_core::ConsentGrantBuildV1<'_>,
            sign: &mut pos_core::ConsentGrantSignV1<'_>,
        ) -> Result<Event, CoreError> {
            pos_core::ConsentGrantAppendPortV1::append_consent_grant(
                &mut self.inner,
                grant,
                build,
                sign,
            )
        }
    }

    impl super::qualified_store::QualifiedStorePortV1 for FaultStoreV1 {
        fn inventory_baseline_moved(&self) -> Result<bool, ErasureHostErrorV1> {
            match self.currency.probe.load(Ordering::SeqCst) {
                PROBE_BUSY => Err(ErasureHostErrorV1::RecoveryUnavailable),
                PROBE_QUARANTINED => Err(ErasureHostErrorV1::AdapterFailure),
                _ => Ok(self.currency.moved.load(Ordering::SeqCst)),
            }
        }

        fn take_store_busy(&self) -> bool {
            self.fault == FaultModeV1::StoreBusy || self.currency.busy.load(Ordering::SeqCst)
        }

        fn is_owner_store(&self) -> bool {
            false
        }

        fn segment_rollover(&self) -> SegmentRolloverV1 {
            self.inner.segment_rollover_for_test()
        }

        fn close_store(self: Box<Self>) -> Result<(), super::ErasureHostCloseErrorV1> {
            if self.fault == FaultModeV1::CloseRetained {
                Err(super::ErasureHostCloseErrorV1::Retained)
            } else {
                Ok(())
            }
        }
    }

    impl super::consent_revocation::ConsentRevocationJournalPortV1 for FaultStoreV1 {
        #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
        fn consent_journal_store(
            &self,
        ) -> Option<&dyn super::consent_revocation::ConsentRevocationJournalStoreV1> {
            None
        }
    }

    impl super::consent_snapshot::ConsentSnapshotPortV1 for FaultStoreV1 {
        fn in_consent_snapshot(
            &self,
            authority: &ConsentAuthority,
            sleep: &mut dyn FnMut(Duration),
            read: &mut dyn FnMut(&dyn EventStore),
        ) -> Result<(), pos_core::ConsentAuthorityErrorV1> {
            if self.fault == FaultModeV1::ConsentSnapshotBusy {
                Err(pos_core::ConsentAuthorityErrorV1::Busy)
            } else if self.fault == FaultModeV1::ConsentSnapshotSkipsRead {
                Ok(())
            } else {
                super::consent_snapshot::ConsentSnapshotPortV1::in_consent_snapshot(
                    &self.inner,
                    authority,
                    sleep,
                    read,
                )
            }
        }

        fn begin_consent_snapshot(
            &self,
            authority: &ConsentAuthority,
            sleep: &mut dyn FnMut(Duration),
        ) -> Result<(), pos_core::ConsentAuthorityErrorV1> {
            if self.fault == FaultModeV1::ConsentSnapshotBusy {
                Err(pos_core::ConsentAuthorityErrorV1::Busy)
            } else {
                super::consent_snapshot::ConsentSnapshotPortV1::begin_consent_snapshot(
                    &self.inner,
                    authority,
                    sleep,
                )
            }
        }

        fn end_consent_snapshot(
            &self,
            authority: &ConsentAuthority,
        ) -> Result<(), pos_core::ConsentAuthorityErrorV1> {
            super::consent_snapshot::ConsentSnapshotPortV1::end_consent_snapshot(
                &self.inner,
                authority,
            )
        }

        fn require_consent_in_open_transaction(
            &self,
            authority: &ConsentAuthority,
        ) -> Result<(), pos_core::ConsentAuthorityErrorV1> {
            super::consent_snapshot::ConsentSnapshotPortV1::require_consent_in_open_transaction(
                &self.inner,
                authority,
            )
        }
    }

    impl pos_core::ErasureInventoryPersistencePortV1 for FaultStoreV1 {
        fn erasure_authority_snapshot_with_limits(
            &mut self,
            limits: ErasureRecoveryLimitsV1,
            export_targets: &[ErasureReferenceV1],
        ) -> Result<pos_core::ErasureAuthoritySnapshotV1, ErasureErrorV1> {
            self.authority_snapshot_calls += 1;
            self.inner
                .erasure_authority_snapshot_with_limits(limits, export_targets)
        }

        fn retain_erasure_object(
            &mut self,
            canonical: &[u8],
            max_bytes: usize,
        ) -> Result<ErasureReferenceV1, ErasureErrorV1> {
            self.inner.retain_erasure_object(canonical, max_bytes)
        }

        fn commit_local_owner_effect(
            &mut self,
            prepared: pos_core::PreparedLocalOwnerEffectV1,
        ) -> Result<ErasureReferenceV1, ErasureErrorV1> {
            self.inner.commit_local_owner_effect(prepared)
        }

        fn redaction_generation(&self) -> Result<u64, ErasureErrorV1> {
            if self.fault == FaultModeV1::RedactionGeneration {
                return Err(ErasureErrorV1::ReceiptCommitFailed);
            }
            self.inner.redaction_generation()
        }

        fn erasure_store_identity(&mut self) -> Result<Option<Hash>, ErasureErrorV1> {
            self.inner.erasure_store_identity()
        }

        fn init_erasure_store_identity(&mut self, id: Hash) -> Result<Hash, ErasureErrorV1> {
            self.inner.init_erasure_store_identity(id)
        }

        fn sweep_unreferenced_erasure_objects(
            &mut self,
            tags: &[&str],
            keep: &[ErasureReferenceV1],
            max: usize,
        ) -> Result<usize, ErasureErrorV1> {
            self.inner
                .sweep_unreferenced_erasure_objects(tags, keep, max)
        }

        fn retained_erasure_objects(
            &mut self,
            tag: &str,
            max: usize,
        ) -> Result<Vec<Vec<u8>>, ErasureErrorV1> {
            self.inner.retained_erasure_objects(tag, max)
        }

        fn recipient_export_publications(
            &mut self,
            timelines: &[TimelineId],
            max: usize,
        ) -> Result<Vec<pos_core::RecipientExportPublicationRowV1>, ErasureErrorV1> {
            self.export_scan_calls += 1;
            match self.fault {
                FaultModeV1::ExportScanFailure => Err(ErasureErrorV1::ProvenanceMissing),
                FaultModeV1::ExportScanRow => Ok(timelines
                    .iter()
                    .map(|timeline| pos_core::RecipientExportPublicationRowV1 {
                        export_id: [0x42; 16],
                        timeline: *timeline,
                        grantee_owner: pos_core::OwnerIdV1::from_static("recipient-export"),
                    })
                    .collect()),
                _ => self.inner.recipient_export_publications(timelines, max),
            }
        }

        fn begin_recipient_export_withdrawal(
            &mut self,
            export_id: [u8; 16],
            grantee_owner: &pos_core::OwnerIdV1,
        ) -> Result<pos_core::RecipientExportWithdrawalStateV1, ErasureErrorV1> {
            self.inner
                .begin_recipient_export_withdrawal(export_id, grantee_owner)
        }

        fn delete_recipient_export_ciphertext(
            &mut self,
            export_id: [u8; 16],
        ) -> Result<pos_core::RecipientExportWithdrawalBindingV1, ErasureErrorV1> {
            self.inner.delete_recipient_export_ciphertext(export_id)
        }

        fn recipient_export_by_target(
            &mut self,
            target: ErasureReferenceV1,
            timelines: &[TimelineId],
        ) -> Result<Option<([u8; 16], pos_core::OwnerIdV1)>, ErasureErrorV1> {
            self.export_lookup_calls += 1;
            self.inner.recipient_export_by_target(target, timelines)
        }

        fn begin_protected_effect_interval(
            &self,
        ) -> Result<ErasureProtectedEffectIntervalV1, ErasureErrorV1> {
            if self
                .currency
                .stale_begins
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_ok()
            {
                return Err(ErasureErrorV1::StaleGeneration);
            }
            if matches!(
                self.fault,
                FaultModeV1::BeginProtectedEffect | FaultModeV1::StoreBusy
            ) || self.currency.fail_begin_after_stale.load(Ordering::SeqCst)
            {
                Err(ErasureErrorV1::ReceiptCommitFailed)
            } else {
                Ok(ErasureProtectedEffectIntervalV1::Unowned)
            }
        }

        fn finish_protected_effect_interval(
            &self,
            _interval: ErasureProtectedEffectIntervalV1,
            _disposition: ErasureProtectedEffectDispositionV1,
        ) -> Result<(), ErasureErrorV1> {
            if self.fault == FaultModeV1::FinishProtectedEffect {
                Err(ErasureErrorV1::ReceiptCommitFailed)
            } else {
                Ok(())
            }
        }

        fn complete_erasure_inventory_snapshot(
            &mut self,
            maximum_requests: usize,
        ) -> Result<ErasurePersistenceInventorySnapshotV1, ErasureErrorV1> {
            if self.fault == FaultModeV1::InventorySnapshot {
                return Err(ErasureErrorV1::ProvenanceMissing);
            }
            if self.fault == FaultModeV1::NonemptyRequestInventory {
                let request = ErasureReferenceV1::from_digest([34; 32]);
                let manifest = ErasureReferenceV1::from_digest([35; 32]);
                return ErasurePersistenceInventorySnapshotV1::new(
                    vec![(request, manifest)],
                    Vec::new(),
                    maximum_requests,
                );
            }
            let fail_after_recovery = matches!(
                self.fault,
                FaultModeV1::NonemptyInventory | FaultModeV1::StoreBusy
            ) && self.inventory_snapshot_calls > 1;
            self.inventory_snapshot_calls += 1;
            if fail_after_recovery {
                return Err(ErasureErrorV1::ProvenanceMissing);
            }
            let snapshot = self
                .inner
                .complete_erasure_inventory_snapshot(maximum_requests)?;
            if matches!(self.fault, FaultModeV1::NonemptyInventory)
                && !snapshot.topology().is_empty()
            {
                Err(ErasureErrorV1::ProvenanceMissing)
            } else {
                Ok(snapshot)
            }
        }

        fn complete_erasure_inventory_snapshot_with_limits(
            &mut self,
            limits: ErasureRecoveryLimitsV1,
        ) -> Result<ErasurePersistenceInventorySnapshotV1, ErasureErrorV1> {
            if self.fault == FaultModeV1::InventorySnapshot {
                return Err(ErasureErrorV1::ProvenanceMissing);
            }
            self.observe_second_writer()?;
            if self.fault == FaultModeV1::NonemptyRequestInventory {
                return ErasurePersistenceInventorySnapshotV1::new_with_limits(
                    vec![(
                        ErasureReferenceV1::from_digest([34; 32]),
                        ErasureReferenceV1::from_digest([35; 32]),
                    )],
                    Vec::new(),
                    limits,
                );
            }
            let fail_after_recovery = matches!(
                self.fault,
                FaultModeV1::NonemptyInventory | FaultModeV1::StoreBusy
            ) && self.inventory_snapshot_calls > 1;
            self.inventory_snapshot_calls += 1;
            if fail_after_recovery {
                return Err(ErasureErrorV1::ProvenanceMissing);
            }
            let snapshot = self
                .inner
                .complete_erasure_inventory_snapshot_with_limits(limits)?;
            if matches!(self.fault, FaultModeV1::NonemptyInventory)
                && !snapshot.topology().is_empty()
            {
                Err(ErasureErrorV1::ProvenanceMissing)
            } else {
                self.with_second_writer_root(snapshot, limits)
            }
        }
    }

    impl pos_core::ErasureForkPersistencePortV1 for FaultStoreV1 {
        fn commit_fork_admission(
            &mut self,
            permit: &ErasureTopologyTransitionPermitV1,
            admission: PreparedErasureForkBatchV1,
        ) -> Result<ErasureCasOutcomeV1, ErasureErrorV1> {
            if self.fault == FaultModeV1::ForkCommit {
                return Err(ErasureErrorV1::PolicyConflict);
            }
            if self.fault == FaultModeV1::MisreportInitialExactRetry {
                return Ok(ErasureCasOutcomeV1::ExactRetry);
            }
            let outcome = self.inner.commit_fork_admission(permit, admission)?;
            if self.fault == FaultModeV1::MisreportExactRetry
                && outcome == ErasureCasOutcomeV1::ExactRetry
            {
                Ok(ErasureCasOutcomeV1::Applied)
            } else {
                Ok(outcome)
            }
        }

        fn recover_fork_admission(
            &mut self,
            operation: ErasureReferenceV1,
            successor_inventory: &ErasureVerifiedInventoryV1,
        ) -> Result<Option<ErasureForkRecoveryV1>, ErasureErrorV1> {
            if self.fault == FaultModeV1::Recovery {
                Err(ErasureErrorV1::ProvenanceMissing)
            } else if self.fault == FaultModeV1::StaleRecovery {
                Err(ErasureErrorV1::StaleGeneration)
            } else if self.fault == FaultModeV1::MisreportStaleRecoveryGeneration {
                // Test the host guard against a port that misreports a stale result.
                Ok(self.fork_recovery_override.clone())
            } else if self.fault == FaultModeV1::ForkRecoveryOverride {
                Ok(self.fork_recovery_override.clone())
            } else {
                self.inner
                    .recover_fork_admission(operation, successor_inventory)
            }
        }

        fn fork_admission_child(
            &self,
            operation: ErasureReferenceV1,
        ) -> Result<Option<TimelineId>, ErasureErrorV1> {
            if self.fault == FaultModeV1::Recovery {
                Err(ErasureErrorV1::ProvenanceMissing)
            } else if self.fault == FaultModeV1::ForkReceiptLookup {
                Err(ErasureErrorV1::ReceiptCommitFailed)
            } else {
                self.inner.fork_admission_child(operation)
            }
        }
    }

    #[test]
    fn a_stale_mode_binding_keeps_its_own_host_error() {
        assert_eq!(
            ErasureHostErrorV1::from(&CoreError::ModeBindingStale),
            ErasureHostErrorV1::ModeBindingStale
        );
        assert_eq!(
            ErasureHostErrorV1::from(&CoreError::Storage(String::new())),
            ErasureHostErrorV1::AdapterFailure
        );
    }

    impl pos_core::GatewayModeBindingPortV1 for FaultStoreV1 {
        fn bind_empty_store_mode(
            &mut self,
            permit: pos_core::GatewayModeBindPermitV1,
        ) -> Result<pos_core::GatewayModeBindingRecordV1, pos_core::GatewayModeBindingErrorV1>
        {
            pos_core::GatewayModeBindingPortV1::bind_empty_store_mode(&mut self.inner, permit)
        }

        fn attach_mode_binding(
            &mut self,
            expected: &pos_core::GatewayModeProfileRefV1,
        ) -> Result<pos_core::GatewayModeBindingRecordV1, pos_core::GatewayModeBindingErrorV1>
        {
            pos_core::GatewayModeBindingPortV1::attach_mode_binding(&mut self.inner, expected)
        }

        fn rotate_mode(
            &mut self,
            permit: pos_core::GatewayModeRotationPermitV1,
        ) -> Result<pos_core::GatewayModeBindingRecordV1, pos_core::GatewayModeBindingErrorV1>
        {
            pos_core::GatewayModeBindingPortV1::rotate_mode(&mut self.inner, permit)
        }

        fn migrate_mode(
            &mut self,
            permit: pos_core::GatewayModeMigrationPermitV1,
        ) -> Result<pos_core::GatewayModeBindingRecordV1, pos_core::GatewayModeBindingErrorV1>
        {
            pos_core::GatewayModeBindingPortV1::migrate_mode(&mut self.inner, permit)
        }

        fn load_mode_binding(
            &self,
        ) -> Result<Option<pos_core::GatewayModeBindingRecordV1>, pos_core::GatewayModeBindingErrorV1>
        {
            pos_core::GatewayModeBindingPortV1::load_mode_binding(&self.inner)
        }

        fn load_mode_binding_history(
            &self,
        ) -> Result<
            Vec<pos_core::GatewayModeBindingHistoryEntryV1>,
            pos_core::GatewayModeBindingErrorV1,
        > {
            pos_core::GatewayModeBindingPortV1::load_mode_binding_history(&self.inner)
        }

        fn load_commit_epoch(
            &self,
            timeline: TimelineId,
            local_seq: Seq,
        ) -> Result<Option<std::num::NonZeroU64>, pos_core::GatewayModeBindingErrorV1> {
            pos_core::GatewayModeBindingPortV1::load_commit_epoch(&self.inner, timeline, local_seq)
        }

        fn load_commit_epochs(
            &self,
            timeline: TimelineId,
            first: Seq,
            last: Seq,
        ) -> Result<
            std::collections::BTreeSet<std::num::NonZeroU64>,
            pos_core::GatewayModeBindingErrorV1,
        > {
            pos_core::GatewayModeBindingPortV1::load_commit_epochs(
                &self.inner,
                timeline,
                first,
                last,
            )
        }
    }

    impl pos_core::GatewayRevisionPortV1 for FaultStoreV1 {
        fn commit_gateway_revision(
            &mut self,
            draft: pos_core::GatewayRevisionDraftV1,
        ) -> Result<pos_core::GatewayRevisionCommitV1, pos_core::GatewayRevisionErrorV1> {
            pos_core::GatewayRevisionPortV1::commit_gateway_revision(&mut self.inner, draft)
        }

        fn gateway_revision_of_request(
            &mut self,
            draft: &pos_core::GatewayRevisionDraftV1,
        ) -> Result<Option<pos_core::GatewayRevisionStateV1>, pos_core::GatewayRevisionErrorV1>
        {
            pos_core::GatewayRevisionPortV1::gateway_revision_of_request(&mut self.inner, draft)
        }

        fn load_gateway_revision(
            &self,
            key: pos_core::GatewayRevisionKeyV1,
        ) -> Result<Option<pos_core::GatewayRevisionStateV1>, pos_core::GatewayRevisionErrorV1>
        {
            pos_core::GatewayRevisionPortV1::load_gateway_revision(&self.inner, key)
        }

        fn load_gateway_revision_of(
            &self,
            key: pos_core::GatewayRevisionKeyV1,
            subject: pos_core::EntityId,
        ) -> Result<Option<pos_core::GatewayRevisionStateV1>, pos_core::GatewayRevisionErrorV1>
        {
            pos_core::GatewayRevisionPortV1::load_gateway_revision_of(&self.inner, key, subject)
        }

        fn erase_gateway_revision(
            &mut self,
            permit: pos_core::GatewayRevisionErasurePermitV1,
        ) -> Result<Option<pos_core::GatewayRevisionTombstoneV1>, pos_core::GatewayRevisionErrorV1>
        {
            pos_core::GatewayRevisionPortV1::erase_gateway_revision(&mut self.inner, permit)
        }

        fn gateway_revisions_of_subject(
            &self,
            subject: pos_core::EntityId,
            maximum: usize,
        ) -> Result<Vec<pos_core::GatewayRevisionKeyV1>, pos_core::GatewayRevisionErrorV1> {
            pos_core::GatewayRevisionPortV1::gateway_revisions_of_subject(
                &self.inner,
                subject,
                maximum,
            )
        }

        fn erase_gateway_revisions(
            &mut self,
            permits: Vec<pos_core::GatewayRevisionErasurePermitV1>,
        ) -> Result<
            Vec<Option<pos_core::GatewayRevisionTombstoneV1>>,
            pos_core::GatewayRevisionErrorV1,
        > {
            pos_core::GatewayRevisionPortV1::erase_gateway_revisions(&mut self.inner, permits)
        }
    }

    impl pos_core::ExportSealPortV1 for FaultStoreV1 {
        fn commit_export_seal(
            &mut self,
            draft: pos_core::ExportSealDraftV1,
        ) -> Result<(), pos_core::ExportSealErrorV1> {
            pos_core::ExportSealPortV1::commit_export_seal(&mut self.inner, draft)
        }

        fn load_export_seal_of(
            &self,
            seal_id: [u8; 16],
            subject: pos_core::EntityId,
        ) -> Result<Option<pos_core::ExportSealStateV1>, pos_core::ExportSealErrorV1> {
            pos_core::ExportSealPortV1::load_export_seal_of(&self.inner, seal_id, subject)
        }

        fn export_seals_of_subject(
            &self,
            subject: pos_core::EntityId,
            maximum: usize,
        ) -> Result<Vec<[u8; 16]>, pos_core::ExportSealErrorV1> {
            pos_core::ExportSealPortV1::export_seals_of_subject(&self.inner, subject, maximum)
        }

        fn erase_subject_content(
            &mut self,
            revisions: Vec<pos_core::GatewayRevisionErasurePermitV1>,
            seals: Vec<pos_core::ExportSealErasurePermitV1>,
        ) -> Result<pos_core::ErasedSubjectContentV1, pos_core::ExportSealErrorV1> {
            pos_core::ExportSealPortV1::erase_subject_content(&mut self.inner, revisions, seals)
        }
    }

    impl ForkAdmissionAuthorityBootstrapPortV1 for FaultStoreV1 {
        fn begin_fork_admission_initialize(
            &mut self,
            host_key: pos_core::PublicKey,
            policy_digest: Hash,
        ) -> Result<
            pos_core::ForkAdmissionInitializeChallengeV1,
            pos_store::ForkAdmissionAuthorityErrorV1,
        > {
            self.inner
                .begin_fork_admission_initialize(host_key, policy_digest)
        }

        fn finalize_fork_admission_initialize(
            &mut self,
            challenge: &pos_core::ForkAdmissionInitializeChallengeV1,
            signature: &pos_core::Signature,
        ) -> Result<pos_core::ForkAdmissionHostRecordV1, pos_store::ForkAdmissionAuthorityErrorV1>
        {
            self.inner
                .finalize_fork_admission_initialize(challenge, signature)
        }

        fn fork_admission_host_record(
            &self,
        ) -> Result<pos_core::ForkAdmissionHostRecordV1, pos_store::ForkAdmissionAuthorityErrorV1>
        {
            self.inner.fork_admission_host_record()
        }

        fn begin_fork_admission_open(
            &mut self,
            host_key: pos_core::PublicKey,
            policy_digest: Hash,
        ) -> Result<pos_core::ForkAdmissionOpenChallengeV1, pos_store::ForkAdmissionAuthorityErrorV1>
        {
            self.inner
                .begin_fork_admission_open(host_key, policy_digest)
        }

        fn finalize_fork_admission_open(
            &mut self,
            challenge: &pos_core::ForkAdmissionOpenChallengeV1,
            signature: &pos_core::Signature,
        ) -> Result<ForkAdmissionAuthoritySessionV1, pos_store::ForkAdmissionAuthorityErrorV1>
        {
            self.inner
                .finalize_fork_admission_open(challenge, signature)
        }

        fn advance_fork_admission_wall_fence(
            &mut self,
            session: &ForkAdmissionAuthoritySessionV1,
        ) -> Result<(), pos_store::ForkAdmissionAuthorityErrorV1> {
            self.inner.advance_fork_admission_wall_fence(session)
        }
    }

    impl ForkAdmissionAuthorityPortV1 for FaultStoreV1 {
        fn execute_fork_admission_command(
            &mut self,
            session: &ForkAdmissionAuthoritySessionV1,
            policy: &ForkAuthenticationPolicyV1,
            command: &ForkAdmissionHostCommandV1,
        ) -> AdmittedForkResultV1 {
            self.inner
                .execute_fork_admission_command(session, policy, command)
        }

        fn recover_fork_admission_command(
            &mut self,
            session: &ForkAdmissionAuthoritySessionV1,
            proof: &ForkAdmissionRecoveryProofV1,
        ) -> AdmittedForkResultV1 {
            self.inner.recover_fork_admission_command(session, proof)
        }

        fn execute_fork_admission_command_in_topology_transition(
            &mut self,
            context: &pos_core::ErasureAdmittedForkContextV1<'_>,
            session: &ForkAdmissionAuthoritySessionV1,
            policy: &ForkAuthenticationPolicyV1,
            command: &ForkAdmissionHostCommandV1,
        ) -> AdmittedForkResultV1 {
            self.inner
                .execute_fork_admission_command_in_topology_transition(
                    context, session, policy, command,
                )
        }
    }

    impl ForkEventPermitIssuerPortV1 for FaultStoreV1 {
        fn read_validated_local_fork_admission(
            &self,
            child: TimelineId,
        ) -> Result<pos_core::ForkAdmissionRecordV1, ForkEventAuthorityErrorV1> {
            self.inner.read_validated_local_fork_admission(child)
        }

        fn preflight_fork_classifier_profile(
            &self,
            sources: &[ForkClassifierSourceV1],
        ) -> Result<(), ForkEventAuthorityErrorV1> {
            self.inner.preflight_fork_classifier_profile(sources)
        }

        fn issue_classifier_registrar_permit(
            &self,
            issuer: &ForkEventPermitIssuerV1,
            session: &ForkAdmissionAuthoritySessionV1,
            child: TimelineId,
            source: ForkClassifierSourceV1,
        ) -> Result<pos_store::ForkClassifierRegistrarPermitV1, ForkEventAuthorityErrorV1> {
            self.inner
                .issue_classifier_registrar_permit(issuer, session, child, source)
        }

        fn issue_append_source_permit(
            &self,
            issuer: &ForkEventPermitIssuerV1,
            session: &ForkAdmissionAuthoritySessionV1,
            child: TimelineId,
            selected: &ForkClassifierSourceV1,
            source: pos_core::ForkAppendSourceIdentityV1,
        ) -> Result<pos_store::ForkAppendSourcePermitV1, ForkEventAuthorityErrorV1> {
            self.inner
                .issue_append_source_permit(issuer, session, child, selected, source)
        }
    }

    impl ForkReplayAuthorityReadPortV1 for FaultStoreV1 {
        #[cfg_attr(coverage_nightly, coverage(on))]
        fn begin_fork_replay_read_interval(
            &self,
            budget: &mut ForkReplayReadBudgetV1<'_>,
        ) -> Result<ErasureProtectedEffectIntervalV1, pos_store::ForkReplayLineageReadErrorV1>
        {
            if self.fault == FaultModeV1::BeginForkReplayPanic {
                std::panic::resume_unwind(Box::new("fork replay setup panic"));
            }
            self.inner.begin_fork_replay_read_interval(budget)
        }

        #[cfg_attr(coverage_nightly, coverage(on))]
        fn fork_replay_logical_head(
            &self,
            timeline: TimelineId,
            depth: usize,
            budget: &mut ForkReplayReadBudgetV1<'_>,
        ) -> Result<Seq, pos_store::ForkReplayLineageReadErrorV1> {
            if let FaultModeV1::ForkReplayHeadError(error) = self.fault {
                return Err(error);
            }
            self.inner
                .fork_replay_logical_head(timeline, depth, budget)
                .map(|head| {
                    if self.fault == FaultModeV1::ForkReplayOversizedHead {
                        Seq::from_u64(u64::from(u32::MAX) + 1)
                    } else {
                        head
                    }
                })
        }

        #[cfg_attr(coverage_nightly, coverage(on))]
        fn read_fork_replay_events(
            &self,
            timeline: TimelineId,
            range: SeqRange,
            bounds: EventReadBounds,
            budget: &mut ForkReplayReadBudgetV1<'_>,
        ) -> Result<Vec<Event>, pos_store::ForkReplayLineageReadErrorV1> {
            if self.fault == FaultModeV1::ForkReplayOversizedHead {
                // A distinct refusal makes reaching materialization observable
                // without allocating the adapter's claimed oversized history.
                return Err(pos_store::ForkReplayLineageReadErrorV1::AccessFrozen);
            }
            if let FaultModeV1::ForkReplayEventsError(error) = self.fault {
                return Err(error);
            }
            self.inner
                .read_fork_replay_events(timeline, range, bounds, budget)
                .map(|mut events| {
                    if self.fault == FaultModeV1::ForkReplayEventCount {
                        events.clear();
                    } else if self.fault == FaultModeV1::ForkReplayEventSequence {
                        for event in &mut events {
                            event.seq = Seq::ZERO;
                        }
                    }
                    events
                })
        }

        #[cfg_attr(coverage_nightly, coverage(on))]
        fn read_fork_replay_lineage_node(
            &self,
            timeline_id: TimelineId,
            depth: usize,
            effective_max_fork_depth: usize,
            budget: &mut ForkReplayReadBudgetV1<'_>,
        ) -> Result<
            Option<pos_store::ForkReplayLineageNodeV1>,
            pos_store::ForkReplayLineageReadErrorV1,
        > {
            self.lineage_read_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let FaultModeV1::ForkReplayLineageError(error) = self.fault {
                return Err(error);
            }
            if self.fault == FaultModeV1::ForkReplayLineageMissing {
                return Ok(None);
            }
            if self.fault == FaultModeV1::ForkReplayLineageCycle {
                return Ok(Some(pos_store::fork_replay::test_fork_replay_lineage_node(
                    timeline_id,
                    Some((timeline_id, Seq::ZERO)),
                )));
            }
            if self.fault == FaultModeV1::ForkReplayLineageSubstitute {
                return Ok(Some(pos_store::fork_replay::test_fork_replay_lineage_node(
                    TimelineId::new(),
                    None,
                )));
            }
            self.inner.read_fork_replay_lineage_node(
                timeline_id,
                depth,
                effective_max_fork_depth,
                budget,
            )
        }

        #[cfg_attr(coverage_nightly, coverage(on))]
        fn validate_fork_replay_authority(
            &self,
            requirement: &pos_store::ForkReplayRequirementV1,
            budget: &mut ForkReplayReadBudgetV1<'_>,
        ) -> Result<ForkReplayAuthorityEvidenceV1, pos_store::ForkReplayAuthorityReadErrorV1>
        {
            self.inner
                .validate_fork_replay_authority(requirement, budget)
        }
    }

    impl ForkEventProvenanceAuthorityPortV1 for FaultStoreV1 {
        fn register_classifier(
            &mut self,
            session: &ForkAdmissionAuthoritySessionV1,
            permit: &pos_store::ForkClassifierRegistrarPermitV1,
            operation: Hash,
            child: TimelineId,
        ) -> Result<ForkClassifierRegistrationReceiptV1, ForkEventAuthorityErrorV1> {
            self.inner
                .register_classifier(session, permit, operation, child)
        }

        fn append_classified(
            &mut self,
            session: &ForkAdmissionAuthoritySessionV1,
            permit: &pos_store::ForkAppendSourcePermitV1,
            operation: Hash,
            draft: EventDraft,
        ) -> Result<pos_store::ForkClassifiedAppendReceiptV1, ForkEventAuthorityErrorV1> {
            self.inner
                .append_classified(session, permit, operation, draft)
        }

        fn recover_classified_append(
            &self,
            session: &ForkAdmissionAuthoritySessionV1,
            permit: &pos_store::ForkAppendSourcePermitV1,
            operation: Hash,
            draft: &EventDraft,
        ) -> Result<Option<pos_store::ForkClassifiedAppendReceiptV1>, ForkEventAuthorityErrorV1>
        {
            self.inner
                .recover_classified_append(session, permit, operation, draft)
        }

        fn read_fork_event_suffix(
            &self,
            child: TimelineId,
            from: u64,
        ) -> Result<FaultSuffixV1, ForkEventAuthorityErrorV1> {
            self.inner.read_fork_event_suffix(child, from)
        }
    }

    /// The validated child suffix shape of the provenance port.
    type FaultSuffixV1 = Vec<(
        pos_core::EventOriginRecordV1,
        Option<pos_core::ForkInterventionAdmissionV1>,
        pos_core::ForkAppendOperationV1,
    )>;

    impl ForkAdmissionDeliveryJournalPortV1 for FaultStoreV1 {
        fn claim_fork_delivery(
            &mut self,
            session: &ForkAdmissionAuthoritySessionV1,
            tuple: ForkDeliveryTupleV1,
        ) -> Result<ForkDeliveryClaimOutcomeV1, ForkDeliveryJournalErrorV1> {
            self.inner.claim_fork_delivery(session, tuple)
        }

        fn cancel_pending_fork_delivery(
            &mut self,
            session: &ForkAdmissionAuthoritySessionV1,
            claim: ForkDeliveryClaimV1,
        ) -> Result<(), ForkDeliveryJournalErrorV1> {
            self.inner.cancel_pending_fork_delivery(session, claim)
        }

        fn execute_claimed_fork_delivery(
            &mut self,
            session: &ForkAdmissionAuthoritySessionV1,
            policy: &ForkAuthenticationPolicyV1,
            claim: ForkDeliveryClaimV1,
            command: &ForkAdmissionHostCommandV1,
        ) -> ClaimedForkDeliveryResultV1 {
            self.inner
                .execute_claimed_fork_delivery(session, policy, claim, command)
        }

        /// The delivery faults model the three ADR-109 r9 poisoning cases: a
        /// failed COMMIT after the FAC1 portion (uncertain), a failed
        /// journal-only COMMIT after a rolled-back FAC1 portion (nothing
        /// written), and a committed result that names no Fork child.
        fn execute_claimed_fork_delivery_in_topology_transition(
            &mut self,
            context: &pos_core::ErasureAdmittedForkContextV1<'_>,
            session: &ForkAdmissionAuthoritySessionV1,
            policy: &ForkAuthenticationPolicyV1,
            claim: ForkDeliveryClaimV1,
            command: &ForkAdmissionHostCommandV1,
        ) -> ClaimedForkDeliveryResultV1 {
            match self.fault {
                FaultModeV1::DeliveryIndeterminate => {
                    Err(ForkDeliveryJournalErrorV1::StorageIndeterminate)
                }
                FaultModeV1::DeliveryJournalIndeterminate => {
                    let Ok(()) =
                        context.roll_back_write_boundary(|| Ok::<(), std::convert::Infallible>(()));
                    Err(ForkDeliveryJournalErrorV1::StorageIndeterminate)
                }
                FaultModeV1::DeliveryMisreportedOwner => {
                    pos_core::PrincipalOwnerBindingV1::new(pos_core::PrincipalOwnerBindingInputV1 {
                        operation_id: Hash::from_bytes([63; 32]),
                        principal_digest: Hash::from_bytes([64; 32]),
                        owner: pos_core::OwnerIdV1::from_static("owner"),
                        origin: pos_core::ForkAuthorityOriginV1::Local,
                    })
                    .map(|binding| {
                        ForkDeliveryExecutionV1::Committed(Box::new(
                            ForkAdmissionOperationResultV1::PrincipalOwner(binding),
                        ))
                    })
                    .map_err(|_| ForkDeliveryJournalErrorV1::Corrupt)
                }
                _ => self
                    .inner
                    .execute_claimed_fork_delivery_in_topology_transition(
                        context, session, policy, claim, command,
                    ),
            }
        }

        fn recover_fork_delivery(
            &mut self,
            session: &ForkAdmissionAuthoritySessionV1,
            tuple: ForkDeliveryTupleV1,
            proof: &ForkAdmissionRecoveryProofV1,
            current_principal_digest: Hash,
        ) -> Result<ForkAdmissionOperationResultV1, ForkDeliveryJournalErrorV1> {
            self.inner
                .recover_fork_delivery(session, tuple, proof, current_principal_digest)
        }

        fn mark_fork_delivery_uncertain(
            &mut self,
            session: &ForkAdmissionAuthoritySessionV1,
            claim: ForkDeliveryClaimV1,
        ) -> Result<(), ForkDeliveryJournalErrorV1> {
            self.inner.mark_fork_delivery_uncertain(session, claim)
        }

        fn mark_fork_delivery_delivered(
            &mut self,
            session: &ForkAdmissionAuthoritySessionV1,
            claim: ForkDeliveryClaimV1,
        ) -> Result<(), ForkDeliveryJournalErrorV1> {
            self.inner.mark_fork_delivery_delivered(session, claim)
        }

        fn reconcile_fork_delivery_journal(
            &mut self,
            session: &ForkAdmissionAuthoritySessionV1,
        ) -> Result<Vec<ForkDeliveryTupleV1>, ForkDeliveryJournalErrorV1> {
            self.inner.reconcile_fork_delivery_journal(session)
        }

        fn reconcile_fork_delivery_startup(
            &mut self,
            session: &ForkAdmissionAuthoritySessionV1,
            tuple: ForkDeliveryTupleV1,
            proof: &ForkAdmissionRecoveryProofV1,
        ) -> Result<ForkDeliveryStartupOutcomeV1, ForkDeliveryJournalErrorV1> {
            self.inner
                .reconcile_fork_delivery_startup(session, tuple, proof)
        }

        fn purge_expired_fork_delivery(
            &mut self,
            session: &ForkAdmissionAuthoritySessionV1,
            tuple: ForkDeliveryTupleV1,
        ) -> Result<(), ForkDeliveryJournalErrorV1> {
            self.inner.purge_expired_fork_delivery(session, tuple)
        }
    }

    impl pos_core::ErasureStateResolverV1 for FaultStoreV1 {
        fn resolve_state(
            &self,
            digest: ErasureReferenceV1,
        ) -> Result<Option<pos_core::ErasureStateV1>, ErasureErrorV1> {
            match self.resolve_control.outcome(digest) {
                Some(ResolveStateFaultOutcomeV1::Adapter) => {
                    return Err(ErasureErrorV1::ProvenanceMissing);
                }
                Some(ResolveStateFaultOutcomeV1::Missing) => return Ok(None),
                Some(ResolveStateFaultOutcomeV1::Wrong(replacement)) => {
                    return self.inner.resolve_state(replacement);
                }
                None => {}
            }
            self.inner.resolve_state(digest)
        }
    }

    impl pos_core::ErasurePersistencePortV1 for FaultStoreV1 {
        fn read_manifest(
            &self,
            request: ErasureReferenceV1,
        ) -> Result<Option<pos_core::StoredErasureManifestV1>, ErasureErrorV1> {
            if self.fault == FaultModeV1::NonemptyRequestInventory {
                Err(ErasureErrorV1::ProvenanceMissing)
            } else {
                self.inner.read_manifest(request)
            }
        }

        fn read_object(&self, reference: ErasureReferenceV1) -> Result<Vec<u8>, ErasureErrorV1> {
            self.inner.read_object(reference)
        }

        fn read_effect(
            &self,
            manifest: ErasureReferenceV1,
        ) -> Result<pos_core::ErasureCasEffectV1, ErasureErrorV1> {
            self.inner.read_effect(manifest)
        }

        fn effect_manifest(
            &self,
            subject: ErasureReferenceV1,
        ) -> Result<Option<ErasureReferenceV1>, ErasureErrorV1> {
            self.inner.effect_manifest(subject)
        }

        fn attempt_page_ref(
            &self,
            request: ErasureReferenceV1,
            ordinal: u64,
        ) -> Result<Option<ErasureReferenceV1>, ErasureErrorV1> {
            self.inner.attempt_page_ref(request, ordinal)
        }

        fn attempt_index_count(&self, request: ErasureReferenceV1) -> Result<u64, ErasureErrorV1> {
            self.inner.attempt_index_count(request)
        }

        fn scope_node_ref(
            &self,
            request: ErasureReferenceV1,
            ordinal: u64,
        ) -> Result<Option<ErasureReferenceV1>, ErasureErrorV1> {
            self.inner.scope_node_ref(request, ordinal)
        }

        fn scope_index_count(&self, request: ErasureReferenceV1) -> Result<u64, ErasureErrorV1> {
            self.inner.scope_index_count(request)
        }

        fn administrative_resolution_ref(
            &self,
            request: ErasureReferenceV1,
            ordinal: u64,
        ) -> Result<Option<ErasureReferenceV1>, ErasureErrorV1> {
            self.inner.administrative_resolution_ref(request, ordinal)
        }

        fn administrative_resolution_index_count(
            &self,
            request: ErasureReferenceV1,
        ) -> Result<u64, ErasureErrorV1> {
            self.inner.administrative_resolution_index_count(request)
        }

        fn recovery_error_refs(
            &self,
            request: ErasureReferenceV1,
        ) -> Result<Vec<ErasureReferenceV1>, ErasureErrorV1> {
            self.inner.recovery_error_refs(request)
        }

        fn append_recovery_error(
            &mut self,
            object: pos_core::PreparedErasureRecoveryErrorV1,
        ) -> Result<(), ErasureErrorV1> {
            self.inner.append_recovery_error(object)
        }

        fn compare_and_swap(
            &mut self,
            mutation: pos_core::PreparedErasureCasV1,
        ) -> Result<ErasureCasOutcomeV1, ErasureErrorV1> {
            self.inner.compare_and_swap(mutation)
        }
    }

    #[derive(Clone, Copy)]
    struct UnusedCoordinatorAuthorityV1 {
        resolved_child_scope: Option<ErasureReferenceV1>,
    }

    impl UnusedCoordinatorAuthorityV1 {
        const fn rejecting() -> Self {
            Self {
                resolved_child_scope: None,
            }
        }
    }

    static UNUSED_COORDINATOR_AUTHORITY: UnusedCoordinatorAuthorityV1 =
        UnusedCoordinatorAuthorityV1::rejecting();

    impl ErasureCoordinatorAuthorityV1 for UnusedCoordinatorAuthorityV1 {
        fn validate_freeze_authorization_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _admission: &ErasureFreezeAdmissionEvidenceV1,
            _authorization: &ErasureFreezeAuthorizationEvidenceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_scope_extension_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_administrative_resolution_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _resolution: &ErasureAdministrativeResolutionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_attempt_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &ErasureRequestV1,
            _admission: &ErasureRetryAdmissionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_acknowledgement_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _acknowledgement: &ErasureAcknowledgementProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_receipt_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _attempt: &ErasureRetryAdmissionV1,
            _receipt: &ErasureReceiptV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn verified_topology_observation(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            manifest_digest: ErasureReferenceV1,
        ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
            Ok(Some(ErasureVerifiedTopologyObservationV1::new(
                manifest_digest,
                Vec::new(),
                Vec::new(),
            )))
        }

        fn authenticate(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &ErasureRequestV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_authorization(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            _provenance: ErasureReferenceV1,
            _decision: ErasureAuthorizationDecisionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_corrected_submission(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &ErasureRequestV1,
            _correction: &ErasureCorrectionProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_atomic_freeze(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            _requested: &ErasureStateTransitionV1,
        ) -> Result<ErasureAtomicFreezeResultV1, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_fork_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
            _input: &ErasureForkAdmissionInputV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn resolve_fork_child_scope(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _parent: TimelineId,
            _child: &TimelineMeta,
        ) -> Result<ErasureReferenceV1, ErasureErrorV1> {
            self.resolved_child_scope
                .ok_or(ErasureErrorV1::Unauthorized)
        }

        fn resolve_fork_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _requirement: ErasureForkScopeRequirementV1,
            _input: &ErasureForkAdmissionInputV1,
        ) -> Result<ErasureScopeExtensionV1, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_administrative_resolution(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _resolution: &ErasureAdministrativeResolutionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn dispatch_destruction(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            _commands: &[ErasureDestructionCommandV1],
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_attempt(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _admission: &ErasureRetryAdmissionV1,
        ) -> Result<ErasureAttemptQuotaReservationV1, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_acknowledgement(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _acknowledgement: &ErasureAcknowledgementProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_receipt(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _input: &ErasureReceiptInputV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }
    }

    #[derive(Default)]
    struct RejectedCoordinatorAuthorityV1 {
        unaffected: std::sync::Mutex<Vec<TimelineId>>,
        candidate_missing: std::sync::atomic::AtomicBool,
    }

    impl ErasureCoordinatorAuthorityV1 for RejectedCoordinatorAuthorityV1 {
        fn validate_freeze_authorization_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _admission: &ErasureFreezeAdmissionEvidenceV1,
            _authorization: &ErasureFreezeAuthorizationEvidenceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_scope_extension_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_administrative_resolution_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _resolution: &ErasureAdministrativeResolutionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_attempt_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &ErasureRequestV1,
            _admission: &ErasureRetryAdmissionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_acknowledgement_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _acknowledgement: &ErasureAcknowledgementProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_receipt_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _attempt: &ErasureRetryAdmissionV1,
            _receipt: &ErasureReceiptV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn verified_topology_observation(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            manifest_digest: ErasureReferenceV1,
        ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
            let unaffected = self
                .unaffected
                .lock()
                .map_err(|_| ErasureErrorV1::ProvenanceMissing)?
                .clone();
            Ok(Some(ErasureVerifiedTopologyObservationV1::new(
                manifest_digest,
                Vec::new(),
                unaffected,
            )))
        }

        fn verified_topology_observation_for_candidate(
            &self,
            view: &dyn ErasureAuthorityReadViewV1,
            request: ErasureReferenceV1,
            manifest_digest: ErasureReferenceV1,
            candidate: &TimelineMeta,
        ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
            if self
                .candidate_missing
                .load(std::sync::atomic::Ordering::Acquire)
            {
                return Ok(None);
            }
            {
                let mut unaffected = self
                    .unaffected
                    .lock()
                    .map_err(|_| ErasureErrorV1::ProvenanceMissing)?;
                if !unaffected.contains(&candidate.id) {
                    unaffected.push(candidate.id);
                }
            }
            self.verified_topology_observation(view, request, manifest_digest)
        }

        fn authenticate(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &ErasureRequestV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn admit_authorization(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            _provenance: ErasureReferenceV1,
            _decision: ErasureAuthorizationDecisionV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn admit_corrected_submission(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &ErasureRequestV1,
            _correction: &ErasureCorrectionProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_atomic_freeze(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            _requested: &ErasureStateTransitionV1,
        ) -> Result<ErasureAtomicFreezeResultV1, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_fork_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
            _input: &ErasureForkAdmissionInputV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn resolve_fork_child_scope(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _parent: TimelineId,
            _child: &TimelineMeta,
        ) -> Result<ErasureReferenceV1, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn resolve_fork_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _requirement: ErasureForkScopeRequirementV1,
            _input: &ErasureForkAdmissionInputV1,
        ) -> Result<ErasureScopeExtensionV1, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_administrative_resolution(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _resolution: &ErasureAdministrativeResolutionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn dispatch_destruction(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            _commands: &[ErasureDestructionCommandV1],
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_attempt(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _admission: &ErasureRetryAdmissionV1,
        ) -> Result<ErasureAttemptQuotaReservationV1, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_acknowledgement(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _acknowledgement: &ErasureAcknowledgementProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_receipt(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _input: &ErasureReceiptInputV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }
    }

    #[derive(Default)]
    struct ActiveTopologyAuthorityV1 {
        timelines: std::sync::Mutex<Vec<TimelineId>>,
        candidate_metadata: std::sync::Mutex<Vec<TimelineMeta>>,
        frozen: std::sync::atomic::AtomicBool,
        fail_fork_scope_extension: std::sync::atomic::AtomicBool,
    }

    impl ActiveTopologyAuthorityV1 {
        fn set_timeline(&self, timeline: TimelineId) -> Result<(), ErasureErrorV1> {
            self.timelines
                .lock()
                .map_err(|_| ErasureErrorV1::ProvenanceMissing)?
                .push(timeline);
            Ok(())
        }

        fn reject_fork_scope_extension(&self) {
            self.fail_fork_scope_extension
                .store(true, std::sync::atomic::Ordering::Release);
        }

        fn topology_observation(
            &self,
            manifest_digest: ErasureReferenceV1,
            timelines: Vec<TimelineId>,
        ) -> ErasureVerifiedTopologyObservationV1 {
            if self.frozen.load(std::sync::atomic::Ordering::Acquire) {
                ErasureVerifiedTopologyObservationV1::new(
                    manifest_digest,
                    timelines
                        .into_iter()
                        .map(|timeline| (timeline, reference(9)))
                        .collect(),
                    Vec::new(),
                )
            } else {
                ErasureVerifiedTopologyObservationV1::new(manifest_digest, Vec::new(), timelines)
            }
        }

        fn freeze_admission(
            &self,
            request: ErasureReferenceV1,
            requested: &ErasureStateTransitionV1,
        ) -> Result<ErasureAtomicFreezeResultV1, ErasureErrorV1> {
            let mut scope_timeline_ids = self
                .timelines
                .lock()
                .map_err(|_| ErasureErrorV1::ProvenanceMissing)?
                .clone();
            scope_timeline_ids.sort_unstable();
            let target = ErasureRequiredTargetV1 {
                artifact_class: ErasureArtifactClassV1::TimelineReplay,
                artifact_digest: reference(41),
                key_role: ErasureKeyRoleV1::DataEncryption,
                key_digest: reference(42),
                replica_set: reference(43),
                replica_id: reference(44),
            };
            let targets = vec![target];
            let scope = ErasureScopeCommitmentV1::new(ErasureScopeCommitmentInputV1 {
                request,
                scope_members: vec![reference(9)],
                scope_timeline_ids: scope_timeline_ids.clone(),
                target_closure: pos_core::erasure::target_closure_digest(&targets),
                lineage_rule: Some(reference(100)),
            })?;
            let obligation_set = ErasureObligationSetV1::new(ErasureObligationSetInputV1 {
                request,
                obligations: Vec::new(),
                policy: reference(6),
                trust: reference(8),
            })?;
            let applicability_matrix = ErasureInventoryCategoryV1::CANONICAL
                .into_iter()
                .map(|category| {
                    ErasureFreezeApplicabilityRowV1::new(
                        category,
                        0,
                        ErasureApplicabilityDecisionV1::Inapplicable,
                        None,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            let admission_input = ErasureFreezeAdmissionEvidenceInputV1 {
                request,
                scope_commitment: scope.reference(),
                obligation_set: obligation_set.reference(),
                applicability_matrix,
                freeze_position: requested
                    .freeze_position
                    .ok_or(ErasureErrorV1::ScopeInvalid)?,
                policy: obligation_set.policy(),
                trust: obligation_set.trust(),
                authorization_provenance: reference(0),
            };
            let provisional = ErasureFreezeAdmissionEvidenceV1::new(admission_input.clone())?;
            let authorization = ErasureFreezeAuthorizationEvidenceV1::new(
                ErasureFreezeAuthorizationEvidenceInputV1 {
                    admission_body_digest: provisional.authorization_body_digest()?,
                    policy: obligation_set.policy(),
                    trust: obligation_set.trust(),
                    evidence: requested.provenance.digest().to_vec(),
                },
            )?;
            let admission =
                ErasureAtomicFreezeAdmissionV1::new(ErasureAtomicFreezeAdmissionInputV1 {
                    targets,
                    scope: ErasureScopeCommitmentInputV1 {
                        request,
                        scope_members: vec![reference(9)],
                        scope_timeline_ids,
                        target_closure: pos_core::erasure::target_closure_digest(&[target]),
                        lineage_rule: Some(reference(100)),
                    },
                    obligations: Vec::new(),
                    obligation_set,
                    freeze_position: requested
                        .freeze_position
                        .ok_or(ErasureErrorV1::ScopeInvalid)?,
                    freeze_admission_evidence: ErasureFreezeAdmissionEvidenceV1::new(
                        ErasureFreezeAdmissionEvidenceInputV1 {
                            authorization_provenance: authorization.reference(),
                            ..admission_input
                        },
                    )?,
                    freeze_authorization_evidence: authorization,
                })?;
            self.frozen
                .store(true, std::sync::atomic::Ordering::Release);
            Ok(ErasureAtomicFreezeResultV1::Admitted(Box::new(admission)))
        }
    }

    impl ErasureCoordinatorAuthorityV1 for ActiveTopologyAuthorityV1 {
        fn validate_freeze_authorization_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            admission: &ErasureFreezeAdmissionEvidenceV1,
            authorization: &ErasureFreezeAuthorizationEvidenceV1,
        ) -> Result<(), ErasureErrorV1> {
            authorization.verify_admission_body_binding(admission)
        }

        fn validate_scope_extension_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_administrative_resolution_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _resolution: &ErasureAdministrativeResolutionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_attempt_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &ErasureRequestV1,
            _admission: &ErasureRetryAdmissionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_acknowledgement_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _acknowledgement: &ErasureAcknowledgementProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_receipt_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _attempt: &ErasureRetryAdmissionV1,
            _receipt: &ErasureReceiptV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn verified_topology_observation(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            manifest_digest: ErasureReferenceV1,
        ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
            let timelines = self
                .timelines
                .lock()
                .map_err(|_| ErasureErrorV1::ProvenanceMissing)?
                .clone();
            Ok(Some(self.topology_observation(manifest_digest, timelines)))
        }

        fn verified_topology_observation_for_candidate(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            manifest_digest: ErasureReferenceV1,
            candidate: &TimelineMeta,
        ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
            self.candidate_metadata
                .lock()
                .map_err(|_| ErasureErrorV1::ProvenanceMissing)?
                .push(candidate.clone());
            let mut timelines = self
                .timelines
                .lock()
                .map_err(|_| ErasureErrorV1::ProvenanceMissing)?
                .clone();
            if !timelines.contains(&candidate.id) {
                timelines.push(candidate.id);
            }
            Ok(Some(self.topology_observation(manifest_digest, timelines)))
        }

        fn authenticate(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &ErasureRequestV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn admit_authorization(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            _provenance: ErasureReferenceV1,
            _decision: ErasureAuthorizationDecisionV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn admit_corrected_submission(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &ErasureRequestV1,
            _correction: &ErasureCorrectionProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_atomic_freeze(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            request: ErasureReferenceV1,
            requested: &ErasureStateTransitionV1,
        ) -> Result<ErasureAtomicFreezeResultV1, ErasureErrorV1> {
            self.freeze_admission(request, requested)
        }

        fn admit_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_fork_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
            _input: &ErasureForkAdmissionInputV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn resolve_fork_child_scope(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _parent: TimelineId,
            _child: &TimelineMeta,
        ) -> Result<ErasureReferenceV1, ErasureErrorV1> {
            Ok(reference(128))
        }

        fn resolve_fork_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            requirement: ErasureForkScopeRequirementV1,
            input: &ErasureForkAdmissionInputV1,
        ) -> Result<ErasureScopeExtensionV1, ErasureErrorV1> {
            if self
                .fail_fork_scope_extension
                .load(std::sync::atomic::Ordering::Acquire)
            {
                return Err(ErasureErrorV1::ProvenanceMissing);
            }
            ErasureScopeExtensionV1::new(ErasureScopeExtensionInputV1 {
                request: requirement.request(),
                scope_commitment: requirement.scope_commitment(),
                fork: input.child_scope,
                child_timeline: input.child.id,
                lineage_rule: requirement.lineage_rule(),
                predecessor_extension: requirement.predecessor_extension(),
                admission_provenance: reference(129),
            })
        }

        fn admit_administrative_resolution(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _resolution: &ErasureAdministrativeResolutionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn dispatch_destruction(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            _commands: &[ErasureDestructionCommandV1],
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_attempt(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _admission: &ErasureRetryAdmissionV1,
        ) -> Result<ErasureAttemptQuotaReservationV1, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_acknowledgement(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _acknowledgement: &ErasureAcknowledgementProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_receipt(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _input: &ErasureReceiptInputV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }
    }

    struct ForkChildAuthorityV1;

    impl ErasureCoordinatorAuthorityV1 for ForkChildAuthorityV1 {
        fn validate_freeze_authorization_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _admission: &ErasureFreezeAdmissionEvidenceV1,
            _authorization: &ErasureFreezeAuthorizationEvidenceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_scope_extension_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_administrative_resolution_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _resolution: &ErasureAdministrativeResolutionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_attempt_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &ErasureRequestV1,
            _admission: &ErasureRetryAdmissionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_acknowledgement_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _acknowledgement: &ErasureAcknowledgementProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn validate_receipt_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _attempt: &ErasureRetryAdmissionV1,
            _receipt: &ErasureReceiptV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn verified_topology_observation(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            _manifest_digest: ErasureReferenceV1,
        ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn authenticate(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &ErasureRequestV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_authorization(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            _provenance: ErasureReferenceV1,
            _decision: ErasureAuthorizationDecisionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_corrected_submission(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &ErasureRequestV1,
            _correction: &ErasureCorrectionProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_atomic_freeze(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            _requested: &ErasureStateTransitionV1,
        ) -> Result<ErasureAtomicFreezeResultV1, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_fork_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
            _input: &ErasureForkAdmissionInputV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn resolve_fork_child_scope(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _parent: TimelineId,
            _child: &TimelineMeta,
        ) -> Result<ErasureReferenceV1, ErasureErrorV1> {
            Ok(ErasureReferenceV1::from_digest([128; 32]))
        }

        fn resolve_fork_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _requirement: ErasureForkScopeRequirementV1,
            _input: &ErasureForkAdmissionInputV1,
        ) -> Result<ErasureScopeExtensionV1, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_administrative_resolution(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _resolution: &ErasureAdministrativeResolutionV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn dispatch_destruction(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            _commands: &[ErasureDestructionCommandV1],
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_attempt(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _admission: &ErasureRetryAdmissionV1,
        ) -> Result<ErasureAttemptQuotaReservationV1, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_acknowledgement(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _acknowledgement: &ErasureAcknowledgementProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn admit_receipt(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _input: &ErasureReceiptInputV1,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }
    }

    /// The inner Memory store is seeded with one committed Tick, so a forwarder
    /// that returned a constant default would fail. The reads run under the
    /// open test gate: Memory's factual reads go through its erasure read
    /// fence, which refuses a store with no bound gate.
    #[test]
    fn fault_store_delegates_every_factual_prefix_read() -> Result<(), Box<dyn std::error::Error>> {
        use pos_core::counterfactual_store::test_fixtures::SeededFactualTickV1;
        use pos_core::{
            DependencyNodeCoordinateV1, DependencyNodeRecordV1, FactualCutV1, FactualHeadV1,
            FactualOwnerIdV1, FactualPrefixReadPortV1, RecordedDependencyClassV1,
            RecordedNodeOriginV1, Seq, TickDependencyRecordV1,
        };

        let mut store = fault_store(FaultModeV1::Passthrough);
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        let timeline = store.create_timeline("fault-factual-reads")?.id();
        let digest = pos_core::Hash::from_bytes([5; 32]);
        let owner_name = "driver.seeded".to_owned();
        let coordinate =
            DependencyNodeCoordinateV1::try_new(1, 0, owner_name.clone(), 0, 7, digest)?;
        let step = DependencyNodeRecordV1::try_new(
            coordinate,
            RecordedDependencyClassV1::EndogenousRecomputed,
            RecordedNodeOriginV1::Committed,
            Vec::new(),
            pos_core::Hash::from_bytes([6; 32]),
        )?;
        let nodes = vec![step.clone()];
        let origin = RecordedNodeOriginV1::Committed;
        let record = TickDependencyRecordV1::try_new(1, origin, nodes, Vec::new())?;
        let seq = Seq::from_u64(2);
        let seeded = SeededFactualTickV1 {
            record,
            first_seq: seq,
            last_seq: seq,
            event_nodes: vec![(seq, digest)],
        };
        store.inner.seed_factual_prefix(timeline, &[seeded])?;

        let head = FactualHeadV1 {
            tick: 1,
            last_seq: seq,
        };
        assert_eq!(store.last_committed_factual_tick(timeline)?, head);
        let tail = Seq::from_u64(3);
        assert_eq!(
            store.cut_tick_at(timeline, tail)?,
            FactualCutV1::Boundary { cut_tick: 1 }
        );
        let absent = Seq::from_u64(9);
        let events = store.nodes_for_committed_events(timeline, &[seq, absent])?;
        assert_eq!(events, vec![Some(step.clone()), None]);
        let absent_digest = pos_core::Hash::from_bytes([7; 32]);
        let bound = store.nodes_by_digest(timeline, &[digest, absent_digest])?;
        assert!(bound[0].is_some());
        assert!(bound[1].is_none());
        let owner = FactualOwnerIdV1::new(owner_name);
        assert_eq!(store.last_step_node(timeline, &owner)?, Some(step));
        let counts = store.next_factual_segment(timeline)?.open_counts;
        assert_eq!(counts.nodes, 1);
        Ok(())
    }

    #[test]
    fn hosted_coordinator_port_delegates_empty_persistence_reads() -> Result<(), ErasureErrorV1> {
        let mut store = fault_store(FaultModeV1::BindGate);
        let port = HostedCoordinatorPortV1::new(
            &mut store,
            &UNUSED_COORDINATOR_AUTHORITY,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        );
        let request = ErasureReferenceV1::from_digest([71; 32]);
        assert_eq!(port.resolve_state(request)?, None);
        assert_eq!(port.read_manifest(request)?, None);
        assert_eq!(
            port.read_object(request),
            Err(ErasureErrorV1::ProvenanceMissing)
        );
        assert_eq!(
            port.read_effect(request),
            Err(ErasureErrorV1::ProvenanceMissing)
        );
        assert_eq!(port.effect_manifest(request)?, None);
        assert_eq!(port.attempt_page_ref(request, 0)?, None);
        assert_eq!(port.attempt_index_count(request)?, 0);
        assert_eq!(port.scope_node_ref(request, 0)?, None);
        assert_eq!(port.scope_index_count(request)?, 0);
        assert_eq!(port.administrative_resolution_ref(request, 0)?, None);
        assert_eq!(port.administrative_resolution_index_count(request)?, 0);
        assert!(port.recovery_error_refs(request)?.is_empty());
        let observation = port.complete_erasure_inventory_observation(1)?;
        assert_eq!(
            observation,
            ErasureInventoryObservationV1::new(Vec::new(), Vec::new(), Vec::new())
        );

        Ok(())
    }

    #[test]
    fn hosted_port_reads_one_authority_view_until_a_durable_write() -> Result<(), ErasureErrorV1> {
        let mut store = fault_store(FaultModeV1::BindGate);
        {
            let port = HostedCoordinatorPortV1::new(
                &mut store,
                &UNUSED_COORDINATOR_AUTHORITY,
                ErasureRecoveryLimitsV1::compiled_maximum(),
            );
            let first = port.authority_view()?;
            let second = port.authority_view()?;
            assert_eq!(first.snapshot_generation(), second.snapshot_generation());
        }
        assert_eq!(store.authority_snapshot_calls, 1);

        // Submit writes one CAS; the rejection's authority call must read a
        // fresh view of the store that now holds the request.
        let authority = RejectedCoordinatorAuthorityV1::default();
        let request = coordinator_request()?;
        {
            let port = HostedCoordinatorPortV1::new(
                &mut store,
                &authority,
                ErasureRecoveryLimitsV1::compiled_maximum(),
            );
            let mut coordinator = ErasureCoordinatorStateMachineV1::new(port, reference(30));
            coordinator.submit(request.clone(), request.provenance())?;
            coordinator.reject(request.reference(), reference(31))?;
        }
        assert_eq!(store.authority_snapshot_calls, 3);
        Ok(())
    }

    /// ADR-138 §5: a sender scans the recipient-export publications of one
    /// scope once and resolves every later target of that scope from that
    /// scan; another scope scans again; a target the scan does not map
    /// falls back to the target lookup.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_sender_scans_each_export_scope_once() {
        let mut store = fault_store(FaultModeV1::Passthrough);
        let scope = [TimelineId::new()];
        let mut publications = None;
        for byte in [7, 8] {
            assert_eq!(
                super::local_owner::resolved_export(
                    &mut store,
                    reference(byte),
                    &scope,
                    &mut publications,
                ),
                None
            );
        }
        assert_eq!(store.export_scan_calls, 1);
        assert_eq!(store.export_lookup_calls, 2);
        assert_eq!(
            publications,
            Some((scope.to_vec(), std::collections::BTreeMap::new()))
        );
        let other = [TimelineId::new()];
        assert_eq!(
            super::local_owner::resolved_export(
                &mut store,
                reference(9),
                &other,
                &mut publications,
            ),
            None
        );
        assert_eq!(store.export_scan_calls, 2);
        assert_eq!(
            publications,
            Some((other.to_vec(), std::collections::BTreeMap::new()))
        );
    }

    /// A scanned publication resolves from the scan alone, without the
    /// target lookup.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_scanned_export_target_resolves_without_a_lookup() -> Result<(), ErasureErrorV1> {
        let mut store = fault_store(FaultModeV1::ExportScanRow);
        let owner = pos_core::OwnerIdV1::from_static("recipient-export");
        let target = pos_core::local_erasure_export_recipient_v1([0x42; 16], &owner)?;
        let mut publications = None;
        assert_eq!(
            super::local_owner::resolved_export(
                &mut store,
                target,
                &[TimelineId::new()],
                &mut publications,
            ),
            Some(([0x42; 16], owner))
        );
        assert_eq!(store.export_scan_calls, 1);
        assert_eq!(store.export_lookup_calls, 0);
        Ok(())
    }

    /// A failed scan is not kept: the next target scans again, and each
    /// target still falls back to the target lookup.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_export_scan_is_retried() {
        let mut store = fault_store(FaultModeV1::ExportScanFailure);
        let scope = [TimelineId::new()];
        let mut publications = None;
        for byte in [7, 8] {
            assert_eq!(
                super::local_owner::resolved_export(
                    &mut store,
                    reference(byte),
                    &scope,
                    &mut publications,
                ),
                None
            );
        }
        assert_eq!(store.export_scan_calls, 2);
        assert_eq!(store.export_lookup_calls, 2);
        assert_eq!(publications, None);
    }

    #[test]
    fn hosted_port_drops_its_authority_view_after_a_recovery_error() {
        let mut store = fault_store(FaultModeV1::NonemptyRequestInventory);
        {
            let port = HostedCoordinatorPortV1::new(
                &mut store,
                &UNUSED_COORDINATOR_AUTHORITY,
                ErasureRecoveryLimitsV1::compiled_maximum(),
            );
            let mut coordinator = ErasureCoordinatorStateMachineV1::new(port, reference(30));
            for _ in 0..2 {
                assert_eq!(
                    coordinator.verified_inventory(4),
                    Err(ErasureErrorV1::ProvenanceMissing)
                );
            }
        }
        // Each failed recovery appends its recovery error, so the second
        // recovery reads a fresh view instead of the cached one.
        assert_eq!(store.authority_snapshot_calls, 2);
    }

    #[test]
    fn hosted_coordinator_port_retains_recovery_failures() -> Result<(), ErasureErrorV1> {
        let mut store = fault_store(FaultModeV1::NonemptyRequestInventory);
        let request = reference(34);
        let port = HostedCoordinatorPortV1::new(
            &mut store,
            &UNUSED_COORDINATOR_AUTHORITY,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        );
        let mut coordinator = ErasureCoordinatorStateMachineV1::new(port, reference(30));
        assert_eq!(
            coordinator.verified_inventory(4),
            Err(ErasureErrorV1::ProvenanceMissing)
        );
        drop(coordinator);
        assert_eq!(store.recovery_error_refs(request)?.len(), 1);
        Ok(())
    }

    #[test]
    fn hosted_coordinator_port_fails_closed_for_unverified_request_topology() {
        let mut store = fault_store(FaultModeV1::NonemptyRequestInventory);
        let port = HostedCoordinatorPortV1::new(
            &mut store,
            &ForkChildAuthorityV1,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        );
        assert_eq!(
            port.complete_erasure_inventory_observation(4),
            Err(ErasureErrorV1::Unauthorized)
        );
    }

    #[test]
    fn hosted_coordinator_port_rejects_mismatched_request_topology_cardinality() {
        let authority = RejectedCoordinatorAuthorityV1 {
            unaffected: std::sync::Mutex::new(vec![TimelineId::new()]),
            ..Default::default()
        };
        let mut store = fault_store(FaultModeV1::NonemptyRequestInventory);
        let port = HostedCoordinatorPortV1::new(
            &mut store,
            &authority,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        );
        assert_eq!(
            port.complete_erasure_inventory_observation(4),
            Err(ErasureErrorV1::ProvenanceMissing)
        );
    }

    #[test]
    fn hosted_coordinator_port_rejects_missing_candidate_observation() {
        let authority = RejectedCoordinatorAuthorityV1::default();
        authority
            .candidate_missing
            .store(true, std::sync::atomic::Ordering::Release);
        let mut store = fault_store(FaultModeV1::NonemptyRequestInventory);
        let candidate = TimelineMeta::root("missing-candidate");
        let port = HostedCoordinatorPortV1::new(
            &mut store,
            &authority,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .with_topology_candidate(&candidate);
        assert_eq!(
            port.complete_erasure_inventory_observation(4),
            Err(ErasureErrorV1::ProvenanceMissing)
        );
    }

    #[test]
    fn active_candidate_inventory_requires_both_recovery_credentials() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let current_inventory = Arc::clone(host.inventory.as_ref().unwrap_or_else(|| {
            std::panic::resume_unwind(Box::new("empty recovery installs its inventory"))
        }));
        let candidate = TimelineMeta::root("candidate-without-authority");
        let limits = ErasureRecoveryLimitsV1::compiled_maximum();

        assert_eq!(
            host.verify_unaffected_topology_candidate(1, limits, &candidate, &current_inventory,),
            Err(ErasureErrorV1::Unauthorized)
        );
        host.authority = Some(Arc::new(UNUSED_COORDINATOR_AUTHORITY));
        assert_eq!(
            host.verify_unaffected_topology_candidate(1, limits, &candidate, &current_inventory,),
            Err(ErasureErrorV1::Unauthorized)
        );
    }

    #[test]
    fn default_candidate_observation_fails_closed() -> Result<(), ErasureErrorV1> {
        assert_eq!(
            ErasureCoordinatorAuthorityV1::verified_topology_observation_for_candidate(
                &UnusedCoordinatorAuthorityV1::rejecting(),
                &empty_authority_view()?,
                reference(1),
                reference(2),
                &TimelineMeta::root("candidate"),
            ),
            Err(ErasureErrorV1::ProvenanceMissing)
        );
        Ok(())
    }

    fn coordinator_request() -> Result<ErasureRequestV1, ErasureErrorV1> {
        ErasureRequestV1::new(pos_core::ErasureRequestInputV1 {
            request: ErasureReferenceV1::from_digest([1; 32]),
            subject: ErasureReferenceV1::from_digest([2; 32]),
            scope: pos_core::ErasureScopeV1::PrivateSubjectData,
            selectors: vec![ErasureReferenceV1::from_digest([3; 32])],
            requester: ErasureReferenceV1::from_digest([4; 32]),
            authorization: ErasureReferenceV1::from_digest([5; 32]),
            policy: ErasureReferenceV1::from_digest([6; 32]),
            request_position: 9,
            horizon_position: 20,
            provenance: ErasureReferenceV1::from_digest([7; 32]),
        })
    }

    fn lifecycle_correction(
        request: ErasureReferenceV1,
        seed: u8,
    ) -> Result<ErasureCorrectionProvenanceV1, ErasureErrorV1> {
        ErasureCorrectionProvenanceV1::new(ErasureCorrectionProvenanceInputV1 {
            rejected_request: request,
            rejected_terminal_state: reference(seed),
            correction_reason: reference(seed.wrapping_add(1)),
            authorization_provenance: reference(seed.wrapping_add(2)),
        })
    }

    fn lifecycle_admission(
        request: ErasureReferenceV1,
        seed: u8,
    ) -> Result<ErasureRetryAdmissionV1, ErasureErrorV1> {
        ErasureRetryAdmissionV1::new(ErasureRetryAdmissionInputV1 {
            request,
            attempt_ordinal: 0,
            source_receipt: None,
            unresolved_obligations: vec![reference(seed)],
            command_identities: vec![reference(seed.wrapping_add(1))],
            policy: reference(seed.wrapping_add(2)),
            trust: reference(seed.wrapping_add(3)),
            admitted_position: 1,
            deadline_position: 2,
            authorization_provenance: reference(seed.wrapping_add(4)),
        })
    }

    fn lifecycle_acknowledgement(seed: u8) -> ErasureAcknowledgementV1 {
        let target = pos_core::ErasureRequiredTargetV1 {
            artifact_class: pos_core::ErasureArtifactClassV1::TimelineReplay,
            artifact_digest: reference(seed),
            key_role: pos_core::ErasureKeyRoleV1::DataEncryption,
            key_digest: reference(seed.wrapping_add(1)),
            replica_set: reference(seed.wrapping_add(2)),
            replica_id: reference(seed.wrapping_add(3)),
        };
        ErasureAcknowledgementV1 {
            obligation: reference(seed.wrapping_sub(1)),
            target,
            owner: target.replica_id,
            evidence: reference(seed.wrapping_add(4)),
            outcome: ErasureAcknowledgementOutcomeV1::Acknowledged,
        }
    }

    fn lifecycle_resolution(
        request: ErasureReferenceV1,
        seed: u8,
    ) -> Result<ErasureAdministrativeResolutionV1, ErasureErrorV1> {
        ErasureAdministrativeResolutionV1::new(ErasureAdministrativeResolutionInputV1 {
            request,
            affected_digests: vec![reference(seed)],
            action: ErasureAdministrativeResolutionActionV1::RecoverExactEvidence,
            scope_commitment: reference(seed.wrapping_add(1)),
            policy: reference(seed.wrapping_add(2)),
            trust: reference(seed.wrapping_add(3)),
            principal: reference(seed.wrapping_add(4)),
            authorization_provenance: reference(seed.wrapping_add(5)),
            reason: reference(seed.wrapping_add(6)),
            issue_position: 1,
            predecessor_resolution: None,
        })
    }

    fn lifecycle_receipt(request: ErasureReferenceV1, seed: u8) -> ErasureReceiptInputV1 {
        ErasureReceiptInputV1 {
            request,
            terminal_state: reference(seed),
            coordinator: reference(seed.wrapping_add(1)),
            lifecycle: pos_core::ErasureLifecycleV1::Complete,
            freeze_position: 10,
            acknowledgements: Vec::new(),
            frozen_targets: Vec::new(),
            pending_owners: Vec::new(),
            failed_owners: Vec::new(),
            inventories: ErasureReceiptInventoriesV1 {
                artifacts: Vec::new(),
                keys: Vec::new(),
                replicas: Vec::new(),
                backups: Vec::new(),
            },
            replay_claim: pos_core::ErasureReplayClaimV1::Exact,
            policy: reference(seed.wrapping_add(2)),
            trust: reference(seed.wrapping_add(3)),
            provenance: reference(seed.wrapping_add(4)),
            issue_position: 1,
            signature: reference(seed.wrapping_add(5)),
            receipt_digest: reference(0),
        }
    }

    struct RejectedHostFixtureV1 {
        host: ErasureExecutionHostV1,
        authority: Arc<RejectedCoordinatorAuthorityV1>,
        resolve_control: Arc<ResolveStateControlV1>,
        request: ErasureReferenceV1,
        rejected_digest: ErasureReferenceV1,
        predecessor_digest: ErasureReferenceV1,
    }

    fn rejected_host_with_resolve_control() -> Result<RejectedHostFixtureV1, ErasureHostErrorV1> {
        rejected_host_with_resolve_control_and_fault(FaultModeV1::Recovery)
    }

    fn rejected_host_with_resolve_control_and_fault(
        fault: FaultModeV1,
    ) -> Result<RejectedHostFixtureV1, ErasureHostErrorV1> {
        let (mut store, resolve_control) = fault_store_with_control(fault);
        let authority = Arc::new(RejectedCoordinatorAuthorityV1::default());
        let request = coordinator_request().map_err(map_erasure_error)?;
        let request_reference = request.reference();
        let rejected = {
            let port = HostedCoordinatorPortV1::new(
                &mut store,
                authority.as_ref(),
                ErasureRecoveryLimitsV1::compiled_maximum(),
            );
            let mut coordinator = ErasureCoordinatorStateMachineV1::new(
                port,
                ErasureReferenceV1::from_digest([30; 32]),
            );
            coordinator
                .submit(request.clone(), request.provenance())
                .map_err(map_erasure_error)?;
            coordinator
                .reject(request_reference, reference(31))
                .map_err(map_erasure_error)?
        };
        let rejected_digest = rejected.state_digest();
        let predecessor_digest = rejected
            .previous_state()
            .ok_or(ErasureHostErrorV1::RecoveryUnavailable)?;
        let mut host = ErasureExecutionHostV1::new_closed(Box::new(store))?;
        host.authority = Some(authority.clone());
        host.coordinator = Some(reference(30));
        host.install_inventory_from_coordinator(4)?;
        Ok(RejectedHostFixtureV1 {
            host,
            authority,
            resolve_control,
            request: request_reference,
            rejected_digest,
            predecessor_digest,
        })
    }

    fn rejected_host_with_unaffected_parent(
    ) -> Result<(ErasureExecutionHostV1, TimelineId), ErasureHostErrorV1> {
        let (mut store, _) = fault_store_with_control(FaultModeV1::MissingTransitionTimeline);
        let parent = store
            .create_timeline("active-missing-parent")
            .map_store_error()?;
        let authority = Arc::new(RejectedCoordinatorAuthorityV1::default());
        authority
            .unaffected
            .lock()
            .map_err(|_| ErasureHostErrorV1::RecoveryUnavailable)?
            .push(parent.id());
        let request = coordinator_request().map_err(map_erasure_error)?;
        let request_reference = request.reference();
        {
            let port = HostedCoordinatorPortV1::new(
                &mut store,
                authority.as_ref(),
                ErasureRecoveryLimitsV1::compiled_maximum(),
            );
            let mut coordinator = ErasureCoordinatorStateMachineV1::new(port, reference(30));
            coordinator
                .submit(request.clone(), request.provenance())
                .map_err(map_erasure_error)?;
            coordinator
                .reject(request_reference, reference(31))
                .map_err(map_erasure_error)?;
        }
        let mut host = ErasureExecutionHostV1::new_closed(Box::new(store))?;
        host.authority = Some(authority);
        host.coordinator = Some(reference(30));
        host.install_inventory_from_coordinator(4)?;
        Ok((host, parent.id()))
    }

    fn active_identified_fork_host(
        fault: FaultModeV1,
    ) -> Result<
        (
            ErasureExecutionHostV1,
            Arc<ActiveTopologyAuthorityV1>,
            Timeline,
        ),
        ErasureHostErrorV1,
    > {
        let (mut store, _) = fault_store_with_control(fault);
        let authority = Arc::new(ActiveTopologyAuthorityV1::default());
        let authority_for_creation = Arc::clone(&authority);
        store.timeline_created_hook = Some(Arc::new(move |timeline| {
            let _result = authority_for_creation.set_timeline(timeline);
        }));
        let mut host = ErasureExecutionHostV1::new_closed(Box::new(store))?;
        host.authority = Some(authority.clone());
        host.coordinator = Some(reference(30));
        host.install_inventory_from_coordinator(4)?;

        let parent = host
            .command_sender()?
            .create_timeline("identified-active-parent")?;
        let request = coordinator_request().map_err(map_erasure_error)?;
        let request_reference = request.reference();
        let request_provenance = request.provenance();
        host.command_sender()?
            .submit_erasure_request(request, request_provenance)?;
        host.command_sender()?
            .authorize_erasure_request(request_reference, reference(32))?;
        host.command_sender()?.freeze_access(
            request_reference,
            &ErasureStateTransitionV1 {
                lifecycle: pos_core::ErasureLifecycleV1::AccessFrozen,
                freeze_position: Some(10),
                pending_owners: Vec::new(),
                failed_owners: Vec::new(),
                acknowledged_targets: Vec::new(),
                replay_claim: pos_core::ErasureReplayClaimV1::Exact,
                provenance: reference(39),
            },
        )?;
        Ok((host, authority, parent))
    }

    #[test]
    fn read_sender_fails_closed_for_recovery_and_history_adapter_faults(
    ) -> Result<(), ErasureHostErrorV1> {
        let RejectedHostFixtureV1 {
            mut host,
            resolve_control: control,
            request,
            rejected_digest,
            predecessor_digest,
            ..
        } = rejected_host_with_resolve_control()?;
        control.set_fault(ResolveStateFaultV1::Adapter {
            requested: predecessor_digest,
            occurrence: 1,
        });
        assert_eq!(
            host.read_sender()?.erasure_state(request),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );

        control.set_fault(ResolveStateFaultV1::Missing {
            requested: predecessor_digest,
            occurrence: 2,
        });
        assert_eq!(
            host.read_sender()?.erasure_state_history(request),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );

        control.set_fault(ResolveStateFaultV1::Adapter {
            requested: predecessor_digest,
            occurrence: 2,
        });
        assert_eq!(
            host.read_sender()?.erasure_state_history(request),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );

        control.set_fault(ResolveStateFaultV1::Wrong {
            requested: predecessor_digest,
            replacement: rejected_digest,
            seen: false,
        });
        assert_eq!(
            host.read_sender()?.erasure_state_history(request),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        Ok(())
    }

    #[test]
    fn lifecycle_sender_exposes_every_post_freeze_command() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )?;
        let request = reference(101);
        let mut sender = host.command_sender()?;
        assert_eq!(
            sender.reject_erasure_request(request, reference(132)),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        assert_eq!(
            sender.submit_corrected_erasure_request(
                coordinator_request()?,
                lifecycle_correction(request, 102)?,
            ),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        assert_eq!(
            sender.dispatch_erasure_destruction(request, &lifecycle_admission(request, 105)?),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        assert_eq!(
            sender.acknowledge_erasure(request, lifecycle_acknowledgement(110)),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        assert_eq!(
            sender.resolve_erasure_administratively(request, &lifecycle_resolution(request, 119)?),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        assert_eq!(
            sender.finalize_erasure_request(request, &lifecycle_receipt(request, 126)),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        Ok(())
    }

    #[test]
    fn hosted_coordinator_port_delegates_submission_and_scope_authority(
    ) -> Result<(), ErasureErrorV1> {
        let mut store = fault_store(FaultModeV1::BindGate);
        let port = HostedCoordinatorPortV1::new(
            &mut store,
            &ForkChildAuthorityV1,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        );
        let request = ErasureReferenceV1::from_digest([71; 32]);
        let request_object = coordinator_request()?;
        let correction = ErasureCorrectionProvenanceV1::new(ErasureCorrectionProvenanceInputV1 {
            rejected_request: request,
            rejected_terminal_state: ErasureReferenceV1::from_digest([72; 32]),
            correction_reason: ErasureReferenceV1::from_digest([73; 32]),
            authorization_provenance: ErasureReferenceV1::from_digest([74; 32]),
        })?;
        let extension = ErasureScopeExtensionV1::new(ErasureScopeExtensionInputV1 {
            request,
            scope_commitment: ErasureReferenceV1::from_digest([75; 32]),
            fork: ErasureReferenceV1::from_digest([76; 32]),
            child_timeline: pos_core::TimelineId::new(),
            lineage_rule: ErasureReferenceV1::from_digest([77; 32]),
            predecessor_extension: None,
            admission_provenance: ErasureReferenceV1::from_digest([78; 32]),
        })?;

        assert_eq!(
            port.verified_topology_observation(request, request),
            Err(ErasureErrorV1::Unauthorized)
        );
        assert_eq!(
            port.admit_corrected_submission(&request_object, &correction),
            Err(ErasureErrorV1::Unauthorized)
        );
        assert_eq!(
            port.validate_scope_extension(&extension),
            Err(ErasureErrorV1::Unauthorized)
        );
        assert_eq!(
            port.admit_scope_extension(&extension),
            Err(ErasureErrorV1::Unauthorized)
        );
        Ok(())
    }

    /// The hosted port passes the authority's freeze-authorization and Fork
    /// scope-extension refusals through unchanged.
    #[test]
    fn hosted_coordinator_port_propagates_freeze_and_fork_extension_refusals(
    ) -> Result<(), ErasureErrorV1> {
        let mut store = fault_store(FaultModeV1::BindGate);
        let port = HostedCoordinatorPortV1::new(
            &mut store,
            &ForkChildAuthorityV1,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        );
        let request = reference(82);
        let applicability_matrix = ErasureInventoryCategoryV1::CANONICAL
            .into_iter()
            .map(|category| {
                ErasureFreezeApplicabilityRowV1::new(
                    category,
                    0,
                    ErasureApplicabilityDecisionV1::Inapplicable,
                    None,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let admission =
            ErasureFreezeAdmissionEvidenceV1::new(ErasureFreezeAdmissionEvidenceInputV1 {
                request,
                scope_commitment: reference(83),
                obligation_set: reference(84),
                applicability_matrix,
                freeze_position: 1,
                policy: reference(85),
                trust: reference(86),
                authorization_provenance: reference(87),
            })?;
        let authorization =
            ErasureFreezeAuthorizationEvidenceV1::new(ErasureFreezeAuthorizationEvidenceInputV1 {
                admission_body_digest: admission.authorization_body_digest()?,
                policy: reference(85),
                trust: reference(86),
                evidence: vec![1],
            })?;
        assert_eq!(
            port.validate_freeze_authorization(&admission, &authorization),
            Err(ErasureErrorV1::Unauthorized)
        );

        let parent = TimelineId::new();
        let child = TimelineId::new();
        let extension = ErasureScopeExtensionV1::new(ErasureScopeExtensionInputV1 {
            request,
            scope_commitment: reference(83),
            fork: reference(88),
            child_timeline: child,
            lineage_rule: reference(89),
            predecessor_extension: None,
            admission_provenance: reference(90),
        })?;
        let input = ErasureForkAdmissionInputV1 {
            operation: reference(88),
            expected_inventory_generation: reference(91),
            child_scope: reference(92),
            child: TimelineMeta {
                id: child,
                mode: TimelineMode::Historical,
                name: None,
                owner: None,
                fork_point: Some((parent, Seq::ZERO)),
            },
        };
        assert_eq!(
            port.admit_fork_scope_extension(&extension, &input),
            Err(ErasureErrorV1::Unauthorized)
        );
        Ok(())
    }

    #[test]
    fn hosted_coordinator_port_delegates_resolution_and_destruction_authority(
    ) -> Result<(), ErasureErrorV1> {
        let mut store = fault_store(FaultModeV1::BindGate);
        let port = HostedCoordinatorPortV1::new(
            &mut store,
            &UNUSED_COORDINATOR_AUTHORITY,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        );
        let request = ErasureReferenceV1::from_digest([71; 32]);
        let resolution =
            ErasureAdministrativeResolutionV1::new(ErasureAdministrativeResolutionInputV1 {
                request,
                affected_digests: vec![ErasureReferenceV1::from_digest([79; 32])],
                action: ErasureAdministrativeResolutionActionV1::RecoverExactEvidence,
                scope_commitment: ErasureReferenceV1::from_digest([80; 32]),
                policy: ErasureReferenceV1::from_digest([81; 32]),
                trust: ErasureReferenceV1::from_digest([82; 32]),
                principal: ErasureReferenceV1::from_digest([83; 32]),
                authorization_provenance: ErasureReferenceV1::from_digest([84; 32]),
                reason: ErasureReferenceV1::from_digest([85; 32]),
                issue_position: 1,
                predecessor_resolution: None,
            })?;
        assert_eq!(
            port.validate_administrative_resolution(&resolution),
            Err(ErasureErrorV1::Unauthorized)
        );
        assert_eq!(
            port.admit_administrative_resolution(&resolution),
            Err(ErasureErrorV1::Unauthorized)
        );
        assert_eq!(
            port.dispatch_destruction(request, &[]),
            Err(ErasureErrorV1::Unauthorized)
        );
        Ok(())
    }

    #[test]
    fn hosted_coordinator_port_delegates_attempt_and_receipt_authority(
    ) -> Result<(), ErasureErrorV1> {
        let mut store = fault_store(FaultModeV1::BindGate);
        let port = HostedCoordinatorPortV1::new(
            &mut store,
            &UNUSED_COORDINATOR_AUTHORITY,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        );
        let request = ErasureReferenceV1::from_digest([71; 32]);
        let retry = ErasureRetryAdmissionV1::new(ErasureRetryAdmissionInputV1 {
            request,
            attempt_ordinal: 0,
            source_receipt: None,
            unresolved_obligations: vec![ErasureReferenceV1::from_digest([86; 32])],
            command_identities: vec![ErasureReferenceV1::from_digest([87; 32])],
            policy: ErasureReferenceV1::from_digest([88; 32]),
            trust: ErasureReferenceV1::from_digest([89; 32]),
            admitted_position: 1,
            deadline_position: 2,
            authorization_provenance: ErasureReferenceV1::from_digest([90; 32]),
        })?;
        let acknowledgement =
            ErasureAcknowledgementProvenanceV1::new(ErasureAcknowledgementProvenanceInputV1 {
                request,
                command: ErasureReferenceV1::from_digest([91; 32]),
                attempt: retry.reference(),
                obligation: ErasureReferenceV1::from_digest([86; 32]),
                owner: ErasureReferenceV1::from_digest([92; 32]),
                scope: ErasureReferenceV1::from_digest([93; 32]),
                outcome: ErasureAcknowledgementOutcomeV1::Acknowledged,
                evidence: ErasureReferenceV1::from_digest([94; 32]),
                policy: ErasureReferenceV1::from_digest([88; 32]),
                trust: ErasureReferenceV1::from_digest([89; 32]),
            })?;
        let receipt = ErasureReceiptInputV1 {
            request,
            terminal_state: ErasureReferenceV1::from_digest([95; 32]),
            coordinator: ErasureReferenceV1::from_digest([96; 32]),
            lifecycle: pos_core::ErasureLifecycleV1::Complete,
            freeze_position: 1,
            acknowledgements: Vec::new(),
            frozen_targets: Vec::new(),
            pending_owners: Vec::new(),
            failed_owners: Vec::new(),
            inventories: ErasureReceiptInventoriesV1 {
                artifacts: Vec::new(),
                keys: Vec::new(),
                replicas: Vec::new(),
                backups: Vec::new(),
            },
            replay_claim: pos_core::ErasureReplayClaimV1::Exact,
            policy: ErasureReferenceV1::from_digest([88; 32]),
            trust: ErasureReferenceV1::from_digest([89; 32]),
            provenance: ErasureReferenceV1::from_digest([97; 32]),
            issue_position: 2,
            signature: ErasureReferenceV1::from_digest([98; 32]),
            receipt_digest: ErasureReferenceV1::from_digest([0; 32]),
        };
        assert_eq!(
            port.admit_attempt(&retry),
            Err(ErasureErrorV1::Unauthorized)
        );
        assert_eq!(
            port.admit_acknowledgement(&acknowledgement),
            Err(ErasureErrorV1::Unauthorized)
        );
        assert_eq!(
            port.admit_receipt(&receipt),
            Err(ErasureErrorV1::Unauthorized)
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    mod registry_facade;

    #[cfg(target_os = "linux")]
    mod registry_delegation;

    mod inventory_currency;

    type SnapshotReadV1 = Result<bool, ConsentSnapshotReadErrorV1<()>>;

    fn ignore_sleep(_: Duration) {}

    fn serving_authority() -> ConsentAuthority {
        ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
    }

    fn store_snapshot_read(fault: FaultModeV1) -> Result<SnapshotReadV1, ErasureHostErrorV1> {
        let mut host =
            ErasureExecutionHostV1::recover_verified_empty(Box::new(fault_store(fault)), 4)?;
        let mut sender = host.read_sender()?;
        Ok(sender.read_in_consent_snapshot(&serving_authority(), &mut ignore_sleep, |_| Ok(true)))
    }

    fn sender_snapshot_read(
        fault: FaultModeV1,
    ) -> Result<(SnapshotReadV1, bool), ErasureHostErrorV1> {
        let mut host =
            ErasureExecutionHostV1::recover_verified_empty(Box::new(fault_store(fault)), 4)?;
        let mut sender = host.read_sender()?;
        let mut ran = false;
        let read = sender.with_consent_snapshot(&serving_authority(), &mut ignore_sleep, |_| {
            ran = true;
            Ok(true)
        });
        Ok((read, ran))
    }

    fn snapshot_refusal(error: pos_core::ConsentAuthorityErrorV1) -> SnapshotReadV1 {
        Err(ConsentSnapshotReadErrorV1::Authority(error))
    }

    #[test]
    fn a_busy_consent_snapshot_never_yields_a_value() -> Result<(), ErasureHostErrorV1> {
        assert_eq!(
            store_snapshot_read(FaultModeV1::ConsentSnapshotBusy)?,
            snapshot_refusal(pos_core::ConsentAuthorityErrorV1::Busy)
        );
        Ok(())
    }

    #[test]
    fn a_skipped_consent_snapshot_never_yields_a_value() -> Result<(), ErasureHostErrorV1> {
        assert_eq!(
            store_snapshot_read(FaultModeV1::ConsentSnapshotSkipsRead)?,
            snapshot_refusal(pos_core::ConsentAuthorityErrorV1::Quarantined)
        );
        Ok(())
    }

    #[test]
    fn a_passthrough_consent_snapshot_reads() -> Result<(), ErasureHostErrorV1> {
        assert_eq!(store_snapshot_read(FaultModeV1::Passthrough)?, Ok(true));
        Ok(())
    }

    #[test]
    fn a_busy_consent_snapshot_refuses_a_fenced_host_read() -> Result<(), ErasureHostErrorV1> {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::ConsentSnapshotBusy)),
            4,
        )?;
        host.bind_consent_read_authority(serving_authority());
        assert_eq!(
            host.read_fenced(|_| Ok(true)),
            Err(ConsentSnapshotReadErrorV1::Authority(
                pos_core::ConsentAuthorityErrorV1::Busy
            ))
        );
        Ok(())
    }

    #[test]
    fn a_busy_consent_snapshot_never_runs_the_sender_read() -> Result<(), ErasureHostErrorV1> {
        assert_eq!(
            sender_snapshot_read(FaultModeV1::ConsentSnapshotBusy)?,
            (
                snapshot_refusal(pos_core::ConsentAuthorityErrorV1::Busy),
                false
            )
        );
        Ok(())
    }

    #[test]
    fn a_passthrough_consent_snapshot_runs_the_sender_read() -> Result<(), ErasureHostErrorV1> {
        assert_eq!(
            sender_snapshot_read(FaultModeV1::Passthrough)?,
            (Ok(true), true)
        );
        Ok(())
    }

    fn fault_store_with_control(fault: FaultModeV1) -> (FaultStoreV1, Arc<ResolveStateControlV1>) {
        let resolve_control = ResolveStateControlV1::new();
        (
            FaultStoreV1 {
                inner: MemoryStore::new().without_erasure_gate(),
                fault,
                currency: Arc::default(),
                resolve_control: Arc::clone(&resolve_control),
                timeline_created_hook: None,
                transition_lookup_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                lineage_read_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                inventory_snapshot_calls: 0,
                authority_snapshot_calls: 0,
                export_scan_calls: 0,
                export_lookup_calls: 0,
                fork_recovery_override: None,
            },
            resolve_control,
        )
    }

    fn fault_store(fault: FaultModeV1) -> FaultStoreV1 {
        fault_store_with_control(fault).0
    }

    #[test]
    fn fault_store_delegates_the_person_data_reads() -> Result<(), Box<dyn std::error::Error>> {
        use person_data::PersonDataStoreV1;

        let mut store = fault_store(FaultModeV1::Passthrough);
        let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
        store.bind_erasure_gate(Arc::clone(&gate))?;
        assert!(PersonDataStoreV1::person_key_epochs(&store)?.is_empty());
        let permit = gate.host_timeline_read_permit();
        let named = PersonDataStoreV1::timeline_ids_with_name_prefix(&store, &permit, "kind/")?;
        assert!(named.is_empty());
        let unknown = TimelineId::new();
        let owner = PersonDataStoreV1::recorded_timeline_owner(&store, &permit, unknown)?;
        assert_eq!(owner, None);
        let person = EntityId::new();
        let first = PersonDataStoreV1::room_request_mac(&store, person, None, &[7; 32])?;
        let again = PersonDataStoreV1::room_request_mac(&store, person, Some(first.0), &[7; 32])?;
        assert_eq!(first, again);
        Ok(())
    }

    /// A Local preparation that refuses everything, except that with a
    /// `subject` it names that subject for every actor and holds it.
    #[cfg(target_os = "linux")]
    struct RefusingPreparationV1 {
        subject: Option<ErasureReferenceV1>,
    }

    #[cfg(target_os = "linux")]
    impl LocalErasurePreparationV1 for RefusingPreparationV1 {
        fn authenticate_submission(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _principal_ref: ErasureReferenceV1,
            _actor: EntityId,
        ) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn submissions_open(&self) -> Result<(), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn submission_fits(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _actor: EntityId,
            _scope: ErasureScopeV1,
        ) -> Result<bool, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn prepare_freeze(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
        ) -> Result<PreparedFreezeV1, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn prepare_attempt(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _erq1: &ErasureRequestV1,
            _progress: &ErasureRecordedProgressV1,
        ) -> Result<Option<(ErasureRetryAdmissionV1, Vec<u8>)>, ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn prepare_receipt(
            &self,
            _erq1: &ErasureRequestV1,
            _progress: &ErasureRecordedProgressV1,
        ) -> Result<(ErasureReceiptInputV1, Vec<Vec<u8>>), ErasureErrorV1> {
            Err(ErasureErrorV1::Unauthorized)
        }

        fn holds_subject(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _state: &ErasureVerifiedStateV1,
        ) -> bool {
            self.subject.is_some()
        }

        fn actor_subject(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _actor: EntityId,
        ) -> Result<ErasureReferenceV1, ErasureErrorV1> {
            self.subject.ok_or(ErasureErrorV1::Unauthorized)
        }
    }

    /// The ERQ1 of the Local request that [`rejected_local_host`] rejects.
    #[cfg(target_os = "linux")]
    fn local_request(
        principal: &PrincipalRefV1,
        actor: EntityId,
        erasure_id: ulid::Ulid,
    ) -> Result<ErasureRequestV1, ErasureHostErrorV1> {
        local_principal_reference(principal)
            .and_then(|principal_ref| local_erasure_subject_v1(principal_ref, actor))
            .and_then(|subject| {
                local_erasure_request_v1(erasure_id).map(|request| (subject, request))
            })
            .and_then(|(subject, request)| {
                ErasureRequestV1::new(ErasureRequestInputV1 {
                    request,
                    subject,
                    scope: ErasureScopeV1::PrivateSubjectData,
                    selectors: vec![reference(3)],
                    requester: reference(4),
                    authorization: reference(5),
                    policy: reference(6),
                    request_position: 9,
                    horizon_position: 20,
                    provenance: reference(7),
                })
            })
            .map_err(map_erasure_error)
    }

    /// Submit and reject `request` through the coordinator over `store`.
    #[cfg(target_os = "linux")]
    fn reject_through_coordinator(
        store: &mut FaultStoreV1,
        authority: &RejectedCoordinatorAuthorityV1,
        request: &ErasureRequestV1,
    ) -> Result<(), ErasureHostErrorV1> {
        let port = HostedCoordinatorPortV1::new(
            store,
            authority,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        );
        let mut coordinator = ErasureCoordinatorStateMachineV1::new(port, reference(30));
        coordinator
            .submit(request.clone(), request.provenance())
            .map_err(map_erasure_error)?;
        coordinator
            .reject(request.reference(), reference(31))
            .map(|_| ())
            .map_err(map_erasure_error)
    }

    /// Retain the ELADM1 of `request` in `store`.
    #[cfg(target_os = "linux")]
    fn retain_admission(
        store: &mut FaultStoreV1,
        request: &ErasureRequestV1,
    ) -> Result<(), ErasureHostErrorV1> {
        LocalErasureAdmissionV1 {
            request: request.reference(),
            trust: reference(71),
            mode_profile: reference(72),
            binding_epoch: 1,
        }
        .to_canonical_cbor()
        .and_then(|eladm1| {
            store.retain_erasure_object(&eladm1, ERASURE_RETAINED_OBJECT_MAX_BYTES_V1)
        })
        .map(|_| ())
        .map_err(map_erasure_error)
    }

    /// `store` bound to a Gateway mode, so a revision commit is admitted.
    #[cfg(target_os = "linux")]
    fn mode_bound(mut store: FaultStoreV1) -> Result<FaultStoreV1, ErasureHostErrorV1> {
        let profile = pos_core::GatewayModeProfileRefV1::try_new("gateway-mode-local-v1", [1; 32])
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
        let permit = pos_core::GatewayModeBindingHostV1::new().authorize_bind(profile);
        pos_core::GatewayModeBindingPortV1::bind_empty_store_mode(&mut store, permit)
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)?;
        Ok(store)
    }

    /// A host over a fault store in `fault` whose inventory holds `request`
    /// submitted and rejected through the coordinator, its ELADM1 retained,
    /// with no Local submission binding.
    #[cfg(target_os = "linux")]
    fn rejected_local_host(
        fault: FaultModeV1,
        request: &ErasureRequestV1,
    ) -> Result<ErasureExecutionHostV1, ErasureHostErrorV1> {
        let mut store = mode_bound(fault_store(fault))?;
        let authority = Arc::new(RejectedCoordinatorAuthorityV1::default());
        reject_through_coordinator(&mut store, authority.as_ref(), request)?;
        retain_admission(&mut store, request)?;
        let mut host = ErasureExecutionHostV1::new_closed(Box::new(store))?;
        host.authority = Some(authority);
        host.coordinator = Some(reference(30));
        host.install_inventory_from_coordinator(4)?;
        Ok(host)
    }

    /// Bind a Local submission whose preparation is `preparation`.
    #[cfg(target_os = "linux")]
    fn bind_local(host: &mut ErasureExecutionHostV1, preparation: RefusingPreparationV1) {
        host.local_submission = Some(LocalErasureSubmissionBindingV1 {
            principal_grant: Hash::from_bytes([73; 32]),
            authority_timeline: TimelineId::new(),
            authority_registry_digest: reference(74),
            policy: reference(75),
            store_request_reserve: 1,
            preparation: Arc::new(preparation),
            trust: reference(71),
            owners: Vec::new(),
        });
    }

    /// The `getErasure` projection of one Local request on a host over a
    /// fault store in `fault`: the request of `principal` as `actor` is
    /// submitted and rejected through the coordinator, its ELADM1 retained
    /// and a Local submission binding installed, so the projection reads
    /// every part before the store's redaction generation.
    #[cfg(target_os = "linux")]
    fn local_projection_under(
        fault: FaultModeV1,
    ) -> Result<Option<LocalErasureProjectionV1>, ErasureHostErrorV1> {
        let principal = PrincipalRefV1::try_new([69; 16], "projection.local")
            .map_err(|_| ErasureHostErrorV1::AuthorizationDenied)?;
        let actor = EntityId::new();
        let erasure_id = ulid::Ulid::from_bytes([70; 16]);
        let request = local_request(&principal, actor, erasure_id)?;
        let mut host = rejected_local_host(fault, &request)?;
        bind_local(&mut host, RefusingPreparationV1 { subject: None });
        let mut sender = host.command_sender()?;
        sender.local_erasure_projection(&principal, actor, erasure_id)
    }

    /// The draft of a revision of `subject`.
    #[cfg(target_os = "linux")]
    fn revision_draft(
        subject: EntityId,
    ) -> Result<pos_core::GatewayRevisionDraftV1, pos_core::GatewayRevisionErrorV1> {
        pos_core::GatewayRevisionDraftV1::try_new(
            pos_core::GatewayRevisionIdempotencyV1::new(
                [9; 16],
                pos_core::GatewayRevisionKindV1::Preference,
                [2; 32],
                [3; 32],
            ),
            [4; 16],
            None,
            subject,
            [5; 32],
            vec![6],
        )
    }

    /// The key the first commit of [`revision_draft`] lands at.
    #[cfg(target_os = "linux")]
    fn revision_key() -> pos_core::GatewayRevisionKeyV1 {
        pos_core::GatewayRevisionKeyV1::new(
            pos_core::GatewayRevisionKindV1::Preference,
            [4; 16],
            std::num::NonZeroU64::MIN,
        )
    }

    /// Commit [`revision_draft`] of `subject` through the host's port.
    #[cfg(target_os = "linux")]
    fn commit_revision_of(
        host: &mut ErasureExecutionHostV1,
        subject: EntityId,
    ) -> Result<Result<(), pos_core::GatewayRevisionErrorV1>, Box<dyn std::error::Error>> {
        let draft = revision_draft(subject)?;
        host.assign_test_person_key(subject)?;
        Ok(host
            .command_sender()?
            .with_gateway_revisions(|port| port.commit_gateway_revision(draft).map(drop))?)
    }

    /// What the host's port loads at [`revision_key`] and lists for
    /// `subject`.
    #[cfg(target_os = "linux")]
    fn reads_of_revision(
        host: &mut ErasureExecutionHostV1,
        subject: EntityId,
    ) -> Result<(bool, Vec<pos_core::GatewayRevisionKeyV1>), Box<dyn std::error::Error>> {
        Ok(host.command_sender()?.with_gateway_revisions(|port| {
            (
                matches!(port.load_gateway_revision(revision_key()), Ok(Some(_))),
                port.gateway_revisions_of_subject(subject, 8)
                    .unwrap_or_default(),
            )
        })?)
    }

    /// The rejected Local request the revision fence tests install, and the
    /// actor whose subject it names.
    #[cfg(target_os = "linux")]
    fn fixture_request() -> Result<(ErasureRequestV1, EntityId), ErasureHostErrorV1> {
        let principal = PrincipalRefV1::try_new([69; 16], "projection.local")
            .map_err(|_| ErasureHostErrorV1::AuthorizationDenied)?;
        let actor = EntityId::new();
        local_request(&principal, actor, ulid::Ulid::from_bytes([70; 16]))
            .map(|request| (request, actor))
    }

    /// A host holding the fixture request, onto which `actor` commits a
    /// revision before a Local composition binds a preparation that holds the
    /// subject when `holds`, and cannot name it otherwise.
    #[cfg(target_os = "linux")]
    fn host_fenced_after_a_commit(
        holds: bool,
    ) -> Result<(ErasureExecutionHostV1, EntityId), Box<dyn std::error::Error>> {
        let (request, actor) = fixture_request()?;
        let mut host = rejected_local_host(FaultModeV1::Passthrough, &request)?;
        assert_eq!(commit_revision_of(&mut host, actor)?, Ok(()));
        let subject = holds.then(|| request.subject());
        bind_local(&mut host, RefusingPreparationV1 { subject });
        Ok((host, actor))
    }

    /// A revision commit on a host whose Local composition cannot name the
    /// subject fails closed with `Unavailable`; a load is not fenced.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_revision_commit_fails_closed_when_the_fence_cannot_be_read(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (mut host, actor) = host_fenced_after_a_commit(false)?;
        assert_eq!(
            commit_revision_of(&mut host, actor)?,
            Err(pos_core::GatewayRevisionErrorV1::Unavailable)
        );
        let (loaded, _) = reads_of_revision(&mut host, actor)?;
        assert!(loaded);
        Ok(())
    }

    /// While the subject is frozen, a replay of a revision committed before
    /// the freeze is refused, and the revision stays loadable and listed.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_frozen_subject_keeps_its_prior_revision_readable() -> Result<(), Box<dyn std::error::Error>>
    {
        let (mut host, actor) = host_fenced_after_a_commit(true)?;
        assert_eq!(
            commit_revision_of(&mut host, actor)?,
            Err(pos_core::GatewayRevisionErrorV1::SubjectFrozen)
        );
        let (loaded, listed) = reads_of_revision(&mut host, actor)?;
        assert!(loaded);
        assert_eq!(listed, vec![revision_key()]);
        Ok(())
    }

    /// A host with no request at or past its freeze reads no fence: the
    /// preparation is never asked, so one that refuses everything still
    /// admits the commit.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_revision_commit_without_a_frozen_request_builds_no_authority_view(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let store = mode_bound(fault_store(FaultModeV1::Passthrough))?;
        let mut host = ErasureExecutionHostV1::new_closed(Box::new(store))?;
        host.authority = Some(Arc::new(RejectedCoordinatorAuthorityV1::default()));
        host.coordinator = Some(reference(30));
        host.install_inventory_from_coordinator(4)?;
        bind_local(&mut host, RefusingPreparationV1 { subject: None });
        assert_eq!(commit_revision_of(&mut host, EntityId::new())?, Ok(()));
        Ok(())
    }

    /// A host without a Local composition has no fence, whatever its
    /// inventory holds.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_host_without_a_local_composition_does_not_fence_revisions(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (request, actor) = fixture_request()?;
        let mut host = rejected_local_host(FaultModeV1::Passthrough, &request)?;
        assert_eq!(commit_revision_of(&mut host, actor)?, Ok(()));
        Ok(())
    }

    /// The host hands its store the key service, and says when the store
    /// refuses it.
    #[test]
    fn a_host_hands_its_store_the_key_service() -> Result<(), Box<dyn std::error::Error>> {
        let served = |fault| -> Result<_, Box<dyn std::error::Error>> {
            let mut host = ErasureExecutionHostV1::new_closed(Box::new(fault_store(fault)))?;
            Ok(host.serve_person_keys(None))
        };
        assert_eq!(served(FaultModeV1::Passthrough)?, Ok(()));
        assert_eq!(
            served(FaultModeV1::PersonKeys)?,
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        Ok(())
    }

    /// A held Timeline stays held until the returned value is dropped.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_host_holds_opened_data_until_the_hold_is_dropped() -> Result<(), Box<dyn std::error::Error>>
    {
        let store = fault_store(FaultModeV1::Passthrough);
        let host = ErasureExecutionHostV1::new_closed(Box::new(store))?;
        let timeline = TimelineId::new();
        let stop = Arc::<AtomicBool>::default();
        let person = EntityId::new();
        let owner = pos_crypto::subject_key::subject_owner_id(person)?;
        let owner = pos_core::OwnerIdV1::new(owner)?;
        let hold = host.hold_opened_data(timeline, Arc::clone(&stop));
        assert!(host.opened_data.ask_to_stop(&[timeline], owner));
        assert!(stop.load(std::sync::atomic::Ordering::SeqCst));
        drop(hold);
        assert!(!host.opened_data.ask_to_stop(&[timeline], owner));
        let hold = host.hold_opened_person_data(person, Arc::clone(&stop));
        assert!(host.opened_data.ask_to_stop(&[], owner));
        drop(hold);
        assert!(!host.opened_data.ask_to_stop(&[], owner));
        Ok(())
    }

    /// From a subject's freeze until their person key is destroyed, no new
    /// Timeline of theirs is created: it would take that key.
    #[cfg(target_os = "linux")]
    #[test]
    fn no_timeline_is_created_for_a_frozen_owner_with_a_person_key(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (mut host, actor) = host_fenced_after_a_commit(true)?;
        host.assign_test_person_key(actor)?;
        let mut sender = host.command_sender()?;
        assert_eq!(
            sender.create_owned_timeline("late", actor),
            Err(ErasureHostErrorV1::Conflict)
        );
        assert_eq!(
            sender.create_owned_root_with_id(TimelineId::new(), "identified", actor),
            Err(ErasureHostErrorV1::Conflict)
        );
        // Without a person key there is nothing a Timeline could take.
        assert_eq!(sender.refuse_fenced_owner(EntityId::new()), Ok(()));
        Ok(())
    }

    /// A host that cannot name the frozen subject creates no owned Timeline.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_owned_timeline_fails_closed_when_the_fence_cannot_be_read(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (mut host, actor) = host_fenced_after_a_commit(false)?;
        assert!(host
            .command_sender()?
            .create_owned_timeline("unnamed", actor)
            .is_err());
        Ok(())
    }

    /// The single and batch tombstone answers of the host's revision port.
    #[cfg(target_os = "linux")]
    type PortErasuresV1 = (
        Option<pos_core::GatewayRevisionTombstoneV1>,
        Vec<Option<pos_core::GatewayRevisionTombstoneV1>>,
    );

    /// The tombstones the host's port answers for erasing the revision at
    /// [`revision_key`] as one permit, and as a batch of one.
    #[cfg(target_os = "linux")]
    fn erasure_through_port(
        host: &mut ErasureExecutionHostV1,
    ) -> Result<PortErasuresV1, Box<dyn std::error::Error>> {
        let permits = pos_core::GatewayRevisionErasureHostV1::new();
        let single = permits.authorize_erasure(revision_key());
        let batch = vec![permits.authorize_erasure(revision_key())];
        let erased = host.command_sender()?.with_gateway_revisions(|port| {
            let one = port.erase_gateway_revision(single)?;
            port.erase_gateway_revisions(batch).map(|many| (one, many))
        })?;
        Ok(erased.map_err(|error| format!("{error:?}"))?)
    }

    /// Erasing a revision is never fenced: through a host whose Local
    /// composition holds the subject frozen, a single erase and a batch erase
    /// answer their tombstones.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_frozen_subject_revision_is_erased_through_the_fenced_port(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (mut host, actor) = host_fenced_after_a_commit(true)?;
        let (one, many) = erasure_through_port(&mut host)?;
        let identity = |tombstone: &pos_core::GatewayRevisionTombstoneV1| {
            (tombstone.key(), tombstone.subject())
        };
        assert_eq!(one.as_ref().map(identity), Some((revision_key(), actor)));
        let batch: Vec<_> = many
            .iter()
            .map(|tombstone| tombstone.as_ref().map(identity))
            .collect();
        assert_eq!(batch, vec![Some((revision_key(), actor))]);
        Ok(())
    }

    /// A revision commit on a host whose inventory can no longer be read
    /// fails closed with `Unavailable`.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_revision_commit_is_unavailable_when_the_host_stops_being_ready(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (mut host, actor) = host_fenced_after_a_commit(false)?;
        let gate = host.gate.clone();
        let draft = revision_draft(actor)?;
        let outcome = host.command_sender()?.with_gateway_revisions(|port| {
            gate.poison();
            port.commit_gateway_revision(draft).map(drop)
        })?;
        assert_eq!(outcome, Err(pos_core::GatewayRevisionErrorV1::Unavailable));
        Ok(())
    }

    /// A Gateway-store host over a mode-bound empty store.
    #[cfg(target_os = "linux")]
    fn mode_bound_gateway_host() -> Result<ErasureExecutionHostV1, Box<dyn std::error::Error>> {
        let mut store = MemoryStore::new().without_erasure_gate();
        let profile = pos_core::GatewayModeProfileRefV1::try_new("gateway-mode-local-v1", [1; 32])
            .map_err(|error| format!("{error:?}"))?;
        let permit = pos_core::GatewayModeBindingHostV1::new().authorize_bind(profile);
        pos_core::GatewayModeBindingPortV1::bind_empty_store_mode(&mut store, permit)
            .map_err(|error| format!("{error:?}"))?;
        Ok(ErasureExecutionHostV1::recover_verified_empty_gateway(
            Box::new(store),
            4,
        )?)
    }

    /// A Gateway-store host commits and then loads a revision through its
    /// port.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_gateway_store_host_loads_a_committed_revision() -> Result<(), Box<dyn std::error::Error>> {
        let mut host = mode_bound_gateway_host()?;
        let subject = EntityId::new();
        host.assign_test_person_key(subject)?;
        let draft = revision_draft(subject)?;
        let loaded = host.command_sender()?.with_gateway_revisions(|port| {
            port.commit_gateway_revision(draft)?;
            port.load_gateway_revision(revision_key())
                .map(|state| state.is_some())
        })?;
        assert_eq!(loaded, Ok(true));
        Ok(())
    }

    /// #1407 (M1): a store whose redaction generation cannot be read fails
    /// the projection with the mapped, payload-free host error rather than
    /// answer one without it; the same fixture with every read forwarded
    /// projects generation 0, so the fault is the only difference.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_redaction_generation_read_fails_the_projection() -> Result<(), ErasureHostErrorV1> {
        let projection = local_projection_under(FaultModeV1::Passthrough)?
            .ok_or(ErasureHostErrorV1::Conflict)?;
        assert_eq!(projection.redaction_generation, 0);
        assert_eq!(
            local_projection_under(FaultModeV1::RedactionGeneration),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        Ok(())
    }

    type DeliveryAuthorityV1 = (
        ForkAdmissionAuthoritySessionV1,
        ForkAuthenticationPolicyV1,
        ForkAdmissionHostCommandV1,
    );

    fn serving_permit(authority: &ConsentAuthority) -> pos_core::ConsentAppendPermit {
        authority
            .serving_append_permit()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
    }

    fn delivery_cbor(
        value: &ciborium::value::Value,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut bytes = Vec::new();
        ciborium::into_writer(value, &mut bytes)?;
        Ok(bytes)
    }

    /// Provision FAH1 through the host, open a session, and sign one FCC1.
    fn delivery_authority(
        host: &mut ErasureExecutionHostV1,
    ) -> Result<DeliveryAuthorityV1, Box<dyn std::error::Error>> {
        use ciborium::value::Value;
        let signer = pos_crypto::fork_authentication::ForkHostSigningKeyV1::from_seed([65; 32])?;
        let adapter =
            pos_crypto::fork_authentication::ForkAuthenticationAdapterSigningKeyV1::from_seed(
                [66; 32],
            )?;
        let policy = ForkAuthenticationPolicyV1::new(vec![
            pos_core::fork_authentication::ForkAuthenticationAdapterPolicyV1 {
                adapter_id: "delivery-adapter".to_owned(),
                verifying_key: adapter.public_key(),
                minimum_assurance: 1,
                registry_bindings: vec![Hash::from_bytes([67; 32])],
            },
        ])?;
        let bootstrap = host.fork_admission_bootstrap();
        let key = pos_core::PublicKey::from_bytes(signer.public_key());
        let initialize = bootstrap.begin_fork_admission_initialize(key, policy.digest()?)?;
        bootstrap.finalize_fork_admission_initialize(
            &initialize,
            &signer.sign_initialize(&initialize.to_canonical_cbor()?)?,
        )?;
        let open = bootstrap.begin_fork_admission_open(key, policy.digest()?)?;
        let session = bootstrap
            .finalize_fork_admission_open(&open, &signer.sign_open(&open.to_canonical_cbor()?)?)?;
        let store_id = bootstrap.fork_admission_host_record()?.store_id();
        let evidence = adapter.sign_authenticated_principal(
            pos_core::fork_authentication::AuthenticatedPrincipalRecordV1 {
                principal: pos_core::PrincipalRefV1::try_new([68; 16], "delivery.local")?,
                adapter_id: "delivery-adapter".to_owned(),
                assurance: 1,
                issued_at: 0,
                expires_at: u64::MAX,
                registry_binding: Hash::from_bytes([67; 32]),
                operation_nonce: [69; 32],
            },
        )?;
        let verified = pos_crypto::fork_authentication::verify_authenticated_principal_evidence_v1(
            &policy, evidence,
        )?;
        let principal = pos_core::fork_authentication::principal_digest_v1(
            &verified.evidence().record().principal,
        )?;
        let inner = delivery_cbor(&Value::Array(vec![
            Value::Text("FCC1".to_owned()),
            Value::Integer(1.into()),
            Value::Bytes(store_id.as_bytes().to_vec()),
            Value::Bytes(session.identity().as_bytes().to_vec()),
            Value::Bytes(vec![62; 32]),
            Value::Bytes(verified.evidence().digest()?.as_bytes().to_vec()),
            Value::Bytes(principal.as_bytes().to_vec()),
            Value::Bytes(TimelineId::new().inner().to_bytes().to_vec()),
            Value::Integer(0.into()),
            Value::Integer(0.into()),
            Value::Bytes(vec![70; 32]),
            Value::Bytes(vec![71; 32]),
            Value::Integer(0.into()),
            Value::Text("delivery-child".to_owned()),
        ]))?;
        let signature = signer.sign_command(&inner, &verified)?;
        let command =
            ForkAdmissionHostCommandV1::from_canonical_cbor(&delivery_cbor(&Value::Array(vec![
                Value::Text("FAC1".to_owned()),
                Value::Integer(1.into()),
                Value::Bytes(inner),
                Value::Bytes(verified.evidence().to_canonical_cbor()?),
                Value::Bytes(signature.as_bytes().to_vec()),
            ]))?)?;
        Ok((session, policy, command))
    }

    /// ADR-109 r9 A11 and ADR-106 r4 item 2: a Ready host poisons a claimed
    /// delivery only when its FAC1 portion may have been written, and a
    /// committed result that cannot publish a successor is `Uncertain`.
    #[test]
    fn claimed_delivery_poisons_only_uncertain_fac1_writes(
    ) -> Result<(), Box<dyn std::error::Error>> {
        for (fault, expected, status) in [
            (
                FaultModeV1::DeliveryIndeterminate,
                Err(ForkDeliveryJournalErrorV1::StorageIndeterminate),
                ErasureHostStatusV1::Poisoned,
            ),
            (
                FaultModeV1::DeliveryJournalIndeterminate,
                Err(ForkDeliveryJournalErrorV1::StorageIndeterminate),
                ErasureHostStatusV1::Ready,
            ),
            (
                FaultModeV1::DeliveryMisreportedOwner,
                Ok(ForkDeliveryExecutionV1::Uncertain),
                ErasureHostStatusV1::Poisoned,
            ),
        ] {
            let mut host =
                ErasureExecutionHostV1::recover_verified_empty(Box::new(fault_store(fault)), 4)?;
            let (session, policy, command) = delivery_authority(&mut host)?;
            let claim = ForkDeliveryClaimV1 {
                tuple: ForkDeliveryTupleV1::new(
                    Hash::from_bytes([61; 32]),
                    pos_core::ForkAdmissionOperationKindV1::Fork,
                    Hash::from_bytes([62; 32]),
                )?,
                owner_fence: 1,
            };
            assert_eq!(
                host.execute_claimed_fork_delivery(&session, &policy, claim, &command),
                expected
            );
            assert_eq!(host.status(), status);
        }
        Ok(())
    }

    struct FailingInventoryV1;

    impl ErasureVerifiedInventoryQueryV1 for FailingInventoryV1 {
        fn verified_inventory(
            &mut self,
            _maximum_requests: usize,
        ) -> Result<ErasureVerifiedInventoryV1, pos_core::ErasureErrorV1> {
            Err(pos_core::ErasureErrorV1::ProvenanceMissing)
        }
    }

    #[test]
    fn host_stays_closed_until_positive_empty_inventory_is_installed() {
        let mut closed =
            ErasureExecutionHostV1::new_closed(Box::new(MemoryStore::new().without_erasure_gate()))
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert!(matches!(
            closed.read_sender(),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        ));
        assert_eq!(closed.status(), ErasureHostStatusV1::Closed);
        assert_eq!(
            closed.bind_consent_authority(serving_permit(&ConsentAuthority::new(
                ConsentAuthorityOriginV1::Unshared
            ))),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );

        let mut ready = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert!(ready.read_sender().is_ok());
        assert!(ready.command_sender().is_ok());
        assert_eq!(ready.status(), ErasureHostStatusV1::Ready);
        ready.poison();
        assert_eq!(ready.status(), ErasureHostStatusV1::Poisoned);
    }

    #[test]
    fn deployment_limits_open_each_empty_memory_composition_root(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let limits = ErasureRecoveryLimitsV1::new(1, 1, 1)?;
        let composition = ErasureCoordinatorCompositionV1::closed();

        ErasureExecutionHostV1::open_verified_empty(StoreConfig::Memory, limits)?;
        ErasureExecutionHostV1::open_with_authority(StoreConfig::Memory, &composition, limits)?;
        ErasureExecutionHostV1::open_gateway_verified_empty(StoreConfig::Memory, limits)?;
        ErasureExecutionHostV1::open_gateway_with_authority(
            StoreConfig::Memory,
            &composition,
            limits,
        )?;
        assert_eq!(
            ErasureRecoveryLimitsV1::new(0, 1, 1),
            Err(ErasureErrorV1::ScopeInvalid)
        );

        Ok(())
    }

    #[test]
    fn deployment_limits_open_each_empty_read_only_sqlite_composition_root(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!(
            "pigloros-erasure-host-recovery-{}.sqlite",
            std::process::id()
        ));
        let path = path.to_string_lossy().into_owned();
        let store = pos_store::sqlite::SqliteStore::open(&path)?;
        drop(store);

        let limits = ErasureRecoveryLimitsV1::new(1, 1, 1)?;
        let composition = ErasureCoordinatorCompositionV1::closed();
        ErasureExecutionHostV1::open_read_only_verified_empty(&path, limits)?;
        assert_eq!(
            ErasureRecoveryLimitsV1::new(0, 1, 1),
            Err(ErasureErrorV1::ScopeInvalid)
        );
        ErasureExecutionHostV1::open_read_only_with_authority(&path, &composition, limits)?;
        assert_eq!(
            ErasureRecoveryLimitsV1::new(0, 1, 1),
            Err(ErasureErrorV1::ScopeInvalid)
        );
        let missing_path = std::env::temp_dir().join(format!(
            "pigloros-erasure-host-missing-{}.sqlite",
            std::process::id()
        ));
        let missing_path = missing_path.to_string_lossy().into_owned();
        assert_eq!(
            ErasureExecutionHostV1::open_read_only_verified_empty(&missing_path, limits)
                .map(|_| ()),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        assert_eq!(
            ErasureExecutionHostV1::open_read_only_with_authority(
                &missing_path,
                &composition,
                limits,
            )
            .map(|_| ()),
            Err(ErasureHostErrorV1::AdapterFailure)
        );

        std::fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    fn verified_query_recovery_helpers_fail_closed_when_the_query_fails() {
        assert_eq!(
            ErasureExecutionHostV1::recover_verified_empty(
                Box::new(MemoryStore::new().without_erasure_gate()),
                0,
            )
            .map(|_| ()),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(
            ErasureExecutionHostV1::recover_verified_empty_gateway(
                Box::new(MemoryStore::new().without_erasure_gate()),
                0,
            )
            .map(|_| ()),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(
            ErasureExecutionHostV1::recover_from_verified_query(
                Box::new(MemoryStore::new().without_erasure_gate()),
                &mut FailingInventoryV1,
                0,
            )
            .map(|_| ()),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(
            ErasureExecutionHostV1::recover_from_verified_query(
                Box::new(MemoryStore::new().without_erasure_gate()),
                &mut FailingInventoryV1,
                4,
            )
            .map(|_| ()),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(
            ErasureExecutionHostV1::recover_gateway_from_verified_query(
                Box::new(MemoryStore::new().without_erasure_gate()),
                &mut FailingInventoryV1,
                0,
            )
            .map(|_| ()),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(
            ErasureExecutionHostV1::recover_gateway_from_verified_query(
                Box::new(MemoryStore::new().without_erasure_gate()),
                &mut FailingInventoryV1,
                4,
            )
            .map(|_| ()),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
    }

    #[test]
    fn coordinator_install_requires_both_authority_and_coordinator() {
        let mut inventory_host =
            ErasureExecutionHostV1::new_closed(Box::new(MemoryStore::new().without_erasure_gate()))
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            inventory_host.install_inventory(&mut FailingInventoryV1, 0),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        let mut host =
            ErasureExecutionHostV1::new_closed(Box::new(MemoryStore::new().without_erasure_gate()))
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.install_inventory_from_coordinator(0),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(
            host.install_inventory_from_coordinator(4),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        host.authority = Some(Arc::new(UNUSED_COORDINATOR_AUTHORITY));
        assert_eq!(
            host.install_inventory_from_coordinator(4),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
    }

    #[test]
    fn receipt_preview_is_read_only_and_needs_both_recovery_credentials(
    ) -> Result<(), ErasureHostErrorV1> {
        let mut fixture = rejected_host_with_resolve_control()?;
        let request = fixture.request;
        let input = lifecycle_receipt(request, 40);
        // A recoverable record without an attempt has no receipt to preview,
        // and an unknown request has no record: both refusals keep the host
        // ready.
        assert_eq!(
            fixture
                .host
                .command_sender()?
                .preview_erasure_receipt(request, &input)
                .map(drop),
            Err(ErasureHostErrorV1::Conflict)
        );
        assert_eq!(
            fixture
                .host
                .command_sender()?
                .preview_erasure_receipt(reference(41), &input)
                .map(drop),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(fixture.host.status(), ErasureHostStatusV1::Ready);

        fixture.host.authority = None;
        assert_eq!(
            fixture
                .host
                .command_sender()?
                .preview_erasure_receipt(request, &input)
                .map(drop),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        fixture.host.authority = Some(fixture.authority.clone());
        fixture.host.coordinator = None;
        assert_eq!(
            fixture
                .host
                .command_sender()?
                .preview_erasure_receipt(request, &input)
                .map(drop),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        assert_eq!(fixture.host.status(), ErasureHostStatusV1::Ready);
        Ok(())
    }

    #[test]
    fn topology_change_requires_both_authority_and_coordinator() -> Result<(), ErasureHostErrorV1> {
        let mut fixture = rejected_host_with_resolve_control()?;
        fixture.host.authority = None;
        assert_eq!(
            fixture
                .host
                .command_sender()?
                .create_timeline("without-authority")
                .map(|_| ()),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );

        fixture.host.authority = Some(fixture.authority.clone());
        fixture.host.coordinator = None;
        assert_eq!(
            fixture
                .host
                .command_sender()?
                .create_timeline("without-coordinator")
                .map(|_| ()),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        Ok(())
    }

    #[test]
    fn topology_change_rejects_closed_unknown_and_missing_parent_states() {
        let mut closed =
            ErasureExecutionHostV1::new_closed(Box::new(MemoryStore::new().without_erasure_gate()))
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            closed.apply_unaffected_topology_change(
                None,
                |_permit, _store| Ok(Timeline::new(TimelineMeta::root("candidate"))),
                |_permit, _store, _candidate| {
                    Err(CoreError::Storage(
                        "closed host executed transition".to_owned(),
                    ))
                }
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );

        let mut unknown = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            unknown.apply_unaffected_topology_change(
                Some(TimelineId::new()),
                |_permit, _store| Ok(Timeline::new(TimelineMeta::root("candidate"))),
                |_permit, _store, _candidate| {
                    Err(CoreError::Storage(
                        "unknown parent executed transition".to_owned(),
                    ))
                }
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );

        let mut store = fault_store(FaultModeV1::MissingTransitionTimeline);
        let parent = store
            .create_timeline("missing-parent")
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
            .id();
        let snapshot = ErasurePersistenceInventorySnapshotV1::new(Vec::new(), vec![parent], 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let inventory = verified_empty_inventory(snapshot, 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut missing = ErasureExecutionHostV1::new_closed(Box::new(store))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut query = SingleUseVerifiedInventoryQueryV1(Some(inventory));
        missing
            .install_inventory(&mut query, 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            missing.apply_unaffected_topology_change(
                Some(parent),
                |_permit, _store| Ok(Timeline::new(TimelineMeta::root("candidate"))),
                |_permit, _store, _candidate| {
                    Err(CoreError::Storage(
                        "missing parent executed transition".to_owned(),
                    ))
                }
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
    }

    #[test]
    fn fork_preflight_rechecks_parent_at_the_transition_boundary() {
        for (fault, expected) in [
            (
                FaultModeV1::SecondTransitionLookup,
                ErasureHostErrorV1::AdapterFailure,
            ),
            (
                FaultModeV1::SecondTransitionMissing,
                ErasureHostErrorV1::RecoveryUnavailable,
            ),
        ] {
            let store = fault_store(fault);
            let lookup_calls = Arc::clone(&store.transition_lookup_calls);
            let mut host = ErasureExecutionHostV1::recover_verified_empty(Box::new(store), 4)
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            let parent = host
                .command_sender()
                .and_then(|mut sender| sender.create_timeline("recheck-parent"))
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            lookup_calls.store(0, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                host.command_sender().and_then(|mut sender| {
                    sender.fork_timeline(parent.id(), Seq::ZERO, "recheck-child")
                }),
                Err(expected)
            );
            assert_eq!(lookup_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
            assert_eq!(host.status(), ErasureHostStatusV1::Ready);
        }
    }

    #[test]
    fn uncertain_topology_persistence_poisons_the_host() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.apply_unaffected_topology_change(
                None,
                |_permit, _store| Ok(Timeline::new(TimelineMeta::root("uncertain"))),
                |_permit, _store, _candidate| {
                    Err(CoreError::StorageOutcomeUnknown(
                        "transaction commit outcome uncertain: disk failure".to_owned(),
                    ))
                },
            ),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
    }

    #[test]
    fn verified_candidate_adapter_unavailability_poisons_the_host() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.apply_unaffected_topology_change(
                None,
                |_permit, _store| Ok(Timeline::new(TimelineMeta::root("unavailable"))),
                |_permit, _store, _candidate| Err(CoreError::ErasureContainmentUnavailable),
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);

        let mut ordinary = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            ordinary.apply_unaffected_topology_change(
                None,
                |_permit, _store| Ok(Timeline::new(TimelineMeta::root("ordinary-failure"))),
                |_permit, _store, _candidate| Err(CoreError::Storage("write denied".to_owned())),
            ),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        assert_eq!(ordinary.status(), ErasureHostStatusV1::Ready);
    }

    #[test]
    fn publication_rejects_an_extra_durable_timeline() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.apply_unaffected_topology_change(
                None,
                |_permit, _store| Ok(Timeline::new(TimelineMeta::root("expected-only"))),
                |permit, store, candidate| {
                    let timeline = store.create_timeline_for_host_transition_with_meta(
                        permit,
                        candidate.meta.clone(),
                    )?;
                    let _extra = store.create_timeline_for_host_transition_with_meta(
                        permit,
                        TimelineMeta::root("unexpected-extra"),
                    )?;
                    Ok(TopologyTransitionResultV1 {
                        timeline,
                        created: true,
                    })
                },
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
    }

    #[test]
    fn mismatched_persisted_topology_metadata_poisons_the_host() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::MismatchedTopologyMetadata)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let parent = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("metadata-parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));

        assert_eq!(
            host.command_sender().and_then(|mut sender| {
                sender.fork_timeline(parent.id(), Seq::ZERO, "approved-fork-name")
            }),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
    }

    #[test]
    fn uncertain_persistence_errors_are_classified_without_poisoning_ordinary_failures() {
        assert!(is_uncertain_persistence_error(
            &CoreError::StorageOutcomeUnknown(
                "transaction commit outcome uncertain: disk failure".to_owned(),
            )
        ));
        assert!(is_uncertain_persistence_error(
            &CoreError::StorageOutcomeUnknown(
                "operation failed; rollback failed: disk failure".to_owned(),
            )
        ));
        assert!(!is_uncertain_persistence_error(&CoreError::Storage(
            "transaction commit failed: disk failure".to_owned(),
        )));
        assert!(!is_uncertain_persistence_error(&CoreError::Storage(
            "ledger initialization failed; Timeline rollback also failed: disk failure".to_owned(),
        )));
        assert!(!is_uncertain_persistence_error(&CoreError::Storage(
            "ordinary adapter failure".to_owned(),
        )));
        assert!(!is_uncertain_persistence_error(&CoreError::Serialization(
            "ordinary serialization failure".to_owned(),
        )));
    }

    #[test]
    fn empty_topology_change_rejects_a_candidate_over_the_deployment_ceiling() {
        let limits = ErasureRecoveryLimitsV1::new(1, 1, 1)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut host = ErasureExecutionHostV1::open_verified_empty(StoreConfig::Memory, limits)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.command_sender()
            .and_then(|mut sender| sender.create_timeline("ceiling-parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.create_timeline("ceiling-candidate")),
            Err(ErasureHostErrorV1::Conflict)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
    }

    #[test]
    fn ordinary_fork_preserves_an_owned_parent_identity() {
        let owner = EntityId::new();
        let mut store = MemoryStore::new().without_erasure_gate();
        let parent = store
            .create_timeline_with_meta(TimelineMeta::root_owned("owned-parent", owner))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut host = ErasureExecutionHostV1::recover_verified_empty(Box::new(store), 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let child = host
            .command_sender()
            .and_then(|mut sender| sender.fork_timeline(parent.id(), Seq::ZERO, "owned-child"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(child.meta.owner, Some(owner));
    }

    #[test]
    fn ordinary_and_identified_forks_fail_closed_for_missing_active_parents() {
        let (mut ordinary, parent) = rejected_host_with_unaffected_parent()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            ordinary
                .command_sender()
                .and_then(|mut sender| sender.fork_timeline(
                    parent,
                    Seq::ZERO,
                    "missing-active-parent",
                )),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(ordinary.status(), ErasureHostStatusV1::Ready);

        let (mut identified, parent) = rejected_host_with_unaffected_parent()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            identified
                .command_sender()
                .and_then(|mut sender| sender.fork_timeline_identified(
                    reference(140),
                    parent,
                    Seq::ZERO,
                    "missing-active-identified-parent",
                )),
            Err(ErasureHostErrorV1::Conflict)
        );
        assert_eq!(identified.status(), ErasureHostStatusV1::Ready);
    }

    #[test]
    fn identified_fork_maps_a_transition_timeline_lookup_failure() {
        let RejectedHostFixtureV1 { mut host, .. } =
            rejected_host_with_resolve_control_and_fault(FaultModeV1::EventStore)
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.fork_timeline_identified(
                    reference(141),
                    TimelineId::new(),
                    Seq::ZERO,
                    "lookup-failure",
                )),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    }

    #[test]
    fn active_topology_changes_require_both_recovery_credentials() {
        let RejectedHostFixtureV1 {
            mut host,
            authority,
            ..
        } = rejected_host_with_resolve_control()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));

        host.authority = None;
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.create_timeline("missing-authority")),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );

        host.authority = Some(authority);
        host.coordinator = None;
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.create_timeline("missing-coordinator")),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
    }

    #[test]
    fn active_root_rejects_invalid_candidate_binding_before_persistence() {
        let authority = Arc::new(ActiveTopologyAuthorityV1::default());
        let (mut store, _) = fault_store_with_control(FaultModeV1::Recovery);
        let authority_for_creation = Arc::clone(&authority);
        store.timeline_created_hook = Some(Arc::new(move |timeline| {
            let _result = authority_for_creation.set_timeline(timeline);
        }));
        let mut host = ErasureExecutionHostV1::new_closed(Box::new(store))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.authority = Some(authority.clone());
        host.coordinator = Some(reference(30));
        host.install_inventory_from_coordinator(4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));

        let _parent = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("active-root-parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let request = coordinator_request()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let request_reference = request.reference();
        let request_provenance = request.provenance();
        host.command_sender()
            .and_then(|mut sender| sender.submit_erasure_request(request, request_provenance))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.command_sender()
            .and_then(|mut sender| {
                sender.authorize_erasure_request(request_reference, reference(32))
            })
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.command_sender()
            .and_then(|mut sender| {
                sender.freeze_access(
                    request_reference,
                    &ErasureStateTransitionV1 {
                        lifecycle: pos_core::ErasureLifecycleV1::AccessFrozen,
                        freeze_position: Some(10),
                        pending_owners: Vec::new(),
                        failed_owners: Vec::new(),
                        acknowledged_targets: Vec::new(),
                        replay_claim: pos_core::ErasureReplayClaimV1::Exact,
                        provenance: reference(39),
                    },
                )
            })
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));

        let result = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("affected-root"));
        assert_eq!(result, Err(ErasureHostErrorV1::RecoveryUnavailable));
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
        assert_eq!(
            authority.timelines.lock().map_or_else(
                |_| std::panic::resume_unwind(Box::new("poisoned test fixture")),
                |timelines| timelines.len(),
            ),
            1
        );
    }

    #[test]
    fn unaffected_topology_transition_reports_direct_preparation_failures() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.rollback_unaffected_topology_timeline(
                &Timeline::new(TimelineMeta::root("already-present")),
                false,
            ),
            Ok(())
        );
        host.fail_inventory_publication = true;
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.create_timeline("publication-failure")),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);

        let mut recovery_failure = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::NonemptyInventory)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            recovery_failure
                .command_sender()
                .and_then(|mut sender| sender.create_timeline("inventory-failure")),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(recovery_failure.status(), ErasureHostStatusV1::Poisoned);
    }

    #[test]
    fn unaffected_transition_rejects_an_existing_affected_candidate() {
        let (mut host, _, affected) = active_identified_fork_host(FaultModeV1::Recovery)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.apply_unaffected_topology_change(
                None,
                |_permit, _store| Ok(affected.clone()),
                |_permit, _store, _candidate| {
                    std::panic::resume_unwind(Box::new(
                        "an affected candidate must never reach the store transition",
                    ))
                },
            ),
            Err(ErasureHostErrorV1::Conflict)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    }

    #[test]
    fn unaffected_topology_transition_poisons_when_publication_rollback_fails() {
        let mut publication_failure = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::DeleteTimeline)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        publication_failure.fail_inventory_publication = true;
        assert_eq!(
            publication_failure
                .command_sender()
                .and_then(|mut sender| sender.create_timeline("rollback-publication-failure")),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(publication_failure.status(), ErasureHostStatusV1::Poisoned);
    }

    #[test]
    fn unaffected_fork_publication_failure_poisons_when_rollback_is_denied() {
        let directory =
            tempfile::tempdir().unwrap_or_else(|error| std::panic::resume_unwind(Box::new(error)));
        let path = directory
            .path()
            .join("rollback-fork.db")
            .to_string_lossy()
            .into_owned();
        let config = StoreConfig::Sqlite { path };
        let limits = ErasureRecoveryLimitsV1::compiled_maximum();
        let mut host = ErasureExecutionHostV1::open_verified_empty(config.clone(), limits)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let parent = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("publication-rollback-parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.fail_inventory_publication = true;

        assert_eq!(
            host.command_sender().and_then(|mut sender| {
                sender.fork_timeline(parent.id(), Seq::ZERO, "publication-rollback-child")
            }),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
        drop(host);

        let mut reopened = ErasureExecutionHostV1::open_verified_empty(config, limits)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let timelines = reopened
            .read_sender()
            .and_then(|mut sender| sender.timelines())
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(timelines.len(), 2);
        let recovered_child = timelines
            .iter()
            .find(|timeline| timeline.id() != parent.id())
            .unwrap_or_else(|| std::panic::resume_unwind(Box::new("missing recovered child")));
        assert_eq!(
            recovered_child.meta.fork_point,
            Some((parent.id(), Seq::ZERO))
        );
    }

    #[test]
    fn current_store_inventory_failure_poisons_recovery() {
        let mut host = ErasureExecutionHostV1::new_closed(Box::new(fault_store(
            FaultModeV1::InventorySnapshot,
        )))
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let snapshot = ErasurePersistenceInventorySnapshotV1::new(Vec::new(), Vec::new(), 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let inventory = verified_empty_inventory(snapshot, 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut query = SingleUseVerifiedInventoryQueryV1(Some(inventory));
        assert_eq!(
            host.install_inventory(&mut query, 4),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(host.state, HostStateV1::Poisoned);
        assert_eq!(host.fence_readiness(), None);
    }

    #[test]
    fn a_poisoned_host_forgets_its_fence_readiness() {
        let mut host =
            ErasureExecutionHostV1::new_closed(Box::new(MemoryStore::new().without_erasure_gate()))
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(host.fence_readiness(), None);
        let snapshot = ErasurePersistenceInventorySnapshotV1::new(Vec::new(), Vec::new(), 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let inventory = verified_empty_inventory(snapshot, 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut query = SingleUseVerifiedInventoryQueryV1(Some(inventory));
        assert!(host.install_inventory(&mut query, 4).is_ok());
        assert_eq!(
            host.fence_readiness(),
            Some(pos_store::sqlite::erasure_fence_ready::ErasureFenceReadyV1::NoFenceTable)
        );
        host.poison();
        assert_eq!(host.fence_readiness(), None);
    }

    #[test]
    fn gateway_store_operations_share_the_recovered_host_generation() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert!(Arc::ptr_eq(
            &host.containment_gate(),
            &host.containment_gate()
        ));
        host.bind_consent_authority(serving_permit(&authority))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let timeline = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("gateway-host"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let subject = EntityId::new();
        let ordinary = EventDraft::new(
            subject,
            Kind::new("gateway.hosted"),
            CanonicalBytes::from_vec(vec![1]),
        );
        let first = host
            .command_sender()
            .and_then(|mut sender| {
                sender.append_bounded(timeline.id(), std::slice::from_ref(&ordinary), 8)
            })
            .and_then(|events| events.ok_or(ErasureHostErrorV1::Conflict))
            .and_then(|mut events| events.pop().ok_or(ErasureHostErrorV1::Conflict))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let identified = EventDraft::new(
            subject,
            Kind::new("gateway.identified"),
            CanonicalBytes::from_vec(vec![2]),
        );
        let identity = AppendIdentity::new(
            AppendDedupKey::from_keyed_hash([3; 32]),
            AppendDedupScope::from_keyed_hash([4; 32]),
        );
        assert!(host
            .command_sender()
            .and_then(|mut sender| sender.append_intent_or_duplicate_bounded(
                timeline.id(),
                identity,
                AppendIntent::new(&identified),
                8,
            ))
            .is_ok());
        let cleanup_scope = append_consent_fixture(&mut host, timeline.id(), subject, &authority);
        {
            let mut sender = host
                .command_sender()
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            assert!(sender.pending_append_identity_cleanup().is_ok());
            assert!(sender
                .remove_append_identities_bounded(cleanup_scope, NonZeroUsize::MIN)
                .is_ok());
            assert!(sender
                .purge_expired_append_identities_bounded(NonZeroUsize::MIN)
                .is_ok());
        }
        assert_eq!(
            host.read_sender()
                .and_then(|mut sender| sender.event_by_id(timeline.id(), first.id))
                .map(|event| event.map(|event| event.id)),
            Ok(Some(first.id))
        );
    }

    fn append_consent_fixture(
        host: &mut ErasureExecutionHostV1,
        timeline: TimelineId,
        subject: EntityId,
        authority: &ConsentAuthority,
    ) -> AppendDedupScope {
        let revocation = ConsentRevokedV1 {
            subject_id: subject,
            grantee_id: EntityId::new(),
            grant_seq: 1,
            fence_seq: 3,
        };
        let revocation_draft = EventDraft::new(
            subject,
            Kind::new(pos_core::EVENT_TYPE_CONSENT_REVOKED_V1),
            revocation
                .encode()
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}")))),
        );
        let cleanup_scope = AppendDedupScope::from_keyed_hash([4; 32]);
        assert!(host
            .command_sender()
            .and_then(|mut sender| sender.append_unshared_consent_revocation(
                timeline,
                &[revocation_draft],
                serving_permit(authority),
                cleanup_scope,
            ))
            .is_ok());
        cleanup_scope
    }

    #[test]
    fn host_creation_rejects_an_adapter_that_refuses_its_unique_gate() {
        assert!(matches!(
            ErasureExecutionHostV1::new_closed(Box::new(fault_store(FaultModeV1::BindGate))),
            Err(ErasureHostErrorV1::AdapterFailure)
        ));
        assert!(ErasureExecutionHostV1::new_gateway_closed(Box::new(
            MemoryStore::new().without_erasure_gate(),
        ))
        .is_ok());
        let mut prebound_gateway = MemoryStore::new().without_erasure_gate();
        assert!(pos_core::store::EventStore::bind_erasure_gate(
            &mut prebound_gateway,
            Arc::new(ErasureContainmentGateV1::new_test_open()),
        )
        .is_ok());
        assert!(matches!(
            ErasureExecutionHostV1::new_gateway_closed(Box::new(prebound_gateway)),
            Err(ErasureHostErrorV1::AdapterFailure)
        ));
    }

    #[test]
    fn one_shot_inventory_cannot_be_replayed() {
        let inventory = verified_empty_inventory(
            ErasurePersistenceInventorySnapshotV1::new(Vec::new(), Vec::new(), 1).unwrap_or_else(
                |error| std::panic::resume_unwind(Box::new(format!("snapshot failed: {error:?}"))),
            ),
            1,
        )
        .unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!("inventory failed: {error:?}")))
        });
        let mut query = SingleUseVerifiedInventoryQueryV1(Some(inventory));
        assert!(query.verified_inventory(1).is_ok());
        assert_eq!(
            query.verified_inventory(1),
            Err(ErasureErrorV1::ProvenanceMissing)
        );
    }

    #[test]
    fn inventory_install_rejects_a_generation_foreign_to_the_owned_store() {
        let foreign_timeline = TimelineId::new();
        let inventory = verified_empty_inventory(
            ErasurePersistenceInventorySnapshotV1::new(Vec::new(), vec![foreign_timeline], 4)
                .unwrap_or_else(|error| {
                    std::panic::resume_unwind(Box::new(format!("snapshot failed: {error:?}")))
                }),
            4,
        )
        .unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!("inventory failed: {error:?}")))
        });
        let mut host =
            ErasureExecutionHostV1::new_closed(Box::new(MemoryStore::new().without_erasure_gate()))
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut query = SingleUseVerifiedInventoryQueryV1(Some(inventory));

        assert_eq!(
            host.install_inventory(&mut query, 4),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(
            host.read_sender().err(),
            Some(ErasureHostErrorV1::RecoveryUnavailable)
        );
    }

    #[test]
    fn empty_recovery_fails_closed_for_unavailable_or_nonempty_request_inventory() {
        assert!(matches!(
            ErasureExecutionHostV1::recover_verified_empty(
                Box::new(fault_store(FaultModeV1::InventorySnapshot)),
                4,
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        ));

        assert!(matches!(
            ErasureExecutionHostV1::recover_verified_empty(
                Box::new(fault_store(FaultModeV1::NonemptyRequestInventory)),
                4,
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        ));
        assert!(matches!(
            ErasureExecutionHostV1::recover_verified_empty(
                Box::new(fault_store(FaultModeV1::BindGate)),
                4,
            ),
            Err(ErasureHostErrorV1::AdapterFailure)
        ));
    }

    #[test]
    fn empty_recovery_applies_deployment_topology_ceiling_before_publication() {
        let mut store = MemoryStore::new().without_erasure_gate();
        assert!(store.create_timeline("recovery-limits-first").is_ok());
        assert!(store.create_timeline("recovery-limits-second").is_ok());
        let limits = ErasureRecoveryLimitsV1::new(1, 1, 1);
        assert!(limits.is_ok());
        let Ok(limits) = limits else {
            return;
        };

        assert!(matches!(
            ErasureExecutionHostV1::recover_verified_empty_with_limits(Box::new(store), limits),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        ));
    }

    #[test]
    fn failed_install_permanently_closes_the_host_instance() {
        let mut host =
            ErasureExecutionHostV1::new_closed(Box::new(MemoryStore::new().without_erasure_gate()))
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.install_inventory(&mut FailingInventoryV1, 4),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert!(matches!(
            host.command_sender(),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        ));
        assert_eq!(
            host.install_inventory(&mut FailingInventoryV1, 4),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
    }

    #[test]
    fn host_error_mapping_is_payload_free() {
        assert_eq!(
            ErasureHostErrorV1::from(&CoreError::ErasureAccessFrozen),
            ErasureHostErrorV1::AccessFrozen
        );
        assert_eq!(
            ErasureHostErrorV1::from(&CoreError::ErasureContainmentUnavailable),
            ErasureHostErrorV1::RecoveryUnavailable
        );
        assert_eq!(
            ErasureHostErrorV1::from(&CoreError::IdGenerationOverflow),
            ErasureHostErrorV1::AdapterFailure
        );
        assert_eq!(
            map_erasure_error(ErasureErrorV1::Unauthorized),
            ErasureHostErrorV1::AuthorizationDenied
        );
        assert_eq!(
            map_erasure_error(ErasureErrorV1::ScopeInvalid),
            ErasureHostErrorV1::Conflict
        );
        assert_eq!(
            map_erasure_error(ErasureErrorV1::InvalidEncoding),
            ErasureHostErrorV1::RecoveryUnavailable
        );
        assert_eq!(
            map_erasure_error(ErasureErrorV1::KeyRegistryUnavailable),
            ErasureHostErrorV1::AdapterFailure
        );
        assert_eq!(
            map_erasure_error(ErasureErrorV1::PolicyConflict),
            ErasureHostErrorV1::Conflict
        );
        assert_eq!(
            map_erasure_error(ErasureErrorV1::StaleGeneration),
            ErasureHostErrorV1::StaleGeneration
        );
        for error in [
            ErasureErrorV1::UnsupportedVersion,
            ErasureErrorV1::AccessFreezeFailed,
            ErasureErrorV1::TrustSnapshotInvalid,
            ErasureErrorV1::ProvenanceMissing,
        ] {
            assert_eq!(
                map_erasure_error(error),
                ErasureHostErrorV1::RecoveryUnavailable
            );
        }
        for error in [
            ErasureErrorV1::KeyDestructionFailed,
            ErasureErrorV1::ArtifactDeletionFailed,
            ErasureErrorV1::ReplicaTimeout,
            ErasureErrorV1::ReplicaNegativeAcknowledgement,
            ErasureErrorV1::BackupInventoryIncomplete,
            ErasureErrorV1::BackupDeletionPending,
            ErasureErrorV1::ReceiptCommitFailed,
        ] {
            assert_eq!(map_erasure_error(error), ErasureHostErrorV1::AdapterFailure);
        }
        for error in [
            ErasureErrorV1::InvalidEncoding,
            ErasureErrorV1::UnsupportedVersion,
            ErasureErrorV1::Unauthorized,
            ErasureErrorV1::ScopeInvalid,
            ErasureErrorV1::PolicyConflict,
            ErasureErrorV1::StaleGeneration,
            ErasureErrorV1::AccessFreezeFailed,
            ErasureErrorV1::TrustSnapshotInvalid,
            ErasureErrorV1::ProvenanceMissing,
        ] {
            assert!(is_non_poisoning_transition_error(error));
        }
        for error in [
            ErasureErrorV1::KeyRegistryUnavailable,
            ErasureErrorV1::KeyDestructionFailed,
            ErasureErrorV1::ArtifactDeletionFailed,
            ErasureErrorV1::ReplicaTimeout,
            ErasureErrorV1::ReplicaNegativeAcknowledgement,
            ErasureErrorV1::BackupInventoryIncomplete,
            ErasureErrorV1::BackupDeletionPending,
            ErasureErrorV1::ReceiptCommitFailed,
        ] {
            assert!(!is_non_poisoning_transition_error(error));
        }
    }

    #[test]
    fn stale_or_internally_inconsistent_generation_fails_closed() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let escaped_gate = host.containment_gate();
        assert_eq!(
            host.ensure_generation(ErasureReferenceV1::from_digest([9; 32])),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        host.inventory = None;
        assert_eq!(
            host.ensure_generation(ErasureReferenceV1::from_digest([9; 32])),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(host.state, HostStateV1::Poisoned);
        assert_eq!(
            escaped_gate.authorize(TimelineId::new(), ErasureProtectedOperationV1::Read),
            Err(pos_core::ErasureContainmentErrorV1::RecoveryUnavailable)
        );
        let mut effect_ran = false;
        assert_eq!(
            escaped_gate.with_fence(
                TimelineId::new(),
                ErasureProtectedOperationV1::Append,
                &mut || effect_ran = true,
            ),
            Err(pos_core::ErasureContainmentErrorV1::RecoveryUnavailable)
        );
        assert!(!effect_ran);
    }

    #[test]
    fn stale_effect_fences_reject_before_starting_an_effect() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut sender = host
            .command_sender()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        sender.generation = ErasureReferenceV1::from_digest([9; 32]);
        let mut ran = false;
        assert_eq!(
            sender.with_protected_effect_fence(
                TimelineId::new(),
                ErasureProtectedOperationV1::Append,
                &mut |_| ran = true,
            ),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert!(!ran);

        let mut reader = host
            .read_sender()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        reader.generation = ErasureReferenceV1::from_digest([9; 32]);
        let mut read_ran = false;
        assert_eq!(
            reader.with_protected_effect_fence(
                TimelineId::new(),
                ErasureProtectedOperationV1::Read,
                &mut |_| read_ran = true,
            ),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert!(!read_ran);
    }

    #[test]
    fn gate_generation_mismatch_poisons_the_host() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let generation = host
            .ready_generation()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.gate = Arc::new(ErasureContainmentGateV1::new_fail_closed());
        assert_eq!(
            host.ensure_generation(generation),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(host.state, HostStateV1::Poisoned);
        assert!(host.inventory.is_none());
    }

    #[test]
    fn every_host_sender_rejects_a_stale_generation_before_adapter_access() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let root = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("stale-sender-root"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let batch = empty_fork_batch(
            root.id(),
            TimelineId::new(),
            ErasureReferenceV1::from_digest([31; 32]),
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let stale = ErasureReferenceV1::from_digest([32; 32]);

        {
            let mut sender = host
                .command_sender()
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            sender.generation = stale;
            assert_stale_command_sender(&mut sender, &root, &batch);
        }

        let mut reader = host
            .read_sender()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        reader.generation = stale;
        assert_eq!(
            reader.read_bounded(root.id(), SeqRange::all(), EventReadBounds::new(1, 1, 1, 1),),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            reader.timeline(root.id()),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(reader.timelines(), Err(ErasureHostErrorV1::StaleGeneration));
        assert_eq!(
            reader.root_timeline_count_bounded(1),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            reader.logical_head(root.id()),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            reader.event_by_id(root.id(), EventId::new()),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            reader.key_registry(),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            reader.cut_tick_at(root.id(), Seq::ZERO),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
    }

    fn assert_stale_command_sender(
        sender: &mut ErasureCommandSenderV1<'_>,
        root: &Timeline,
        batch: &PreparedErasureForkBatchV1,
    ) {
        assert_eq!(
            sender.create_timeline("stale"),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            sender.fork_timeline(root.id(), Seq::ZERO, "stale"),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            sender.commit_fork_admission(batch),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            sender.fork_admission_child(ErasureReferenceV1::from_digest([15; 32])),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            sender.recover_fork_admission(ErasureReferenceV1::from_digest([33; 32])),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            sender.timeline(root.id()),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            sender.append(root.id(), &[]),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            sender.initialize_timeline_with_key_registry("stale", &KeyRegistryStateV1::new()),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            sender.fork_timeline_identified(
                ErasureReferenceV1::from_digest([34; 32]),
                root.id(),
                Seq::ZERO,
                "stale-identified",
            ),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        let request = coordinator_request()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            sender.submit_erasure_request(request, ErasureReferenceV1::from_digest([35; 32])),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            sender.authorize_erasure_request(
                ErasureReferenceV1::from_digest([36; 32]),
                ErasureReferenceV1::from_digest([37; 32]),
            ),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        let transition = ErasureStateTransitionV1 {
            lifecycle: pos_core::ErasureLifecycleV1::Rejected,
            freeze_position: None,
            pending_owners: Vec::new(),
            failed_owners: Vec::new(),
            acknowledged_targets: Vec::new(),
            replay_claim: pos_core::ErasureReplayClaimV1::Exact,
            provenance: ErasureReferenceV1::from_digest([38; 32]),
        };
        assert_eq!(
            sender.freeze_access(ErasureReferenceV1::from_digest([39; 32]), &transition),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            sender.finalize_erasure_request(
                ErasureReferenceV1::from_digest([40; 32]),
                &lifecycle_receipt(ErasureReferenceV1::from_digest([40; 32]), 41),
            ),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
    }

    #[test]
    fn specialized_host_senders_reject_stale_generation_before_adapter_access() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let root = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("specialized-stale-sender-root"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let stale = ErasureReferenceV1::from_digest([32; 32]);
        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new("stale.sender"),
            CanonicalBytes::from_static(b"stale"),
        );
        let identity = AppendIdentity::new(
            AppendDedupKey::from_keyed_hash([41; 32]),
            AppendDedupScope::from_keyed_hash([42; 32]),
        );
        let cleanup_scope = AppendDedupScope::from_keyed_hash([43; 32]);
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        {
            let mut sender = host
                .command_sender()
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            sender.generation = stale;
            assert_eq!(
                sender.append_bounded(root.id(), &[], 1),
                Err(ErasureHostErrorV1::StaleGeneration)
            );
            assert_eq!(
                sender.append_unshared_consent_revocation(
                    root.id(),
                    &[],
                    serving_permit(&authority),
                    cleanup_scope,
                ),
                Err(ErasureHostErrorV1::StaleGeneration)
            );
            assert_eq!(
                sender.append_intent_or_duplicate_bounded(
                    root.id(),
                    identity,
                    AppendIntent::new(&draft),
                    1,
                ),
                Err(ErasureHostErrorV1::StaleGeneration)
            );
            assert_eq!(
                sender.purge_expired_append_identities_bounded(NonZeroUsize::MIN),
                Err(ErasureHostErrorV1::StaleGeneration)
            );
            assert_eq!(
                sender.remove_append_identities_bounded(cleanup_scope, NonZeroUsize::MIN),
                Err(ErasureHostErrorV1::StaleGeneration)
            );
            assert_eq!(
                sender.pending_append_identity_cleanup(),
                Err(ErasureHostErrorV1::StaleGeneration)
            );
            assert_eq!(
                sender.prepare_owntracks_ingress(owntracks_input()),
                Err(ErasureHostErrorV1::StaleGeneration)
            );
            assert_eq!(
                sender.admit_geo_location(geo_request(root.id())),
                Err(ErasureHostErrorV1::StaleGeneration)
            );
        }
        let mut reader = host
            .read_sender()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        reader.generation = stale;
        assert_eq!(
            reader.event_by_id(root.id(), EventId::new()),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            reader.protected_logical_head(root.id()),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
    }

    #[test]
    fn active_requests_cannot_use_the_empty_topology_path() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let generation = host
            .ready_generation()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.state = HostStateV1::Ready {
            generation,
            maximum_requests: 4,
            request_count: 1,
        };
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.create_timeline("denied")),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
    }

    #[test]
    fn closed_and_poisoned_hosts_reject_empty_topology_changes() {
        let mut host =
            ErasureExecutionHostV1::new_closed(Box::new(MemoryStore::new().without_erasure_gate()))
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.create_timeline("closed")),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        host.state = HostStateV1::Poisoned;
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.create_timeline("poisoned")),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
    }

    #[test]
    fn failed_successor_inventory_refresh_poisons_the_host() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::NonemptyInventory)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.create_timeline("unpublishable")),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert!(matches!(
            host.read_sender(),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        ));
    }

    #[test]
    fn failed_gate_publication_poisons_the_host() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.fail_inventory_publication = true;
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.create_timeline("unpublished")),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert!(matches!(
            host.command_sender(),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        ));

        let mut fence_failure = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let timeline = fence_failure
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("poisoned-publication-fence"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        poison_fence_mutex(&fence_failure.gate, timeline.id());
        assert_eq!(
            fence_failure.apply_root_topology_change(
                Timeline::new(TimelineMeta::root("candidate")),
                |_permit, _store, _candidate| {
                    Err(CoreError::Storage("unreachable transition".to_owned()))
                },
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(fence_failure.status(), ErasureHostStatusV1::Poisoned);
    }

    #[test]
    fn a_sqlite_host_is_not_the_view_of_an_owner_store() {
        let limits = ErasureRecoveryLimitsV1::compiled_maximum();
        let mut host = test_ok(ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::SqliteInMemory,
            limits,
        ));
        assert!(host
            .read_sender()
            .is_ok_and(|sender| !sender.reads_owner_store()));
    }

    #[test]
    fn read_sender_exposes_generation_bound_events_and_metadata() {
        let limits = ErasureRecoveryLimitsV1::new(4, 4, 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut host = ErasureExecutionHostV1::open_verified_empty(StoreConfig::Memory, limits)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert!(host
            .read_sender()
            .is_ok_and(|sender| !sender.reads_owner_store()));
        let timeline = host
            .command_sender()
            .and_then(|mut sender| {
                let timeline = sender.create_timeline("host")?;
                sender.append(
                    timeline.id(),
                    &[
                        EventDraft::new(
                            EntityId::new(),
                            Kind::new("host.fixture"),
                            CanonicalBytes::from_vec(Vec::new()),
                        ),
                        EventDraft::new(
                            EntityId::new(),
                            Kind::new("host.second-fixture"),
                            CanonicalBytes::from_vec(Vec::new()),
                        ),
                    ],
                )?;
                Ok(timeline)
            })
            .unwrap_or_else(|error| {
                std::panic::resume_unwind(Box::new(format!("host fixture failed: {error:?}")))
            });
        let mut reader = host
            .read_sender()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let bounds = EventReadBounds::new(16, 32, 4, 4);
        assert_eq!(
            reader
                .read_bounded(timeline.id(), SeqRange::all(), bounds)
                .map(|events| events.len()),
            Ok(2)
        );
        assert_eq!(
            reader
                .timeline(timeline.id())
                .map(|result| result.map(|item| item.id())),
            Ok(Some(timeline.id()))
        );
        assert_eq!(
            reader
                .timelines()
                .map(|items| items.into_iter().map(|item| item.id()).collect()),
            Ok(vec![timeline.id()])
        );
        assert_eq!(reader.root_timeline_count_bounded(1), Ok(1));
        assert_eq!(reader.logical_head(timeline.id()), Ok(Seq::from_u64(2)));
    }

    fn assert_empty_topology_changes(config: StoreConfig) {
        let limits = ErasureRecoveryLimitsV1::new(4, 4, 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut host = ErasureExecutionHostV1::open_verified_empty(config, limits)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let (first, second, child) = host
            .command_sender()
            .and_then(|mut sender| {
                let first = sender.create_timeline("first")?;
                sender.append(
                    first.id(),
                    &[EventDraft::new(
                        EntityId::new(),
                        Kind::new("host.parent-fixture"),
                        CanonicalBytes::from_vec(Vec::new()),
                    )],
                )?;
                let reused = sender
                    .initialize_timeline_with_key_registry("first", &KeyRegistryStateV1::new())?;
                assert_eq!(reused.id(), first.id());
                let second = sender.create_timeline("second")?;
                let child = sender.fork_timeline(first.id(), Seq::from_u64(1), "child")?;
                Ok((first, second, child))
            })
            .unwrap_or_else(|error| {
                std::panic::resume_unwind(Box::new(format!("host creation failed: {error:?}")))
            });

        let mut reader = host
            .read_sender()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let timelines = reader.timelines().unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!("host listing failed: {error:?}")))
        });
        assert_eq!(timelines.len(), 3);
        assert!(timelines.iter().any(|timeline| timeline.id() == first.id()));
        assert!(timelines
            .iter()
            .any(|timeline| timeline.id() == second.id()));
        assert!(timelines.iter().any(|timeline| timeline.id() == child.id()));
        assert_eq!(reader.root_timeline_count_bounded(2), Ok(2));
        assert_eq!(
            reader
                .read_bounded(
                    child.id(),
                    SeqRange::all(),
                    EventReadBounds::new(32, 32, 4, 2),
                )
                .map(|events| events.len()),
            Ok(1)
        );
    }

    #[test]
    fn host_filters_frozen_roots_before_listing_and_counting_on_both_stores() {
        for config in [StoreConfig::Memory, StoreConfig::SqliteInMemory] {
            let mut host = ErasureExecutionHostV1::open_verified_empty(
                config,
                ErasureRecoveryLimitsV1::compiled_maximum(),
            )
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            let (frozen, visible, child) = {
                let mut sender = host.command_sender().unwrap_or_else(|error| {
                    std::panic::resume_unwind(Box::new(format!("{error:?}")))
                });
                let frozen = sender.create_timeline("frozen").unwrap_or_else(|error| {
                    std::panic::resume_unwind(Box::new(format!("{error:?}")))
                });
                let visible = sender.create_timeline("visible").unwrap_or_else(|error| {
                    std::panic::resume_unwind(Box::new(format!("{error:?}")))
                });
                let child = sender
                    .fork_timeline(visible.id(), Seq::ZERO, "visible-child")
                    .unwrap_or_else(|error| {
                        std::panic::resume_unwind(Box::new(format!("{error:?}")))
                    });
                (frozen.id(), visible.id(), child.id())
            };
            host.freeze_timeline_for_test(frozen);
            let mut reader = host
                .read_sender()
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            let timelines = reader
                .timelines()
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            assert_eq!(timelines.len(), 2);
            assert!(timelines.iter().any(|item| item.id() == visible));
            assert!(timelines.iter().any(|item| item.id() == child));
            assert!(!timelines.iter().any(|item| item.id() == frozen));
            assert_eq!(reader.root_timeline_count_bounded(2), Ok(1));
        }
    }

    #[test]
    fn projection_state_rejects_old_inventory_generation_until_refolded() {
        let mut host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let entity = EntityId::new();
        let (timeline, events) = {
            let mut sender = host
                .command_sender()
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            let timeline = sender
                .create_timeline("projection-source")
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            let events = sender
                .append(
                    timeline.id(),
                    &[EventDraft::new(
                        entity,
                        Kind::new("projection.public"),
                        CanonicalBytes::from_vec(Vec::new()),
                    )],
                )
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            (timeline.id(), events)
        };
        let mut projections =
            pos_state::ProjectionRegistry::new().with_erasure_gate(host.containment_gate());
        projections.register("events", Box::new(pos_state::EntityStateProjection));
        projections.fold_events(timeline, &events);
        assert!(projections.state_for(timeline, &entity).is_ok());
        assert_eq!(projections.validate_fork_source(timeline), Ok(()));

        host.command_sender()
            .and_then(|mut sender| sender.create_timeline("new-generation"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            projections.state_for(timeline, &entity),
            Err(pos_core::AuthorityErrorV1::SourceUnavailable)
        );
        assert_eq!(
            projections.validate_fork_source(timeline),
            Err(pos_core::AuthorityErrorV1::SourceUnavailable)
        );
        projections.clear_state();
        projections.fold_events(timeline, &events);
        assert!(projections.state_for(timeline, &entity).is_ok());
        assert_eq!(projections.validate_fork_source(timeline), Ok(()));
    }

    #[test]
    fn memory_topology_changes_republish_the_empty_inventory_generation() {
        assert_empty_topology_changes(StoreConfig::Memory);
    }

    #[test]
    fn sqlite_topology_changes_republish_the_empty_inventory_generation() {
        assert_empty_topology_changes(StoreConfig::SqliteInMemory);
    }

    fn empty_fork_batch(
        parent: TimelineId,
        child: TimelineId,
        operation: ErasureReferenceV1,
    ) -> Result<PreparedErasureForkBatchV1, ErasureErrorV1> {
        let inventory = verified_empty_inventory(
            ErasurePersistenceInventorySnapshotV1::new(Vec::new(), vec![parent], 4)?,
            4,
        )?;
        inventory.clone().prepare_fork_batch(
            ErasureForkAdmissionInputV1 {
                operation,
                expected_inventory_generation: inventory.generation(),
                child_scope: operation,
                child: TimelineMeta {
                    id: child,
                    mode: TimelineMode::Historical,
                    name: Some("recovered-name-is-ignored".to_owned()),
                    owner: None,
                    fork_point: Some((parent, Seq::ZERO)),
                },
            },
            Vec::new(),
        )
    }

    #[test]
    fn empty_inventory_rejects_invalid_fork_batch_shapes() {
        let parent = TimelineId::new();
        let child = TimelineId::new();
        let inventory = verified_empty_inventory(
            ErasurePersistenceInventorySnapshotV1::new(Vec::new(), vec![parent], 4)
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}")))),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let input = ErasureForkAdmissionInputV1 {
            operation: ErasureReferenceV1::from_digest([6; 32]),
            expected_inventory_generation: inventory.generation(),
            child_scope: ErasureReferenceV1::from_digest([7; 32]),
            child: TimelineMeta {
                id: child,
                mode: TimelineMode::Historical,
                name: None,
                owner: None,
                fork_point: Some((parent, Seq::ZERO)),
            },
        };
        let mut root = input.clone();
        root.child.fork_point = None;
        assert_eq!(
            inventory.clone().prepare_fork_batch(root, Vec::new()),
            Err(ErasureErrorV1::PolicyConflict)
        );
        let mut live = input.clone();
        live.child.mode = TimelineMode::Live;
        assert_eq!(
            inventory.clone().prepare_fork_batch(live, Vec::new()),
            Err(ErasureErrorV1::PolicyConflict)
        );
        let mut existing = input.clone();
        existing.child.id = parent;
        assert_eq!(
            inventory.clone().prepare_fork_batch(existing, Vec::new()),
            Err(ErasureErrorV1::PolicyConflict)
        );
        let mut missing_parent = input;
        missing_parent.child.fork_point = Some((TimelineId::new(), Seq::ZERO));
        assert_eq!(
            inventory.prepare_fork_batch(missing_parent, Vec::new()),
            Err(ErasureErrorV1::ProvenanceMissing)
        );
    }

    #[test]
    fn identified_fork_recovery_rejects_incomplete_authoritative_state(
    ) -> Result<(), ErasureErrorV1> {
        let view = empty_authority_view()?;
        let parent = TimelineId::new();
        let child = TimelineId::new();
        let operation = reference(60);
        let batch = empty_fork_batch(parent, child, operation)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let recovered = batch
            .recovery_result()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let current_inventory = verified_empty_inventory(
            ErasurePersistenceInventorySnapshotV1::new(Vec::new(), vec![parent], 4)
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}")))),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));

        let mut changed_child = recovered.child().clone();
        changed_child.name = Some("changed-on-retry".to_owned());
        let changed_input = IdentifiedForkTransitionInput {
            context: IdentifiedForkContext {
                operation,
                parent,
                at_seq: Seq::ZERO,
                name: "changed-on-retry",
                current_generation: recovered.successor_generation(),
                maximum_requests: 4,
                current_inventory: &current_inventory,
                authority: &UNUSED_COORDINATOR_AUTHORITY,
                coordinator: reference(61),
            },
            child: &changed_child,
            recovered: Some(recovered.clone()),
        };
        assert_eq!(
            ErasureExecutionHostV1::recover_identified_fork(&view, &changed_input, &recovered,),
            Err(ErasureErrorV1::PolicyConflict)
        );

        let no_parent_inventory = verified_empty_inventory(
            ErasurePersistenceInventorySnapshotV1::new(Vec::new(), Vec::new(), 4)
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}")))),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let resolving_authority = UnusedCoordinatorAuthorityV1 {
            resolved_child_scope: Some(recovered.child_scope()),
        };
        let missing_inventory_input = IdentifiedForkTransitionInput {
            context: IdentifiedForkContext {
                operation,
                parent,
                at_seq: Seq::ZERO,
                name: "recovered",
                current_generation: recovered.successor_generation(),
                maximum_requests: 4,
                current_inventory: &no_parent_inventory,
                authority: &resolving_authority,
                coordinator: reference(62),
            },
            child: recovered.child(),
            recovered: Some(recovered.clone()),
        };
        assert_eq!(
            ErasureExecutionHostV1::recover_identified_fork(
                &view,
                &missing_inventory_input,
                &recovered,
            ),
            Err(ErasureErrorV1::ProvenanceMissing)
        );

        assert_stale_generation_prepare_fails(
            &view,
            parent,
            &current_inventory,
            &resolving_authority,
        );
        Ok(())
    }

    /// Preparing an identified Fork against a stale generation fails the
    /// topology transition with `StaleGeneration`.
    fn assert_stale_generation_prepare_fails(
        view: &dyn ErasureAuthorityReadViewV1,
        parent: TimelineId,
        current_inventory: &ErasureVerifiedInventoryV1,
        authority: &UnusedCoordinatorAuthorityV1,
    ) {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let prepare_child = TimelineMeta::forked_from(parent, Seq::ZERO, "stale-generation");
        let prepare_input = IdentifiedForkTransitionInput {
            context: IdentifiedForkContext {
                operation: reference(63),
                parent,
                at_seq: Seq::ZERO,
                name: "stale-generation",
                current_generation: reference(254),
                maximum_requests: 4,
                current_inventory,
                authority,
                coordinator: reference(64),
            },
            child: &prepare_child,
            recovered: None,
        };
        let gate = Arc::clone(&host.gate);
        let mut transition_failure = None;
        let mut transition = |permit: &ErasureTopologyTransitionPermitV1| {
            let result = host.prepare_identified_fork(view, &prepare_input, permit);
            if let Err(error) = &result {
                transition_failure = Some(*error);
            }
            result
        };
        assert_eq!(
            gate.install_from_verified_inventory_transition(&mut transition),
            Err(pos_core::ErasureContainmentErrorV1::RecoveryUnavailable)
        );
        assert_eq!(transition_failure, Some(ErasureErrorV1::StaleGeneration));
    }

    #[test]
    fn identified_fork_recovery_preserves_the_host_when_extension_resolution_fails() {
        let (mut host, authority, parent) = active_identified_fork_host(FaultModeV1::Passthrough)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let operation = reference(142);
        let child = host
            .command_sender()
            .and_then(|mut sender| {
                sender.fork_timeline_identified(
                    operation,
                    parent.id(),
                    Seq::ZERO,
                    "identified-retry-child",
                )
            })
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        authority.reject_fork_scope_extension();
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.fork_timeline_identified(
                    operation,
                    parent.id(),
                    Seq::ZERO,
                    "identified-retry-child",
                )),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(child.meta.fork_point, Some((parent.id(), Seq::ZERO)));
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    }

    #[test]
    fn identified_fork_recovery_reports_closed_state_when_parent_is_missing() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::MissingTransitionTimeline)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let parent = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("missing-recovery-parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let candidate = host.inventory.as_ref().map_or_else(
            || std::panic::resume_unwind(Box::new("missing empty inventory")),
            |inventory| (**inventory).clone(),
        );
        host.state = HostStateV1::Closed;
        let gate = Arc::clone(&host.gate);
        let mut transition = |permit: &ErasureTopologyTransitionPermitV1| {
            let context = IdentifiedForkContext {
                operation: reference(250),
                parent: parent.id(),
                at_seq: Seq::ZERO,
                name: "missing-recovery-child",
                current_generation: candidate.generation(),
                maximum_requests: 4,
                current_inventory: &candidate,
                authority: &UNUSED_COORDINATOR_AUTHORITY,
                coordinator: reference(251),
            };
            assert_eq!(
                host.recover_identified_fork_child(permit, &context),
                Err(ErasureHostErrorV1::RecoveryUnavailable)
            );
            Ok::<_, ErasureErrorV1>((candidate.clone(), ()))
        };
        gate.install_from_verified_inventory_transition(&mut transition)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
    }

    #[test]
    fn identified_fork_rejects_an_initial_exact_retry_as_an_uncertain_commit() {
        let (mut host, _, parent) =
            active_identified_fork_host(FaultModeV1::MisreportInitialExactRetry)
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.fork_timeline_identified(
                    reference(143),
                    parent.id(),
                    Seq::ZERO,
                    "identified-exact-retry",
                )),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
    }

    #[test]
    fn host_rejects_a_fork_batch_after_an_intervening_topology_change() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let parent = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let batch = empty_fork_batch(
            parent.id(),
            TimelineId::new(),
            ErasureReferenceV1::from_digest([8; 32]),
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut sender = host
            .command_sender()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert!(sender.create_timeline("intervening").is_ok());
        assert_eq!(
            sender.commit_fork_admission(&batch),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
    }

    #[test]
    fn host_maps_fork_commit_failure_without_payload() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::ForkCommit)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let parent = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let batch = empty_fork_batch(
            parent.id(),
            TimelineId::new(),
            ErasureReferenceV1::from_digest([38; 32]),
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.commit_fork_admission(&batch)),
            Err(ErasureHostErrorV1::Conflict)
        );
    }

    #[test]
    fn impossible_applied_retry_poisons_the_host() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::MisreportExactRetry)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let parent = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let batch = empty_fork_batch(
            parent.id(),
            TimelineId::new(),
            ErasureReferenceV1::from_digest([10; 32]),
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        {
            let mut sender = host
                .command_sender()
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            assert!(sender.commit_fork_admission(&batch).is_ok());
            assert_eq!(
                sender.commit_fork_admission(&batch),
                Err(ErasureHostErrorV1::RecoveryUnavailable)
            );
        }
        assert!(matches!(
            host.command_sender(),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        ));
    }

    #[test]
    fn impossible_initial_exact_retry_poisons_the_host() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::MisreportInitialExactRetry)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let root = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("exact-retry-parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let batch = empty_fork_batch(
            root.id(),
            TimelineId::new(),
            ErasureReferenceV1::from_digest([36; 32]),
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.commit_fork_admission(&batch)),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(host.state, HostStateV1::Poisoned);
        assert!(host.inventory.is_none());
    }

    #[test]
    fn corrupt_fork_recovery_poisons_the_host() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::Recovery)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.command_sender().and_then(|mut sender| {
                sender.recover_fork_admission(ErasureReferenceV1::from_digest([11; 32]))
            }),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert!(matches!(
            host.command_sender(),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        ));
    }

    #[test]
    fn fork_receipt_lookup_returns_the_admitted_child() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::Passthrough)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let parent = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("receipt-parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let child = TimelineId::new();
        let operation = ErasureReferenceV1::from_digest([12; 32]);
        let batch = empty_fork_batch(parent.id(), child, operation)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        {
            let mut sender = host
                .command_sender()
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            assert_eq!(sender.fork_admission_child(operation), Ok(None));
            assert!(sender.commit_fork_admission(&batch).is_ok());
        }
        let mut sender = host
            .command_sender()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(sender.fork_admission_child(operation), Ok(Some(child)));
        assert_eq!(
            sender.fork_admission_child(ErasureReferenceV1::from_digest([13; 32])),
            Ok(None)
        );
    }

    #[test]
    fn a_failed_fork_receipt_lookup_does_not_poison_the_host() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::Recovery)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let operation = ErasureReferenceV1::from_digest([14; 32]);
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.fork_admission_child(operation)),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert!(host.command_sender().is_ok());
    }

    fn admit_empty_fork(
        host: &mut ErasureExecutionHostV1,
        operation: ErasureReferenceV1,
    ) -> Result<(TimelineId, TimelineId), Box<dyn std::error::Error>> {
        let parent = host
            .command_sender()?
            .create_timeline("receipt-parent")?
            .id();
        let child = TimelineId::new();
        let batch = empty_fork_batch(parent, child, operation)?;
        host.command_sender()?.commit_fork_admission(&batch)?;
        Ok((parent, child))
    }

    #[test]
    fn a_fork_receipt_lookup_answers_after_the_timelines_are_frozen(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::Passthrough)),
            4,
        )?;
        let operation = ErasureReferenceV1::from_digest([15; 32]);
        let (parent, child) = admit_empty_fork(&mut host, operation)?;
        host.freeze_timeline_for_test(parent);
        host.freeze_timeline_for_test(child);
        assert_eq!(
            host.command_sender()?.fork_admission_child(operation),
            Ok(Some(child))
        );
        Ok(())
    }

    #[test]
    fn a_gateway_store_host_answers_the_fork_receipt_lookup(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut host = ErasureExecutionHostV1::recover_verified_empty_gateway(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )?;
        let operation = ErasureReferenceV1::from_digest([16; 32]);
        assert_eq!(
            host.command_sender()?.fork_admission_child(operation),
            Ok(None)
        );
        let (_, child) = admit_empty_fork(&mut host, operation)?;
        assert_eq!(
            host.command_sender()?.fork_admission_child(operation),
            Ok(Some(child))
        );
        Ok(())
    }

    #[test]
    fn a_restarted_sqlite_host_answers_the_fork_receipt_lookup_for_an_erased_child(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory
            .path()
            .join("receipt-restart.db")
            .to_string_lossy()
            .into_owned();
        let config = StoreConfig::Sqlite { path: path.clone() };
        let limits = ErasureRecoveryLimitsV1::compiled_maximum();
        let operation = ErasureReferenceV1::from_digest([17; 32]);
        let mut host = ErasureExecutionHostV1::open_verified_empty(config.clone(), limits)?;
        let (_, child) = admit_empty_fork(&mut host, operation)?;
        drop(host);
        let connection = rusqlite::Connection::open(&path)?;
        assert_eq!(
            connection.execute(
                "DELETE FROM timelines WHERE id=?1",
                rusqlite::params![child.to_string()],
            )?,
            1
        );
        drop(connection);
        let mut reopened = ErasureExecutionHostV1::open_verified_empty(config, limits)?;
        assert_eq!(
            reopened.command_sender()?.fork_admission_child(operation),
            Ok(Some(child))
        );
        assert_eq!(
            reopened
                .command_sender()?
                .fork_admission_child(ErasureReferenceV1::from_digest([18; 32])),
            Ok(None)
        );
        Ok(())
    }

    #[test]
    fn a_fork_receipt_commit_failure_is_an_adapter_failure_that_leaves_the_host_ready() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::ForkReceiptLookup)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let operation = ErasureReferenceV1::from_digest([19; 32]);
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.fork_admission_child(operation)),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
        assert!(host.command_sender().is_ok());
    }

    #[test]
    fn every_hosted_event_store_failure_is_payload_free() {
        let (mut store, _) = fault_store_with_control(FaultModeV1::EventStore);
        let timeline = store
            .inner
            .create_timeline("fault-parent")
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
            .id();
        let mut host = ErasureExecutionHostV1::recover_verified_empty(Box::new(store), 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        {
            let mut command = host
                .command_sender()
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            assert_eq!(
                command.create_timeline("fault"),
                Err(ErasureHostErrorV1::AdapterFailure)
            );
            assert_eq!(
                command.timeline(timeline),
                Err(ErasureHostErrorV1::AdapterFailure)
            );
            assert_eq!(
                command.event_by_id(timeline, EventId::new()),
                Err(ErasureHostErrorV1::AdapterFailure)
            );
            assert_eq!(
                command.fork_timeline(timeline, Seq::ZERO, "fault"),
                Err(ErasureHostErrorV1::AdapterFailure)
            );
            assert_eq!(
                command.initialize_timeline_with_key_registry(
                    "fault-ledger",
                    &KeyRegistryStateV1::new(),
                ),
                Err(ErasureHostErrorV1::AdapterFailure)
            );
            assert_eq!(
                command.append(
                    timeline,
                    &[EventDraft::new(
                        EntityId::new(),
                        Kind::new("test.fault"),
                        CanonicalBytes::from_vec(vec![1]),
                    )],
                ),
                Err(ErasureHostErrorV1::AdapterFailure)
            );
        }

        let bounds = EventReadBounds::new(8, 16, 1, 1);
        let mut reader = host
            .read_sender()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            reader.read_bounded(timeline, SeqRange::all(), bounds),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        assert_eq!(
            reader.event_by_id(timeline, EventId::new()),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        assert_eq!(
            reader.timeline(timeline),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        assert_eq!(reader.timelines(), Err(ErasureHostErrorV1::AdapterFailure));
        assert_eq!(
            reader.root_timeline_count_bounded(1),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        assert_eq!(
            reader.logical_head(timeline),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        assert_eq!(
            reader.key_registry(),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
    }

    #[test]
    fn identified_and_coordinator_transitions_fail_closed_without_plugins() {
        let mut missing_inventory = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let generation = missing_inventory
            .ready_generation()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        missing_inventory.inventory = None;
        assert_eq!(
            missing_inventory.apply_identified_fork(
                ErasureReferenceV1::from_digest([111; 32]),
                TimelineId::new(),
                Seq::ZERO,
                "missing-inventory",
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        missing_inventory.inventory = Some(Arc::new(
            verified_empty_inventory(
                ErasurePersistenceInventorySnapshotV1::new(Vec::new(), Vec::new(), 4)
                    .unwrap_or_else(|error| {
                        std::panic::resume_unwind(Box::new(format!("{error:?}")))
                    }),
                4,
            )
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}")))),
        ));
        missing_inventory.state = HostStateV1::Ready {
            generation,
            maximum_requests: 4,
            request_count: 0,
        };
        assert_eq!(
            missing_inventory.apply_identified_fork(
                ErasureReferenceV1::from_digest([112; 32]),
                TimelineId::new(),
                Seq::ZERO,
                "missing-authority",
            ),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );

        let mut missing_coordinator = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        missing_coordinator.authority = Some(Arc::new(UNUSED_COORDINATOR_AUTHORITY));
        assert_eq!(
            missing_coordinator.apply_identified_fork(
                ErasureReferenceV1::from_digest([113; 32]),
                TimelineId::new(),
                Seq::ZERO,
                "missing-coordinator",
            ),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );

        let mut rejected_submit = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        rejected_submit.authority = Some(Arc::new(UNUSED_COORDINATOR_AUTHORITY));
        rejected_submit.coordinator = Some(ErasureReferenceV1::from_digest([114; 32]));
        assert_eq!(
            rejected_submit
                .command_sender()
                .and_then(|mut sender| sender.submit_erasure_request(
                    coordinator_request().unwrap_or_else(|error| {
                        std::panic::resume_unwind(Box::new(format!("{error:?}")))
                    }),
                    ErasureReferenceV1::from_digest([115; 32]),
                )),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        assert_eq!(rejected_submit.status(), ErasureHostStatusV1::Ready);
    }

    #[test]
    fn coordinator_sender_requires_both_authority_and_coordinator() {
        let request = coordinator_request()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let transition = ErasureStateTransitionV1 {
            lifecycle: pos_core::ErasureLifecycleV1::Rejected,
            freeze_position: None,
            pending_owners: Vec::new(),
            failed_owners: Vec::new(),
            acknowledged_targets: Vec::new(),
            replay_claim: pos_core::ErasureReplayClaimV1::Exact,
            provenance: ErasureReferenceV1::from_digest([122; 32]),
        };
        let mut no_authority = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            no_authority
                .command_sender()
                .and_then(|mut sender| sender.submit_erasure_request(
                    request.clone(),
                    ErasureReferenceV1::from_digest([123; 32]),
                )),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );

        let mut no_coordinator = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        no_coordinator.authority = Some(Arc::new(UNUSED_COORDINATOR_AUTHORITY));
        assert_eq!(
            no_coordinator.command_sender().and_then(|mut sender| sender
                .authorize_erasure_request(
                    ErasureReferenceV1::from_digest([124; 32]),
                    ErasureReferenceV1::from_digest([125; 32]),
                )),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        assert_eq!(
            no_coordinator.command_sender().and_then(|mut sender| sender
                .freeze_access(ErasureReferenceV1::from_digest([126; 32]), &transition,)),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );

        let mut closed =
            ErasureExecutionHostV1::new_closed(Box::new(MemoryStore::new().without_erasure_gate()))
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            closed.apply_coordinator_command(&HostedCoordinatorCommandV1::authorize(
                ErasureReferenceV1::from_digest([134; 32]),
                ErasureReferenceV1::from_digest([135; 32]),
            )),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
    }

    fn poison_fence_mutex(gate: &ErasureContainmentGateV1, timeline: TimelineId) {
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut effect = || std::panic::resume_unwind(Box::new("test fence panic"));
            assert!(gate
                .with_fence(timeline, ErasureProtectedOperationV1::Append, &mut effect,)
                .is_err());
        }));
        assert!(panic.is_err());
    }

    #[test]
    fn poisoned_fence_maps_transition_publication_failures_without_payloads() {
        let mut identified = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        identified.authority = Some(Arc::new(UNUSED_COORDINATOR_AUTHORITY));
        identified.coordinator = Some(ErasureReferenceV1::from_digest([136; 32]));
        let identified_parent = identified
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("poisoned-fence-parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        poison_fence_mutex(&identified.gate, identified_parent.id());
        assert_eq!(
            identified.apply_identified_fork(
                ErasureReferenceV1::from_digest([137; 32]),
                identified_parent.id(),
                Seq::ZERO,
                "poisoned-fence-identified",
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );

        let mut command = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        command.authority = Some(Arc::new(UNUSED_COORDINATOR_AUTHORITY));
        command.coordinator = Some(ErasureReferenceV1::from_digest([138; 32]));
        let command_timeline = command
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("poisoned-fence-command"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        poison_fence_mutex(&command.gate, command_timeline.id());
        assert_eq!(
            command.apply_coordinator_command(&HostedCoordinatorCommandV1::submit(
                coordinator_request().unwrap_or_else(|error| {
                    std::panic::resume_unwind(Box::new(format!("{error:?}")))
                }),
                ErasureReferenceV1::from_digest([139; 32]),
            )),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );

        let mut batch_host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let parent = batch_host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("poisoned-fence-batch"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let batch = empty_fork_batch(parent.id(), TimelineId::new(), reference(144))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        poison_fence_mutex(&batch_host.gate, parent.id());
        assert_eq!(
            batch_host
                .command_sender()
                .and_then(|mut sender| sender.commit_fork_admission(&batch)),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
    }

    #[test]
    fn identified_fork_authority_denial_preserves_the_host() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let parent = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("identified-parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.authority = Some(Arc::new(UNUSED_COORDINATOR_AUTHORITY));
        host.coordinator = Some(ErasureReferenceV1::from_digest([116; 32]));
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.fork_timeline_identified(
                    ErasureReferenceV1::from_digest([117; 32]),
                    parent.id(),
                    Seq::ZERO,
                    "identified-child",
                )),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    }

    #[test]
    fn ordinary_fork_maps_a_transition_timeline_lookup_failure() {
        let (mut store, _) = fault_store_with_control(FaultModeV1::TransitionLookup);
        let parent = store
            .inner
            .create_timeline("transition-lookup-parent")
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut host = ErasureExecutionHostV1::recover_verified_empty(Box::new(store), 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.fork_timeline(
                    parent.id(),
                    Seq::ZERO,
                    "transition-lookup-child",
                )),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
    }

    #[test]
    fn identified_fork_recovers_a_persisted_result_after_revalidating_plugins() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let parent = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("identified-recovery-parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let operation = ErasureReferenceV1::from_digest([118; 32]);
        let child = TimelineId::new();
        let batch = empty_fork_batch(parent.id(), child, operation)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.command_sender()
            .and_then(|mut sender| sender.commit_fork_admission(&batch))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.authority = Some(Arc::new(UnusedCoordinatorAuthorityV1 {
            resolved_child_scope: Some(operation),
        }));
        host.coordinator = Some(ErasureReferenceV1::from_digest([119; 32]));

        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| {
                    sender.fork_timeline_identified(
                        operation,
                        parent.id(),
                        Seq::ZERO,
                        "recovered-name-is-ignored",
                    )
                })
                .map(|timeline| timeline.id()),
            Ok(child)
        );
    }

    #[test]
    fn identified_fork_rejects_stale_recovery_generation_from_adapter() {
        let operation = reference(120);
        let (mut store, _) =
            fault_store_with_control(FaultModeV1::MisreportStaleRecoveryGeneration);
        let parent = store
            .inner
            .create_timeline("stale-recovery-parent")
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let batch = empty_fork_batch(parent.id(), TimelineId::new(), operation)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let recovered = batch
            .recovery_result()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_ne!(
            recovered.successor_generation(),
            recovered.expected_inventory_generation()
        );
        store.fork_recovery_override = Some(recovered);

        let mut host = ErasureExecutionHostV1::recover_verified_empty(Box::new(store), 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.authority = Some(Arc::new(UnusedCoordinatorAuthorityV1 {
            resolved_child_scope: Some(operation),
        }));
        host.coordinator = Some(reference(121));

        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.fork_timeline_identified(
                    operation,
                    parent.id(),
                    Seq::ZERO,
                    "recovered-name-is-ignored",
                )),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    }

    #[test]
    fn identified_fork_maps_a_stale_recovery_error_from_the_adapter() {
        let operation = reference(122);
        let (mut store, _) = fault_store_with_control(FaultModeV1::StaleRecovery);
        let parent = store
            .inner
            .create_timeline("stale-recovery-error-parent")
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut host = ErasureExecutionHostV1::recover_verified_empty(Box::new(store), 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.authority = Some(Arc::new(UnusedCoordinatorAuthorityV1 {
            resolved_child_scope: Some(operation),
        }));
        host.coordinator = Some(reference(123));

        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.fork_timeline_identified(
                    operation,
                    parent.id(),
                    Seq::ZERO,
                    "recovered-name-is-ignored",
                )),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    }

    #[test]
    fn identified_fork_rejects_a_recovered_child_with_a_different_owner() {
        let operation = reference(124);
        let (mut store, _) = fault_store_with_control(FaultModeV1::ForkRecoveryOverride);
        let parent_owner = EntityId::new();
        let parent = store
            .inner
            .create_timeline_with_meta(TimelineMeta::root_owned(
                "owner-mismatch-parent",
                parent_owner,
            ))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let batch = empty_fork_batch(parent.id(), TimelineId::new(), operation)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        store.fork_recovery_override = Some(
            batch
                .recovery_result()
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}")))),
        );
        let mut host = ErasureExecutionHostV1::recover_verified_empty(Box::new(store), 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.authority = Some(Arc::new(UnusedCoordinatorAuthorityV1 {
            resolved_child_scope: Some(operation),
        }));
        host.coordinator = Some(reference(125));

        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.fork_timeline_identified(
                    operation,
                    parent.id(),
                    Seq::ZERO,
                    "recovered-name-is-ignored",
                )),
            Err(ErasureHostErrorV1::Conflict)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    }

    #[test]
    fn recovery_sender_maps_a_stale_adapter_result_without_poisoning() {
        let (store, _) = fault_store_with_control(FaultModeV1::StaleRecovery);
        let mut host = ErasureExecutionHostV1::recover_verified_empty(Box::new(store), 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));

        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.recover_fork_admission(reference(126))),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    }

    #[test]
    fn identified_fork_reports_a_missing_parent_without_poisoning_the_host() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        host.authority = Some(Arc::new(UNUSED_COORDINATOR_AUTHORITY));
        host.coordinator = Some(ErasureReferenceV1::from_digest([120; 32]));
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.fork_timeline_identified(
                    ErasureReferenceV1::from_digest([121; 32]),
                    TimelineId::new(),
                    Seq::ZERO,
                    "missing-parent",
                )),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    }

    #[test]
    fn identified_fork_maps_recovery_and_commit_failures_without_payloads() {
        let mut recovery_failure = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::Recovery)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let parent = recovery_failure
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("identified-recovery-failure-parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        recovery_failure.authority = Some(Arc::new(ForkChildAuthorityV1));
        recovery_failure.coordinator = Some(ErasureReferenceV1::from_digest([130; 32]));
        assert_eq!(
            recovery_failure
                .command_sender()
                .and_then(|mut sender| sender.fork_timeline_identified(
                    ErasureReferenceV1::from_digest([131; 32]),
                    parent.id(),
                    Seq::ZERO,
                    "identified-recovery-failure",
                )),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );

        let mut commit_failure = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::ForkCommit)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let parent = commit_failure
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("identified-commit-failure-parent"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        commit_failure.authority = Some(Arc::new(ForkChildAuthorityV1));
        commit_failure.coordinator = Some(ErasureReferenceV1::from_digest([132; 32]));
        assert_eq!(
            commit_failure
                .command_sender()
                .and_then(|mut sender| sender.fork_timeline_identified(
                    ErasureReferenceV1::from_digest([133; 32]),
                    parent.id(),
                    Seq::ZERO,
                    "identified-commit-failure",
                )),
            Err(ErasureHostErrorV1::Conflict)
        );
    }

    #[test]
    fn read_fence_rejects_a_blocked_timeline() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let timeline = TimelineId::new();
        host.gate.block_timeline(timeline);
        let mut reader = host
            .read_sender()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            reader.with_protected_effect_fence(
                timeline,
                ErasureProtectedOperationV1::Read,
                &mut |_| {},
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
    }

    #[test]
    fn read_effect_panic_rolls_back_the_interval_and_poisons_the_host() {
        let limits = ErasureRecoveryLimitsV1::new(4, 4, 4)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut host = ErasureExecutionHostV1::open_verified_empty(StoreConfig::Memory, limits)
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let timeline = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("read-effect-panic"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let panic_result = {
            let mut reads = host
                .read_sender()
                .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                reads.with_protected_effect_fence(
                    timeline.id(),
                    ErasureProtectedOperationV1::Read,
                    &mut |_| std::panic::resume_unwind(Box::new("injected protected read panic")),
                )
            }))
        };
        assert!(panic_result.is_err());
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
    }

    #[test]
    fn protected_effect_interval_failures_poison_command_and_read_hosts() {
        for fault in [
            FaultModeV1::BeginProtectedEffect,
            FaultModeV1::FinishProtectedEffect,
        ] {
            let mut command_host =
                ErasureExecutionHostV1::recover_verified_empty(Box::new(fault_store(fault)), 4)
                    .unwrap_or_else(|error| {
                        std::panic::resume_unwind(Box::new(format!("{error:?}")))
                    });
            let timeline = TimelineId::new();
            assert_eq!(
                command_host.command_sender().and_then(|mut sender| {
                    sender.with_protected_effect_fence(
                        timeline,
                        ErasureProtectedOperationV1::ProposedAction,
                        &mut |_| {},
                    )
                }),
                Err(ErasureHostErrorV1::AdapterFailure)
            );
            assert_eq!(command_host.status(), ErasureHostStatusV1::Poisoned);

            let mut read_host =
                ErasureExecutionHostV1::recover_verified_empty(Box::new(fault_store(fault)), 4)
                    .unwrap_or_else(|error| {
                        std::panic::resume_unwind(Box::new(format!("{error:?}")))
                    });
            assert_eq!(
                read_host.read_sender().and_then(|mut sender| {
                    sender.with_protected_effect_fence(
                        timeline,
                        ErasureProtectedOperationV1::Read,
                        &mut |_| {},
                    )
                }),
                Err(ErasureHostErrorV1::AdapterFailure)
            );
            assert_eq!(read_host.status(), ErasureHostStatusV1::Poisoned);
        }
    }

    #[test]
    fn a_protected_effect_refused_before_it_began_leaves_the_host_ready() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(fault_store(FaultModeV1::StoreBusy)),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let refused = host.command_sender().and_then(|mut sender| {
            sender.with_protected_effect_fence(
                TimelineId::new(),
                ErasureProtectedOperationV1::Read,
                &mut |_| {},
            )
        });
        assert_eq!(refused, Err(ErasureHostErrorV1::RecoveryUnavailable));
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    }

    #[test]
    fn a_topology_change_refused_before_it_began_leaves_the_host_ready() {
        for fault in [FaultModeV1::StoreBusy, FaultModeV1::CreateBusy] {
            let mut host =
                ErasureExecutionHostV1::recover_verified_empty(Box::new(fault_store(fault)), 4)
                    .unwrap_or_else(|error| {
                        std::panic::resume_unwind(Box::new(format!("{error:?}")))
                    });
            let refused = host
                .command_sender()
                .and_then(|mut sender| sender.create_timeline("alpha"));
            assert_eq!(refused.err(), Some(ErasureHostErrorV1::RecoveryUnavailable));
            assert_eq!(host.status(), ErasureHostStatusV1::Ready);
        }
    }

    #[test]
    fn closing_a_host_reports_whether_its_store_was_retained() {
        for (fault, closed) in [
            (FaultModeV1::Passthrough, Ok(())),
            (
                FaultModeV1::CloseRetained,
                Err(ErasureHostCloseErrorV1::Retained),
            ),
        ] {
            let host =
                ErasureExecutionHostV1::recover_verified_empty(Box::new(fault_store(fault)), 4)
                    .unwrap_or_else(|error| {
                        std::panic::resume_unwind(Box::new(format!("{error:?}")))
                    });
            assert_eq!(host.close(), closed);
        }
    }

    #[test]
    fn published_inventory_verification_poisons_on_a_stale_snapshot() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let old_inventory = host
            .inventory
            .as_ref()
            .unwrap_or_else(|| std::panic::resume_unwind(Box::new("missing inventory")))
            .as_ref()
            .clone();
        let limits = host.recovery_limits;
        host.command_sender()
            .and_then(|mut sender| sender.create_timeline("stale-published-inventory"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert!(host
            .verify_published_inventory(old_inventory, limits)
            .is_err());
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
    }

    #[test]
    fn host_store_fence_fails_closed_before_and_after_the_store_effect() {
        let mut blocked = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let generation = blocked
            .ready_generation()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let timeline = TimelineId::new();
        blocked.gate.block_timeline(timeline);
        assert_eq!(
            blocked.with_store_fence(
                generation,
                timeline,
                ErasureProtectedOperationV1::Read,
                |_| Ok::<(), CoreError>(()),
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );

        let mut poisoned = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let generation = poisoned
            .ready_generation()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let gate = poisoned.gate.clone();
        assert_eq!(
            poisoned.with_store_fence(
                generation,
                TimelineId::new(),
                ErasureProtectedOperationV1::Read,
                |_| {
                    gate.poison();
                    Ok::<(), CoreError>(())
                },
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
    }

    #[test]
    fn host_store_fence_rejects_a_stale_generation_before_fencing() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            host.with_store_fence(
                ErasureReferenceV1::from_digest([129; 32]),
                TimelineId::new(),
                ErasureProtectedOperationV1::Read,
                |_| Ok::<(), CoreError>(()),
            ),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
    }

    #[test]
    fn standard_host_rejects_gateway_only_commands() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let timeline = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("standard"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut sender = host
            .command_sender()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            sender.prepare_owntracks_ingress(owntracks_input()),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        assert_eq!(
            sender.admit_geo_location(geo_request(timeline.id())),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        assert_eq!(
            host.read_sender()
                .and_then(|mut reader| reader.location_writer_head(timeline.id(), EntityId::new())),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
        assert_eq!(
            host.read_sender()
                .and_then(|mut reader| reader.protected_logical_head(timeline.id())),
            Ok(Seq::ZERO)
        );
    }

    #[test]
    fn gateway_host_keeps_specialized_store_capabilities_contained() {
        let mut host = ErasureExecutionHostV1::recover_verified_empty_gateway(
            Box::new(MemoryStore::new().without_erasure_gate()),
            4,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let timeline = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("gateway"))
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut sender = host
            .command_sender()
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        assert_eq!(
            sender.prepare_owntracks_ingress(owntracks_input()),
            Ok(Err(LocationRefusalV1::Unauthenticated))
        );
        assert_eq!(
            sender.admit_geo_location(geo_request(timeline.id())),
            Ok(Err(LocationRefusalV1::NotPermitted))
        );
        assert_eq!(
            host.read_sender()
                .and_then(|mut reader| reader.location_writer_head(timeline.id(), EntityId::new())),
            Ok(Err(LocationRefusalV1::NotPermitted))
        );
        host.freeze_timeline_for_test(timeline.id());
        assert_eq!(
            host.command_sender()
                .and_then(|mut sender| sender.admit_geo_location(geo_request(timeline.id()))),
            Err(ErasureHostErrorV1::AccessFrozen)
        );
        assert_eq!(
            host.read_sender()
                .and_then(|mut reader| reader.protected_logical_head(timeline.id())),
            Ok(Seq::ZERO)
        );
    }

    #[test]
    fn only_a_store_refusal_of_a_location_is_final() {
        assert_eq!(location_answer(Ok(())), Ok(Ok(())));
        assert_eq!(
            location_answer::<()>(Err(CoreError::GeographicAdmissionAuthenticationFailed)),
            Ok(Err(LocationRefusalV1::Unauthenticated))
        );
        assert_eq!(
            location_answer::<()>(Err(CoreError::GeographicAdmissionValidationFailed)),
            Ok(Err(LocationRefusalV1::NotPermitted))
        );
        assert_eq!(
            location_answer::<()>(Err(CoreError::Storage("disk".to_owned()))),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
    }

    fn owntracks_input() -> OwnTracksIngressInputV1 {
        OwnTracksIngressInputV1::new(
            [1; 32],
            [2; 32],
            [3; 32],
            [4; 32],
            CanonicalBytes::from_static(b"payload"),
        )
    }

    fn geo_request(timeline: TimelineId) -> GeoLocationAdmissionRequestV1 {
        GeoLocationAdmissionRequestV1::from_input(GeoLocationAdmissionInputV1::new(
            timeline,
            EntityId::new(),
            CanonicalBytes::from_static(b"payload"),
            0,
            ([0; 32], 0, [0; 32]),
            (0, false, 0),
            ([0; 32], [0; 32]),
        ))
    }

    type LendingResultV1 = Result<(), Box<dyn std::error::Error>>;

    fn lending_memory_store() -> Result<MemoryStore, pos_core::CoreError> {
        let mut store = MemoryStore::new().without_erasure_gate();
        store.create_timeline_with_meta(TimelineMeta {
            id: lending_fork(),
            mode: TimelineMode::Live,
            name: Some("lending".to_owned()),
            owner: None,
            fork_point: None,
        })?;
        Ok(store)
    }

    fn lending_host(gateway: bool) -> Result<ErasureExecutionHostV1, Box<dyn std::error::Error>> {
        let store = lending_memory_store()?;
        if gateway {
            Ok(ErasureExecutionHostV1::recover_verified_empty_gateway(
                Box::new(store),
                4,
            )?)
        } else {
            Ok(ErasureExecutionHostV1::recover_verified_empty(
                Box::new(store),
                4,
            )?)
        }
    }

    const fn lending_basis() -> pos_core::CounterfactualBasisV1 {
        pos_core::CounterfactualBasisV1 {
            fork_logical_head: pos_core::Seq::from_u64(0),
            generation: 0,
            facts: pos_core::CounterfactualFactsV1 {
                plan_digest: pos_core::Hash::from_bytes([1; 32]),
                dependency_graph_digest: pos_core::Hash::from_bytes([2; 32]),
                trust_epoch: 3,
                revocation_epoch: 4,
                erasure_epoch: 5,
            },
        }
    }

    fn lending_batch() -> Result<pos_core::PipelineDraftBatchV1, String> {
        pos_core::PipelineDraftBatchV1::try_new(vec![pos_core::EventDraft::new(
            EntityId::new(),
            pos_core::Kind::new("lending.probe"),
            CanonicalBytes::from_vec(vec![1]),
        )])
        .map_err(|error| format!("{error:?}"))
    }

    fn lending_record() -> Result<pos_core::TickDependencyRecordV1, String> {
        pos_core::TickDependencyRecordV1::try_new(
            1,
            pos_core::RecordedNodeOriginV1::Provisional,
            Vec::new(),
            Vec::new(),
        )
        .map_err(|error| format!("{error:?}"))
    }

    fn lending_fork() -> TimelineId {
        TimelineId::from_ulid(ulid::Ulid::from(7_u128))
    }

    fn unknown_outcome_host() -> Result<ErasureExecutionHostV1, Box<dyn std::error::Error>> {
        let mut store = fault_store(FaultModeV1::CounterfactualOutcomeUnknown);
        store.inner = lending_memory_store()?;
        Ok(ErasureExecutionHostV1::recover_verified_empty(
            Box::new(store),
            4,
        )?)
    }

    fn unknown_outcome_run<T>(
        operation: impl FnOnce(&mut dyn CounterfactualHostPortsV1) -> T,
    ) -> Result<(T, ErasureHostStatusV1), Box<dyn std::error::Error>> {
        let mut host = unknown_outcome_host()?;
        let value = host
            .command_sender()
            .and_then(|mut sender| sender.with_counterfactual_store(lending_fork(), operation))?;
        Ok((value, host.status()))
    }

    #[test]
    fn a_lending_returns_the_closure_value_unchanged() -> LendingResultV1 {
        for gateway in [false, true] {
            let mut host = lending_host(gateway)?;
            let value = host.command_sender().and_then(|mut sender| {
                sender.with_counterfactual_store(lending_fork(), |_| 7_u8)
            })?;
            assert_eq!(value, 7);
            assert_eq!(host.status(), ErasureHostStatusV1::Ready);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn lending_pending() -> crate::counterfactual::coordinator::CounterfactualPendingCommitV1 {
        crate::counterfactual::coordinator::CounterfactualPendingCommitV1 {
            generation: pos_core::ForkGenerationV1 {
                fork: lending_fork(),
                generation: 1,
            },
            invalidation_digest: lending_hash(9),
        }
    }

    #[cfg(target_os = "linux")]
    fn assert_refusal_is_data(gateway: bool) -> LendingResultV1 {
        use crate::counterfactual::coordinator::{
            CounterfactualAdmissionErrorV1 as Refusal, CounterfactualCoordinatorV1,
        };
        let mut host = lending_host(gateway)?;
        {
            let mut sender = host.command_sender()?;
            let refused = sender.with_counterfactual_store(lending_fork(), |ports| {
                CounterfactualCoordinatorV1::new(ports).resolve_pending_commit(lending_pending())
            })?;
            assert_eq!(
                refused.err(),
                Some(Refusal::CommitOutcomeUnknown(lending_pending()))
            );
            let next = sender.with_counterfactual_store(lending_fork(), |_| 7_u8)?;
            assert_eq!(next, 7);
        }
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_coordinator_refusal_is_data_and_does_not_poison() -> LendingResultV1 {
        for gateway in [false, true] {
            assert_refusal_is_data(gateway)?;
        }
        Ok(())
    }

    #[test]
    fn a_lending_that_panics_poisons_the_host_and_resumes_the_panic() -> LendingResultV1 {
        for gateway in [false, true] {
            let mut host = lending_host(gateway)?;
            let fork = lending_fork();
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                host.command_sender().map(|mut sender| {
                    sender.with_counterfactual_store(fork, |_| -> u8 {
                        std::panic::resume_unwind(Box::new("lent panic"))
                    })
                })
            }));
            let payload = outcome
                .err()
                .and_then(|payload| payload.downcast::<&str>().ok());
            assert_eq!(payload.as_deref(), Some(&"lent panic"));
            assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
        }
        Ok(())
    }

    #[test]
    fn a_closed_host_issues_no_sender_to_lend_through() -> LendingResultV1 {
        let store = MemoryStore::new().without_erasure_gate();
        let mut host = ErasureExecutionHostV1::new_closed(Box::new(store))?;
        let refused = host.command_sender().err();
        assert_eq!(refused, Some(ErasureHostErrorV1::RecoveryUnavailable));
        Ok(())
    }

    #[test]
    fn a_closed_gateway_host_issues_no_sender_to_lend_through() -> LendingResultV1 {
        let store = MemoryStore::new().without_erasure_gate();
        let mut host = ErasureExecutionHostV1::new_gateway_closed(Box::new(store))?;
        let refused = host.command_sender().err();
        assert_eq!(refused, Some(ErasureHostErrorV1::RecoveryUnavailable));
        Ok(())
    }

    #[test]
    fn a_poisoned_gateway_host_refuses_the_lending() -> LendingResultV1 {
        let mut host = lending_host(true)?;
        let ran = Cell::new(false);
        {
            let mut sender = host.command_sender()?;
            sender.host.poison();
            let refused = sender.with_counterfactual_store(lending_fork(), |_| ran.set(true));
            assert_eq!(refused, Err(ErasureHostErrorV1::RecoveryUnavailable));
        }
        assert!(!ran.get());
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
        Ok(())
    }

    #[test]
    fn a_stale_sender_is_refused_without_running_the_closure_or_poisoning() -> LendingResultV1 {
        for gateway in [false, true] {
            let mut host = lending_host(gateway)?;
            let ran = Cell::new(false);
            {
                let mut sender = host.command_sender()?;
                sender.generation = ErasureReferenceV1::from_digest([9; 32]);
                let refused = sender.with_counterfactual_store(lending_fork(), |_| {
                    ran.set(true);
                });
                assert_eq!(refused, Err(ErasureHostErrorV1::StaleGeneration));
            }
            assert!(!ran.get());
            assert_eq!(host.status(), ErasureHostStatusV1::Ready);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_stale_sender_learns_nothing_of_admissions() -> LendingResultV1 {
        let mut host = lending_host(false)?;
        bind_local(&mut host, RefusingPreparationV1 { subject: None });
        let mut sender = host.command_sender()?;
        sender.generation = ErasureReferenceV1::from_digest([9; 32]);
        assert_eq!(
            sender.local_erasure_admission(),
            Err(LocalErasureSubmitErrorV1::Host(
                ErasureHostErrorV1::StaleGeneration
            ))
        );
        Ok(())
    }

    #[test]
    fn a_host_poisoned_by_a_failing_command_refuses_the_lending() -> LendingResultV1 {
        let store = fault_store(FaultModeV1::BeginProtectedEffect);
        let mut host = ErasureExecutionHostV1::recover_verified_empty(Box::new(store), 4)?;
        let ran = Cell::new(false);
        {
            let mut sender = host.command_sender()?;
            let failed = sender.with_protected_effect_fence(
                lending_fork(),
                ErasureProtectedOperationV1::ProposedAction,
                &mut |_| {},
            );
            assert_eq!(failed, Err(ErasureHostErrorV1::AdapterFailure));
            let refused = sender.with_counterfactual_store(lending_fork(), |_| ran.set(true));
            assert_eq!(refused, Err(ErasureHostErrorV1::RecoveryUnavailable));
        }
        assert!(!ran.get());
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
        Ok(())
    }

    #[test]
    fn a_frozen_fork_is_refused_without_running_the_closure() -> LendingResultV1 {
        for gateway in [false, true] {
            let mut host = lending_host(gateway)?;
            let fork = TimelineId::new();
            host.freeze_timeline_for_test(fork);
            let ran = Cell::new(false);
            {
                let mut sender = host.command_sender()?;
                let refused = sender.with_counterfactual_store(fork, |_| {
                    ran.set(true);
                });
                assert_eq!(refused, Err(ErasureHostErrorV1::AccessFrozen));
            }
            assert!(!ran.get());
            assert_eq!(host.status(), ErasureHostStatusV1::Ready);
        }
        Ok(())
    }

    #[test]
    fn an_unknown_tick_outcome_reaches_the_caller_exactly() -> LendingResultV1 {
        let (basis, batch) = (lending_basis(), lending_batch()?);
        let fork = lending_fork();
        let (outcome, status) =
            unknown_outcome_run(|ports| ports.append_counterfactual_tick(fork, &basis, &batch))?;
        assert_eq!(
            outcome.err(),
            Some(pos_core::CounterfactualStoreErrorV1::OutcomeUnknown)
        );
        assert_eq!(status, ErasureHostStatusV1::Ready);
        Ok(())
    }

    #[test]
    fn an_unknown_recorded_tick_outcome_reaches_the_caller_exactly() -> LendingResultV1 {
        let (basis, batch) = (lending_basis(), lending_batch()?);
        let record = lending_record()?;
        let fork = lending_fork();
        let (outcome, status) = unknown_outcome_run(|ports| {
            ports.append_counterfactual_tick_with_dependencies(fork, &basis, &batch, &record)
        })?;
        assert_eq!(
            outcome.err(),
            Some(pos_core::CounterfactualStoreErrorV1::OutcomeUnknown)
        );
        assert_eq!(status, ErasureHostStatusV1::Ready);
        Ok(())
    }

    #[test]
    fn a_lending_after_an_unknown_outcome_still_reads_the_store() -> LendingResultV1 {
        let (basis, batch) = (lending_basis(), lending_batch()?);
        let fork = lending_fork();
        let mut host = unknown_outcome_host()?;
        let mut sender = host.command_sender()?;
        let first = sender.with_counterfactual_store(fork, |ports| {
            ports.append_counterfactual_tick(fork, &basis, &batch)
        })?;
        let second =
            sender.with_counterfactual_store(fork, |ports| ports.current_fork_generation(fork))?;
        assert_eq!(
            first.err(),
            Some(pos_core::CounterfactualStoreErrorV1::OutcomeUnknown)
        );
        assert_eq!(
            second.err(),
            Some(pos_core::CounterfactualStoreErrorV1::ForkNotFound)
        );
        Ok(())
    }

    const fn lending_hash(value: u8) -> pos_core::Hash {
        pos_core::Hash::from_bytes([value; 32])
    }

    fn lending_frontier() -> Result<pos_core::RecomputationFrontierBytesV1, String> {
        use pos_core::counterfactual_store::test_fixtures::{frontier_frame, hash_field, id_field};
        let fields = [
            id_field([1; 16]),
            hash_field(lending_hash(5)),
            hash_field(lending_hash(2)),
            hash_field(lending_hash(3)),
            vec![0x01],
        ]
        .concat();
        pos_core::RecomputationFrontierBytesV1::try_from_canonical(frontier_frame(&fields, 0))
            .map_err(|error| format!("{error:?}"))
    }

    fn lending_invalidation(
        frontier: &pos_core::RecomputationFrontierBytesV1,
    ) -> Result<pos_core::SuffixInvalidationBytesV1, String> {
        use pos_core::counterfactual_store::test_fixtures::{
            hash_field, id_field, invalidation_frame, invalidation_middle, uint,
        };
        let fork_id = lending_fork().inner().to_bytes();
        let fields = [
            id_field([4; 16]),
            hash_field(frontier.plan_digest()),
            id_field(fork_id),
            uint(3),
            uint(4),
            hash_field(frontier.digest()),
            invalidation_middle(),
            vec![0x83],
            id_field(fork_id),
            uint(41),
            uint(17),
        ]
        .concat();
        pos_core::SuffixInvalidationBytesV1::try_from_canonical(invalidation_frame(&fields, 0))
            .map_err(|error| format!("{error:?}"))
    }

    fn lending_command() -> Result<pos_core::CounterfactualInvalidationCommandV1, String> {
        let frontier = lending_frontier()?;
        let invalidation = lending_invalidation(&frontier)?;
        pos_core::CounterfactualInvalidationCommandV1::try_new(
            pos_core::CounterfactualInvalidationInputV1 {
                fork: lending_fork(),
                fork_logical_head: pos_core::Seq::from_u64(41),
                trust_epoch: 6,
                revocation_epoch: 7,
                erasure_epoch: 8,
                frontier,
                invalidation,
                invalid_artifacts: vec![lending_hash(10)],
                evictions: vec![lending_hash(12)],
                first_tick: 17,
                first_tick_drafts: lending_batch()?,
                declared_observation_digest: pos_core::Hash::from_bytes([9; 32]),
            },
        )
        .map_err(|error| format!("{error:?}"))
    }

    #[test]
    fn an_unknown_invalidation_outcome_reaches_the_caller_exactly() -> LendingResultV1 {
        let command = lending_command()?;
        let (outcome, status) = unknown_outcome_run(|ports| {
            pos_core::CounterfactualStorePortV1::commit_counterfactual_invalidation(ports, &command)
        })?;
        assert_eq!(
            outcome.err(),
            Some(pos_core::CounterfactualStoreErrorV1::OutcomeUnknown)
        );
        assert_eq!(status, ErasureHostStatusV1::Ready);
        Ok(())
    }

    #[test]
    fn an_unknown_recorded_invalidation_outcome_reaches_the_caller_exactly() -> LendingResultV1 {
        let (command, record) = (lending_command()?, lending_record()?);
        let (outcome, status) = unknown_outcome_run(|ports| {
            pos_core::CounterfactualDependencyRecordingPortV1::
                commit_counterfactual_invalidation_with_dependencies(ports, &command, &record)
        })?;
        assert_eq!(
            outcome.err(),
            Some(pos_core::CounterfactualStoreErrorV1::OutcomeUnknown)
        );
        assert_eq!(status, ErasureHostStatusV1::Ready);
        Ok(())
    }
}
