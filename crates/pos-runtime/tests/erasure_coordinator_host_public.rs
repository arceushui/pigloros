//! Public host/coordinator containment contract for both durable adapters.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

use pos_core::erasure::target_closure_digest;
use pos_core::{
    CanonicalBytes, EntityId, ErasureAcknowledgementOutcomeV1,
    ErasureAcknowledgementProvenanceInputV1, ErasureAcknowledgementProvenanceV1,
    ErasureAdministrativeResolutionActionV1, ErasureAdministrativeResolutionInputV1,
    ErasureAdministrativeResolutionV1, ErasureArtifactTransitionV1,
    ErasureAtomicFreezeAdmissionInputV1, ErasureAtomicFreezeAdmissionV1,
    ErasureAtomicFreezeResultV1, ErasureAttemptQuotaReservationV1, ErasureAuthorizationDecisionV1,
    ErasureCorrectionProvenanceInputV1, ErasureDestructionCommandV1, ErasureErrorV1,
    ErasureForkAdmissionInputV1, ErasureForkScopeRequirementV1, ErasureFreezeAdmissionEvidenceV1,
    ErasureFreezeAuthorizationEvidenceV1, ErasureHostErrorV1, ErasureInventoryCategoryV1,
    ErasureInventoryResultV1, ErasureLifecycleV1, ErasureObligationSetInputV1,
    ErasureObligationSetV1, ErasureObligationV1, ErasureReceiptInputV1,
    ErasureReceiptInventoriesV1, ErasureReceiptV1, ErasureRecoveryLimitsV1, ErasureReferenceV1,
    ErasureReplayClaimV1, ErasureRequestInputV1, ErasureRequestV1, ErasureRetryAdmissionV1,
    ErasureScopeCommitmentInputV1, ErasureScopeCommitmentV1, ErasureScopeExtensionInputV1,
    ErasureScopeExtensionV1, ErasureScopeV1, ErasureStateTransitionV1,
    ErasureVerifiedTopologyObservationV1, EventDraft, EventReadBounds, Kind, SeqRange, TimelineId,
    TimelineMeta, ERASURE_MAX_INVENTORY_REQUESTS,
};
use pos_runtime::{
    ClosedErasureCoordinatorAuthorityV1, ErasureAuthorityReadViewV1, ErasureCoordinatorAuthorityV1,
    ErasureCoordinatorCompositionV1, ErasureExecutionHostV1, ErasureHostStatusV1,
};

/// The host-built authority view of an empty store, for calling an
/// authority directly.
fn view() -> Result<impl ErasureAuthorityReadViewV1, ErasureHostErrorV1> {
    ErasureRecoveryLimitsV1::from_maximum_requests(1)
        .map_err(|_| ErasureHostErrorV1::RecoveryUnavailable)
        .and_then(|limits| ErasureExecutionHostV1::open_verified_empty(StoreConfig::Memory, limits))
        .and_then(|mut host| host.authority_view())
}
use pos_store::StoreConfig;

#[path = "../../pos-core/tests/support/erasure.rs"]
pub mod erasure_support;

#[path = "erasure_coordinator_host_public/fence_readiness.rs"]
mod fence_readiness;
#[cfg(target_os = "linux")]
#[path = "erasure_coordinator_host_public/frozen_read.rs"]
mod frozen_read;

use erasure_support::{
    freeze_evidence_fixture, obligation, persistence_request, persistence_target, reference,
    retry_admission, FreezeEvidenceFixtureInput, RetryAdmissionFixture,
};

fn authority_composition(
    authority: Arc<dyn ErasureCoordinatorAuthorityV1>,
    coordinator: ErasureReferenceV1,
) -> Result<ErasureCoordinatorCompositionV1, ErasureHostErrorV1> {
    ErasureCoordinatorCompositionV1::new(authority, coordinator)
        .map_err(|_| ErasureHostErrorV1::RecoveryUnavailable)
}

fn open_with_authority(
    config: StoreConfig,
    authority: Arc<dyn ErasureCoordinatorAuthorityV1>,
    coordinator: ErasureReferenceV1,
    maximum_requests: usize,
) -> Result<ErasureExecutionHostV1, ErasureHostErrorV1> {
    let composition = authority_composition(authority, coordinator)?;
    let limits = ErasureRecoveryLimitsV1::from_maximum_requests(maximum_requests)
        .map_err(|_| ErasureHostErrorV1::RecoveryUnavailable)?;
    ErasureExecutionHostV1::open_with_authority(config, &composition, limits)
}

fn open_read_only_with_authority(
    path: &str,
    authority: Arc<dyn ErasureCoordinatorAuthorityV1>,
    coordinator: ErasureReferenceV1,
    maximum_requests: usize,
) -> Result<ErasureExecutionHostV1, ErasureHostErrorV1> {
    let composition = authority_composition(authority, coordinator)?;
    let limits = ErasureRecoveryLimitsV1::from_maximum_requests(maximum_requests)
        .map_err(|_| ErasureHostErrorV1::RecoveryUnavailable)?;
    ErasureExecutionHostV1::open_read_only_with_authority(path, &composition, limits)
}

fn open_gateway_with_authority(
    config: StoreConfig,
    authority: Arc<dyn ErasureCoordinatorAuthorityV1>,
    coordinator: ErasureReferenceV1,
    maximum_requests: usize,
) -> Result<ErasureExecutionHostV1, ErasureHostErrorV1> {
    let composition = authority_composition(authority, coordinator)?;
    let limits = ErasureRecoveryLimitsV1::from_maximum_requests(maximum_requests)
        .map_err(|_| ErasureHostErrorV1::RecoveryUnavailable)?;
    ErasureExecutionHostV1::open_gateway_with_authority(config, &composition, limits)
}

#[test]
fn coordinator_composition_rejects_zero_identity_at_every_public_entry() {
    let zero = ErasureReferenceV1::from_digest([0; 32]);
    let authority: Arc<dyn ErasureCoordinatorAuthorityV1> = Arc::new(TestAuthority::default());
    assert!(matches!(
        ErasureCoordinatorCompositionV1::new(Arc::clone(&authority), zero),
        Err(ErasureErrorV1::ProvenanceMissing)
    ));
    for result in [
        open_with_authority(
            StoreConfig::Memory,
            Arc::clone(&authority),
            zero,
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
        open_read_only_with_authority(
            "unused.db",
            Arc::clone(&authority),
            zero,
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
        open_gateway_with_authority(
            StoreConfig::Memory,
            Arc::clone(&authority),
            zero,
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    ] {
        assert!(matches!(
            result,
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        ));
    }
}

/// What one authority call saw through its read view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ViewRecord {
    method: &'static str,
    request_count: usize,
    store_identity: Option<pos_core::Hash>,
    generation: ErasureReferenceV1,
}

struct TestAuthority {
    views: Mutex<Vec<ViewRecord>>,
    timelines: Mutex<Vec<(TimelineId, ErasureReferenceV1)>>,
    unaffected_timelines: Mutex<Vec<TimelineId>>,
    candidate_metadata: Mutex<Vec<TimelineMeta>>,
    frozen: AtomicBool,
    deny_authentication: AtomicBool,
    deny_topology: AtomicBool,
    deny_scope_extension: AtomicBool,
    allow_rejection: AtomicBool,
    allow_corrected: AtomicBool,
    allow_administrative_resolution: AtomicBool,
    allow_attempt: AtomicBool,
    allow_dispatch: AtomicBool,
    allow_ack: AtomicBool,
    allow_receipt: AtomicBool,
    fail_fork_child_scope: AtomicBool,
    fail_fork_scope_extension: AtomicBool,
    use_closed_scope_resolution: AtomicBool,
    omit_fork_lineage_rule: AtomicBool,
    fork_child_scope: std::sync::atomic::AtomicU8,
    fork_extension_provenance: std::sync::atomic::AtomicU8,
}

impl Default for TestAuthority {
    fn default() -> Self {
        Self {
            views: Mutex::new(Vec::new()),
            timelines: Mutex::new(Vec::new()),
            unaffected_timelines: Mutex::new(Vec::new()),
            candidate_metadata: Mutex::new(Vec::new()),
            frozen: AtomicBool::new(false),
            deny_authentication: AtomicBool::new(false),
            deny_topology: AtomicBool::new(false),
            deny_scope_extension: AtomicBool::new(false),
            allow_rejection: AtomicBool::new(false),
            allow_corrected: AtomicBool::new(false),
            allow_administrative_resolution: AtomicBool::new(false),
            allow_attempt: AtomicBool::new(false),
            allow_dispatch: AtomicBool::new(false),
            allow_ack: AtomicBool::new(false),
            allow_receipt: AtomicBool::new(false),
            fail_fork_child_scope: AtomicBool::new(false),
            fail_fork_scope_extension: AtomicBool::new(false),
            use_closed_scope_resolution: AtomicBool::new(false),
            omit_fork_lineage_rule: AtomicBool::new(false),
            fork_child_scope: std::sync::atomic::AtomicU8::new(19),
            fork_extension_provenance: std::sync::atomic::AtomicU8::new(20),
        }
    }
}

impl TestAuthority {
    /// The view log; a poisoned lock aborts the test instead of hiding calls.
    fn view_log(&self) -> std::sync::MutexGuard<'_, Vec<ViewRecord>> {
        self.views.lock().unwrap_or_else(|_| {
            std::panic::resume_unwind(Box::new("TestAuthority view log is poisoned"))
        })
    }

    fn record_view(&self, method: &'static str, view: &dyn ErasureAuthorityReadViewV1) {
        self.view_log().push(ViewRecord {
            method,
            request_count: view.request_count(),
            store_identity: view.store_identity(),
            generation: view.snapshot_generation(),
        });
    }

    fn view_records(&self) -> Vec<ViewRecord> {
        self.view_log().clone()
    }

    fn set_timeline(&self, timeline: TimelineId) -> Result<(), ErasureErrorV1> {
        {
            let mut timelines = self
                .timelines
                .lock()
                .map_err(|_| ErasureErrorV1::ProvenanceMissing)?;
            if let Some((_, scope)) = timelines
                .iter_mut()
                .find(|(candidate, _)| *candidate == timeline)
            {
                *scope = reference(9);
            } else {
                timelines.push((timeline, reference(9)));
            }
        }
        Ok(())
    }

    fn set_timeline_unaffected(&self, timeline: TimelineId) -> Result<(), ErasureErrorV1> {
        self.set_timeline(timeline)?;
        {
            let mut unaffected = self
                .unaffected_timelines
                .lock()
                .map_err(|_| ErasureErrorV1::ProvenanceMissing)?;
            if !unaffected.contains(&timeline) {
                unaffected.push(timeline);
            }
        }
        Ok(())
    }

    fn set_timeline_affected(&self, timeline: TimelineId) -> Result<(), ErasureErrorV1> {
        self.set_timeline(timeline)?;
        self.unaffected_timelines
            .lock()
            .map_err(|_| ErasureErrorV1::ProvenanceMissing)?
            .retain(|candidate| *candidate != timeline);
        Ok(())
    }

    fn allow_post_freeze(&self) {
        self.allow_attempt.store(true, Ordering::Release);
        self.allow_dispatch.store(true, Ordering::Release);
        self.allow_ack.store(true, Ordering::Release);
        self.allow_receipt.store(true, Ordering::Release);
    }

    fn set_fork_child_scope(&self, scope: u8) {
        self.fork_child_scope.store(scope, Ordering::Release);
    }

    fn set_fork_extension_provenance(&self, provenance: u8) {
        self.fork_extension_provenance
            .store(provenance, Ordering::Release);
    }

    fn topology(
        &self,
        _request: ErasureReferenceV1,
        manifest: ErasureReferenceV1,
        candidate: Option<&TimelineMeta>,
    ) -> Result<ErasureVerifiedTopologyObservationV1, ErasureErrorV1> {
        if self.deny_topology.load(Ordering::Acquire) {
            return Err(ErasureErrorV1::TrustSnapshotInvalid);
        }
        let mut timelines = self
            .timelines
            .lock()
            .map_err(|_| ErasureErrorV1::ProvenanceMissing)?
            .clone();
        if let Some(candidate) = candidate {
            if !timelines
                .iter()
                .any(|(timeline, _)| *timeline == candidate.id)
            {
                timelines.push((candidate.id, reference(9)));
            }
        }
        if self.frozen.load(Ordering::Acquire) {
            let mut unaffected = self
                .unaffected_timelines
                .lock()
                .map_err(|_| ErasureErrorV1::ProvenanceMissing)?
                .clone();
            if let Some(candidate) = candidate {
                if let Some((parent, _)) = candidate.fork_point {
                    if unaffected.contains(&parent) && !unaffected.contains(&candidate.id) {
                        unaffected.push(candidate.id);
                        unaffected.sort_unstable();
                    }
                }
            }
            let bindings = timelines
                .into_iter()
                .filter(|(timeline, _)| !unaffected.contains(timeline))
                .collect();
            Ok(ErasureVerifiedTopologyObservationV1::new(
                manifest, bindings, unaffected,
            ))
        } else {
            Ok(ErasureVerifiedTopologyObservationV1::new(
                manifest,
                Vec::new(),
                timelines
                    .into_iter()
                    .map(|(timeline, _)| timeline)
                    .collect(),
            ))
        }
    }
}

impl ErasureCoordinatorAuthorityV1 for TestAuthority {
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
        (!self.deny_scope_extension.load(Ordering::Acquire))
            .then_some(())
            .ok_or(ErasureErrorV1::Unauthorized)
    }

    fn validate_administrative_resolution_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _resolution: &ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_attempt_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: &pos_core::ErasureRequestV1,
        _admission: &pos_core::ErasureRetryAdmissionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_acknowledgement_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _acknowledgement: &pos_core::ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_receipt_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _attempt: &pos_core::ErasureRetryAdmissionV1,
        _receipt: &pos_core::ErasureReceiptV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn verified_topology_observation(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        request: ErasureReferenceV1,
        manifest_digest: ErasureReferenceV1,
    ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
        self.topology(request, manifest_digest, None).map(Some)
    }

    fn verified_topology_observation_for_candidate(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        request: ErasureReferenceV1,
        manifest_digest: ErasureReferenceV1,
        candidate: &TimelineMeta,
    ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
        self.candidate_metadata
            .lock()
            .map_err(|_| ErasureErrorV1::ProvenanceMissing)?
            .push(candidate.clone());
        self.topology(request, manifest_digest, Some(candidate))
            .map(Some)
    }

    fn authenticate(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        _request: &ErasureRequestV1,
    ) -> Result<(), ErasureErrorV1> {
        self.record_view("authenticate", view);
        (!self.deny_authentication.load(Ordering::Acquire))
            .then_some(())
            .ok_or(ErasureErrorV1::Unauthorized)
    }

    fn admit_authorization(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        _request: ErasureReferenceV1,
        _provenance: ErasureReferenceV1,
        decision: ErasureAuthorizationDecisionV1,
    ) -> Result<(), ErasureErrorV1> {
        self.record_view("admit_authorization", view);
        (decision == ErasureAuthorizationDecisionV1::Authorized
            || (decision == ErasureAuthorizationDecisionV1::Rejected
                && self.allow_rejection.load(Ordering::Acquire)))
        .then_some(())
        .ok_or(ErasureErrorV1::Unauthorized)
    }

    fn admit_corrected_submission(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: &ErasureRequestV1,
        _correction: &pos_core::ErasureCorrectionProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        self.allow_corrected
            .load(Ordering::Acquire)
            .then_some(())
            .ok_or(ErasureErrorV1::Unauthorized)
    }

    fn admit_atomic_freeze(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        request: ErasureReferenceV1,
        requested: &ErasureStateTransitionV1,
    ) -> Result<ErasureAtomicFreezeResultV1, ErasureErrorV1> {
        self.record_view("admit_atomic_freeze", view);
        let target = persistence_target();
        let targets = vec![target];
        let obligations = vec![obligation(request, target)?];
        let obligation_set = ErasureObligationSetV1::new(ErasureObligationSetInputV1 {
            request,
            obligations: obligations
                .iter()
                .map(ErasureObligationV1::reference)
                .collect(),
            policy: reference(6),
            trust: reference(8),
        })?;
        let scope_members = vec![reference(9)];
        let unaffected_timelines = self
            .unaffected_timelines
            .lock()
            .map_err(|_| ErasureErrorV1::ProvenanceMissing)?
            .clone();
        let mut scope_timeline_ids = self
            .timelines
            .lock()
            .map_err(|_| ErasureErrorV1::ProvenanceMissing)?
            .iter()
            .filter_map(|(timeline, scope)| {
                (scope_members.contains(scope) && !unaffected_timelines.contains(timeline))
                    .then_some(*timeline)
            })
            .collect::<Vec<_>>();
        scope_timeline_ids.sort_unstable();
        let scope = ErasureScopeCommitmentInputV1 {
            request,
            scope_members,
            scope_timeline_ids,
            target_closure: target_closure_digest(&targets),
            lineage_rule: (!self.omit_fork_lineage_rule.load(Ordering::Acquire))
                .then_some(reference(100)),
        };
        let scope_reference = ErasureScopeCommitmentV1::new(scope.clone())?.reference();
        let evidence = requested.provenance.digest();
        let freeze_position = requested
            .freeze_position
            .ok_or(ErasureErrorV1::ScopeInvalid)?;
        let (freeze_admission_evidence, freeze_authorization_evidence) =
            freeze_evidence_fixture(FreezeEvidenceFixtureInput {
                request,
                scope_commitment: scope_reference,
                obligation_set: &obligation_set,
                targets: &targets,
                obligations: &obligations,
                freeze_position,
                evidence: &evidence,
            })?;
        let admission = ErasureAtomicFreezeAdmissionV1::new(ErasureAtomicFreezeAdmissionInputV1 {
            targets,
            scope,
            obligations,
            obligation_set,
            freeze_position,
            freeze_admission_evidence,
            freeze_authorization_evidence,
        })?;
        self.frozen.store(true, Ordering::Release);
        Ok(ErasureAtomicFreezeResultV1::Admitted(Box::new(admission)))
    }

    fn admit_scope_extension(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _extension: &ErasureScopeExtensionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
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
        view: &dyn ErasureAuthorityReadViewV1,
        _parent: TimelineId,
        child: &pos_core::TimelineMeta,
    ) -> Result<ErasureReferenceV1, ErasureErrorV1> {
        self.record_view("resolve_fork_child_scope", view);
        if self.fail_fork_child_scope.load(Ordering::Acquire) {
            return Err(ErasureErrorV1::ProvenanceMissing);
        }
        let mut timelines = self
            .timelines
            .lock()
            .map_err(|_| ErasureErrorV1::ProvenanceMissing)?;
        let scope = reference(self.fork_child_scope.load(Ordering::Acquire));
        if !timelines.iter().any(|(timeline, _)| *timeline == child.id) {
            timelines.push((child.id, scope));
        }
        drop(timelines);
        Ok(scope)
    }

    fn resolve_fork_scope_extension(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        requirement: ErasureForkScopeRequirementV1,
        input: &ErasureForkAdmissionInputV1,
    ) -> Result<ErasureScopeExtensionV1, ErasureErrorV1> {
        self.record_view("resolve_fork_scope_extension", view);
        if self.use_closed_scope_resolution.load(Ordering::Acquire) {
            return ClosedErasureCoordinatorAuthorityV1.resolve_fork_scope_extension(
                view,
                requirement,
                input,
            );
        }
        if self.fail_fork_scope_extension.load(Ordering::Acquire) {
            return Err(ErasureErrorV1::ProvenanceMissing);
        }
        ErasureScopeExtensionV1::new(ErasureScopeExtensionInputV1 {
            request: requirement.request(),
            scope_commitment: requirement.scope_commitment(),
            fork: input.child_scope,
            child_timeline: input.child.id,
            lineage_rule: requirement.lineage_rule(),
            predecessor_extension: requirement.predecessor_extension(),
            admission_provenance: reference(self.fork_extension_provenance.load(Ordering::Acquire)),
        })
    }

    fn admit_administrative_resolution(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _resolution: &ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1> {
        self.allow_administrative_resolution
            .load(Ordering::Acquire)
            .then_some(())
            .ok_or(ErasureErrorV1::Unauthorized)
    }

    fn dispatch_destruction(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: ErasureReferenceV1,
        _commands: &[ErasureDestructionCommandV1],
    ) -> Result<(), ErasureErrorV1> {
        self.allow_dispatch
            .load(Ordering::Acquire)
            .then_some(())
            .ok_or(ErasureErrorV1::Unauthorized)
    }

    fn admit_attempt(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        admission: &ErasureRetryAdmissionV1,
    ) -> Result<ErasureAttemptQuotaReservationV1, ErasureErrorV1> {
        self.allow_attempt
            .load(Ordering::Acquire)
            .then_some(ErasureAttemptQuotaReservationV1::new(
                admission.reference(),
                reference(50),
            ))
            .ok_or(ErasureErrorV1::Unauthorized)
    }

    fn admit_acknowledgement(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        self.allow_ack
            .load(Ordering::Acquire)
            .then_some(())
            .ok_or(ErasureErrorV1::Unauthorized)
    }

    fn admit_receipt(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _input: &ErasureReceiptInputV1,
    ) -> Result<(), ErasureErrorV1> {
        self.allow_receipt
            .load(Ordering::Acquire)
            .then_some(())
            .ok_or(ErasureErrorV1::Unauthorized)
    }
}

const fn freeze_transition() -> ErasureStateTransitionV1 {
    ErasureStateTransitionV1 {
        lifecycle: ErasureLifecycleV1::AccessFrozen,
        freeze_position: Some(10),
        pending_owners: Vec::new(),
        failed_owners: Vec::new(),
        acknowledged_targets: Vec::new(),
        replay_claim: ErasureReplayClaimV1::Exact,
        provenance: reference(11),
    }
}

fn frozen_scope_reference(
    request: ErasureReferenceV1,
) -> Result<ErasureReferenceV1, ErasureErrorV1> {
    let target = persistence_target();
    ErasureScopeCommitmentV1::new(ErasureScopeCommitmentInputV1 {
        request,
        scope_members: vec![reference(9)],
        scope_timeline_ids: Vec::new(),
        target_closure: target_closure_digest(&[target]),
        lineage_rule: Some(reference(100)),
    })
    .map(|scope| scope.reference())
}

const fn completed_inventory(
    target: pos_core::ErasureRequiredTargetV1,
) -> ErasureInventoryResultV1 {
    ErasureInventoryResultV1 {
        category: ErasureInventoryCategoryV1::Artifact,
        target,
        transition: ErasureArtifactTransitionV1 {
            from: ErasureReplayClaimV1::Exact,
            to: ErasureReplayClaimV1::StructuralOnly,
            reason: reference(20),
            owner: target.replica_id,
            acknowledgements: reference(21),
            provenance: reference(22),
        },
        retained_disclosure: reference(23),
    }
}

fn receipt_input(
    target: pos_core::ErasureRequiredTargetV1,
    lifecycle: ErasureLifecycleV1,
    replay_claim: ErasureReplayClaimV1,
) -> ErasureReceiptInputV1 {
    ErasureReceiptInputV1 {
        request: reference(0),
        terminal_state: reference(0),
        coordinator: reference(0),
        lifecycle,
        freeze_position: 10,
        acknowledgements: Vec::new(),
        frozen_targets: Vec::new(),
        pending_owners: Vec::new(),
        failed_owners: Vec::new(),
        inventories: ErasureReceiptInventoriesV1 {
            artifacts: vec![completed_inventory(target)],
            keys: Vec::new(),
            replicas: Vec::new(),
            backups: Vec::new(),
        },
        replay_claim,
        policy: reference(0),
        trust: reference(0),
        provenance: reference(0),
        issue_position: 21,
        signature: reference(25),
        receipt_digest: reference(0),
    }
}

fn submit_authorize_freeze(
    host: &mut ErasureExecutionHostV1,
    request: ErasureRequestV1,
) -> Result<ErasureReferenceV1, Box<dyn std::error::Error>> {
    let request_reference = request.reference();
    let request_provenance = request.provenance();
    let mut commands = test_stage("open lifecycle sender", host.command_sender())?;
    test_stage(
        "submit lifecycle request",
        commands.submit_erasure_request(request, request_provenance),
    )?;
    test_stage(
        "authorize lifecycle request",
        commands.authorize_erasure_request(request_reference, reference(32)),
    )?;
    test_stage(
        "freeze lifecycle request",
        commands.freeze_access(request_reference, &freeze_transition()),
    )?;
    Ok(request_reference)
}

fn create_lifecycle_fork_parent(
    host: &mut ErasureExecutionHostV1,
    authority: &TestAuthority,
) -> Result<TimelineId, Box<dyn std::error::Error>> {
    let mut commands = test_stage("open topology sender", host.command_sender())?;
    let parent = test_stage(
        "create lifecycle fork parent",
        commands.create_timeline("lifecycle-fork-parent"),
    )?;
    test_stage(
        "publish lifecycle fork topology",
        authority.set_timeline(parent.id()),
    )?;
    Ok(parent.id())
}

fn add_lifecycle_fork_scope(
    host: &mut ErasureExecutionHostV1,
    parent: TimelineId,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut commands = test_stage("open fork scope sender", host.command_sender())?;
    test_stage(
        "fork lifecycle scope",
        commands.fork_timeline_identified(
            reference(45),
            parent,
            pos_core::Seq::ZERO,
            "lifecycle-fork-child",
        ),
    )?;
    Ok(())
}

fn assert_terminal_readback(
    reads: &mut pos_runtime::ErasureReadSenderV1<'_>,
    receipt: &ErasureReceiptV1,
    request: ErasureReferenceV1,
) -> Result<(), Box<dyn std::error::Error>> {
    let history = test_stage(
        "read lifecycle history",
        reads.erasure_state_history(request),
    )?
    .ok_or("terminal lifecycle state missing")?;
    if history.len() < 3 {
        return Err("lifecycle history omitted a destruction predecessor".into());
    }
    let terminal = &history[0];
    let awaiting = &history[1];
    let dispatched = &history[2];
    assert_eq!(receipt.request(), request);
    assert_eq!(receipt.terminal_state(), terminal.state_digest());
    assert_eq!(receipt.coordinator(), terminal.coordinator());
    assert_eq!(receipt.lifecycle(), terminal.lifecycle());
    assert_eq!(
        awaiting.lifecycle(),
        ErasureLifecycleV1::AwaitingAcknowledgements
    );
    assert_eq!(
        dispatched.lifecycle(),
        ErasureLifecycleV1::DestructionDispatched
    );
    assert_eq!(terminal.previous_state(), Some(awaiting.state_digest()));
    assert_eq!(awaiting.previous_state(), Some(dispatched.state_digest()));
    test_stage(
        "validate terminal lifecycle predecessor",
        terminal.validate_predecessor(awaiting),
    )?;
    test_stage(
        "validate dispatched lifecycle predecessor",
        awaiting.validate_predecessor(dispatched),
    )?;
    Ok(())
}

fn test_stage<T, E: std::fmt::Debug>(
    stage: &str,
    result: Result<T, E>,
) -> Result<T, Box<dyn std::error::Error>> {
    result.map_err(|error| std::io::Error::other(format!("{stage}: {error:?}")).into())
}

fn assert_recovered_fork_is_frozen(
    host: &mut ErasureExecutionHostV1,
    parent: TimelineId,
    child: TimelineId,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut reads = test_stage("open recovered persistent read sender", host.read_sender())?;
    assert_eq!(
        reads.timeline(parent),
        Err(ErasureHostErrorV1::AccessFrozen)
    );
    assert_eq!(reads.timeline(child), Err(ErasureHostErrorV1::AccessFrozen));
    Ok(())
}

fn assert_frozen_fork_retries(
    commands: &mut pos_runtime::ErasureCommandSenderV1<'_>,
    authority: &TestAuthority,
    parent: TimelineId,
    child: TimelineId,
) -> Result<(), Box<dyn std::error::Error>> {
    let operation = reference(40);
    assert_eq!(
        test_stage(
            "exactly retry frozen timeline fork",
            commands.fork_timeline_identified(
                operation,
                parent,
                pos_core::Seq::ZERO,
                "frozen-child",
            ),
        )?
        .id(),
        child
    );
    authority.set_fork_child_scope(21);
    assert_eq!(
        commands.fork_timeline_identified(operation, parent, pos_core::Seq::ZERO, "frozen-child",),
        Err(ErasureHostErrorV1::Conflict)
    );
    authority.set_fork_child_scope(19);
    authority
        .fail_fork_child_scope
        .store(true, Ordering::Release);
    assert_eq!(
        commands.fork_timeline_identified(operation, parent, pos_core::Seq::ZERO, "frozen-child",),
        Err(ErasureHostErrorV1::RecoveryUnavailable)
    );
    authority
        .fail_fork_child_scope
        .store(false, Ordering::Release);
    assert_eq!(
        commands.fork_timeline_identified(
            operation,
            TimelineId::new(),
            pos_core::Seq::ZERO,
            "frozen-child",
        ),
        Err(ErasureHostErrorV1::Conflict)
    );
    assert_eq!(
        commands.fork_timeline_identified(
            operation,
            parent,
            pos_core::Seq::from_u64(1),
            "frozen-child",
        ),
        Err(ErasureHostErrorV1::Conflict)
    );
    assert_eq!(
        commands.fork_timeline_identified(
            operation,
            parent,
            pos_core::Seq::ZERO,
            "changed-on-retry",
        ),
        Err(ErasureHostErrorV1::Conflict)
    );
    authority.set_fork_extension_provenance(21);
    assert_eq!(
        commands.fork_timeline_identified(operation, parent, pos_core::Seq::ZERO, "frozen-child",),
        Err(ErasureHostErrorV1::Conflict)
    );
    authority.set_fork_extension_provenance(20);
    Ok(())
}

fn assert_atomic_freeze_parity(config: StoreConfig) -> Result<(), Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open coordinator host",
        open_with_authority(
            config,
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let mut commands = test_stage("open command sender", host.command_sender())?;
    let timeline = test_stage(
        "create parent timeline",
        commands.create_timeline("host-coordinator-freeze"),
    )?;
    let unaffected = test_stage(
        "create unaffected timeline",
        commands.create_timeline("host-coordinator-unaffected"),
    )?;
    test_stage(
        "publish authority topology",
        authority.set_timeline(timeline.id()),
    )?;
    test_stage(
        "publish unaffected authority topology",
        authority.set_timeline_unaffected(unaffected.id()),
    )?;
    let request = test_stage("construct erasure request", persistence_request())?;
    let request_reference = request.reference();
    let request_provenance = request.provenance();
    assert_eq!(
        test_stage(
            "submit erasure request",
            commands.submit_erasure_request(request, request_provenance),
        )?
        .lifecycle(),
        ErasureLifecycleV1::Submitted
    );
    assert_eq!(
        test_stage(
            "authorize erasure request",
            commands.authorize_erasure_request(request_reference, reference(32)),
        )?
        .lifecycle(),
        ErasureLifecycleV1::Authorized
    );
    assert_eq!(
        test_stage(
            "freeze erasure access",
            commands.freeze_access(request_reference, &freeze_transition()),
        )?
        .lifecycle(),
        ErasureLifecycleV1::AccessFrozen
    );
    assert_eq!(
        commands.timeline(timeline.id()),
        Err(ErasureHostErrorV1::AccessFrozen)
    );
    assert_eq!(
        commands.initialize_timeline_with_key_registry(
            "host-coordinator-freeze",
            &pos_core::KeyRegistryStateV1::new(),
        ),
        Err(ErasureHostErrorV1::Conflict)
    );
    assert_eq!(
        commands.fork_timeline(timeline.id(), pos_core::Seq::ZERO, "affected-ordinary-fork",),
        Err(ErasureHostErrorV1::Conflict)
    );
    let child = test_stage(
        "fork frozen timeline",
        commands.fork_timeline_identified(
            reference(40),
            timeline.id(),
            pos_core::Seq::ZERO,
            "frozen-child",
        ),
    )?;
    assert_eq!(
        commands.timeline(child.id()),
        Err(ErasureHostErrorV1::AccessFrozen)
    );
    assert_frozen_fork_retries(&mut commands, &authority, timeline.id(), child.id())?;
    let mut reader = test_stage("open read sender", host.read_sender())?;
    assert_eq!(reader.key_registry(), Ok(None));
    let visible = test_stage("list after durable freeze", reader.timelines())?;
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].id(), unaffected.id());
    assert_eq!(
        test_stage(
            "count visible roots after durable freeze",
            reader.root_timeline_count_bounded(2),
        )?,
        1
    );
    Ok(())
}

fn assert_active_unaffected_topology_parity(
    config: StoreConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open active topology host",
        open_with_authority(
            config,
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let mut commands = test_stage("open active topology sender", host.command_sender())?;
    let parent = test_stage(
        "create active topology parent",
        commands.create_timeline("active-topology-parent"),
    )?;
    test_stage(
        "publish active topology parent",
        authority.set_timeline(parent.id()),
    )?;
    let request = test_stage("construct active topology request", persistence_request())?;
    let request_reference = request.reference();
    let request_provenance = request.provenance();
    test_stage(
        "submit active topology request",
        commands.submit_erasure_request(request, request_provenance),
    )?;
    test_stage(
        "authorize active topology request",
        commands.authorize_erasure_request(request_reference, reference(32)),
    )?;

    let root = test_stage(
        "create unaffected active root",
        commands.create_timeline("active-unaffected-root"),
    )?;
    test_stage(
        "publish unaffected active root",
        authority.set_timeline(root.id()),
    )?;
    let child = test_stage(
        "fork unaffected active parent",
        commands.fork_timeline(parent.id(), pos_core::Seq::ZERO, "active-unaffected-fork"),
    )?;
    assert_eq!(
        test_stage("read unaffected active root", commands.timeline(root.id()))?
            .map(|timeline| timeline.id()),
        Some(root.id())
    );
    assert_eq!(
        test_stage("read unaffected active fork", commands.timeline(child.id()))?
            .map(|timeline| timeline.id()),
        Some(child.id())
    );
    let candidates = test_stage(
        "read topology candidates passed to authority",
        authority
            .candidate_metadata
            .lock()
            .map(|candidates| candidates.clone()),
    )?;
    assert_eq!(candidates, vec![root.meta, child.meta]);
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    Ok(())
}

#[test]
fn memory_host_admits_active_unaffected_roots_and_forks() -> Result<(), Box<dyn std::error::Error>>
{
    assert_active_unaffected_topology_parity(StoreConfig::Memory)
}

#[test]
fn sqlite_host_admits_active_unaffected_roots_and_forks() -> Result<(), Box<dyn std::error::Error>>
{
    assert_active_unaffected_topology_parity(StoreConfig::SqliteInMemory)
}

#[derive(Clone, Copy)]
enum FrozenMembershipRefresh {
    Topology,
    Coordinator,
}

fn assert_topology_refresh_cannot_clear_frozen_membership(
    config: StoreConfig,
    refresh: FrozenMembershipRefresh,
) -> Result<(), Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open frozen-membership topology host",
        open_with_authority(
            config,
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let mut commands = test_stage(
        "open frozen-membership command sender",
        host.command_sender(),
    )?;
    let parent = test_stage(
        "create frozen-membership parent",
        commands.create_timeline("frozen-membership-parent"),
    )?;
    test_stage(
        "publish frozen-membership parent",
        authority.set_timeline(parent.id()),
    )?;
    let request = test_stage("construct frozen-membership request", persistence_request())?;
    let request_reference = request.reference();
    let provenance = request.provenance();
    test_stage(
        "submit frozen-membership request",
        commands.submit_erasure_request(request, provenance),
    )?;
    test_stage(
        "authorize frozen-membership request",
        commands.authorize_erasure_request(request_reference, reference(32)),
    )?;
    test_stage(
        "freeze parent membership",
        commands.freeze_access(request_reference, &freeze_transition()),
    )?;
    assert_eq!(
        commands.timeline(parent.id()),
        Err(ErasureHostErrorV1::AccessFrozen)
    );

    test_stage(
        "attempt to reclassify frozen parent",
        authority.set_timeline_unaffected(parent.id()),
    )?;
    let refresh_result = match refresh {
        FrozenMembershipRefresh::Topology => commands
            .create_timeline("frozen-membership-refresh")
            .map(|_| ()),
        FrozenMembershipRefresh::Coordinator => {
            let next_request =
                test_stage("construct refresh-trigger request", persistence_request())?;
            let provenance = next_request.provenance();
            commands
                .submit_erasure_request(next_request, provenance)
                .map(|_| ())
        }
    };
    assert_eq!(refresh_result, Err(ErasureHostErrorV1::RecoveryUnavailable));
    assert_eq!(
        commands.timeline(parent.id()),
        Err(ErasureHostErrorV1::RecoveryUnavailable)
    );
    assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
    Ok(())
}

#[test]
fn memory_host_preserves_frozen_membership_during_topology_refresh(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_topology_refresh_cannot_clear_frozen_membership(
        StoreConfig::Memory,
        FrozenMembershipRefresh::Topology,
    )?;
    assert_topology_refresh_cannot_clear_frozen_membership(
        StoreConfig::Memory,
        FrozenMembershipRefresh::Coordinator,
    )
}

#[test]
fn sqlite_host_preserves_frozen_membership_during_topology_refresh(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_topology_refresh_cannot_clear_frozen_membership(
        StoreConfig::SqliteInMemory,
        FrozenMembershipRefresh::Topology,
    )?;
    assert_topology_refresh_cannot_clear_frozen_membership(
        StoreConfig::SqliteInMemory,
        FrozenMembershipRefresh::Coordinator,
    )
}

fn assert_identified_fork_requires_admitted_lineage(
    config: StoreConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    authority
        .omit_fork_lineage_rule
        .store(true, Ordering::Release);
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open no-lineage Fork host",
        open_with_authority(
            config,
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let mut commands = test_stage("open no-lineage Fork sender", host.command_sender())?;
    let parent = test_stage(
        "create no-lineage Fork parent",
        commands.create_timeline("no-lineage-parent"),
    )?;
    test_stage(
        "append data to no-lineage Fork parent",
        commands.append(
            parent.id(),
            &[pos_core::EventDraft::new(
                pos_core::EntityId::new(),
                pos_core::Kind::new("test.no-lineage.parent"),
                pos_core::CanonicalBytes::from_vec(vec![1]),
            )],
        ),
    )?;
    test_stage(
        "publish no-lineage Fork parent",
        authority.set_timeline(parent.id()),
    )?;
    let request = test_stage("construct no-lineage Fork request", persistence_request())?;
    let request_reference = request.reference();
    let provenance = request.provenance();
    test_stage(
        "submit no-lineage Fork request",
        commands.submit_erasure_request(request, provenance),
    )?;
    test_stage(
        "authorize no-lineage Fork request",
        commands.authorize_erasure_request(request_reference, reference(32)),
    )?;
    test_stage(
        "freeze no-lineage Fork parent",
        commands.freeze_access(request_reference, &freeze_transition()),
    )?;
    assert_eq!(
        commands.timeline(parent.id()),
        Err(ErasureHostErrorV1::AccessFrozen)
    );
    assert_eq!(
        commands.fork_timeline_identified(
            reference(40),
            parent.id(),
            pos_core::Seq::from_u64(1),
            "no-lineage-child",
        ),
        Err(ErasureHostErrorV1::Conflict)
    );
    assert_eq!(
        commands.timeline(parent.id()),
        Err(ErasureHostErrorV1::AccessFrozen)
    );
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    Ok(())
}

#[test]
fn memory_identified_fork_requires_admitted_lineage() -> Result<(), Box<dyn std::error::Error>> {
    assert_identified_fork_requires_admitted_lineage(StoreConfig::Memory)
}

#[test]
fn sqlite_identified_fork_requires_admitted_lineage() -> Result<(), Box<dyn std::error::Error>> {
    assert_identified_fork_requires_admitted_lineage(StoreConfig::SqliteInMemory)
}

struct SqlitePeerRequestFixture {
    path: std::path::PathBuf,
    path_text: String,
    authority: Arc<TestAuthority>,
    first_host: ErasureExecutionHostV1,
    second_host: ErasureExecutionHostV1,
}

fn sqlite_peer_request_fixture() -> Result<SqlitePeerRequestFixture, Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!(
        "pigloros-erasure-topology-request-count-{}.sqlite",
        TimelineId::new()
    ));
    let path_text = path.to_string_lossy().into_owned();
    let authority = Arc::new(TestAuthority::default());
    let first_authority: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut first_host = test_stage(
        "open first SQLite host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            first_authority,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    {
        let mut commands = test_stage("open first host sender", first_host.command_sender())?;
        let request = test_stage("construct first host request", persistence_request())?;
        let request_reference = request.reference();
        let provenance = request.provenance();
        test_stage(
            "submit first host request",
            commands.submit_erasure_request(request, provenance),
        )?;
        test_stage(
            "authorize first host request",
            commands.authorize_erasure_request(request_reference, reference(32)),
        )?;
    }

    let mut second_host = test_stage(
        "open second SQLite host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority.clone(),
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    {
        let mut commands = test_stage("open second host sender", second_host.command_sender())?;
        let request = test_stage(
            "construct second host request",
            erasure_support::request(erasure_support::RequestFixtureInput {
                request: reference(11),
                subject: reference(12),
                scope: ErasureScopeV1::PrivateSubjectData,
                selectors: vec![reference(13)],
                requester: reference(14),
                authorization: reference(15),
                policy: reference(16),
                request_position: 10,
                horizon_position: 21,
                provenance: reference(17),
            }),
        )?;
        let request_reference = request.reference();
        let provenance = request.provenance();
        test_stage(
            "submit second host request",
            commands.submit_erasure_request(request, provenance),
        )?;
        test_stage(
            "authorize second host request",
            commands.authorize_erasure_request(request_reference, reference(33)),
        )?;
    }
    Ok(SqlitePeerRequestFixture {
        path,
        path_text,
        authority,
        first_host,
        second_host,
    })
}

#[test]
fn sqlite_reopen_after_peer_request_reconciles_topology() -> Result<(), Box<dyn std::error::Error>>
{
    let SqlitePeerRequestFixture {
        path,
        path_text,
        authority,
        mut first_host,
        mut second_host,
    } = sqlite_peer_request_fixture()?;
    {
        let mut commands = test_stage("open stale first host sender", first_host.command_sender())?;
        assert_eq!(
            commands.create_timeline("request-count-refresh-root"),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
    }
    assert_eq!(first_host.status(), ErasureHostStatusV1::Poisoned);
    {
        let mut reads = test_stage(
            "read current host after stale root",
            second_host.read_sender(),
        )?;
        assert!(test_stage("confirm stale root was not persisted", reads.timelines())?.is_empty());
    }
    drop(first_host);
    let mut refreshed_host = test_stage(
        "reopen first SQLite host after peer request",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority.clone(),
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let root = {
        let mut commands = test_stage(
            "open refreshed host sender",
            refreshed_host.command_sender(),
        )?;
        test_stage(
            "create root after peer request",
            commands.create_timeline("request-count-refresh-root"),
        )?
        .id()
    };
    test_stage(
        "publish new root in authority",
        authority.set_timeline(root),
    )?;
    {
        let mut reads = test_stage(
            "read through refreshed first host",
            refreshed_host.read_sender(),
        )?;
        assert_eq!(
            test_stage("read new root through first host", reads.timeline(root))?
                .map(|timeline| timeline.id()),
            Some(root)
        );
    }

    drop(second_host);
    drop(refreshed_host);
    let mut recovered_host = test_stage(
        "reopen after root publication",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    {
        let mut reads = test_stage("read recovered topology", recovered_host.read_sender())?;
        assert_eq!(
            test_stage("read root after recovery", reads.timeline(root))?
                .map(|timeline| timeline.id()),
            Some(root)
        );
    }
    drop(recovered_host);
    remove_sqlite_store_files(path, &path_text)?;
    Ok(())
}

fn remove_sqlite_store_files(
    path: impl Into<std::path::PathBuf>,
    path_text: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let path = path.into();
    for candidate in [
        path,
        std::path::PathBuf::from(format!("{path_text}-wal")),
        std::path::PathBuf::from(format!("{path_text}-shm")),
    ] {
        if candidate.exists() {
            std::fs::remove_file(candidate)?;
        }
    }
    Ok(())
}

#[test]
fn memory_host_freezes_access_at_the_coordinator_cas_boundary(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_atomic_freeze_parity(StoreConfig::Memory)
}

#[test]
fn memory_host_completes_post_freeze_lifecycle_through_public_sender(
) -> Result<(), Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open lifecycle host",
        open_with_authority(
            StoreConfig::Memory,
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let parent = create_lifecycle_fork_parent(&mut host, &authority)?;
    let request = test_stage("construct lifecycle request", persistence_request())?;
    let request_reference = submit_authorize_freeze(&mut host, request)?;
    authority.allow_post_freeze();
    add_lifecycle_fork_scope(&mut host, parent)?;

    let target = persistence_target();
    let obligation = test_stage(
        "construct lifecycle obligation",
        obligation(request_reference, target),
    )?;
    let admission = test_stage(
        "construct lifecycle admission",
        retry_admission(RetryAdmissionFixture {
            request: request_reference,
            attempt_ordinal: 0,
            source_receipt: None,
            obligations: std::slice::from_ref(&obligation),
            policy: reference(6),
            trust: reference(8),
            admitted_position: 11,
            deadline_position: 20,
            authorization_provenance: reference(32),
        }),
    )?;
    let receipt = {
        let mut commands = test_stage("open lifecycle sender", host.command_sender())?;
        let dispatched = test_stage(
            "dispatch lifecycle destruction",
            commands.dispatch_erasure_destruction(request_reference, &admission),
        )?;
        assert_eq!(
            dispatched.lifecycle(),
            ErasureLifecycleV1::AwaitingAcknowledgements
        );
        test_stage(
            "acknowledge lifecycle destruction",
            commands.acknowledge_erasure(
                request_reference,
                pos_core::ErasureAcknowledgementV1 {
                    obligation: obligation.reference(),
                    target,
                    owner: target.replica_id,
                    evidence: reference(24),
                    outcome: ErasureAcknowledgementOutcomeV1::Acknowledged,
                },
            ),
        )?;
        test_stage(
            "finalize lifecycle request",
            commands.finalize_erasure_request(
                request_reference,
                &receipt_input(
                    target,
                    ErasureLifecycleV1::Complete,
                    ErasureReplayClaimV1::Exact,
                ),
            ),
        )?
    };
    assert_eq!(receipt.lifecycle(), ErasureLifecycleV1::Complete);
    assert_ne!(receipt.terminal_state(), reference(0));
    assert_ne!(receipt.coordinator(), reference(0));
    assert_ne!(receipt.provenance(), reference(0));
    let mut reads = test_stage("open lifecycle reader", host.read_sender())?;
    assert_terminal_readback(&mut reads, &receipt, request_reference)?;
    authority
        .deny_scope_extension
        .store(true, Ordering::Release);
    assert_eq!(
        reads.erasure_state(request_reference),
        Err(ErasureHostErrorV1::AuthorizationDenied)
    );
    Ok(())
}

#[test]
fn delivery_denial_keeps_the_durable_attempt_retryable_without_poisoning_host(
) -> Result<(), Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open retryable-denial host",
        open_with_authority(
            StoreConfig::Memory,
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let request = test_stage("construct retryable-denial request", persistence_request())?;
    let request_reference = request.reference();
    let request_provenance = request.provenance();
    let target = persistence_target();
    let obligation = test_stage(
        "construct retryable-denial obligation",
        obligation(request_reference, target),
    )?;
    let admission = test_stage(
        "construct retryable-denial admission",
        retry_admission(RetryAdmissionFixture {
            request: request_reference,
            attempt_ordinal: 0,
            source_receipt: None,
            obligations: std::slice::from_ref(&obligation),
            policy: reference(6),
            trust: reference(8),
            admitted_position: 11,
            deadline_position: 20,
            authorization_provenance: reference(32),
        }),
    )?;
    {
        let mut commands = test_stage("open retryable-denial sender", host.command_sender())?;
        let timeline = test_stage(
            "create retryable-denial timeline",
            commands.create_timeline("retryable-denial-timeline"),
        )?;
        test_stage(
            "publish retryable-denial topology",
            authority.set_timeline(timeline.id()),
        )?;
        test_stage(
            "submit retryable-denial request",
            commands.submit_erasure_request(request, request_provenance),
        )?;
        test_stage(
            "authorize retryable-denial request",
            commands.authorize_erasure_request(request_reference, reference(32)),
        )?;
        test_stage(
            "freeze retryable-denial request",
            commands.freeze_access(request_reference, &freeze_transition()),
        )?;

        authority.allow_attempt.store(true, Ordering::Release);
        assert_eq!(
            commands.dispatch_erasure_destruction(request_reference, &admission),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        );
    }
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);

    authority.allow_dispatch.store(true, Ordering::Release);
    let mut retry = test_stage("reopen retryable-denial sender", host.command_sender())?;
    assert_eq!(
        test_stage(
            "retry durable destruction dispatch",
            retry.dispatch_erasure_destruction(request_reference, &admission),
        )?
        .lifecycle(),
        ErasureLifecycleV1::AwaitingAcknowledgements
    );
    Ok(())
}

#[test]
fn public_sender_reaches_rejected_lifecycle_before_containment(
) -> Result<(), Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open rejected-lifecycle host",
        open_with_authority(
            StoreConfig::Memory,
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let request = test_stage(
        "construct rejected-lifecycle request",
        persistence_request(),
    )?;
    let request_reference = request.reference();
    let request_provenance = request.provenance();
    authority.allow_rejection.store(true, Ordering::Release);
    let mut commands = test_stage("open rejected-lifecycle sender", host.command_sender())?;
    test_stage(
        "submit rejected-lifecycle request",
        commands.submit_erasure_request(request, request_provenance),
    )?;
    assert_eq!(
        test_stage(
            "reject rejected-lifecycle request",
            commands.reject_erasure_request(request_reference, reference(32)),
        )?
        .lifecycle(),
        ErasureLifecycleV1::Rejected
    );
    Ok(())
}

#[test]
fn public_sender_reaches_corrected_submission_after_rejection(
) -> Result<(), Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open corrected-submission host",
        open_with_authority(
            StoreConfig::Memory,
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let original = test_stage(
        "construct corrected-submission predecessor",
        persistence_request(),
    )?;
    let original_reference = original.reference();
    let original_provenance = original.provenance();
    authority.allow_rejection.store(true, Ordering::Release);
    let mut commands = test_stage("open corrected-submission sender", host.command_sender())?;
    test_stage(
        "submit corrected-submission predecessor",
        commands.submit_erasure_request(original, original_provenance),
    )?;
    let rejected = test_stage(
        "reject corrected-submission predecessor",
        commands.reject_erasure_request(original_reference, reference(32)),
    )?;
    let correction = test_stage(
        "construct corrected-submission provenance",
        pos_core::ErasureCorrectionProvenanceV1::new(ErasureCorrectionProvenanceInputV1 {
            rejected_request: original_reference,
            rejected_terminal_state: rejected.state_digest(),
            correction_reason: reference(72),
            authorization_provenance: reference(73),
        }),
    )?;
    let corrected = test_stage(
        "construct corrected request",
        ErasureRequestV1::new(ErasureRequestInputV1 {
            request: reference(74),
            subject: reference(2),
            scope: ErasureScopeV1::PrivateSubjectData,
            selectors: vec![reference(3)],
            requester: reference(4),
            authorization: reference(5),
            policy: reference(6),
            request_position: 9,
            horizon_position: 20,
            provenance: correction.reference(),
        }),
    )?;
    authority.allow_corrected.store(true, Ordering::Release);
    assert_eq!(
        test_stage(
            "submit corrected request",
            commands.submit_corrected_erasure_request(corrected, correction),
        )?
        .lifecycle(),
        ErasureLifecycleV1::Submitted
    );
    Ok(())
}

#[test]
fn public_read_sender_reports_missing_request_and_missing_authority(
) -> Result<(), Box<dyn std::error::Error>> {
    let authority: Arc<dyn ErasureCoordinatorAuthorityV1> = Arc::new(TestAuthority::default());
    let mut host = test_stage(
        "open read-contract host",
        open_with_authority(
            StoreConfig::Memory,
            authority,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let mut reads = test_stage("open read-contract sender", host.read_sender())?;
    assert_eq!(
        test_stage(
            "read missing request history",
            reads.erasure_state_history(reference(250)),
        )?,
        None
    );

    let mut empty_host = test_stage(
        "open authority-free read host",
        ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        ),
    )?;
    let mut empty_reads = test_stage("open authority-free reader", empty_host.read_sender())?;
    assert_eq!(
        empty_reads.erasure_state_history(reference(250)),
        Err(ErasureHostErrorV1::AuthorizationDenied)
    );
    Ok(())
}

#[test]
fn public_sender_reaches_administrative_resolution() -> Result<(), Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open resolution host",
        open_with_authority(
            StoreConfig::Memory,
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let request = test_stage("construct resolution request", persistence_request())?;
    let request_reference = request.reference();
    let request_provenance = request.provenance();
    {
        let mut commands = test_stage("open resolution sender", host.command_sender())?;
        test_stage(
            "submit resolution request",
            commands.submit_erasure_request(request, request_provenance),
        )?;
        test_stage(
            "authorize resolution request",
            commands.authorize_erasure_request(request_reference, reference(32)),
        )?;
        test_stage(
            "freeze resolution request",
            commands.freeze_access(request_reference, &freeze_transition()),
        )?;
    }
    let scope_commitment = test_stage(
        "derive frozen scope commitment",
        frozen_scope_reference(request_reference),
    )?;
    let before = {
        let mut reads = test_stage("open pre-resolution reader", host.read_sender())?;
        test_stage(
            "read pre-resolution state",
            reads.erasure_state(request_reference),
        )?
        .ok_or("pre-resolution state missing")?
        .manifest_digest()
    };
    authority
        .allow_administrative_resolution
        .store(true, Ordering::Release);
    let resolution = test_stage(
        "construct administrative resolution",
        ErasureAdministrativeResolutionV1::new(pos_core::ErasureAdministrativeResolutionInputV1 {
            request: request_reference,
            affected_digests: vec![reference(110)],
            action: ErasureAdministrativeResolutionActionV1::RecoverExactEvidence,
            scope_commitment,
            policy: reference(6),
            trust: reference(8),
            principal: reference(111),
            authorization_provenance: reference(112),
            reason: reference(113),
            issue_position: 12,
            predecessor_resolution: None,
        }),
    )?;
    {
        let mut commands = test_stage("open resolution sender", host.command_sender())?;
        assert_eq!(
            test_stage(
                "resolve administratively",
                commands.resolve_erasure_administratively(request_reference, &resolution),
            )?
            .lifecycle(),
            ErasureLifecycleV1::AccessFrozen
        );
    }
    let after = {
        let mut reads = test_stage("open post-resolution reader", host.read_sender())?;
        test_stage(
            "read post-resolution state",
            reads.erasure_state(request_reference),
        )?
        .ok_or("post-resolution state missing")?
        .manifest_digest()
    };
    assert_ne!(before, after);
    Ok(())
}

#[test]
fn public_sender_reaches_partial_failure_after_deadline_without_acknowledgement(
) -> Result<(), Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open partial-failure host",
        open_with_authority(
            StoreConfig::SqliteInMemory,
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let request = test_stage("construct partial-failure request", persistence_request())?;
    let request_reference = submit_authorize_freeze(&mut host, request)?;
    let target = persistence_target();
    let obligation = test_stage(
        "construct partial-failure obligation",
        obligation(request_reference, target),
    )?;
    let admission = test_stage(
        "construct partial-failure admission",
        retry_admission(RetryAdmissionFixture {
            request: request_reference,
            attempt_ordinal: 0,
            source_receipt: None,
            obligations: std::slice::from_ref(&obligation),
            policy: reference(6),
            trust: reference(8),
            admitted_position: 11,
            deadline_position: 20,
            authorization_provenance: reference(32),
        }),
    )?;
    authority.allow_post_freeze();
    let receipt = {
        let mut commands = test_stage("open partial-failure sender", host.command_sender())?;
        let dispatched = test_stage(
            "dispatch partial-failure destruction",
            commands.dispatch_erasure_destruction(request_reference, &admission),
        )?;
        assert_eq!(
            dispatched.lifecycle(),
            ErasureLifecycleV1::AwaitingAcknowledgements
        );
        test_stage(
            "finalize partial-failure request",
            commands.finalize_erasure_request(
                request_reference,
                &receipt_input(
                    target,
                    ErasureLifecycleV1::PartialFailure,
                    ErasureReplayClaimV1::StructuralOnly,
                ),
            ),
        )?
    };
    assert_eq!(receipt.lifecycle(), ErasureLifecycleV1::PartialFailure);
    assert_ne!(receipt.terminal_state(), reference(0));
    assert_ne!(receipt.coordinator(), reference(0));
    assert_ne!(receipt.provenance(), reference(0));
    let mut reads = test_stage("open partial-failure reader", host.read_sender())?;
    assert_terminal_readback(&mut reads, &receipt, request_reference)?;
    Ok(())
}

fn assert_host_fails_closed_when_fork_scope_authority_rejects_an_active_request(
    config: StoreConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open fork failure host",
        open_with_authority(
            config,
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let mut commands = test_stage("open fork failure sender", host.command_sender())?;
    let parent = test_stage(
        "create fork failure parent",
        commands.create_timeline("fork-scope-authority-failure"),
    )?;
    test_stage(
        "publish fork failure topology",
        authority.set_timeline(parent.id()),
    )?;
    let request = test_stage("construct fork failure request", persistence_request())?;
    let request_reference = request.reference();
    let request_provenance = request.provenance();
    test_stage(
        "submit fork failure request",
        commands.submit_erasure_request(request, request_provenance),
    )?;
    test_stage(
        "authorize fork failure request",
        commands.authorize_erasure_request(request_reference, reference(32)),
    )?;
    test_stage(
        "freeze fork failure request",
        commands.freeze_access(request_reference, &freeze_transition()),
    )?;
    authority
        .use_closed_scope_resolution
        .store(true, Ordering::Release);

    assert_eq!(
        commands.fork_timeline_identified(
            reference(40),
            parent.id(),
            pos_core::Seq::ZERO,
            "rejected-fork-scope",
        ),
        Err(ErasureHostErrorV1::RecoveryUnavailable)
    );
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    let mut reads = test_stage("open fork failure reader", host.read_sender())?;
    let timelines = test_stage("read fork failure timelines", reads.timelines())?;
    assert!(timelines.is_empty());
    assert_eq!(
        reads.timeline(parent.id()),
        Err(ErasureHostErrorV1::AccessFrozen)
    );
    Ok(())
}

#[test]
fn memory_host_fails_closed_when_fork_scope_authority_rejects_an_active_request(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_host_fails_closed_when_fork_scope_authority_rejects_an_active_request(
        StoreConfig::Memory,
    )
}

#[test]
fn sqlite_host_fails_closed_when_fork_scope_authority_rejects_an_active_request(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_host_fails_closed_when_fork_scope_authority_rejects_an_active_request(
        StoreConfig::SqliteInMemory,
    )
}

#[test]
fn sqlite_host_freezes_access_at_the_coordinator_cas_boundary(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_atomic_freeze_parity(StoreConfig::SqliteInMemory)
}

#[test]
fn sqlite_public_active_root_failure_rolls_back_before_poisoning(
) -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!(
        "pigloros-erasure-root-rollback-{}.sqlite",
        TimelineId::new()
    ));
    let path = path.to_string_lossy().into_owned();
    let authority = Arc::new(TestAuthority::default());
    {
        let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
        let mut host = test_stage(
            "open active-root rollback host",
            open_with_authority(
                StoreConfig::Sqlite { path: path.clone() },
                authority_plugin,
                reference(30),
                ERASURE_MAX_INVENTORY_REQUESTS,
            ),
        )?;
        let mut commands = test_stage("open active-root rollback sender", host.command_sender())?;
        let parent = test_stage(
            "create active-root rollback parent",
            commands.create_timeline("active-root-parent"),
        )?;
        test_stage(
            "publish active-root rollback topology",
            authority.set_timeline(parent.id()),
        )?;
        let request = test_stage(
            "construct active-root rollback request",
            persistence_request(),
        )?;
        let request_reference = request.reference();
        let request_provenance = request.provenance();
        test_stage(
            "submit active-root rollback request",
            commands.submit_erasure_request(request, request_provenance),
        )?;
        test_stage(
            "authorize active-root rollback request",
            commands.authorize_erasure_request(request_reference, reference(32)),
        )?;
        authority.deny_topology.store(true, Ordering::Release);
        assert_eq!(
            commands.create_timeline("rolled-back-root"),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
    }

    authority.deny_topology.store(false, Ordering::Release);
    let mut reopened = test_stage(
        "reopen active-root rollback host",
        open_read_only_with_authority(
            &path,
            authority,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let mut reads = test_stage("open active-root rollback reader", reopened.read_sender())?;
    let timelines = test_stage("read active-root rollback timelines", reads.timelines())?;
    assert_eq!(timelines.len(), 1);
    assert_eq!(
        timelines[0].meta.name.as_deref(),
        Some("active-root-parent")
    );
    remove_sqlite_store_files(std::path::PathBuf::from(&path), &path)?;
    Ok(())
}

fn create_persisted_frozen_fork(
    path_text: &str,
    authority: &Arc<TestAuthority>,
) -> Result<(TimelineId, TimelineId), Box<dyn std::error::Error>> {
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open persistent coordinator host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.to_owned(),
            },
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let mut commands = test_stage("open persistent command sender", host.command_sender())?;
    let parent = test_stage(
        "create persistent parent",
        commands.create_timeline("restart-parent"),
    )?;
    test_stage(
        "publish persistent authority topology",
        authority.set_timeline(parent.id()),
    )?;
    let request = test_stage("construct persistent request", persistence_request())?;
    let request_reference = request.reference();
    let request_provenance = request.provenance();
    test_stage(
        "submit persistent request",
        commands.submit_erasure_request(request, request_provenance),
    )?;
    test_stage(
        "authorize persistent request",
        commands.authorize_erasure_request(request_reference, reference(32)),
    )?;
    test_stage(
        "freeze persistent request",
        commands.freeze_access(request_reference, &freeze_transition()),
    )?;
    let child = test_stage(
        "fork persistent frozen timeline",
        commands.fork_timeline_identified(
            reference(41),
            parent.id(),
            pos_core::Seq::ZERO,
            "restart-child",
        ),
    )?;
    Ok((parent.id(), child.id()))
}

#[test]
fn sqlite_host_recovers_nonempty_frozen_inventory_and_fork_scope(
) -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!(
        "pigloros-erasure-host-{}.sqlite",
        TimelineId::new()
    ));
    let path_text = path.to_string_lossy().into_owned();
    let authority = Arc::new(TestAuthority::default());
    let (parent, child) = create_persisted_frozen_fork(&path_text, &authority)?;
    let mut original_authority_recovery = test_stage(
        "reopen persistent coordinator host with the original authority",
        open_read_only_with_authority(
            &path_text,
            authority.clone(),
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    assert_eq!(
        original_authority_recovery.status(),
        ErasureHostStatusV1::Ready
    );
    assert_recovered_fork_is_frozen(&mut original_authority_recovery, parent, child)?;
    {
        let mut commands = test_stage(
            "open persistent retry sender",
            original_authority_recovery.command_sender(),
        )?;
        let recovered_child = test_stage(
            "retry persistent fork after restart",
            commands.fork_timeline_identified(
                reference(41),
                parent,
                pos_core::Seq::ZERO,
                "restart-child",
            ),
        )?;
        assert_eq!(recovered_child.id(), child);
        authority.set_fork_child_scope(21);
        assert_eq!(
            commands.fork_timeline_identified(
                reference(41),
                parent,
                pos_core::Seq::ZERO,
                "restart-child",
            ),
            Err(ErasureHostErrorV1::Conflict)
        );
    }
    drop(original_authority_recovery);
    authority.deny_topology.store(true, Ordering::Release);
    let denied_recovery = open_read_only_with_authority(
        &path_text,
        authority,
        reference(30),
        ERASURE_MAX_INVENTORY_REQUESTS,
    );
    assert!(
        denied_recovery.is_err(),
        "topology denial must keep recovery closed"
    );
    remove_sqlite_store_files(path, &path_text)?;
    Ok(())
}

#[test]
fn gateway_host_uses_the_same_coordinator_authority_boundary(
) -> Result<(), Box<dyn std::error::Error>> {
    let authority: Arc<dyn ErasureCoordinatorAuthorityV1> = Arc::new(TestAuthority::default());
    let mut host = test_stage(
        "open gateway coordinator host",
        open_gateway_with_authority(
            StoreConfig::Memory,
            authority,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let mut commands = test_stage("open gateway command sender", host.command_sender())?;
    test_stage(
        "create gateway timeline",
        commands.create_timeline("gateway-coordinator-authority"),
    )?;
    Ok(())
}

#[test]
fn closed_composition_proves_empty_but_rejects_non_empty_authority(
) -> Result<(), Box<dyn std::error::Error>> {
    let composition = ErasureCoordinatorCompositionV1::closed();
    let host = test_stage(
        "open explicitly closed composition",
        ErasureExecutionHostV1::open_with_authority(
            StoreConfig::Memory,
            &composition,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        ),
    )?;
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);

    let path = std::env::temp_dir().join(format!(
        "pigloros-closed-composition-{}.sqlite",
        TimelineId::new()
    ));
    let path_text = path.to_string_lossy().into_owned();
    let authority = Arc::new(TestAuthority::default());
    {
        let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
        let mut persistent_host = test_stage(
            "open non-empty host for closed-composition recovery",
            open_with_authority(
                StoreConfig::Sqlite {
                    path: path_text.clone(),
                },
                authority_plugin,
                reference(30),
                ERASURE_MAX_INVENTORY_REQUESTS,
            ),
        )?;
        let mut commands = test_stage(
            "open non-empty host command sender",
            persistent_host.command_sender(),
        )?;
        let timeline = test_stage(
            "create non-empty host timeline",
            commands.create_timeline("closed-composition-recovery"),
        )?;
        test_stage(
            "publish non-empty host topology",
            authority.set_timeline(timeline.id()),
        )?;
        let request = test_stage("construct non-empty host request", persistence_request())?;
        let request_reference = request.reference();
        let request_provenance = request.provenance();
        test_stage(
            "submit non-empty host request",
            commands.submit_erasure_request(request, request_provenance),
        )?;
        test_stage(
            "authorize non-empty host request",
            commands.authorize_erasure_request(request_reference, reference(32)),
        )?;
        test_stage(
            "freeze non-empty host request",
            commands.freeze_access(request_reference, &freeze_transition()),
        )?;
    }
    let closed_recovery = ErasureExecutionHostV1::open_read_only_with_authority(
        &path_text,
        &composition,
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    );
    assert_eq!(
        closed_recovery.err(),
        Some(ErasureHostErrorV1::RecoveryUnavailable)
    );
    remove_sqlite_store_files(path, &path_text)?;

    let authority = ClosedErasureCoordinatorAuthorityV1;
    assert_eq!(
        authority.verified_topology_observation(&view()?, reference(1), reference(2)),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[test]
fn closed_authority_rejects_request_operations() -> Result<(), Box<dyn std::error::Error>> {
    let authority = ClosedErasureCoordinatorAuthorityV1;
    let request = test_stage("construct closed-authority request", persistence_request())?;
    let request_reference = request.reference();
    assert_eq!(
        authority.authenticate(&view()?, &request),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(
        authority.admit_authorization(
            &view()?,
            request_reference,
            reference(230),
            ErasureAuthorizationDecisionV1::Authorized,
        ),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    let correction = test_stage(
        "construct closed-authority correction",
        pos_core::ErasureCorrectionProvenanceV1::new(ErasureCorrectionProvenanceInputV1 {
            rejected_request: request_reference,
            rejected_terminal_state: reference(231),
            correction_reason: reference(232),
            authorization_provenance: reference(233),
        }),
    )?;
    assert_eq!(
        authority.admit_corrected_submission(&view()?, &request, &correction),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[test]
fn closed_authority_rejects_freeze_and_scope_operations() -> Result<(), Box<dyn std::error::Error>>
{
    let authority = ClosedErasureCoordinatorAuthorityV1;
    let request = test_stage(
        "construct closed-authority freeze request",
        persistence_request(),
    )?;
    let request_reference = request.reference();
    let target = persistence_target();
    let obligation = test_stage(
        "construct closed-authority obligation",
        obligation(request_reference, target),
    )?;
    let obligations = vec![obligation];
    let targets = vec![target];
    let obligation_set = test_stage(
        "construct closed-authority obligation set",
        ErasureObligationSetV1::new(ErasureObligationSetInputV1 {
            request: request_reference,
            obligations: obligations
                .iter()
                .map(ErasureObligationV1::reference)
                .collect(),
            policy: reference(201),
            trust: reference(202),
        }),
    )?;
    let (freeze_admission, freeze_authorization) = test_stage(
        "construct closed-authority freeze evidence",
        freeze_evidence_fixture(FreezeEvidenceFixtureInput {
            request: request_reference,
            scope_commitment: reference(203),
            obligation_set: &obligation_set,
            targets: &targets,
            obligations: &obligations,
            freeze_position: 1,
            evidence: b"closed-authority",
        }),
    )?;
    assert_eq!(
        authority.validate_freeze_authorization_with_view(
            &view()?,
            &freeze_admission,
            &freeze_authorization
        ),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    let extension = test_stage(
        "construct closed-authority scope extension",
        ErasureScopeExtensionV1::new(ErasureScopeExtensionInputV1 {
            request: request_reference,
            scope_commitment: reference(204),
            fork: reference(205),
            child_timeline: pos_core::TimelineId::new(),
            lineage_rule: reference(206),
            predecessor_extension: None,
            admission_provenance: reference(207),
        }),
    )?;
    let transition = ErasureStateTransitionV1 {
        lifecycle: ErasureLifecycleV1::AccessFrozen,
        freeze_position: Some(1),
        pending_owners: Vec::new(),
        failed_owners: Vec::new(),
        acknowledged_targets: Vec::new(),
        replay_claim: ErasureReplayClaimV1::Exact,
        provenance: reference(226),
    };
    let fork_input = ErasureForkAdmissionInputV1 {
        operation: reference(227),
        expected_inventory_generation: reference(228),
        child_scope: reference(229),
        child: pos_core::TimelineMeta::root("closed-authority-child"),
    };
    assert_eq!(
        authority.admit_atomic_freeze(&view()?, request_reference, &transition),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(
        authority.admit_scope_extension(&view()?, &extension),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(
        authority.admit_fork_scope_extension(&view()?, &extension, &fork_input),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(
        authority.resolve_fork_child_scope(&view()?, fork_input.child.id, &fork_input.child),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(
        authority.validate_scope_extension_with_view(&view()?, &extension),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[test]
fn closed_authority_rejects_retry_and_acknowledgement_operations(
) -> Result<(), Box<dyn std::error::Error>> {
    let authority = ClosedErasureCoordinatorAuthorityV1;
    let request = test_stage(
        "construct closed-authority retry request",
        persistence_request(),
    )?;
    let request_reference = request.reference();
    let target = persistence_target();
    let obligation = test_stage(
        "construct closed-authority retry obligation",
        obligation(request_reference, target),
    )?;
    let obligations = vec![obligation];
    let retry = test_stage(
        "construct closed-authority retry admission",
        retry_admission(RetryAdmissionFixture {
            request: request_reference,
            attempt_ordinal: 0,
            source_receipt: None,
            obligations: &obligations,
            policy: reference(215),
            trust: reference(216),
            admitted_position: 1,
            deadline_position: 2,
            authorization_provenance: reference(217),
        }),
    )?;
    let acknowledgement = test_stage(
        "construct closed-authority acknowledgement",
        ErasureAcknowledgementProvenanceV1::new(ErasureAcknowledgementProvenanceInputV1 {
            request: request_reference,
            command: reference(218),
            attempt: retry.reference(),
            obligation: obligation.reference(),
            owner: reference(219),
            scope: reference(220),
            outcome: ErasureAcknowledgementOutcomeV1::Acknowledged,
            evidence: reference(221),
            policy: reference(215),
            trust: reference(216),
        }),
    )?;
    assert_eq!(
        authority.admit_attempt(&view()?, &retry),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(
        authority.admit_acknowledgement(&view()?, &acknowledgement),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(
        authority.validate_attempt_with_view(&view()?, &request, &retry),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(
        authority.validate_acknowledgement_with_view(&view()?, &acknowledgement),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[test]
fn closed_authority_rejects_receipt_and_administrative_operations(
) -> Result<(), Box<dyn std::error::Error>> {
    let authority = ClosedErasureCoordinatorAuthorityV1;
    let request = test_stage(
        "construct closed-authority receipt request",
        persistence_request(),
    )?;
    let request_reference = request.reference();
    let resolution = test_stage(
        "construct closed-authority resolution",
        ErasureAdministrativeResolutionV1::new(ErasureAdministrativeResolutionInputV1 {
            request: request_reference,
            affected_digests: vec![reference(208)],
            action: ErasureAdministrativeResolutionActionV1::RecoverExactEvidence,
            scope_commitment: reference(209),
            policy: reference(210),
            trust: reference(211),
            principal: reference(212),
            authorization_provenance: reference(213),
            reason: reference(214),
            issue_position: 1,
            predecessor_resolution: None,
        }),
    )?;
    let receipt = ErasureReceiptInputV1 {
        request: request_reference,
        terminal_state: reference(222),
        coordinator: reference(223),
        lifecycle: ErasureLifecycleV1::Complete,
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
        replay_claim: ErasureReplayClaimV1::Exact,
        policy: reference(215),
        trust: reference(216),
        provenance: reference(224),
        issue_position: 2,
        signature: reference(225),
        receipt_digest: reference(0),
    };
    assert_eq!(
        authority.admit_receipt(&view()?, &receipt),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    let obligation = test_stage(
        "construct closed-authority receipt obligation",
        obligation(request_reference, persistence_target()),
    )?;
    let attempt = test_stage(
        "construct closed-authority receipt attempt",
        retry_admission(RetryAdmissionFixture {
            request: request_reference,
            attempt_ordinal: 0,
            source_receipt: None,
            obligations: &[obligation],
            policy: reference(215),
            trust: reference(216),
            admitted_position: 1,
            deadline_position: 2,
            authorization_provenance: reference(217),
        }),
    )?;
    let recovered = test_stage(
        "construct closed-authority recovered receipt",
        ErasureReceiptV1::new(receipt),
    )?;
    assert_eq!(
        authority.validate_receipt_with_view(&view()?, &attempt, &recovered),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(
        authority.admit_administrative_resolution(&view()?, &resolution),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(
        authority.validate_administrative_resolution_with_view(&view()?, &resolution),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(
        authority.dispatch_destruction(&view()?, request_reference, &[]),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[test]
fn explicit_recovery_constructors_keep_empty_and_composed_paths_distinct(
) -> Result<(), Box<dyn std::error::Error>> {
    let host = test_stage(
        "open verified-empty host",
        ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        ),
    )?;
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);

    let gateway_host = test_stage(
        "open verified-empty gateway host",
        ErasureExecutionHostV1::open_gateway_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        ),
    )?;
    assert_eq!(gateway_host.status(), ErasureHostStatusV1::Ready);
    let composition = ErasureCoordinatorCompositionV1::closed();
    let composed_gateway_host = test_stage(
        "open explicit composed gateway host",
        ErasureExecutionHostV1::open_gateway_with_authority(
            StoreConfig::Memory,
            &composition,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        ),
    )?;
    assert_eq!(composed_gateway_host.status(), ErasureHostStatusV1::Ready);

    let path = std::env::temp_dir().join(format!(
        "pigloros-runtime-recovery-{}.db",
        TimelineId::new()
    ));
    if path.exists() {
        return Err(format!("recovery fixture already exists: {}", path.display()).into());
    }
    let path_text = path.to_string_lossy().into_owned();
    let mut writable_host = test_stage(
        "open writable host for read-only consumer test",
        ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        ),
    )?;
    let timeline = {
        let mut commands = test_stage(
            "open command sender to prepare read-only consumer Timeline",
            writable_host.command_sender(),
        )?;
        test_stage(
            "create read-only consumer Timeline",
            commands.create_timeline("read-only-consumer"),
        )?
    };
    drop(writable_host);
    let mut read_only_host = test_stage(
        "open verified-empty read-only host",
        ErasureExecutionHostV1::open_read_only_verified_empty(
            &path_text,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        ),
    )?;
    assert_eq!(read_only_host.status(), ErasureHostStatusV1::Ready);
    let mut read_succeeded = false;
    {
        let mut reads = test_stage("open read-only host sender", read_only_host.read_sender())?;
        let mut effect = |sender: &mut pos_runtime::ErasureReadSenderV1<'_>| {
            read_succeeded = sender
                .read_bounded(
                    timeline.id(),
                    SeqRange::all(),
                    EventReadBounds::new(8, 32, 4, 4),
                )
                .is_ok();
        };
        test_stage(
            "run protected read through read-only host",
            reads.with_protected_effect_fence(
                timeline.id(),
                pos_core::ErasureProtectedOperationV1::Read,
                &mut effect,
            ),
        )?;
    }
    assert!(read_succeeded);
    let composed_read_only_host = test_stage(
        "open explicit composed read-only host",
        ErasureExecutionHostV1::open_read_only_with_authority(
            &path_text,
            &composition,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        ),
    )?;
    assert_eq!(composed_read_only_host.status(), ErasureHostStatusV1::Ready);
    drop(composed_read_only_host);
    drop(read_only_host);
    remove_sqlite_store_files(path, &path_text)?;
    Ok(())
}

#[test]
fn recovery_entrypoints_map_store_open_failures_to_adapter_failure() {
    let missing_path = std::env::temp_dir()
        .join(format!(
            "pigloros-erasure-recovery-missing-parent-{}",
            std::process::id()
        ))
        .join("store.db")
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Sqlite {
                path: missing_path.clone(),
            },
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .map(|_| ()),
        Err(ErasureHostErrorV1::AdapterFailure)
    );
    assert_eq!(
        ErasureExecutionHostV1::open_gateway_verified_empty(
            StoreConfig::Sqlite { path: missing_path },
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .map(|_| ()),
        Err(ErasureHostErrorV1::AdapterFailure)
    );
}

#[test]
fn authentication_denial_preserves_a_recovered_host() -> Result<(), Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open rejected-command host",
        open_with_authority(
            StoreConfig::Memory,
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let request = test_stage("construct rejected request", persistence_request())?;
    let request_provenance = request.provenance();
    {
        let mut commands = test_stage("open rejected-command sender", host.command_sender())?;
        authority.deny_authentication.store(true, Ordering::Release);
        assert!(matches!(
            commands.submit_erasure_request(request, request_provenance),
            Err(ErasureHostErrorV1::AuthorizationDenied)
        ));
    }
    assert!(host.command_sender().is_ok());
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    Ok(())
}

fn assert_exact_durable_fork_retry_preserves_current_inventory(
    config: StoreConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let authority: Arc<dyn ErasureCoordinatorAuthorityV1> = Arc::new(TestAuthority::default());
    let mut host = test_stage(
        "open stale-fork host",
        open_with_authority(
            config,
            authority,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    {
        let mut commands = test_stage("open stale-fork sender", host.command_sender())?;
        let parent = test_stage(
            "create stale-fork parent",
            commands.create_timeline("stale-fork-parent"),
        )?;
        let operation = reference(43);
        let committed_child = test_stage(
            "commit durable fork",
            commands.fork_timeline_identified(
                operation,
                parent.id(),
                pos_core::Seq::ZERO,
                "stale-fork-child",
            ),
        )?;
        assert_eq!(
            commands.fork_timeline_identified(
                operation,
                TimelineId::new(),
                pos_core::Seq::ZERO,
                "stale-fork-child",
            ),
            Err(ErasureHostErrorV1::Conflict)
        );
        assert_eq!(
            test_stage(
                "retry durable fork after conflicting parent",
                commands.fork_timeline_identified(
                    operation,
                    parent.id(),
                    pos_core::Seq::ZERO,
                    "stale-fork-child",
                ),
            )?
            .id(),
            committed_child.id()
        );
        test_stage(
            "advance inventory generation",
            commands.create_timeline("stale-fork-intervening"),
        )?;
        let retried_child = test_stage(
            "retry durable fork after unrelated topology change",
            commands.fork_timeline_identified(
                operation,
                parent.id(),
                pos_core::Seq::ZERO,
                "stale-fork-child",
            ),
        )?;
        assert_eq!(retried_child.id(), committed_child.id());
    }
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    let mut reads = test_stage("open stale-fork reader", host.read_sender())?;
    let timelines = test_stage("read stale-fork timelines", reads.timelines())?;
    assert_eq!(timelines.len(), 3);
    Ok(())
}

#[test]
fn exact_durable_fork_retry_preserves_current_inventory() -> Result<(), Box<dyn std::error::Error>>
{
    assert_exact_durable_fork_retry_preserves_current_inventory(StoreConfig::Memory)
}

#[test]
fn sqlite_exact_durable_fork_retry_preserves_current_inventory(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_exact_durable_fork_retry_preserves_current_inventory(StoreConfig::SqliteInMemory)
}

#[test]
fn sqlite_stale_host_refreshes_before_exact_fork_retry() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!(
        "pigloros-erasure-stale-retry-{}.sqlite",
        TimelineId::new()
    ));
    let path_text = path.to_string_lossy().into_owned();
    let authority: Arc<dyn ErasureCoordinatorAuthorityV1> = Arc::new(TestAuthority::default());
    let mut stale_host = test_stage(
        "open original Fork host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            Arc::clone(&authority),
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let operation = reference(43);
    let (parent, original_child) = {
        let mut commands = test_stage("open original Fork sender", stale_host.command_sender())?;
        let parent = test_stage(
            "create original Fork parent",
            commands.create_timeline("parent"),
        )?;
        let child = test_stage(
            "commit original identified Fork",
            commands.fork_timeline_identified(operation, parent.id(), pos_core::Seq::ZERO, "child"),
        )?;
        (parent.id(), child.id())
    };
    let mut current_host = test_stage(
        "open second Fork host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let intervening = {
        let mut commands = test_stage("open second Fork sender", current_host.command_sender())?;
        test_stage(
            "advance durable topology",
            commands.create_timeline("intervening"),
        )?
    };
    {
        let mut commands = test_stage("open stale retry sender", stale_host.command_sender())?;
        assert_eq!(
            commands.recover_fork_admission(operation).err(),
            Some(ErasureHostErrorV1::StaleGeneration)
        );
        assert_eq!(
            commands.fork_timeline_identified(operation, parent, pos_core::Seq::ZERO, "child"),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
    }
    {
        let mut commands = test_stage("open refreshed retry sender", stale_host.command_sender())?;
        let retried = test_stage(
            "retry original Fork after host inventory refresh",
            commands.fork_timeline_identified(operation, parent, pos_core::Seq::ZERO, "child"),
        )?;
        assert_eq!(retried.id(), original_child);
    }
    assert_eq!(stale_host.status(), ErasureHostStatusV1::Ready);
    {
        let mut reads = test_stage("read refreshed Fork topology", stale_host.read_sender())?;
        let timelines = test_stage("list refreshed Fork topology", reads.timelines())?;
        assert_eq!(timelines.len(), 3);
        assert!(timelines
            .iter()
            .any(|timeline| timeline.id() == original_child));
        assert!(timelines
            .iter()
            .any(|timeline| timeline.id() == intervening.id()));
    }
    drop(current_host);
    drop(stale_host);
    remove_sqlite_store_files(path, &path_text)
}

#[test]
fn sqlite_stale_fork_refreshes_host_inventory_before_protected_reads(
) -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!(
        "pigloros-erasure-stale-host-{}.sqlite",
        TimelineId::new()
    ));
    let path_text = path.to_string_lossy().into_owned();
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut stale_host = test_stage(
        "open stale SQLite host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let (parent, request_reference) = {
        let mut commands = test_stage(
            "open stale host command sender",
            stale_host.command_sender(),
        )?;
        let parent = test_stage(
            "create stale host parent",
            commands.create_timeline("stale-host-parent"),
        )?;
        test_stage(
            "publish stale host topology",
            authority.set_timeline(parent.id()),
        )?;
        let request = test_stage("construct stale host request", persistence_request())?;
        let request_reference = request.reference();
        let request_provenance = request.provenance();
        test_stage(
            "submit stale host request",
            commands.submit_erasure_request(request, request_provenance),
        )?;
        test_stage(
            "authorize stale host request",
            commands.authorize_erasure_request(request_reference, reference(32)),
        )?;
        (parent.id(), request_reference)
    };

    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority;
    let mut current_host = test_stage(
        "open current SQLite host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    {
        let mut commands = test_stage(
            "open current host command sender",
            current_host.command_sender(),
        )?;
        test_stage(
            "freeze request through current host",
            commands.freeze_access(request_reference, &freeze_transition()),
        )?;
    }
    {
        let mut reads = test_stage(
            "open stale host reader before refresh",
            stale_host.read_sender(),
        )?;
        assert_eq!(
            reads.timeline(parent),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
    }
    {
        let mut commands = test_stage("open stale host retry sender", stale_host.command_sender())?;
        assert_eq!(
            commands.fork_timeline_identified(
                reference(46),
                parent,
                pos_core::Seq::ZERO,
                "stale-host-fork",
            ),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
    }

    assert_eq!(stale_host.status(), ErasureHostStatusV1::Ready);
    {
        let mut reads = test_stage("open refreshed stale host reader", stale_host.read_sender())?;
        assert_eq!(
            reads.timeline(parent),
            Err(ErasureHostErrorV1::AccessFrozen)
        );
    }
    drop(current_host);
    drop(stale_host);
    remove_sqlite_store_files(path, &path_text)?;
    Ok(())
}

#[test]
fn sqlite_inventory_accepts_a_root_committed_while_a_request_is_pending(
) -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!(
        "pigloros-erasure-pending-root-{}.sqlite",
        TimelineId::new()
    ));
    let path_text = path.to_string_lossy().into_owned();
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut stale_host = test_stage(
        "open pending-request host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let parent = {
        let mut commands = test_stage("open pending-request sender", stale_host.command_sender())?;
        let parent = test_stage(
            "create pending-request parent",
            commands.create_timeline("pending-parent"),
        )?;
        test_stage(
            "publish pending-request topology",
            authority.set_timeline(parent.id()),
        )?;
        let request = test_stage("construct pending request", persistence_request())?;
        let request_reference = request.reference();
        let request_provenance = request.provenance();
        test_stage(
            "submit pending request",
            commands.submit_erasure_request(request, request_provenance),
        )?;
        test_stage(
            "authorize pending request",
            commands.authorize_erasure_request(request_reference, reference(32)),
        )?;
        parent.id()
    };
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut owner_host = test_stage(
        "open committing host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let root = {
        let mut commands = test_stage("open committing sender", owner_host.command_sender())?;
        let root = test_stage(
            "commit a root while the request is pending",
            commands.create_timeline("late-root"),
        )?;
        test_stage("publish the late root", authority.set_timeline(root.id()))?;
        root.id()
    };
    {
        let mut commands = test_stage("open stale sender", stale_host.command_sender())?;
        assert_eq!(
            commands.fork_timeline_identified(
                reference(47),
                parent,
                pos_core::Seq::ZERO,
                "pending-fork",
            ),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
    }
    assert_eq!(stale_host.status(), ErasureHostStatusV1::Ready);
    {
        let mut reads = test_stage("open refreshed reader", stale_host.read_sender())?;
        let timelines = test_stage("list the refreshed topology", reads.timelines())?;
        assert!(timelines.iter().any(|timeline| timeline.id() == root));
    }
    drop(owner_host);
    drop(stale_host);
    remove_sqlite_store_files(path, &path_text)?;
    Ok(())
}

#[test]
fn sqlite_stale_root_rejects_a_changed_empty_inventory_generation(
) -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!(
        "pigloros-erasure-stale-empty-root-{}.sqlite",
        TimelineId::new()
    ));
    let path_text = path.to_string_lossy().into_owned();
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut stale_host = test_stage(
        "open stale empty-inventory host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority;
    let mut current_host = test_stage(
        "open current empty-inventory host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let current_root = {
        let mut commands = test_stage(
            "open current empty-inventory command sender",
            current_host.command_sender(),
        )?;
        test_stage(
            "publish current root from empty inventory",
            commands.create_timeline("current-empty-inventory-root"),
        )?
    };
    {
        let mut commands = test_stage(
            "open stale empty-inventory command sender",
            stale_host.command_sender(),
        )?;
        assert_eq!(
            commands.create_timeline("stale-empty-inventory-root"),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
    }
    assert_eq!(stale_host.status(), ErasureHostStatusV1::Poisoned);
    assert_eq!(current_host.status(), ErasureHostStatusV1::Ready);
    {
        let mut reads = test_stage(
            "read current topology after stale root rejection",
            current_host.read_sender(),
        )?;
        let timelines = test_stage("list current empty-inventory topology", reads.timelines())?;
        assert_eq!(timelines.len(), 1);
        assert_eq!(timelines[0].id(), current_root.id());
    }
    drop(current_host);
    drop(stale_host);
    remove_sqlite_store_files(path, &path_text)?;
    Ok(())
}

struct StaleSqliteHostScenario {
    path: std::path::PathBuf,
    path_text: String,
    stale_host: ErasureExecutionHostV1,
    current_host: ErasureExecutionHostV1,
    unaffected_parent: TimelineId,
    request_reference: ErasureReferenceV1,
}

impl StaleSqliteHostScenario {
    fn cleanup(self) -> Result<(), Box<dyn std::error::Error>> {
        let Self {
            path,
            path_text,
            stale_host,
            current_host,
            ..
        } = self;
        drop(current_host);
        drop(stale_host);
        remove_sqlite_store_files(path, &path_text)
    }
}

fn stale_sqlite_host_scenario() -> Result<StaleSqliteHostScenario, Box<dyn std::error::Error>> {
    stale_sqlite_host_scenario_with_freeze(true)
}

fn stale_sqlite_host_scenario_with_freeze(
    freeze_current: bool,
) -> Result<StaleSqliteHostScenario, Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!(
        "pigloros-erasure-stale-unaffected-fork-{}.sqlite",
        TimelineId::new()
    ));
    let path_text = path.to_string_lossy().into_owned();
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut stale_host = test_stage(
        "open stale unaffected-fork host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let (unaffected_parent, request_reference) = {
        let mut commands = test_stage(
            "open stale unaffected-fork command sender",
            stale_host.command_sender(),
        )?;
        let unaffected_parent = test_stage(
            "create unaffected Fork parent",
            commands.create_timeline("stale-unaffected-parent"),
        )?;
        let affected_timeline = test_stage(
            "create affected Timeline",
            commands.create_timeline("stale-affected-timeline"),
        )?;
        test_stage(
            "classify Fork parent as unaffected",
            authority.set_timeline_unaffected(unaffected_parent.id()),
        )?;
        test_stage(
            "classify target as affected",
            authority.set_timeline(affected_timeline.id()),
        )?;
        let request = test_stage(
            "construct stale unaffected-fork request",
            persistence_request(),
        )?;
        let request_reference = request.reference();
        let provenance = request.provenance();
        test_stage(
            "submit stale unaffected-fork request",
            commands.submit_erasure_request(request, provenance),
        )?;
        test_stage(
            "authorize stale unaffected-fork request",
            commands.authorize_erasure_request(request_reference, reference(32)),
        )?;
        (unaffected_parent.id(), request_reference)
    };
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority;
    let mut current_host = test_stage(
        "open current unaffected-fork host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    if freeze_current {
        let mut commands = test_stage(
            "open current unaffected-fork command sender",
            current_host.command_sender(),
        )?;
        test_stage(
            "freeze request in current host",
            commands.freeze_access(request_reference, &freeze_transition()),
        )?;
    }
    Ok(StaleSqliteHostScenario {
        path,
        path_text,
        stale_host,
        current_host,
        unaffected_parent,
        request_reference,
    })
}

#[test]
fn sqlite_read_effect_serializes_with_a_concurrent_access_freeze(
) -> Result<(), Box<dyn std::error::Error>> {
    let scenario = stale_sqlite_host_scenario_with_freeze(false)?;
    let StaleSqliteHostScenario {
        path,
        path_text,
        stale_host,
        current_host,
        unaffected_parent,
        request_reference,
    } = scenario;
    let (effect_started_tx, effect_started_rx) = std::sync::mpsc::channel();
    let (release_effect_tx, release_effect_rx) = std::sync::mpsc::channel();
    let (freeze_started_tx, freeze_started_rx) = std::sync::mpsc::channel();
    let (freeze_finished_tx, freeze_finished_rx) = std::sync::mpsc::channel();
    let read_thread = std::thread::spawn(move || {
        let mut host = stale_host;
        let mut read_succeeded = false;
        let mut effect = |sender: &mut pos_runtime::ErasureReadSenderV1<'_>| {
            read_succeeded = sender
                .read_bounded(
                    unaffected_parent,
                    SeqRange::all(),
                    EventReadBounds::new(8, 32, 4, 4),
                )
                .is_ok();
            assert!(effect_started_tx.send(()).is_ok());
            let _release_result = release_effect_rx.recv();
        };
        let result = host.read_sender().and_then(|mut sender| {
            sender.with_protected_effect_fence(
                unaffected_parent,
                pos_core::ErasureProtectedOperationV1::Read,
                &mut effect,
            )
        });
        (host, result, read_succeeded)
    });
    if let Err(error) = effect_started_rx.recv_timeout(std::time::Duration::from_secs(5)) {
        let _release_result = release_effect_tx.send(());
        drop(read_thread.join());
        remove_sqlite_store_files(path, &path_text)?;
        return Err(error.into());
    }

    let freeze_thread = std::thread::spawn(move || {
        let mut host = current_host;
        assert!(freeze_started_tx.send(()).is_ok());
        let result = host.command_sender().and_then(|mut commands| {
            commands.freeze_access(request_reference, &freeze_transition())
        });
        let _finished_result = freeze_finished_tx.send(());
        (host, result)
    });
    if let Err(error) = freeze_started_rx.recv_timeout(std::time::Duration::from_secs(5)) {
        let _release_result = release_effect_tx.send(());
        drop(read_thread.join());
        drop(freeze_thread.join());
        remove_sqlite_store_files(path, &path_text)?;
        return Err(error.into());
    }
    let freeze_was_blocked = matches!(
        freeze_finished_rx.recv_timeout(std::time::Duration::from_millis(100)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    );
    assert!(release_effect_tx.send(()).is_ok());
    let (mut stale_host, read_result, read_succeeded) = read_thread
        .join()
        .map_err(|_| "read effect thread panicked")?;
    let (current_host, freeze_result) =
        freeze_thread.join().map_err(|_| "freeze thread panicked")?;
    assert!(freeze_was_blocked);
    assert!(read_result.is_ok());
    assert!(read_succeeded);
    assert!(freeze_result.is_ok());
    assert_eq!(current_host.status(), ErasureHostStatusV1::Ready);

    let mut callback_entered = false;
    let stale_read_result = stale_host.read_sender().and_then(|mut sender| {
        sender.with_protected_effect_fence(
            unaffected_parent,
            pos_core::ErasureProtectedOperationV1::Read,
            &mut |_| callback_entered = true,
        )
    });
    assert_eq!(stale_read_result, Err(ErasureHostErrorV1::StaleGeneration));
    assert!(!callback_entered);
    assert_eq!(stale_host.status(), ErasureHostStatusV1::Ready);

    StaleSqliteHostScenario {
        path,
        path_text,
        stale_host,
        current_host,
        unaffected_parent,
        request_reference,
    }
    .cleanup()
}

#[test]
fn sqlite_stale_host_cannot_append_or_enter_a_protected_effect_callback(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut scenario = stale_sqlite_host_scenario()?;
    let draft = EventDraft::new(
        EntityId::new(),
        Kind::new("stale-host.protected-effect"),
        CanonicalBytes::from_static(b"must not append"),
    );
    {
        let mut commands = test_stage(
            "open stale host for protected append",
            scenario.stale_host.command_sender(),
        )?;
        assert_eq!(
            commands.append(scenario.unaffected_parent, std::slice::from_ref(&draft)),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
    }

    let mut callback_entered = false;
    {
        let mut commands = test_stage(
            "open stale host for protected callback",
            scenario.stale_host.command_sender(),
        )?;
        assert_eq!(
            commands.with_protected_effect_fence(
                scenario.unaffected_parent,
                pos_core::ErasureProtectedOperationV1::Append,
                &mut |_| callback_entered = true,
            ),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
    }
    assert!(!callback_entered);
    assert_eq!(scenario.stale_host.status(), ErasureHostStatusV1::Ready);
    test_stage(
        "open re-installed stale host sender",
        scenario.stale_host.command_sender(),
    )?;
    assert_eq!(scenario.current_host.status(), ErasureHostStatusV1::Ready);
    {
        let mut reads = test_stage(
            "verify stale append was rejected",
            scenario.current_host.read_sender(),
        )?;
        assert!(test_stage(
            "read unaffected Timeline after stale append",
            reads.read_bounded(
                scenario.unaffected_parent,
                SeqRange::all(),
                EventReadBounds::new(8, 32, 4, 4),
            ),
        )?
        .is_empty());
    }
    scenario.cleanup()
}

#[test]
fn sqlite_failed_unaffected_fork_cannot_revalidate_a_stale_host_gate(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut scenario = stale_sqlite_host_scenario()?;
    {
        let mut commands = test_stage(
            "open stale host for failed ordinary Fork",
            scenario.stale_host.command_sender(),
        )?;
        assert_eq!(
            commands.fork_timeline(
                scenario.unaffected_parent,
                pos_core::Seq::from_u64(1),
                "stale-unaffected-beyond-head",
            ),
            Err(ErasureHostErrorV1::StaleGeneration)
        );
    }
    assert_eq!(scenario.stale_host.status(), ErasureHostStatusV1::Poisoned);
    assert_eq!(
        scenario.stale_host.read_sender().err(),
        Some(ErasureHostErrorV1::RecoveryUnavailable)
    );
    assert_eq!(scenario.current_host.status(), ErasureHostStatusV1::Ready);
    scenario.cleanup()
}

#[test]
fn sqlite_stale_host_cannot_write_key_registry_or_destruction_state(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut scenario = stale_sqlite_host_scenario()?;
    let request = pos_core::KeyDestructionRequestV1::new(
        pos_core::KeyIdentityV1::new(
            "stale-host-owner",
            pos_core::KeyRoleV1::TimelineIntegritySigning,
            1,
        ),
        pos_core::Hash::from_bytes([51; 32]),
        pos_core::Hash::from_bytes([52; 32]),
    );
    {
        let mut commands = test_stage(
            "open stale host for protected writes",
            scenario.stale_host.command_sender(),
        )?;
        assert_eq!(
            commands.save_key_registry(
                scenario.unaffected_parent,
                &pos_core::KeyRegistryStateV1::new(),
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(
            commands.begin_key_registry_destruction(scenario.unaffected_parent, request),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(
            commands.complete_key_registry_destruction(
                scenario.unaffected_parent,
                request,
                pos_core::deletion_receipt(&request),
            ),
            Err(ErasureHostErrorV1::RecoveryUnavailable)
        );
    }
    assert_eq!(scenario.stale_host.status(), ErasureHostStatusV1::Ready);
    scenario.cleanup()
}

#[test]
fn sqlite_recovery_preserves_each_initially_frozen_timeline_binding(
) -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!(
        "pigloros-erasure-frozen-membership-{}.sqlite",
        TimelineId::new()
    ));
    let path_text = path.to_string_lossy().into_owned();
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open frozen-membership host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let initially_frozen = {
        let mut commands = test_stage("open frozen-membership sender", host.command_sender())?;
        let initially_frozen = test_stage(
            "create first frozen Timeline",
            commands.create_timeline("frozen-membership-first"),
        )?;
        let also_frozen = test_stage(
            "create second frozen Timeline",
            commands.create_timeline("frozen-membership-second"),
        )?;
        test_stage(
            "bind first frozen Timeline",
            authority.set_timeline(initially_frozen.id()),
        )?;
        test_stage(
            "bind second frozen Timeline",
            authority.set_timeline(also_frozen.id()),
        )?;
        let request = test_stage("construct frozen-membership request", persistence_request())?;
        let request_reference = request.reference();
        let provenance = request.provenance();
        test_stage(
            "submit frozen-membership request",
            commands.submit_erasure_request(request, provenance),
        )?;
        test_stage(
            "authorize frozen-membership request",
            commands.authorize_erasure_request(request_reference, reference(32)),
        )?;
        test_stage(
            "freeze both Timeline members",
            commands.freeze_access(request_reference, &freeze_transition()),
        )?;
        initially_frozen.id()
    };
    drop(host);

    test_stage(
        "reclassify one frozen Timeline as unaffected",
        authority.set_timeline_unaffected(initially_frozen),
    )?;
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority;
    let reopening_was_rejected = matches!(
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
        Err(ErasureHostErrorV1::RecoveryUnavailable)
    );
    remove_sqlite_store_files(path, &path_text)?;
    assert!(reopening_was_rejected);
    Ok(())
}

#[test]
fn sqlite_recovery_rejects_an_extra_timeline_binding_outside_the_committed_scope(
) -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!(
        "pigloros-erasure-extra-frozen-binding-{}.sqlite",
        TimelineId::new()
    ));
    let path_text = path.to_string_lossy().into_owned();
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open extra-binding host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let previously_unaffected = {
        let mut commands = test_stage("open extra-binding sender", host.command_sender())?;
        let initially_frozen = test_stage(
            "create committed affected Timeline",
            commands.create_timeline("committed-affected-timeline"),
        )?;
        let initially_unaffected = test_stage(
            "create initially unaffected Timeline",
            commands.create_timeline("initially-unaffected-timeline"),
        )?;
        test_stage(
            "bind committed affected Timeline",
            authority.set_timeline(initially_frozen.id()),
        )?;
        test_stage(
            "exclude initially unaffected Timeline from scope",
            authority.set_timeline_unaffected(initially_unaffected.id()),
        )?;
        let request = test_stage("construct extra-binding request", persistence_request())?;
        let request_reference = request.reference();
        let provenance = request.provenance();
        test_stage(
            "submit extra-binding request",
            commands.submit_erasure_request(request, provenance),
        )?;
        test_stage(
            "authorize extra-binding request",
            commands.authorize_erasure_request(request_reference, reference(32)),
        )?;
        test_stage(
            "freeze committed scope",
            commands.freeze_access(request_reference, &freeze_transition()),
        )?;
        initially_unaffected.id()
    };
    drop(host);

    test_stage(
        "return excluded Timeline as an affected binding",
        authority.set_timeline_affected(previously_unaffected),
    )?;
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority;
    let reopening_was_rejected = matches!(
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
        Err(ErasureHostErrorV1::RecoveryUnavailable)
    );
    remove_sqlite_store_files(path, &path_text)?;
    assert!(reopening_was_rejected);
    Ok(())
}

fn assert_exact_affected_fork_retry_after_later_scope_extension(
    config: StoreConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open affected-fork retry host",
        open_with_authority(
            config,
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    {
        let mut commands = test_stage("open affected-fork retry sender", host.command_sender())?;
        let parent = test_stage(
            "create affected-fork retry parent",
            commands.create_timeline("affected-fork-retry-parent"),
        )?;
        test_stage(
            "publish affected-fork retry parent",
            authority.set_timeline(parent.id()),
        )?;
        let request = test_stage(
            "construct affected-fork retry request",
            persistence_request(),
        )?;
        let request_reference = request.reference();
        let request_provenance = request.provenance();
        test_stage(
            "submit affected-fork retry request",
            commands.submit_erasure_request(request, request_provenance),
        )?;
        test_stage(
            "authorize affected-fork retry request",
            commands.authorize_erasure_request(request_reference, reference(32)),
        )?;
        test_stage(
            "freeze affected-fork retry request",
            commands.freeze_access(request_reference, &freeze_transition()),
        )?;

        let first_operation = reference(43);
        let first_child = test_stage(
            "commit first affected fork",
            commands.fork_timeline_identified(
                first_operation,
                parent.id(),
                pos_core::Seq::ZERO,
                "first-affected-child",
            ),
        )?;
        authority.set_fork_child_scope(21);
        let later_child = test_stage(
            "commit later affected fork in the same scope",
            commands.fork_timeline_identified(
                reference(44),
                first_child.id(),
                pos_core::Seq::ZERO,
                "later-affected-child",
            ),
        )?;
        authority.set_fork_child_scope(21);
        let retried_later_child = test_stage(
            "retry later affected fork with its original child binding",
            commands.fork_timeline_identified(
                reference(44),
                first_child.id(),
                pos_core::Seq::ZERO,
                "later-affected-child",
            ),
        )?;
        assert_eq!(retried_later_child.id(), later_child.id());
        authority.set_fork_child_scope(19);
        let retried_child = test_stage(
            "retry first affected fork after its scope advanced",
            commands.fork_timeline_identified(
                first_operation,
                parent.id(),
                pos_core::Seq::ZERO,
                "first-affected-child",
            ),
        )?;

        assert_eq!(retried_child.id(), first_child.id());
        assert_eq!(
            commands.timeline(first_child.id()),
            Err(ErasureHostErrorV1::AccessFrozen)
        );
        assert_eq!(
            commands.timeline(later_child.id()),
            Err(ErasureHostErrorV1::AccessFrozen)
        );
    }
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    Ok(())
}

#[test]
fn exact_affected_fork_retry_survives_later_scope_extension(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_exact_affected_fork_retry_after_later_scope_extension(StoreConfig::Memory)
}

#[test]
fn sqlite_exact_affected_fork_retry_survives_later_scope_extension(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_exact_affected_fork_retry_after_later_scope_extension(StoreConfig::SqliteInMemory)
}

#[derive(Clone, Copy)]
enum LaterRequestChildMembership {
    Included,
    Unaffected,
}

fn assert_retried_fork_membership(
    commands: &mut pos_runtime::ErasureCommandSenderV1<'_>,
    authority: &TestAuthority,
    child_membership: LaterRequestChildMembership,
    operation: ErasureReferenceV1,
    original_successor_generation: ErasureReferenceV1,
    parent: TimelineId,
    original_child: TimelineId,
    intervening: TimelineId,
) -> Result<(), Box<dyn std::error::Error>> {
    let later_child = if matches!(child_membership, LaterRequestChildMembership::Included) {
        // Reuse the original child's fork-scope reference to prove that a
        // later extension is not confused with the original receipt when this
        // request already included that child directly.
        authority.set_fork_child_scope(19);
        Some(test_stage(
            "admit a later Fork into the directly including scope",
            commands.fork_timeline_identified(
                reference(46),
                parent,
                pos_core::Seq::ZERO,
                "later-child-same-scope",
            ),
        )?)
    } else {
        None
    };

    let retried_child = test_stage(
        "retry original Fork after later request freeze",
        commands.fork_timeline_identified(
            operation,
            parent,
            pos_core::Seq::ZERO,
            "pre-freeze-child",
        ),
    )?;
    assert_eq!(retried_child.id(), original_child);
    let recovered = test_stage(
        "recover original Fork result after exact retry",
        commands.recover_fork_admission(operation),
    )?
    .ok_or(ErasureHostErrorV1::RecoveryUnavailable)?;
    assert_eq!(recovered.child().id, original_child);
    assert_eq!(
        recovered.successor_generation(),
        original_successor_generation
    );
    if let Some(later_child) = later_child {
        assert_eq!(
            commands.timeline(later_child.id()),
            Err(ErasureHostErrorV1::AccessFrozen)
        );
    }
    assert_eq!(
        commands
            .timeline(intervening)?
            .map(|timeline| timeline.id()),
        Some(intervening)
    );
    if matches!(child_membership, LaterRequestChildMembership::Included) {
        assert_eq!(
            commands.timeline(original_child),
            Err(ErasureHostErrorV1::AccessFrozen)
        );
    } else {
        assert_eq!(
            commands
                .timeline(original_child)?
                .map(|timeline| timeline.id()),
            Some(original_child)
        );
    }
    Ok(())
}

fn assert_exact_fork_retry_after_later_request(
    config: StoreConfig,
    child_membership: LaterRequestChildMembership,
) -> Result<(), Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open pre-freeze Fork retry host",
        open_with_authority(
            config,
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    {
        let mut commands = test_stage("open pre-freeze Fork retry sender", host.command_sender())?;
        let parent = test_stage(
            "create pre-freeze Fork parent",
            commands.create_timeline("pre-freeze-fork-parent"),
        )?;
        test_stage(
            "publish pre-freeze Fork parent",
            authority.set_timeline(parent.id()),
        )?;
        let operation = reference(45);
        let original_child = test_stage(
            "commit Fork before request submission",
            commands.fork_timeline_identified(
                operation,
                parent.id(),
                pos_core::Seq::ZERO,
                "pre-freeze-child",
            ),
        )?;
        let original_successor = test_stage(
            "recover original Fork result after commit",
            commands.recover_fork_admission(operation),
        )?
        .ok_or(ErasureHostErrorV1::RecoveryUnavailable)?;
        assert_eq!(original_successor.child().id, original_child.id());
        let original_successor_generation = original_successor.successor_generation();
        let intervening = test_stage(
            "create an intervening unaffected timeline",
            commands.create_timeline("pre-freeze-intervening"),
        )?;
        test_stage(
            "classify intervening timeline as unaffected",
            authority.set_timeline_unaffected(intervening.id()),
        )?;
        match child_membership {
            LaterRequestChildMembership::Included => test_stage(
                "include pre-existing child in the later scope",
                authority.set_timeline(original_child.id()),
            )?,
            LaterRequestChildMembership::Unaffected => test_stage(
                "classify pre-existing child as unaffected",
                authority.set_timeline_unaffected(original_child.id()),
            )?,
        }

        let request = test_stage("construct request after Fork", persistence_request())?;
        let request_reference = request.reference();
        let request_provenance = request.provenance();
        test_stage(
            "submit request after Fork",
            commands.submit_erasure_request(request, request_provenance),
        )?;
        test_stage(
            "authorize request after Fork",
            commands.authorize_erasure_request(request_reference, reference(32)),
        )?;
        test_stage(
            "freeze parent while excluding pre-existing child",
            commands.freeze_access(request_reference, &freeze_transition()),
        )?;
        assert_retried_fork_membership(
            &mut commands,
            &authority,
            child_membership,
            operation,
            original_successor_generation,
            parent.id(),
            original_child.id(),
            intervening.id(),
        )?;
    }
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    Ok(())
}

#[test]
fn exact_fork_retry_survives_later_request_excluding_child(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_exact_fork_retry_after_later_request(
        StoreConfig::Memory,
        LaterRequestChildMembership::Unaffected,
    )
}

#[test]
fn sqlite_exact_fork_retry_survives_later_request_excluding_child(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_exact_fork_retry_after_later_request(
        StoreConfig::SqliteInMemory,
        LaterRequestChildMembership::Unaffected,
    )
}

#[test]
fn exact_fork_retry_survives_later_request_including_child(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_exact_fork_retry_after_later_request(
        StoreConfig::Memory,
        LaterRequestChildMembership::Included,
    )
}

#[test]
fn sqlite_exact_fork_retry_survives_later_request_including_child(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_exact_fork_retry_after_later_request(
        StoreConfig::SqliteInMemory,
        LaterRequestChildMembership::Included,
    )
}

type AdmissionResult =
    Result<pos_core::ForkAdmissionOperationResultV1, pos_core::ForkAdmissionErrorV1>;

struct HostForkAuthority {
    signer: pos_crypto::fork_authentication::ForkHostSigningKeyV1,
    adapter: pos_crypto::fork_authentication::ForkAuthenticationAdapterSigningKeyV1,
    policy: pos_core::fork_authentication::ForkAuthenticationPolicyV1,
    session: pos_store::ForkAdmissionAuthoritySessionV1,
    store_id: pos_core::Hash,
}

fn cbor(value: &ciborium::value::Value) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes)?;
    Ok(bytes)
}

impl HostForkAuthority {
    /// Provision FAH1 through the host's bootstrap port and open a session.
    fn provision(host: &mut ErasureExecutionHostV1) -> Result<Self, Box<dyn std::error::Error>> {
        let signer = pos_crypto::fork_authentication::ForkHostSigningKeyV1::from_seed([71; 32])?;
        let adapter =
            pos_crypto::fork_authentication::ForkAuthenticationAdapterSigningKeyV1::from_seed(
                [72; 32],
            )?;
        let policy = pos_core::fork_authentication::ForkAuthenticationPolicyV1::new(vec![
            pos_core::fork_authentication::ForkAuthenticationAdapterPolicyV1 {
                adapter_id: "test-adapter".to_owned(),
                verifying_key: adapter.public_key(),
                minimum_assurance: 1,
                registry_bindings: vec![pos_core::Hash::from_bytes([3; 32])],
            },
        ])?;
        let bootstrap = host.fork_admission_bootstrap();
        let key = pos_core::PublicKey::from_bytes(signer.public_key());
        let initialize = bootstrap.begin_fork_admission_initialize(key, policy.digest()?)?;
        bootstrap.finalize_fork_admission_initialize(
            &initialize,
            &signer.sign_initialize(&initialize.to_canonical_cbor()?)?,
        )?;
        Self::open(host, signer, adapter, policy)
    }

    /// Open a fresh session for an already provisioned FAH1.
    fn open(
        host: &mut ErasureExecutionHostV1,
        signer: pos_crypto::fork_authentication::ForkHostSigningKeyV1,
        adapter: pos_crypto::fork_authentication::ForkAuthenticationAdapterSigningKeyV1,
        policy: pos_core::fork_authentication::ForkAuthenticationPolicyV1,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let bootstrap = host.fork_admission_bootstrap();
        let key = pos_core::PublicKey::from_bytes(signer.public_key());
        let open = bootstrap.begin_fork_admission_open(key, policy.digest()?)?;
        let session = bootstrap
            .finalize_fork_admission_open(&open, &signer.sign_open(&open.to_canonical_cbor()?)?)?;
        let store_id = bootstrap.fork_admission_host_record()?.store_id();
        Ok(Self {
            signer,
            adapter,
            policy,
            session,
            store_id,
        })
    }

    fn reopen(self, host: &mut ErasureExecutionHostV1) -> Result<Self, Box<dyn std::error::Error>> {
        Self::open(host, self.signer, self.adapter, self.policy)
    }

    /// A POC1 when `parent` is `None`, otherwise an FCC1 at cut zero.
    fn command(
        &self,
        operation: u8,
        parent: Option<TimelineId>,
    ) -> Result<pos_core::ForkAdmissionHostCommandV1, Box<dyn std::error::Error>> {
        use ciborium::value::Value;
        let evidence = self.adapter.sign_authenticated_principal(
            pos_core::fork_authentication::AuthenticatedPrincipalRecordV1 {
                principal: pos_core::PrincipalRefV1::try_new([4; 16], "test.local")?,
                adapter_id: "test-adapter".to_owned(),
                assurance: 1,
                issued_at: 0,
                expires_at: u64::MAX,
                registry_binding: pos_core::Hash::from_bytes([3; 32]),
                operation_nonce: [5; 32],
            },
        )?;
        let verified = pos_crypto::fork_authentication::verify_authenticated_principal_evidence_v1(
            &self.policy,
            evidence,
        )?;
        let principal = pos_core::fork_authentication::principal_digest_v1(
            &verified.evidence().record().principal,
        )?;
        let mut fields = vec![
            Value::Text(if parent.is_some() { "FCC1" } else { "POC1" }.to_owned()),
            Value::Integer(1.into()),
            Value::Bytes(self.store_id.as_bytes().to_vec()),
            Value::Bytes(self.session.identity().as_bytes().to_vec()),
            Value::Bytes(vec![operation; 32]),
            Value::Bytes(verified.evidence().digest()?.as_bytes().to_vec()),
            Value::Bytes(principal.as_bytes().to_vec()),
        ];
        fields.extend(parent.map_or_else(
            || vec![Value::Text("owner".to_owned())],
            |parent| {
                vec![
                    Value::Bytes(parent.inner().to_bytes().to_vec()),
                    Value::Integer(0.into()),
                    Value::Integer(0.into()),
                    Value::Bytes(vec![8; 32]),
                    Value::Bytes(vec![9; 32]),
                    Value::Integer(1.into()),
                    Value::Text(format!("host-admitted-child-{operation}")),
                ]
            },
        ));
        let inner = cbor(&Value::Array(fields))?;
        let signature = self.signer.sign_command(&inner, &verified)?;
        Ok(pos_core::ForkAdmissionHostCommandV1::from_canonical_cbor(
            &cbor(&Value::Array(vec![
                Value::Text("FAC1".to_owned()),
                Value::Integer(1.into()),
                Value::Bytes(inner),
                Value::Bytes(verified.evidence().to_canonical_cbor()?),
                Value::Bytes(signature.as_bytes().to_vec()),
            ]))?,
        )?)
    }

    fn execute(
        &self,
        host: &mut ErasureExecutionHostV1,
        command: &pos_core::ForkAdmissionHostCommandV1,
    ) -> AdmissionResult {
        host.execute_fork_admission_command(&self.session, &self.policy, command)
    }

    /// Reconcile one FCC1 through the host's lookup-only FRP1 path.
    fn recover(
        &self,
        host: &mut ErasureExecutionHostV1,
        operation: u8,
    ) -> Result<AdmissionResult, Box<dyn std::error::Error>> {
        use ciborium::value::Value;
        let recovery = cbor(&Value::Array(vec![
            Value::Text("FRC1".to_owned()),
            Value::Integer(1.into()),
            Value::Bytes(self.store_id.as_bytes().to_vec()),
            Value::Bytes(self.session.identity().as_bytes().to_vec()),
            Value::Integer(2.into()),
            Value::Bytes(vec![operation; 32]),
        ]))?;
        let proof = pos_core::ForkAdmissionRecoveryProofV1::from_canonical_cbor(&cbor(
            &Value::Array(vec![
                Value::Text("FRP1".to_owned()),
                Value::Integer(1.into()),
                Value::Bytes(recovery.clone()),
                Value::Bytes(self.signer.sign_recovery(&recovery)?.as_bytes().to_vec()),
            ]),
        )?)?;
        Ok(host.recover_fork_admission_command(&self.session, &proof))
    }
}

fn admitted_receipt(
    result: AdmissionResult,
) -> Result<pos_core::ForkAdmissionReceiptV1, Box<dyn std::error::Error>> {
    match result {
        Ok(pos_core::ForkAdmissionOperationResultV1::Fork(receipt)) => Ok(receipt),
        other => Err(format!("expected an admitted Fork receipt, got {other:?}").into()),
    }
}

/// An authority-composed host with a bound Owner, a parent in the scope of
/// one authorized request, and an unaffected root.
struct AdmittedForkHostV1 {
    host: ErasureExecutionHostV1,
    authority: Arc<TestAuthority>,
    forks: HostForkAuthority,
    parent: TimelineId,
    other: TimelineId,
    request: ErasureReferenceV1,
}

fn admitted_fork_host(
    config: StoreConfig,
) -> Result<AdmittedForkHostV1, Box<dyn std::error::Error>> {
    let authority = Arc::new(TestAuthority::default());
    let plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open admitted Fork host",
        open_with_authority(
            config,
            plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let forks = HostForkAuthority::provision(&mut host)?;
    assert!(matches!(
        forks.execute(&mut host, &forks.command(1, None)?),
        Ok(pos_core::ForkAdmissionOperationResultV1::PrincipalOwner(_))
    ));
    let mut commands = test_stage("open admitted Fork sender", host.command_sender())?;
    let parent = test_stage("create parent", commands.create_timeline("admitted-parent"))?;
    let other = test_stage(
        "create other root",
        commands.create_timeline("admitted-other"),
    )?;
    test_stage("classify parent", authority.set_timeline(parent.id()))?;
    test_stage(
        "classify other",
        authority.set_timeline_unaffected(other.id()),
    )?;
    let request = test_stage("construct request", persistence_request())?;
    let request_reference = request.reference();
    let provenance = request.provenance();
    test_stage(
        "submit request",
        commands.submit_erasure_request(request, provenance),
    )?;
    test_stage(
        "authorize request",
        commands.authorize_erasure_request(request_reference, reference(32)),
    )?;
    Ok(AdmittedForkHostV1 {
        host,
        authority,
        forks,
        parent: parent.id(),
        other: other.id(),
        request: request_reference,
    })
}

fn assert_host_admitted_fork_contract(
    config: StoreConfig,
) -> Result<(AdmittedForkHostV1, pos_core::ForkAdmissionReceiptV1), Box<dyn std::error::Error>> {
    let mut fixture = admitted_fork_host(config)?;
    let AdmittedForkHostV1 {
        host,
        authority,
        forks,
        parent,
        other,
        request,
    } = &mut fixture;
    let admitted = forks.command(2, Some(*parent))?;
    let receipt = admitted_receipt(forks.execute(host, &admitted))?;
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    test_stage(
        "classify child",
        authority.set_timeline_unaffected(receipt.child_id),
    )?;
    let mut commands = test_stage("open freeze sender", host.command_sender())?;
    assert!(test_stage("read admitted child", commands.timeline(receipt.child_id))?.is_some());
    test_stage(
        "freeze request",
        commands.freeze_access(*request, &freeze_transition()),
    )?;
    // A durable host cannot recover an affected-but-unfrozen classification:
    // the access freeze commits the request's scope. The pos-core gate/context
    // tests construct that inventory directly.
    let contained = forks.command(3, Some(*parent))?;
    assert_eq!(
        forks.execute(host, &contained),
        Err(pos_core::ForkAdmissionErrorV1::ParentErasureContained)
    );
    assert_eq!(
        forks.recover(host, 3)?,
        Err(pos_core::ForkAdmissionErrorV1::OperationMissing)
    );
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    let original = Ok(pos_core::ForkAdmissionOperationResultV1::Fork(receipt));
    assert_eq!(forks.execute(host, &admitted), original);
    assert_eq!(forks.recover(host, 2)?, original);
    authority.deny_topology.store(true, Ordering::Release);
    assert_eq!(
        forks.execute(host, &forks.command(4, Some(*other))?),
        Err(pos_core::ForkAdmissionErrorV1::StorageIndeterminate)
    );
    assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
    let recovered = admitted_receipt(forks.recover(host, 4)?)?;
    assert_eq!(forks.execute(host, &admitted), original);
    assert_eq!(
        forks.execute(host, &forks.command(5, Some(*other))?),
        Err(pos_core::ForkAdmissionErrorV1::ErasureContainmentUnavailable)
    );
    authority.deny_topology.store(false, Ordering::Release);
    test_stage(
        "classify recovered child",
        authority.set_timeline_unaffected(recovered.child_id),
    )?;
    Ok((fixture, recovered))
}

#[test]
fn memory_host_admits_forks_in_the_transition_and_fails_closed_after_publication_failure(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_host_admitted_fork_contract(StoreConfig::Memory).map(|_| ())
}

#[test]
fn sqlite_host_recovers_an_admitted_fork_after_publication_failure_and_restart(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory
        .path()
        .join("admitted-fork-host.db")
        .to_string_lossy()
        .into_owned();
    let (fixture, recovered) =
        assert_host_admitted_fork_contract(StoreConfig::Sqlite { path: path.clone() })?;
    let AdmittedForkHostV1 {
        host,
        authority,
        forks,
        other,
        ..
    } = fixture;
    drop(host);
    let plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority;
    let mut restarted = test_stage(
        "restart admitted Fork host",
        open_with_authority(
            StoreConfig::Sqlite { path },
            plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    assert_eq!(restarted.status(), ErasureHostStatusV1::Ready);
    let forks = forks.reopen(&mut restarted)?;
    let original = Ok(pos_core::ForkAdmissionOperationResultV1::Fork(recovered));
    assert_eq!(forks.recover(&mut restarted, 4)?, original);
    assert_eq!(
        forks.execute(&mut restarted, &forks.command(4, Some(other))?),
        original
    );
    assert_eq!(restarted.status(), ErasureHostStatusV1::Ready);
    Ok(())
}

fn assert_verified_empty_host_admits_a_fork(
    config: StoreConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let limits = ErasureRecoveryLimitsV1::from_maximum_requests(ERASURE_MAX_INVENTORY_REQUESTS)?;
    let mut host = test_stage(
        "open verified-empty host",
        ErasureExecutionHostV1::open_verified_empty(config, limits),
    )?;
    let forks = HostForkAuthority::provision(&mut host)?;
    assert!(matches!(
        forks.execute(&mut host, &forks.command(11, None)?),
        Ok(pos_core::ForkAdmissionOperationResultV1::PrincipalOwner(_))
    ));
    let parent = test_stage(
        "create verified-empty parent",
        host.command_sender()
            .and_then(|mut commands| commands.create_timeline("verified-empty-parent")),
    )?;
    let receipt =
        admitted_receipt(forks.execute(&mut host, &forks.command(12, Some(parent.id()))?))?;
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    let child = test_stage(
        "read verified-empty child",
        host.command_sender()
            .and_then(|mut commands| commands.timeline(receipt.child_id)),
    )?;
    assert_eq!(child.map(|timeline| timeline.id()), Some(receipt.child_id));
    Ok(())
}

#[test]
fn verified_empty_hosts_admit_forks_on_both_adapters() -> Result<(), Box<dyn std::error::Error>> {
    assert_verified_empty_host_admits_a_fork(StoreConfig::Memory)?;
    assert_verified_empty_host_admits_a_fork(StoreConfig::SqliteInMemory)
}

/// Timelines and FAR1 rows read through an independent `SQLite` connection.
fn admitted_fork_rows(path: &str) -> Result<(i64, i64), Box<dyn std::error::Error>> {
    let connection = rusqlite::Connection::open(path)?;
    let count = |query: &str| connection.query_row(query, [], |row| row.get::<_, i64>(0));
    Ok((
        count("SELECT COUNT(*) FROM timelines")?,
        count("SELECT COUNT(*) FROM fork_admissions")?,
    ))
}

#[test]
fn sqlite_host_stays_ready_when_a_write_lock_blocks_an_admitted_fork(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory
        .path()
        .join("admitted-fork-lock.db")
        .to_string_lossy()
        .into_owned();
    let mut fixture = admitted_fork_host(StoreConfig::Sqlite { path: path.clone() })?;
    let AdmittedForkHostV1 {
        host,
        forks,
        other,
        request,
        ..
    } = &mut fixture;
    let command = forks.command(21, Some(*other))?;
    let before = admitted_fork_rows(&path)?;
    let lock = rusqlite::Connection::open(&path)?;
    lock.execute_batch("BEGIN IMMEDIATE")?;
    assert_eq!(
        forks.execute(host, &command),
        Err(pos_core::ForkAdmissionErrorV1::StorageIndeterminate)
    );
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    lock.execute_batch("ROLLBACK")?;
    drop(lock);
    assert_eq!(admitted_fork_rows(&path)?, before);
    assert_eq!(
        forks.recover(host, 21)?,
        Err(pos_core::ForkAdmissionErrorV1::OperationMissing)
    );
    let mut commands = test_stage("open post-lock sender", host.command_sender())?;
    assert_eq!(
        test_stage(
            "freeze after the lock",
            commands.freeze_access(*request, &freeze_transition()),
        )?
        .lifecycle(),
        ErasureLifecycleV1::AccessFrozen
    );
    assert!(matches!(
        forks.execute(host, &command),
        Ok(pos_core::ForkAdmissionOperationResultV1::Fork(_))
    ));
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    Ok(())
}

/// A definite pre-write failure inside the admitted-Fork transaction: the
/// geographic-marker read fails before any write and the transaction rolls
/// back, so the host reports `StorageIndeterminate` without poisoning.
#[test]
fn sqlite_host_stays_ready_after_a_rolled_back_marker_read_failure(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory
        .path()
        .join("admitted-fork-marker.db")
        .to_string_lossy()
        .into_owned();
    let mut fixture = admitted_fork_host(StoreConfig::Sqlite { path: path.clone() })?;
    let AdmittedForkHostV1 {
        host, forks, other, ..
    } = &mut fixture;
    let command = forks.command(22, Some(*other))?;
    let before = admitted_fork_rows(&path)?;
    rusqlite::Connection::open(&path)?.execute_batch("DROP TABLE geographic_presence")?;
    assert_eq!(
        forks.execute(host, &command),
        Err(pos_core::ForkAdmissionErrorV1::StorageIndeterminate)
    );
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    assert_eq!(admitted_fork_rows(&path)?, before);
    assert_eq!(
        forks.recover(host, 22)?,
        Err(pos_core::ForkAdmissionErrorV1::OperationMissing)
    );
    Ok(())
}

type DeliveryResult =
    Result<pos_store::ForkDeliveryExecutionV1, pos_store::ForkDeliveryJournalErrorV1>;

impl HostForkAuthority {
    fn claim_delivery(
        &self,
        host: &mut ErasureExecutionHostV1,
        kind: pos_core::ForkAdmissionOperationKindV1,
        operation: u8,
    ) -> Result<pos_store::ForkDeliveryClaimV1, Box<dyn std::error::Error>> {
        let request = operation
            .checked_add(100)
            .ok_or("delivery request seed overflows u8")?;
        let tuple = pos_store::ForkDeliveryTupleV1::new(
            pos_core::Hash::from_bytes([request; 32]),
            kind,
            pos_core::Hash::from_bytes([operation; 32]),
        )?;
        match host.claim_fork_delivery(&self.session, tuple)? {
            pos_store::ForkDeliveryClaimOutcomeV1::Owner(claim) => Ok(claim),
            outcome => Err(format!("unexpected delivery claim {outcome:?}").into()),
        }
    }

    fn deliver(
        &self,
        host: &mut ErasureExecutionHostV1,
        claim: pos_store::ForkDeliveryClaimV1,
        command: &pos_core::ForkAdmissionHostCommandV1,
    ) -> DeliveryResult {
        host.execute_claimed_fork_delivery(&self.session, &self.policy, claim, command)
    }

    /// A host-signed FRP1 for one operation of `kind`.
    fn delivery_proof(
        &self,
        kind: pos_core::ForkAdmissionOperationKindV1,
        operation: u8,
    ) -> Result<pos_core::ForkAdmissionRecoveryProofV1, Box<dyn std::error::Error>> {
        use ciborium::value::Value;
        let recovery = cbor(&Value::Array(vec![
            Value::Text("FRC1".to_owned()),
            Value::Integer(1.into()),
            Value::Bytes(self.store_id.as_bytes().to_vec()),
            Value::Bytes(self.session.identity().as_bytes().to_vec()),
            Value::Integer(kind.wire().into()),
            Value::Bytes(vec![operation; 32]),
        ]))?;
        Ok(pos_core::ForkAdmissionRecoveryProofV1::from_canonical_cbor(
            &cbor(&Value::Array(vec![
                Value::Text("FRP1".to_owned()),
                Value::Integer(1.into()),
                Value::Bytes(recovery.clone()),
                Value::Bytes(self.signer.sign_recovery(&recovery)?.as_bytes().to_vec()),
            ]))?,
        )?)
    }

    /// The journal state of one tuple observed through a fresh claim, which
    /// is cancelled again when the tuple was absent.
    fn delivery_state(
        &self,
        host: &mut ErasureExecutionHostV1,
        tuple: pos_store::ForkDeliveryTupleV1,
    ) -> Result<String, Box<dyn std::error::Error>> {
        Ok(match host.claim_fork_delivery(&self.session, tuple)? {
            pos_store::ForkDeliveryClaimOutcomeV1::Owner(fresh) => {
                host.cancel_pending_fork_delivery(&self.session, fresh)?;
                "absent".to_owned()
            }
            pos_store::ForkDeliveryClaimOutcomeV1::Busy => "pending".to_owned(),
            pos_store::ForkDeliveryClaimOutcomeV1::Reconcile(_, state) => format!("{state:?}"),
        })
    }
}

fn delivered_fork(
    result: DeliveryResult,
) -> Result<pos_core::ForkAdmissionReceiptV1, Box<dyn std::error::Error>> {
    match result {
        Ok(pos_store::ForkDeliveryExecutionV1::Committed(committed)) => {
            admitted_receipt(Ok(*committed))
        }
        other => Err(format!("expected a committed delivery, got {other:?}").into()),
    }
}

/// The delivery lifecycle through the host's journal forwarding methods:
/// commit, Delivered, recovery, purge, and startup reconciliation.
fn assert_host_delivery_lifecycle(
    fixture: &mut AdmittedForkHostV1,
) -> Result<pos_core::ForkAdmissionReceiptV1, Box<dyn std::error::Error>> {
    let AdmittedForkHostV1 {
        host,
        authority,
        forks,
        parent,
        ..
    } = fixture;
    let fork = pos_core::ForkAdmissionOperationKindV1::Fork;
    let claim = forks.claim_delivery(host, fork, 31)?;
    let receipt = delivered_fork(forks.deliver(host, claim, &forks.command(31, Some(*parent))?))?;
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    test_stage(
        "classify delivered child",
        authority.set_timeline_unaffected(receipt.child_id),
    )?;
    assert_eq!(forks.delivery_state(host, claim.tuple)?, "Uncertain");
    host.mark_fork_delivery_uncertain(&forks.session, claim)?;
    host.mark_fork_delivery_delivered(&forks.session, claim)?;
    assert_eq!(forks.delivery_state(host, claim.tuple)?, "Delivered");
    let principal = pos_core::fork_authentication::principal_digest_v1(
        &pos_core::PrincipalRefV1::try_new([4; 16], "test.local")?,
    )?;
    let proof = forks.delivery_proof(fork, 31)?;
    assert_eq!(
        host.recover_fork_delivery(&forks.session, claim.tuple, &proof, principal)?,
        pos_core::ForkAdmissionOperationResultV1::Fork(receipt)
    );
    assert!(host
        .reconcile_fork_delivery_journal(&forks.session)?
        .is_empty());
    host.purge_expired_fork_delivery(&forks.session, claim.tuple)?;
    assert_eq!(forks.delivery_state(host, claim.tuple)?, "absent");

    // An abandoned Pending claim with no FAC1 is released at startup.
    let abandoned = forks.claim_delivery(host, fork, 32)?;
    assert_eq!(
        host.reconcile_fork_delivery_journal(&forks.session)?,
        vec![abandoned.tuple]
    );
    let proof = forks.delivery_proof(fork, 32)?;
    assert_eq!(
        host.reconcile_fork_delivery_startup(&forks.session, abandoned.tuple, &proof)?,
        pos_store::ForkDeliveryStartupOutcomeV1::ReleasedPending
    );
    Ok(receipt)
}

fn assert_host_delivery_contract(config: StoreConfig) -> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = admitted_fork_host(config)?;
    assert_host_delivery_lifecycle(&mut fixture)?;
    let AdmittedForkHostV1 {
        host,
        authority,
        forks,
        parent,
        other,
        request,
    } = &mut fixture;
    let fork = pos_core::ForkAdmissionOperationKindV1::Fork;
    let mut commands = test_stage("open delivery freeze sender", host.command_sender())?;
    test_stage(
        "freeze delivery request",
        commands.freeze_access(*request, &freeze_transition()),
    )?;

    let contained = forks.claim_delivery(host, fork, 33)?;
    assert_eq!(
        forks.deliver(host, contained, &forks.command(33, Some(*parent))?),
        Ok(pos_store::ForkDeliveryExecutionV1::Rejected(
            pos_core::ForkAdmissionErrorV1::ParentErasureContained
        ))
    );
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    assert_eq!(forks.delivery_state(host, contained.tuple)?, "absent");

    let owner = forks.claim_delivery(
        host,
        pos_core::ForkAdmissionOperationKindV1::PrincipalOwner,
        34,
    )?;
    assert!(matches!(
        forks.deliver(host, owner, &forks.command(34, None)?),
        Ok(pos_store::ForkDeliveryExecutionV1::Committed(_))
    ));

    authority.deny_topology.store(true, Ordering::Release);
    let unpublished = forks.claim_delivery(host, fork, 35)?;
    assert_eq!(
        forks.deliver(host, unpublished, &forks.command(35, Some(*other))?),
        Ok(pos_store::ForkDeliveryExecutionV1::Uncertain)
    );
    assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
    assert_eq!(forks.delivery_state(host, unpublished.tuple)?, "Uncertain");
    let principal = pos_core::fork_authentication::principal_digest_v1(
        &pos_core::PrincipalRefV1::try_new([4; 16], "test.local")?,
    )?;
    let proof = forks.delivery_proof(fork, 35)?;
    assert!(matches!(
        host.recover_fork_delivery(&forks.session, unpublished.tuple, &proof, principal)?,
        pos_core::ForkAdmissionOperationResultV1::Fork(_)
    ));

    let closed = forks.claim_delivery(host, fork, 36)?;
    assert_eq!(
        forks.deliver(host, closed, &forks.command(36, Some(*other))?),
        Ok(pos_store::ForkDeliveryExecutionV1::Rejected(
            pos_core::ForkAdmissionErrorV1::ErasureContainmentUnavailable
        ))
    );
    assert_eq!(forks.delivery_state(host, closed.tuple)?, "absent");
    authority.deny_topology.store(false, Ordering::Release);
    Ok(())
}

#[test]
fn memory_host_delivers_claimed_forks_through_the_transition(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_host_delivery_contract(StoreConfig::Memory)
}

#[test]
fn sqlite_host_delivers_claimed_forks_through_the_transition(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory
        .path()
        .join("claimed-delivery-host.db")
        .to_string_lossy()
        .into_owned();
    assert_host_delivery_contract(StoreConfig::Sqlite { path })
}

/// Every authority call reads the store snapshot of its moment: a later call
/// sees the request heads committed before it, calls with no write between
/// them see one generation, and the identified-Fork calls made outside the
/// coordinator port read the same snapshot evidence.
#[test]
fn authority_calls_read_the_current_store_snapshot() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("authority-view.sqlite3");
    let path = path
        .to_str()
        .ok_or("temporary database path is not UTF-8")?;
    let identity = pos_core::Hash::from_bytes([7; 32]);
    {
        let mut store = pos_store::sqlite::SqliteStore::open(path)?;
        pos_core::ErasureInventoryPersistencePortV1::init_erasure_store_identity(
            &mut store, identity,
        )?;
    }
    let authority = Arc::new(TestAuthority::default());
    let authority_plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
    let mut host = test_stage(
        "open view host",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path.to_owned(),
            },
            authority_plugin,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let parent = create_lifecycle_fork_parent(&mut host, &authority)?;
    let request = test_stage("construct view request", persistence_request())?;
    submit_authorize_freeze(&mut host, request)?;
    authority.allow_post_freeze();
    add_lifecycle_fork_scope(&mut host, parent)?;

    let records = authority.view_records();
    let first = |method: &str| {
        records
            .iter()
            .find(|record| record.method == method)
            .copied()
            .ok_or("missing authority call")
    };
    let submitted = first("authenticate")?;
    let authorized = first("admit_authorization")?;
    let frozen = first("admit_atomic_freeze")?;
    let child_scope = first("resolve_fork_child_scope")?;
    let extension = first("resolve_fork_scope_extension")?;
    assert_eq!(submitted.request_count, 0);
    assert_eq!(authorized.request_count, 1);
    assert_ne!(submitted.generation, authorized.generation);
    assert_eq!(frozen.request_count, 1);
    assert_ne!(authorized.generation, frozen.generation);
    assert_eq!(child_scope.request_count, 1);
    assert_eq!(child_scope.generation, extension.generation);
    assert!(records
        .iter()
        .all(|record| record.store_identity == Some(identity)));

    // Reading every member of a view over the committed request changes no
    // durable record: both snapshots and the request's ERCRP1 bytes are
    // byte-identical afterwards.
    let request_reference =
        test_stage("construct view request", persistence_request())?.reference();
    let mut peer = pos_store::sqlite::SqliteStore::open(path)?;
    let limits = ErasureRecoveryLimitsV1::from_maximum_requests(ERASURE_MAX_INVENTORY_REQUESTS)?;
    let read = |peer: &mut pos_store::sqlite::SqliteStore| -> Result<_, ErasureErrorV1> {
        Ok((
            pos_core::ErasureInventoryPersistencePortV1::erasure_authority_snapshot_with_limits(
                peer,
                limits,
                &[],
            )?,
            pos_core::ErasureInventoryPersistencePortV1::complete_erasure_inventory_snapshot_with_limits(
                peer, limits,
            )?,
            pos_core::ErasurePersistencePortV1::read_manifest(peer, request_reference)?
                .map(|manifest| manifest.canonical_cbor().to_vec()),
        ))
    };
    let before = read(&mut peer)?;
    assert_eq!(before.0.inventory().request_heads().len(), 1);
    assert!(before.2.is_some());
    let view = host.authority_view()?;
    let members = (
        view.snapshot_generation(),
        view.topology().len(),
        view.timeline_meta(parent).copied(),
        view.request_count(),
        view.store_identity(),
    );
    assert_eq!(members.0, before.1.generation());
    assert_eq!(members.3, 1);
    assert_eq!(members.4, Some(identity));
    assert_eq!(read(&mut peer)?, before);
    Ok(())
}
