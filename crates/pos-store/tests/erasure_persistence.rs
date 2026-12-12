//! Backend parity for the raw ERCRP1 manifest/CAS persistence port.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;

use ciborium::value::Value;
use pos_core::erasure::{target_closure_digest, ErasureAuthorizationDecisionV1};
use pos_core::{
    CoreError, ErasureAcknowledgementOutcomeV1, ErasureAcknowledgementProvenanceV1,
    ErasureAcknowledgementV1, ErasureArtifactTransitionV1, ErasureAtomicFreezeAdmissionInputV1,
    ErasureAtomicFreezeAdmissionV1, ErasureAtomicFreezeResultV1, ErasureAttemptQuotaReservationV1,
    ErasureContainmentGateV1, ErasureCoordinatorPortV1, ErasureCoordinatorStateMachineV1,
    ErasureDestructionCommandV1, ErasureErrorV1, ErasureForkAdmissionInputV1,
    ErasureForkPersistencePortV1, ErasureForkRecoveryProofV1, ErasureFreezeAdmissionEvidenceV1,
    ErasureFreezeAuthorizationEvidenceV1, ErasureFreezeAuthorizationVerifierV1,
    ErasureIndexInsertV1, ErasureInventoryCategoryV1, ErasureInventoryObservationV1,
    ErasureInventoryPersistencePortV1, ErasureInventoryResultV1, ErasureLifecycleV1,
    ErasureObligationSetInputV1, ErasureObligationSetV1, ErasureObligationV1,
    ErasurePersistenceInventorySnapshotV1, ErasurePersistencePortV1, ErasureReceiptInputV1,
    ErasureReceiptInventoriesV1, ErasureRecoveryAuthorizationVerifierV1, ErasureRecoveryErrorV1,
    ErasureReferenceV1, ErasureReplayClaimV1, ErasureRequestV1, ErasureRequiredTargetV1,
    ErasureRetryAdmissionV1, ErasureScopeCommitmentInputV1, ErasureScopeCommitmentV1,
    ErasureScopeExtensionInputV1, ErasureScopeExtensionV1, ErasureScopeV1, ErasureStateResolverV1,
    ErasureStateTransitionV1, ErasureStateV1, ErasureVerifiedInventoryQueryV1,
    ErasureVerifiedInventoryV1, ErasureVerifiedTopologyObservationV1, EventStore, Seq, TimelineId,
    TimelineMeta, TimelineMode, ERASURE_MAX_INVENTORY_REQUESTS, ERASURE_MAX_INVENTORY_TIMELINES,
    ERASURE_MAX_RECOVERY_ERRORS,
};
use pos_store::memory::MemoryStore;
use ulid::Ulid;

#[path = "../../pos-core/tests/support/erasure.rs"]
pub mod erasure_support;

use erasure_support::{
    freeze_evidence_fixture, obligation, persistence_request as request,
    persistence_target as target, reference, retry_admission as fixture_retry_admission,
    FreezeEvidenceFixtureInput, RequestFixtureInput, RetryAdmissionFixture,
};

#[cfg(feature = "sqlite")]
use pos_store::sqlite::{SqliteStore, SqliteStoreOpenOptionsV1};

#[cfg(all(target_os = "linux", feature = "test-support"))]
#[path = "erasure_persistence/fence_ready.rs"]
mod fence_ready;

#[cfg(all(target_os = "linux", feature = "test-support"))]
#[path = "erasure_persistence/fence_reconcile.rs"]
mod fence_reconcile;

#[cfg(all(target_os = "linux", feature = "test-support"))]
#[path = "erasure_persistence/fence_writers.rs"]
mod fence_writers;

fn admission(
    request: ErasureReferenceV1,
    target: ErasureRequiredTargetV1,
) -> Result<ErasureRetryAdmissionV1, ErasureErrorV1> {
    let obligation = obligation(request, target)?;
    fixture_retry_admission(RetryAdmissionFixture {
        request,
        attempt_ordinal: 0,
        source_receipt: None,
        obligations: std::slice::from_ref(&obligation),
        policy: reference(6),
        trust: reference(8),
        admitted_position: 11,
        deadline_position: 20,
        authorization_provenance: reference(12),
    })
}

const fn inventory(target: ErasureRequiredTargetV1) -> ErasureInventoryResultV1 {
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

const fn transition() -> ErasureStateTransitionV1 {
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

struct Host<S> {
    store: Rc<RefCell<S>>,
    targets: Vec<ErasureRequiredTargetV1>,
    topology_override: Option<(ErasureReferenceV1, ErasureReferenceV1)>,
    verify_exact_retry: bool,
    fail_read_object: bool,
    manifest_sequence: Option<Rc<RefCell<VecDeque<pos_core::StoredErasureManifestV1>>>>,
}

type RetainedEffect = (ErasureReferenceV1, pos_core::ErasureCasEffectV1);
type CompletedErasure<S> = (Rc<RefCell<S>>, ErasureRequestV1, Vec<RetainedEffect>);
type PreparedFork<S> = (
    Rc<RefCell<S>>,
    Arc<ErasureContainmentGateV1>,
    ErasureReferenceV1,
    TimelineId,
    pos_core::PreparedErasureForkBatchV1,
);

fn bind_test_gate<S: EventStore>(
    store: &mut S,
) -> Result<Arc<ErasureContainmentGateV1>, Box<dyn std::error::Error>> {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    store.bind_erasure_gate(Arc::clone(&gate))?;
    Ok(gate)
}

fn assert_host_managed_topology_requires_verified_transitions<S: EventStore>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let existing = store.create_timeline("topology-guard-existing")?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_fail_closed()))?;

    assert!(matches!(
        store.create_timeline("topology-guard-root"),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    assert!(matches!(
        store.create_timeline_with_meta(TimelineMeta::root("topology-guard-import")),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    assert!(matches!(
        store.fork(existing.id(), Seq::ZERO, "topology-guard-fork"),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    assert!(matches!(
        store.delete_timeline(existing.id()),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    assert!(matches!(
        store.import_committed(TimelineMeta::root("topology-guard-committed"), &[]),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    Ok(())
}

#[test]
fn memory_host_managed_topology_requires_verified_transitions(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_host_managed_topology_requires_verified_transitions(MemoryStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_host_managed_topology_requires_verified_transitions(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_host_managed_topology_requires_verified_transitions(SqliteStore::open_in_memory()?)
}

fn assert_poisoned_bound_gate_rejects_registry_write<S: EventStore>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let gate = bind_test_gate(&mut store)?;
    assert_eq!(store.load_key_registry()?, None);
    gate.poison();
    assert!(matches!(
        store.save_key_registry(&pos_core::KeyRegistryStateV1::new()),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    assert_eq!(store.load_key_registry()?, None);
    Ok(())
}

#[test]
fn memory_poisoned_bound_gate_rejects_registry_write() -> Result<(), Box<dyn std::error::Error>> {
    assert_poisoned_bound_gate_rejects_registry_write(MemoryStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_poisoned_bound_gate_rejects_registry_write() -> Result<(), Box<dyn std::error::Error>> {
    assert_poisoned_bound_gate_rejects_registry_write(SqliteStore::open_in_memory()?)
}

fn assert_direct_erasure_cas_invalidates_bound_inventory<S>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>>
where
    S: EventStore + ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1,
{
    let timeline = store.create_timeline("direct-erasure-cas")?.id();
    let gate = Arc::new(ErasureContainmentGateV1::new_fail_closed());
    store.bind_erasure_gate(Arc::clone(&gate))?;

    let limits = pos_core::ErasureRecoveryLimitsV1::compiled_maximum();
    let snapshot = store.complete_erasure_inventory_snapshot_with_limits(limits)?;
    let mut query = pos_core::ErasureVerifiedEmptyInventoryQueryV1::new(snapshot);
    let inventory = query.verified_inventory_with_limits(limits)?;
    let generation = gate.install_verified_inventory(Arc::new(inventory), limits)?;
    assert_eq!(
        store.get_timeline(timeline)?.map(|head| head.id()),
        Some(timeline)
    );

    let shared = Rc::new(RefCell::new(store));
    let request = request()?;
    let mut coordinator = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::clone(&shared),
            targets: Vec::new(),
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    coordinator.submit(request.clone(), request.provenance())?;

    assert_eq!(gate.inventory_generation(), Ok(generation));
    assert!(matches!(
        shared.borrow_mut().append(timeline, &[]),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    assert!(matches!(
        shared
            .borrow_mut()
            .save_key_registry(&pos_core::KeyRegistryStateV1::new()),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    assert!(matches!(
        shared.borrow().get_timeline(timeline),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    Ok(())
}

#[test]
fn memory_direct_erasure_cas_invalidates_bound_inventory() -> Result<(), Box<dyn std::error::Error>>
{
    assert_direct_erasure_cas_invalidates_bound_inventory(MemoryStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_direct_erasure_cas_invalidates_bound_inventory() -> Result<(), Box<dyn std::error::Error>>
{
    assert_direct_erasure_cas_invalidates_bound_inventory(SqliteStore::open_in_memory()?)
}

fn recover_fork_admission<S: ErasureForkPersistencePortV1>(
    store: &mut S,
    operation: ErasureReferenceV1,
    successor_inventory: &ErasureVerifiedInventoryV1,
) -> Result<Option<pos_core::ErasureForkRecoveryV1>, ErasureErrorV1> {
    ErasureForkPersistencePortV1::recover_fork_admission(store, operation, successor_inventory)
}

fn verified_empty_inventory(
    maximum_requests: usize,
) -> Result<ErasureVerifiedInventoryV1, ErasureErrorV1> {
    let snapshot =
        ErasurePersistenceInventorySnapshotV1::new(Vec::new(), Vec::new(), maximum_requests)?;
    pos_core::ErasureVerifiedEmptyInventoryQueryV1::new(snapshot)
        .verified_inventory(maximum_requests)
}

fn commit_fork_admission_with(
    gate: &Arc<ErasureContainmentGateV1>,
    admission: &pos_core::PreparedErasureForkBatchV1,
    candidate: &ErasureVerifiedInventoryV1,
    mut commit: impl FnMut(
        &pos_core::ErasureTopologyTransitionPermitV1,
        pos_core::PreparedErasureForkBatchV1,
    ) -> Result<pos_core::ErasureCasOutcomeV1, ErasureErrorV1>,
) -> Result<pos_core::ErasureCasOutcomeV1, ErasureErrorV1> {
    let candidate = candidate.clone();
    let mut transition_error = None;
    let mut transition = |permit: &pos_core::ErasureTopologyTransitionPermitV1| match commit(
        permit,
        admission.clone(),
    ) {
        Ok(outcome) => Ok((candidate.clone(), outcome)),
        Err(error) => {
            transition_error = Some(error);
            Err(error)
        }
    };
    let publication = gate.install_from_verified_inventory_transition(&mut transition);
    transition_error.map_or_else(
        || {
            publication
                .map(|(_, outcome)| outcome)
                .map_err(|_| ErasureErrorV1::ProvenanceMissing)
        },
        Err,
    )
}

fn commit_fork_admission<S>(
    shared: &Rc<RefCell<S>>,
    gate: &Arc<ErasureContainmentGateV1>,
    admission: &pos_core::PreparedErasureForkBatchV1,
) -> Result<pos_core::ErasureCasOutcomeV1, ErasureErrorV1>
where
    S: ErasureForkPersistencePortV1,
{
    commit_fork_admission_with(
        gate,
        admission,
        admission.successor_inventory(),
        |permit, batch| shared.borrow_mut().commit_fork_admission(permit, batch),
    )
}

fn commit_fork_admission_direct<S>(
    store: &mut S,
    gate: &Arc<ErasureContainmentGateV1>,
    admission: &pos_core::PreparedErasureForkBatchV1,
) -> Result<pos_core::ErasureCasOutcomeV1, ErasureErrorV1>
where
    S: ErasureForkPersistencePortV1,
{
    commit_fork_admission_with(
        gate,
        admission,
        admission.successor_inventory(),
        |permit, batch| store.commit_fork_admission(permit, batch),
    )
}

impl<S: ErasurePersistencePortV1> ErasureStateResolverV1 for Host<S> {
    fn resolve_state(
        &self,
        digest: ErasureReferenceV1,
    ) -> Result<Option<ErasureStateV1>, ErasureErrorV1> {
        self.store.borrow().resolve_state(digest)
    }
}

impl<S: ErasurePersistencePortV1> ErasurePersistencePortV1 for Host<S> {
    fn read_manifest(
        &self,
        request: ErasureReferenceV1,
    ) -> Result<Option<pos_core::StoredErasureManifestV1>, ErasureErrorV1> {
        if let Some(sequence) = &self.manifest_sequence {
            if let Some(manifest) = sequence.borrow_mut().pop_front() {
                return Ok(Some(manifest));
            }
        }
        self.store.borrow().read_manifest(request)
    }

    fn read_object(&self, reference: ErasureReferenceV1) -> Result<Vec<u8>, ErasureErrorV1> {
        if self.fail_read_object {
            return Err(ErasureErrorV1::ProvenanceMissing);
        }
        self.store.borrow().read_object(reference)
    }

    crate::impl_erasure_persistence_forwarding!();

    fn compare_and_swap(
        &mut self,
        mutation: pos_core::PreparedErasureCasV1,
    ) -> Result<pos_core::ErasureCasOutcomeV1, ErasureErrorV1> {
        let retry = self.verify_exact_retry.then_some(mutation.clone());
        let outcome = self.store.borrow_mut().compare_and_swap(mutation)?;
        if let Some(retry) = retry {
            let retry_outcome = self.store.borrow_mut().compare_and_swap(retry)?;
            if retry_outcome != pos_core::ErasureCasOutcomeV1::ExactRetry {
                return Err(ErasureErrorV1::PolicyConflict);
            }
        }
        Ok(outcome)
    }
}

impl<S: ErasurePersistencePortV1> ErasureFreezeAuthorizationVerifierV1 for Host<S> {
    fn validate_freeze_authorization(
        &self,
        admission: &ErasureFreezeAdmissionEvidenceV1,
        authorization: &ErasureFreezeAuthorizationEvidenceV1,
    ) -> Result<(), ErasureErrorV1> {
        authorization.verify_admission_body_binding(admission)
    }
}

impl<S: ErasurePersistencePortV1> ErasureRecoveryAuthorizationVerifierV1 for Host<S> {
    fn validate_scope_extension(
        &self,
        _extension: &ErasureScopeExtensionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_administrative_resolution(
        &self,
        _resolution: &pos_core::ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_attempt_admission(
        &self,
        _request: &pos_core::ErasureRequestV1,
        _admission: &pos_core::ErasureRetryAdmissionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_acknowledgement(
        &self,
        _acknowledgement: &pos_core::ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_receipt(
        &self,
        _attempt: &pos_core::ErasureRetryAdmissionV1,
        _receipt: &pos_core::ErasureReceiptV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }
}

impl<S: ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1> ErasureCoordinatorPortV1
    for Host<S>
{
    fn complete_erasure_inventory_observation(
        &self,
        maximum_requests: usize,
    ) -> Result<ErasureInventoryObservationV1, ErasureErrorV1> {
        let snapshot = self
            .store
            .borrow_mut()
            .complete_erasure_inventory_snapshot(maximum_requests)?;
        let request_heads = snapshot.request_heads().to_vec();
        let topology = snapshot.topology().to_vec();
        let request_topology = request_heads
            .iter()
            .map(|(request, manifest)| {
                let resolver = Self {
                    store: Rc::clone(&self.store),
                    targets: self.targets.clone(),
                    topology_override: self.topology_override,
                    verify_exact_retry: false,
                    fail_read_object: false,
                    manifest_sequence: None,
                };
                let mut coordinator =
                    ErasureCoordinatorStateMachineV1::new(resolver, reference(30));
                let state = coordinator
                    .verified_state(*request)?
                    .ok_or(ErasureErrorV1::ProvenanceMissing)?;
                if state.manifest_digest() != *manifest {
                    return Err(ErasureErrorV1::ProvenanceMissing);
                }
                let mut bindings = Vec::new();
                if let Some(scope) = state.scope() {
                    let member = scope
                        .scope_members()
                        .first()
                        .copied()
                        .ok_or(ErasureErrorV1::ProvenanceMissing)?;
                    bindings.extend(
                        scope
                            .scope_timeline_ids()
                            .iter()
                            .map(|timeline| (*timeline, member)),
                    );
                }
                bindings.extend(
                    state
                        .scope_extensions()
                        .iter()
                        .map(|extension| (extension.child_timeline(), extension.fork())),
                );
                let unaffected = topology
                    .iter()
                    .filter(|timeline| !bindings.iter().any(|(affected, _)| affected == *timeline))
                    .copied()
                    .collect();
                Ok((
                    *request,
                    ErasureVerifiedTopologyObservationV1::new(*manifest, bindings, unaffected),
                ))
            })
            .collect::<Result<Vec<_>, ErasureErrorV1>>()?;
        Ok(ErasureInventoryObservationV1::new(
            request_heads,
            topology,
            request_topology,
        ))
    }

    fn verified_topology_observation(
        &self,
        _request: ErasureReferenceV1,
        _manifest_digest: ErasureReferenceV1,
    ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
        Ok(None)
    }

    fn authenticate(&self, _request: &ErasureRequestV1) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn admit_authorization(
        &self,
        _request: ErasureReferenceV1,
        _provenance: ErasureReferenceV1,
        _decision: ErasureAuthorizationDecisionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn admit_corrected_submission(
        &self,
        _request: &ErasureRequestV1,
        _correction: &pos_core::ErasureCorrectionProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn admit_atomic_freeze(
        &self,
        request: ErasureReferenceV1,
        requested: &ErasureStateTransitionV1,
    ) -> Result<ErasureAtomicFreezeResultV1, ErasureErrorV1> {
        let mut targets = self.targets.clone();
        targets.sort_unstable();
        let mut obligations = targets
            .iter()
            .copied()
            .map(|target| obligation(request, target))
            .collect::<Result<Vec<_>, _>>()?;
        obligations.sort_unstable_by_key(ErasureObligationV1::reference);
        let obligation_set = ErasureObligationSetV1::new(ErasureObligationSetInputV1 {
            request,
            obligations: obligations
                .iter()
                .map(ErasureObligationV1::reference)
                .collect(),
            policy: reference(6),
            trust: reference(8),
        })?;
        let scope_members = self
            .topology_override
            .filter(|(overridden_request, _)| *overridden_request == request)
            .map_or_else(|| vec![reference(9)], |(_, member)| vec![member]);
        let topology = self
            .store
            .borrow_mut()
            .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?
            .topology()
            .to_vec();
        let scope_timeline_ids = if self
            .topology_override
            .is_some_and(|(overridden_request, _)| overridden_request == request)
        {
            Vec::new()
        } else {
            topology.first().copied().into_iter().collect()
        };
        let scope = ErasureScopeCommitmentInputV1 {
            request,
            scope_members,
            scope_timeline_ids,
            target_closure: target_closure_digest(&targets),
            lineage_rule: Some(reference(100)),
        };
        let scope_reference = ErasureScopeCommitmentV1::new(scope.clone())?.reference();
        let evidence = requested.provenance.digest();
        let freeze_position = requested.freeze_position.unwrap_or(10);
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
        ErasureAtomicFreezeAdmissionV1::new(ErasureAtomicFreezeAdmissionInputV1 {
            targets,
            scope,
            obligations,
            obligation_set,
            freeze_position,
            freeze_admission_evidence,
            freeze_authorization_evidence,
        })
        .map(Box::new)
        .map(ErasureAtomicFreezeResultV1::Admitted)
    }

    fn admit_scope_extension(
        &self,
        _extension: &ErasureScopeExtensionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn admit_fork_scope_extension(
        &self,
        _extension: &ErasureScopeExtensionV1,
        _input: &ErasureForkAdmissionInputV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn admit_administrative_resolution(
        &self,
        _resolution: &pos_core::ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn dispatch_destruction(
        &self,
        _request: ErasureReferenceV1,
        _commands: &[ErasureDestructionCommandV1],
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn admit_attempt(
        &self,
        admission: &ErasureRetryAdmissionV1,
    ) -> Result<ErasureAttemptQuotaReservationV1, ErasureErrorV1> {
        Ok(ErasureAttemptQuotaReservationV1::new(
            admission.reference(),
            admission.reference(),
        ))
    }

    fn admit_acknowledgement(
        &self,
        _acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn admit_receipt(&self, _input: &ErasureReceiptInputV1) -> Result<(), ErasureErrorV1> {
        Ok(())
    }
}

fn complete<S: ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1>(
    store: S,
) -> Result<CompletedErasure<S>, ErasureErrorV1> {
    complete_with_retry_validation(store, false)
}

fn complete_with_retry_validation<
    S: ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1,
>(
    store: S,
    verify_exact_retry: bool,
) -> Result<CompletedErasure<S>, ErasureErrorV1> {
    let shared = Rc::new(RefCell::new(store));
    let request = request()?;
    let target = target();
    let mut coordinator = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::clone(&shared),
            targets: vec![target],
            topology_override: None,
            verify_exact_retry,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    coordinator.submit(request.clone(), request.provenance())?;
    coordinator.authorize(request.reference(), reference(31))?;
    coordinator.freeze_inventory(request.reference(), &transition())?;
    let admission = admission(request.reference(), target)?;
    coordinator.dispatch_attempt(request.reference(), &admission)?;
    let mut effects = vec![retained_effect(&shared, request.reference())?];
    assert_eq!(
        effects[0].1,
        pos_core::ErasureCasEffectV1::AttemptAdmission {
            reservation: ErasureAttemptQuotaReservationV1::new(
                admission.reference(),
                admission.reference(),
            ),
            commands: vec![ErasureDestructionCommandV1::from_obligation(
                &obligation(request.reference(), target)?,
                admission.reference(),
            )],
        }
    );
    let obligation = obligation(request.reference(), target)?;
    coordinator.acknowledge(
        request.reference(),
        ErasureAcknowledgementV1 {
            obligation: obligation.reference(),
            target,
            owner: target.replica_id,
            evidence: reference(32),
            outcome: ErasureAcknowledgementOutcomeV1::Acknowledged,
        },
    )?;
    effects.push(retained_effect(&shared, request.reference())?);
    assert!(matches!(
        &effects[1].1,
        pos_core::ErasureCasEffectV1::AcknowledgementAdmission { .. }
    ));
    let receipt = coordinator.finalize(
        request.reference(),
        ErasureReceiptInputV1 {
            request: reference(0),
            terminal_state: reference(0),
            coordinator: reference(0),
            lifecycle: ErasureLifecycleV1::Complete,
            freeze_position: 10,
            acknowledgements: Vec::new(),
            frozen_targets: vec![target],
            pending_owners: Vec::new(),
            failed_owners: Vec::new(),
            inventories: ErasureReceiptInventoriesV1 {
                artifacts: vec![inventory(target)],
                keys: Vec::new(),
                replicas: Vec::new(),
                backups: Vec::new(),
            },
            replay_claim: ErasureReplayClaimV1::StructuralOnly,
            policy: reference(0),
            trust: reference(0),
            provenance: reference(0),
            issue_position: 21,
            signature: reference(33),
            receipt_digest: reference(0),
        },
    )?;
    effects.push(retained_effect(&shared, request.reference())?);
    assert_eq!(
        effects[2].1,
        pos_core::ErasureCasEffectV1::ReceiptAdmission {
            receipt: receipt.receipt_digest(),
        }
    );
    Ok((shared, request, effects))
}

fn retained_effect<S: ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1>(
    store: &Rc<RefCell<S>>,
    request: ErasureReferenceV1,
) -> Result<RetainedEffect, ErasureErrorV1> {
    let store = store.borrow();
    let manifest = store
        .read_manifest(request)?
        .ok_or(ErasureErrorV1::ProvenanceMissing)?
        .digest();
    let effect = store.read_effect(manifest)?;
    if let Some(subject) = effect.subject() {
        if store.effect_manifest(subject)? != Some(manifest) {
            return Err(ErasureErrorV1::ProvenanceMissing);
        }
    }
    Ok((manifest, effect))
}

fn assert_raw_backend<S: ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1>(
    store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let (shared, request, _) = complete(store)?;
    let backend = shared.borrow();
    let manifest = backend
        .read_manifest(request.reference())?
        .ok_or(ErasureErrorV1::ProvenanceMissing)?;
    assert!(!manifest.canonical_cbor().is_empty());
    assert_eq!(backend.attempt_index_count(request.reference())?, 1);
    assert!(backend.attempt_page_ref(request.reference(), 0)?.is_some());
    assert!(backend.read_object(request.reference()).is_ok());
    drop(backend);

    let mut restarted = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: shared,
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    let provenance = request.provenance();
    let recovered = restarted.submit(request, provenance)?;
    assert_eq!(recovered.lifecycle(), ErasureLifecycleV1::Complete);
    Ok(())
}

/// The coordinator CAS stores an ERAH1 attempt-history page at its
/// full-bytes content address, the same address `retain_erasure_object`
/// derives (ADR-136 §4a). Retaining the committed bytes again therefore
/// lands on the committed object, which must never become a sweep
/// candidate: a startup sweep would otherwise delete committed evidence.
fn assert_committed_attempt_page_is_never_swept<
    S: ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1,
>(
    store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let (shared, request, _) = complete(store)?;
    let mut backend = shared.borrow_mut();
    let page = backend
        .attempt_page_ref(request.reference(), 0)?
        .ok_or(ErasureErrorV1::ProvenanceMissing)?;
    let bytes = backend.read_object(page)?;
    assert_eq!(
        backend.retain_erasure_object(&bytes, pos_core::ERASURE_RETAINED_OBJECT_MAX_BYTES_V1)?,
        page
    );
    assert_eq!(
        backend.sweep_unreferenced_erasure_objects(
            &[pos_core::erasure::ERASURE_ATTEMPT_HISTORY_TAG_V1],
            &[],
            16
        )?,
        0
    );
    assert_eq!(backend.read_object(page)?, bytes);
    drop(backend);
    Ok(())
}

#[test]
fn memory_committed_attempt_page_is_never_swept() -> Result<(), Box<dyn std::error::Error>> {
    assert_committed_attempt_page_is_never_swept(MemoryStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_committed_attempt_page_is_never_swept() -> Result<(), Box<dyn std::error::Error>> {
    assert_committed_attempt_page_is_never_swept(SqliteStore::open_in_memory()?)
}

fn assert_stale_head<S: ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1>(
    store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let shared = Rc::new(RefCell::new(store));
    let request = request()?;
    let mut first = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::clone(&shared),
            targets: Vec::new(),
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    let mut second = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: shared,
            targets: Vec::new(),
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    first.submit(request.clone(), request.provenance())?;
    second.submit(request.clone(), request.provenance())?;
    first.authorize(request.reference(), reference(34))?;
    assert_eq!(
        second.authorize(request.reference(), reference(35)),
        Err(ErasureErrorV1::PolicyConflict)
    );
    Ok(())
}

fn assert_empty_backend<S: ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1>(
    store: &S,
) -> Result<(), Box<dyn std::error::Error>> {
    let missing = reference(250);
    assert_eq!(store.read_manifest(missing)?, None);
    assert_eq!(
        store.read_object(missing),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(
        store.read_effect(missing),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(store.effect_manifest(missing)?, None);
    assert_eq!(store.attempt_page_ref(missing, 0)?, None);
    assert_eq!(store.attempt_index_count(missing)?, 0);
    assert_eq!(store.scope_node_ref(missing, 0)?, None);
    assert_eq!(store.scope_index_count(missing)?, 0);
    assert_eq!(store.administrative_resolution_ref(missing, 0)?, None);
    assert_eq!(store.administrative_resolution_index_count(missing)?, 0);
    assert!(store.recovery_error_refs(missing)?.is_empty());
    Ok(())
}

fn two_request_inventory_generation<S>(
    store: S,
) -> Result<ErasureReferenceV1, Box<dyn std::error::Error>>
where
    S: EventStore + ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1,
{
    let mut store = store;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    for (id, name) in [(1_u128, "first"), (2_u128, "second")] {
        store.create_timeline_with_meta(TimelineMeta {
            id: TimelineId::from_ulid(Ulid::from(id)),
            mode: TimelineMode::Live,
            name: Some(name.to_owned()),
            owner: None,
            fork_point: None,
        })?;
    }
    let shared = Rc::new(RefCell::new(store));
    let first_request = request()?;
    let second_request = overlapping_request()?;
    let required_target = target();
    let _first = frozen_coordinator(Rc::clone(&shared), &first_request, required_target)?;
    let _second = frozen_coordinator(Rc::clone(&shared), &second_request, required_target)?;
    let generation = shared
        .borrow_mut()
        .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?
        .generation();
    Ok(generation)
}

fn prepared_fork<S>(mut store: S) -> Result<PreparedFork<S>, Box<dyn std::error::Error>>
where
    S: EventStore + ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1,
{
    let gate = bind_test_gate(&mut store)?;
    let parent = store.create_timeline("fork-parent")?.id();
    store.append(
        parent,
        &[pos_core::EventDraft::new(
            pos_core::EntityId::new(),
            pos_core::Kind::new("test.fork.parent"),
            pos_core::CanonicalBytes::from_vec(vec![1]),
        )],
    )?;
    let shared = Rc::new(RefCell::new(store));
    let request = request()?;
    let required_target = target();
    let mut coordinator = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::clone(&shared),
            targets: vec![required_target],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    coordinator.submit(request.clone(), request.provenance())?;
    coordinator.authorize(request.reference(), reference(31))?;
    coordinator.freeze_inventory(request.reference(), &transition())?;

    let scope = ErasureScopeCommitmentV1::new(ErasureScopeCommitmentInputV1 {
        request: request.reference(),
        scope_members: vec![reference(9)],
        scope_timeline_ids: vec![parent],
        target_closure: target_closure_digest(&[required_target]),
        lineage_rule: Some(reference(100)),
    })?;
    let child_scope = reference(101);
    let child = TimelineId::new();
    let extension = ErasureScopeExtensionV1::new(ErasureScopeExtensionInputV1 {
        request: request.reference(),
        scope_commitment: scope.reference(),
        fork: child_scope,
        child_timeline: child,
        lineage_rule: reference(100),
        predecessor_extension: None,
        admission_provenance: reference(102),
    })?;
    let generation = shared
        .borrow_mut()
        .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?
        .generation();
    let input = ErasureForkAdmissionInputV1 {
        operation: reference(103),
        expected_inventory_generation: generation,
        child_scope,
        child: TimelineMeta {
            id: child,
            mode: TimelineMode::Historical,
            name: Some("admitted-child".to_owned()),
            owner: Some(pos_core::EntityId::new()),
            fork_point: Some((parent, Seq::from_u64(1))),
        },
    };
    let prepared =
        coordinator.prepare_fork_admission(request.reference(), extension, input.clone())?;
    let inventory = coordinator.verified_inventory(ERASURE_MAX_INVENTORY_REQUESTS)?;
    let prepared = inventory.prepare_fork_batch(input, vec![prepared])?;
    Ok((shared, gate, request.reference(), child, prepared))
}

fn assert_fork_exact_retry_after_later_scope_extension<S>(
    store: S,
) -> Result<(), Box<dyn std::error::Error>>
where
    S: EventStore
        + ErasurePersistencePortV1
        + ErasureInventoryPersistencePortV1
        + ErasureForkPersistencePortV1,
{
    let (shared, gate, request, _, first) = prepared_fork(store)?;
    assert_eq!(
        commit_fork_admission(&shared, &gate, &first)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );

    let mut coordinator = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::clone(&shared),
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    let inventory = coordinator
        .verified_inventory(ERASURE_MAX_INVENTORY_REQUESTS)
        .map_err(|error| std::io::Error::other(format!("later Fork inventory: {error}")))?;
    let parent = first
        .child()
        .fork_point
        .ok_or(ErasureErrorV1::ProvenanceMissing)?
        .0;
    let previous_extension = first
        .admissions()
        .first()
        .ok_or(ErasureErrorV1::ProvenanceMissing)?
        .extension();
    let child = TimelineId::new();
    let extension = ErasureScopeExtensionV1::new(ErasureScopeExtensionInputV1 {
        request,
        scope_commitment: previous_extension.scope_commitment(),
        fork: reference(104),
        child_timeline: child,
        lineage_rule: previous_extension.lineage_rule(),
        predecessor_extension: Some(previous_extension.reference()),
        admission_provenance: reference(105),
    })?;
    let input = ErasureForkAdmissionInputV1 {
        operation: reference(106),
        expected_inventory_generation: inventory.generation(),
        child_scope: reference(104),
        child: TimelineMeta {
            id: child,
            mode: TimelineMode::Historical,
            name: Some("later-admitted-child".to_owned()),
            owner: None,
            fork_point: Some((parent, Seq::ZERO)),
        },
    };
    let later_admission = coordinator
        .prepare_fork_admission(request, extension, input.clone())
        .map_err(|error| std::io::Error::other(format!("later Fork admission: {error}")))?;
    let later = inventory
        .prepare_fork_batch(input, vec![later_admission])
        .map_err(|error| std::io::Error::other(format!("later Fork batch: {error}")))?;
    assert_eq!(
        commit_fork_admission(&shared, &gate, &later)
            .map_err(|error| std::io::Error::other(format!("later Fork commit: {error}")))?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    assert_eq!(
        shared
            .borrow_mut()
            .read_manifest(request)?
            .map(|manifest| manifest.digest()),
        Some(later.admissions()[0].mutation().next_manifest().digest())
    );
    let current_inventory = coordinator
        .verified_inventory(ERASURE_MAX_INVENTORY_REQUESTS)
        .map_err(|error| std::io::Error::other(format!("retry inventory: {error}")))?;
    assert_eq!(
        commit_fork_admission_with(&gate, &first, &current_inventory, |permit, batch| {
            shared.borrow_mut().commit_fork_admission(permit, batch)
        })
        .map_err(|error| std::io::Error::other(format!("original Fork retry: {error}")))?,
        pos_core::ErasureCasOutcomeV1::ExactRetry
    );
    Ok(())
}

fn assert_duplicate_fork_scope_is_rejected<S>(store: S) -> Result<(), Box<dyn std::error::Error>>
where
    S: EventStore
        + ErasurePersistencePortV1
        + ErasureInventoryPersistencePortV1
        + ErasureForkPersistencePortV1,
{
    let (shared, gate, request, _, first) = prepared_fork(store)?;
    assert_eq!(
        commit_fork_admission(&shared, &gate, &first)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    let previous_extension = first
        .admissions()
        .first()
        .ok_or(ErasureErrorV1::ProvenanceMissing)?
        .extension();
    let mut coordinator = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::clone(&shared),
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    let inventory = coordinator.verified_inventory(ERASURE_MAX_INVENTORY_REQUESTS)?;
    let snapshot = shared
        .borrow_mut()
        .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?;
    let parent = *snapshot
        .topology()
        .first()
        .ok_or(ErasureErrorV1::ProvenanceMissing)?;
    let child = TimelineId::new();
    let input = ErasureForkAdmissionInputV1 {
        operation: reference(109),
        expected_inventory_generation: inventory.generation(),
        child_scope: previous_extension.fork(),
        child: TimelineMeta {
            id: child,
            mode: TimelineMode::Historical,
            name: Some("duplicate-scope-child".to_owned()),
            owner: None,
            fork_point: Some((parent, Seq::ZERO)),
        },
    };
    let extension = ErasureScopeExtensionV1::new(ErasureScopeExtensionInputV1 {
        request,
        scope_commitment: previous_extension.scope_commitment(),
        fork: previous_extension.fork(),
        child_timeline: child,
        lineage_rule: previous_extension.lineage_rule(),
        predecessor_extension: Some(previous_extension.reference()),
        admission_provenance: reference(110),
    })?;
    let admission = coordinator.prepare_fork_admission(request, extension, input.clone())?;
    let duplicate = inventory.prepare_fork_batch(input, vec![admission]);
    assert_eq!(duplicate, Err(ErasureErrorV1::PolicyConflict));

    let inventory = coordinator.verified_inventory(ERASURE_MAX_INVENTORY_REQUESTS)?;
    let base_member_child_scope = reference(9);
    let base_member_child = TimelineId::new();
    let base_member_input = ErasureForkAdmissionInputV1 {
        operation: reference(111),
        expected_inventory_generation: inventory.generation(),
        child_scope: base_member_child_scope,
        child: TimelineMeta {
            id: base_member_child,
            mode: TimelineMode::Historical,
            name: Some("base-member-scope-child".to_owned()),
            owner: None,
            fork_point: Some((parent, Seq::ZERO)),
        },
    };
    let base_member_extension = ErasureScopeExtensionV1::new(ErasureScopeExtensionInputV1 {
        request,
        scope_commitment: previous_extension.scope_commitment(),
        fork: base_member_child_scope,
        child_timeline: base_member_child,
        lineage_rule: previous_extension.lineage_rule(),
        predecessor_extension: Some(previous_extension.reference()),
        admission_provenance: reference(112),
    })?;
    let base_member_admission = coordinator.prepare_fork_admission(
        request,
        base_member_extension,
        base_member_input.clone(),
    )?;
    let base_member = inventory.prepare_fork_batch(base_member_input, vec![base_member_admission]);
    assert_eq!(base_member, Err(ErasureErrorV1::PolicyConflict));
    assert_eq!(shared.borrow().scope_index_count(request)?, 1);
    assert_eq!(
        shared
            .borrow_mut()
            .read_manifest(request)?
            .map(|manifest| manifest.digest()),
        Some(first.admissions()[0].mutation().next_manifest().digest())
    );
    assert!(!shared
        .borrow_mut()
        .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?
        .topology()
        .contains(&child));
    Ok(())
}

fn assert_fork_admission_rejects_a_deleted_parent_as_stale<S>(
    store: S,
) -> Result<(), Box<dyn std::error::Error>>
where
    S: EventStore
        + ErasurePersistencePortV1
        + ErasureInventoryPersistencePortV1
        + ErasureForkPersistencePortV1,
{
    let (store, gate, request, child, prepared) = prepared_fork(store)?;
    let (parent, _) = prepared
        .child()
        .fork_point
        .ok_or(ErasureErrorV1::PolicyConflict)?;
    store.borrow_mut().delete_timeline(parent)?;

    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared),
        Err(ErasureErrorV1::StaleGeneration)
    );
    assert_eq!(store.borrow().scope_index_count(request)?, 0);
    let inventory = store
        .borrow_mut()
        .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?;
    assert!(!inventory.topology().contains(&parent));
    assert!(!inventory.topology().contains(&child));
    Ok(())
}

fn assert_fork_admission_exact_retry_rejects_a_deleted_parent<S>(
    store: S,
) -> Result<(), Box<dyn std::error::Error>>
where
    S: EventStore
        + ErasurePersistencePortV1
        + ErasureInventoryPersistencePortV1
        + ErasureForkPersistencePortV1,
{
    let (store, gate, _, child, prepared) = prepared_fork(store)?;
    let (parent, _) = prepared
        .child()
        .fork_point
        .ok_or(ErasureErrorV1::PolicyConflict)?;
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    store.borrow_mut().delete_timeline(child)?;
    store.borrow_mut().delete_timeline(parent)?;

    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared),
        Err(ErasureErrorV1::PolicyConflict)
    );
    Ok(())
}

fn assert_fork_admission_rejects_a_foreign_transition_permit<S>(
    store: S,
) -> Result<(), Box<dyn std::error::Error>>
where
    S: EventStore
        + ErasurePersistencePortV1
        + ErasureInventoryPersistencePortV1
        + ErasureForkPersistencePortV1,
{
    let (shared, _, _, _, prepared) = prepared_fork(store)?;
    let foreign_gate = ErasureContainmentGateV1::new_test_open();
    let successor = prepared.successor_inventory().clone();
    let mut transition = |permit: &pos_core::ErasureTopologyTransitionPermitV1| {
        let outcome = shared
            .borrow_mut()
            .commit_fork_admission(permit, prepared.clone());
        Ok::<_, ErasureErrorV1>((successor.clone(), outcome))
    };
    let (_, outcome) = foreign_gate.install_from_verified_inventory_transition(&mut transition)?;
    assert_eq!(outcome, Err(ErasureErrorV1::ProvenanceMissing));
    Ok(())
}

fn prepare_overlap_admission<S>(
    coordinator: &mut ErasureCoordinatorStateMachineV1<Host<S>>,
    request: ErasureReferenceV1,
    provenance: ErasureReferenceV1,
    required_target: ErasureRequiredTargetV1,
    child_scope: ErasureReferenceV1,
    input: &ErasureForkAdmissionInputV1,
) -> Result<pos_core::PreparedErasureForkAdmissionV1, ErasureErrorV1>
where
    S: ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1,
{
    let scope = ErasureScopeCommitmentV1::new(ErasureScopeCommitmentInputV1 {
        request,
        scope_members: vec![reference(9)],
        scope_timeline_ids: input
            .child
            .fork_point
            .map(|(parent, _)| vec![parent])
            .unwrap_or_default(),
        target_closure: target_closure_digest(&[required_target]),
        lineage_rule: Some(reference(100)),
    })?;
    let extension = ErasureScopeExtensionV1::new(ErasureScopeExtensionInputV1 {
        request,
        scope_commitment: scope.reference(),
        fork: child_scope,
        child_timeline: input.child.id,
        lineage_rule: reference(100),
        predecessor_extension: None,
        admission_provenance: provenance,
    })?;
    coordinator.prepare_fork_admission(request, extension, input.clone())
}

fn frozen_coordinator<S>(
    store: Rc<RefCell<S>>,
    request: &ErasureRequestV1,
    required_target: ErasureRequiredTargetV1,
) -> Result<ErasureCoordinatorStateMachineV1<Host<S>>, ErasureErrorV1>
where
    S: ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1,
{
    frozen_coordinator_with_topology_override(store, request, required_target, None)
}

fn frozen_coordinator_with_topology_override<S>(
    store: Rc<RefCell<S>>,
    request: &ErasureRequestV1,
    required_target: ErasureRequiredTargetV1,
    topology_override: Option<(ErasureReferenceV1, ErasureReferenceV1)>,
) -> Result<ErasureCoordinatorStateMachineV1<Host<S>>, ErasureErrorV1>
where
    S: ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1,
{
    let mut coordinator = ErasureCoordinatorStateMachineV1::new(
        Host {
            store,
            targets: vec![required_target],
            topology_override,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    coordinator.submit(request.clone(), request.provenance())?;
    coordinator.authorize(request.reference(), reference(31))?;
    coordinator.freeze_inventory(request.reference(), &transition())?;
    Ok(coordinator)
}

fn assert_fork_scope_collision_with_unaffected_request_is_admitted<S>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>>
where
    S: EventStore
        + ErasurePersistencePortV1
        + ErasureInventoryPersistencePortV1
        + ErasureForkPersistencePortV1,
{
    let gate = bind_test_gate(&mut store)?;
    let parent = store.create_timeline("fork-collision-parent")?.id();
    store.append(
        parent,
        &[pos_core::EventDraft::new(
            pos_core::EntityId::new(),
            pos_core::Kind::new("test.fork.collision.parent"),
            pos_core::CanonicalBytes::from_vec(vec![1]),
        )],
    )?;
    let shared = Rc::new(RefCell::new(store));
    let affected_request = request()?;
    let unaffected_request = overlapping_request()?;
    let required_target = target();
    let child_scope = reference(113);

    let _affected = frozen_coordinator(Rc::clone(&shared), &affected_request, required_target)?;
    let _unaffected = frozen_coordinator_with_topology_override(
        Rc::clone(&shared),
        &unaffected_request,
        required_target,
        Some((unaffected_request.reference(), child_scope)),
    )?;

    let mut coordinator = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::clone(&shared),
            targets: vec![required_target],
            topology_override: Some((unaffected_request.reference(), child_scope)),
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    let inventory = coordinator.verified_inventory(ERASURE_MAX_INVENTORY_REQUESTS)?;
    let child = TimelineId::new();
    let input = ErasureForkAdmissionInputV1 {
        operation: reference(114),
        expected_inventory_generation: inventory.generation(),
        child_scope,
        child: TimelineMeta {
            id: child,
            mode: TimelineMode::Historical,
            name: Some("colliding-unaffected-child".to_owned()),
            owner: None,
            fork_point: Some((parent, Seq::from_u64(1))),
        },
    };
    let admission = prepare_overlap_admission(
        &mut coordinator,
        affected_request.reference(),
        reference(115),
        required_target,
        child_scope,
        &input,
    )?;

    let batch = inventory.prepare_fork_batch(input, vec![admission])?;
    assert_eq!(batch.admissions().len(), 1);
    let requirements = batch
        .successor_inventory()
        .fork_retry_scope_requirements(parent, child, child_scope)?
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(requirements.len(), 1);
    assert_eq!(
        requirements[0].requirement().request(),
        affected_request.reference()
    );
    assert_eq!(
        commit_fork_admission(&shared, &gate, &batch)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    assert_eq!(
        shared
            .borrow()
            .scope_index_count(affected_request.reference())?,
        1
    );
    assert_eq!(
        shared
            .borrow()
            .scope_index_count(unaffected_request.reference())?,
        0
    );
    assert_eq!(
        commit_fork_admission(&shared, &gate, &batch)?,
        pos_core::ErasureCasOutcomeV1::ExactRetry
    );
    Ok(())
}

fn overlapping_request() -> Result<ErasureRequestV1, ErasureErrorV1> {
    erasure_support::request(RequestFixtureInput {
        request: reference(41),
        subject: reference(42),
        scope: ErasureScopeV1::PrivateSubjectData,
        selectors: vec![reference(43)],
        requester: reference(44),
        authorization: reference(45),
        policy: reference(6),
        request_position: 9,
        horizon_position: 20,
        provenance: reference(47),
    })
}

fn assert_fork_batch_rejections(
    inventory: &pos_core::ErasureVerifiedInventoryV1,
    input: &ErasureForkAdmissionInputV1,
    admissions: &[pos_core::PreparedErasureForkAdmissionV1],
) {
    assert_eq!(
        inventory
            .clone()
            .prepare_fork_batch(input.clone(), vec![admissions[0].clone()]),
        Err(ErasureErrorV1::PolicyConflict)
    );
    assert_eq!(
        inventory.clone().prepare_fork_batch(
            input.clone(),
            vec![admissions[0].clone(), admissions[0].clone()],
        ),
        Err(ErasureErrorV1::PolicyConflict)
    );
    let mut mismatched_input = input.clone();
    mismatched_input.operation = reference(105);
    assert_eq!(
        inventory.clone().prepare_fork_batch(
            mismatched_input,
            vec![admissions[0].clone(), admissions[1].clone()],
        ),
        Err(ErasureErrorV1::PolicyConflict)
    );
}

fn assert_overlapping_fork_batch<S>(mut store: S) -> Result<(), Box<dyn std::error::Error>>
where
    S: EventStore
        + ErasurePersistencePortV1
        + ErasureInventoryPersistencePortV1
        + ErasureForkPersistencePortV1,
{
    let gate = bind_test_gate(&mut store)?;
    let parent = store.create_timeline("overlap-parent")?.id();
    store.append(
        parent,
        &[pos_core::EventDraft::new(
            pos_core::EntityId::new(),
            pos_core::Kind::new("test.fork.overlap"),
            pos_core::CanonicalBytes::from_vec(vec![1]),
        )],
    )?;
    let shared = Rc::new(RefCell::new(store));
    let first_request = request()?;
    let second_request = overlapping_request()?;
    let required_target = target();
    let mut first = frozen_coordinator(Rc::clone(&shared), &first_request, required_target)?;
    let mut second = frozen_coordinator(Rc::clone(&shared), &second_request, required_target)?;

    let generation = shared
        .borrow_mut()
        .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?
        .generation();
    let child = TimelineId::new();
    let child_scope = reference(101);
    let input = ErasureForkAdmissionInputV1 {
        operation: reference(103),
        expected_inventory_generation: generation,
        child_scope,
        child: TimelineMeta {
            id: child,
            mode: TimelineMode::Historical,
            name: Some("overlap-child".to_owned()),
            owner: Some(pos_core::EntityId::new()),
            fork_point: Some((parent, Seq::from_u64(1))),
        },
    };
    let admissions = vec![
        prepare_overlap_admission(
            &mut first,
            first_request.reference(),
            reference(102),
            required_target,
            child_scope,
            &input,
        )?,
        prepare_overlap_admission(
            &mut second,
            second_request.reference(),
            reference(104),
            required_target,
            child_scope,
            &input,
        )?,
    ];
    let inventory = first.verified_inventory(ERASURE_MAX_INVENTORY_REQUESTS)?;
    assert_fork_batch_rejections(&inventory, &input, &admissions);
    let batch = inventory.prepare_fork_batch(input, admissions)?;
    assert_eq!(batch.admissions().len(), 2);
    assert_eq!(
        commit_fork_admission(&shared, &gate, &batch)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    assert_eq!(
        shared
            .borrow()
            .scope_index_count(first_request.reference())?,
        1
    );
    assert_eq!(
        shared
            .borrow()
            .scope_index_count(second_request.reference())?,
        1
    );
    assert!(shared
        .borrow_mut()
        .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?
        .topology()
        .contains(&child));
    assert_eq!(
        commit_fork_admission(&shared, &gate, &batch)?,
        pos_core::ErasureCasOutcomeV1::ExactRetry
    );
    Ok(())
}

type PreparedPositiveFork<S> = (
    Rc<RefCell<S>>,
    Arc<ErasureContainmentGateV1>,
    ErasureReferenceV1,
    TimelineId,
    pos_core::PreparedErasureForkBatchV1,
);

fn prepared_positively_unaffected_fork<S>(
    mut store: S,
) -> Result<PreparedPositiveFork<S>, Box<dyn std::error::Error>>
where
    S: EventStore + ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1,
{
    let gate = bind_test_gate(&mut store)?;
    let first = store.create_timeline("first")?.id();
    let second = store.create_timeline("second")?.id();
    let parent = first.max(second);
    let shared = Rc::new(RefCell::new(store));
    let request = request()?;
    let mut coordinator = frozen_coordinator(Rc::clone(&shared), &request, target())?;
    let inventory = coordinator.verified_inventory(ERASURE_MAX_INVENTORY_REQUESTS)?;
    let child = TimelineId::new();
    let input = ErasureForkAdmissionInputV1 {
        operation: reference(106),
        expected_inventory_generation: inventory.generation(),
        child_scope: reference(107),
        child: TimelineMeta {
            id: child,
            mode: TimelineMode::Historical,
            name: Some("unaffected-child".to_owned()),
            owner: None,
            fork_point: Some((parent, Seq::ZERO)),
        },
    };
    let batch = inventory.prepare_fork_batch(input, Vec::new())?;
    Ok((shared, gate, request.reference(), child, batch))
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_recovery_rejects_proof_without_receipt() -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, _, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    let operation = prepared.operation();
    let successor_inventory = prepared.successor_inventory();
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    drop(store);

    let connection = rusqlite::Connection::open(path)?;
    assert_eq!(
        connection.execute(
            "DELETE FROM erasure_fork_admissions WHERE operation_digest=?1",
            rusqlite::params![operation.digest().as_slice()],
        )?,
        1
    );
    drop(connection);

    let mut reopened = SqliteStore::open(path)?;
    assert_eq!(
        recover_fork_admission(&mut reopened, operation, successor_inventory),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(
        recover_fork_admission(&mut reopened, reference(251), successor_inventory)?,
        None
    );
    Ok(())
}

fn assert_positively_unaffected_fork<S>(store: S) -> Result<(), Box<dyn std::error::Error>>
where
    S: EventStore
        + ErasurePersistencePortV1
        + ErasureInventoryPersistencePortV1
        + ErasureForkPersistencePortV1,
{
    let (shared, gate, request, child, batch) = prepared_positively_unaffected_fork(store)?;
    let operation = batch.operation();
    let expected_result = batch.recovery_result()?;
    let successor_inventory = batch.successor_inventory().clone();
    assert!(batch.admissions().is_empty());
    assert_eq!(
        commit_fork_admission(&shared, &gate, &batch)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    assert_eq!(shared.borrow().scope_index_count(request)?, 0);
    assert_eq!(
        successor_inventory.require_unaffected_topology(child),
        Ok(())
    );
    shared.borrow_mut().append(
        child,
        &[pos_core::EventDraft::new(
            pos_core::EntityId::new(),
            pos_core::Kind::new("test.fork.retry"),
            pos_core::CanonicalBytes::from_vec(vec![2]),
        )],
    )?;
    assert_eq!(
        recover_fork_admission(&mut *shared.borrow_mut(), operation, &successor_inventory)?,
        Some(expected_result)
    );
    assert_eq!(
        commit_fork_admission(&shared, &gate, &batch)?,
        pos_core::ErasureCasOutcomeV1::ExactRetry
    );
    Ok(())
}

#[test]
fn memory_manifest_cas_survives_restart_and_retains_indexes(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_raw_backend(MemoryStore::new())
}

#[test]
fn memory_manifest_cas_rejects_a_stale_head() -> Result<(), Box<dyn std::error::Error>> {
    assert_stale_head(MemoryStore::new())
}

#[test]
fn memory_manifest_cas_reports_empty_indexes_and_objects() -> Result<(), Box<dyn std::error::Error>>
{
    assert_empty_backend(&MemoryStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn memory_and_sqlite_match_nonempty_complete_inventory_generations(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        two_request_inventory_generation(MemoryStore::new())?,
        two_request_inventory_generation(SqliteStore::open_in_memory()?)?,
    );
    Ok(())
}

#[test]
fn memory_manifest_cas_accepts_exact_retry_for_every_effect(
) -> Result<(), Box<dyn std::error::Error>> {
    complete_with_retry_validation(MemoryStore::new(), true)?;
    Ok(())
}

#[test]
fn memory_fork_admission_is_atomic_and_exactly_retryable() -> Result<(), Box<dyn std::error::Error>>
{
    let (store, gate, request, child, prepared) = prepared_fork(MemoryStore::new())?;
    let operation = prepared.operation();
    let expected_result = prepared.recovery_result()?;
    let successor_inventory = prepared.successor_inventory();
    assert_eq!(expected_result.operation(), operation);
    assert_eq!(expected_result.binding_digest(), prepared.binding_digest());
    assert_eq!(
        expected_result.successor_generation(),
        prepared.successor_inventory().generation()
    );
    assert_eq!(expected_result.child(), prepared.child());
    assert_eq!(
        pos_core::ErasureForkRecoveryV1::from_persisted(
            operation,
            prepared.binding_digest(),
            prepared.expected_inventory_generation(),
            prepared.child_scope(),
            prepared.successor_inventory().generation(),
            prepared.child().clone(),
            reference(249),
        ),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    let mut invalid_child = prepared.child().clone();
    invalid_child.mode = pos_core::TimelineMode::Live;
    assert_eq!(
        pos_core::ErasureForkRecoveryV1::from_persisted(
            operation,
            prepared.binding_digest(),
            prepared.expected_inventory_generation(),
            prepared.child_scope(),
            prepared.successor_inventory().generation(),
            invalid_child,
            expected_result.receipt_digest(),
        ),
        Err(ErasureErrorV1::PolicyConflict)
    );
    let mut root_child = prepared.child().clone();
    root_child.fork_point = None;
    assert_eq!(
        pos_core::ErasureForkRecoveryV1::from_persisted(
            operation,
            prepared.binding_digest(),
            prepared.expected_inventory_generation(),
            prepared.child_scope(),
            prepared.successor_inventory().generation(),
            root_child,
            expected_result.receipt_digest(),
        ),
        Err(ErasureErrorV1::PolicyConflict)
    );
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    assert_eq!(store.borrow().scope_index_count(request)?, 1);
    let (parent, _) = prepared
        .child()
        .fork_point
        .ok_or(ErasureErrorV1::PolicyConflict)?;
    let retry_requirements = successor_inventory
        .fork_retry_scope_requirements(parent, child, prepared.child_scope())?
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(retry_requirements.len(), prepared.admissions().len());
    for (retry_requirement, admission) in retry_requirements.iter().zip(prepared.admissions()) {
        assert_eq!(retry_requirement.extension(), admission.extension());
    }
    let stale_inventory = verified_empty_inventory(ERASURE_MAX_INVENTORY_REQUESTS)?;
    assert_ne!(
        stale_inventory.generation(),
        successor_inventory.generation()
    );
    assert_eq!(
        recover_fork_admission(&mut *store.borrow_mut(), operation, &stale_inventory,),
        Err(ErasureErrorV1::StaleGeneration)
    );
    assert_eq!(
        recover_fork_admission(&mut *store.borrow_mut(), operation, successor_inventory)?,
        Some(expected_result)
    );
    assert_eq!(
        recover_fork_admission(
            &mut *store.borrow_mut(),
            reference(250),
            successor_inventory
        )?,
        None
    );
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::ExactRetry
    );
    store.borrow_mut().delete_timeline(child)?;
    assert_eq!(
        recover_fork_admission(&mut *store.borrow_mut(), operation, successor_inventory),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[test]
fn memory_fork_exact_retry_survives_a_later_scope_manifest(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_fork_exact_retry_after_later_scope_extension(MemoryStore::new())
}

#[test]
fn memory_rejects_a_repeated_fork_child_scope() -> Result<(), Box<dyn std::error::Error>> {
    assert_duplicate_fork_scope_is_rejected(MemoryStore::new())
}

#[test]
fn memory_admits_child_scope_already_in_an_unaffected_request(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_fork_scope_collision_with_unaffected_request_is_admitted(MemoryStore::new())
}

#[test]
fn memory_fork_admission_commits_every_overlapping_request(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_overlapping_fork_batch(MemoryStore::new())
}

#[test]
fn memory_fork_admission_preserves_a_positively_unaffected_request(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_positively_unaffected_fork(MemoryStore::new())
}

#[test]
fn memory_fork_admission_rejects_stale_generation_without_partial_commit(
) -> Result<(), Box<dyn std::error::Error>> {
    let (store, gate, request, child, prepared) = prepared_fork(MemoryStore::new())?;
    store.borrow_mut().create_timeline("generation-change")?;
    let topology_before = store
        .borrow_mut()
        .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?
        .topology()
        .to_vec();
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared),
        Err(ErasureErrorV1::StaleGeneration)
    );
    assert_eq!(store.borrow().scope_index_count(request)?, 0);
    let topology_after = store
        .borrow_mut()
        .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?
        .topology()
        .to_vec();
    assert_eq!(topology_after, topology_before);
    assert!(!topology_after.contains(&child));
    Ok(())
}

#[test]
fn memory_fork_admission_reports_stale_generation_before_missing_parent(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_fork_admission_rejects_a_deleted_parent_as_stale(MemoryStore::new())
}

#[test]
fn memory_fork_exact_retry_rejects_a_deleted_parent() -> Result<(), Box<dyn std::error::Error>> {
    assert_fork_admission_exact_retry_rejects_a_deleted_parent(MemoryStore::new())
}

#[test]
fn memory_fork_admission_rejects_a_foreign_transition_permit(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_fork_admission_rejects_a_foreign_transition_permit(MemoryStore::new())
}

#[test]
fn memory_recovery_errors_are_idempotent_and_retrievable() -> Result<(), Box<dyn std::error::Error>>
{
    let (shared, request, _) = complete(MemoryStore::new())?;
    let manifest = shared
        .borrow()
        .read_manifest(request.reference())?
        .ok_or(ErasureErrorV1::ProvenanceMissing)?
        .digest();
    let mut failing = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::clone(&shared),
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: true,
            manifest_sequence: None,
        },
        reference(30),
    );
    for _ in 0..2 {
        assert_eq!(
            failing.verified_state(request.reference()),
            Err(ErasureErrorV1::ProvenanceMissing)
        );
    }
    drop(failing);

    let observer = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: shared,
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    let failures = observer.recovery_errors(request.reference())?;
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].manifest(), Some(manifest));
    assert_eq!(failures[0].error(), ErasureErrorV1::ProvenanceMissing);
    Ok(())
}

#[test]
fn memory_recovery_error_bound_rejects_without_partial_writes(
) -> Result<(), Box<dyn std::error::Error>> {
    let request = reference(30);
    let manifests = (0..=ERASURE_MAX_RECOVERY_ERRORS)
        .map(|ordinal| {
            let ordinal = u64::try_from(ordinal).map_err(|_| ErasureErrorV1::ScopeInvalid)?;
            let mut digest = [0_u8; 32];
            digest[..8].copy_from_slice(&ordinal.to_be_bytes());
            Ok::<_, ErasureErrorV1>(pos_core::StoredErasureManifestV1::from_stored(
                ErasureReferenceV1::from_digest(digest),
                vec![0xff_u8],
            ))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let attempted_manifest = manifests
        .last()
        .ok_or(ErasureErrorV1::ProvenanceMissing)?
        .digest();
    let expected_failure = ErasureRecoveryErrorV1::new(
        request,
        Some(attempted_manifest),
        attempted_manifest,
        ErasureErrorV1::ProvenanceMissing,
    )?;
    let shared = Rc::new(RefCell::new(MemoryStore::new()));
    let mut coordinator = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::clone(&shared),
            targets: Vec::new(),
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: Some(Rc::new(RefCell::new(VecDeque::from(manifests)))),
        },
        reference(30),
    );
    for _ in 0..ERASURE_MAX_RECOVERY_ERRORS {
        assert_eq!(
            coordinator.verified_state(request),
            Err(ErasureErrorV1::ProvenanceMissing)
        );
    }
    let index_before = shared.borrow().recovery_error_refs(request)?;
    assert_eq!(index_before.len(), ERASURE_MAX_RECOVERY_ERRORS);
    assert_eq!(
        shared.borrow().read_object(expected_failure.reference()),
        Err(ErasureErrorV1::ProvenanceMissing)
    );

    assert_eq!(
        coordinator.verified_state(request),
        Err(ErasureErrorV1::ScopeInvalid)
    );
    assert_eq!(shared.borrow().recovery_error_refs(request)?, index_before);
    assert_eq!(
        shared.borrow().read_object(expected_failure.reference()),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
fn retained_recovery_failure<S: ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1>(
    store: S,
) -> Result<(ErasureRecoveryErrorV1, Vec<u8>), ErasureErrorV1> {
    let (shared, request, _) = complete(store)?;
    let mut failing = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::clone(&shared),
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: true,
            manifest_sequence: None,
        },
        reference(30),
    );
    assert_eq!(
        failing.verified_state(request.reference()),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    let observer = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: shared,
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    let failure = observer
        .recovery_errors(request.reference())?
        .into_iter()
        .next()
        .ok_or(ErasureErrorV1::ProvenanceMissing)?;
    let bytes = failure.to_canonical_cbor()?;
    Ok((failure, bytes))
}

#[cfg(feature = "sqlite")]
#[test]
fn recovery_error_identity_and_canonical_bytes_match_across_backends(
) -> Result<(), Box<dyn std::error::Error>> {
    let memory = retained_recovery_failure(MemoryStore::new())?;
    let sqlite = retained_recovery_failure(SqliteStore::open_in_memory()?)?;
    assert_eq!(memory.0, sqlite.0);
    assert_eq!(memory.1, sqlite.1);
    assert_eq!(memory.0.reference(), sqlite.0.reference());
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_manifest_cas_survives_restart_and_retains_indexes(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_raw_backend(SqliteStore::open_in_memory()?)
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_manifest_cas_rejects_a_stale_head() -> Result<(), Box<dyn std::error::Error>> {
    assert_stale_head(SqliteStore::open_in_memory()?)
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_manifest_cas_reports_empty_indexes_and_objects() -> Result<(), Box<dyn std::error::Error>>
{
    assert_empty_backend(&SqliteStore::open_in_memory()?)
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_manifest_cas_accepts_exact_retry_for_every_effect(
) -> Result<(), Box<dyn std::error::Error>> {
    complete_with_retry_validation(SqliteStore::open_in_memory()?, true)?;
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_admission_is_atomic_and_exactly_retryable_after_reopen(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, request, child, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    let operation = prepared.operation();
    let expected_result = prepared.recovery_result()?;
    let successor_inventory = prepared.successor_inventory();
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    drop(store);

    let mut reopened = SqliteStore::open(path)?;
    let stale_inventory = verified_empty_inventory(ERASURE_MAX_INVENTORY_REQUESTS)?;
    assert_ne!(
        stale_inventory.generation(),
        successor_inventory.generation()
    );
    assert_eq!(
        recover_fork_admission(&mut reopened, operation, &stale_inventory),
        Err(ErasureErrorV1::StaleGeneration)
    );
    assert_eq!(
        recover_fork_admission(&mut reopened, operation, successor_inventory)?,
        Some(expected_result)
    );
    assert_eq!(
        recover_fork_admission(&mut reopened, reference(251), successor_inventory)?,
        None
    );
    let reopened_gate = bind_test_gate(&mut reopened)?;
    assert_eq!(
        commit_fork_admission_direct(&mut reopened, &reopened_gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::ExactRetry
    );
    assert_eq!(reopened.scope_index_count(request)?, 1);
    assert!(reopened
        .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?
        .topology()
        .contains(&child));
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_exact_retry_survives_a_later_scope_manifest(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_fork_exact_retry_after_later_scope_extension(SqliteStore::open_in_memory()?)
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_rejects_a_repeated_fork_child_scope() -> Result<(), Box<dyn std::error::Error>> {
    assert_duplicate_fork_scope_is_rejected(SqliteStore::open_in_memory()?)
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_admits_child_scope_already_in_an_unaffected_request(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_fork_scope_collision_with_unaffected_request_is_admitted(SqliteStore::open_in_memory()?)
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_retry_checks_appended_child_origin_after_reopen(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, child, batch) =
        prepared_positively_unaffected_fork(SqliteStore::open(path)?)?;
    let operation = batch.operation();
    let expected_result = batch.recovery_result()?;
    let successor_inventory = batch.successor_inventory();
    assert_eq!(
        commit_fork_admission(&store, &gate, &batch)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    store.borrow_mut().append(
        child,
        &[pos_core::EventDraft::new(
            pos_core::EntityId::new(),
            pos_core::Kind::new("test.fork.retry"),
            pos_core::CanonicalBytes::from_vec(vec![2]),
        )],
    )?;
    drop(store);

    let mut reopened = SqliteStore::open(path)?;
    assert_eq!(
        recover_fork_admission(&mut reopened, operation, successor_inventory)?,
        Some(expected_result)
    );
    let reopened_gate = bind_test_gate(&mut reopened)?;
    assert_eq!(
        commit_fork_admission_direct(&mut reopened, &reopened_gate, &batch)?,
        pos_core::ErasureCasOutcomeV1::ExactRetry
    );
    drop(reopened);
    let connection = rusqlite::Connection::open(path)?;
    assert_eq!(
        connection.execute(
            "UPDATE events SET origin_logical_seq=origin_logical_seq+1
             WHERE timeline_id=?1 AND seq=1",
            rusqlite::params![child.to_string()],
        )?,
        1
    );
    drop(connection);
    let mut corrupted = SqliteStore::open(path)?;
    assert_eq!(
        recover_fork_admission(&mut corrupted, operation, successor_inventory),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_retry_rejects_an_appended_child_with_a_corrupt_payload_hash(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, child, batch) =
        prepared_positively_unaffected_fork(SqliteStore::open(path)?)?;
    assert_eq!(
        commit_fork_admission(&store, &gate, &batch)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    store.borrow_mut().append(
        child,
        &[pos_core::EventDraft::new(
            pos_core::EntityId::new(),
            pos_core::Kind::new("test.fork.corrupt-payload"),
            pos_core::CanonicalBytes::from_vec(vec![2]),
        )],
    )?;
    drop(store);

    let connection = rusqlite::Connection::open(path)?;
    assert_eq!(
        connection.execute(
            "UPDATE events SET payload=X'03' WHERE timeline_id=?1 AND seq=1",
            rusqlite::params![child.to_string()],
        )?,
        1
    );
    drop(connection);

    let mut reopened = SqliteStore::open(path)?;
    let reopened_gate = bind_test_gate(&mut reopened)?;
    assert_eq!(
        commit_fork_admission_direct(&mut reopened, &reopened_gate, &batch),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_recovery_rejects_a_missing_events_table() -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, _, batch) = prepared_positively_unaffected_fork(SqliteStore::open(path)?)?;
    let operation = batch.operation();
    let successor_inventory = batch.successor_inventory();
    assert_eq!(
        commit_fork_admission(&store, &gate, &batch)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    let mut unbound = SqliteStore::open(path)?;
    let connection = rusqlite::Connection::open(path)?;
    connection.execute_batch("DROP TABLE events")?;
    drop(connection);
    assert_eq!(
        recover_fork_admission(&mut *store.borrow_mut(), operation, successor_inventory),
        Err(ErasureErrorV1::StaleGeneration)
    );
    assert_eq!(
        recover_fork_admission(&mut unbound, operation, successor_inventory),
        Err(ErasureErrorV1::ReceiptCommitFailed)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_recovery_rejects_an_invalid_child_event_entity_id(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, child, batch) =
        prepared_positively_unaffected_fork(SqliteStore::open(path)?)?;
    let operation = batch.operation();
    let successor_inventory = batch.successor_inventory();
    assert_eq!(
        commit_fork_admission(&store, &gate, &batch)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    store.borrow_mut().append(
        child,
        &[pos_core::EventDraft::new(
            pos_core::EntityId::new(),
            pos_core::Kind::new("test.fork.retry"),
            pos_core::CanonicalBytes::from_vec(vec![2]),
        )],
    )?;
    drop(store);

    let connection = rusqlite::Connection::open(path)?;
    assert_eq!(
        connection.execute(
            "UPDATE events SET entity_id='not-an-ulid' WHERE timeline_id=?1 AND seq=1",
            rusqlite::params![child.to_string()],
        )?,
        1
    );
    drop(connection);

    let mut reopened = SqliteStore::open(path)?;
    assert!(reopened
        .read(child, pos_core::store::SeqRange::all())
        .is_err());
    assert_eq!(
        recover_fork_admission(&mut reopened, operation, successor_inventory),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_recovery_rejects_a_missing_original_child() -> Result<(), Box<dyn std::error::Error>>
{
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, child, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    let operation = prepared.operation();
    let successor_inventory = prepared.successor_inventory();
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    drop(store);
    let connection = rusqlite::Connection::open(path)?;
    assert_eq!(
        connection.execute(
            "DELETE FROM timelines WHERE id=?1",
            rusqlite::params![child.to_string()],
        )?,
        1
    );
    drop(connection);
    assert_eq!(
        recover_fork_admission(
            &mut SqliteStore::open(path)?,
            operation,
            successor_inventory,
        ),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_recovery_rejects_a_mismatched_original_child(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, child, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    let operation = prepared.operation();
    let successor_inventory = prepared.successor_inventory();
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    drop(store);
    let connection = rusqlite::Connection::open(path)?;
    assert_eq!(
        connection.execute(
            "UPDATE timelines SET name='different-child' WHERE id=?1",
            rusqlite::params![child.to_string()],
        )?,
        1
    );
    drop(connection);
    assert_eq!(
        recover_fork_admission(
            &mut SqliteStore::open(path)?,
            operation,
            successor_inventory,
        ),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_admission_commits_every_overlapping_request(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_overlapping_fork_batch(SqliteStore::open_in_memory()?)
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_admission_preserves_a_positively_unaffected_request(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_positively_unaffected_fork(SqliteStore::open_in_memory()?)
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_admission_rejects_a_foreign_transition_permit(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_fork_admission_rejects_a_foreign_transition_permit(SqliteStore::open_in_memory()?)
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_retry_corruption(
    corrupt: impl FnOnce(
        &rusqlite::Connection,
        &pos_core::PreparedErasureForkBatchV1,
    ) -> rusqlite::Result<usize>,
) -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_retry_corruption_error(corrupt, ErasureErrorV1::PolicyConflict)
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_retry_corruption_error(
    corrupt: impl FnOnce(
        &rusqlite::Connection,
        &pos_core::PreparedErasureForkBatchV1,
    ) -> rusqlite::Result<usize>,
    expected: ErasureErrorV1,
) -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_retry_result(corrupt, Err(expected))
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_retry_manifest_change(
    corrupt: impl FnOnce(
        &rusqlite::Connection,
        &pos_core::PreparedErasureForkBatchV1,
    ) -> rusqlite::Result<usize>,
) -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_retry_result(corrupt, Ok(pos_core::ErasureCasOutcomeV1::ExactRetry))
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_retry_result(
    corrupt: impl FnOnce(
        &rusqlite::Connection,
        &pos_core::PreparedErasureForkBatchV1,
    ) -> rusqlite::Result<usize>,
    expected: Result<pos_core::ErasureCasOutcomeV1, ErasureErrorV1>,
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, _, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    drop(store);
    let mut reopened = SqliteStore::open(path)?;
    let connection = rusqlite::Connection::open(path)?;
    assert_eq!(corrupt(&connection, &prepared)?, 1);
    drop(connection);
    let reopened_gate = bind_test_gate(&mut reopened)?;
    assert_eq!(
        commit_fork_admission_direct(&mut reopened, &reopened_gate, &prepared),
        expected
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_recovery_corruption_error(
    corrupt: impl FnOnce(
        &rusqlite::Connection,
        &pos_core::PreparedErasureForkBatchV1,
    ) -> rusqlite::Result<usize>,
    expected: ErasureErrorV1,
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, _, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    let mut unbound = SqliteStore::open(path)?;
    let connection = rusqlite::Connection::open(path)?;
    assert_eq!(corrupt(&connection, &prepared)?, 1);
    drop(connection);
    let stale_inventory = verified_empty_inventory(ERASURE_MAX_INVENTORY_REQUESTS)?;
    assert_ne!(
        stale_inventory.generation(),
        prepared.successor_inventory().generation()
    );
    assert_eq!(
        recover_fork_admission(
            &mut *store.borrow_mut(),
            prepared.operation(),
            &stale_inventory,
        ),
        Err(ErasureErrorV1::StaleGeneration)
    );
    assert_eq!(
        recover_fork_admission(
            &mut *store.borrow_mut(),
            prepared.operation(),
            prepared.successor_inventory(),
        ),
        Err(ErasureErrorV1::StaleGeneration)
    );
    assert_eq!(
        recover_fork_admission(&mut unbound, prepared.operation(), &stale_inventory),
        Err(expected)
    );
    assert_eq!(
        recover_fork_admission(
            &mut unbound,
            prepared.operation(),
            prepared.successor_inventory(),
        ),
        Err(expected)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_recovery_sql_error(
    sql: &str,
    expected: ErasureErrorV1,
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, _, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    let mut unbound = SqliteStore::open(path)?;
    let connection = rusqlite::Connection::open(path)?;
    connection.execute_batch(sql)?;
    drop(connection);
    let stale_inventory = verified_empty_inventory(ERASURE_MAX_INVENTORY_REQUESTS)?;
    assert_ne!(
        stale_inventory.generation(),
        prepared.successor_inventory().generation()
    );
    assert_eq!(
        recover_fork_admission(
            &mut *store.borrow_mut(),
            prepared.operation(),
            &stale_inventory,
        ),
        Err(ErasureErrorV1::StaleGeneration)
    );
    assert_eq!(
        recover_fork_admission(
            &mut *store.borrow_mut(),
            prepared.operation(),
            prepared.successor_inventory(),
        ),
        Err(ErasureErrorV1::StaleGeneration)
    );
    assert_eq!(
        recover_fork_admission(&mut unbound, prepared.operation(), &stale_inventory),
        Err(expected)
    );
    assert_eq!(
        recover_fork_admission(
            &mut unbound,
            prepared.operation(),
            prepared.successor_inventory(),
        ),
        Err(expected)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_first_commit_failure(
    corrupt: impl FnOnce(
        &rusqlite::Connection,
        &pos_core::PreparedErasureForkBatchV1,
    ) -> rusqlite::Result<()>,
    expected: ErasureErrorV1,
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, _, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    let connection = rusqlite::Connection::open(path)?;
    corrupt(&connection, &prepared)?;
    drop(connection);
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared),
        Err(expected)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
fn only_fork_mutation(
    prepared: &pos_core::PreparedErasureForkBatchV1,
) -> &pos_core::PreparedErasureCasV1 {
    prepared.admissions()[0].mutation()
}

#[cfg(feature = "sqlite")]
fn recovery_proof_mutation_fields(value: &mut Value) -> Result<&mut Vec<Value>, ErasureErrorV1> {
    let Value::Array(fields) = value else {
        return Err(ErasureErrorV1::InvalidEncoding);
    };
    let Some(Value::Array(admissions)) = fields.get_mut(7) else {
        return Err(ErasureErrorV1::InvalidEncoding);
    };
    let Some(Value::Array(mutation)) = admissions.get_mut(0) else {
        return Err(ErasureErrorV1::InvalidEncoding);
    };
    Ok(mutation)
}

#[cfg(feature = "sqlite")]
fn digest_value(reference: ErasureReferenceV1) -> Value {
    Value::Bytes(reference.digest().to_vec())
}

#[cfg(feature = "sqlite")]
fn rewrite_sqlite_recovery_proof(
    connection: &rusqlite::Connection,
    prepared: &pos_core::PreparedErasureForkBatchV1,
    mutate: impl FnOnce(&mut Value) -> Result<(), ErasureErrorV1>,
) -> Result<(), Box<dyn std::error::Error>> {
    let proof_cbor: Vec<u8> = connection.query_row(
        "SELECT proof_cbor FROM erasure_fork_recovery_proofs WHERE operation_digest=?1",
        rusqlite::params![prepared.operation().digest().as_slice()],
        |row| row.get(0),
    )?;
    let mut value: Value = ciborium::from_reader(proof_cbor.as_slice())?;
    mutate(&mut value)?;
    let mut modified = Vec::new();
    ciborium::into_writer(&value, &mut modified)?;
    let proof = ErasureForkRecoveryProofV1::from_canonical_cbor(&modified)?;
    let proof_cbor = proof.to_canonical_cbor()?;
    let proof_digest = proof.content_digest()?;
    connection.execute(
        "UPDATE erasure_fork_recovery_proofs
         SET proof_digest=?1, proof_cbor=?2 WHERE operation_digest=?3",
        rusqlite::params![
            proof_digest.digest().as_slice(),
            proof_cbor,
            prepared.operation().digest().as_slice(),
        ],
    )?;
    Ok(())
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_recovery_proof_rewrite_error(
    mutate: impl FnOnce(&mut Value) -> Result<(), ErasureErrorV1>,
    expected: ErasureErrorV1,
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, _, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    drop(store);
    let connection = rusqlite::Connection::open(path)?;
    rewrite_sqlite_recovery_proof(&connection, &prepared, mutate)?;
    drop(connection);
    assert_eq!(
        recover_fork_admission(
            &mut SqliteStore::open(path)?,
            prepared.operation(),
            prepared.successor_inventory(),
        ),
        Err(expected)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_retry_rewritten_proof_error(
    mutate: impl FnOnce(&mut Value) -> Result<(), ErasureErrorV1>,
    expected: ErasureErrorV1,
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, _, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    drop(store);
    let connection = rusqlite::Connection::open(path)?;
    rewrite_sqlite_recovery_proof(&connection, &prepared, mutate)?;
    drop(connection);
    let mut reopened = SqliteStore::open(path)?;
    let reopened_gate = bind_test_gate(&mut reopened)?;
    assert_eq!(
        commit_fork_admission_direct(&mut reopened, &reopened_gate, &prepared),
        Err(expected)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
fn fork_recovery_receipt_digest(
    prepared: &pos_core::PreparedErasureForkBatchV1,
    child: &TimelineMeta,
) -> ErasureReferenceV1 {
    fork_recovery_receipt_digest_with_generation(
        prepared,
        prepared.expected_inventory_generation(),
        child,
    )
}

#[cfg(feature = "sqlite")]
fn fork_recovery_receipt_digest_with_generation(
    prepared: &pos_core::PreparedErasureForkBatchV1,
    expected_generation: ErasureReferenceV1,
    child: &TimelineMeta,
) -> ErasureReferenceV1 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"pigloros/erasure-fork-recovery/v1");
    hasher.update(&prepared.operation().digest());
    hasher.update(&prepared.binding_digest().digest());
    hasher.update(&expected_generation.digest());
    hasher.update(&prepared.child_scope().digest());
    hasher.update(&prepared.successor_inventory().generation().digest());
    hasher.update(&child.id.inner().to_bytes());
    hasher.update(b"historical");
    match &child.name {
        Some(name) => {
            hasher.update(&[1]);
            hasher.update(&u64::try_from(name.len()).unwrap_or(u64::MAX).to_be_bytes());
            hasher.update(name.as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
    match child.owner {
        Some(owner) => {
            hasher.update(&[1]);
            hasher.update(&owner.inner().to_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
    let (parent, at_seq) = child
        .fork_point
        .unwrap_or_else(|| std::panic::resume_unwind(Box::new("prepared child is not a Fork")));
    hasher.update(&parent.inner().to_bytes());
    hasher.update(&at_seq.as_u64().to_be_bytes());
    ErasureReferenceV1::from_digest(*hasher.finalize().as_bytes())
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_retry_corrupt_sql_field(
    field: &str,
    value: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        connection.execute(
            &format!(
                "UPDATE erasure_fork_admissions SET {field}={value} WHERE operation_digest=?1"
            ),
            rusqlite::params![prepared.operation().digest().as_slice()],
        )
    })
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_retry_rejects_corrupted_receipt() -> Result<(), Box<dyn std::error::Error>> {
    for (field, value) in [
        ("binding_digest", "zeroblob(32)"),
        ("expected_generation", "zeroblob(32)"),
        ("child_scope", "zeroblob(32)"),
        ("child_id", "'corrupted'"),
        ("child_name", "'corrupted'"),
        ("child_mode", "'live'"),
        ("parent_id", "'corrupted'"),
        ("fork_seq", "2"),
        ("owner_id", "'corrupted'"),
        ("successor_generation", "zeroblob(32)"),
        ("receipt_digest", "zeroblob(32)"),
    ] {
        assert_sqlite_fork_retry_corrupt_sql_field(field, value)?;
    }
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        let expected_generation = ErasureReferenceV1::from_digest([201; 32]);
        let receipt = fork_recovery_receipt_digest_with_generation(
            prepared,
            expected_generation,
            prepared.child(),
        );
        connection.execute(
            "UPDATE erasure_fork_admissions
             SET expected_generation=?1, receipt_digest=?2
             WHERE operation_digest=?3",
            rusqlite::params![
                expected_generation.digest().as_slice(),
                receipt.digest().as_slice(),
                prepared.operation().digest().as_slice(),
            ],
        )
    })?;
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        let mut altered_child = prepared.child().clone();
        altered_child.name = Some("valid-but-different".to_owned());
        let receipt = fork_recovery_receipt_digest(prepared, &altered_child);
        connection.execute(
            "UPDATE erasure_fork_admissions SET child_name=?1, receipt_digest=?2
             WHERE operation_digest=?3",
            rusqlite::params![
                altered_child.name,
                receipt.digest().as_slice(),
                prepared.operation().digest().as_slice(),
            ],
        )
    })
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_retry_rejects_mistyped_receipt_fields() -> Result<(), Box<dyn std::error::Error>> {
    for assignment in [
        "binding_digest='not-a-blob'",
        "expected_generation='not-a-blob'",
        "child_scope='not-a-blob'",
        "child_id=X'00'",
        "child_name=X'00'",
        "child_mode=X'00'",
        "parent_id=X'00'",
        "fork_seq=X'00'",
        "owner_id=X'00'",
        "successor_generation='not-a-blob'",
        "receipt_digest='not-a-blob'",
    ] {
        assert_sqlite_fork_retry_corruption_error(
            |connection, prepared| {
                connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
                connection.execute(
                    &format!(
                        "UPDATE erasure_fork_admissions SET {assignment} \
                         WHERE operation_digest=?1"
                    ),
                    rusqlite::params![prepared.operation().digest().as_slice()],
                )
            },
            ErasureErrorV1::ReceiptCommitFailed,
        )?;
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_retry_rejects_invalid_receipt_values() -> Result<(), Box<dyn std::error::Error>> {
    for (assignment, expected) in [
        ("binding_digest=X'00'", ErasureErrorV1::ProvenanceMissing),
        (
            "expected_generation=X'00'",
            ErasureErrorV1::ProvenanceMissing,
        ),
        ("child_scope=X'00'", ErasureErrorV1::ProvenanceMissing),
        (
            "successor_generation=X'00'",
            ErasureErrorV1::ProvenanceMissing,
        ),
        ("receipt_digest=X'00'", ErasureErrorV1::ProvenanceMissing),
        ("fork_seq=-1", ErasureErrorV1::PolicyConflict),
    ] {
        assert_sqlite_fork_retry_corruption_error(
            |connection, prepared| {
                connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
                connection.execute(
                    &format!(
                        "UPDATE erasure_fork_admissions SET {assignment} \
                         WHERE operation_digest=?1"
                    ),
                    rusqlite::params![prepared.operation().digest().as_slice()],
                )
            },
            expected,
        )?;
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_complete_inventory_rejects_oversized_topology() -> Result<(), Box<dyn std::error::Error>>
{
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let mut store = SqliteStore::open(path)?;
    let mut connection = rusqlite::Connection::open(path)?;
    let maximum = ERASURE_MAX_INVENTORY_TIMELINES + 1;
    let transaction = connection.transaction()?;
    {
        let mut insert = transaction
            .prepare("INSERT INTO timelines (id, mode, chain_head) VALUES (?1, 'live', ?2)")?;
        for _ in 0..maximum {
            insert.execute(rusqlite::params![
                TimelineId::new().to_string(),
                [0_u8; 32].as_slice(),
            ])?;
        }
    }
    transaction.commit()?;
    drop(connection);
    assert_eq!(
        store.complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS),
        Err(ErasureErrorV1::ScopeInvalid)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_inventory_rejects_sql(
    sql: &str,
    expected: ErasureErrorV1,
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let mut store = SqliteStore::open(path)?;
    let connection = rusqlite::Connection::open(path)?;
    connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
    connection.execute_batch(sql)?;
    drop(connection);
    assert_eq!(
        store.complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS),
        Err(expected)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_complete_inventory_rejects_mistyped_rows() -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_inventory_rejects_sql(
        "INSERT INTO erasure_records (request_digest, manifest_digest, manifest_cbor)
         VALUES (printf('%032d', 0), zeroblob(32), X'00')",
        ErasureErrorV1::ReceiptCommitFailed,
    )?;
    assert_sqlite_inventory_rejects_sql(
        "INSERT INTO erasure_records (request_digest, manifest_digest, manifest_cbor)
         VALUES (zeroblob(32), printf('%032d', 0), X'00')",
        ErasureErrorV1::ReceiptCommitFailed,
    )?;
    assert_sqlite_inventory_rejects_sql(
        "INSERT INTO timelines (id, mode, chain_head) VALUES (X'00', 'live', zeroblob(32))",
        ErasureErrorV1::ReceiptCommitFailed,
    )?;
    assert_sqlite_inventory_rejects_sql(
        "INSERT INTO timelines (id, mode, chain_head) VALUES ('not-a-ulid', 'live', zeroblob(32))",
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_inventory_rejects_sql(
        "INSERT INTO erasure_records (request_digest, manifest_digest, manifest_cbor)
         VALUES (X'00', zeroblob(32), X'00')",
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_inventory_rejects_sql(
        "INSERT INTO erasure_records (request_digest, manifest_digest, manifest_cbor)
         VALUES (zeroblob(32), X'00', X'00')",
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_inventory_rejects_sql(
        "DROP TABLE erasure_records",
        ErasureErrorV1::ReceiptCommitFailed,
    )?;
    assert_sqlite_inventory_rejects_sql("DROP TABLE timelines", ErasureErrorV1::ReceiptCommitFailed)
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_retry_rejects_corrupted_child() -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        connection.execute(
            "DELETE FROM timelines WHERE id=?1",
            rusqlite::params![prepared.child().id.to_string()],
        )
    })?;
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        connection.execute(
            "UPDATE timelines SET name='corrupted' WHERE id=?1",
            rusqlite::params![prepared.child().id.to_string()],
        )
    })?;
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        connection.execute(
            "UPDATE timelines SET mode='live' WHERE id=?1",
            rusqlite::params![prepared.child().id.to_string()],
        )
    })?;
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        connection.execute(
            "UPDATE timelines SET parent_id='corrupted' WHERE id=?1",
            rusqlite::params![prepared.child().id.to_string()],
        )
    })?;
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        connection.execute(
            "UPDATE timelines SET fork_seq=0 WHERE id=?1",
            rusqlite::params![prepared.child().id.to_string()],
        )
    })?;
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        connection.execute(
            "UPDATE timelines SET head_seq=1 WHERE id=?1",
            rusqlite::params![prepared.child().id.to_string()],
        )
    })?;
    assert_sqlite_fork_retry_corruption_error(
        |connection, prepared| {
            connection.execute(
                "UPDATE timelines SET head_seq='corrupted' WHERE id=?1",
                rusqlite::params![prepared.child().id.to_string()],
            )
        },
        ErasureErrorV1::ReceiptCommitFailed,
    )?;
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        connection.execute(
            "UPDATE timelines SET chain_head=zeroblob(32) WHERE id=?1",
            rusqlite::params![prepared.child().id.to_string()],
        )
    })?;
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        connection.execute(
            "UPDATE timeline_owners SET owner_id='corrupted' WHERE timeline_id=?1",
            rusqlite::params![prepared.child().id.to_string()],
        )
    })
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_recovery_rejects_malformed_timeline_metadata(
) -> Result<(), Box<dyn std::error::Error>> {
    for mode in ["live", "future", "unknown"] {
        assert_sqlite_fork_recovery_corruption_error(
            |connection, prepared| {
                connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
                connection.execute(
                    "UPDATE timelines SET mode=?1 WHERE id=?2",
                    rusqlite::params![mode, prepared.child().id.to_string()],
                )
            },
            ErasureErrorV1::ProvenanceMissing,
        )?;
    }
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute(
                "UPDATE timelines SET parent_id='not-a-timeline-id' WHERE id=?1",
                rusqlite::params![prepared.child().id.to_string()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE timelines SET fork_seq=-1 WHERE id=?1",
                rusqlite::params![prepared.child().id.to_string()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE timelines SET parent_id=NULL WHERE id=?1",
                rusqlite::params![prepared.child().id.to_string()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE timelines SET fork_seq=NULL WHERE id=?1",
                rusqlite::params![prepared.child().id.to_string()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE timelines SET parent_id=NULL, fork_seq=NULL WHERE id=?1",
                rusqlite::params![prepared.child().id.to_string()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute(
                "UPDATE timeline_owners SET owner_id='not-an-entity-id' WHERE timeline_id=?1",
                rusqlite::params![prepared.child().id.to_string()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE timelines SET head_seq=-1 WHERE id=?1",
                rusqlite::params![prepared.child().id.to_string()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    Ok(())
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_recovery_rejects_a_missing_parent() -> Result<(), Box<dyn std::error::Error>>
{
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            let parent = prepared
                .child()
                .fork_point
                .map_or_else(TimelineId::new, |(parent, _)| parent);
            connection.execute(
                "DELETE FROM timelines WHERE id=?1",
                rusqlite::params![parent.to_string()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_recovery_rejects_a_missing_parent_or_mismatched_child(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_recovery_rejects_malformed_timeline_metadata()?;
    assert_sqlite_fork_recovery_rejects_a_missing_parent()?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            let mut altered_child = prepared.child().clone();
            altered_child.fork_point = Some((TimelineId::new(), Seq::ZERO));
            let receipt = fork_recovery_receipt_digest(prepared, &altered_child);
            connection.execute(
                "UPDATE erasure_fork_admissions
                 SET parent_id=?1, fork_seq=0, receipt_digest=?2
                 WHERE operation_digest=?3",
                rusqlite::params![
                    altered_child
                        .fork_point
                        .map(|(parent, _)| parent.to_string()),
                    receipt.digest().as_slice(),
                    prepared.operation().digest().as_slice(),
                ],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            let mut altered_child = prepared.child().clone();
            altered_child.name = Some("valid-but-different".to_owned());
            let receipt = fork_recovery_receipt_digest(prepared, &altered_child);
            connection.execute(
                "UPDATE erasure_fork_admissions SET child_name=?1, receipt_digest=?2
                 WHERE operation_digest=?3",
                rusqlite::params![
                    altered_child.name,
                    receipt.digest().as_slice(),
                    prepared.operation().digest().as_slice(),
                ],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_recovery_rejects_malformed_child_event_rows(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute(
                "INSERT INTO events
                 (timeline_id, seq, event_id, entity_id, event_type, payload, wall_time,
                  schema_version, payload_hash, origin_timeline_id, origin_logical_seq)
                 VALUES (?1, -1, ?2, ?3, 'test.fork.corrupt', X'00', 0, 1, zeroblob(32), ?1, 1)",
                rusqlite::params![
                    prepared.child().id.to_string(),
                    pos_core::EventId::new().to_string(),
                    pos_core::EntityId::new().to_string(),
                ],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute(
                "INSERT INTO events
                 (timeline_id, seq, event_id, entity_id, event_type, payload, wall_time,
                  schema_version, payload_hash, origin_timeline_id, origin_logical_seq)
                 VALUES (?1, 1, 'not-an-event-id', ?2, 'test.fork.corrupt', X'00', 0, 1,
                         zeroblob(32), ?1, 1)",
                rusqlite::params![
                    prepared.child().id.to_string(),
                    pos_core::EntityId::new().to_string(),
                ],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute(
                "INSERT INTO events
                 (timeline_id, seq, event_id, entity_id, event_type, payload, wall_time,
                  schema_version, payload_hash, origin_timeline_id, origin_logical_seq)
                 VALUES (?1, 1, ?2, ?3, 'test.fork.corrupt', 'not-a-blob', 0, 1,
                         zeroblob(32), ?1, 1)",
                rusqlite::params![
                    prepared.child().id.to_string(),
                    pos_core::EventId::new().to_string(),
                    pos_core::EntityId::new().to_string(),
                ],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_recovery_rejects_a_skipped_child_event_sequence(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, child, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    let operation = prepared.operation();
    let successor_inventory = prepared.successor_inventory();
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    let mut unbound = SqliteStore::open(path)?;
    drop(store);

    let connection = rusqlite::Connection::open(path)?;
    let payload = pos_core::CanonicalBytes::from_vec(vec![1]);
    let payload_hash = pos_crypto::chain::hash_payload(&payload);
    let inherited_prefix = prepared
        .child()
        .fork_point
        .ok_or(ErasureErrorV1::ProvenanceMissing)?
        .1
        .as_u64();
    assert_eq!(
        connection.execute(
            "INSERT INTO events
             (timeline_id, seq, event_id, entity_id, event_type, payload, wall_time,
              schema_version, payload_hash, origin_timeline_id, origin_logical_seq)
             VALUES (?1, 2, ?2, ?3, 'test.fork.child.sequence', ?4, 0, 1, ?5, ?1, ?6)",
            rusqlite::params![
                child.to_string(),
                pos_core::EventId::new().to_string(),
                pos_core::EntityId::new().to_string(),
                payload.as_slice(),
                payload_hash.as_bytes().as_slice(),
                i64::try_from(inherited_prefix + 2)?,
            ],
        )?,
        1
    );
    assert_eq!(
        connection.execute(
            "UPDATE timelines SET head_seq=2 WHERE id=?1",
            rusqlite::params![child.to_string()],
        )?,
        1
    );
    drop(connection);

    assert!(SqliteStore::open(path).is_err());
    assert_eq!(
        recover_fork_admission(&mut unbound, operation, successor_inventory),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_retry_rejects_mistyped_child_fields() -> Result<(), Box<dyn std::error::Error>> {
    for assignment in [
        "name=X'00'",
        "mode=X'00'",
        "parent_id=X'00'",
        "fork_seq=X'00'",
        "head_seq=X'00'",
        "chain_head='not-a-blob'",
    ] {
        assert_sqlite_fork_retry_corruption_error(
            |connection, prepared| {
                connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
                connection.execute(
                    &format!("UPDATE timelines SET {assignment} WHERE id=?1"),
                    rusqlite::params![prepared.child().id.to_string()],
                )
            },
            ErasureErrorV1::ReceiptCommitFailed,
        )?;
    }
    assert_sqlite_fork_retry_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE timeline_owners SET owner_id=X'00' WHERE timeline_id=?1",
                rusqlite::params![prepared.child().id.to_string()],
            )
        },
        ErasureErrorV1::ReceiptCommitFailed,
    )
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_retry_ignores_mutable_manifest_head() -> Result<(), Box<dyn std::error::Error>> {
    // The immutable recovery proof establishes the committed Fork; the
    // erasure record is only the mutable current manifest head.
    assert_sqlite_fork_retry_manifest_change(|connection, prepared| {
        connection.execute(
            "DELETE FROM erasure_records WHERE request_digest=?1",
            rusqlite::params![only_fork_mutation(prepared).request().digest().as_slice()],
        )
    })?;
    assert_sqlite_fork_retry_manifest_change(|connection, prepared| {
        connection.execute(
            "UPDATE erasure_records SET manifest_digest=zeroblob(32) WHERE request_digest=?1",
            rusqlite::params![only_fork_mutation(prepared).request().digest().as_slice()],
        )
    })?;
    assert_sqlite_fork_retry_manifest_change(|connection, prepared| {
        connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
        connection.execute(
            "UPDATE erasure_records SET manifest_digest=X'00' WHERE request_digest=?1",
            rusqlite::params![only_fork_mutation(prepared).request().digest().as_slice()],
        )
    })?;
    assert_sqlite_fork_retry_manifest_change(|connection, prepared| {
        connection.execute(
            "UPDATE erasure_records SET manifest_cbor=X'00' WHERE request_digest=?1",
            rusqlite::params![only_fork_mutation(prepared).request().digest().as_slice()],
        )
    })?;
    for assignment in [
        "manifest_digest=printf('%032d', 0)",
        "manifest_cbor='not-a-blob'",
    ] {
        assert_sqlite_fork_retry_manifest_change(|connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                &format!("UPDATE erasure_records SET {assignment} WHERE request_digest=?1"),
                rusqlite::params![only_fork_mutation(prepared).request().digest().as_slice()],
            )
        })?;
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fresh_fork_rejects_adapter_failures() -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_first_commit_failure(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE erasure_records SET manifest_digest=X'00' WHERE request_digest=?1",
                rusqlite::params![only_fork_mutation(prepared).request().digest().as_slice()],
            )?;
            Ok(())
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_first_commit_failure(
        |connection, prepared| {
            connection.execute(
                "DELETE FROM timelines WHERE id=?1",
                rusqlite::params![prepared.child().fork_point.map(|point| point.0.to_string())],
            )?;
            Ok(())
        },
        ErasureErrorV1::StaleGeneration,
    )?;
    assert_sqlite_fork_first_commit_failure(
        |connection, prepared| {
            connection.execute(
                "INSERT INTO timelines (id, mode, chain_head) VALUES (?1, 'historical', zeroblob(32))",
                rusqlite::params![prepared.child().id.to_string()],
            )?;
            Ok(())
        },
        ErasureErrorV1::StaleGeneration,
    )?;
    assert_sqlite_fork_first_commit_failure(
        |connection, _| {
            connection.execute_batch(
                "CREATE TRIGGER reject_fork_receipt BEFORE INSERT ON erasure_fork_admissions
                 BEGIN SELECT RAISE(ABORT, 'receipt rejected'); END;",
            )
        },
        ErasureErrorV1::ReceiptCommitFailed,
    )?;
    assert_sqlite_fork_first_commit_failure(
        |connection, _| {
            connection.execute_batch(
                "CREATE TRIGGER reject_erasure_object BEFORE INSERT ON erasure_evidence
                 BEGIN SELECT RAISE(ABORT, 'object rejected'); END;",
            )
        },
        ErasureErrorV1::ReceiptCommitFailed,
    )?;
    assert_sqlite_fork_first_commit_failure(
        |connection, _| {
            connection.execute_batch(
                "CREATE TRIGGER reject_fork_recovery_proof
                 BEFORE INSERT ON erasure_fork_recovery_proofs
                 BEGIN SELECT RAISE(ABORT, 'proof rejected'); END;",
            )
        },
        ErasureErrorV1::ReceiptCommitFailed,
    )
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fresh_fork_rejects_a_locked_database() -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, _, prepared) = prepared_fork(SqliteStore::open_with_options(
        path,
        contended_store_options(),
    )?)?;
    let connection = rusqlite::Connection::open(path)?;
    connection.execute_batch("BEGIN IMMEDIATE")?;
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared),
        Err(ErasureErrorV1::ReceiptCommitFailed)
    );
    connection.execute_batch("ROLLBACK")?;
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_recovery_returns_none_for_unknown_operation(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let mut store = SqliteStore::open(path)?;
    let inventory = verified_empty_inventory(ERASURE_MAX_INVENTORY_REQUESTS)?;
    assert_eq!(
        recover_fork_admission(&mut store, reference(250), &inventory)?,
        None
    );
    let connection = rusqlite::Connection::open(path)?;
    connection.execute_batch("DROP TABLE erasure_fork_admissions")?;
    drop(connection);
    assert_eq!(
        recover_fork_admission(&mut store, reference(250), &inventory),
        Err(ErasureErrorV1::ReceiptCommitFailed)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_recovery_rejects_negative_persisted_sequence(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, _, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    let operation = prepared.operation();
    let successor_inventory = prepared.successor_inventory();
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    drop(store);
    let connection = rusqlite::Connection::open(path)?;
    connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
    connection.execute(
        "UPDATE erasure_fork_admissions SET fork_seq=-1 WHERE operation_digest=?1",
        rusqlite::params![operation.digest().as_slice()],
    )?;
    drop(connection);
    assert_eq!(
        recover_fork_admission(
            &mut SqliteStore::open(path)?,
            operation,
            successor_inventory,
        ),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_recovery_rejects_missing_or_corrupt_recovery_proof(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute(
                "DELETE FROM erasure_fork_recovery_proofs WHERE operation_digest=?1",
                rusqlite::params![prepared.operation().digest().as_slice()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute(
                "UPDATE erasure_fork_recovery_proofs SET proof_digest=zeroblob(32)
                 WHERE operation_digest=?1",
                rusqlite::params![prepared.operation().digest().as_slice()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE erasure_fork_recovery_proofs SET proof_digest=zeroblob(31)
                 WHERE operation_digest=?1",
                rusqlite::params![prepared.operation().digest().as_slice()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute(
                "UPDATE erasure_fork_recovery_proofs SET proof_cbor=X'00'
                 WHERE operation_digest=?1",
                rusqlite::params![prepared.operation().digest().as_slice()],
            )
        },
        ErasureErrorV1::InvalidEncoding,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE erasure_fork_recovery_proofs SET proof_digest=1
                 WHERE operation_digest=?1",
                rusqlite::params![prepared.operation().digest().as_slice()],
            )
        },
        ErasureErrorV1::ReceiptCommitFailed,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE erasure_fork_recovery_proofs SET proof_cbor=1
                 WHERE operation_digest=?1",
                rusqlite::params![prepared.operation().digest().as_slice()],
            )
        },
        ErasureErrorV1::ReceiptCommitFailed,
    )
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_rejects_rewritten_fork_indexes_and_inconsistent_effect_subject(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, _, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    let successor_inventory = prepared.successor_inventory();
    let operation = prepared.operation();
    let request = only_fork_mutation(&prepared).request();
    let manifest = only_fork_mutation(&prepared).next_manifest().digest();
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    drop(store);

    let connection = rusqlite::Connection::open(path)?;
    connection.execute(
        "INSERT INTO erasure_attempt_pages(request_digest, ordinal, reference_digest)
         VALUES(?1, ?2, ?3)",
        rusqlite::params![
            request.digest().as_slice(),
            1_i64,
            reference(230).digest().as_slice()
        ],
    )?;
    connection.execute(
        "INSERT INTO erasure_administrative_resolutions(request_digest, ordinal, reference_digest)
         VALUES(?1, ?2, ?3)",
        rusqlite::params![
            request.digest().as_slice(),
            2_i64,
            reference(231).digest().as_slice()
        ],
    )?;
    connection.execute(
        "UPDATE erasure_effects SET subject_digest=?1 WHERE manifest_digest=?2",
        rusqlite::params![
            reference(232).digest().as_slice(),
            manifest.digest().as_slice()
        ],
    )?;
    rewrite_sqlite_recovery_proof(&connection, &prepared, |value| {
        let mutation = recovery_proof_mutation_fields(value)?;
        let Some(Value::Array(indexes)) = mutation.get_mut(10) else {
            return Err(ErasureErrorV1::InvalidEncoding);
        };
        indexes.push(Value::Array(vec![
            Value::Integer(0.into()),
            Value::Integer(1.into()),
            digest_value(reference(230)),
        ]));
        indexes.push(Value::Array(vec![
            Value::Integer(2.into()),
            Value::Integer(2.into()),
            digest_value(reference(231)),
        ]));
        let Some(effect_subject) = mutation.get_mut(13) else {
            return Err(ErasureErrorV1::InvalidEncoding);
        };
        *effect_subject = digest_value(reference(232));
        Ok(())
    })?;
    drop(connection);
    assert_eq!(
        recover_fork_admission(
            &mut SqliteStore::open(path)?,
            operation,
            successor_inventory,
        ),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_recovery_proof_corruption_errors() -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_recovery_proof_rewrite_error(
        |value| {
            let mutation = recovery_proof_mutation_fields(value)?;
            let Some(effect_bytes) = mutation.get_mut(12) else {
                return Err(ErasureErrorV1::InvalidEncoding);
            };
            *effect_bytes = digest_value(reference(233));
            Ok(())
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_proof_rewrite_error(
        |value| {
            let mutation = recovery_proof_mutation_fields(value)?;
            let Some(objects) = mutation.get_mut(8) else {
                return Err(ErasureErrorV1::InvalidEncoding);
            };
            *objects = Value::Array(Vec::new());
            Ok(())
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_proof_rewrite_error(
        |value| {
            let mutation = recovery_proof_mutation_fields(value)?;
            let Some(Value::Array(states)) = mutation.get_mut(9) else {
                return Err(ErasureErrorV1::InvalidEncoding);
            };
            states.pop().ok_or(ErasureErrorV1::InvalidEncoding)?;
            Ok(())
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_proof_rewrite_error(
        |value| {
            let mutation = recovery_proof_mutation_fields(value)?;
            let Some(Value::Array(indexes)) = mutation.get_mut(10) else {
                return Err(ErasureErrorV1::InvalidEncoding);
            };
            indexes.pop().ok_or(ErasureErrorV1::InvalidEncoding)?;
            Ok(())
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_proof_rewrite_error(
        |value| {
            let mutation = recovery_proof_mutation_fields(value)?;
            let Some(next_manifest_bytes) = mutation.get_mut(7) else {
                return Err(ErasureErrorV1::InvalidEncoding);
            };
            *next_manifest_bytes = digest_value(reference(234));
            Ok(())
        },
        ErasureErrorV1::ProvenanceMissing,
    )
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_recovery_rejects_corrupt_persisted_state(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute(
                "UPDATE erasure_evidence SET object_cbor=X'00' WHERE reference_digest=?1",
                rusqlite::params![only_fork_mutation(prepared).new_objects()[0]
                    .reference()
                    .digest()
                    .as_slice()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute(
                "UPDATE erasure_states SET request_digest=zeroblob(32) WHERE state_digest=?1",
                rusqlite::params![only_fork_mutation(prepared).new_states()[0]
                    .reference()
                    .digest()
                    .as_slice()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE erasure_states SET request_digest=X'00' WHERE state_digest=?1",
                rusqlite::params![only_fork_mutation(prepared).new_states()[0]
                    .reference()
                    .digest()
                    .as_slice()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute(
                "UPDATE erasure_states SET state_cbor=X'00' WHERE state_digest=?1",
                rusqlite::params![only_fork_mutation(prepared).new_states()[0]
                    .reference()
                    .digest()
                    .as_slice()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE erasure_states SET request_digest='not-a-blob' WHERE state_digest=?1",
                rusqlite::params![only_fork_mutation(prepared).new_states()[0]
                    .reference()
                    .digest()
                    .as_slice()],
            )
        },
        ErasureErrorV1::ReceiptCommitFailed,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE erasure_states SET state_cbor='not-a-blob' WHERE state_digest=?1",
                rusqlite::params![only_fork_mutation(prepared).new_states()[0]
                    .reference()
                    .digest()
                    .as_slice()],
            )
        },
        ErasureErrorV1::ReceiptCommitFailed,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute(
                "UPDATE erasure_scope_nodes SET reference_digest=zeroblob(32)
                 WHERE request_digest=?1 AND ordinal=0",
                rusqlite::params![only_fork_mutation(prepared).request().digest().as_slice()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE erasure_scope_nodes SET reference_digest=X'00'
                 WHERE request_digest=?1 AND ordinal=0",
                rusqlite::params![only_fork_mutation(prepared).request().digest().as_slice()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    Ok(())
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_recovery_rejects_corrupt_effect_digests(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute(
                "UPDATE erasure_effects SET effect_digest=zeroblob(32) WHERE manifest_digest=?1",
                rusqlite::params![only_fork_mutation(prepared)
                    .next_manifest()
                    .digest()
                    .digest()
                    .as_slice()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE erasure_effects SET effect_digest=X'00' WHERE manifest_digest=?1",
                rusqlite::params![only_fork_mutation(prepared)
                    .next_manifest()
                    .digest()
                    .digest()
                    .as_slice()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE erasure_effects SET effect_digest='not-a-blob' WHERE manifest_digest=?1",
                rusqlite::params![only_fork_mutation(prepared)
                    .next_manifest()
                    .digest()
                    .digest()
                    .as_slice()],
            )
        },
        ErasureErrorV1::ReceiptCommitFailed,
    )?;
    Ok(())
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_recovery_rejects_corrupt_effect() -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_recovery_rejects_corrupt_effect_digests()?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute(
                "UPDATE erasure_effects SET subject_digest=zeroblob(32) WHERE manifest_digest=?1",
                rusqlite::params![only_fork_mutation(prepared)
                    .next_manifest()
                    .digest()
                    .digest()
                    .as_slice()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE erasure_effects SET subject_digest=X'00' WHERE manifest_digest=?1",
                rusqlite::params![only_fork_mutation(prepared)
                    .next_manifest()
                    .digest()
                    .digest()
                    .as_slice()],
            )
        },
        ErasureErrorV1::ProvenanceMissing,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE erasure_effects SET effect_cbor=X'00' WHERE manifest_digest=?1",
                rusqlite::params![only_fork_mutation(prepared)
                    .next_manifest()
                    .digest()
                    .digest()
                    .as_slice()],
            )
        },
        ErasureErrorV1::InvalidEncoding,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE erasure_effects SET effect_cbor='not-a-blob' WHERE manifest_digest=?1",
                rusqlite::params![only_fork_mutation(prepared)
                    .next_manifest()
                    .digest()
                    .digest()
                    .as_slice()],
            )
        },
        ErasureErrorV1::ReceiptCommitFailed,
    )?;
    assert_sqlite_fork_recovery_corruption_error(
        |connection, prepared| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE erasure_effects SET subject_digest='not-a-blob' WHERE manifest_digest=?1",
                rusqlite::params![only_fork_mutation(prepared)
                    .next_manifest()
                    .digest()
                    .digest()
                    .as_slice()],
            )
        },
        ErasureErrorV1::ReceiptCommitFailed,
    )?;
    Ok(())
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_fork_recovery_rejects_corrupt_effect_tables(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_recovery_sql_error(
        "DROP TABLE erasure_states",
        ErasureErrorV1::ReceiptCommitFailed,
    )?;
    assert_sqlite_fork_recovery_sql_error(
        "DROP TABLE erasure_effects",
        ErasureErrorV1::ReceiptCommitFailed,
    )
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_recovery_proof_rejects_corrupt_persisted_sides(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_fork_recovery_rejects_corrupt_persisted_state()?;
    assert_sqlite_fork_recovery_rejects_corrupt_effect()?;
    assert_sqlite_fork_recovery_rejects_corrupt_effect_tables()?;
    assert_sqlite_fork_recovery_proof_corruption_errors()
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_retry_rejects_corrupted_erasure_successor() -> Result<(), Box<dyn std::error::Error>>
{
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        connection.execute(
            "DELETE FROM erasure_evidence WHERE reference_digest=?1",
            rusqlite::params![only_fork_mutation(prepared).new_objects()[0]
                .reference()
                .digest()
                .as_slice()],
        )
    })?;
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        connection.execute(
            "DELETE FROM erasure_states WHERE state_digest=?1",
            rusqlite::params![only_fork_mutation(prepared).new_states()[0]
                .reference()
                .digest()
                .as_slice()],
        )
    })?;
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        connection.execute(
            "DELETE FROM erasure_scope_nodes WHERE request_digest=?1",
            rusqlite::params![only_fork_mutation(prepared).request().digest().as_slice()],
        )
    })?;
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        connection.execute(
            "DELETE FROM erasure_effects WHERE manifest_digest=?1",
            rusqlite::params![only_fork_mutation(prepared)
                .next_manifest()
                .digest()
                .digest()
                .as_slice()],
        )
    })?;
    assert_sqlite_fork_retry_rewritten_proof_error(
        |value| {
            let mutation = recovery_proof_mutation_fields(value)?;
            let Some(objects) = mutation.get_mut(8) else {
                return Err(ErasureErrorV1::InvalidEncoding);
            };
            *objects = Value::Array(Vec::new());
            Ok(())
        },
        ErasureErrorV1::PolicyConflict,
    )?;
    assert_sqlite_fork_retry_corruption(|connection, prepared| {
        connection.execute(
            "DELETE FROM erasure_fork_recovery_proofs WHERE operation_digest=?1",
            rusqlite::params![prepared.operation().digest().as_slice()],
        )
    })
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_exact_retry_preserves_proof_storage_errors() -> Result<(), Box<dyn std::error::Error>>
{
    for table in ["erasure_fork_recovery_proofs", "erasure_evidence"] {
        let database = tempfile::NamedTempFile::new()?;
        let path = database
            .path()
            .to_str()
            .ok_or(ErasureErrorV1::InvalidEncoding)?;
        let (store, gate, _, _, prepared) = prepared_fork(SqliteStore::open(path)?)?;
        assert_eq!(
            commit_fork_admission(&store, &gate, &prepared)?,
            pos_core::ErasureCasOutcomeV1::Applied
        );

        let connection = rusqlite::Connection::open(path)?;
        connection.execute_batch(&format!("DROP TABLE {table}"))?;
        drop(connection);

        assert_eq!(
            commit_fork_admission(&store, &gate, &prepared),
            Err(ErasureErrorV1::ReceiptCommitFailed),
            "exact retry must preserve the storage error for {table}"
        );
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_admission_rejects_stale_generation_without_partial_commit(
) -> Result<(), Box<dyn std::error::Error>> {
    let (store, gate, request, child, prepared) = prepared_fork(SqliteStore::open_in_memory()?)?;
    store.borrow_mut().create_timeline("generation-change")?;
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared),
        Err(ErasureErrorV1::StaleGeneration)
    );
    assert_eq!(store.borrow().scope_index_count(request)?, 0);
    assert!(!store
        .borrow_mut()
        .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?
        .topology()
        .contains(&child));
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_admission_reports_stale_generation_before_missing_parent(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_fork_admission_rejects_a_deleted_parent_as_stale(SqliteStore::open_in_memory()?)
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_exact_retry_rejects_a_deleted_parent() -> Result<(), Box<dyn std::error::Error>> {
    assert_fork_admission_exact_retry_rejects_a_deleted_parent(SqliteStore::open_in_memory()?)
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_admission_rejects_an_unreceipted_existing_successor(
) -> Result<(), Box<dyn std::error::Error>> {
    let (store, gate, _, child, prepared) = prepared_fork(SqliteStore::open_in_memory()?)?;
    assert_eq!(
        store
            .borrow_mut()
            .compare_and_swap(only_fork_mutation(&prepared).clone())?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared),
        Err(ErasureErrorV1::StaleGeneration)
    );
    assert!(!store
        .borrow_mut()
        .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?
        .topology()
        .contains(&child));
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_insert_failure_rolls_back_erasure_successor(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, _, request, child, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    drop(store);
    let connection = rusqlite::Connection::open(path)?;
    connection.execute_batch(&format!(
        "CREATE TRIGGER reject_erasure_child BEFORE INSERT ON timelines
         WHEN NEW.id = '{child}' BEGIN SELECT RAISE(ABORT, 'fault'); END;"
    ))?;
    drop(connection);

    let mut reopened = SqliteStore::open(path)?;
    let reopened_gate = bind_test_gate(&mut reopened)?;
    assert_eq!(
        commit_fork_admission_direct(&mut reopened, &reopened_gate, &prepared),
        Err(ErasureErrorV1::ReceiptCommitFailed)
    );
    assert_eq!(reopened.scope_index_count(request)?, 0);
    assert!(!reopened
        .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?
        .topology()
        .contains(&child));
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_owner_failure_rolls_back_child_and_erasure_successor(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, _, request, child, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    drop(store);
    let connection = rusqlite::Connection::open(path)?;
    connection.execute_batch(&format!(
        "CREATE TRIGGER reject_erasure_child_owner BEFORE INSERT ON timeline_owners
         WHEN NEW.timeline_id = '{child}' BEGIN SELECT RAISE(ABORT, 'fault'); END;"
    ))?;
    drop(connection);

    let mut reopened = SqliteStore::open(path)?;
    let reopened_gate = bind_test_gate(&mut reopened)?;
    assert_eq!(
        commit_fork_admission_direct(&mut reopened, &reopened_gate, &prepared),
        Err(ErasureErrorV1::ReceiptCommitFailed)
    );
    assert_eq!(reopened.scope_index_count(request)?, 0);
    assert!(!reopened
        .complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?
        .topology()
        .contains(&child));
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_effect_payloads_survive_file_backed_reopen() -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (shared, request, effects) = complete(SqliteStore::open(path)?)?;
    drop(shared);

    let reopened = SqliteStore::open(path)?;
    for (manifest, expected) in effects {
        assert_eq!(reopened.read_effect(manifest)?, expected);
        if let Some(subject) = expected.subject() {
            assert_eq!(reopened.effect_manifest(subject)?, Some(manifest));
        }
    }
    let mut coordinator = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::new(RefCell::new(reopened)),
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    let provenance = request.provenance();
    assert_eq!(
        coordinator.submit(request, provenance)?.lifecycle(),
        ErasureLifecycleV1::Complete
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_recovery_errors_survive_file_backed_reopen() -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (shared, request, _) = complete(SqliteStore::open(path)?)?;
    let manifest = shared
        .borrow()
        .read_manifest(request.reference())?
        .ok_or(ErasureErrorV1::ProvenanceMissing)?
        .digest();
    drop(shared);

    let raw = rusqlite::Connection::open(path)?;
    assert_eq!(
        raw.execute(
            "DELETE FROM erasure_evidence WHERE reference_digest=?1",
            rusqlite::params![request.reference().digest().as_slice()],
        )?,
        1
    );
    drop(raw);

    let mut failing = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::new(RefCell::new(SqliteStore::open(path)?)),
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    for _ in 0..2 {
        assert_eq!(
            failing.verified_state(request.reference()),
            Err(ErasureErrorV1::ProvenanceMissing)
        );
    }
    drop(failing);

    let mut observer = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::new(RefCell::new(SqliteStore::open(path)?)),
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    let failures = observer.recovery_errors(request.reference())?;
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].manifest(), Some(manifest));
    assert_eq!(failures[0].error(), ErasureErrorV1::ProvenanceMissing);

    let failure_reference = failures[0].reference();
    let raw = rusqlite::Connection::open(path)?;
    raw.execute(
        "UPDATE erasure_evidence SET object_cbor=?1 WHERE reference_digest=?2",
        rusqlite::params![vec![0xff_u8], failure_reference.digest().as_slice()],
    )?;
    drop(raw);
    assert_eq!(
        observer.verified_state(request.reference()),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
fn assert_sqlite_recovery_error_retention_failure(
    open: impl FnOnce(&str) -> Result<SqliteStore, pos_core::CoreError>,
    corrupt: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<()>,
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (shared, request, _) = complete(SqliteStore::open(path)?)?;
    let store = open(path)?;
    drop(shared);
    let raw = rusqlite::Connection::open(path)?;
    corrupt(&raw)?;
    drop(raw);

    let mut coordinator = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::new(RefCell::new(store)),
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: true,
            manifest_sequence: None,
        },
        reference(30),
    );
    assert_eq!(
        coordinator.verified_state(request.reference()),
        Err(ErasureErrorV1::ReceiptCommitFailed)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_recovery_error_retention_fails_closed_at_backend_boundaries(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_sqlite_recovery_error_retention_failure(SqliteStore::open_read_only, |_connection| {
        Ok(())
    })?;
    assert_sqlite_recovery_error_retention_failure(SqliteStore::open, |connection| {
        connection.execute_batch(
            "DROP TABLE erasure_recovery_errors;
             CREATE TABLE erasure_recovery_errors (request_digest BLOB NOT NULL)",
        )
    })?;
    assert_sqlite_recovery_error_retention_failure(SqliteStore::open, |connection| {
        connection.execute_batch(
            "CREATE TRIGGER deny_recovery_error_index_insert
             BEFORE INSERT ON erasure_recovery_errors
             BEGIN SELECT RAISE(ABORT, 'recovery error index denied'); END;",
        )
    })?;
    assert_sqlite_recovery_error_retention_failure(SqliteStore::open, |connection| {
        connection.execute_batch(
            "CREATE TRIGGER deny_recovery_evidence_insert
             BEFORE INSERT ON erasure_evidence
             BEGIN SELECT RAISE(ABORT, 'recovery evidence denied'); END;",
        )
    })?;
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_recovery_error_trigger_rollbacks_leave_no_partial_rows(
) -> Result<(), Box<dyn std::error::Error>> {
    for trigger in [
        "CREATE TRIGGER deny_recovery_error_index_insert
         BEFORE INSERT ON erasure_recovery_errors
         BEGIN SELECT RAISE(ABORT, 'recovery error index denied'); END;",
        "CREATE TRIGGER deny_recovery_evidence_insert
         BEFORE INSERT ON erasure_evidence
         BEGIN SELECT RAISE(ABORT, 'recovery evidence denied'); END;",
    ] {
        let database = tempfile::NamedTempFile::new()?;
        let path = database
            .path()
            .to_str()
            .ok_or(ErasureErrorV1::InvalidEncoding)?;
        let (shared, request, _) = complete(SqliteStore::open(path)?)?;
        let manifest = shared
            .borrow()
            .read_manifest(request.reference())?
            .ok_or(ErasureErrorV1::ProvenanceMissing)?
            .digest();
        drop(shared);

        let raw = rusqlite::Connection::open(path)?;
        raw.execute_batch(trigger)?;
        drop(raw);

        let expected_failure = ErasureRecoveryErrorV1::new(
            request.reference(),
            Some(manifest),
            request.reference(),
            ErasureErrorV1::ProvenanceMissing,
        )?;
        let mut coordinator = ErasureCoordinatorStateMachineV1::new(
            Host {
                store: Rc::new(RefCell::new(SqliteStore::open(path)?)),
                targets: vec![target()],
                topology_override: None,
                verify_exact_retry: false,
                fail_read_object: true,
                manifest_sequence: None,
            },
            reference(30),
        );
        assert_eq!(
            coordinator.verified_state(request.reference()),
            Err(ErasureErrorV1::ReceiptCommitFailed)
        );
        drop(coordinator);

        let observer = SqliteStore::open_read_only(path)?;
        assert!(observer
            .recovery_error_refs(request.reference())?
            .is_empty());
        assert_eq!(
            observer.read_object(expected_failure.reference()),
            Err(ErasureErrorV1::ProvenanceMissing)
        );
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_recovery_error_reads_reject_an_over_bound_index() -> Result<(), Box<dyn std::error::Error>>
{
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    drop(SqliteStore::open(path)?);

    let request = reference(30);
    let reserved_reference =
        ErasureRecoveryErrorV1::new(request, None, request, ErasureErrorV1::ReceiptCommitFailed)?
            .reference();
    let raw = rusqlite::Connection::open(path)?;
    let mut inserted = 0_usize;
    let mut candidate_ordinal = 0_usize;
    while inserted <= ERASURE_MAX_RECOVERY_ERRORS {
        let ordinal = u64::try_from(candidate_ordinal)?;
        let mut digest = [0_u8; 32];
        digest[..8].copy_from_slice(&ordinal.to_be_bytes());
        if ErasureReferenceV1::from_digest(digest) != reserved_reference {
            raw.execute(
                "INSERT INTO erasure_recovery_errors(request_digest,error_digest)
                 VALUES(?1,?2)",
                rusqlite::params![request.digest().as_slice(), digest.as_slice()],
            )?;
            inserted = inserted.saturating_add(1);
        }
        candidate_ordinal = candidate_ordinal.saturating_add(1);
    }
    drop(raw);

    let store = SqliteStore::open(path)?;
    assert_eq!(
        store.recovery_error_refs(request),
        Err(ErasureErrorV1::ScopeInvalid)
    );

    let malformed_database = tempfile::NamedTempFile::new()?;
    let malformed_path = malformed_database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    drop(SqliteStore::open(malformed_path)?);
    let malformed_connection = rusqlite::Connection::open(malformed_path)?;
    malformed_connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
    malformed_connection.execute(
        "INSERT INTO erasure_recovery_errors(request_digest,error_digest)
         VALUES(?1,?2)",
        rusqlite::params![request.digest().as_slice(), vec![1_u8]],
    )?;
    drop(malformed_connection);
    let malformed_store = SqliteStore::open(malformed_path)?;
    assert_eq!(
        malformed_store.recovery_error_refs(request),
        Err(ErasureErrorV1::ProvenanceMissing)
    );

    let schema_connection = rusqlite::Connection::open(path)?;
    schema_connection.execute_batch("DROP TABLE erasure_records")?;
    drop(schema_connection);
    let shared = Rc::new(RefCell::new(store));
    let mut coordinator = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: shared,
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    assert_eq!(
        coordinator.verified_state(request),
        Err(ErasureErrorV1::ScopeInvalid)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_recovery_rejects_a_missing_durable_attempt_effect(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (shared, request, effects) = complete(SqliteStore::open(path)?)?;
    let attempt = effects
        .first()
        .and_then(|(_, effect)| effect.subject())
        .ok_or(ErasureErrorV1::ProvenanceMissing)?;
    drop(shared);
    let raw = rusqlite::Connection::open(path)?;
    assert_eq!(
        raw.execute(
            "DELETE FROM erasure_effects WHERE subject_digest=?1",
            rusqlite::params![attempt.digest().as_slice()],
        )?,
        1
    );
    drop(raw);

    let mut coordinator = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::new(RefCell::new(SqliteStore::open(path)?)),
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    assert_eq!(
        coordinator.submit(request.clone(), request.provenance()),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_recovery_rejects_a_corrupted_durable_attempt_effect(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (shared, request, effects) = complete(SqliteStore::open(path)?)?;
    let manifest = effects
        .first()
        .map(|(manifest, _)| *manifest)
        .ok_or(ErasureErrorV1::ProvenanceMissing)?;
    drop(shared);
    let raw = rusqlite::Connection::open(path)?;
    assert_eq!(
        raw.execute(
            "UPDATE erasure_effects SET effect_cbor=?1 WHERE manifest_digest=?2",
            rusqlite::params![&[0xff_u8], manifest.digest().as_slice()],
        )?,
        1
    );
    drop(raw);

    let mut coordinator = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::new(RefCell::new(SqliteStore::open(path)?)),
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: false,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    assert_eq!(
        coordinator.submit(request.clone(), request.provenance()),
        Err(ErasureErrorV1::InvalidEncoding)
    );
    Ok(())
}

#[test]
fn raw_index_variants_remain_explicitly_named() {
    assert!(matches!(
        ErasureIndexInsertV1::AttemptPage {
            ordinal: 0,
            reference: reference(1),
        },
        ErasureIndexInsertV1::AttemptPage { .. }
    ));
    assert!(matches!(
        ErasureIndexInsertV1::ScopeNode {
            ordinal: 0,
            reference: reference(2),
        },
        ErasureIndexInsertV1::ScopeNode { .. }
    ));
    assert!(matches!(
        ErasureIndexInsertV1::AdministrativeResolution {
            ordinal: 0,
            reference: reference(3),
        },
        ErasureIndexInsertV1::AdministrativeResolution { .. }
    ));
}

/// Store options for a test that holds a lock until the store fails closed: the lock is held
/// throughout, so a short wait reaches the same outcome as the four-second default.
#[cfg(feature = "sqlite")]
const fn contended_store_options() -> SqliteStoreOpenOptionsV1 {
    SqliteStoreOpenOptionsV1 {
        busy_timeout: std::time::Duration::from_millis(100),
    }
}

fn fork_admission_child<S: ErasureForkPersistencePortV1>(
    store: &S,
    operation: ErasureReferenceV1,
) -> Result<Option<TimelineId>, ErasureErrorV1> {
    ErasureForkPersistencePortV1::fork_admission_child(store, operation)
}

fn assert_fork_receipt_lookup_scales<S: ErasureForkPersistencePortV1>(
    store: &S,
    operation: ErasureReferenceV1,
    child: TimelineId,
    lookups: u32,
) -> Result<(), ErasureErrorV1> {
    let started = std::time::Instant::now();
    for index in 0..lookups {
        let (probe, expected) = if index % 2 == 0 {
            (operation, Some(child))
        } else {
            (reference(251), None)
        };
        assert_eq!(fork_admission_child(store, probe)?, expected);
    }
    assert!(started.elapsed() < std::time::Duration::from_mins(1));
    Ok(())
}

#[test]
fn memory_fork_receipt_lookup_returns_the_child_without_the_timelines(
) -> Result<(), Box<dyn std::error::Error>> {
    let (store, gate, _, child, prepared) = prepared_fork(MemoryStore::new())?;
    let operation = prepared.operation();
    assert_eq!(fork_admission_child(&*store.borrow(), operation)?, None);
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    assert_eq!(
        fork_admission_child(&*store.borrow(), operation)?,
        Some(child)
    );
    assert_eq!(
        fork_admission_child(&*store.borrow(), reference(251))?,
        None
    );
    assert_fork_receipt_lookup_scales(&*store.borrow(), operation, child, 80_000)?;
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_receipt_lookup_survives_restart_and_a_deleted_child(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, child, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    let operation = prepared.operation();
    assert_eq!(fork_admission_child(&*store.borrow(), operation)?, None);
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    drop(store);
    let connection = rusqlite::Connection::open(path)?;
    assert_eq!(
        connection.execute(
            "DELETE FROM timelines WHERE id=?1",
            rusqlite::params![child.to_string()],
        )?,
        1
    );
    drop(connection);
    let reopened = SqliteStore::open(path)?;
    assert_eq!(fork_admission_child(&reopened, operation)?, Some(child));
    assert_eq!(fork_admission_child(&reopened, reference(251))?, None);
    assert_fork_receipt_lookup_scales(&reopened, operation, child, 80_000)?;
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_receipt_lookup_rejects_a_malformed_child_identity(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let (store, gate, _, _, prepared) = prepared_fork(SqliteStore::open(path)?)?;
    let operation = prepared.operation();
    assert_eq!(
        commit_fork_admission(&store, &gate, &prepared)?,
        pos_core::ErasureCasOutcomeV1::Applied
    );
    let connection = rusqlite::Connection::open(path)?;
    assert_eq!(
        connection.execute(
            "UPDATE erasure_fork_admissions SET child_id='not-a-timeline'
             WHERE operation_digest=?1",
            rusqlite::params![operation.digest().as_slice()],
        )?,
        1
    );
    drop(connection);
    assert_eq!(
        fork_admission_child(&SqliteStore::open(path)?, operation),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_fork_receipt_lookup_reports_a_missing_receipt_table(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or(ErasureErrorV1::InvalidEncoding)?;
    let store = SqliteStore::open(path)?;
    let connection = rusqlite::Connection::open(path)?;
    connection.execute_batch("DROP TABLE erasure_fork_admissions")?;
    drop(connection);
    assert_eq!(
        fork_admission_child(&store, reference(250)),
        Err(ErasureErrorV1::ReceiptCommitFailed)
    );
    Ok(())
}
