//! A start after a frozen erasure, against the real `SQLite` store and the
//! real coordinator host.
#![cfg(target_os = "linux")]

#[path = "../../pos-core/tests/support/erasure.rs"]
pub mod erasure_support;

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;

use pos_core::erasure::target_closure_digest;
use pos_core::{
    local_erasure_body_digest_v1, local_erasure_id_v1, local_erasure_request_v1, EntityId,
    ErasureAcknowledgementProvenanceV1, ErasureAdministrativeResolutionV1,
    ErasureAtomicFreezeAdmissionInputV1, ErasureAtomicFreezeAdmissionV1,
    ErasureAtomicFreezeResultV1, ErasureAttemptQuotaReservationV1, ErasureAuthorizationDecisionV1,
    ErasureCorrectionProvenanceV1, ErasureDestructionCommandV1, ErasureErrorV1,
    ErasureForkAdmissionInputV1, ErasureForkScopeRequirementV1, ErasureFreezeAdmissionEvidenceV1,
    ErasureFreezeAuthorizationEvidenceV1, ErasureInventoryPersistencePortV1, ErasureLifecycleV1,
    ErasureObligationSetInputV1, ErasureObligationSetV1, ErasureObligationV1,
    ErasureReceiptInputV1, ErasureReceiptV1, ErasureRecoveryLimitsV1, ErasureReferenceV1,
    ErasureReplayClaimV1, ErasureRequestInputV1, ErasureRequestV1, ErasureRetryAdmissionV1,
    ErasureScopeCommitmentInputV1, ErasureScopeCommitmentV1, ErasureScopeExtensionV1,
    ErasureScopeV1, ErasureStateTransitionV1, ErasureVerifiedTopologyObservationV1,
    LocalErasureAuthorizationV1, LocalErasureIdempotencyV1, ResidentDestructionReasonV1,
    ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyStateV1, ResidentKeyStorePortV1,
    ResidentRoleV1, TimelineId, TimelineMeta, WallTime, ERASURE_MAX_INVENTORY_REQUESTS,
};
use pos_crypto::resident::key_file::ResidentDeletionV1;
use pos_resident_keys::{
    check_start, resident_start_query, ResidentFileStateV1, ResidentKeyConfigV1, ResidentKeyHolder,
    ResidentStartPlanV1,
};
use pos_runtime::{
    ErasureAuthorityReadViewV1, ErasureCoordinatorAuthorityV1, ErasureCoordinatorCompositionV1,
    ErasureExecutionHostV1,
};
use pos_store::sqlite::SqliteStore;
use pos_store::StoreConfig;
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::erasure_support::{
    freeze_evidence_fixture, obligation, persistence_target, reference, FreezeEvidenceFixtureInput,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// An authority that lets one erasure be submitted, authorized and frozen.
struct FreezeOnly;

impl ErasureCoordinatorAuthorityV1 for FreezeOnly {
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
        Ok(())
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
        _request: &ErasureRequestV1,
        _admission: &ErasureRetryAdmissionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_acknowledgement_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_receipt_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _attempt: &ErasureRetryAdmissionV1,
        _receipt: &ErasureReceiptV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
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
        let targets = vec![persistence_target()];
        let obligations = vec![obligation(request, persistence_target())?];
        let obligation_set = ErasureObligationSetV1::new(ErasureObligationSetInputV1 {
            request,
            obligations: obligations
                .iter()
                .map(ErasureObligationV1::reference)
                .collect(),
            policy: reference(6),
            trust: reference(8),
        })?;
        let scope = ErasureScopeCommitmentInputV1 {
            request,
            scope_members: vec![reference(9)],
            scope_timeline_ids: Vec::new(),
            target_closure: target_closure_digest(&targets),
            lineage_rule: Some(reference(100)),
        };
        let scope_commitment = ErasureScopeCommitmentV1::new(scope.clone())?.reference();
        let freeze_position = requested
            .freeze_position
            .ok_or(ErasureErrorV1::ScopeInvalid)?;
        let evidence = requested.provenance.digest();
        let (freeze_admission_evidence, freeze_authorization_evidence) =
            freeze_evidence_fixture(FreezeEvidenceFixtureInput {
                request,
                scope_commitment,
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
        .map(|admission| ErasureAtomicFreezeResultV1::Admitted(Box::new(admission)))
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

const fn entity(byte: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([byte; 16]))
}

/// One erasure request of the local host for `person`, with the records that
/// say whose it is.
fn local_request(person: EntityId) -> Result<(ErasureRequestV1, [Vec<u8>; 2]), ErasureErrorV1> {
    let principal_ref = reference(120);
    let erasure_id = local_erasure_id_v1(principal_ref, person, reference(41))?;
    let request = local_erasure_request_v1(erasure_id)?;
    let authorization = LocalErasureAuthorizationV1 {
        principal_ref,
        actor_entity: person,
        operation: "erasure.request".to_owned(),
        authority_registry_digest: reference(121),
        authority_chain: TimelineId::from_ulid(Ulid::from_bytes([122; 16])),
        chain_head_position: 1,
        revocation_epoch: 0,
        erq1_request: request,
    };
    let idempotency = LocalErasureIdempotencyV1 {
        idempotency_key_digest: reference(41),
        body_digest: local_erasure_body_digest_v1(ErasureScopeV1::PrivateSubjectData)?,
    };
    let record = ErasureRequestV1::new(ErasureRequestInputV1 {
        request,
        subject: reference(2),
        scope: ErasureScopeV1::PrivateSubjectData,
        selectors: vec![reference(3)],
        requester: reference(4),
        authorization: authorization.reference()?,
        policy: reference(6),
        request_position: 9,
        horizon_position: 20,
        provenance: idempotency.reference()?,
    })?;
    let retained = [
        authorization.to_canonical_cbor()?,
        idempotency.to_canonical_cbor()?,
    ];
    Ok((record, retained))
}

/// Submit, authorize and freeze one erasure of `person` in the store at
/// `path`, and return its request.
fn freeze(path: &str, person: EntityId) -> TestResult<ErasureReferenceV1> {
    let (record, retained) = local_request(person)?;
    let mut store = SqliteStore::open(path)?;
    for object in &retained {
        store.retain_erasure_object(object, 8_192)?;
    }
    drop(store);
    let composition = ErasureCoordinatorCompositionV1::new(Arc::new(FreezeOnly), reference(30))?;
    let limits = ErasureRecoveryLimitsV1::from_maximum_requests(ERASURE_MAX_INVENTORY_REQUESTS)?;
    let config = StoreConfig::Sqlite {
        path: path.to_owned(),
    };
    let mut host = ErasureExecutionHostV1::open_with_authority(config, &composition, limits)?;
    let request = record.reference();
    let provenance = record.provenance();
    let mut commands = host.command_sender()?;
    commands.submit_erasure_request(record, provenance)?;
    commands.authorize_erasure_request(request, reference(32))?;
    commands.freeze_access(
        request,
        &ErasureStateTransitionV1 {
            lifecycle: ErasureLifecycleV1::AccessFrozen,
            freeze_position: Some(10),
            pending_owners: Vec::new(),
            failed_owners: Vec::new(),
            acknowledged_targets: Vec::new(),
            replay_claim: ErasureReplayClaimV1::Exact,
            provenance: reference(11),
        },
    )?;
    Ok(request)
}

fn config(state_directory: &Path) -> ResidentKeyConfigV1 {
    ResidentKeyConfigV1 {
        holder: ResidentHolderV1::Gateway,
        state_directory: state_directory.to_path_buf(),
        roles: vec![ResidentRoleV1::PersonSpeech],
        second_place: None,
        other_directories: Vec::new(),
    }
}

fn file_key() -> Zeroizing<[u8; 32]> {
    Zeroizing::new([0x33; 32])
}

/// The three steps of a start.
fn start(
    holder: &mut ResidentKeyHolder,
    store: &mut SqliteStore,
) -> TestResult<ResidentStartPlanV1> {
    let gateway = ResidentHolderV1::Gateway;
    let file = ResidentFileStateV1::Read(holder.facts());
    let facts = store.resident_start_facts(&resident_start_query(gateway, &file, None))?;
    let plan = check_start(gateway, &file, None, &facts)?.ok_or("nothing to start")?;
    let (plan, _) = holder.begin_start(plan, WallTime::now())?;
    store.apply_resident_start(&plan.store)?;
    assert_eq!(holder.finish_start()?.record, None);
    Ok(plan)
}

#[test]
fn a_start_after_a_frozen_erasure_destroys_and_logs_the_persons_key() -> TestResult {
    let directory = tempfile::tempdir()?;
    fs::set_permissions(directory.path(), Permissions::from_mode(0o700))?;
    let database = directory.path().join("store.sqlite");
    let path = database.to_str().ok_or("non-UTF-8 path")?;
    let person = entity(0x66);

    let mut store = SqliteStore::open(path)?;
    let mut holder = ResidentKeyHolder::create(config(directory.path()), file_key(), None)?;
    start(&mut holder, &mut store)?;
    holder.make_keys()?;
    let key = holder
        .take_ready(ResidentRoleV1::PersonSpeech)?
        .ok_or("no ready key")?;
    let room = entity(0x55);
    let assignment = ResidentKeyAssignmentV1::PersonSpeech { room, person };
    let seen = store.resident_highest_time()?;
    store.assign_resident_key(key, assignment, false, seen)?;
    holder.mark_handed_out(key)?;
    drop(store);
    drop(holder);

    let request = freeze(path, person)?;
    let mut store = SqliteStore::open(path)?;
    // The erasure driver does this before the key goes.
    let reason = ResidentDestructionReasonV1::Erasure(request);
    store.begin_resident_key_destruction(key, reason)?;

    let mut holder = ResidentKeyHolder::open(config(directory.path()), file_key())?;
    let plan = start(&mut holder, &mut store)?;
    let logged: Vec<_> = plan
        .file
        .actions
        .log
        .iter()
        .filter_map(|(deletion, _)| match deletion {
            ResidentDeletionV1::Erasure {
                person,
                key_ids,
                request_digest,
                ..
            } => Some((*person, key_ids.clone(), *request_digest)),
            _ => None,
        })
        .collect();
    assert_eq!(logged, [(person, vec![key], request)]);
    assert_eq!(plan.store.destroyed, [key]);
    assert!(holder.facts().keys.iter().all(|fact| fact.key_id != key));
    let row = store.resident_key(key)?.ok_or("no row")?;
    assert_eq!(row.state, ResidentKeyStateV1::Destroyed);

    let again = start(&mut holder, &mut store)?;
    assert!(again.file.actions.log.is_empty());
    let noted: Vec<_> = again
        .store
        .file
        .logged_erasures
        .iter()
        .map(|erasure| (erasure.request, erasure.person))
        .collect();
    assert_eq!(noted, [(request, person)]);
    Ok(())
}
