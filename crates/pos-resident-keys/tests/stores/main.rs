//! The key holder and the start check against the real memory and `SQLite`
//! stores, with real erasures and grants.
//!
//! This root is the one place that drives a holder: every test module writes,
//! starts and looks through what is here.
#![cfg(target_os = "linux")]

#[path = "../../../pos-core/tests/support/erasure.rs"]
pub mod erasure_support;

use std::cell::{RefCell, RefMut};
use std::fs::{self, DirBuilder, Permissions};
use std::num::NonZeroU64;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use pos_core::erasure::{target_closure_digest, ErasureAuthorizationDecisionV1};
use pos_core::{
    local_erasure_body_digest_v1, local_erasure_id_v1, local_erasure_request_v1, AdmissionClock,
    AppendDedupScope, CanonicalBytes, ConsentAppendPermit, ConsentAuthority,
    ConsentAuthorityOriginV1, ConsentRevokedV1, CoreError, EntityId,
    ErasureAcknowledgementOutcomeV1, ErasureAcknowledgementProvenanceV1, ErasureAcknowledgementV1,
    ErasureAdministrativeResolutionV1, ErasureArtifactTransitionV1,
    ErasureAtomicFreezeAdmissionInputV1, ErasureAtomicFreezeAdmissionV1,
    ErasureAtomicFreezeResultV1, ErasureAttemptQuotaReservationV1, ErasureContainmentGateV1,
    ErasureCoordinatorPortV1, ErasureCoordinatorStateMachineV1, ErasureCorrectionProvenanceV1,
    ErasureDestructionCommandV1, ErasureErrorV1, ErasureForkAdmissionInputV1,
    ErasureFreezeAdmissionEvidenceV1, ErasureFreezeAuthorizationEvidenceV1,
    ErasureFreezeAuthorizationVerifierV1, ErasureInventoryCategoryV1,
    ErasureInventoryObservationV1, ErasureInventoryPersistencePortV1, ErasureInventoryResultV1,
    ErasureLifecycleV1, ErasureObligationSetInputV1, ErasureObligationSetV1, ErasureObligationV1,
    ErasurePersistencePortV1, ErasureReceiptInputV1, ErasureReceiptInventoriesV1, ErasureReceiptV1,
    ErasureRecoveryAuthorizationVerifierV1, ErasureReferenceV1, ErasureReplayClaimV1,
    ErasureRequestInputV1, ErasureRequestV1, ErasureRequiredTargetV1, ErasureRetryAdmissionV1,
    ErasureScopeCommitmentInputV1, ErasureScopeCommitmentV1, ErasureScopeExtensionV1,
    ErasureScopeV1, ErasureStateResolverV1, ErasureStateTransitionV1, ErasureStateV1,
    ErasureVerifiedTopologyObservationV1, EventDraft, EventId, EventStore, Hash, KeyIdentityV1,
    KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, Kind, LocalErasureAuthorizationV1,
    LocalErasureIdempotencyV1, ResidentDestructionReasonV1, ResidentEndCauseV1,
    ResidentErasureClassV1, ResidentErasureIdentityV1, ResidentFileNoteV1, ResidentGrantRefV1,
    ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyRowV1, ResidentKeyStateV1,
    ResidentKeyStoreErrorV1, ResidentKeyStorePortV1, ResidentLogGrantV1, ResidentNotedFileV1,
    ResidentPersonDestructionV1, ResidentRoleV1, ResidentStartFactsV1, ResidentStartQueryV1,
    TimelineEventEnvelopeV1, TimelineId, WallTime, EVENT_TYPE_CONSENT_GRANTED_V1,
    EVENT_TYPE_CONSENT_REVOKED_V1,
};
use pos_crypto::key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial};
use pos_crypto::resident::key_file::{
    ResidentCopyNoteV1, ResidentDeletionV1, ResidentFirstHeldV1, ResidentKeyFileV1,
};
use pos_crypto::resident::keys::{ResidentRecoveryKeyV1, ResidentRecoveryPublicKeyV1};
use pos_crypto::signing::generate_keypair;
use pos_resident_keys::{
    check_start, resident_start_query, ResidentFileStateV1, ResidentKeyConfigV1, ResidentKeyHolder,
    ResidentLookV1, ResidentPlaceAnswerV1, ResidentRegistryActionV1, ResidentStartPlanV1,
    ResidentStartRefusalV1,
};
use pos_store::consent_seed::ConsentSeedingStoreV1;
use pos_store::memory::MemoryStore;
use pos_store::sqlite::SqliteStore;
use tempfile::TempDir;
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::erasure_support::{
    freeze_evidence_fixture, obligation, persistence_target, reference, retry_admission,
    FreezeEvidenceFixtureInput, RetryAdmissionFixture,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Runs each check once against each store.
macro_rules! on_both {
    ($($check:ident),+ $(,)?) => {
        mod memory {
            $(
                #[test]
                fn $check() -> crate::TestResult {
                    super::$check::<pos_store::memory::MemoryStore>()
                }
            )+
        }
        mod sqlite {
            $(
                #[test]
                fn $check() -> crate::TestResult {
                    super::$check::<pos_store::sqlite::SqliteStore>()
                }
            )+
        }
    };
}

mod copies;
mod crashes;
mod person;
mod reasons;
mod repeats;
mod withdrawn;
mod wrong_state;

const GATEWAY: ResidentHolderV1 = ResidentHolderV1::Gateway;

const FILE_KEY: [u8; 32] = [0x33; 32];

/// The room of the tests that need only one.
const ROOM: EntityId = entity(0x55);

const fn entity(byte: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([byte; 16]))
}

const fn micros(micros: u64) -> WallTime {
    WallTime::from_micros(micros)
}

const fn speech(person: EntityId) -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::PersonSpeech { room: ROOM, person }
}

const fn room_speech(room: EntityId) -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::RoomSpeech { room }
}

/// The microseconds that a store's clock reads.
#[derive(Clone, Default)]
struct SetClock(Arc<AtomicU64>);

impl SetClock {
    fn set(&self, micros: u64) {
        self.0.store(micros, Ordering::SeqCst);
    }
}

impl AdmissionClock for SetClock {
    fn now(&mut self) -> Result<WallTime, CoreError> {
        Ok(micros(self.0.load(Ordering::SeqCst)))
    }
}

/// One of the two stores.
trait Database:
    EventStore
    + ResidentKeyStorePortV1
    + ErasurePersistencePortV1
    + ErasureInventoryPersistencePortV1
    + ConsentSeedingStoreV1
    + Sized
{
    /// Whether the data outlives the process.
    const ON_DISK: bool;

    /// Opens the store that keeps its data under `directory`.
    fn open_at(directory: &Path, clock: SetClock) -> TestResult<Self>;
}

impl Database for MemoryStore {
    const ON_DISK: bool = false;

    fn open_at(_directory: &Path, clock: SetClock) -> TestResult<Self> {
        Ok(Self::with_clock(Box::new(clock)))
    }
}

impl Database for SqliteStore {
    const ON_DISK: bool = true;

    fn open_at(directory: &Path, clock: SetClock) -> TestResult<Self> {
        let database = directory.join("store.sqlite");
        let path = database.to_str().ok_or("non-UTF-8 path")?;
        Ok(Self::open_with_clock(path, Box::new(clock))?)
    }
}

/// Binds what a serving Gateway binds to the store it opens.
fn bind<D: Database>(store: &mut D, permit: ConsentAppendPermit) -> TestResult {
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    store.bind_consent_authority(permit)?;
    Ok(())
}

/// The coordinator's host: it admits everything and keeps it in the store.
struct Host<S> {
    store: Rc<RefCell<S>>,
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
        self.store.borrow().read_manifest(request)
    }

    fn read_object(&self, reference: ErasureReferenceV1) -> Result<Vec<u8>, ErasureErrorV1> {
        self.store.borrow().read_object(reference)
    }

    crate::impl_erasure_persistence_forwarding!();

    fn compare_and_swap(
        &mut self,
        mutation: pos_core::PreparedErasureCasV1,
    ) -> Result<pos_core::ErasureCasOutcomeV1, ErasureErrorV1> {
        self.store.borrow_mut().compare_and_swap(mutation)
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
        _resolution: &ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_attempt_admission(
        &self,
        _request: &ErasureRequestV1,
        _admission: &ErasureRetryAdmissionV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_acknowledgement(
        &self,
        _acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn validate_receipt(
        &self,
        _attempt: &ErasureRetryAdmissionV1,
        _receipt: &ErasureReceiptV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }
}

impl<S: ErasurePersistencePortV1> ErasureCoordinatorPortV1 for Host<S> {
    fn complete_erasure_inventory_observation(
        &self,
        _maximum_requests: usize,
    ) -> Result<ErasureInventoryObservationV1, ErasureErrorV1> {
        Err(ErasureErrorV1::ProvenanceMissing)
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
        _correction: &ErasureCorrectionProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn admit_atomic_freeze(
        &self,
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
        let evidence = requested.provenance.digest();
        let freeze_position = requested.freeze_position.unwrap_or(10);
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
        _resolution: &ErasureAdministrativeResolutionV1,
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

/// One erasure request of the local host, with the records that say whose it
/// is. The same person and key make the same request in every store.
struct Erasure {
    record: ErasureRequestV1,
    identity: ResidentErasureIdentityV1,
    retained: [Vec<u8>; 2],
}

impl Erasure {
    fn private(person: EntityId, key: u8) -> TestResult<Self> {
        Self::new(person, key, ResidentErasureClassV1::PrivateSubjectData)
    }

    fn new(person: EntityId, key: u8, class: ResidentErasureClassV1) -> TestResult<Self> {
        let scope = match class {
            ResidentErasureClassV1::PrivateSubjectData => ErasureScopeV1::PrivateSubjectData,
            ResidentErasureClassV1::ConsentedSharedData => ErasureScopeV1::ConsentedSharedData,
        };
        let principal_ref = reference(120);
        let erasure_id = local_erasure_id_v1(principal_ref, person, reference(key))?;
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
            idempotency_key_digest: reference(key),
            body_digest: local_erasure_body_digest_v1(scope)?,
        };
        let record = ErasureRequestV1::new(ErasureRequestInputV1 {
            request,
            subject: reference(2),
            scope,
            selectors: vec![reference(3)],
            requester: reference(4),
            authorization: authorization.reference()?,
            policy: reference(6),
            request_position: 9,
            horizon_position: 20,
            provenance: idempotency.reference()?,
        })?;
        Ok(Self {
            record,
            identity: ResidentErasureIdentityV1 {
                request,
                erasure_id,
                person,
                class,
            },
            retained: [
                authorization.to_canonical_cbor()?,
                idempotency.to_canonical_cbor()?,
            ],
        })
    }

    const fn request(&self) -> ErasureReferenceV1 {
        self.identity.request
    }

    const fn reason(&self) -> ResidentDestructionReasonV1 {
        ResidentDestructionReasonV1::Erasure(self.identity.request)
    }

    /// The log entry of this erasure with the keys destroyed for it.
    fn deletion(&self, keys: &[[u8; 16]]) -> ResidentDeletionV1 {
        let mut key_ids = keys.to_vec();
        key_ids.sort_unstable();
        ResidentDeletionV1::Erasure {
            person: self.identity.person,
            key_ids,
            erasure_id: self.identity.erasure_id,
            request_digest: self.identity.request,
            class: self.identity.class,
        }
    }
}

/// A `remember` grant, held by a store or only named by a log.
#[derive(Clone, Copy)]
struct Grant {
    given: ResidentGrantRefV1,
    digest: Hash,
    person: EntityId,
    room: EntityId,
}

impl Grant {
    /// A grant that no store holds.
    const fn unheld(byte: u8, person: EntityId) -> Self {
        Self {
            given: ResidentGrantRefV1 {
                timeline: TimelineId::from_ulid(Ulid::from_bytes([byte; 16])),
                event: EventId::from_ulid(Ulid::from_bytes([byte; 16])),
            },
            digest: Hash::from_bytes([byte; 32]),
            person,
            room: ROOM,
        }
    }

    const fn memory(&self) -> ResidentKeyAssignmentV1 {
        ResidentKeyAssignmentV1::Memory {
            room: self.room,
            person: self.person,
            grant: self.given,
            grant_digest: self.digest,
        }
    }

    /// The log entry of its revocation.
    const fn ending(&self, key_id: Option<[u8; 16]>) -> ResidentDeletionV1 {
        self.ended(ResidentEndCauseV1::Revoked, key_id)
    }

    const fn ended(
        &self,
        cause: ResidentEndCauseV1,
        key_id: Option<[u8; 16]>,
    ) -> ResidentDeletionV1 {
        ResidentDeletionV1::PermissionEnded {
            room: self.room,
            person: self.person,
            key_id,
            grant_timeline: self.given.timeline,
            grant_event: self.given.event,
            grant_digest: self.digest,
            cause,
        }
    }

    const fn log_grant(&self) -> ResidentLogGrantV1 {
        ResidentLogGrantV1 {
            grant: self.given,
            digest: self.digest,
        }
    }
}

const fn artifact_result(target: ErasureRequiredTargetV1) -> ErasureInventoryResultV1 {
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

/// One database with its clock.
struct Data<D> {
    store: Rc<RefCell<D>>,
    clock: SetClock,
    directory: TempDir,
    permit: ConsentAppendPermit,
    signer: Option<SigningKeyMaterial>,
    timelines: u32,
}

impl<D: Database> Data<D> {
    fn new() -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        let clock = SetClock::default();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let permit = authority.serving_append_permit()?;
        let mut store = D::open_at(directory.path(), clock.clone())?;
        bind(&mut store, permit)?;
        Ok(Self {
            store: Rc::new(RefCell::new(store)),
            clock,
            directory,
            permit,
            signer: None,
            timelines: 0,
        })
    }

    /// Opens a store on disk again; one in memory has nothing to reopen.
    fn restart(&self) -> TestResult {
        if D::ON_DISK {
            let mut store = D::open_at(self.directory.path(), self.clock.clone())?;
            bind(&mut store, self.permit)?;
            *self.store.borrow_mut() = store;
        }
        Ok(())
    }

    fn port(&self) -> RefMut<'_, D> {
        self.store.borrow_mut()
    }

    /// The Gateway's step for one person key row of a start.
    fn change_registry(&self, action: &ResidentRegistryActionV1) -> TestResult {
        if action.lost {
            self.port().record_resident_person_key_lost(action.key_id)?;
            return Ok(());
        }
        if let Some(digest) = action.log_entry {
            let destruction = ResidentPersonDestructionV1::LogEntry(digest);
            self.port()
                .begin_resident_person_key_destruction(action.key_id, destruction)?;
        }
        self.port()
            .finish_resident_person_key_destruction(action.key_id)?;
        Ok(())
    }

    fn facts(&self) -> TestResult<ResidentStartFactsV1> {
        self.facts_naming(Vec::new())
    }

    fn facts_naming(
        &self,
        log_grants: Vec<ResidentLogGrantV1>,
    ) -> TestResult<ResidentStartFactsV1> {
        Ok(self.port().resident_start_facts(&ResidentStartQueryV1 {
            holder: GATEWAY,
            log_grants,
            principal_grant: None,
        })?)
    }

    /// The requests of the erasures noted to be repeated: while there is one,
    /// the routes stay closed.
    fn noted_repeats(&self) -> TestResult<Vec<ErasureReferenceV1>> {
        let repeats = self.facts()?.repeats;
        Ok(repeats
            .iter()
            .map(|repeat| repeat.note.identity.request)
            .collect())
    }

    /// The persons of the withdrawn permissions, in order.
    fn withdrawn_persons(&self) -> TestResult<Vec<EntityId>> {
        let mut persons: Vec<EntityId> = self
            .facts()?
            .withdrawn
            .iter()
            .map(|note| note.person)
            .collect();
        persons.sort_unstable();
        Ok(persons)
    }

    fn row(&self, key_id: [u8; 16]) -> TestResult<ResidentKeyRowV1> {
        let row = self.port().resident_key(key_id)?;
        Ok(row.ok_or("no row")?)
    }

    fn state(&self, key_id: [u8; 16]) -> TestResult<ResidentKeyStateV1> {
        Ok(self.row(key_id)?.state)
    }

    fn highest_time(&self) -> TestResult<WallTime> {
        Ok(self.port().resident_highest_time()?)
    }

    fn assign_at(
        &self,
        key_id: [u8; 16],
        assignment: ResidentKeyAssignmentV1,
        seen: WallTime,
    ) -> Result<(), ResidentKeyStoreErrorV1> {
        self.port()
            .assign_resident_key(key_id, assignment, false, seen)
    }

    fn assign(
        &self,
        key_id: [u8; 16],
        assignment: ResidentKeyAssignmentV1,
        kept_out: bool,
    ) -> TestResult {
        let seen = self.highest_time()?;
        self.port()
            .assign_resident_key(key_id, assignment, kept_out, seen)?;
        Ok(())
    }

    fn note(&self, note: &ResidentFileNoteV1) -> TestResult {
        self.port().note_resident_key_file(GATEWAY, note)?;
        Ok(())
    }

    fn note_file(&self, file_id: [u8; 16], number: u64) -> TestResult {
        self.note(&ResidentFileNoteV1 {
            file: ResidentNotedFileV1 {
                file_id,
                number: NonZeroU64::new(number),
            },
            logged_erasures: Vec::new(),
            logged_grants: Vec::new(),
        })
    }

    /// The number noted last.
    fn noted_number(&self) -> TestResult<Option<u64>> {
        let files = self.port().resident_key_files(GATEWAY)?;
        let last = files.first().ok_or("no noted file")?;
        Ok(last.number.map(NonZeroU64::get))
    }

    fn coordinator(&self) -> ErasureCoordinatorStateMachineV1<Host<D>> {
        let host = Host {
            store: Rc::clone(&self.store),
        };
        ErasureCoordinatorStateMachineV1::new(host, reference(30))
    }

    fn submit(&self, erasure: &Erasure) -> TestResult {
        for object in &erasure.retained {
            self.port().retain_erasure_object(object, 8_192)?;
        }
        let provenance = erasure.record.provenance();
        self.coordinator()
            .submit(erasure.record.clone(), provenance)?;
        Ok(())
    }

    fn freeze(&self, erasure: &Erasure) -> TestResult {
        self.submit(erasure)?;
        let mut coordinator = self.coordinator();
        coordinator.authorize(erasure.request(), reference(31))?;
        coordinator.freeze_inventory(
            erasure.request(),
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
        Ok(())
    }

    fn reject(&self, erasure: &Erasure) -> TestResult {
        self.coordinator()
            .reject(erasure.request(), reference(31))?;
        Ok(())
    }

    /// The store's time of a freeze.
    fn frozen_time(&self, erasure: &Erasure) -> TestResult<WallTime> {
        let erasures = self.facts()?.erasures;
        let stored = erasures
            .iter()
            .find(|stored| stored.identity.request == erasure.request())
            .ok_or("not frozen")?;
        Ok(stored.time.ok_or("no time")?)
    }

    /// Takes a frozen request to its first receipt.
    fn finish(&self, erasure: &Erasure) -> TestResult {
        let request = erasure.request();
        let target = persistence_target();
        let obligation = obligation(request, target)?;
        let admission = retry_admission(RetryAdmissionFixture {
            request,
            attempt_ordinal: 0,
            source_receipt: None,
            obligations: std::slice::from_ref(&obligation),
            policy: reference(6),
            trust: reference(8),
            admitted_position: 11,
            deadline_position: 20,
            authorization_provenance: reference(12),
        })?;
        let mut coordinator = self.coordinator();
        coordinator.dispatch_attempt(request, &admission)?;
        coordinator.acknowledge(
            request,
            ErasureAcknowledgementV1 {
                obligation: obligation.reference(),
                target,
                owner: target.replica_id,
                evidence: reference(32),
                outcome: ErasureAcknowledgementOutcomeV1::Acknowledged,
            },
        )?;
        coordinator.finalize(
            request,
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
                    artifacts: vec![artifact_result(target)],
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
        Ok(())
    }

    /// Gives a `remember` grant on a consent Timeline of its own.
    fn grant(&mut self, person: EntityId, room: EntityId) -> TestResult<Grant> {
        let identity = KeyIdentityV1::new("seed-owner", KeyRoleV1::TimelineIntegritySigning, 1);
        if self.signer.is_none() {
            let (secret, _) = generate_keypair();
            let material = SigningKeyMaterial::new(secret);
            let mut registry = KeyRegistryStateV1::new();
            registry.register_key(KeyRegistrationV1::new(
                identity,
                material.material_digest(),
                Some(material.public_verification_key()),
            ))?;
            self.port().save_key_registry(&registry)?;
            self.signer = Some(material);
        }
        self.timelines += 1;
        let material = self.signer.as_ref().ok_or("no signer")?;
        let mut store = self.store.borrow_mut();
        let registry = store.load_key_registry()?.ok_or("no key registry")?;
        let timeline = store
            .create_timeline(&format!("consent-{}", self.timelines))?
            .id();
        let draft = EventDraft::new(
            person,
            Kind::new(EVENT_TYPE_CONSENT_GRANTED_V1),
            CanonicalBytes::from_vec(b"remember".to_vec()),
        );
        let mut sign = |authorized: &mut KeyRegistryStateV1,
                        envelope: &TimelineEventEnvelopeV1,
                        payload: &CanonicalBytes| {
            sign_timeline_event_for_registered_role(authorized, material, envelope, payload)
                .map_err(|error| CoreError::Storage(error.to_string()))
        };
        let event = store.seed_timeline_signed_authorized(
            timeline,
            &registry,
            draft,
            identity,
            material.material_digest(),
            material.public_verification_key(),
            &mut sign,
        )?;
        Ok(Grant {
            given: ResidentGrantRefV1 {
                timeline,
                event: event.id,
            },
            digest: event.payload_hash,
            person,
            room,
        })
    }

    /// Appends the `consent.revoked.v1` that ends a grant.
    fn end_grant(
        &self,
        grant: ResidentGrantRefV1,
        person: EntityId,
        room: EntityId,
        cause: ResidentEndCauseV1,
    ) -> TestResult {
        let mut store = self.store.borrow_mut();
        let given = store
            .read_event_by_id(grant.timeline, grant.event)?
            .ok_or("no grant")?;
        let grant_seq = given.seq.as_u64();
        let revocation = ConsentRevokedV1 {
            subject_id: person,
            grantee_id: person,
            grant_seq,
            fence_seq: grant_seq + 1,
        };
        let draft = EventDraft::new(
            person,
            Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1),
            revocation.encode()?,
        );
        store.append_resident_grant_ending(
            grant.timeline,
            &draft,
            room,
            cause,
            self.permit,
            AppendDedupScope::from_keyed_hash([6; 32]),
        )?;
        Ok(())
    }

    fn revoke(&self, grant: &Grant) -> TestResult {
        self.end_grant(
            grant.given,
            grant.person,
            grant.room,
            ResidentEndCauseV1::Revoked,
        )
    }
}

/// The last action of a start that is done before the process ends.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stop {
    BeforeFile,
    File,
    HighestTime,
    Rows,
    Revocations,
    Repeats,
    Finished,
}

fn recovery_key() -> TestResult<ResidentRecoveryPublicKeyV1> {
    let mut bytes = [7; 32];
    bytes[0] = 8;
    bytes[31] = 0x40;
    Ok(ResidentRecoveryKeyV1::from_bytes(bytes)?.public_key())
}

fn file_key() -> Zeroizing<[u8; 32]> {
    Zeroizing::new(FILE_KEY)
}

/// A Gateway: its database, the key file in its state directory and, with a
/// backup, its second place.
struct Town<D> {
    data: Data<D>,
    state: TempDir,
    /// The disk that the second place is on, another file system.
    disk: TempDir,
    backup: bool,
    holder: Option<ResidentKeyHolder>,
    /// The holder's clock.
    now: u64,
}

impl<D: Database> Town<D> {
    /// A started town without a backup and with ready keys.
    fn new() -> TestResult<Self> {
        let mut town = Self::create(None)?;
        town.holder()?.make_keys()?;
        Ok(town)
    }

    /// A started town with a backup and a set-up second place that holds no
    /// copy yet, and with ready keys.
    fn with_backup() -> TestResult<Self> {
        let mut town = Self::create(Some(recovery_key()?))?;
        town.add_place()?;
        town.holder()?.make_keys()?;
        Ok(town)
    }

    fn create(recovery: Option<ResidentRecoveryPublicKeyV1>) -> TestResult<Self> {
        let state = tempfile::tempdir()?;
        fs::set_permissions(state.path(), Permissions::from_mode(0o700))?;
        let disk = tempfile::tempdir_in("/dev/shm")?;
        DirBuilder::new()
            .mode(0o700)
            .create(disk.path().join("place"))?;
        let mut town = Self {
            data: Data::new()?,
            state,
            disk,
            backup: recovery.is_some(),
            holder: None,
            now: 0,
        };
        let created = ResidentKeyHolder::create(town.config(), file_key(), recovery)?;
        town.holder = Some(created);
        town.start()?;
        Ok(town)
    }

    fn config(&self) -> ResidentKeyConfigV1 {
        ResidentKeyConfigV1 {
            holder: GATEWAY,
            state_directory: self.state.path().to_path_buf(),
            roles: vec![
                ResidentRoleV1::RoomSpeech,
                ResidentRoleV1::PersonSpeech,
                ResidentRoleV1::Memory,
            ],
            second_place: self.backup.then(|| self.place()),
            other_directories: vec![self.data.directory.path().to_path_buf()],
        }
    }

    fn holder(&mut self) -> TestResult<&mut ResidentKeyHolder> {
        Ok(self.holder.as_mut().ok_or("the holder is stopped")?)
    }

    const fn tick(&mut self) -> WallTime {
        self.now += 1;
        micros(self.now)
    }

    fn place(&self) -> PathBuf {
        self.disk.path().join("place")
    }

    fn add_place(&mut self) -> TestResult {
        let now = self.tick();
        let noted = self.data.facts()?.files;
        let holder = self.holder()?;
        let set_up = holder.begin_add_place(now, &noted)?.run();
        holder.add_second_place(&set_up, &noted)?;
        Ok(())
    }

    fn pull_disk(&self) -> TestResult {
        fs::rename(self.place(), self.disk.path().join("pulled"))?;
        Ok(())
    }

    fn return_disk(&self) -> TestResult {
        fs::rename(self.disk.path().join("pulled"), self.place())?;
        Ok(())
    }

    /// Looks at the second place and gives the holder what was found.
    fn look(&mut self) -> TestResult<ResidentLookV1> {
        let now = self.tick();
        let holder = self.holder()?;
        let look = holder.begin_look(now)?.run();
        holder.take_look(&look)?;
        Ok(look)
    }

    fn second_place_answer(&mut self) -> TestResult<Option<ResidentPlaceAnswerV1>> {
        if !self.holder()?.facts().backup {
            return Ok(None);
        }
        Ok(Some(self.look()?.answer()))
    }

    /// The start check on what the file, the second place and the store say.
    /// Nothing is written.
    fn check(&mut self) -> TestResult<Result<Option<ResidentStartPlanV1>, ResidentStartRefusalV1>> {
        let answer = self.second_place_answer()?;
        let file = ResidentFileStateV1::Read(self.holder()?.facts());
        let query = resident_start_query(GATEWAY, &file, None);
        let store = self.data.port().resident_start_facts(&query)?;
        Ok(check_start(GATEWAY, &file, answer, &store))
    }

    /// A start as the Gateway runs it, in the three steps, that ends the
    /// process after `stop`.
    fn start_until(&mut self, stop: Stop) -> TestResult<ResidentStartPlanV1> {
        let plan = self.check()??.ok_or("nothing to start")?;
        if stop == Stop::BeforeFile {
            return Ok(plan);
        }
        let now = self.tick();
        let (plan, _) = self.holder()?.begin_start(plan, now)?;
        if stop == Stop::File {
            return Ok(plan);
        }
        self.data
            .port()
            .raise_resident_highest_time(plan.store.highest_time)?;
        if stop == Stop::HighestTime {
            return Ok(plan);
        }
        self.data.port().apply_resident_start(&plan.store)?;
        for action in &plan.with_registry {
            self.data.change_registry(action)?;
        }
        if stop == Stop::Rows {
            return Ok(plan);
        }
        for revocation in &plan.revoke {
            self.data.end_grant(
                revocation.grant,
                revocation.person,
                revocation.room,
                revocation.cause,
            )?;
        }
        if stop == Stop::Revocations {
            return Ok(plan);
        }
        for request in &plan.repeated {
            self.data.port().end_resident_erasure_to_repeat(*request)?;
        }
        if stop == Stop::Repeats {
            return Ok(plan);
        }
        assert_eq!(self.holder()?.finish_start()?.record, None);
        Ok(plan)
    }

    fn start(&mut self) -> TestResult<ResidentStartPlanV1> {
        self.start_until(Stop::Finished)
    }

    fn key_path(&self) -> PathBuf {
        self.state.path().join("resident-keys.v1")
    }

    fn key_file(&self) -> TestResult<Vec<u8>> {
        Ok(fs::read(self.key_path())?)
    }

    fn copy_path(&self) -> PathBuf {
        self.place().join("resident-keys.v1.copy")
    }

    fn copy_file(&self) -> Option<Vec<u8>> {
        fs::read(self.copy_path()).ok()
    }

    /// Expects a refusal that changes neither the key file nor the copy.
    fn assert_refused(&mut self, refusal: ResidentStartRefusalV1) -> TestResult {
        let before = (self.key_file()?, self.copy_file());
        assert_eq!(self.check()?.err(), Some(refusal));
        assert_eq!((self.key_file()?, self.copy_file()), before);
        Ok(())
    }

    fn open(&mut self) -> TestResult {
        // The old holder lets go of the lock first.
        self.holder = None;
        self.holder = Some(ResidentKeyHolder::open(self.config(), file_key())?);
        Ok(())
    }

    /// The process ends and the next one opens the database and the key file.
    fn crash(&mut self) -> TestResult {
        self.holder = None;
        self.data.restart()?;
        self.open()
    }

    fn put_key_file(&mut self, bytes: &[u8]) -> TestResult {
        self.holder = None;
        fs::write(self.key_path(), bytes)?;
        self.open()
    }

    fn edit_key_file(&mut self, edit: impl FnOnce(&mut ResidentKeyFileV1)) -> TestResult {
        let mut file = ResidentKeyFileV1::open(&self.key_file()?, &FILE_KEY, GATEWAY)?;
        edit(&mut file);
        self.put_key_file(&file.seal(&FILE_KEY)?)
    }

    /// Puts another database in the place of the one in use, and returns that
    /// one. The host is stopped for this: the holder opens again and names the
    /// database in use.
    fn put_data(&mut self, data: Data<D>) -> TestResult<Data<D>> {
        let before = std::mem::replace(&mut self.data, data);
        self.open().map(|()| before)
    }

    fn take(&mut self, role: ResidentRoleV1) -> TestResult<[u8; 16]> {
        Ok(self.holder()?.take_ready(role)?.ok_or("no ready key")?)
    }

    /// Assigns a ready key, in the order of an assignment.
    fn assign(&mut self, assignment: ResidentKeyAssignmentV1) -> TestResult<[u8; 16]> {
        let key_id = self.take(assignment.role())?;
        self.data.assign(key_id, assignment, false)?;
        self.holder()?.mark_handed_out(key_id)?;
        Ok(key_id)
    }

    /// Assigns a key of a room without a backup.
    fn assign_kept_out(&mut self, assignment: ResidentKeyAssignmentV1) -> TestResult<[u8; 16]> {
        let key_id = self.holder()?.make_kept_out_key(assignment.role())?;
        self.data.assign(key_id, assignment, true)?;
        self.holder()?.mark_handed_out(key_id)?;
        Ok(key_id)
    }

    /// Writes a deletion into the key file. The database doesn't see it.
    fn log(
        &mut self,
        deletion: ResidentDeletionV1,
        time: WallTime,
    ) -> TestResult<Option<ResidentFileNoteV1>> {
        let now = self.tick();
        Ok(self.holder()?.destroy(deletion, time, now)?)
    }

    /// Writes a deletion, and notes it in the store if it is final.
    fn destroy(
        &mut self,
        deletion: ResidentDeletionV1,
        time: WallTime,
    ) -> TestResult<Option<ResidentFileNoteV1>> {
        let note = self.log(deletion, time)?;
        if let Some(note) = &note {
            self.data.note(note)?;
        }
        Ok(note)
    }

    /// The erasure driver's steps for one key after the freeze.
    fn erase_key(&mut self, erasure: &Erasure, key_id: [u8; 16]) -> TestResult {
        self.data
            .port()
            .begin_resident_key_destruction(key_id, erasure.reason())?;
        let time = self.data.frozen_time(erasure)?;
        self.destroy(erasure.deletion(&[key_id]), time)?;
        self.data.port().finish_resident_key_destruction(key_id)?;
        Ok(())
    }

    /// Writes and confirms a copy, and notes it in the store.
    fn copy(&mut self) -> TestResult {
        let look = self.look()?;
        let now = self.tick();
        let holder = self.holder()?;
        let job = holder.prepare_copy(&look, now)?.ok_or("no copy to write")?;
        let note = holder.confirm(&job.run(), now)?;
        self.data.note(&note)
    }

    /// Leaves the file as a restore of its copy leaves it, after the keys that
    /// no row knows are destroyed: the kept-out keys are gone and the mark
    /// *just restored* is set.
    fn restore(&mut self) -> TestResult {
        let now = self.tick();
        self.edit_key_file(|file| {
            let handed_out = file.host.handed_out.clone();
            file.shared
                .keys
                .retain(|entry| handed_out.contains(&entry.key.id()));
            let in_copy: Vec<[u8; 16]> = file
                .shared
                .keys
                .iter()
                .map(|entry| entry.key.id())
                .collect();
            let mut numbers: Vec<u64> = file.shared.log.iter().map(|entry| entry.number).collect();
            numbers.dedup();
            file.host.kept_out_keys.clear();
            file.host.handed_out.clone_from(&in_copy);
            file.host.held_keys = in_copy;
            file.host.confirmed_copy = Some(ResidentCopyNoteV1 {
                number: file.shared.number,
                digest: [1; 32],
            });
            file.host.begun_copies.clear();
            file.host.first_held = numbers
                .into_iter()
                .map(|number| ResidentFirstHeldV1 { number, time: now })
                .collect();
            file.host.receipt = None;
            file.host.just_restored = true;
        })
    }

    fn holds(&mut self, key_id: [u8; 16]) -> TestResult<bool> {
        let keys = self.holder()?.facts().keys;
        Ok(keys.iter().any(|fact| fact.key_id == key_id))
    }

    /// Whether a key is in the file, marked, and can be used.
    fn usable(&mut self, key_id: [u8; 16]) -> TestResult<bool> {
        Ok(self.holder()?.with_keys(&[key_id], |_| ()).is_ok())
    }

    fn logged(&mut self) -> TestResult<Vec<ResidentDeletionV1>> {
        let log = self.holder()?.facts().log;
        Ok(log.into_iter().map(|fact| fact.entry.deletion).collect())
    }

    /// Expects exactly these log entries, in any order.
    fn assert_logged(&mut self, expected: &[ResidentDeletionV1]) -> TestResult {
        let logged = self.logged()?;
        assert_eq!(logged.len(), expected.len(), "entries in the log");
        for (index, deletion) in expected.iter().enumerate() {
            assert!(logged.contains(deletion), "entry {index} isn't logged");
        }
        Ok(())
    }

    /// The ready keys of a role that may be assigned now.
    fn ready(&mut self, role: ResidentRoleV1) -> TestResult<usize> {
        let status = self.holder()?.status();
        let found = status.ready.iter().find(|(other, _)| *other == role);
        Ok(found.ok_or("the role isn't in use")?.1)
    }
}
