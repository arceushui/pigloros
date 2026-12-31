#![cfg(target_os = "linux")]

use crate::classified;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::error::Error as _;
use std::sync::Arc;

use pos_conformance::counterfactual::dependency::{
    DependencyClassificationRuleV1, DependencyTickRangeV1, InputDependencyV1,
};
use pos_conformance::counterfactual::frontier_artifacts::{
    FrontierArtifactErrorV1, UnknownEdgeCoordinateV1,
};
use pos_conformance::counterfactual::plan::{
    CounterfactualPlanContractErrorV1, CounterfactualPlanV1, FrozenArtifactDescriptorV1,
    PlanExecutionProfileRefV1, PlanTrustPolicyRefV1,
};
use pos_conformance::counterfactual::{InterventionOperationV1, InterventionV1};
use pos_conformance::{
    draft_execution_profile_bytes_v1, draft_trust_policy_snapshot_bytes_v1, DependencyClassV1,
    DependencyNodeV1, ExecutionProfileV1, InvalidArtifactV1, RecomputationFrontierV1,
    ReplayClaimV1, SuffixInvalidationReasonV1, SuffixInvalidationV1, TrustPolicySnapshotV1,
    UnknownEdgePolicyV1,
};
use pos_core::counterfactual_store::test_fixtures::SeededFactualTickV1;
use pos_core::factual_dependency::BoundFactualNodeV1;
use pos_core::output_policy::OutputAuthorityV1;
use pos_core::{
    ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
    ArtifactTransitionRuleV1, CanonicalBytes, CoreError, CounterfactualAdapterSealV1,
    CounterfactualBasisV1, CounterfactualDependencyErrorV1 as DependencyError,
    CounterfactualDependencyReadPortV1, CounterfactualDependencyRecordingPortV1,
    CounterfactualFactsV1, CounterfactualGenerationReceiptV1, CounterfactualGenerationRecordV1,
    CounterfactualInvalidationCommandV1, CounterfactualInvalidationOutcomeV1,
    CounterfactualStoreErrorV1, CounterfactualStorePortV1, CounterfactualTickOutcomeV1,
    DependencyEdgeRecordV1, DependencyNodeCoordinateV1, DependencyNodeRecordV1,
    DependencyPageRequestV1, DependencyPageV1, DependencyReadScopeV1, EntityId,
    ErasureArtifactClassV1, ErasureContainmentGateV1, ErasureReferenceV1, ErasureReplayClaimV1,
    Event, EventDraft, EventStore, FactualCutV1, FactualDependencyErrorV1, FactualHeadV1,
    FactualNextSegmentV1, FactualOwnerIdV1, FactualPrefixReadPortV1, ForkAppendSourceIdentityV1,
    ForkGenerationV1, Hash, InvalidationConflictV1, Kind, PipelineContractErrorV1,
    PipelineDraftBatchV1, RecordedDependencyClassV1, RecordedNodeOriginV1, RecordedSetCountsV1,
    RegisteredArtifactV1, ReplayClaimEvaluationV1, ReplayClaimEvaluatorV1, Seq, SeqRange,
    TickDependencyRecordV1, Timeline, TimelineId, MAX_DEPENDENCY_PAGE_ROWS_V1,
    MAX_FORK_EVENT_TYPE_BYTES_V1, MAX_OUTPUT_DIRECT_INPUTS_V1, MAX_STEP_INPUTS_PER_DRIVER_V1,
    MAX_TICK_DEPENDENCY_NODES_V1,
};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualAdmissionErrorV1 as AdmissionError, CounterfactualAdmissionRequestV1,
    CounterfactualClassifiedSourceResolverV1, CounterfactualCoordinatorV1,
    CounterfactualDeclaredStepV1, CounterfactualDeclaringTickStagerV1,
    CounterfactualForkAppendAuthorityV1, CounterfactualFrontierDerivationV1,
    CounterfactualFrontierSourceV1, CounterfactualFrozenArtifactsV1, CounterfactualHostPreflightV1,
    CounterfactualInterventionAuthorityV1, CounterfactualPendingCommitV1,
    CounterfactualProvisionalOutputV1, CounterfactualStagedTickV1, CounterfactualTickFailureV1,
    CounterfactualTickInputsV1, FrozenArtifactAvailabilityV1 as Avail, GenericForksOnlyV1,
    InterventionDecisionV1, COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1, ENDOGENOUS_ARTIFACT_CLASS_V1,
};
use pos_runtime::counterfactual::declared_observation::{
    DeclaredDriverObservationV1, DeclaredObservationV1,
};
use pos_runtime::driver::{DeclaredOutputV1, DirectInputRefV1, InterventionTargetV1, StepOutput};
use pos_runtime::NoInterventionValuesV1;
use pos_store::memory::MemoryStore;
use pos_store::sqlite::SqliteStore;
use pos_store::{
    ClassifiedCounterfactualErrorV1, ClassifiedCounterfactualStorePortV1,
    ClassifiedProvenanceErrorV1, ClassifiedTickAuthorityV1, ForkAppendSourcePermitV1,
    ForkEventProvenanceAuthorityPortV1,
};
use pos_time::counterfactual::dependency_graph::{
    validate_dependency_graph_v1, DependencyGraphBoundsV1, DependencyGraphErrorV1,
    DependencyGraphNodeOriginV1 as Origin, DependencyGraphNodeV1 as Node,
    ValidatedDependencyGraphV1,
};
use pos_time::counterfactual::frontier::{
    affected_presentation_outputs_v1, dependency_graph_digest_v1, derive_recomputation_frontier_v1,
};
use ulid::Ulid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Admission = Result<CounterfactualGenerationReceiptV1, AdmissionError>;

/// The admission error of a store failure or of a store that commits nothing.
const STORAGE_FAILURE: AdmissionError =
    AdmissionError::Store(CounterfactualStoreErrorV1::StorageFailure);

const ENV: usize = 0;
const WORLD_9: usize = 1;
const POLICY: usize = 2;
const WORLD_10: usize = 3;
const INTERVENTION_A: usize = 4;
const WORLD_11: usize = 5;
const WORLD_12: usize = 6;
const INTERVENTION_B: usize = 7;
const AGENT_14: usize = 8;
const UI_15: usize = 9;
const WEATHER_16: usize = 10;
/// `(consumer, source)` node positions of every edge.
const EDGE_SPECS: [(usize, usize); 10] = [
    (WORLD_9, ENV),
    (WORLD_10, WORLD_9),
    (WORLD_10, POLICY),
    (WORLD_11, WORLD_10),
    (WORLD_12, INTERVENTION_A),
    (WORLD_12, WORLD_11),
    (AGENT_14, INTERVENTION_B),
    (AGENT_14, WORLD_12),
    (UI_15, AGENT_14),
    (WEATHER_16, ENV),
];
const WEATHER_EDGE: &[(usize, usize)] = &[(WEATHER_16, ENV)];
const BOUNDS: DependencyGraphBoundsV1 = DependencyGraphBoundsV1 {
    max_nodes: 1_000,
    max_edges: 1_000,
};
const DESCRIPTOR_AUTHORIZATION: [u8; 32] = [0x61; 32];
const DESCRIPTOR_PROVENANCE: [u8; 32] = [0x62; 32];
const CONSENT_DECISION: [u8; 32] = [4; 32];
const ROOM_ID: &str = "room.alpha";
const ROOM_DIGEST: [u8; 32] = [2; 32];
const COMPOSITION_DIGEST: [u8; 32] = [6; 32];
const INTERVENTION_PROVENANCE: [u8; 32] = [6; 32];
const ENDOGENOUS_AUTHORIZATION: [u8; 32] = [0x72; 32];
const NODE_PROVENANCE: [u8; 32] = [0x71; 32];
const PARENT_CUT_TICK: u64 = 9;
/// The Event count of a dense root: one Event per Tick, so `Seq` equals the Tick.
const DENSE_EVENTS: u64 = PARENT_CUT_TICK;
const FIRST_TICK: u64 = 10;
const HORIZON_TICK: u64 = 20;
const CUT_SEQ: u64 = 2;
const FRONTIER_ID: [u8; 16] = [0x81; 16];
const INVALIDATION_ID: [u8; 16] = [0x91; 16];
const PROVENANCE: [u8; 32] = [0x82; 32];
const REVOCATION_EPOCH: u64 = 7;
const ERASURE_EPOCH: u64 = 8;
const CHECKPOINTS: [[u8; 32]; 2] = [[0xc1; 32], [0xc3; 32]];
const PROJECTIONS: [[u8; 32]; 2] = [[0xc2; 32], [0xc3; 32]];
const INTERVENTION_A_ID: [u8; 16] = [1; 16];
const INTERVENTION_B_ID: [u8; 16] = [2; 16];
const TICK_EVENT_TYPE: &str = "counterfactual.tick";
const LONGEST_TYPE_BYTES: [u8; MAX_FORK_EVENT_TYPE_BYTES_V1] = [b't'; MAX_FORK_EVENT_TYPE_BYTES_V1];
const LONG_TYPE_BYTES: [u8; MAX_FORK_EVENT_TYPE_BYTES_V1 + 1] =
    [b't'; MAX_FORK_EVENT_TYPE_BYTES_V1 + 1];

/// An Event type of exactly the largest accepted length.
const LONGEST_TYPE: &str = match std::str::from_utf8(&LONGEST_TYPE_BYTES) {
    Ok(text) => text,
    Err(_) => "",
};

/// An Event type one byte longer than accepted.
const LONG_TYPE: &str = match std::str::from_utf8(&LONG_TYPE_BYTES) {
    Ok(text) => text,
    Err(_) => "",
};
/// A prior-generation `PresentationOnly` output before the global frontier.
const EARLY_PRESENTATION: [u8; 32] = [0xa7; 32];

fn typed_draft(event_type: &str, value: u8) -> EventDraft {
    EventDraft::new(
        EntityId::from_ulid(Ulid::from(9_u128)),
        Kind::new(event_type),
        CanonicalBytes::from_vec(vec![value]),
    )
}

fn draft(value: u8) -> EventDraft {
    typed_draft(TICK_EVENT_TYPE, value)
}

trait Backend: EventStore + CounterfactualStorePortV1 + Sized {
    fn open() -> TestResult<Self>;

    /// Seed committed factual Ticks into the prefix of `timeline`.
    fn seed_prefix(&mut self, timeline: TimelineId, ticks: &[SeededFactualTickV1]) -> TestResult;
}

/// A backend that also records and reads dependency records and reads the
/// recorded factual prefix.
trait RecordingBackend:
    Backend
    + CounterfactualDependencyRecordingPortV1
    + ClassifiedCounterfactualStorePortV1
    + CounterfactualDependencyReadPortV1
    + FactualPrefixReadPortV1
{
}

impl<B> RecordingBackend for B where
    B: Backend
        + CounterfactualDependencyRecordingPortV1
        + ClassifiedCounterfactualStorePortV1
        + CounterfactualDependencyReadPortV1
        + FactualPrefixReadPortV1
{
}

/// A backend whose store, or whose wrapped store, admits classified Forks.
trait ClassifiedBackend: RecordingBackend {
    /// The store that holds the Fork admission authority.
    type Host: classified::Host;

    /// Borrow the store that holds the Fork admission authority.
    fn host(&mut self) -> &mut Self::Host;

    /// Borrow the store that holds the Fork admission authority for reads.
    fn host_ref(&self) -> &Self::Host;
}

impl ClassifiedBackend for MemoryStore {
    type Host = Self;

    fn host(&mut self) -> &mut Self {
        self
    }

    fn host_ref(&self) -> &Self {
        self
    }
}

impl ClassifiedBackend for SqliteStore {
    type Host = Self;

    fn host(&mut self) -> &mut Self {
        self
    }

    fn host_ref(&self) -> &Self {
        self
    }
}

/// The outcome of one rigged invalidation commit.
type CommitResult = Result<CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1>;
/// The outcome of one rigged classified invalidation commit.
type ClassifiedCommitResult =
    Result<CounterfactualInvalidationOutcomeV1, ClassifiedCounterfactualErrorV1>;

fn open_gate() -> Arc<ErasureContainmentGateV1> {
    Arc::new(ErasureContainmentGateV1::new_test_open())
}

impl Backend for MemoryStore {
    fn open() -> TestResult<Self> {
        let mut store = Self::new();
        store.bind_erasure_gate(open_gate())?;
        Ok(store)
    }

    fn seed_prefix(&mut self, timeline: TimelineId, ticks: &[SeededFactualTickV1]) -> TestResult {
        Ok(self.seed_factual_prefix(timeline, ticks)?)
    }
}

impl Backend for SqliteStore {
    fn open() -> TestResult<Self> {
        let mut store = Self::open_in_memory()?;
        store.bind_erasure_gate(open_gate())?;
        Ok(store)
    }

    fn seed_prefix(&mut self, timeline: TimelineId, ticks: &[SeededFactualTickV1]) -> TestResult {
        Ok(self.seed_factual_prefix(timeline, ticks)?)
    }
}

/// [`Rigged`] mode: the one commit call fails with a storage failure.
const COMMIT_FAILS: u8 = 0;
/// [`Rigged`] mode: the one commit call reports a Logical Head conflict.
const COMMIT_CONFLICTS: u8 = 1;
/// [`Rigged`] mode: every Timeline read fails.
const TIMELINE_FAILS: u8 = 2;
/// [`Rigged`] mode: the persisted basis reports an exhausted generation.
const GENERATION_EXHAUSTED: u8 = 3;
/// [`Rigged`] mode: the commit lands but reports an unknown outcome.
const LANDED_UNKNOWN: u8 = 4;
/// [`Rigged`] mode: the commit is lost and reports an unknown outcome.
const LOST_UNKNOWN: u8 = 5;
/// [`Rigged`] mode: the commit lands and reports an unknown outcome, and the
/// first recovery read fails.
const RECOVERY_READ_FAILS: u8 = 6;
/// [`Rigged`] mode: the commit lands and reports an unknown outcome, and the
/// recovery read finds another invalidation's receipt.
const OTHER_RECEIPT: u8 = 7;
/// [`Rigged`] mode: every call is delegated.
const DELEGATES: u8 = 8;
/// [`Rigged`] mode: the factual prefix read fails.
const PREFIX_READ_FAILS: u8 = 9;

/// A `MemoryStore` with one rigged operation, chosen by `MODE`; every other
/// call is delegated. It records every command it is asked to commit and
/// counts the recovery reads.
struct Rigged<const MODE: u8> {
    store: MemoryStore,
    commands: Vec<CounterfactualInvalidationCommandV1>,
    recovery_reads: Cell<usize>,
}

/// The receipt of another invalidation of the same generation; only a test
/// wrapper may mint one with the adapter seal.
const fn other_receipt(
    receipt: CounterfactualGenerationReceiptV1,
) -> Result<CounterfactualGenerationReceiptV1, CounterfactualStoreErrorV1> {
    CounterfactualGenerationReceiptV1::from_record(
        &CounterfactualAdapterSealV1::for_adapter(),
        CounterfactualGenerationRecordV1 {
            invalidation_digest: Hash::from_bytes([0xee; 32]),
            ..receipt.record()
        },
    )
}

impl<const MODE: u8> EventStore for Rigged<MODE> {
    fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError> {
        self.store.create_timeline(name)
    }

    fn append(
        &mut self,
        timeline: TimelineId,
        drafts: &[EventDraft],
    ) -> Result<Vec<Event>, CoreError> {
        self.store.append(timeline, drafts)
    }

    fn read(&self, timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError> {
        self.store.read(timeline, range)
    }

    fn fork(&mut self, parent: TimelineId, at_seq: Seq, name: &str) -> Result<Timeline, CoreError> {
        self.store.fork(parent, at_seq, name)
    }

    fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
        self.store.list_timelines()
    }

    fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
        if MODE == TIMELINE_FAILS {
            Err(CoreError::ArtifactUnavailable)
        } else {
            self.store.get_timeline(id)
        }
    }

    fn logical_head(&self, id: TimelineId) -> Result<Seq, CoreError> {
        self.store.logical_head(id)
    }
}

impl<const MODE: u8> CounterfactualStorePortV1 for Rigged<MODE> {
    fn publish_counterfactual_facts(
        &mut self,
        fork: TimelineId,
        facts: CounterfactualFactsV1,
    ) -> Result<ForkGenerationV1, CounterfactualStoreErrorV1> {
        self.store.publish_counterfactual_facts(fork, facts)
    }

    fn commit_counterfactual_invalidation(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
    ) -> CommitResult {
        self.rigged_commit(command, |store| {
            store.commit_counterfactual_invalidation(command)
        })
    }

    fn append_counterfactual_tick(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
    ) -> Result<CounterfactualTickOutcomeV1, CounterfactualStoreErrorV1> {
        self.store
            .append_counterfactual_tick(fork, expected, drafts)
    }

    fn current_fork_generation(
        &self,
        fork: TimelineId,
    ) -> Result<ForkGenerationV1, CounterfactualStoreErrorV1> {
        self.store.current_fork_generation(fork)
    }

    fn current_counterfactual_basis(
        &self,
        fork: TimelineId,
    ) -> Result<CounterfactualBasisV1, CounterfactualStoreErrorV1> {
        self.store.current_counterfactual_basis(fork).map(|basis| {
            if MODE == GENERATION_EXHAUSTED {
                CounterfactualBasisV1 {
                    generation: u64::MAX,
                    ..basis
                }
            } else {
                basis
            }
        })
    }

    fn committed_generation_receipt(
        &self,
        at: ForkGenerationV1,
    ) -> Result<Option<CounterfactualGenerationReceiptV1>, CounterfactualStoreErrorV1> {
        let reads = self.recovery_reads.get();
        self.recovery_reads.set(reads + 1);
        if MODE == RECOVERY_READ_FAILS && reads == 0 {
            return Err(CounterfactualStoreErrorV1::StorageFailure);
        }
        let found = self.store.committed_generation_receipt(at)?;
        if MODE == OTHER_RECEIPT {
            found.map(other_receipt).transpose()
        } else {
            Ok(found)
        }
    }

    fn last_committed_tick(
        &self,
        at: ForkGenerationV1,
    ) -> Result<Option<u64>, CounterfactualStoreErrorV1> {
        self.store.last_committed_tick(at)
    }

    fn read_generation_artifact(
        &self,
        at: ForkGenerationV1,
        artifact_digest: Hash,
    ) -> Result<Option<Vec<u8>>, CounterfactualStoreErrorV1> {
        self.store.read_generation_artifact(at, artifact_digest)
    }
}

impl<const MODE: u8> CounterfactualDependencyRecordingPortV1 for Rigged<MODE> {
    fn commit_counterfactual_invalidation_with_dependencies(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
    ) -> CommitResult {
        self.rigged_commit(command, |store| {
            store.commit_counterfactual_invalidation_with_dependencies(command, record)
        })
    }

    fn append_counterfactual_tick_with_dependencies(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualTickOutcomeV1, CounterfactualStoreErrorV1> {
        self.store
            .append_counterfactual_tick_with_dependencies(fork, expected, drafts, record)
    }
}

impl<const MODE: u8> ClassifiedCounterfactualStorePortV1 for Rigged<MODE> {
    fn commit_classified_counterfactual_invalidation(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
        authority: &ClassifiedTickAuthorityV1<'_>,
        base: Hash,
    ) -> ClassifiedCommitResult {
        self.rigged_commit(command, |store| {
            store.commit_classified_counterfactual_invalidation(command, record, authority, base)
        })
    }

    fn append_classified_counterfactual_tick(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: &TickDependencyRecordV1,
        authority: &ClassifiedTickAuthorityV1<'_>,
        base: Hash,
    ) -> Result<CounterfactualTickOutcomeV1, ClassifiedCounterfactualErrorV1> {
        self.store
            .append_classified_counterfactual_tick(fork, expected, drafts, record, authority, base)
    }
}

impl<const MODE: u8> ClassifiedBackend for Rigged<MODE> {
    type Host = MemoryStore;

    fn host(&mut self) -> &mut MemoryStore {
        &mut self.store
    }

    fn host_ref(&self) -> &MemoryStore {
        &self.store
    }
}

impl<const MODE: u8> CounterfactualDependencyReadPortV1 for Rigged<MODE> {
    fn read_sealed_prefix(
        &self,
        timeline: pos_core::TimelineId,
        through_tick: u64,
        digests: &[pos_core::Hash],
    ) -> Result<Option<pos_core::SealedPrefixV1>, CounterfactualStoreErrorV1> {
        self.store
            .read_sealed_prefix(timeline, through_tick, digests)
    }

    fn read_dependency_nodes(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, CounterfactualStoreErrorV1> {
        self.store.read_dependency_nodes(request)
    }

    fn read_dependency_edges(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, CounterfactualStoreErrorV1> {
        self.store.read_dependency_edges(request)
    }

    fn count_dependency_edges(
        &self,
        scope: DependencyReadScopeV1,
    ) -> Result<u64, CounterfactualStoreErrorV1> {
        self.store.count_dependency_edges(scope)
    }
}

impl<const MODE: u8> FactualPrefixReadPortV1 for Rigged<MODE> {
    fn last_committed_factual_tick(
        &self,
        timeline: TimelineId,
    ) -> Result<FactualHeadV1, CoreError> {
        self.store.last_committed_factual_tick(timeline)
    }

    fn cut_tick_at(&self, timeline: TimelineId, seq: Seq) -> Result<FactualCutV1, CoreError> {
        if MODE == PREFIX_READ_FAILS {
            Err(CoreError::Storage("injected read failure".to_owned()))
        } else {
            self.store.cut_tick_at(timeline, seq)
        }
    }

    fn nodes_for_committed_events(
        &self,
        timeline: TimelineId,
        seqs: &[Seq],
    ) -> Result<Vec<Option<DependencyNodeRecordV1>>, CoreError> {
        self.store.nodes_for_committed_events(timeline, seqs)
    }

    fn nodes_by_digest(
        &self,
        timeline: TimelineId,
        digests: &[Hash],
    ) -> Result<Vec<Option<BoundFactualNodeV1>>, CoreError> {
        self.store.nodes_by_digest(timeline, digests)
    }

    fn last_step_node(
        &self,
        timeline: TimelineId,
        owner: &FactualOwnerIdV1,
    ) -> Result<Option<DependencyNodeRecordV1>, CoreError> {
        self.store.last_step_node(timeline, owner)
    }

    fn factual_set_counts(&self, timeline: TimelineId) -> Result<RecordedSetCountsV1, CoreError> {
        self.store.factual_set_counts(timeline)
    }

    fn next_factual_segment(
        &self,
        timeline: TimelineId,
    ) -> Result<FactualNextSegmentV1, CoreError> {
        self.store.next_factual_segment(timeline)
    }

    fn fold_cursor(
        &self,
        timeline: TimelineId,
    ) -> Result<Option<pos_core::FactualFoldCursorV1>, CoreError> {
        self.store.fold_cursor(timeline)
    }

    fn fold_window(
        &self,
        timeline: TimelineId,
        after: Seq,
        through: Seq,
    ) -> Result<pos_core::FactualFoldWindowV1, CoreError> {
        self.store.fold_window(timeline, after, through)
    }
}

impl<const MODE: u8> Rigged<MODE> {
    /// Record `command` and make the commit call `commit` as `MODE` rigs it;
    /// the generic and the classified commit share every mode.
    fn rigged_commit<E: From<CounterfactualStoreErrorV1>>(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        commit: impl FnOnce(&mut MemoryStore) -> Result<CounterfactualInvalidationOutcomeV1, E>,
    ) -> Result<CounterfactualInvalidationOutcomeV1, E> {
        self.commands.push(command.clone());
        let unknown = CounterfactualStoreErrorV1::OutcomeUnknown;
        match MODE {
            COMMIT_CONFLICTS => Ok(CounterfactualInvalidationOutcomeV1::InvalidationConflict(
                InvalidationConflictV1::LogicalHead,
            )),
            COMMIT_FAILS => Err(CounterfactualStoreErrorV1::StorageFailure.into()),
            LOST_UNKNOWN => Err(unknown.into()),
            LANDED_UNKNOWN | RECOVERY_READ_FAILS | OTHER_RECEIPT => {
                commit(&mut self.store).and(Err(unknown.into()))
            }
            _ => commit(&mut self.store),
        }
    }
}

impl<const MODE: u8> Backend for Rigged<MODE> {
    fn open() -> TestResult<Self> {
        <MemoryStore as Backend>::open().map(|store| Self {
            store,
            commands: Vec::new(),
            recovery_reads: Cell::new(0),
        })
    }

    fn seed_prefix(&mut self, timeline: TimelineId, ticks: &[SeededFactualTickV1]) -> TestResult {
        <MemoryStore as Backend>::seed_prefix(&mut self.store, timeline, ticks)
    }
}

fn intervention(effective_tick: u64, intervention_id: [u8; 16]) -> InterventionV1 {
    InterventionV1 {
        intervention_id,
        target_schema_id: 7,
        target_entity_id: "body".to_owned(),
        target_field: "velocity".to_owned(),
        operation: InterventionOperationV1::AssignValue,
        value_digest: [2; 32],
        effective_tick,
        ordinal: 0,
        principal_id: "principal:operator".to_owned(),
        capability: "intervene".to_owned(),
        consent_epoch: 3,
        consent_decision_digest: CONSENT_DECISION,
        rationale: "what if".to_owned(),
        provenance_digest: INTERVENTION_PROVENANCE,
    }
}

const fn descriptor(schema_id: u32, seed: u8) -> FrozenArtifactDescriptorV1 {
    FrozenArtifactDescriptorV1 {
        schema_id,
        artifact_digest: [seed; 32],
        authorization_digest: DESCRIPTOR_AUTHORIZATION,
        provenance_digest: DESCRIPTOR_PROVENANCE,
    }
}

fn plan(
    parent: TimelineId,
    profile: &ExecutionProfileV1,
    snapshot: &TrustPolicySnapshotV1,
    unknown_edge_policy: UnknownEdgePolicyV1,
    edit: fn(&mut CounterfactualPlanV1),
) -> TestResult<CounterfactualPlanV1> {
    let mut plan = CounterfactualPlanV1 {
        plan_id: [1; 16],
        room_id: ROOM_ID.to_owned(),
        room_digest: ROOM_DIGEST,
        parent_timeline_id: parent.inner().to_bytes(),
        parent_cut_seq: CUT_SEQ,
        parent_cut_tick: PARENT_CUT_TICK,
        parent_cut_digest: [4; 32],
        first_tick: FIRST_TICK,
        horizon_tick: HORIZON_TICK,
        interventions: vec![
            intervention(11, INTERVENTION_A_ID),
            intervention(13, INTERVENTION_B_ID),
        ],
        exogenous_descriptors: vec![descriptor(1, 0x50)],
        fixed_policy_descriptors: vec![descriptor(3, 0x30)],
        classification_bundle_digest: [5; 32],
        unknown_edge_policy,
        execution_profile: PlanExecutionProfileRefV1::from_execution_profile_v1(profile)?,
        trust_policy: PlanTrustPolicyRefV1::from_trust_policy_snapshot_v1(snapshot)?,
        plugin_composition_digest: COMPOSITION_DIGEST,
        scheduler_digest: [7; 32],
        numeric_profile_digest: [8; 32],
        budget_digest: [9; 32],
        failure_policy_digest: [10; 32],
        replay_claim: ReplayClaimV1::Exact,
        previous_plan_digest: None,
        plan_digest: [0; 32],
    };
    edit(&mut plan);
    plan.plan_digest = plan.digest()?;
    Ok(plan)
}

const fn endogenous_digest(seed: u8) -> [u8; 32] {
    [0xd0 + seed; 32]
}

fn node(tick: u64, owner_id: &str, artifact_digest: [u8; 32], class: DependencyClassV1) -> Node {
    let (schema_id, provenance_digest) = match class {
        DependencyClassV1::ExogenousFrozen => (1, DESCRIPTOR_PROVENANCE),
        DependencyClassV1::FixedPolicy => (3, DESCRIPTOR_PROVENANCE),
        DependencyClassV1::InterventionAssigned => (7, INTERVENTION_PROVENANCE),
        DependencyClassV1::EndogenousRecomputed => (40, NODE_PROVENANCE),
        DependencyClassV1::PresentationOnly => (50, NODE_PROVENANCE),
    };
    Node {
        node: DependencyNodeV1 {
            tick,
            scheduler_position: u32::from(tick == 10 && owner_id == "world"),
            owner_id: owner_id.to_owned(),
            output_ordinal: 0,
            schema_id,
            artifact_digest,
        },
        class,
        origin: if tick <= PARENT_CUT_TICK {
            Origin::Committed
        } else {
            Origin::Provisional
        },
        input_digests: Vec::new(),
        provenance_digest,
    }
}

fn endogenous(tick: u64, owner_id: &str, seed: u8) -> Node {
    node(
        tick,
        owner_id,
        endogenous_digest(seed),
        DependencyClassV1::EndogenousRecomputed,
    )
}

/// Every node of the base graph. An Intervention the plan does not hold
/// gets a placeholder digest; its node lies after a shortened horizon and is
/// dropped with it.
fn nodes(plan: &CounterfactualPlanV1) -> TestResult<Vec<Node>> {
    let intervention_node = |position: usize, tick: u64| -> TestResult<Node> {
        let digest = plan
            .interventions
            .get(position)
            .map_or(Ok([0xee; 32]), InterventionV1::digest)?;
        Ok(node(
            tick,
            "intervention",
            digest,
            DependencyClassV1::InterventionAssigned,
        ))
    };
    Ok(vec![
        node(5, "env", [0x50; 32], DependencyClassV1::ExogenousFrozen),
        endogenous(9, "world", 1),
        node(10, "policy", [0x30; 32], DependencyClassV1::FixedPolicy),
        endogenous(10, "world", 2),
        intervention_node(0, 11)?,
        endogenous(11, "world", 3),
        endogenous(12, "world", 4),
        intervention_node(1, 13)?,
        endogenous(14, "agent", 5),
        node(
            15,
            "ui",
            endogenous_digest(7),
            DependencyClassV1::PresentationOnly,
        ),
        endogenous(16, "weather", 8),
    ])
}

const fn authorization_for(class: DependencyClassV1) -> [u8; 32] {
    match class {
        DependencyClassV1::ExogenousFrozen | DependencyClassV1::FixedPolicy => {
            DESCRIPTOR_AUTHORIZATION
        }
        DependencyClassV1::InterventionAssigned => CONSENT_DECISION,
        DependencyClassV1::EndogenousRecomputed | DependencyClassV1::PresentationOnly => {
            ENDOGENOUS_AUTHORIZATION
        }
    }
}

fn edge(consumer: &Node, source: &Node) -> InputDependencyV1 {
    InputDependencyV1 {
        consumer: consumer.node.clone(),
        source: source.node.clone(),
        dependency_class: source.class,
        tick_range: DependencyTickRangeV1 {
            first_tick: source.node.tick,
            last_tick: consumer.node.tick,
        },
        authorization_digest: authorization_for(source.class),
        classification_rule: DependencyClassificationRuleV1 {
            rule_id: "classify.v1".to_owned(),
            rule_version: 1,
        },
        provenance_digest: [0x73; 32],
    }
}

/// Re-seal a tampered frontier with its own digest.
fn reseal(frontier: &mut RecomputationFrontierV1) -> TamperResult {
    frontier.frontier_digest = frontier.digest()?;
    Ok(())
}

/// The outcome of one frontier tamper: the reseal digest failure, if any.
type TamperResult = Result<(), FrontierArtifactErrorV1>;
/// One frontier tamper applied after the frontier is derived.
type Tamper = fn(&mut RecomputationFrontierV1) -> TamperResult;
/// One frontier tamper and the admission error it must produce.
type FrontierCase = (Tamper, AdmissionError);
/// One published-facts change, the conflict it must produce, and how often
/// the frontier source runs before it is detected.
type FactsCase = (
    fn(&mut CounterfactualFactsV1),
    InvalidationConflictV1,
    usize,
);

fn graph_error(error: DependencyGraphErrorV1) -> AdmissionError {
    match error {
        DependencyGraphErrorV1::DependencyGraphIncomplete(coordinate) => {
            AdmissionError::DependencyGraphIncomplete(*coordinate)
        }
        DependencyGraphErrorV1::UnknownDependencyEdge(coordinate) => {
            AdmissionError::UnknownDependencyEdge(*coordinate)
        }
        _ => AdmissionError::DependencyGraphInvalid,
    }
}

/// The `pos-time` graph validation and frontier derivation behind the port.
#[derive(Clone)]
struct Source {
    nodes: Vec<Node>,
    edges: Vec<InputDependencyV1>,
    tamper: Tamper,
    /// Provisional outputs reported in addition to the graph's.
    extra_outputs: Vec<CounterfactualProvisionalOutputV1>,
    calls: usize,
}

impl Source {
    /// The base graph through the plan horizon: nodes after the horizon and
    /// their edges are dropped.
    fn new(plan: &CounterfactualPlanV1, omitted: &[(usize, usize)]) -> TestResult<Self> {
        let mut nodes = nodes(plan)?;
        for &(consumer, source) in &EDGE_SPECS {
            let digest = nodes[source].node.artifact_digest;
            nodes[consumer].input_digests.push(digest);
        }
        for node in &mut nodes {
            node.input_digests.sort_unstable();
        }
        let mut edges: Vec<_> = EDGE_SPECS
            .iter()
            .filter(|spec| !omitted.contains(spec) && nodes[spec.0].node.tick <= plan.horizon_tick)
            .map(|&(consumer, source)| edge(&nodes[consumer], &nodes[source]))
            .collect();
        nodes.retain(|node| node.node.tick <= plan.horizon_tick);
        edges.sort_by_key(|edge| {
            (
                edge.consumer.tick,
                edge.consumer.scheduler_position,
                edge.consumer.owner_id.clone(),
                edge.consumer.output_ordinal,
                edge.source.artifact_digest,
            )
        });
        Ok(Self {
            nodes,
            edges,
            tamper: reseal,
            extra_outputs: Vec::new(),
            calls: 0,
        })
    }

    /// Validate the graph under the plan's unknown-edge policy.
    fn graph(
        &self,
        plan: &CounterfactualPlanV1,
    ) -> Result<ValidatedDependencyGraphV1, DependencyGraphErrorV1> {
        validate_dependency_graph_v1(plan, BOUNDS, self.nodes.clone(), self.edges.clone())
    }

    fn graph_digest(&self, plan: &CounterfactualPlanV1) -> TestResult<[u8; 32]> {
        Ok(dependency_graph_digest_v1(&self.graph(plan)?))
    }

    /// The `PresentationOnly` outputs `pos-time` reports stale for the graph.
    fn affected_presentation(
        &self,
        plan: &CounterfactualPlanV1,
    ) -> TestResult<Vec<DependencyNodeV1>> {
        Ok(affected_presentation_outputs_v1(&self.graph(plan)?))
    }
}

impl CounterfactualFrontierSourceV1 for Source {
    fn derive_frontier(
        &mut self,
        plan: &CounterfactualPlanV1,
        frontier_id: [u8; 16],
        provenance_digest: [u8; 32],
    ) -> Result<CounterfactualFrontierDerivationV1, AdmissionError> {
        self.calls += 1;
        let graph = self.graph(plan).map_err(graph_error)?;
        let mut frontier =
            derive_recomputation_frontier_v1(plan, &graph, frontier_id, provenance_digest)
                .or(Err(AdmissionError::DependencyGraphInvalid))?;
        (self.tamper)(&mut frontier).map_err(AdmissionError::Frontier)?;
        // Reverse canonical order, so the coordinator must order them itself.
        let provisional_outputs = graph
            .nodes()
            .iter()
            .rev()
            .filter(|node| node.origin == Origin::Provisional)
            .map(|node| CounterfactualProvisionalOutputV1 {
                node: node.node.clone(),
                class: node.class,
            })
            .chain(self.extra_outputs.iter().cloned())
            .collect();
        Ok(CounterfactualFrontierDerivationV1 {
            frontier,
            provisional_outputs,
        })
    }
}

/// Authorizes every Intervention except the listed denials.
#[derive(Default)]
struct Authority {
    denials: Vec<([u8; 16], InterventionDecisionV1)>,
}

impl CounterfactualInterventionAuthorityV1 for Authority {
    fn decide(&self, intervention: &InterventionV1) -> InterventionDecisionV1 {
        self.denials
            .iter()
            .find(|(id, _)| *id == intervention.intervention_id)
            .map_or(InterventionDecisionV1::Authorized, |&(_, decision)| {
                decision
            })
    }
}

/// What the stager saw: only its staged inputs.
#[derive(Debug, Eq, PartialEq)]
struct Seen {
    generation: ForkGenerationV1,
    tick: u64,
    interventions: Vec<[u8; 16]>,
    exogenous: Vec<FrozenArtifactDescriptorV1>,
    fixed_policy: Vec<FrozenArtifactDescriptorV1>,
}

/// Stages `drafts` Events of `event_type`, or fails; [`DeclaringStager`]
/// adds each Tick's declaration.
struct Stager {
    drafts: Option<u8>,
    event_type: &'static str,
    seen: Vec<Seen>,
}

impl Stager {
    const fn drafting(drafts: u8) -> Self {
        Self {
            drafts: Some(drafts),
            event_type: TICK_EVENT_TYPE,
            seen: Vec::new(),
        }
    }

    /// Record the staged inputs and stage the Tick's drafts.
    fn stage_tick(
        &mut self,
        inputs: &CounterfactualTickInputsV1<'_>,
    ) -> Result<Vec<EventDraft>, CounterfactualTickFailureV1> {
        self.seen.push(Seen {
            generation: inputs.generation(),
            tick: inputs.tick(),
            interventions: inputs
                .effective_interventions()
                .iter()
                .map(|intervention| intervention.intervention_id)
                .collect(),
            exogenous: inputs.exogenous_descriptors().to_vec(),
            fixed_policy: inputs.fixed_policy_descriptors().to_vec(),
        });
        let event_type = self.event_type;
        self.drafts
            .map(|count| {
                (0..count)
                    .map(|value| typed_draft(event_type, value))
                    .collect()
            })
            .ok_or(CounterfactualTickFailureV1)
    }
}

/// The declared nodes and edges of one Tick record.
type Declaration = (Vec<DependencyNodeRecordV1>, Vec<DependencyEdgeRecordV1>);
/// One edit of a Tick's declaration before it is staged.
type DeclarationTamper = fn(&mut Declaration) -> TestResult;
/// One declaration tamper with the contract error the seam must report.
type DeclarationCase = (DeclarationTamper, DependencyError);

const fn recorded_class(class: DependencyClassV1) -> RecordedDependencyClassV1 {
    match class {
        DependencyClassV1::ExogenousFrozen => RecordedDependencyClassV1::ExogenousFrozen,
        DependencyClassV1::InterventionAssigned => RecordedDependencyClassV1::InterventionAssigned,
        DependencyClassV1::EndogenousRecomputed => RecordedDependencyClassV1::EndogenousRecomputed,
        DependencyClassV1::FixedPolicy => RecordedDependencyClassV1::FixedPolicy,
        DependencyClassV1::PresentationOnly => RecordedDependencyClassV1::PresentationOnly,
    }
}

fn coordinate(node: &DependencyNodeV1) -> TestResult<DependencyNodeCoordinateV1> {
    Ok(DependencyNodeCoordinateV1::try_new(
        node.tick,
        node.scheduler_position,
        node.owner_id.clone(),
        node.output_ordinal,
        node.schema_id,
        Hash::from_bytes(node.artifact_digest),
    )?)
}

/// The provisional record of one graph node.
fn node_record(node: &Node) -> TestResult<DependencyNodeRecordV1> {
    Ok(DependencyNodeRecordV1::try_new(
        coordinate(&node.node)?,
        recorded_class(node.class),
        RecordedNodeOriginV1::Provisional,
        node.input_digests
            .iter()
            .copied()
            .map(Hash::from_bytes)
            .collect(),
        Hash::from_bytes(node.provenance_digest),
    )?)
}

/// The record of one graph edge: its exact `IDP1` bytes bound to its consumer and source.
fn edge_record(edge: &InputDependencyV1) -> TestResult<DependencyEdgeRecordV1> {
    Ok(DependencyEdgeRecordV1::try_from_canonical(
        edge.to_canonical_cbor()?,
        coordinate(&edge.consumer)?,
        Hash::from_bytes(edge.source.artifact_digest),
    )?)
}

/// A provisional `FixedPolicy` root node at `tick` with `digest`.
fn root_at(tick: u64, digest: u8) -> TestResult<DependencyNodeRecordV1> {
    Ok(DependencyNodeRecordV1::try_new(
        DependencyNodeCoordinateV1::try_new(
            tick,
            0,
            "policy".to_owned(),
            0,
            3,
            Hash::from_bytes([digest; 32]),
        )?,
        RecordedDependencyClassV1::FixedPolicy,
        RecordedNodeOriginV1::Provisional,
        Vec::new(),
        Hash::from_bytes(DESCRIPTOR_PROVENANCE),
    )?)
}

/// The declaration of every record Tick of `source`'s graph from `first`,
/// the first recomputation Tick: each provisional node rides the record of
/// its own Tick, except a root before `first`, which rides the first record;
/// a non-root node before `first` is not recomputed and is not declared.
/// Every edge rides its consumer's record. Rows are in canonical order.
fn declarations(source: &Source, first: u64) -> TestResult<BTreeMap<u64, Declaration>> {
    let mut by_tick: BTreeMap<u64, Declaration> = BTreeMap::new();
    let mut record_ticks: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    let provisional = source
        .nodes
        .iter()
        .filter(|node| node.origin == Origin::Provisional);
    for node in provisional {
        let tick = if recorded_class(node.class).is_root() {
            node.node.tick.max(first)
        } else {
            node.node.tick
        };
        if tick >= first {
            by_tick.entry(tick).or_default().0.push(node_record(node)?);
            record_ticks.insert(node.node.artifact_digest, tick);
        }
    }
    for edge in &source.edges {
        if let Some(&tick) = record_ticks.get(&edge.consumer.artifact_digest) {
            by_tick.entry(tick).or_default().1.push(edge_record(edge)?);
        }
    }
    for (nodes, edges) in by_tick.values_mut() {
        nodes.sort_by(|left, right| {
            left.coordinate()
                .position_key()
                .cmp(&right.coordinate().position_key())
        });
        edges.sort_by(DependencyEdgeRecordV1::order_cmp);
    }
    Ok(by_tick)
}

/// Stages drafts like [`Stager`] and declares each Tick's dependencies from
/// [`declarations`]; `tamper` edits one Tick's declaration before staging.
struct DeclaringStager {
    inner: Stager,
    declarations: BTreeMap<u64, Declaration>,
    tamper: Option<(u64, DeclarationTamper)>,
}

impl CounterfactualDeclaringTickStagerV1 for DeclaringStager {
    fn stage_tick_with_dependencies(
        &mut self,
        inputs: &CounterfactualTickInputsV1<'_>,
    ) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1> {
        let drafts = self.inner.stage_tick(inputs)?;
        let mut declaration = self
            .declarations
            .get(&inputs.tick())
            .cloned()
            .unwrap_or_default();
        if let Some((_, tamper)) = self.tamper.filter(|(at, _)| *at == inputs.tick()) {
            tamper(&mut declaration).or(Err(CounterfactualTickFailureV1))?;
        }
        Ok(CounterfactualStagedTickV1 {
            drafts,
            nodes: declaration.0,
            edges: declaration.1,
            steps: Vec::new(),
        })
    }

    fn declared_observation(&self) -> DeclaredObservationV1 {
        DeclaredObservationV1 {
            intervention_targets: vec![InterventionTargetV1 {
                target_schema_id: 0x4749_5631,
                target_field: "value_micro".to_owned(),
            }],
            driver_observations: vec![DeclaredDriverObservationV1 {
                verified_prefix_required: false,
                event_subscriptions: vec![Kind::new("society.signal")],
            }],
        }
    }
}

/// The first full page of `generation`'s rows.
fn page_request(generation: ForkGenerationV1) -> TestResult<DependencyPageRequestV1> {
    Ok(DependencyPageRequestV1::try_new(
        DependencyReadScopeV1::ForkGeneration(generation),
        None,
        MAX_DEPENDENCY_PAGE_ROWS_V1,
    )?)
}

/// Every recorded node and edge of `generation`, in canonical order; the
/// fixtures stay far below one page.
fn recorded<B: RecordingBackend>(
    store: &B,
    generation: ForkGenerationV1,
) -> TestResult<Declaration> {
    let request = page_request(generation)?;
    let nodes = store.read_dependency_nodes(&request)?;
    let edges = store.read_dependency_edges(&request)?;
    assert!(nodes.next().is_none() && edges.next().is_none());
    Ok((nodes.items().to_vec(), edges.items().to_vec()))
}

/// How one fixture differs from the base scenario.
struct Spec {
    plan: fn(&mut CounterfactualPlanV1),
    policy: UnknownEdgePolicyV1,
    omitted: &'static [(usize, usize)],
    facts: fn(&mut CounterfactualFactsV1),
}

const BASE: Spec = Spec {
    plan: |_| {},
    policy: UnknownEdgePolicyV1::Reject,
    omitted: &[],
    facts: |_| {},
};

/// Artifact digests the host reports as other than present.
type Overrides = &'static [([u8; 32], Avail)];

/// The host's frozen-artifact port: every artifact is present except the
/// listed digests.
#[derive(Clone, Copy)]
struct Artifacts {
    overrides: Overrides,
}

impl CounterfactualFrozenArtifactsV1 for Artifacts {
    fn availability(&self, descriptor: &FrozenArtifactDescriptorV1) -> Avail {
        self.overrides
            .iter()
            .find(|(digest, _)| *digest == descriptor.artifact_digest)
            .map_or(Avail::Present, |found| found.1)
    }
}

/// The host's evaluation of one retained Export artifact of `claim`.
fn evaluation(claim: ErasureReplayClaimV1) -> TestResult<ReplayClaimEvaluationV1> {
    Ok(ReplayClaimEvaluatorV1::evaluate(
        claim,
        &[ArtifactClaimInputV1 {
            registration: RegisteredArtifactV1::new(
                ErasureArtifactClassV1::Export,
                ErasureReferenceV1::from_digest([201; 32]),
                ArtifactDataClassV1::StructuralAuditMetadata,
                None,
                ErasureReferenceV1::from_digest([202; 32]),
                ArtifactOptionalityV1::Required,
                ArtifactTransitionRuleV1::PreserveExact,
            ),
            current_claim: claim,
            state: ArtifactStateV1::Retained,
        }],
    )?)
}

struct Fixture {
    root: TimelineId,
    fork: TimelineId,
    plan: CounterfactualPlanV1,
    profile: ExecutionProfileV1,
    snapshot: TrustPolicySnapshotV1,
    claim: ReplayClaimEvaluationV1,
    artifacts: Artifacts,
}

struct Setup<B> {
    store: B,
    source: Source,
    fixture: Fixture,
    /// The [`declarations`] of `source` from [`FIRST_RECORD_TICK`].
    declared: BTreeMap<u64, Declaration>,
}

impl<B> Setup<B> {
    /// A stager that stages like `inner` and declares the base records.
    fn declaring(&self, inner: Stager) -> DeclaringStager {
        DeclaringStager {
            inner,
            declarations: self.declared.clone(),
            tamper: None,
        }
    }
}

/// A committed factual Tick of one step node that owns `first..=last`.
fn seeded_tick(tick: u64, first: u64, last: u64) -> TestResult<SeededFactualTickV1> {
    let step = DependencyNodeRecordV1::try_new(
        DependencyNodeCoordinateV1::try_new(
            tick,
            0,
            "factual".to_owned(),
            0,
            40,
            Hash::from_bytes([u8::try_from(tick)?; 32]),
        )?,
        RecordedDependencyClassV1::EndogenousRecomputed,
        RecordedNodeOriginV1::Committed,
        Vec::new(),
        Hash::from_bytes(NODE_PROVENANCE),
    )?;
    Ok(SeededFactualTickV1 {
        record: TickDependencyRecordV1::try_new(
            tick,
            RecordedNodeOriginV1::Committed,
            vec![step],
            Vec::new(),
        )?,
        first_seq: Seq::from_u64(first),
        last_seq: Seq::from_u64(last),
        event_nodes: Vec::new(),
    })
}

/// A factual root with two Events whose recorded prefix ends Tick
/// `PARENT_CUT_TICK` at the cut, a Fork at `Seq` 2, and published facts.
fn setup<B: Backend>(spec: &Spec) -> TestResult<Setup<B>> {
    setup_seeded(spec, &[seeded_tick(PARENT_CUT_TICK, CUT_SEQ, CUT_SEQ)?])
}

/// [`setup`] over a root whose recorded prefix is `prefix`.
fn setup_seeded<B: Backend>(spec: &Spec, prefix: &[SeededFactualTickV1]) -> TestResult<Setup<B>> {
    setup_cut(spec, prefix, CUT_SEQ)
}

/// [`setup_seeded`] over a root of `cut_seq` Events cut after the last one;
/// `spec` must make the plan's parent cut `Seq` the same.
fn setup_cut<B: Backend>(
    spec: &Spec,
    prefix: &[SeededFactualTickV1],
    cut_seq: u64,
) -> TestResult<Setup<B>> {
    let mut store = B::open()?;
    let root = store.create_timeline("factual")?.id();
    let drafts = (1..=cut_seq)
        .map(|value| Ok(draft(u8::try_from(value)?)))
        .collect::<Result<Vec<_>, std::num::TryFromIntError>>()?;
    store.append(root, &drafts)?;
    store.seed_prefix(root, prefix)?;
    let fork = store
        .fork(root, Seq::from_u64(cut_seq), "counterfactual")?
        .id();
    setup_fork(store, spec, root, fork)
}

/// The fixture of `fork`, cut from `root`: the plan, its graph and
/// declarations, and the published facts.
fn setup_fork<B: Backend>(
    mut store: B,
    spec: &Spec,
    root: TimelineId,
    fork: TimelineId,
) -> TestResult<Setup<B>> {
    let profile = ExecutionProfileV1::from_canonical_cbor(&draft_execution_profile_bytes_v1(
        "deterministic-local-v1",
    )?)?;
    let snapshot =
        TrustPolicySnapshotV1::from_canonical_cbor(&draft_trust_policy_snapshot_bytes_v1()?)?;
    let plan = plan(root, &profile, &snapshot, spec.policy, spec.plan)?;
    let source = Source::new(&plan, spec.omitted)?;
    // An invalid graph has no digest; its admission never reaches the store.
    let graph_digest = source.graph_digest(&plan).unwrap_or([0xee; 32]);
    let mut facts = CounterfactualFactsV1 {
        plan_digest: Hash::from_bytes(plan.plan_digest),
        dependency_graph_digest: Hash::from_bytes(graph_digest),
        trust_epoch: snapshot.epoch,
        revocation_epoch: REVOCATION_EPOCH,
        erasure_epoch: ERASURE_EPOCH,
    };
    (spec.facts)(&mut facts);
    store.publish_counterfactual_facts(fork, facts)?;
    let declared = declarations(&source, FIRST_RECORD_TICK)?;
    Ok(Setup {
        store,
        source,
        declared,
        fixture: Fixture {
            root,
            fork,
            plan,
            profile,
            snapshot,
            claim: evaluation(ErasureReplayClaimV1::Exact)?,
            artifacts: Artifacts { overrides: &[] },
        },
    })
}

const fn request(fixture: &Fixture) -> CounterfactualAdmissionRequestV1<'_> {
    CounterfactualAdmissionRequestV1 {
        plan: &fixture.plan,
        fork: fixture.fork,
        fork_append_authority: CounterfactualForkAppendAuthorityV1::Generic,
        execution_profile: &fixture.profile,
        trust_policy: &fixture.snapshot,
        preflight: CounterfactualHostPreflightV1 {
            room_id: ROOM_ID,
            room_digest: ROOM_DIGEST,
            plugin_composition_digest: COMPOSITION_DIGEST,
            frozen_artifacts: &fixture.artifacts,
            replay_claim: &fixture.claim,
        },
        revocation_epoch: REVOCATION_EPOCH,
        erasure_epoch: ERASURE_EPOCH,
        frontier_id: FRONTIER_ID,
        invalidation_id: INVALIDATION_ID,
        provenance_digest: PROVENANCE,
        invalid_checkpoint_digests: &CHECKPOINTS,
        invalid_projection_digests: &PROJECTIONS,
    }
}

/// Admit the base request with a default authority and a two-draft stager
/// that declares the base records; return what the stager saw.
fn admit<B: RecordingBackend>(setup: &mut Setup<B>) -> (Admission, Stager) {
    let mut stager = setup.declaring(Stager::drafting(2));
    let result = CounterfactualCoordinatorV1::new(&mut setup.store).admit(
        &request(&setup.fixture),
        &Authority::default(),
        &mut setup.source,
        &mut stager,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    );
    (result, stager.inner)
}

/// The frontier the `pos-time` port derives for this fixture.
fn expected_frontier<B>(setup: &Setup<B>) -> TestResult<RecomputationFrontierV1> {
    Ok(setup
        .source
        .clone()
        .derive_frontier(&setup.fixture.plan, FRONTIER_ID, PROVENANCE)?
        .frontier)
}

/// Assert the Fork is still at generation 0 with its factual head.
fn assert_unchanged<B: Backend>(setup: &Setup<B>) -> TestResult {
    let store = &setup.store;
    let fork = setup.fixture.fork;
    assert_eq!(
        store.current_fork_generation(fork)?,
        ForkGenerationV1 {
            fork,
            generation: 0
        }
    );
    assert_eq!(store.logical_head(fork)?, Seq::from_u64(CUT_SEQ));
    Ok(())
}

/// Assert `result` is `expected`, nothing committed, and the stager ran
/// `staged` times.
fn assert_rejected<B: Backend>(
    setup: &Setup<B>,
    outcome: &(Admission, Stager),
    expected: &AdmissionError,
    staged: usize,
) -> TestResult {
    assert_eq!(outcome.0.as_ref().err(), Some(expected));
    assert_eq!(outcome.1.seen.len(), staged);
    assert_unchanged(setup)
}

fn invalid_artifact(
    nodes: &[Node],
    position: usize,
    prior_generation: u64,
    reason: SuffixInvalidationReasonV1,
) -> InvalidArtifactV1 {
    InvalidArtifactV1 {
        artifact_class: ENDOGENOUS_ARTIFACT_CLASS_V1.to_owned(),
        schema_id: nodes[position].node.schema_id,
        artifact_digest: nodes[position].node.artifact_digest,
        producer: nodes[position].node.clone(),
        prior_generation,
        reason,
    }
}

fn read_invalidation<B: Backend>(
    setup: &Setup<B>,
    at: ForkGenerationV1,
    digest: Hash,
) -> TestResult<SuffixInvalidationV1> {
    let bytes = setup
        .store
        .read_generation_artifact(at, digest)?
        .ok_or("missing SIV1")?;
    Ok(SuffixInvalidationV1::from_canonical_cbor(&bytes)?)
}

/// Lends the live session and the host-internal permit of a classified
/// world, and records every call.
struct Lender<'a> {
    authority: &'a classified::Authority,
    permit: &'a ForkAppendSourcePermitV1,
    calls: Vec<ForkGenerationV1>,
}

impl<'a> Lender<'a> {
    const fn new(
        authority: &'a classified::Authority,
        permit: &'a ForkAppendSourcePermitV1,
    ) -> Self {
        Self {
            authority,
            permit,
            calls: Vec::new(),
        }
    }
}

impl CounterfactualClassifiedSourceResolverV1 for Lender<'_> {
    fn authority_for(
        &mut self,
        fork: TimelineId,
        generation: ForkGenerationV1,
    ) -> Result<ClassifiedTickAuthorityV1<'_>, ClassifiedProvenanceErrorV1> {
        assert_eq!(generation.fork, fork, "the resolver serves the Fork");
        self.calls.push(generation);
        Ok(self.authority.lend(self.permit))
    }
}

/// Refuses every call as `Unauthenticated`, and counts the calls.
#[derive(Default)]
struct Refusing {
    calls: usize,
}

impl CounterfactualClassifiedSourceResolverV1 for Refusing {
    fn authority_for(
        &mut self,
        _fork: TimelineId,
        _generation: ForkGenerationV1,
    ) -> Result<ClassifiedTickAuthorityV1<'_>, ClassifiedProvenanceErrorV1> {
        self.calls += 1;
        Err(ClassifiedProvenanceErrorV1::Unauthenticated)
    }
}

/// A [`Setup`] in a store with a live Fork admission authority, with that
/// store's host-internal permit for its classified Fork.
struct ClassifiedSetup<B> {
    setup: Setup<B>,
    authority: classified::Authority,
    permit: ForkAppendSourcePermitV1,
}

/// A store with a live Fork admission authority and one classified Fork,
/// admitted at the cut of a parent whose recorded prefix ends Tick
/// `PARENT_CUT_TICK` there. The setup's Fork is that classified Fork, or,
/// with `generic_fork`, an ordinary Fork at the same cut, under the plan of
/// `spec`.
fn route_world<B: ClassifiedBackend>(
    generic_fork: bool,
    spec: &Spec,
) -> TestResult<ClassifiedSetup<B>> {
    setup_classified_over(generic_fork, spec, &default_prefix()?)
}

/// [`route_world`] over a parent whose recorded prefix is `prefix`.
fn setup_classified_over<B: ClassifiedBackend>(
    generic_fork: bool,
    spec: &Spec,
    prefix: &[SeededFactualTickV1],
) -> TestResult<ClassifiedSetup<B>> {
    let mut store = B::open()?;
    let authority = classified::Authority::open(store.host())?;
    let classified_fork = authority.admit(store.host(), 0xb1)?;
    let (root, cut) = store
        .get_timeline(classified_fork)?
        .and_then(|timeline| timeline.meta.fork_point)
        .ok_or("an admitted Fork has a parent cut")?;
    assert_eq!(cut, Seq::from_u64(CUT_SEQ), "cut where the plan cuts");
    store.seed_prefix(root, prefix)?;
    let permit = authority.host_permit(store.host(), classified_fork)?;
    let fork = if generic_fork {
        store.fork(root, cut, "generic")?.id()
    } else {
        classified_fork
    };
    let setup = setup_fork(store, spec, root, fork)?;
    Ok(ClassifiedSetup {
        setup,
        authority,
        permit,
    })
}

/// Admit the base request, declared `ClassifiedAdmission`, with `resolver`.
fn admit_classified<B: RecordingBackend>(
    setup: &mut Setup<B>,
    resolver: &mut impl CounterfactualClassifiedSourceResolverV1,
) -> (Admission, Stager) {
    let mut stager = setup.declaring(Stager::drafting(2));
    let result = CounterfactualCoordinatorV1::new(&mut setup.store).admit(
        &CounterfactualAdmissionRequestV1 {
            fork_append_authority: CounterfactualForkAppendAuthorityV1::ClassifiedAdmission,
            ..request(&setup.fixture)
        },
        &Authority::default(),
        &mut setup.source,
        &mut stager,
        &NoInterventionValuesV1,
        resolver,
    );
    (result, stager.inner)
}

/// The documented `FOP1` operation IDs of the first `count` Events of the
/// Tick `tick` committed in `generation` under `plan`.
fn operation_ids(
    generation: ForkGenerationV1,
    tick: u64,
    plan: &CounterfactualPlanV1,
    count: u32,
) -> Vec<Hash> {
    let mut input = b"pigloros/counterfactual-tick-operation/v1".to_vec();
    input.extend_from_slice(&generation.fork.inner().to_bytes());
    input.extend_from_slice(&generation.generation.to_be_bytes());
    input.extend_from_slice(&tick.to_be_bytes());
    input.extend_from_slice(&plan.plan_digest);
    let base = blake3::hash(&input);
    (0..count)
        .map(|index| {
            let mut id = b"pigloros/counterfactual-tick-operation-index/v1".to_vec();
            id.extend_from_slice(base.as_bytes());
            id.extend_from_slice(&index.to_be_bytes());
            Hash::from_bytes(*blake3::hash(&id).as_bytes())
        })
        .collect()
}

/// Assert the classified Fork's Events carry exactly host-internal `FOP1`
/// rows under `expected` operation IDs, in Timeline Order.
fn assert_classified_provenance(
    store: &impl ForkEventProvenanceAuthorityPortV1,
    fork: TimelineId,
    expected: &[Hash],
) -> TestResult {
    let suffix = store.read_fork_event_suffix(fork, 0)?;
    for (_, intervention, operation) in &suffix {
        let source = &operation.input().source;
        assert!(intervention.is_none(), "a host-internal Event has no FIA1");
        assert!(
            *source == ForkAppendSourceIdentityV1::HostInternal,
            "every coordinator Event is host-internal"
        );
    }
    let operations: Vec<Hash> = suffix
        .iter()
        .map(|(_, _, operation)| operation.input().operation_id)
        .collect();
    assert_eq!(operations, expected, "the derived operation IDs");
    Ok(())
}

macro_rules! both_backends {
    ($scenario:ident) => {
        mod $scenario {
            #[test]
            fn memory() -> super::TestResult {
                super::$scenario::<pos_store::memory::MemoryStore>()
            }

            #[test]
            fn sqlite() -> super::TestResult {
                super::$scenario::<pos_store::sqlite::SqliteStore>()
            }
        }
    };
}

/// The `SIV1` the base scenario commits as generation 1.
fn expected_invalidation<B>(
    setup: &Setup<B>,
    frontier: &RecomputationFrontierV1,
    invalidation_digest: Hash,
) -> SuffixInvalidationV1 {
    let nodes = &setup.source.nodes;
    let fork_id = setup.fixture.fork.inner().to_bytes();
    let reason = SuffixInvalidationReasonV1::NewIntervention;
    SuffixInvalidationV1 {
        invalidation_id: INVALIDATION_ID,
        plan_digest: setup.fixture.plan.plan_digest,
        fork_id,
        prior_generation: 0,
        new_generation: 1,
        frontier_digest: frontier.frontier_digest,
        // The lowest affected node and the highest invalidated producer.
        invalid_start: nodes[INTERVENTION_A].node.clone(),
        invalid_end: nodes[WEATHER_16].node.clone(),
        invalid_artifacts: [WORLD_11, WORLD_12, AGENT_14, WEATHER_16]
            .into_iter()
            .map(|position| invalid_artifact(nodes, position, 0, reason))
            .collect(),
        invalid_checkpoint_digests: CHECKPOINTS.to_vec(),
        invalid_projection_digests: PROJECTIONS.to_vec(),
        retained_exogenous_digests: vec![[0x30; 32], [0x50; 32]],
        reason,
        commit_timeline_id: fork_id,
        commit_seq: CUT_SEQ,
        commit_tick: 11,
        provenance_digest: PROVENANCE,
        invalidation_digest: *invalidation_digest.as_bytes(),
    }
}

/// Assert every `PresentationOnly` output `pos-time` reports stale for the
/// graph is `expected` and is in the committed invalid-artifact `index`.
fn assert_affected_presentation_indexed<B: Backend>(
    setup: &Setup<B>,
    index: &[Hash],
    expected: &[usize],
) -> TestResult {
    let affected = setup.source.affected_presentation(&setup.fixture.plan)?;
    let nodes = &setup.source.nodes;
    assert_eq!(
        affected,
        expected
            .iter()
            .map(|&position| nodes[position].node.clone())
            .collect::<Vec<_>>()
    );
    for node in affected {
        assert!(index.contains(&Hash::from_bytes(node.artifact_digest)));
    }
    Ok(())
}

/// Assert generation-qualified reads after the first commit: the `RCF1` is
/// readable at the new generation and the prior generation is unreadable.
fn assert_generation_reads<B: Backend>(
    setup: &Setup<B>,
    receipt: &CounterfactualGenerationReceiptV1,
    frontier: &RecomputationFrontierV1,
) -> TestResult {
    let store = &setup.store;
    let generation = receipt.generation();
    assert_eq!(
        store.read_generation_artifact(generation, receipt.frontier_digest())?,
        Some(frontier.to_canonical_cbor()?)
    );
    assert_eq!(
        store.read_generation_artifact(
            ForkGenerationV1 {
                fork: generation.fork,
                generation: 0
            },
            receipt.frontier_digest()
        ),
        Err(CounterfactualStoreErrorV1::MixedForkGeneration)
    );
    Ok(())
}

fn commits_one_generation_and_the_first_tick<B: RecordingBackend>() -> TestResult {
    let mut setup = setup::<B>(&BASE)?;
    let frontier = expected_frontier(&setup)?;
    let fork = setup.fixture.fork;
    let (result, stager) = admit(&mut setup);
    let receipt = result?;
    let generation = ForkGenerationV1 {
        fork,
        generation: 1,
    };
    assert_eq!(receipt.generation(), generation);
    assert_eq!(receipt.first_tick(), 11);
    assert_eq!(receipt.first_tick_head(), Seq::from_u64(CUT_SEQ + 2));
    assert_eq!(
        Hash::from_bytes(frontier.frontier_digest),
        receipt.frontier_digest()
    );
    // The stager saw only the staged inputs of the new generation.
    assert_eq!(
        stager.seen,
        vec![Seen {
            generation,
            tick: 11,
            interventions: vec![INTERVENTION_A_ID],
            exogenous: setup.fixture.plan.exogenous_descriptors.clone(),
            fixed_policy: setup.fixture.plan.fixed_policy_descriptors.clone(),
        }]
    );
    let store = &setup.store;
    assert_eq!(store.current_fork_generation(fork)?, generation);
    assert_eq!(store.logical_head(fork)?, Seq::from_u64(CUT_SEQ + 2));
    let mut expected = expected_invalidation(&setup, &frontier, receipt.invalidation_digest());
    assert_eq!(
        read_invalidation(&setup, generation, receipt.invalidation_digest())?,
        expected
    );
    assert_generation_reads(&setup, &receipt, &frontier)?;

    // A second admission advances exactly one more generation on top of the
    // committed first Tick.
    let second = admit(&mut setup).0?;
    let next = ForkGenerationV1 {
        fork,
        generation: 2,
    };
    assert_eq!(second.generation(), next);
    assert_eq!(second.first_tick_head(), Seq::from_u64(CUT_SEQ + 4));
    expected.prior_generation = 1;
    expected.new_generation = 2;
    expected.commit_seq = CUT_SEQ + 2;
    for artifact in &mut expected.invalid_artifacts {
        artifact.prior_generation = 1;
    }
    expected.invalidation_digest = *second.invalidation_digest().as_bytes();
    assert_eq!(
        read_invalidation(&setup, next, second.invalidation_digest())?,
        expected
    );
    Ok(())
}
both_backends!(commits_one_generation_and_the_first_tick);

fn unknown_edge_fallback_recomputes_from_the_cut<B: RecordingBackend>() -> TestResult {
    let mut setup = setup::<B>(&Spec {
        policy: UnknownEdgePolicyV1::FullSuffixFromCut,
        omitted: WEATHER_EDGE,
        ..BASE
    })?;
    let fork = setup.fixture.fork;
    let (result, stager) = admit(&mut setup);
    let receipt = result?;
    assert_eq!(receipt.first_tick(), FIRST_TICK);
    assert_eq!(stager.seen.len(), 1);
    assert_eq!(stager.seen[0].tick, FIRST_TICK);
    assert!(stager.seen[0].interventions.is_empty());
    let invalidation =
        read_invalidation(&setup, receipt.generation(), receipt.invalidation_digest())?;
    let reason = SuffixInvalidationReasonV1::UnknownEdgeFallback;
    let nodes = &setup.source.nodes;
    assert_eq!(invalidation.reason, reason);
    assert_eq!(invalidation.commit_tick, FIRST_TICK);
    // The lowest invalidated producer and the highest one.
    assert_eq!(invalidation.invalid_start, nodes[WORLD_10].node);
    assert_eq!(invalidation.invalid_end, nodes[WEATHER_16].node);
    assert_eq!(
        invalidation.invalid_artifacts,
        [WORLD_10, WORLD_11, WORLD_12, AGENT_14, WEATHER_16]
            .into_iter()
            .map(|position| invalid_artifact(nodes, position, 0, reason))
            .collect::<Vec<_>>()
    );
    assert_eq!(setup.store.current_fork_generation(fork)?.generation, 1);
    Ok(())
}
both_backends!(unknown_edge_fallback_recomputes_from_the_cut);

fn superseding_plan_records_a_changed_intervention<B: RecordingBackend>() -> TestResult {
    let mut setup = setup::<B>(&Spec {
        plan: |plan| plan.previous_plan_digest = Some([0x99; 32]),
        ..BASE
    })?;
    let receipt = admit(&mut setup).0?;
    let invalidation =
        read_invalidation(&setup, receipt.generation(), receipt.invalidation_digest())?;
    assert_eq!(
        invalidation.reason,
        SuffixInvalidationReasonV1::ChangedIntervention
    );
    assert!(invalidation
        .invalid_artifacts
        .iter()
        .all(|artifact| artifact.reason == SuffixInvalidationReasonV1::ChangedIntervention));
    Ok(())
}
both_backends!(superseding_plan_records_a_changed_intervention);

fn every_check_precedes_the_classified_resolver<B: RecordingBackend>() -> TestResult {
    let mut setup = setup::<B>(&BASE)?;
    let mut resolver = Refusing::default();
    let mut stager = setup.declaring(Stager::drafting(2));
    let mut corrupt = setup.fixture.plan.clone();
    corrupt.plan_digest = [1; 32];
    let result = CounterfactualCoordinatorV1::new(&mut setup.store).admit(
        &CounterfactualAdmissionRequestV1 {
            plan: &corrupt,
            fork_append_authority: CounterfactualForkAppendAuthorityV1::ClassifiedAdmission,
            ..request(&setup.fixture)
        },
        &Authority::default(),
        &mut setup.source,
        &mut stager,
        &NoInterventionValuesV1,
        &mut resolver,
    );
    assert_rejected(
        &setup,
        &(result, stager.inner),
        &AdmissionError::Plan(CounterfactualPlanContractErrorV1::DigestMismatch),
        0,
    )?;

    // A classified declaration no longer short-circuits: the Intervention
    // authority decides first, before any store, graph, or stager call.
    let mut stager = setup.declaring(Stager::drafting(2));
    let result = CounterfactualCoordinatorV1::new(&mut setup.store).admit(
        &CounterfactualAdmissionRequestV1 {
            fork_append_authority: CounterfactualForkAppendAuthorityV1::ClassifiedAdmission,
            ..request(&setup.fixture)
        },
        &Authority {
            denials: vec![(INTERVENTION_A_ID, InterventionDecisionV1::Unauthorized)],
        },
        &mut setup.source,
        &mut stager,
        &NoInterventionValuesV1,
        &mut resolver,
    );
    assert_rejected(
        &setup,
        &(result, stager.inner),
        &AdmissionError::UnauthorizedIntervention,
        0,
    )?;
    assert_eq!(setup.source.calls, 0);
    assert_eq!(resolver.calls, 0, "no earlier rejection calls the resolver");

    // The resolver is asked only right before the one store call, after the
    // first Tick is staged; its refusal commits nothing.
    let outcome = admit_classified(&mut setup, &mut resolver);
    assert_rejected(
        &setup,
        &outcome,
        &AdmissionError::ClassifiedProvenance(ClassifiedProvenanceErrorV1::Unauthenticated),
        1,
    )?;
    assert_eq!(resolver.calls, 1, "one commit asks the resolver once");
    assert_eq!(setup.source.calls, 1);
    Ok(())
}
both_backends!(every_check_precedes_the_classified_resolver);

fn classified_first_tick_commits_with_provenance<B: ClassifiedBackend>() -> TestResult {
    let mut world = route_world::<B>(false, &BASE)?;
    let mut lender = Lender::new(&world.authority, &world.permit);
    let (result, stager) = admit_classified(&mut world.setup, &mut lender);
    let receipt = result?;
    let fork = world.setup.fixture.fork;
    let generation = ForkGenerationV1 {
        fork,
        generation: 1,
    };
    assert_eq!(receipt.generation(), generation);
    assert_eq!(receipt.first_tick(), FIRST_RECORD_TICK);
    assert_eq!(receipt.first_tick_head(), Seq::from_u64(CUT_SEQ + 2));
    assert_eq!(stager.seen.len(), 1);
    assert_eq!(lender.calls, vec![generation], "one transaction, one lend");
    let store = &world.setup.store;
    assert_eq!(store.current_fork_generation(fork)?, generation);
    let committed = Some(recorded(store, generation)?);
    let declared = world.setup.declared.get(&FIRST_RECORD_TICK).cloned();
    assert_eq!(committed, declared, "the first record commits with it");
    // Both Events carry host-internal provenance under the operation IDs
    // derived from the Fork, the generation, the Tick, and the plan.
    let plan = &world.setup.fixture.plan;
    let expected = operation_ids(generation, FIRST_RECORD_TICK, plan, 2);
    assert_classified_provenance(store.host_ref(), fork, &expected)
}
both_backends!(classified_first_tick_commits_with_provenance);

fn a_wrongly_declared_append_authority_fails_closed<B: ClassifiedBackend>() -> TestResult {
    // Generic declared on a classified Fork: the store's reservation guard.
    let mut world = route_world::<B>(false, &BASE)?;
    let outcome = admit(&mut world.setup);
    assert_rejected(&world.setup, &outcome, &STORAGE_FAILURE, 1)?;

    // Classified declared on a Generic Fork, with a live session and permit.
    let mut world = route_world::<B>(true, &BASE)?;
    let mut lender = Lender::new(&world.authority, &world.permit);
    let outcome = admit_classified(&mut world.setup, &mut lender);
    assert_rejected(
        &world.setup,
        &outcome,
        &AdmissionError::ClassifiedProvenance(ClassifiedProvenanceErrorV1::InvalidRequest),
        1,
    )?;
    assert_eq!(lender.calls.len(), 1);
    Ok(())
}
both_backends!(a_wrongly_declared_append_authority_fails_closed);

#[test]
fn unknown_classified_commit_outcomes_are_resolved_by_the_recovery_read() -> TestResult {
    // The classified commit landed: its receipt is returned as if it had
    // been reported, with the Events' provenance.
    let mut landed = route_world::<Rigged<LANDED_UNKNOWN>>(false, &BASE)?;
    let mut lender = Lender::new(&landed.authority, &landed.permit);
    let receipt = admit_classified(&mut landed.setup, &mut lender).0?;
    let generation = receipt.generation();
    assert_eq!(generation.generation, 1);
    let store = &landed.setup.store;
    assert_eq!(store.recovery_reads.get(), 1);
    let plan = &landed.setup.fixture.plan;
    let expected = operation_ids(generation, FIRST_RECORD_TICK, plan, 2);
    assert_classified_provenance(&store.store, generation.fork, &expected)?;

    // The classified commit was lost: nothing committed.
    let mut lost = route_world::<Rigged<LOST_UNKNOWN>>(false, &BASE)?;
    let mut lender = Lender::new(&lost.authority, &lost.permit);
    let outcome = admit_classified(&mut lost.setup, &mut lender);
    assert_rejected(&lost.setup, &outcome, &STORAGE_FAILURE, 1)?;
    let store = &lost.setup.store;
    assert_eq!(store.recovery_reads.get(), 1);
    assert_classified_provenance(&store.store, lost.setup.fixture.fork, &[])
}

#[test]
fn the_generic_only_resolver_refuses_every_lend() {
    let generation = ForkGenerationV1 {
        fork: TimelineId::new(),
        generation: 1,
    };
    let mut resolver = GenericForksOnlyV1;
    let refused = resolver.authority_for(generation.fork, generation).err();
    let unauthenticated = Some(ClassifiedProvenanceErrorV1::Unauthenticated);
    assert_eq!(refused, unauthenticated, "no session is held");
}

fn intervention_authority_denials_are_closed<B: RecordingBackend>() -> TestResult {
    let cases = [
        (
            vec![(INTERVENTION_B_ID, InterventionDecisionV1::Unauthorized)],
            AdmissionError::UnauthorizedIntervention,
        ),
        (
            vec![(INTERVENTION_A_ID, InterventionDecisionV1::ConsentInvalid)],
            AdmissionError::ConsentInvalid,
        ),
        (
            vec![(
                INTERVENTION_B_ID,
                InterventionDecisionV1::TargetNotIntervenable,
            )],
            AdmissionError::TargetNotIntervenable,
        ),
        // The first Intervention in plan order decides.
        (
            vec![
                (INTERVENTION_B_ID, InterventionDecisionV1::Unauthorized),
                (INTERVENTION_A_ID, InterventionDecisionV1::ConsentInvalid),
            ],
            AdmissionError::ConsentInvalid,
        ),
    ];
    for (denials, expected) in cases {
        let mut setup = setup::<B>(&BASE)?;
        let mut stager = setup.declaring(Stager::drafting(2));
        let result = CounterfactualCoordinatorV1::new(&mut setup.store).admit(
            &request(&setup.fixture),
            &Authority { denials },
            &mut setup.source,
            &mut stager,
            &NoInterventionValuesV1,
            &mut GenericForksOnlyV1,
        );
        assert_rejected(&setup, &(result, stager.inner), &expected, 0)?;
        assert_eq!(setup.source.calls, 0);
    }
    Ok(())
}
both_backends!(intervention_authority_denials_are_closed);

fn profile_and_trust_policy_must_be_the_plans<B: RecordingBackend>() -> TestResult {
    let mut setup = setup::<B>(&BASE)?;
    let mut profile = setup.fixture.profile.clone();
    profile.profile_digest = [9; 32];
    let mut stager = setup.declaring(Stager::drafting(2));
    let result = CounterfactualCoordinatorV1::new(&mut setup.store).admit(
        &CounterfactualAdmissionRequestV1 {
            execution_profile: &profile,
            ..request(&setup.fixture)
        },
        &Authority::default(),
        &mut setup.source,
        &mut stager,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    );
    assert_rejected(
        &setup,
        &(result, stager.inner),
        &AdmissionError::IncompatibleExecutionProfile,
        0,
    )?;

    let mut snapshot = setup.fixture.snapshot.clone();
    snapshot.epoch += 1;
    let mut stager = setup.declaring(Stager::drafting(2));
    let result = CounterfactualCoordinatorV1::new(&mut setup.store).admit(
        &CounterfactualAdmissionRequestV1 {
            trust_policy: &snapshot,
            ..request(&setup.fixture)
        },
        &Authority::default(),
        &mut setup.source,
        &mut stager,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    );
    assert_rejected(
        &setup,
        &(result, stager.inner),
        &AdmissionError::TrustPolicyMismatch,
        0,
    )?;
    assert_eq!(setup.source.calls, 0);
    Ok(())
}
both_backends!(profile_and_trust_policy_must_be_the_plans);

fn fork_and_parent_cut_must_match<B: RecordingBackend>() -> TestResult {
    // A Timeline that is not a published Fork.
    let mut root = setup::<B>(&BASE)?;
    let mut stager = root.declaring(Stager::drafting(2));
    let result = CounterfactualCoordinatorV1::new(&mut root.store).admit(
        &CounterfactualAdmissionRequestV1 {
            fork: root.fixture.root,
            ..request(&root.fixture)
        },
        &Authority::default(),
        &mut root.source,
        &mut stager,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    );
    assert_rejected(
        &root,
        &(result, stager.inner),
        &AdmissionError::Store(CounterfactualStoreErrorV1::ForkNotFound),
        0,
    )?;

    let wrong_cuts: [fn(&mut CounterfactualPlanV1); 2] = [
        |plan| plan.parent_timeline_id = [3; 16],
        |plan| plan.parent_cut_seq = CUT_SEQ - 1,
    ];
    for edit in wrong_cuts {
        let mut setup = setup::<B>(&Spec { plan: edit, ..BASE })?;
        let outcome = admit(&mut setup);
        assert_rejected(&setup, &outcome, &AdmissionError::ParentCutNotFound, 0)?;
        assert_eq!(setup.source.calls, 0);
    }
    Ok(())
}
both_backends!(fork_and_parent_cut_must_match);

/// A parent bound to a community profile serves no counterfactual work from a
/// cut before the Tick it is bound from. Only the Memory store holds profiles.
#[test]
fn an_earlier_cut_of_a_community_bound_parent_is_unavailable() -> TestResult {
    let mut setup = setup::<MemoryStore>(&BASE)?;
    let root = setup.fixture.root;
    let later = seeded_tick(PARENT_CUT_TICK + 1, CUT_SEQ + 1, CUT_SEQ + 1)?;
    setup.store.seed_factual_prefix(root, &[later])?;
    setup.store.bind_community_profile_for_test(root);
    let outcome = admit(&mut setup);
    assert_rejected(&setup, &outcome, &AdmissionError::ParentUnavailable, 0)?;
    assert_eq!(setup.source.calls, 0);
    Ok(())
}

fn incomplete_dependency_graph_is_rejected<B: RecordingBackend>() -> TestResult {
    let mut setup = setup::<B>(&Spec {
        omitted: WEATHER_EDGE,
        ..BASE
    })?;
    let expected = AdmissionError::DependencyGraphIncomplete(UnknownEdgeCoordinateV1 {
        consumer: setup.source.nodes[WEATHER_16].node.clone(),
        missing_source_digest: Some([0x50; 32]),
    });
    let outcome = admit(&mut setup);
    assert_rejected(&setup, &outcome, &expected, 0)
}
both_backends!(incomplete_dependency_graph_is_rejected);

fn derived_frontier_is_revalidated_and_bound<B: RecordingBackend>() -> TestResult {
    let cases: [FrontierCase; 9] = [
        (
            |frontier| {
                frontier.frontier_id = [1; 16];
                Ok(())
            },
            AdmissionError::Frontier(FrontierArtifactErrorV1::DigestMismatch),
        ),
        (
            |frontier| {
                frontier.frontier_id = [1; 16];
                reseal(frontier)
            },
            AdmissionError::FrontierBindingMismatch,
        ),
        (
            |frontier| {
                frontier.plan_digest = [1; 32];
                reseal(frontier)
            },
            AdmissionError::FrontierBindingMismatch,
        ),
        (
            |frontier| {
                frontier.parent_cut_digest = [1; 32];
                reseal(frontier)
            },
            AdmissionError::FrontierBindingMismatch,
        ),
        (
            |frontier| {
                frontier.classification_bundle_digest = [1; 32];
                reseal(frontier)
            },
            AdmissionError::FrontierBindingMismatch,
        ),
        (
            |frontier| {
                frontier.provenance_digest = [1; 32];
                reseal(frontier)
            },
            AdmissionError::FrontierBindingMismatch,
        ),
        (
            |frontier| {
                frontier.endogenous_suffix_end_tick = HORIZON_TICK - 1;
                reseal(frontier)
            },
            AdmissionError::FrontierBindingMismatch,
        ),
        // The global frontier precedes the first Tick after the cut.
        (
            |frontier| {
                frontier.global_frontier_tick = PARENT_CUT_TICK;
                reseal(frontier)
            },
            AdmissionError::FrontierOutOfRange,
        ),
        // The global frontier follows the earliest Intervention.
        (
            |frontier| {
                frontier.global_frontier_tick = 12;
                frontier
                    .owner_frontiers
                    .retain(|owner| owner.earliest_tick >= 12);
                reseal(frontier)
            },
            AdmissionError::FrontierOutOfRange,
        ),
    ];
    for (tamper, expected) in cases {
        let mut setup = setup::<B>(&BASE)?;
        setup.source.tamper = tamper;
        let outcome = admit(&mut setup);
        assert_rejected(&setup, &outcome, &expected, 0)?;
        assert_eq!(setup.source.calls, 1);
    }
    Ok(())
}
both_backends!(derived_frontier_is_revalidated_and_bound);

/// Tamperings of the `RCF1` seeds that keep the resealed record valid.
const SEED_TAMPERS: [Tamper; 5] = [
    // A seed digest that is no Intervention's INT1 digest.
    |frontier| {
        frontier.intervention_seed_nodes[0].artifact_digest = [0xee; 32];
        reseal(frontier)
    },
    // A seed off its Intervention's effective Tick.
    |frontier| {
        frontier.intervention_seed_nodes[1].tick = 12;
        reseal(frontier)
    },
    // A seed off its Intervention's target schema.
    |frontier| {
        frontier.intervention_seed_nodes[0].schema_id = 8;
        reseal(frontier)
    },
    // A plan Intervention without a seed.
    |frontier| {
        frontier.intervention_seed_nodes.truncate(1);
        reseal(frontier)
    },
    // A seed that is not an affected node.
    |frontier| {
        let seed = frontier.intervention_seed_nodes[0].clone();
        frontier.affected_nodes.retain(|node| *node != seed);
        reseal(frontier)
    },
];

fn frontier_seeds_must_be_the_plans_interventions<B: RecordingBackend>() -> TestResult {
    for tamper in SEED_TAMPERS {
        let mut setup = setup::<B>(&BASE)?;
        // The tampered record still passes the standalone RCF1 validation.
        let mut frontier = expected_frontier(&setup)?;
        tamper(&mut frontier)?;
        frontier.validate()?;
        setup.source.tamper = tamper;
        let outcome = admit(&mut setup);
        assert_rejected(
            &setup,
            &outcome,
            &AdmissionError::FrontierBindingMismatch,
            0,
        )?;
        assert_eq!(setup.source.calls, 1);
    }
    Ok(())
}
both_backends!(frontier_seeds_must_be_the_plans_interventions);

fn derived_frontier_range_is_enforced<B: RecordingBackend>() -> TestResult {
    let cases: [Tamper; 2] = [
        // An affected node before the global frontier.
        |frontier| {
            if let Some(first) = frontier.affected_nodes.first().cloned() {
                frontier.affected_nodes.insert(
                    0,
                    DependencyNodeV1 {
                        tick: FIRST_TICK,
                        ..first
                    },
                );
            }
            reseal(frontier)
        },
        // An affected node after the endogenous suffix end.
        |frontier| {
            if let Some(last) = frontier.affected_nodes.last().cloned() {
                frontier.affected_nodes.push(DependencyNodeV1 {
                    tick: HORIZON_TICK + 1,
                    ..last
                });
            }
            reseal(frontier)
        },
    ];
    for tamper in cases {
        let mut setup = setup::<B>(&BASE)?;
        setup.source.tamper = tamper;
        let outcome = admit(&mut setup);
        assert_rejected(&setup, &outcome, &AdmissionError::FrontierOutOfRange, 0)?;
    }

    // A provisional output after the endogenous suffix end: the suffix runs
    // through the horizon only.
    let mut setup = setup::<B>(&BASE)?;
    let beyond = DependencyNodeV1 {
        tick: HORIZON_TICK + 1,
        ..setup.source.nodes[WEATHER_16].node.clone()
    };
    setup.source.extra_outputs = vec![CounterfactualProvisionalOutputV1 {
        node: beyond,
        class: DependencyClassV1::EndogenousRecomputed,
    }];
    let outcome = admit(&mut setup);
    assert_rejected(&setup, &outcome, &AdmissionError::FrontierOutOfRange, 0)?;
    assert_eq!(setup.source.calls, 1);
    Ok(())
}
both_backends!(derived_frontier_range_is_enforced);

fn fallback_frontier_is_exactly_the_first_tick<B: RecordingBackend>() -> TestResult {
    let cases: [Tamper; 2] = [
        // A later scheduler position of the first Tick.
        |frontier| {
            frontier.global_frontier_scheduler_position = 1;
            reseal(frontier)
        },
        // A later Tick, which `Reject` would admit.
        |frontier| {
            frontier.global_frontier_tick = FIRST_TICK + 1;
            reseal(frontier)
        },
    ];
    for tamper in cases {
        let mut setup = setup::<B>(&Spec {
            policy: UnknownEdgePolicyV1::FullSuffixFromCut,
            omitted: WEATHER_EDGE,
            ..BASE
        })?;
        setup.source.tamper = tamper;
        let outcome = admit(&mut setup);
        assert_rejected(&setup, &outcome, &AdmissionError::FrontierOutOfRange, 0)?;
        assert_eq!(setup.source.calls, 1);
    }
    Ok(())
}
both_backends!(fallback_frontier_is_exactly_the_first_tick);

fn suffix_ending_on_the_frontier_tick_has_a_valid_range<B: RecordingBackend>() -> TestResult {
    let mut setup = setup::<B>(&Spec {
        plan: |plan| {
            plan.horizon_tick = 11;
            plan.interventions.truncate(1);
        },
        ..BASE
    })?;
    let receipt = admit(&mut setup).0?;
    assert_eq!(receipt.first_tick(), 11);
    let invalidation =
        read_invalidation(&setup, receipt.generation(), receipt.invalidation_digest())?;
    // The graph ends at Tick 11: the Intervention seed and the endogenous
    // output after it on the same Tick bound the range.
    let nodes = &setup.source.nodes;
    let seed = nodes
        .iter()
        .find(|node| node.class == DependencyClassV1::InterventionAssigned)
        .ok_or("missing seed")?;
    let world = nodes
        .iter()
        .find(|node| node.node.tick == 11 && node.node.owner_id == "world")
        .ok_or("missing output")?;
    assert_eq!(invalidation.commit_tick, 11);
    assert_eq!(invalidation.invalid_start, seed.node);
    assert_eq!(invalidation.invalid_end, world.node);
    assert_eq!(
        invalidation.invalid_artifacts,
        vec![InvalidArtifactV1 {
            artifact_class: ENDOGENOUS_ARTIFACT_CLASS_V1.to_owned(),
            schema_id: world.node.schema_id,
            artifact_digest: world.node.artifact_digest,
            producer: world.node.clone(),
            prior_generation: 0,
            reason: SuffixInvalidationReasonV1::NewIntervention,
        }]
    );
    Ok(())
}
both_backends!(suffix_ending_on_the_frontier_tick_has_a_valid_range);

fn invalidation_contract_violations_are_rejected<B: RecordingBackend>() -> TestResult {
    let mut setup = setup::<B>(&BASE)?;
    let unordered = [[0xc3; 32], [0xc1; 32]];
    let cases = [
        (
            CounterfactualAdmissionRequestV1 {
                invalidation_id: [0; 16],
                ..request(&setup.fixture)
            },
            AdmissionError::Invalidation(FrontierArtifactErrorV1::FieldOutOfBounds),
        ),
        (
            CounterfactualAdmissionRequestV1 {
                invalid_checkpoint_digests: &unordered,
                ..request(&setup.fixture)
            },
            AdmissionError::Invalidation(FrontierArtifactErrorV1::NonCanonicalOrder),
        ),
    ];
    for (request, expected) in cases {
        let mut stager = setup.declaring(Stager::drafting(2));
        let result = CounterfactualCoordinatorV1::new(&mut setup.store).admit(
            &request,
            &Authority::default(),
            &mut setup.source,
            &mut stager,
            &NoInterventionValuesV1,
            &mut GenericForksOnlyV1,
        );
        assert_rejected(&setup, &(result, stager.inner), &expected, 0)?;
    }

    // The store port refuses to quarantine the transaction's own RCF1.
    let own = [expected_frontier(&setup)?.frontier_digest];
    let mut stager = setup.declaring(Stager::drafting(2));
    let result = CounterfactualCoordinatorV1::new(&mut setup.store).admit(
        &CounterfactualAdmissionRequestV1 {
            invalid_checkpoint_digests: &own,
            ..request(&setup.fixture)
        },
        &Authority::default(),
        &mut setup.source,
        &mut stager,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    );
    assert_rejected(
        &setup,
        &(result, stager.inner),
        &AdmissionError::Store(CounterfactualStoreErrorV1::BindingMismatch),
        1,
    )
}
both_backends!(invalidation_contract_violations_are_rejected);

fn failed_or_empty_staging_commits_nothing<B: RecordingBackend>() -> TestResult {
    let cases = [
        (
            Stager {
                drafts: None,
                ..Stager::drafting(0)
            },
            AdmissionError::PluginFailure,
        ),
        (
            Stager::drafting(0),
            AdmissionError::StagedTickRejected(PipelineContractErrorV1::EmptyBatch),
        ),
        // The coordinator-owned checkpoint Event type is reserved on the
        // first Tick as on every later one.
        (
            Stager {
                event_type: COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1,
                ..Stager::drafting(1)
            },
            AdmissionError::ReservedEventType,
        ),
    ];
    for (inner, expected) in cases {
        let mut setup = setup::<B>(&BASE)?;
        let mut stager = setup.declaring(inner);
        let result = CounterfactualCoordinatorV1::new(&mut setup.store).admit(
            &request(&setup.fixture),
            &Authority::default(),
            &mut setup.source,
            &mut stager,
            &NoInterventionValuesV1,
            &mut GenericForksOnlyV1,
        );
        assert_rejected(&setup, &(result, stager.inner), &expected, 1)?;
    }
    Ok(())
}
both_backends!(failed_or_empty_staging_commits_nothing);

fn first_tick_event_type_is_bounded<B: RecordingBackend>() -> TestResult {
    // The longest accepted type is admitted: generation 1 holds the Tick.
    let mut accepting = setup::<B>(&BASE)?;
    let longest = Stager {
        event_type: LONGEST_TYPE,
        ..Stager::drafting(1)
    };
    let mut stager = accepting.declaring(longest);
    let result = CounterfactualCoordinatorV1::new(&mut accepting.store).admit(
        &request(&accepting.fixture),
        &Authority::default(),
        &mut accepting.source,
        &mut stager,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    );
    assert!(result.is_ok());
    let store = &accepting.store;
    let fork = accepting.fixture.fork;
    assert_eq!(
        store.current_fork_generation(fork)?,
        ForkGenerationV1 {
            fork,
            generation: 1
        }
    );
    assert_eq!(store.logical_head(fork)?, Seq::from_u64(CUT_SEQ + 1));

    // One byte more is rejected while staging and commits nothing.
    let mut rejecting = setup::<B>(&BASE)?;
    let long = Stager {
        event_type: LONG_TYPE,
        ..Stager::drafting(1)
    };
    let mut stager = rejecting.declaring(long);
    let result = CounterfactualCoordinatorV1::new(&mut rejecting.store).admit(
        &request(&rejecting.fixture),
        &Authority::default(),
        &mut rejecting.source,
        &mut stager,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    );
    assert_rejected(
        &rejecting,
        &(result, stager.inner),
        &AdmissionError::StagedTickRejected(PipelineContractErrorV1::FieldOutOfBounds),
        1,
    )
}
both_backends!(first_tick_event_type_is_bounded);

fn changed_persisted_facts_conflict_atomically<B: RecordingBackend>() -> TestResult {
    let cases: [FactsCase; 6] = [
        (
            |facts| facts.plan_digest = Hash::from_bytes([1; 32]),
            InvalidationConflictV1::PlanDigest,
            0,
        ),
        (
            |facts| facts.dependency_graph_digest = Hash::from_bytes([1; 32]),
            InvalidationConflictV1::DependencyGraphDigest,
            1,
        ),
        (
            |facts| facts.trust_epoch += 1,
            InvalidationConflictV1::TrustEpoch,
            0,
        ),
        (
            |facts| facts.revocation_epoch += 1,
            InvalidationConflictV1::RevocationEpoch,
            0,
        ),
        (
            |facts| facts.erasure_epoch += 1,
            InvalidationConflictV1::ErasureEpoch,
            0,
        ),
        // A stale epoch is reported before the frontier is derived, even
        // when the graph digest differs too.
        (
            |facts| {
                facts.dependency_graph_digest = Hash::from_bytes([1; 32]);
                facts.erasure_epoch += 1;
            },
            InvalidationConflictV1::ErasureEpoch,
            0,
        ),
    ];
    // The plan digest and epochs are checked before the host derives a
    // frontier, the graph digest right after; both before staging. The
    // store's atomic recheck is covered by the rigged store.
    for (facts, conflict, derivations) in cases {
        let mut setup = setup::<B>(&Spec { facts, ..BASE })?;
        let outcome = admit(&mut setup);
        assert_rejected(
            &setup,
            &outcome,
            &AdmissionError::InvalidationConflict(conflict),
            0,
        )?;
        assert_eq!(setup.source.calls, derivations);
    }
    Ok(())
}
both_backends!(changed_persisted_facts_conflict_atomically);

#[test]
fn store_outcomes_without_a_commit_map_to_closed_errors() -> TestResult {
    let mut failing = setup::<Rigged<COMMIT_FAILS>>(&BASE)?;
    let outcome = admit(&mut failing);
    assert_rejected(
        &failing,
        &outcome,
        &AdmissionError::Store(CounterfactualStoreErrorV1::StorageFailure),
        1,
    )?;
    let mut conflicting = setup::<Rigged<COMMIT_CONFLICTS>>(&BASE)?;
    let outcome = admit(&mut conflicting);
    assert_rejected(
        &conflicting,
        &outcome,
        &AdmissionError::InvalidationConflict(InvalidationConflictV1::LogicalHead),
        1,
    )?;
    assert_eq!(conflicting.store.commands.len(), 1);
    Ok(())
}

#[test]
fn unknown_commit_outcomes_are_resolved_by_the_recovery_read() -> TestResult {
    // The commit landed with its record: its receipt is returned as if it
    // had been reported, and the record is readable at the generation.
    let mut landed = setup::<Rigged<LANDED_UNKNOWN>>(&BASE)?;
    let fork = landed.fixture.fork;
    let receipt = admit(&mut landed).0?;
    let generation = ForkGenerationV1 {
        fork,
        generation: 1,
    };
    let store = &landed.store;
    assert_eq!(receipt.generation(), generation);
    assert_eq!(
        receipt.invalidation_digest(),
        store.commands[0].invalidation().digest()
    );
    assert_eq!(receipt.declared_observation_digest(), declared_digest());
    assert_eq!(store.current_fork_generation(fork)?, generation);
    assert_eq!(store.recovery_reads.get(), 1);
    assert_eq!(
        Some(recorded(store, generation)?),
        landed.declared.get(&FIRST_RECORD_TICK).cloned()
    );

    // The commit was lost: nothing committed, the record included, so it is
    // a storage failure after which the admission may be retried.
    let mut lost = setup::<Rigged<LOST_UNKNOWN>>(&BASE)?;
    let outcome = admit(&mut lost);
    assert_rejected(
        &lost,
        &outcome,
        &AdmissionError::Store(CounterfactualStoreErrorV1::StorageFailure),
        1,
    )?;
    let store = &lost.store;
    assert_eq!(store.recovery_reads.get(), 1);
    let empty = ForkGenerationV1 {
        fork: lost.fixture.fork,
        generation: 0,
    };
    assert_eq!(recorded(store, empty)?, (Vec::new(), Vec::new()));

    // Another invalidation committed the generation.
    let mut other = setup::<Rigged<OTHER_RECEIPT>>(&BASE)?;
    assert_eq!(
        admit(&mut other).0,
        Err(AdmissionError::InvalidationConflict(
            InvalidationConflictV1::PriorGeneration
        ))
    );
    Ok(())
}

#[test]
fn failed_recovery_read_keeps_the_commit_outcome_unknown() -> TestResult {
    let mut setup = setup::<Rigged<RECOVERY_READ_FAILS>>(&BASE)?;
    let fork = setup.fixture.fork;
    let (result, stager) = admit(&mut setup);
    let store = &setup.store;
    let pending = CounterfactualPendingCommitV1 {
        generation: ForkGenerationV1 {
            fork,
            generation: 1,
        },
        invalidation_digest: store.commands[0].invalidation().digest(),
    };
    assert_eq!(result, Err(AdmissionError::CommitOutcomeUnknown(pending)));
    assert_eq!(stager.seen.len(), 1);
    // The commit did land; repeating the read, not the commit, resolves it.
    let committed = store
        .store
        .committed_generation_receipt(pending.generation)?
        .ok_or("missing receipt")?;
    assert_eq!(
        CounterfactualCoordinatorV1::new(&mut setup.store).resolve_pending_commit(pending),
        Ok(committed)
    );
    assert_eq!(committed.declared_observation_digest(), declared_digest());
    assert_eq!(setup.store.commands.len(), 1);
    assert_eq!(setup.store.recovery_reads.get(), 2);
    Ok(())
}

/// The digest of the preimage for the one target and subscribing Driver that
/// [`DeclaringStager`] declares.
fn declared_digest() -> Hash {
    let preimage = [
        &b"PiglorOS.DeclaredObservation.v1\0"[..],
        b"\x82\x81\x82\x1a\x47\x49\x56\x31\x6bvalue_micro",
        b"\x81\x82\xf4\x81\x6esociety.signal",
    ]
    .concat();
    Hash::from_bytes(*blake3::hash(&preimage).as_bytes())
}

/// Admit the base request with `stager`.
///
/// A macro, not a function: the admission error is too large to return from
/// a helper (`result_large_err`).
macro_rules! admit_recording {
    ($setup:ident, $stager:expr_2021) => {
        CounterfactualCoordinatorV1::new(&mut $setup.store).admit(
            &request(&$setup.fixture),
            &Authority::default(),
            &mut $setup.source,
            $stager,
            &NoInterventionValuesV1,
            &mut GenericForksOnlyV1,
        )
    };
}

/// The base graph's first-Tick record: Tick 11 with the `FixedPolicy` root
/// of Tick 10 riding it.
const FIRST_RECORD_TICK: u64 = 11;

fn first_tick_dependencies_are_recorded_with_the_commit<B: RecordingBackend>() -> TestResult {
    let mut setup = setup::<B>(&BASE)?;
    let fork = setup.fixture.fork;
    let mut stager = setup.declaring(Stager::drafting(2));
    let receipt = admit_recording!(setup, &mut stager)?;
    let generation = ForkGenerationV1 {
        fork,
        generation: 1,
    };
    assert_eq!(receipt.generation(), generation);
    assert_eq!(receipt.first_tick(), FIRST_RECORD_TICK);
    assert_eq!(receipt.first_tick_head(), Seq::from_u64(CUT_SEQ + 2));
    // The stager saw the staged inputs of the first Tick.
    assert_eq!(stager.inner.seen.len(), 1);
    assert_eq!(stager.inner.seen[0].tick, FIRST_RECORD_TICK);
    assert_eq!(stager.inner.seen[0].generation, generation);
    // The record committed with the Tick: the root of Tick 10 rides it, the
    // Intervention seed and the recomputed output lie on the Tick, and the
    // one edge is the output's; nothing of any other Tick is recorded.
    let declared = stager
        .declarations
        .get(&FIRST_RECORD_TICK)
        .cloned()
        .ok_or("no first-Tick declaration")?;
    let ticks: Vec<u64> = declared
        .0
        .iter()
        .map(|node| node.coordinate().tick())
        .collect();
    assert_eq!(ticks, vec![10, 11, 11]);
    assert_eq!(declared.1.len(), 1);
    assert_eq!(recorded(&setup.store, generation)?, declared);
    let store = &setup.store;
    assert_eq!(store.current_fork_generation(fork)?, generation);
    assert_eq!(store.logical_head(fork)?, Seq::from_u64(CUT_SEQ + 2));

    // The next generation records its own first Tick, and the recorded
    // generation is no longer readable.
    let second = admit(&mut setup).0?;
    assert_eq!(second.generation().generation, 2);
    assert_eq!(recorded(&setup.store, second.generation())?, declared);
    assert_eq!(
        setup
            .store
            .read_dependency_nodes(&page_request(generation)?),
        Err(CounterfactualStoreErrorV1::MixedForkGeneration)
    );
    Ok(())
}
both_backends!(first_tick_dependencies_are_recorded_with_the_commit);

/// Replace the root of Tick 10 with one at the parent cut Tick.
fn root_at_the_cut(declaration: &mut Declaration) -> TestResult {
    declaration.0[0] = root_at(PARENT_CUT_TICK, 0xa9)?;
    Ok(())
}

/// Tamperings of the first-Tick declaration with the contract error each
/// must report; every one is detected by the seam before any store call.
const DECLARATION_CASES: [DeclarationCase; 8] = [
    // A root strictly after the parent cut is admitted (the base root of
    // Tick 10); one at the cut is not.
    (root_at_the_cut, DependencyError::BindingMismatch),
    // A root after the record's Tick.
    (
        |declaration| {
            declaration.0.push(root_at(FIRST_RECORD_TICK + 1, 0xa9)?);
            Ok(())
        },
        DependencyError::BindingMismatch,
    ),
    // A non-root node off the record's Tick.
    (
        |declaration| {
            let early = DependencyNodeCoordinateV1::try_new(
                FIRST_RECORD_TICK - 1,
                0,
                "world".to_owned(),
                1,
                40,
                Hash::from_bytes([0xa9; 32]),
            )?;
            let node = DependencyNodeRecordV1::try_new(
                early,
                RecordedDependencyClassV1::EndogenousRecomputed,
                RecordedNodeOriginV1::Provisional,
                Vec::new(),
                Hash::from_bytes(NODE_PROVENANCE),
            )?;
            declaration.0.insert(1, node);
            declaration.1.clear();
            Ok(())
        },
        DependencyError::BindingMismatch,
    ),
    // A committed-origin node: the Fork write methods take provisional
    // records only.
    (
        |declaration| {
            let committed = DependencyNodeRecordV1::try_new(
                declaration.0[0].coordinate().clone(),
                declaration.0[0].class(),
                RecordedNodeOriginV1::Committed,
                Vec::new(),
                declaration.0[0].provenance_digest(),
            )?;
            declaration.0[0] = committed;
            Ok(())
        },
        DependencyError::BindingMismatch,
    ),
    (
        |declaration| {
            declaration.0.swap(1, 2);
            Ok(())
        },
        DependencyError::NonCanonicalOrder,
    ),
    (
        |declaration| {
            let repeated = declaration.0[1].clone();
            declaration.0.insert(1, repeated);
            Ok(())
        },
        DependencyError::DuplicateIdentity,
    ),
    (
        |declaration| {
            let repeated = declaration.1[0].clone();
            declaration.1.push(repeated);
            Ok(())
        },
        DependencyError::DuplicateIdentity,
    ),
    // An edge whose consumer is not a node of the record.
    (
        |declaration| {
            declaration.0.truncate(2);
            Ok(())
        },
        DependencyError::UnknownConsumer,
    ),
];

fn rejected_declarations_are_typed_and_commit_nothing<B: RecordingBackend>() -> TestResult {
    for (tamper, expected) in DECLARATION_CASES {
        let mut setup = setup::<B>(&BASE)?;
        let mut stager = setup.declaring(Stager::drafting(2));
        stager.tamper = Some((FIRST_RECORD_TICK, tamper));
        let result = admit_recording!(setup, &mut stager);
        let outcome = (result, stager.inner);
        let rejected = AdmissionError::DependencyDeclarationRejected(expected);
        assert_rejected(&setup, &outcome, &rejected, 1)?;
        let empty = ForkGenerationV1 {
            fork: setup.fixture.fork,
            generation: 0,
        };
        assert_eq!(recorded(&setup.store, empty)?, (Vec::new(), Vec::new()));

        // A retry with the declaration repaired admits the same plan from
        // the same staged inputs.
        let mut retry = setup.declaring(Stager::drafting(2));
        let receipt = admit_recording!(setup, &mut retry)?;
        assert_eq!(retry.inner.seen, outcome.1.seen);
        let declared = retry.declarations.get(&FIRST_RECORD_TICK).cloned();
        assert_eq!(
            Some(recorded(&setup.store, receipt.generation())?),
            declared
        );
    }
    Ok(())
}
both_backends!(rejected_declarations_are_typed_and_commit_nothing);

fn drafts_are_checked_before_the_declaration<B: RecordingBackend>() -> TestResult {
    let mut setup = setup::<B>(&BASE)?;
    let mut stager = setup.declaring(Stager::drafting(0));
    stager.tamper = Some((FIRST_RECORD_TICK, root_at_the_cut));
    let result = admit_recording!(setup, &mut stager);
    assert_rejected(
        &setup,
        &(result, stager.inner),
        &AdmissionError::StagedTickRejected(PipelineContractErrorV1::EmptyBatch),
        1,
    )?;

    // A stager that fails to stage is a `PluginFailure`.
    let failing = Stager {
        drafts: None,
        ..Stager::drafting(0)
    };
    let mut stager = setup.declaring(failing);
    let result = admit_recording!(setup, &mut stager);
    assert_rejected(
        &setup,
        &(result, stager.inner),
        &AdmissionError::PluginFailure,
        1,
    )
}
both_backends!(drafts_are_checked_before_the_declaration);

/// The recorded prefix of a root, as the Ticks to seed.
type PrefixCase = fn() -> TestResult<Vec<SeededFactualTickV1>>;

/// Tick 9 ends before the cut and Event 2 is an unrecorded tail Event.
fn trailing_tail_prefix() -> TestResult<Vec<SeededFactualTickV1>> {
    Ok(vec![seeded_tick(PARENT_CUT_TICK, 1, CUT_SEQ - 1)?])
}

/// Tick 9 starts at the cut. The seeded prefix may extend past the appended
/// Events: the seed seam checks nothing about them. Both the mid-Tick check and
/// the cut-Tick mismatch refuse it; the isolated `MidTick` case is
/// `mid_tick_after_the_cut_tick_prefix`.
fn mid_tick_at_first_seq_prefix() -> TestResult<Vec<SeededFactualTickV1>> {
    Ok(vec![
        seeded_tick(PARENT_CUT_TICK - 1, 1, CUT_SEQ - 1)?,
        seeded_tick(PARENT_CUT_TICK, CUT_SEQ, CUT_SEQ + 1)?,
    ])
}

/// Tick 9 spans the cut, which falls strictly inside it. The seeded prefix may
/// extend past the appended Events: the seed seam checks nothing about them.
fn mid_tick_inside_prefix() -> TestResult<Vec<SeededFactualTickV1>> {
    Ok(vec![seeded_tick(
        PARENT_CUT_TICK,
        CUT_SEQ - 1,
        CUT_SEQ + 1,
    )?])
}

/// Tick 9 ends before the cut and Tick 10 starts at it, so the derived cut
/// Tick is the plan's 9 and only the mid-Tick check refuses it.
fn mid_tick_after_the_cut_tick_prefix() -> TestResult<Vec<SeededFactualTickV1>> {
    Ok(vec![
        seeded_tick(PARENT_CUT_TICK, 1, CUT_SEQ - 1)?,
        seeded_tick(PARENT_CUT_TICK + 1, CUT_SEQ, CUT_SEQ + 1)?,
    ])
}

/// Tick 8 ends at the cut, so the plan's cut Tick 9 is not the derived one.
fn other_cut_tick_prefix() -> TestResult<Vec<SeededFactualTickV1>> {
    Ok(vec![seeded_tick(PARENT_CUT_TICK - 1, 1, CUT_SEQ)?])
}

const REFUSED_PREFIXES: [PrefixCase; 4] = [
    mid_tick_at_first_seq_prefix,
    mid_tick_inside_prefix,
    mid_tick_after_the_cut_tick_prefix,
    other_cut_tick_prefix,
];

fn the_parent_cut_must_be_a_recorded_tick_boundary<B: RecordingBackend>() -> TestResult {
    let mut prefixes = Vec::new();
    for case in REFUSED_PREFIXES {
        prefixes.push(case()?);
    }
    // No Tick is recorded, so the derived cut Tick is 0.
    prefixes.push(Vec::new());
    for prefix in prefixes {
        let mut setup = setup_seeded::<B>(&BASE, &prefix)?;
        let outcome = admit(&mut setup);
        assert_rejected(&setup, &outcome, &AdmissionError::ParentCutNotFound, 0)?;
        assert_eq!(setup.source.calls, 0);
    }

    // A cut after the last recorded Tick, in the unrecorded tail, is a
    // boundary of that Tick.
    let mut setup = setup_seeded::<B>(&BASE, &trailing_tail_prefix()?)?;
    let receipt = admit(&mut setup).0?;
    assert_eq!(receipt.generation().generation, 1);
    Ok(())
}
both_backends!(the_parent_cut_must_be_a_recorded_tick_boundary);

/// The root is cut after its `DENSE_EVENTS`-th Event.
const DENSE: Spec = Spec {
    plan: |plan| plan.parent_cut_seq = DENSE_EVENTS,
    ..BASE
};

/// One Event per Tick, `Seq` equal to the Tick, for Ticks `1..=DENSE_EVENTS`.
fn dense_prefix() -> TestResult<Vec<SeededFactualTickV1>> {
    (1..=DENSE_EVENTS)
        .map(|tick| seeded_tick(tick, tick, tick))
        .collect()
}

fn a_dense_recorded_prefix_is_accepted<B: RecordingBackend>() -> TestResult {
    let mut setup = setup_cut::<B>(&DENSE, &dense_prefix()?, DENSE_EVENTS)?;
    let receipt = admit(&mut setup).0?;
    assert_eq!(receipt.generation().generation, 1);
    Ok(())
}
both_backends!(a_dense_recorded_prefix_is_accepted);

#[test]
fn a_failed_prefix_read_is_a_store_failure_before_staging() -> TestResult {
    let mut setup = setup::<Rigged<PREFIX_READ_FAILS>>(&BASE)?;
    let outcome = admit(&mut setup);
    assert_rejected(
        &setup,
        &outcome,
        &AdmissionError::Store(CounterfactualStoreErrorV1::StorageFailure),
        0,
    )?;
    assert_eq!(setup.source.calls, 0);
    Ok(())
}

type PlanEdit = fn(&mut CounterfactualPlanV1);

/// One preflight fault: a plan edit, the host's non-present artifacts, and
/// the closed error it must produce.
type PreflightCase = (PlanEdit, Overrides, AdmissionError);

/// One host preflight stage: the expected room digest and Plugin composition
/// digest, the non-present artifacts, the evaluated claim, and the first
/// closed error it must produce.
struct Peel {
    room_digest: [u8; 32],
    composition: [u8; 32],
    overrides: Overrides,
    claim: ErasureReplayClaimV1,
    expected: AdmissionError,
}

const EXOGENOUS_DIGEST: [u8; 32] = [0x50; 32];
const FIXED_DIGEST: [u8; 32] = [0x30; 32];
const EXOGENOUS_MISSING: Overrides = &[(EXOGENOUS_DIGEST, Avail::Missing)];
const FIXED_MISSING: Overrides = &[(FIXED_DIGEST, Avail::Missing)];
const EXOGENOUS_MISMATCH: Overrides = &[(EXOGENOUS_DIGEST, Avail::DigestMismatch)];
const FIXED_MISMATCH: Overrides = &[(FIXED_DIGEST, Avail::DigestMismatch)];
const SECOND_DIGEST: [u8; 32] = [0x51; 32];
const SECOND_MISSING: Overrides = &[(SECOND_DIGEST, Avail::Missing)];
const FIRST_MISMATCH_SECOND_MISSING: Overrides = &[
    (EXOGENOUS_DIGEST, Avail::DigestMismatch),
    (SECOND_DIGEST, Avail::Missing),
];
const FIRST_MISSING_SECOND_MISMATCH: Overrides = &[
    (EXOGENOUS_DIGEST, Avail::Missing),
    (SECOND_DIGEST, Avail::DigestMismatch),
];
const BOTH_FAULTY: Overrides = &[
    (EXOGENOUS_DIGEST, Avail::Missing),
    (FIXED_DIGEST, Avail::DigestMismatch),
];

/// Every claim a host can evaluate, strongest first.
const HOST_CLAIMS: [ErasureReplayClaimV1; 5] = [
    ErasureReplayClaimV1::Exact,
    ErasureReplayClaimV1::ExactAuthoritativeWithRedactedViews,
    ErasureReplayClaimV1::StructuralOnly,
    ErasureReplayClaimV1::UnverifiableArtifactsMissing,
    ErasureReplayClaimV1::IncompatibleProfile,
];

/// Plans that request each claim, in the order of [`HOST_CLAIMS`].
const CLAIM_SPECS: [Spec; 5] = [
    BASE,
    Spec {
        plan: |plan| plan.replay_claim = ReplayClaimV1::ExactAuthoritativeWithRedactedViews,
        ..BASE
    },
    Spec {
        plan: |plan| plan.replay_claim = ReplayClaimV1::StructuralOnly,
        ..BASE
    },
    Spec {
        plan: |plan| plan.replay_claim = ReplayClaimV1::UnverifiableArtifactsMissing,
        ..BASE
    },
    Spec {
        plan: |plan| plan.replay_claim = ReplayClaimV1::IncompatibleProfile,
        ..BASE
    },
];

/// Adds a second `ExogenousFrozen` descriptor after the base one.
const WITH_SECOND: PlanEdit = |plan| plan.exogenous_descriptors.push(descriptor(2, 0x51));

const PREFLIGHT_CASES: [PreflightCase; 10] = [
    (
        |plan| "room.beta".clone_into(&mut plan.room_id),
        &[],
        AdmissionError::RoomMismatch,
    ),
    (
        |plan| plan.room_digest = [0xff; 32],
        &[],
        AdmissionError::RoomMismatch,
    ),
    (
        |plan| plan.plugin_composition_digest = [0xff; 32],
        &[],
        AdmissionError::PluginCompositionMismatch,
    ),
    (
        |_| {},
        EXOGENOUS_MISSING,
        AdmissionError::FrozenArtifactMissing,
    ),
    (|_| {}, FIXED_MISSING, AdmissionError::FrozenArtifactMissing),
    (
        |_| {},
        EXOGENOUS_MISMATCH,
        AdmissionError::FrozenArtifactDigestMismatch,
    ),
    (
        |_| {},
        FIXED_MISMATCH,
        AdmissionError::FrozenArtifactDigestMismatch,
    ),
    (
        WITH_SECOND,
        SECOND_MISSING,
        AdmissionError::FrozenArtifactMissing,
    ),
    (
        WITH_SECOND,
        FIRST_MISMATCH_SECOND_MISSING,
        AdmissionError::FrozenArtifactDigestMismatch,
    ),
    (
        WITH_SECOND,
        FIRST_MISSING_SECOND_MISMATCH,
        AdmissionError::FrozenArtifactMissing,
    ),
];

fn preflight_rejections_are_closed_and_touch_nothing<B: RecordingBackend>() -> TestResult {
    for (edit, overrides, expected) in PREFLIGHT_CASES {
        let mut setup = setup::<B>(&Spec { plan: edit, ..BASE })?;
        setup.fixture.artifacts.overrides = overrides;
        let outcome = admit(&mut setup);
        assert_rejected(&setup, &outcome, &expected, 0)?;
        assert_eq!(setup.source.calls, 0);
    }
    Ok(())
}
both_backends!(preflight_rejections_are_closed_and_touch_nothing);

#[test]
fn preflight_rejections_make_no_store_call() -> TestResult {
    let mut committed = setup::<Rigged<DELEGATES>>(&BASE)?;
    committed.fixture.artifacts.overrides = EXOGENOUS_MISSING;
    let outcome = admit(&mut committed);
    let missing = AdmissionError::FrozenArtifactMissing;
    assert_rejected(&committed, &outcome, &missing, 0)?;
    assert!(committed.store.commands.is_empty());
    assert_eq!(committed.store.recovery_reads.get(), 0);

    // The Fork Timeline read, which fails here, is never reached.
    let mut unread = setup::<Rigged<TIMELINE_FAILS>>(&Spec {
        plan: |plan| plan.plugin_composition_digest = [0xff; 32],
        ..BASE
    })?;
    let outcome = admit(&mut unread);
    let mismatch = AdmissionError::PluginCompositionMismatch;
    assert_rejected(&unread, &outcome, &mismatch, 0)?;
    assert_eq!(unread.source.calls, 0);
    Ok(())
}

fn first_preflight_error_wins<B: RecordingBackend>() -> TestResult {
    let structural = ErasureReplayClaimV1::StructuralOnly;
    let peels: [Peel; 5] = [
        Peel {
            room_digest: [9; 32],
            composition: [0xff; 32],
            overrides: BOTH_FAULTY,
            claim: structural,
            expected: AdmissionError::RoomMismatch,
        },
        Peel {
            room_digest: ROOM_DIGEST,
            composition: [0xff; 32],
            overrides: BOTH_FAULTY,
            claim: structural,
            expected: AdmissionError::PluginCompositionMismatch,
        },
        Peel {
            room_digest: ROOM_DIGEST,
            composition: COMPOSITION_DIGEST,
            overrides: BOTH_FAULTY,
            claim: structural,
            expected: AdmissionError::FrozenArtifactMissing,
        },
        Peel {
            room_digest: ROOM_DIGEST,
            composition: COMPOSITION_DIGEST,
            overrides: FIXED_MISMATCH,
            claim: structural,
            expected: AdmissionError::FrozenArtifactDigestMismatch,
        },
        Peel {
            room_digest: ROOM_DIGEST,
            composition: COMPOSITION_DIGEST,
            overrides: &[],
            claim: structural,
            expected: AdmissionError::ReplayClaimInsufficient,
        },
    ];
    let mut setup = setup::<B>(&BASE)?;
    for peel in peels {
        let evaluated = evaluation(peel.claim)?;
        let artifacts = Artifacts {
            overrides: peel.overrides,
        };
        let preflight = CounterfactualHostPreflightV1 {
            room_digest: peel.room_digest,
            plugin_composition_digest: peel.composition,
            frozen_artifacts: &artifacts,
            replay_claim: &evaluated,
            ..request(&setup.fixture).preflight
        };
        let mut stager = setup.declaring(Stager::drafting(2));
        let result = CounterfactualCoordinatorV1::new(&mut setup.store).admit(
            &CounterfactualAdmissionRequestV1 {
                preflight,
                ..request(&setup.fixture)
            },
            &Authority::default(),
            &mut setup.source,
            &mut stager,
            &NoInterventionValuesV1,
            &mut GenericForksOnlyV1,
        );
        assert_rejected(&setup, &(result, stager.inner), &peel.expected, 0)?;
        assert_eq!(setup.source.calls, 0);
    }
    // With every host fact matching the plan, the same plan is admitted.
    admit(&mut setup).0?;
    Ok(())
}
both_backends!(first_preflight_error_wins);

fn preflight_follows_the_profile_and_precedes_the_store_reads<B: RecordingBackend>() -> TestResult {
    let mut setup = setup::<B>(&BASE)?;
    let mut profile = setup.fixture.profile.clone();
    profile.profile_digest = [9; 32];
    let faulty = CounterfactualHostPreflightV1 {
        room_digest: [9; 32],
        ..request(&setup.fixture).preflight
    };
    let cases = [
        (
            CounterfactualAdmissionRequestV1 {
                execution_profile: &profile,
                preflight: faulty,
                ..request(&setup.fixture)
            },
            AdmissionError::IncompatibleExecutionProfile,
        ),
        (
            CounterfactualAdmissionRequestV1 {
                fork: setup.fixture.root,
                preflight: faulty,
                ..request(&setup.fixture)
            },
            AdmissionError::RoomMismatch,
        ),
    ];
    for (admission, expected) in cases {
        let mut stager = setup.declaring(Stager::drafting(2));
        let result = CounterfactualCoordinatorV1::new(&mut setup.store).admit(
            &admission,
            &Authority::default(),
            &mut setup.source,
            &mut stager,
            &NoInterventionValuesV1,
            &mut GenericForksOnlyV1,
        );
        assert_rejected(&setup, &(result, stager.inner), &expected, 0)?;
        assert_eq!(setup.source.calls, 0);
    }
    Ok(())
}
both_backends!(preflight_follows_the_profile_and_precedes_the_store_reads);

fn replay_claim_must_not_be_stronger_than_the_hosts<B: RecordingBackend>() -> TestResult {
    for (plan_rank, spec) in CLAIM_SPECS.iter().enumerate() {
        for (host_rank, host) in HOST_CLAIMS.into_iter().enumerate() {
            let mut scenario = setup::<B>(spec)?;
            scenario.fixture.claim = evaluation(host)?;
            let outcome = admit(&mut scenario);
            if host_rank <= plan_rank {
                outcome.0?;
            } else {
                let insufficient = AdmissionError::ReplayClaimInsufficient;
                assert_rejected(&scenario, &outcome, &insufficient, 0)?;
                assert_eq!(scenario.source.calls, 0);
            }
        }
    }
    Ok(())
}
both_backends!(replay_claim_must_not_be_stronger_than_the_hosts);

/// The invalid-artifact index of the base scenario: every invalidated
/// endogenous output and the suffix presentation output (`UI_15`).
const BASE_INDEX: [u8; 5] = [3, 4, 5, 7, 8];

#[test]
fn index_and_eviction_set_cover_exactly_the_suffix() -> TestResult {
    let mut exact = setup::<Rigged<DELEGATES>>(&BASE)?;
    // A prior-generation presentation output before the global frontier.
    exact.source.extra_outputs = vec![CounterfactualProvisionalOutputV1 {
        node: DependencyNodeV1 {
            artifact_digest: EARLY_PRESENTATION,
            ..exact.source.nodes[WORLD_10].node.clone()
        },
        class: DependencyClassV1::PresentationOnly,
    }];
    admit(&mut exact).0?;
    let command = &exact.store.commands[0];
    // Outputs before the frontier, the early presentation output, and the
    // Intervention seeds stay out of the index.
    assert_eq!(
        command.invalid_artifacts(),
        BASE_INDEX
            .map(|seed| Hash::from_bytes(endogenous_digest(seed)))
            .as_slice()
    );
    assert_eq!(
        command.evictions(),
        [[0xc1; 32], [0xc2; 32], [0xc3; 32]]
            .map(Hash::from_bytes)
            .as_slice()
    );
    assert_affected_presentation_indexed(&exact, command.invalid_artifacts(), &[UI_15])?;

    // Under the fallback every provisional presentation output is stale.
    let mut fallback = setup::<Rigged<DELEGATES>>(&Spec {
        policy: UnknownEdgePolicyV1::FullSuffixFromCut,
        omitted: WEATHER_EDGE,
        ..BASE
    })?;
    admit(&mut fallback).0?;
    let index = fallback.store.commands[0].invalid_artifacts();
    assert_affected_presentation_indexed(&fallback, index, &[UI_15])
}

#[test]
fn failed_fork_reads_map_to_a_storage_failure() -> TestResult {
    let storage_failure = AdmissionError::Store(CounterfactualStoreErrorV1::StorageFailure);
    let mut timeline = setup::<Rigged<TIMELINE_FAILS>>(&BASE)?;
    let outcome = admit(&mut timeline);
    assert_rejected(&timeline, &outcome, &storage_failure, 0)?;
    assert_eq!(timeline.source.calls, 0);
    Ok(())
}

#[test]
fn exhausted_generation_is_rejected_before_staging() -> TestResult {
    let mut exhausted = setup::<Rigged<GENERATION_EXHAUSTED>>(&BASE)?;
    let outcome = admit(&mut exhausted);
    assert_rejected(
        &exhausted,
        &outcome,
        &AdmissionError::Invalidation(FrontierArtifactErrorV1::PriorGenerationMismatch),
        0,
    )
}

#[test]
fn every_error_has_a_distinct_safe_message() {
    let coordinate = UnknownEdgeCoordinateV1 {
        consumer: DependencyNodeV1 {
            tick: 1,
            scheduler_position: 0,
            owner_id: "owner".to_owned(),
            output_ordinal: 0,
            schema_id: 1,
            artifact_digest: [1; 32],
        },
        missing_source_digest: None,
    };
    let errors = [
        AdmissionError::Plan(CounterfactualPlanContractErrorV1::DigestMismatch),
        AdmissionError::ClassifiedProvenance(ClassifiedProvenanceErrorV1::InvalidRequest),
        AdmissionError::UnauthorizedIntervention,
        AdmissionError::ConsentInvalid,
        AdmissionError::TargetNotIntervenable,
        AdmissionError::IncompatibleExecutionProfile,
        AdmissionError::TrustPolicyMismatch,
        AdmissionError::RoomMismatch,
        AdmissionError::PluginCompositionMismatch,
        AdmissionError::FrozenArtifactMissing,
        AdmissionError::FrozenArtifactDigestMismatch,
        AdmissionError::ReplayClaimInsufficient,
        AdmissionError::ParentCutNotFound,
        AdmissionError::DependencyGraphIncomplete(coordinate.clone()),
        AdmissionError::UnknownDependencyEdge(coordinate),
        AdmissionError::DependencyGraphInvalid,
        AdmissionError::Frontier(FrontierArtifactErrorV1::DigestMismatch),
        AdmissionError::FrontierBindingMismatch,
        AdmissionError::FrontierOutOfRange,
        AdmissionError::Invalidation(FrontierArtifactErrorV1::DigestMismatch),
        AdmissionError::PluginFailure,
        AdmissionError::StagedTickRejected(PipelineContractErrorV1::EmptyBatch),
        AdmissionError::ReservedEventType,
        AdmissionError::DependencyDeclarationRejected(DependencyError::BindingMismatch),
        AdmissionError::DriverDeclarationRejected(FactualDependencyErrorV1::UnresolvedInput),
        AdmissionError::InvalidationConflict(InvalidationConflictV1::LogicalHead),
        AdmissionError::Store(CounterfactualStoreErrorV1::StorageFailure),
        AdmissionError::CommitOutcomeUnknown(CounterfactualPendingCommitV1 {
            generation: ForkGenerationV1 {
                fork: TimelineId::new(),
                generation: 1,
            },
            invalidation_digest: Hash::from_bytes([1; 32]),
        }),
    ];
    let messages: std::collections::BTreeSet<String> =
        errors.iter().map(ToString::to_string).collect();
    assert_eq!(messages.len(), errors.len());
    assert!(messages.iter().all(|message| !message.is_empty()));
    let with_source = [0, 1, 16, 19, 21, 23, 24, 26];
    for (position, error) in errors.iter().enumerate() {
        assert_eq!(error.source().is_some(), with_source.contains(&position));
    }
}

const DRIVER: &str = "factual";
const POLICY_IDENTITY: [u8; 32] = [0x44; 32];
const BOUND_DIGEST: [u8; 32] = [0xd1; 32];
const LATER_DIGEST: [u8; 32] = [0xd2; 32];
const FALLBACK: Spec = Spec {
    policy: UnknownEdgePolicyV1::FullSuffixFromCut,
    ..BASE
};
const BINDING: AdmissionError =
    AdmissionError::DependencyDeclarationRejected(DependencyError::BindingMismatch);
const OUT_OF_BOUNDS: AdmissionError =
    AdmissionError::DependencyDeclarationRejected(DependencyError::FieldOutOfBounds);
const NON_CANONICAL: AdmissionError =
    AdmissionError::DependencyDeclarationRejected(DependencyError::NonCanonicalOrder);
const DUPLICATE: AdmissionError =
    AdmissionError::DependencyDeclarationRejected(DependencyError::DuplicateIdentity);
const UNRESOLVED: AdmissionError =
    AdmissionError::DriverDeclarationRejected(FactualDependencyErrorV1::UnresolvedInput);
const UNDECLARABLE: AdmissionError =
    AdmissionError::DriverDeclarationRejected(FactualDependencyErrorV1::UndeclarableInput);

const fn node_input(digest: [u8; 32]) -> DirectInputRefV1 {
    DirectInputRefV1::NodeDigest {
        digest: Hash::from_bytes(digest),
    }
}

const fn event_input(seq: u64) -> DirectInputRefV1 {
    DirectInputRefV1::CommittedEvent {
        seq: Seq::from_u64(seq),
    }
}

/// The input that names the riding Intervention root of the first Tick.
fn root_input() -> TestResult<DirectInputRefV1> {
    Ok(node_input(intervention(11, INTERVENTION_A_ID).digest()?))
}

/// A step with one authoritative output.
fn step_at(
    name: &str,
    position: u32,
    step_inputs: Vec<DirectInputRefV1>,
    direct_inputs: Vec<DirectInputRefV1>,
) -> CounterfactualDeclaredStepV1 {
    CounterfactualDeclaredStepV1 {
        owner: FactualOwnerIdV1::new(name.to_owned()),
        scheduler_position: position,
        policy_identity: Hash::from_bytes(POLICY_IDENTITY),
        output: StepOutput {
            step_inputs,
            outputs: vec![DeclaredOutputV1 {
                draft: draft(1),
                direct_inputs,
            }],
        },
        output_authorities: vec![OutputAuthorityV1::Authoritative],
    }
}

const fn steps_tick(steps: Vec<CounterfactualDeclaredStepV1>) -> CounterfactualStagedTickV1 {
    CounterfactualStagedTickV1 {
        drafts: Vec::new(),
        nodes: Vec::new(),
        edges: Vec::new(),
        steps,
    }
}

/// Stages one fixed declaration for every Tick.
struct StepStager {
    staged: CounterfactualStagedTickV1,
}

impl CounterfactualDeclaringTickStagerV1 for StepStager {
    fn stage_tick_with_dependencies(
        &mut self,
        _inputs: &CounterfactualTickInputsV1<'_>,
    ) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1> {
        Ok(self.staged.clone())
    }

    fn declared_observation(&self) -> DeclaredObservationV1 {
        DeclaredObservationV1 {
            intervention_targets: Vec::new(),
            driver_observations: Vec::new(),
        }
    }
}

/// A stager that fails to stage.
struct FailingStager;

impl CounterfactualDeclaringTickStagerV1 for FailingStager {
    fn stage_tick_with_dependencies(
        &mut self,
        _inputs: &CounterfactualTickInputsV1<'_>,
    ) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1> {
        Err(CounterfactualTickFailureV1)
    }

    fn declared_observation(&self) -> DeclaredObservationV1 {
        DeclaredObservationV1 {
            intervention_targets: Vec::new(),
            driver_observations: Vec::new(),
        }
    }
}

/// A prefix Tick that binds `digest`'s output node to Event `seq`.
fn bound_tick(tick: u64, seq: u64, digest: [u8; 32]) -> TestResult<SeededFactualTickV1> {
    let mut seeded = seeded_tick(tick, seq, seq)?;
    let output = DependencyNodeRecordV1::try_new(
        DependencyNodeCoordinateV1::try_new(
            tick,
            0,
            DRIVER.to_owned(),
            1,
            41,
            Hash::from_bytes(digest),
        )?,
        RecordedDependencyClassV1::EndogenousRecomputed,
        RecordedNodeOriginV1::Committed,
        Vec::new(),
        Hash::from_bytes(NODE_PROVENANCE),
    )?;
    let mut nodes = seeded.record.nodes().to_vec();
    nodes.push(output);
    seeded.record =
        TickDependencyRecordV1::try_new(tick, RecordedNodeOriginV1::Committed, nodes, Vec::new())?;
    seeded.event_nodes = vec![(Seq::from_u64(seq), Hash::from_bytes(digest))];
    Ok(seeded)
}

fn default_prefix() -> TestResult<Vec<SeededFactualTickV1>> {
    Ok(vec![seeded_tick(PARENT_CUT_TICK, CUT_SEQ, CUT_SEQ)?])
}

/// The cut Tick binds Event 2 to a node.
fn bound_prefix() -> TestResult<Vec<SeededFactualTickV1>> {
    Ok(vec![bound_tick(PARENT_CUT_TICK, CUT_SEQ, BOUND_DIGEST)?])
}

/// [`bound_prefix`] and a Tick after the cut that binds Event 3.
fn later_prefix() -> TestResult<Vec<SeededFactualTickV1>> {
    Ok(vec![
        bound_tick(PARENT_CUT_TICK, CUT_SEQ, BOUND_DIGEST)?,
        bound_tick(PARENT_CUT_TICK + 1, CUT_SEQ + 1, LATER_DIGEST)?,
    ])
}

/// Admit the first Tick as `declaration` over a Fork of `MODE` with `prefix`.
fn staged_on<const MODE: u8>(
    spec: &Spec,
    prefix: &[SeededFactualTickV1],
    declaration: CounterfactualStagedTickV1,
) -> TestResult<(Admission, Setup<Rigged<MODE>>)> {
    let mut setup = setup_seeded::<Rigged<MODE>>(spec, prefix)?;
    let mut stager = StepStager {
        staged: declaration,
    };
    let result = admit_recording!(setup, &mut stager);
    Ok((result, setup))
}

/// Admit `steps` over the default prefix and the base spec.
fn steps_on<const MODE: u8>(
    steps: Vec<CounterfactualDeclaredStepV1>,
) -> TestResult<(Admission, Setup<Rigged<MODE>>)> {
    staged_on::<MODE>(&BASE, &default_prefix()?, steps_tick(steps))
}

/// Assert the admission failed with `expected` and committed nothing.
fn assert_refused<const MODE: u8>(
    outcome: &(Admission, Setup<Rigged<MODE>>),
    expected: &AdmissionError,
) -> TestResult {
    assert_eq!(outcome.0.as_ref().err(), Some(expected));
    assert!(outcome.1.store.commands.is_empty());
    assert_unchanged(&outcome.1)
}

/// Assert the admission succeeded with exactly one store commit.
fn assert_committed_once<const MODE: u8>(outcome: &(Admission, Setup<Rigged<MODE>>)) {
    assert_eq!(outcome.0.as_ref().err(), None);
    assert_eq!(outcome.1.store.commands.len(), 1);
}

/// Assert the admission failed as an incomplete graph at the first input-free
/// step of the owner, committing nothing.
fn assert_input_free_refusal<const MODE: u8>(
    outcome: &(Admission, Setup<Rigged<MODE>>),
    owner: &str,
    position: u32,
) -> TestResult {
    assert_input_free_edge(outcome.0.as_ref().err(), owner, position)?;
    assert!(outcome.1.store.commands.is_empty());
    assert_unchanged(&outcome.1)
}

/// Assert `error` is an incomplete graph at the step node of the owner.
fn assert_input_free_edge(
    error: Option<&AdmissionError>,
    owner: &str,
    position: u32,
) -> TestResult {
    let Some(AdmissionError::DependencyGraphIncomplete(edge)) = error else {
        return Err("expected an incomplete dependency graph".into());
    };
    assert_eq!(edge.missing_source_digest, None);
    let consumer = &edge.consumer;
    assert_eq!(
        (
            consumer.tick,
            consumer.scheduler_position,
            consumer.owner_id.as_str(),
            consumer.output_ordinal
        ),
        (FIRST_RECORD_TICK, position, owner, 0)
    );
    Ok(())
}

type Coordinate = (u64, u32, String, u32, RecordedDependencyClassV1);

fn coordinates(nodes: &[DependencyNodeRecordV1]) -> Vec<Coordinate> {
    nodes
        .iter()
        .map(|node| {
            let at = node.coordinate();
            (
                at.tick(),
                at.scheduler_position(),
                at.owner_id().to_owned(),
                at.output_ordinal(),
                node.class(),
            )
        })
        .collect()
}

fn coordinate_of(
    position: u32,
    owner: &str,
    ordinal: u32,
    class: RecordedDependencyClassV1,
) -> Coordinate {
    (
        FIRST_RECORD_TICK,
        position,
        owner.to_owned(),
        ordinal,
        class,
    )
}

fn declared_steps_commit_one_record_with_their_events<B: RecordingBackend>() -> TestResult {
    let mut setup = setup::<B>(&BASE)?;
    let fork = setup.fixture.fork;
    let step = step_at(DRIVER, 1, Vec::new(), vec![root_input()?]);
    let mut stager = StepStager {
        staged: steps_tick(vec![step]),
    };
    let receipt = admit_recording!(setup, &mut stager)?;
    assert_declared_commit(&setup.store, fork, &receipt, DRIVER)
}
both_backends!(declared_steps_commit_one_record_with_their_events);

/// Assert the first Tick of `receipt` committed one Event with its record.
fn assert_declared_commit<B: RecordingBackend>(
    store: &B,
    fork: TimelineId,
    receipt: &CounterfactualGenerationReceiptV1,
    owner: &str,
) -> TestResult {
    assert_eq!(receipt.first_tick(), FIRST_RECORD_TICK);
    assert_eq!(receipt.first_tick_head(), Seq::from_u64(CUT_SEQ + 1));
    assert_eq!(store.logical_head(fork)?, Seq::from_u64(CUT_SEQ + 1));
    let events = store.read(fork, SeqRange::from_seq(Seq::from_u64(CUT_SEQ + 1)))?;
    assert_eq!(events.len(), 1);
    let (nodes, edges) = recorded(store, receipt.generation())?;
    let endogenous = RecordedDependencyClassV1::EndogenousRecomputed;
    assert_eq!(
        coordinates(&nodes),
        vec![
            coordinate_of(
                0,
                "intervention",
                0,
                RecordedDependencyClassV1::InterventionAssigned
            ),
            coordinate_of(1, owner, 0, endogenous),
            coordinate_of(1, owner, 1, endogenous),
        ]
    );
    assert!(!edges.is_empty());
    Ok(())
}

fn declared_authorities_decide_the_recorded_class<B: RecordingBackend>() -> TestResult {
    let mut setup = setup::<B>(&BASE)?;
    let mut step = step_at(DRIVER, 1, Vec::new(), vec![root_input()?]);
    let output = step.output.outputs[0].clone();
    step.output.outputs.extend([output.clone(), output]);
    step.output_authorities = vec![
        OutputAuthorityV1::Authoritative,
        OutputAuthorityV1::ReproducibleDerived,
        OutputAuthorityV1::Ephemeral,
    ];
    let mut stager = StepStager {
        staged: steps_tick(vec![step]),
    };
    let receipt = admit_recording!(setup, &mut stager)?;
    let (nodes, _) = recorded(&setup.store, receipt.generation())?;
    let endogenous = RecordedDependencyClassV1::EndogenousRecomputed;
    let classes: Vec<_> = coordinates(&nodes).into_iter().map(|node| node.4).collect();
    assert_eq!(
        classes,
        vec![
            RecordedDependencyClassV1::InterventionAssigned,
            endogenous,
            endogenous,
            endogenous,
            RecordedDependencyClassV1::PresentationOnly,
        ]
    );
    Ok(())
}
both_backends!(declared_authorities_decide_the_recorded_class);

#[test]
fn every_output_needs_exactly_one_authority() -> TestResult {
    let root = root_input()?;
    for authorities in [Vec::new(), vec![OutputAuthorityV1::Authoritative; 2]] {
        let mut step = step_at(DRIVER, 1, Vec::new(), vec![root]);
        step.output_authorities = authorities;
        let outcome = steps_on::<DELEGATES>(vec![step])?;
        assert_refused(&outcome, &BINDING)?;
    }
    Ok(())
}

#[test]
fn a_failed_commit_leaves_no_record() -> TestResult {
    let step = step_at(DRIVER, 1, Vec::new(), vec![root_input()?]);
    let outcome = steps_on::<COMMIT_FAILS>(vec![step])?;
    let failed = AdmissionError::Store(CounterfactualStoreErrorV1::StorageFailure);
    assert_eq!(outcome.0.as_ref().err(), Some(&failed));
    assert_eq!(outcome.1.store.commands.len(), 1);
    assert_unchanged(&outcome.1)
}

#[test]
fn a_failing_stager_is_the_first_refusal() -> TestResult {
    let mut setup = setup_seeded::<Rigged<DELEGATES>>(&BASE, &default_prefix()?)?;
    let result = admit_recording!(setup, &mut FailingStager);
    assert_eq!(result.err(), Some(AdmissionError::PluginFailure));
    assert!(setup.store.commands.is_empty());
    assert_unchanged(&setup)
}

#[test]
fn an_oversized_record_is_refused_before_any_store_call() -> TestResult {
    let root = root_input()?;
    let steps = (0..MAX_TICK_DEPENDENCY_NODES_V1)
        .map(|index| {
            let direct = if index == 0 { vec![root] } else { Vec::new() };
            let mut step = step_at(&format!("o{index:05}"), 1, Vec::new(), direct);
            if index > 0 {
                step.output.outputs.clear();
                step.output_authorities.clear();
            }
            step
        })
        .collect();
    let outcome = steps_on::<DELEGATES>(steps)?;
    assert_refused(&outcome, &OUT_OF_BOUNDS)
}

#[test]
fn an_unconsumed_intervention_root_is_refused_before_any_store_call() -> TestResult {
    let step = step_at(DRIVER, 1, Vec::new(), Vec::new());
    let outcome = steps_on::<DELEGATES>(vec![step])?;
    assert_refused(&outcome, &AdmissionError::FrontierBindingMismatch)?;

    let consuming = step_at(DRIVER, 1, vec![root_input()?], Vec::new());
    let outcome = steps_on::<DELEGATES>(vec![consuming])?;
    assert_committed_once(&outcome);
    Ok(())
}

#[test]
fn reject_refuses_an_input_free_step_and_the_fallback_records_it() -> TestResult {
    for direct in [vec![root_input()?], Vec::new()] {
        let step = step_at("orphan", 1, Vec::new(), direct);
        let outcome = steps_on::<DELEGATES>(vec![step])?;
        assert_input_free_refusal(&outcome, "orphan", 1)?;
    }
    let step = step_at("orphan", 1, Vec::new(), vec![root_input()?]);
    let outcome = staged_on::<DELEGATES>(&FALLBACK, &default_prefix()?, steps_tick(vec![step]))?;
    assert_committed_once(&outcome);
    Ok(())
}

type ResolveCase = (PrefixCase, DirectInputRefV1, Option<AdmissionError>);

fn resolve_cases() -> [ResolveCase; 8] {
    [
        (bound_prefix, event_input(CUT_SEQ), None),
        (default_prefix, event_input(CUT_SEQ), Some(UNRESOLVED)),
        (bound_prefix, event_input(CUT_SEQ + 1), Some(UNDECLARABLE)),
        (later_prefix, event_input(CUT_SEQ + 1), Some(UNDECLARABLE)),
        (bound_prefix, node_input(BOUND_DIGEST), None),
        (bound_prefix, node_input([0xee; 32]), Some(UNRESOLVED)),
        (default_prefix, node_input(BOUND_DIGEST), Some(UNRESOLVED)),
        (later_prefix, node_input(LATER_DIGEST), Some(UNRESOLVED)),
    ]
}

#[test]
fn declared_inputs_resolve_against_the_prefix_at_the_cut() -> TestResult {
    for (prefix, input, expected) in resolve_cases() {
        let step = step_at(DRIVER, 1, Vec::new(), vec![input, root_input()?]);
        let outcome = staged_on::<DELEGATES>(&BASE, &prefix()?, steps_tick(vec![step]))?;
        match expected {
            Some(error) => assert_refused(&outcome, &error)?,
            None => assert_committed_once(&outcome),
        }
    }
    Ok(())
}

fn repeated(input: DirectInputRefV1, count: usize) -> Vec<DirectInputRefV1> {
    vec![input; count]
}

#[test]
fn declared_input_counts_are_bounded_before_any_store_call() -> TestResult {
    let root = root_input()?;
    let cases = [
        (MAX_STEP_INPUTS_PER_DRIVER_V1, 0, None),
        (MAX_STEP_INPUTS_PER_DRIVER_V1 + 1, 0, Some(OUT_OF_BOUNDS)),
        (0, MAX_OUTPUT_DIRECT_INPUTS_V1, None),
        (0, MAX_OUTPUT_DIRECT_INPUTS_V1 + 1, Some(OUT_OF_BOUNDS)),
    ];
    for (step_inputs, direct_inputs, expected) in cases {
        let mut step = step_at(DRIVER, 1, repeated(root, step_inputs), Vec::new());
        step.output.outputs[0].direct_inputs = repeated(root, direct_inputs);
        let outcome = steps_on::<DELEGATES>(vec![step])?;
        match expected {
            Some(error) => assert_refused(&outcome, &error)?,
            None => assert_committed_once(&outcome),
        }
    }
    Ok(())
}

#[test]
fn draft_bounds_precede_the_step_order() -> TestResult {
    let mut step = step_at(DRIVER, 0, Vec::new(), Vec::new());
    step.output.outputs.clear();
    step.output_authorities.clear();
    let outcome = steps_on::<DELEGATES>(vec![step])?;
    let empty = AdmissionError::StagedTickRejected(PipelineContractErrorV1::EmptyBatch);
    assert_refused(&outcome, &empty)
}

#[test]
fn resolution_precedes_the_input_free_refusal_and_the_root_check() -> TestResult {
    let step = step_at("orphan", 1, Vec::new(), vec![node_input([0xee; 32])]);
    let outcome = steps_on::<DELEGATES>(vec![step])?;
    assert_refused(&outcome, &UNRESOLVED)
}

type OrderCase = (&'static [(&'static str, u32)], Option<AdmissionError>);

const ORDER_CASES: [OrderCase; 8] = [
    (&[("a", 1), ("b", 1)], None),
    (&[("a", 1), ("a", 2)], None),
    (&[("b", 1), ("a", 2)], None),
    (&[("b", 1), ("a", 1)], Some(NON_CANONICAL)),
    (&[("a", 2), ("a", 1)], Some(NON_CANONICAL)),
    (&[("a", 1), ("a", 1)], Some(DUPLICATE)),
    (&[("a", 0)], Some(OUT_OF_BOUNDS)),
    (&[("a", 0), ("b", 1)], Some(OUT_OF_BOUNDS)),
];

fn ordered_steps(keys: &[(&str, u32)]) -> TestResult<Vec<CounterfactualDeclaredStepV1>> {
    let root = root_input()?;
    Ok(keys
        .iter()
        .enumerate()
        .map(|(index, (name, position))| {
            let direct = if index == 0 { vec![root] } else { Vec::new() };
            step_at(name, *position, Vec::new(), direct)
        })
        .collect())
}

#[test]
fn steps_must_ascend_by_position_then_owner_from_one() -> TestResult {
    for (keys, expected) in ORDER_CASES {
        let staged = steps_tick(ordered_steps(keys)?);
        let outcome = staged_on::<DELEGATES>(&FALLBACK, &default_prefix()?, staged)?;
        match expected {
            Some(error) => assert_refused(&outcome, &error)?,
            None => assert_committed_once(&outcome),
        }
    }
    Ok(())
}

#[test]
fn the_records_and_steps_forms_are_exclusive() -> TestResult {
    let step = step_at(DRIVER, 1, Vec::new(), vec![root_input()?]);
    let mut with_drafts = steps_tick(vec![step.clone()]);
    with_drafts.drafts = vec![draft(1)];
    let mut with_nodes = steps_tick(vec![step]);
    with_nodes.nodes = vec![root_at(FIRST_RECORD_TICK, 0xa9)?];
    for staged in [with_drafts, with_nodes] {
        let outcome = staged_on::<DELEGATES>(&BASE, &default_prefix()?, staged)?;
        assert_refused(&outcome, &BINDING)?;
    }
    Ok(())
}

/// Run `$scenario` on both stores, each with a Generic Fork and a classified
/// Fork; the scenario takes whether its Fork is Generic.
macro_rules! every_route {
    ($scenario:ident) => {
        mod $scenario {
            #[test]
            fn memory_generic() -> super::TestResult {
                super::$scenario::<pos_store::memory::MemoryStore>(true)
            }

            #[test]
            fn memory_classified() -> super::TestResult {
                super::$scenario::<pos_store::memory::MemoryStore>(false)
            }

            #[test]
            fn sqlite_generic() -> super::TestResult {
                super::$scenario::<pos_store::sqlite::SqliteStore>(true)
            }

            #[test]
            fn sqlite_classified() -> super::TestResult {
                super::$scenario::<pos_store::sqlite::SqliteStore>(false)
            }
        }
    };
}

const fn route_authority(generic: bool) -> CounterfactualForkAppendAuthorityV1 {
    if generic {
        CounterfactualForkAppendAuthorityV1::Generic
    } else {
        CounterfactualForkAppendAuthorityV1::ClassifiedAdmission
    }
}

/// Admit `declaration` as the first Tick of the world's Fork, and count how often
/// the commit asked for the classified authority.
fn admit_steps<B: ClassifiedBackend>(
    world: &mut ClassifiedSetup<B>,
    generic: bool,
    declaration: CounterfactualStagedTickV1,
) -> (Admission, usize) {
    let mut lender = Lender::new(&world.authority, &world.permit);
    let setup = &mut world.setup;
    let mut stager = StepStager {
        staged: declaration,
    };
    let result = CounterfactualCoordinatorV1::new(&mut setup.store).admit(
        &CounterfactualAdmissionRequestV1 {
            fork_append_authority: route_authority(generic),
            ..request(&setup.fixture)
        },
        &Authority::default(),
        &mut setup.source,
        &mut stager,
        &NoInterventionValuesV1,
        &mut lender,
    );
    (result, lender.calls.len())
}

/// One Driver with no prior step node that reads the riding root.
fn orphan_staged() -> TestResult<CounterfactualStagedTickV1> {
    let step = step_at("orphan", 1, Vec::new(), vec![root_input()?]);
    Ok(steps_tick(vec![step]))
}

fn an_input_free_first_step_is_refused_before_any_store_call<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let mut world = route_world::<B>(generic, &BASE)?;
    let (result, lends) = admit_steps(&mut world, generic, orphan_staged()?);
    assert_input_free_edge(result.as_ref().err(), "orphan", 1)?;
    assert_eq!(lends, 0);
    assert_unchanged(&world.setup)
}
every_route!(an_input_free_first_step_is_refused_before_any_store_call);

fn an_input_free_first_step_is_recorded_under_the_fallback<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let mut world = route_world::<B>(generic, &FALLBACK)?;
    let (result, lends) = admit_steps(&mut world, generic, orphan_staged()?);
    let receipt = result?;
    assert_eq!(lends, usize::from(!generic));
    let fork = world.setup.fixture.fork;
    assert_declared_commit(&world.setup.store, fork, &receipt, "orphan")
}
every_route!(an_input_free_first_step_is_recorded_under_the_fallback);

fn a_declared_tick_commits_with_its_record_on_every_route<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let mut world = route_world::<B>(generic, &BASE)?;
    let step = step_at(DRIVER, 1, Vec::new(), vec![root_input()?]);
    let (result, lends) = admit_steps(&mut world, generic, steps_tick(vec![step]));
    let receipt = result?;
    assert_eq!(lends, usize::from(!generic));
    let fork = world.setup.fixture.fork;
    assert_declared_commit(&world.setup.store, fork, &receipt, DRIVER)
}
every_route!(a_declared_tick_commits_with_its_record_on_every_route);

type Resolved<B> = (Admission, ClassifiedSetup<B>, usize);

/// Admit a step that reads `input` and the riding root over `prefix`.
fn resolve_on_route<B: ClassifiedBackend>(
    generic: bool,
    prefix: PrefixCase,
    input: DirectInputRefV1,
) -> TestResult<Resolved<B>> {
    let mut world = setup_classified_over::<B>(generic, &BASE, &prefix()?)?;
    let step = step_at(DRIVER, 1, Vec::new(), vec![input, root_input()?]);
    let (result, lends) = admit_steps(&mut world, generic, steps_tick(vec![step]));
    Ok((result, world, lends))
}

fn assert_resolution<B: ClassifiedBackend>(
    outcome: &Resolved<B>,
    generic: bool,
    expected: Option<&AdmissionError>,
) -> TestResult {
    let (result, world, lends) = outcome;
    assert_eq!(result.as_ref().err(), expected);
    assert_eq!(*lends, usize::from(expected.is_none() && !generic));
    let Ok(receipt) = result else {
        return assert_unchanged(&world.setup);
    };
    let fork = world.setup.fixture.fork;
    assert_declared_commit(&world.setup.store, fork, receipt, DRIVER)
}

fn resolution_is_against_the_inherited_prefix_on_every_route<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    for (prefix, input, expected) in resolve_cases() {
        let outcome = resolve_on_route::<B>(generic, prefix, input)?;
        assert_resolution(&outcome, generic, expected.as_ref())?;
    }
    Ok(())
}
every_route!(resolution_is_against_the_inherited_prefix_on_every_route);
