#![cfg(target_os = "linux")]

//! The generation-set headroom boundary is pinned in-crate, by the carry
//! `headroom_is_exactly_one_worst_case_tick` test and the coordinator step
//! tests, because a set that large cannot be built through a store.

use crate::classified;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::error::Error as _;
use std::num::NonZeroU64;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex, PoisonError};

use pos_conformance::counterfactual::checkpoint::{
    CheckpointDigestEntryV1, ExogenousCursorV1, RecomputeCheckpointV1,
};
use pos_conformance::counterfactual::dependency::{
    DependencyClassificationRuleV1, DependencyTickRangeV1, InputDependencyV1,
};
use pos_conformance::counterfactual::plan::{
    CounterfactualPlanContractErrorV1, CounterfactualPlanV1, FrozenArtifactDescriptorV1,
    PlanExecutionProfileRefV1, PlanTrustPolicyRefV1,
};
use pos_conformance::counterfactual::result::{
    CounterfactualCheckpointRefV1, CounterfactualResultV1, CounterfactualTerminalErrorCodeV1,
    CounterfactualTerminalErrorV1, CounterfactualTerminalStateV1,
};
use pos_conformance::counterfactual::{InterventionOperationV1, InterventionV1};
use pos_conformance::{
    draft_execution_profile_bytes_v1, draft_trust_policy_snapshot_bytes_v1, DependencyClassV1,
    DependencyNodeV1, ExecutionProfileV1, ReplayClaimV1, TrustPolicySnapshotV1,
    UnknownEdgePolicyV1,
};
use pos_core::counterfactual_store::test_fixtures::SeededFactualTickV1;
use pos_core::factual_dependency::BoundFactualNodeV1;
use pos_core::output_policy::OutputAuthorityV1;
use pos_core::{
    fork_ancestry, pipeline_draft_vector_digest_v1, ArtifactClaimInputV1, ArtifactDataClassV1,
    ArtifactOptionalityV1, ArtifactStateV1, ArtifactTransitionRuleV1, CanonicalBytes, Capability,
    CoreError, CounterfactualAdapterSealV1, CounterfactualBasisV1,
    CounterfactualDependencyErrorV1 as DependencyError, CounterfactualDependencyReadPortV1,
    CounterfactualDependencyRecordingPortV1, CounterfactualFactsV1,
    CounterfactualGenerationReceiptV1, CounterfactualInvalidationCommandV1,
    CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1, CounterfactualStorePortV1,
    CounterfactualTickOutcomeV1, DependencyEdgeRecordV1, DependencyNodeCoordinateV1,
    DependencyNodeRecordV1, DependencyPageRequestV1, DependencyPageV1, DependencyPagedRowV1,
    DependencyReadScopeV1, EntityId, ErasureArtifactClassV1, ErasureContainmentGateV1,
    ErasureHostErrorV1, ErasureInventoryPersistencePortV1, ErasureRecoveryLimitsV1,
    ErasureReferenceV1, ErasureReplayClaimV1, Event, EventDraft, EventId, EventReadBounds,
    EventStore, FactualCutV1, FactualDependencyErrorV1, FactualHeadV1, FactualNextSegmentV1,
    FactualOwnerIdV1, FactualPrefixReadPortV1, ForkAppendSourceIdentityV1,
    ForkEventClassificationV1, ForkEventOriginKindV1, ForkGenerationV1, ForkReproManifestInputV1,
    Hash, InvalidationConflictV1, KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1,
    Kind, PipelineContractErrorV1, PipelineDraftBatchV1, Plugin, PluginId,
    RecordedDependencyClassV1, RecordedNodeOriginV1, RecordedSetCountsV1, RegisteredArtifactV1,
    ReplayClaimEvaluationV1, ReplayClaimEvaluatorV1, Seq, SeqRange, SignedForkReproManifestV1,
    TickDependencyRecordV1, Timeline, TimelineId, TimelineMeta, MAX_DEPENDENCY_PAGE_ROWS_V1,
    MAX_FORK_EVENT_TYPE_BYTES_V1, MAX_PIPELINE_DRAFTS_PER_BATCH, MAX_PIPELINE_DRAFT_BATCH_BYTES,
};
use pos_crypto::key_roles::{sign_for_registered_role, SigningKeyMaterial};
use pos_crypto::signing::generate_keypair;
use pos_runtime::counterfactual::coordinator::{
    CounterfactualAdmissionErrorV1 as AdmissionError, CounterfactualAdmissionRequestV1,
    CounterfactualClassifiedSourceResolverV1, CounterfactualCoordinatorV1,
    CounterfactualDeclaredStepV1, CounterfactualDeclaringTickStagerV1,
    CounterfactualForkAppendAuthorityV1, CounterfactualFrontierDerivationV1,
    CounterfactualFrontierSourceV1, CounterfactualFrozenArtifactsV1, CounterfactualHostPreflightV1,
    CounterfactualInterventionAuthorityV1, CounterfactualProvisionalOutputV1,
    CounterfactualStagedTickV1, CounterfactualTickFailureV1, CounterfactualTickInputsV1,
    FrozenArtifactAvailabilityV1, GenericForksOnlyV1, InterventionDecisionV1,
    InterventionValueRejectionV1, COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1,
    MAX_INTERVENTION_VALUE_BYTES_V1,
};
use pos_runtime::counterfactual::declared_generation::declare_generation;
use pos_runtime::counterfactual::declared_observation::{
    declared_observation_digest_v1, DeclaredDriverObservationV1, DeclaredObservationV1,
};
use pos_runtime::counterfactual::host_ports::CounterfactualHostPortsV1;
use pos_runtime::counterfactual::registry_stager::RegistryBackedStagerV1;
use pos_runtime::counterfactual::request_plan::intervention_value_digest_of_bytes_v1;
use pos_runtime::counterfactual::suffix::{
    CounterfactualSuffixErrorV1 as SuffixError, CounterfactualSuffixFailureV1 as Failure,
    CounterfactualSuffixKeptV1, CounterfactualSuffixRequestV1, CounterfactualSuffixResumeV1,
    CounterfactualSuffixRunV1, CounterfactualSuffixStepV1, SUFFIX_STATE_OWNER_V1,
};
use pos_runtime::driver::{DeclaredOutputV1, DirectInputRefV1, InterventionTargetV1, StepOutput};
use pos_runtime::{
    CounterfactualInterventionValueReadPortV1, Driver, ErasureCoordinatorCompositionV1,
    ErasureExecutionHostV1, NoInterventionValuesV1, ObservationView, PluginRegistry, RuntimeError,
    TimelineHistorySegment,
};
use pos_store::memory::MemoryStore;
use pos_store::sqlite::SqliteStore;
use pos_store::{
    ClassifiedCounterfactualErrorV1, ClassifiedCounterfactualStorePortV1,
    ClassifiedProvenanceErrorV1, ClassifiedTickAuthorityV1, ForkAppendSourcePermitV1,
    ForkEventProvenanceAuthorityPortV1, ForkManifestPublicationPortV1,
    ForkManifestPublicationRequestV1, StoreConfig,
};
use pos_time::counterfactual::dependency_graph::{
    validate_dependency_graph_v1, DependencyGraphBoundsV1, DependencyGraphNodeOriginV1 as Origin,
    DependencyGraphNodeV1 as Node, ValidatedDependencyGraphV1,
};
use pos_time::counterfactual::frontier::{
    dependency_graph_digest_v1, derive_recomputation_frontier_v1,
};
use pos_time::counterfactual::frontier_source::RecordedFrontierSourceV1;
use ulid::Ulid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Suffix = Result<CounterfactualSuffixRunV1, SuffixError>;
/// One change to the published facts of the Fork.
type FactsChange = fn(&mut CounterfactualFactsV1);
/// A published-facts change with the conflict it reports.
type FactCase = (FactsChange, InvalidationConflictV1);

/// The change that advances the erasure epoch of the Fork's facts.
const ERASURE_CHANGE: FactsChange = |facts| facts.erasure_epoch += 1;

/// The committed `(entity, type, payload)` of one Event.
type CommittedEvent = (EntityId, Kind, Vec<u8>);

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
/// The global frontier, the first recomputation Tick.
const FRONTIER_TICK: u64 = 11;
const CUT_SEQ: u64 = 2;
/// Fork head after the first Tick's two Events.
const FIRST_TICK_HEAD: u64 = CUT_SEQ + 2;
const FRONTIER_ID: [u8; 16] = [0x81; 16];
const INVALIDATION_ID: [u8; 16] = [0x91; 16];
const PROVENANCE: [u8; 32] = [0x82; 32];
const REVOCATION_EPOCH: u64 = 7;
const ERASURE_EPOCH: u64 = 8;
const INTERVENTION_A_ID: [u8; 16] = [1; 16];
const INTERVENTION_B_ID: [u8; 16] = [2; 16];
const RESULT_ID: [u8; 16] = [0xa1; 16];
const EVALUATOR: [u8; 32] = [0xa2; 32];
/// The value bytes every fixture Intervention assigns: the integer zero.
const VALUE: [u8; 1] = [0x00];
/// The largest suffix Tick span one result can checkpoint.
const MAX_SPAN: u64 = 65_535;
const STATE_DOMAIN: &[u8] = b"PiglorOS.CounterfactualSuffixState.v1\0";
/// The byte cap of one recovery read: one Tick batch.
const PAGE_CAP: usize = MAX_PIPELINE_DRAFT_BATCH_BYTES;
/// A payload that leaves just room for one world Event's and the checkpoint
/// Event's other content bytes in one batch.
const HEAVY_PAYLOAD: usize = MAX_PIPELINE_DRAFT_BATCH_BYTES - 1_024;
const WORLD_TYPE: &str = "counterfactual.world";
/// Half of one Tick batch's bytes: two such Events overflow one batch.
const HALF_BATCH: usize = MAX_PIPELINE_DRAFT_BATCH_BYTES / 2;

fn root_id() -> TimelineId {
    TimelineId::from_ulid(Ulid::from(0x5100_u128))
}

fn fork_id() -> TimelineId {
    TimelineId::from_ulid(Ulid::from(0x5200_u128))
}

fn event_draft(kind: &str, payload: Vec<u8>) -> EventDraft {
    EventDraft::new(
        EntityId::from_ulid(Ulid::from(9_u128)),
        Kind::new(kind),
        CanonicalBytes::from_vec(payload),
    )
}

/// `count` deterministic Events of `tick`.
fn world_drafts(tick: u64, count: usize) -> Vec<EventDraft> {
    (0..count)
        .map(|ordinal| {
            let mut payload = tick.to_be_bytes().to_vec();
            payload.extend_from_slice(&ordinal.to_be_bytes());
            event_draft("counterfactual.world", payload)
        })
        .collect()
}

/// The two deterministic Events every successful Tick stages.
fn tick_drafts(tick: u64) -> Vec<EventDraft> {
    world_drafts(tick, 2)
}

/// Fork `Seq` of the last recomputed Event of `tick`: the first Tick ends at
/// [`FIRST_TICK_HEAD`], every later Tick adds two Events and one checkpoint.
const fn tick_seq(tick: u64) -> u64 {
    if tick == FRONTIER_TICK {
        FIRST_TICK_HEAD
    } else {
        FIRST_TICK_HEAD + (tick - FRONTIER_TICK) * 3 - 1
    }
}

/// Fork head once `last` committed: later Ticks end with a checkpoint Event.
const fn committed_head(last: u64) -> u64 {
    if last == FRONTIER_TICK {
        FIRST_TICK_HEAD
    } else {
        tick_seq(last) + 1
    }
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
    /// The store that holds the Fork admission authority and publishes the
    /// Fork's manifest.
    type Host: classified::Host + ForkManifestPublicationPortV1;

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

/// The outcome of one later Tick append.
type TickResult = Result<CounterfactualTickOutcomeV1, CounterfactualStoreErrorV1>;
/// The outcome of one later classified Tick append.
type ClassifiedTickResult = Result<CounterfactualTickOutcomeV1, ClassifiedCounterfactualErrorV1>;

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

fn open_sqlite(path: &str) -> TestResult<SqliteStore> {
    let mut store = SqliteStore::open(path)?;
    store.bind_erasure_gate(open_gate())?;
    Ok(store)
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

/// Which read a [`Faulty`] store falsifies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StoreFault {
    None,
    /// The persisted basis read fails.
    Basis,
    ArtifactError,
    ArtifactMissing,
    ArtifactGarbage,
    /// Every artifact read serves this other committed artifact.
    ArtifactSwapped(Hash),
    /// Every factual prefix read fails.
    PrefixRead,
    /// The factual cut read at the plan's parent cut answers this cut; a
    /// read anywhere else fails.
    Cut(FactualCutV1),
    /// Every Event read from this `Seq` on fails.
    ReadFailsFrom(u64),
    /// Every Event read omits the Event at this `Seq`.
    Dropped(u64),
    /// Every Event read alters the payload of the Event at this `Seq`.
    Altered(u64),
    /// Every read of an owner's latest step node fails.
    StepNodeRead,
    /// Every read of the nodes of committed Events fails.
    EventNodesRead,
    /// Every read of nodes by digest fails.
    DigestNodesRead,
    /// Every page read of dependency nodes fails.
    DependencyNodesRead,
    /// Every page read of dependency edges fails.
    DependencyEdgesRead,
    /// Persisted basis reads fail from this one on, counting from one.
    BasisFrom(usize),
}

fn injected_read_failure() -> CoreError {
    CoreError::Storage("injected read failure".to_owned())
}

/// What a [`Faulty`] store does right before its `n`th later Tick append.
#[derive(Clone, Copy)]
enum Interference {
    None,
    /// Republish the Fork's facts with one change.
    Republish(usize, FactsChange),
    /// Append one foreign Event to the Fork.
    ForeignAppend(usize),
    /// Commit nothing and report an unknown outcome.
    LostUnknown(usize),
    /// Commit nothing, report an unknown outcome, and fail every persisted
    /// basis read from then on.
    UnreadableUnknown(usize),
    /// Commit the Tick but report an unknown outcome.
    LandedUnknown(usize),
    /// Commit the Tick but report a head one `Seq` past the real one.
    MisreportedHead(usize),
    /// Commit nothing and report a stale mode binding.
    StaleBinding(usize),
}

impl Interference {
    /// The later Tick append this interference happens at.
    const fn at(self) -> Option<usize> {
        match self {
            Self::None => None,
            Self::Republish(at, _)
            | Self::ForeignAppend(at)
            | Self::LostUnknown(at)
            | Self::UnreadableUnknown(at)
            | Self::LandedUnknown(at)
            | Self::MisreportedHead(at)
            | Self::StaleBinding(at) => Some(at),
        }
    }

    /// This interference at its own append, and none at any other.
    fn due(self, now: usize) -> Self {
        if self.at() == Some(now) {
            self
        } else {
            Self::None
        }
    }
}

/// A store whose reads and Tick appends are falsified as configured.
struct Faulty<B> {
    inner: B,
    fault: StoreFault,
    interference: Interference,
    appends: usize,
    /// Whether an [`Interference::UnreadableUnknown`] append happened.
    in_doubt: bool,
    /// The persisted basis reads so far.
    basis_reads: Cell<usize>,
}

/// Report a committed Tick one `Seq` past its real head; only a test wrapper
/// may mint that outcome with the adapter seal.
const fn misreported(
    expected: &CounterfactualBasisV1,
    outcome: CounterfactualTickOutcomeV1,
) -> Result<CounterfactualTickOutcomeV1, CounterfactualStoreErrorV1> {
    match outcome {
        CounterfactualTickOutcomeV1::Committed { head } => expected.committed_tick(
            &CounterfactualAdapterSealV1::for_adapter(),
            Seq::from_u64(head.as_u64() + 1),
        ),
        stale @ CounterfactualTickOutcomeV1::Stale(_) => Ok(stale),
    }
}

impl<B> Faulty<B> {
    /// Whether the persisted basis read just counted fails.
    fn basis_fails(&self) -> bool {
        let from_here = matches!(
            self.fault,
            StoreFault::BasisFrom(read) if self.basis_reads.get() >= read
        );
        from_here || self.fault == StoreFault::Basis || self.in_doubt
    }

    fn falsify(&self, mut event: Event) -> Option<Event> {
        let seq = event.seq.as_u64();
        if self.fault == StoreFault::Altered(seq) {
            event.payload = CanonicalBytes::from_vec(vec![0xee]);
        }
        (self.fault != StoreFault::Dropped(seq)).then_some(event)
    }
}

impl<B: Backend> Faulty<B> {
    /// Run the interference configured for this, the next, later Tick
    /// append, then make the append `append` unless the interference
    /// replaced it; the generic and the classified append share it.
    fn interfered_append<E: From<CounterfactualStoreErrorV1>>(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        append: impl FnOnce(&mut B) -> Result<CounterfactualTickOutcomeV1, E>,
    ) -> Result<CounterfactualTickOutcomeV1, E> {
        self.appends += 1;
        let due = self.interference.due(self.appends);
        match due {
            Interference::LandedUnknown(_) => {
                let unknown = CounterfactualStoreErrorV1::OutcomeUnknown;
                append(&mut self.inner).and(Err(unknown.into()))
            }
            Interference::MisreportedHead(_) => append(&mut self.inner)
                .and_then(|outcome| misreported(expected, outcome).map_err(E::from)),
            _ => {
                self.interfere_before(fork, due)?;
                append(&mut self.inner)
            }
        }
    }

    /// Change the store as `due` does before an append, or fail that append.
    fn interfere_before(
        &mut self,
        fork: TimelineId,
        due: Interference,
    ) -> Result<(), CounterfactualStoreErrorV1> {
        match due {
            Interference::Republish(_, change) => self.republish(fork, change),
            Interference::ForeignAppend(_) => self
                .inner
                .append(fork, &[event_draft("counterfactual.world", vec![1])])
                .map(drop)
                .or(Err(CounterfactualStoreErrorV1::StorageFailure)),
            _ => self.refuse(due),
        }
    }

    fn republish(
        &mut self,
        fork: TimelineId,
        change: FactsChange,
    ) -> Result<(), CounterfactualStoreErrorV1> {
        let mut facts = self.inner.current_counterfactual_basis(fork)?.facts;
        change(&mut facts);
        self.inner.publish_counterfactual_facts(fork, facts)?;
        Ok(())
    }

    /// Fail the append without making it, if `due` is such an interference.
    const fn refuse(&mut self, due: Interference) -> Result<(), CounterfactualStoreErrorV1> {
        self.in_doubt |= matches!(due, Interference::UnreadableUnknown(_));
        match due {
            Interference::StaleBinding(_) => Err(CounterfactualStoreErrorV1::ModeBindingStale),
            Interference::LostUnknown(_) | Interference::UnreadableUnknown(_) => {
                Err(CounterfactualStoreErrorV1::OutcomeUnknown)
            }
            _ => Ok(()),
        }
    }
}

impl<B: RecordingBackend> CounterfactualDependencyRecordingPortV1 for Faulty<B> {
    fn commit_counterfactual_invalidation_with_dependencies(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1> {
        self.inner
            .commit_counterfactual_invalidation_with_dependencies(command, record)
    }

    fn append_counterfactual_tick_with_dependencies(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: &TickDependencyRecordV1,
    ) -> TickResult {
        self.interfered_append(fork, expected, |inner| {
            inner.append_counterfactual_tick_with_dependencies(fork, expected, drafts, record)
        })
    }
}

impl<B: RecordingBackend> ClassifiedCounterfactualStorePortV1 for Faulty<B> {
    fn commit_classified_counterfactual_invalidation(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
        authority: &ClassifiedTickAuthorityV1<'_>,
        base: Hash,
    ) -> Result<CounterfactualInvalidationOutcomeV1, ClassifiedCounterfactualErrorV1> {
        self.inner
            .commit_classified_counterfactual_invalidation(command, record, authority, base)
    }

    fn append_classified_counterfactual_tick(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: &TickDependencyRecordV1,
        authority: &ClassifiedTickAuthorityV1<'_>,
        base: Hash,
    ) -> ClassifiedTickResult {
        self.interfered_append(fork, expected, |inner| {
            inner.append_classified_counterfactual_tick(
                fork, expected, drafts, record, authority, base,
            )
        })
    }
}

impl<B: ClassifiedBackend> ClassifiedBackend for Faulty<B> {
    type Host = B::Host;

    fn host(&mut self) -> &mut B::Host {
        self.inner.host()
    }

    fn host_ref(&self) -> &B::Host {
        self.inner.host_ref()
    }
}

impl<B: RecordingBackend> CounterfactualDependencyReadPortV1 for Faulty<B> {
    fn read_sealed_prefix(
        &self,
        timeline: pos_core::TimelineId,
        through_tick: u64,
        digests: &[pos_core::Hash],
    ) -> Result<Option<pos_core::SealedPrefixV1>, CounterfactualStoreErrorV1> {
        self.inner
            .read_sealed_prefix(timeline, through_tick, digests)
    }

    fn read_dependency_nodes(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, CounterfactualStoreErrorV1> {
        match self.fault {
            StoreFault::DependencyNodesRead => Err(CounterfactualStoreErrorV1::StorageFailure),
            _ => self.inner.read_dependency_nodes(request),
        }
    }

    fn read_dependency_edges(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, CounterfactualStoreErrorV1> {
        match self.fault {
            StoreFault::DependencyEdgesRead => Err(CounterfactualStoreErrorV1::StorageFailure),
            _ => self.inner.read_dependency_edges(request),
        }
    }

    fn count_dependency_edges(
        &self,
        scope: DependencyReadScopeV1,
    ) -> Result<u64, CounterfactualStoreErrorV1> {
        match self.fault {
            StoreFault::DependencyEdgesRead => Err(CounterfactualStoreErrorV1::StorageFailure),
            _ => self.inner.count_dependency_edges(scope),
        }
    }
}

impl<B: RecordingBackend> FactualPrefixReadPortV1 for Faulty<B> {
    fn last_committed_factual_tick(
        &self,
        timeline: TimelineId,
    ) -> Result<FactualHeadV1, CoreError> {
        self.inner.last_committed_factual_tick(timeline)
    }

    fn cut_tick_at(&self, timeline: TimelineId, seq: Seq) -> Result<FactualCutV1, CoreError> {
        match self.fault {
            StoreFault::PrefixRead => Err(injected_read_failure()),
            StoreFault::Cut(cut) if (timeline, seq) == (root_id(), Seq::from_u64(CUT_SEQ)) => {
                Ok(cut)
            }
            StoreFault::Cut(_) => Err(CoreError::Storage("unexpected cut read".to_owned())),
            _ => self.inner.cut_tick_at(timeline, seq),
        }
    }

    fn nodes_for_committed_events(
        &self,
        timeline: TimelineId,
        seqs: &[Seq],
    ) -> Result<Vec<Option<DependencyNodeRecordV1>>, CoreError> {
        match self.fault {
            StoreFault::EventNodesRead => Err(injected_read_failure()),
            _ => self.inner.nodes_for_committed_events(timeline, seqs),
        }
    }

    fn nodes_by_digest(
        &self,
        timeline: TimelineId,
        digests: &[Hash],
    ) -> Result<Vec<Option<BoundFactualNodeV1>>, CoreError> {
        match self.fault {
            StoreFault::DigestNodesRead => Err(injected_read_failure()),
            _ => self.inner.nodes_by_digest(timeline, digests),
        }
    }

    fn last_step_node(
        &self,
        timeline: TimelineId,
        owner: &FactualOwnerIdV1,
    ) -> Result<Option<DependencyNodeRecordV1>, CoreError> {
        match self.fault {
            StoreFault::StepNodeRead => Err(injected_read_failure()),
            _ => self.inner.last_step_node(timeline, owner),
        }
    }

    fn factual_set_counts(&self, timeline: TimelineId) -> Result<RecordedSetCountsV1, CoreError> {
        self.inner.factual_set_counts(timeline)
    }

    fn next_factual_segment(
        &self,
        timeline: TimelineId,
    ) -> Result<FactualNextSegmentV1, CoreError> {
        self.inner.next_factual_segment(timeline)
    }

    fn fold_cursor(
        &self,
        timeline: TimelineId,
    ) -> Result<Option<pos_core::FactualFoldCursorV1>, CoreError> {
        self.inner.fold_cursor(timeline)
    }

    fn fold_window(
        &self,
        timeline: TimelineId,
        after: Seq,
        through: Seq,
    ) -> Result<pos_core::FactualFoldWindowV1, CoreError> {
        self.inner.fold_window(timeline, after, through)
    }
}

impl<B: Backend> EventStore for Faulty<B> {
    fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError> {
        self.inner.create_timeline(name)
    }

    fn create_timeline_with_meta(&mut self, meta: TimelineMeta) -> Result<Timeline, CoreError> {
        self.inner.create_timeline_with_meta(meta)
    }

    fn append(
        &mut self,
        timeline: TimelineId,
        drafts: &[EventDraft],
    ) -> Result<Vec<Event>, CoreError> {
        self.inner.append(timeline, drafts)
    }

    fn read(&self, timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError> {
        self.inner.read(timeline, range)
    }

    fn read_bounded(
        &self,
        timeline: TimelineId,
        range: SeqRange,
        bounds: EventReadBounds,
    ) -> Result<Vec<Event>, CoreError> {
        if matches!(self.fault, StoreFault::ReadFailsFrom(seq) if range.from.as_u64() >= seq) {
            return Err(CoreError::Storage("injected read failure".to_owned()));
        }
        Ok(self
            .inner
            .read_bounded(timeline, range, bounds)?
            .into_iter()
            .filter_map(|event| self.falsify(event))
            .collect())
    }

    fn fork(&mut self, parent: TimelineId, at_seq: Seq, name: &str) -> Result<Timeline, CoreError> {
        self.inner.fork(parent, at_seq, name)
    }

    fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
        self.inner.list_timelines()
    }

    fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
        self.inner.get_timeline(id)
    }

    fn logical_head(&self, id: TimelineId) -> Result<Seq, CoreError> {
        self.inner.logical_head(id)
    }
}

impl<B: Backend> CounterfactualStorePortV1 for Faulty<B> {
    fn publish_counterfactual_facts(
        &mut self,
        fork: TimelineId,
        facts: CounterfactualFactsV1,
    ) -> Result<ForkGenerationV1, CounterfactualStoreErrorV1> {
        self.inner.publish_counterfactual_facts(fork, facts)
    }

    fn commit_counterfactual_invalidation(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
    ) -> Result<CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1> {
        self.inner.commit_counterfactual_invalidation(command)
    }

    fn append_counterfactual_tick(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
    ) -> TickResult {
        self.interfered_append(fork, expected, |inner| {
            inner.append_counterfactual_tick(fork, expected, drafts)
        })
    }

    fn current_fork_generation(
        &self,
        fork: TimelineId,
    ) -> Result<ForkGenerationV1, CounterfactualStoreErrorV1> {
        self.inner.current_fork_generation(fork)
    }

    fn current_counterfactual_basis(
        &self,
        fork: TimelineId,
    ) -> Result<CounterfactualBasisV1, CounterfactualStoreErrorV1> {
        self.basis_reads.set(self.basis_reads.get() + 1);
        if self.basis_fails() {
            Err(CounterfactualStoreErrorV1::CorruptState)
        } else {
            self.inner.current_counterfactual_basis(fork)
        }
    }

    fn committed_generation_receipt(
        &self,
        at: ForkGenerationV1,
    ) -> Result<Option<CounterfactualGenerationReceiptV1>, CounterfactualStoreErrorV1> {
        self.inner.committed_generation_receipt(at)
    }

    fn last_committed_tick(
        &self,
        at: ForkGenerationV1,
    ) -> Result<Option<u64>, CounterfactualStoreErrorV1> {
        self.inner.last_committed_tick(at)
    }

    fn read_generation_artifact(
        &self,
        at: ForkGenerationV1,
        artifact_digest: Hash,
    ) -> Result<Option<Vec<u8>>, CounterfactualStoreErrorV1> {
        match self.fault {
            StoreFault::ArtifactError => Err(CounterfactualStoreErrorV1::StorageFailure),
            StoreFault::ArtifactMissing => Ok(None),
            StoreFault::ArtifactGarbage => Ok(Some(vec![0])),
            StoreFault::ArtifactSwapped(other) => self.inner.read_generation_artifact(at, other),
            _ => self.inner.read_generation_artifact(at, artifact_digest),
        }
    }
}

impl<B: Backend> Backend for Faulty<B> {
    fn open() -> TestResult<Self> {
        Ok(Self {
            inner: B::open()?,
            fault: StoreFault::None,
            interference: Interference::None,
            appends: 0,
            in_doubt: false,
            basis_reads: Cell::new(0),
        })
    }

    fn seed_prefix(&mut self, timeline: TimelineId, ticks: &[SeededFactualTickV1]) -> TestResult {
        self.inner.seed_prefix(timeline, ticks)
    }
}

fn intervention(effective_tick: u64, intervention_id: [u8; 16]) -> InterventionV1 {
    InterventionV1 {
        intervention_id,
        target_schema_id: 7,
        target_entity_id: "body".to_owned(),
        target_field: "velocity".to_owned(),
        operation: InterventionOperationV1::AssignValue,
        value_digest: intervention_value_digest_of_bytes_v1(&VALUE),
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
        unknown_edge_policy: UnknownEdgePolicyV1::Reject,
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
        [0xd0 + seed; 32],
        DependencyClassV1::EndogenousRecomputed,
    )
}

fn nodes(plan: &CounterfactualPlanV1) -> TestResult<Vec<Node>> {
    let intervention_node = |position: usize| -> TestResult<Node> {
        let intervention = &plan.interventions[position];
        Ok(node(
            intervention.effective_tick,
            "intervention",
            intervention.digest()?,
            DependencyClassV1::InterventionAssigned,
        ))
    };
    Ok(vec![
        node(5, "env", [0x50; 32], DependencyClassV1::ExogenousFrozen),
        endogenous(9, "world", 1),
        node(10, "policy", [0x30; 32], DependencyClassV1::FixedPolicy),
        endogenous(10, "world", 2),
        intervention_node(0)?,
        endogenous(11, "world", 3),
        endogenous(12, "world", 4),
        intervention_node(1)?,
        endogenous(14, "agent", 5),
        node(15, "ui", [0xd7; 32], DependencyClassV1::PresentationOnly),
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

/// The `pos-time` graph validation and frontier derivation behind the port.
struct Source {
    nodes: Vec<Node>,
    edges: Vec<InputDependencyV1>,
}

impl Source {
    fn new(plan: &CounterfactualPlanV1) -> TestResult<Self> {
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
            .map(|&(consumer, source)| edge(&nodes[consumer], &nodes[source]))
            .collect();
        edges.sort_by_key(|edge| {
            (
                edge.consumer.tick,
                edge.consumer.scheduler_position,
                edge.consumer.owner_id.clone(),
                edge.consumer.output_ordinal,
                edge.source.artifact_digest,
            )
        });
        Ok(Self { nodes, edges })
    }

    fn graph_digest(&self, plan: &CounterfactualPlanV1) -> TestResult<[u8; 32]> {
        let graph =
            validate_dependency_graph_v1(plan, BOUNDS, self.nodes.clone(), self.edges.clone())?;
        Ok(dependency_graph_digest_v1(&graph))
    }
}

impl CounterfactualFrontierSourceV1 for Source {
    fn derive_frontier(
        &mut self,
        plan: &CounterfactualPlanV1,
        frontier_id: [u8; 16],
        provenance_digest: [u8; 32],
    ) -> Result<CounterfactualFrontierDerivationV1, AdmissionError> {
        let graph =
            validate_dependency_graph_v1(plan, BOUNDS, self.nodes.clone(), self.edges.clone())
                .or(Err(AdmissionError::DependencyGraphInvalid))?;
        let frontier =
            derive_recomputation_frontier_v1(plan, &graph, frontier_id, provenance_digest)
                .or(Err(AdmissionError::DependencyGraphInvalid))?;
        let provisional_outputs = graph
            .nodes()
            .iter()
            .filter(|node| node.origin == Origin::Provisional)
            .map(|node| CounterfactualProvisionalOutputV1 {
                node: node.node.clone(),
                class: node.class,
            })
            .collect();
        Ok(CounterfactualFrontierDerivationV1 {
            frontier,
            provisional_outputs,
        })
    }
}

/// Authorizes every Intervention.
struct Authority;

impl CounterfactualInterventionAuthorityV1 for Authority {
    fn decide(&self, _intervention: &InterventionV1) -> InterventionDecisionV1 {
        InterventionDecisionV1::Authorized
    }
}

/// How a [`Stager`] stages one Tick differently.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    Error,
    Empty,
    Reserved,
    Consent,
    /// One draft fewer than a batch holds: the checkpoint Event fills it.
    Wide,
    /// A full batch: the checkpoint Event no longer fits.
    Full,
    /// One Event of [`HEAVY_PAYLOAD`] bytes: the Tick fits one batch, but a
    /// recovery page with the Ticks after it exceeds [`PAGE_CAP`].
    Heavy,
    /// One Event whose type has exactly the largest accepted length.
    LongestType,
    /// One Event whose type is one byte longer than accepted.
    LongType,
}

/// The value port of a host that holds [`VALUE`].
struct FixtureValues;

impl CounterfactualInterventionValueReadPortV1 for FixtureValues {
    fn value_bytes(&self, _: &[u8; 32]) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(Some(VALUE.to_vec()))
    }
}

/// One delivered Intervention: its ID and its value bytes.
type Delivery = ([u8; 16], Vec<u8>);

/// What the stager saw: only its staged inputs.
#[derive(Debug, Eq, PartialEq)]
struct Seen {
    generation: ForkGenerationV1,
    tick: u64,
    interventions: Vec<[u8; 16]>,
    exogenous: Vec<FrozenArtifactDescriptorV1>,
    fixed_policy: Vec<FrozenArtifactDescriptorV1>,
}

/// Stages [`tick_drafts`], or stages one Tick with `fault`; [`run`] adds
/// each Tick's declaration through a [`DeclaringStager`].
#[derive(Default)]
struct Stager {
    fault: Option<(u64, Fault)>,
    seen: Vec<Seen>,
    observed: Observed,
    /// What each staged Tick delivered.
    delivered: Vec<Vec<Delivery>>,
}

/// The Intervention targets and Driver observations a test stager declares.
type Observed = (Vec<InterventionTargetV1>, Vec<DeclaredDriverObservationV1>);

impl Stager {
    const fn failing(tick: u64, fault: Fault) -> Self {
        Self {
            fault: Some((tick, fault)),
            seen: Vec::new(),
            observed: (Vec::new(), Vec::new()),
            delivered: Vec::new(),
        }
    }

    fn ticks(&self) -> Vec<u64> {
        self.seen.iter().map(|seen| seen.tick).collect()
    }

    /// Record the staged inputs and stage the Tick's drafts.
    fn stage_tick(
        &mut self,
        inputs: &CounterfactualTickInputsV1<'_>,
    ) -> Result<Vec<EventDraft>, CounterfactualTickFailureV1> {
        let tick = inputs.tick();
        let delivered = inputs
            .delivered_interventions()
            .iter()
            .map(|one| (one.intervention().intervention_id, one.value().to_vec()))
            .collect();
        self.delivered.push(delivered);
        self.seen.push(Seen {
            generation: inputs.generation(),
            tick,
            interventions: inputs
                .effective_interventions()
                .iter()
                .map(|intervention| intervention.intervention_id)
                .collect(),
            exogenous: inputs.exogenous_descriptors().to_vec(),
            fixed_policy: inputs.fixed_policy_descriptors().to_vec(),
        });
        let fault = self
            .fault
            .filter(|&(at, _)| at == tick)
            .map(|(_, fault)| fault);
        match fault {
            None => Ok(tick_drafts(tick)),
            Some(Fault::Error) => Err(CounterfactualTickFailureV1),
            Some(Fault::Empty) => Ok(Vec::new()),
            Some(Fault::Reserved) => Ok(vec![event_draft(
                COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1,
                vec![1],
            )]),
            Some(Fault::Consent) => Ok(vec![event_draft("consent.grant", vec![1])]),
            Some(Fault::Wide) => Ok(world_drafts(tick, MAX_PIPELINE_DRAFTS_PER_BATCH - 1)),
            Some(Fault::Full) => Ok(world_drafts(tick, MAX_PIPELINE_DRAFTS_PER_BATCH)),
            Some(Fault::Heavy) => Ok(vec![event_draft(WORLD_TYPE, vec![0x5a; HEAVY_PAYLOAD])]),
            Some(Fault::LongestType) => Ok(vec![event_draft(
                &"t".repeat(MAX_FORK_EVENT_TYPE_BYTES_V1),
                vec![1],
            )]),
            Some(Fault::LongType) => Ok(vec![event_draft(
                &"t".repeat(MAX_FORK_EVENT_TYPE_BYTES_V1 + 1),
                vec![1],
            )]),
        }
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

/// The record of one graph edge: its exact `IDP1` bytes bound to its
/// consumer and source.
fn edge_record(edge: &InputDependencyV1) -> TestResult<DependencyEdgeRecordV1> {
    Ok(DependencyEdgeRecordV1::try_from_canonical(
        edge.to_canonical_cbor()?,
        coordinate(&edge.consumer)?,
        Hash::from_bytes(edge.source.artifact_digest),
    )?)
}

/// A provisional node of `class` at `tick`, owned by `owner`, with `digest`
/// and no declared input.
fn node_at(
    tick: u64,
    owner: &str,
    digest: [u8; 32],
    class: RecordedDependencyClassV1,
) -> TestResult<DependencyNodeRecordV1> {
    let schema_id = if class.is_root() { 3 } else { 40 };
    Ok(DependencyNodeRecordV1::try_new(
        DependencyNodeCoordinateV1::try_new(
            tick,
            0,
            owner.to_owned(),
            0,
            schema_id,
            Hash::from_bytes(digest),
        )?,
        class,
        RecordedNodeOriginV1::Provisional,
        Vec::new(),
        Hash::from_bytes(NODE_PROVENANCE),
    )?)
}

/// A fresh `FixedPolicy` root at `tick`.
fn root_at(tick: u64) -> TestResult<DependencyNodeRecordV1> {
    node_at(
        tick,
        "policy",
        [0xa9; 32],
        RecordedDependencyClassV1::FixedPolicy,
    )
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
    for declaration in by_tick.values_mut() {
        sort_declaration(declaration);
    }
    Ok(by_tick)
}

/// Put `declaration` in canonical row order.
fn sort_declaration(declaration: &mut Declaration) {
    declaration.0.sort_by(|left, right| {
        left.coordinate()
            .position_key()
            .cmp(&right.coordinate().position_key())
    });
    declaration.1.sort_by(DependencyEdgeRecordV1::order_cmp);
}

/// The union of every declaration through `last`, in canonical order: what
/// a generation whose last committed Tick is `last` has recorded.
fn declared_through(declarations: &BTreeMap<u64, Declaration>, last: u64) -> Declaration {
    let mut union: Declaration = (Vec::new(), Vec::new());
    for (_, (nodes, edges)) in declarations.range(..=last) {
        union.0.extend_from_slice(nodes);
        union.1.extend_from_slice(edges);
    }
    sort_declaration(&mut union);
    union
}

/// Stages drafts like [`Stager`] and declares each Tick's dependencies from
/// [`declarations`]; `tamper` edits one Tick's declaration before staging.
struct DeclaringStager {
    inner: Stager,
    declarations: BTreeMap<u64, Declaration>,
    tamper: Option<(u64, DeclarationTamper)>,
}

impl DeclaringStager {
    fn new(source: &Source, inner: Stager) -> TestResult<Self> {
        Ok(Self {
            inner,
            declarations: declarations(source, FRONTIER_TICK)?,
            tamper: None,
        })
    }

    fn tampering(source: &Source, tick: u64, tamper: DeclarationTamper) -> TestResult<Self> {
        Ok(Self {
            tamper: Some((tick, tamper)),
            ..Self::new(source, Stager::default())?
        })
    }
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
            intervention_targets: self.inner.observed.0.clone(),
            driver_observations: self.inner.observed.1.clone(),
        }
    }
}

/// Every row of one kind of the admitted generation, page by page.
fn all_rows<T: DependencyPagedRowV1 + Clone>(
    scope: DependencyReadScopeV1,
    read: impl Fn(&DependencyPageRequestV1) -> Result<DependencyPageV1<T>, CounterfactualStoreErrorV1>,
) -> TestResult<Vec<T>> {
    let mut rows = Vec::new();
    let mut after = None;
    loop {
        let request = DependencyPageRequestV1::try_new(scope, after, MAX_DEPENDENCY_PAGE_ROWS_V1)?;
        let page = read(&request)?;
        rows.extend_from_slice(page.items());
        match page.next() {
            Some(cursor) => after = Some(cursor.clone()),
            None => return Ok(rows),
        }
    }
}

/// Every recorded node and edge of the admitted generation, in canonical
/// order.
fn recorded<B: RecordingBackend>(setup: &Setup<B>) -> TestResult<Declaration> {
    let scope = DependencyReadScopeV1::ForkGeneration(setup.fixture.receipt.generation());
    let store = &setup.store;
    let nodes = all_rows(scope, |request| store.read_dependency_nodes(request))?;
    let edges = all_rows(scope, |request| store.read_dependency_edges(request))?;
    Ok((nodes, edges))
}

/// The host reports every frozen artifact as available.
struct AllPresent;

impl CounterfactualFrozenArtifactsV1 for AllPresent {
    fn availability(&self, _: &FrozenArtifactDescriptorV1) -> FrozenArtifactAvailabilityV1 {
        FrozenArtifactAvailabilityV1::Present
    }
}

/// The host's evaluation of one retained `Exact` Export artifact.
fn exact_evaluation() -> TestResult<ReplayClaimEvaluationV1> {
    let claim = ErasureReplayClaimV1::Exact;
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
    plan: CounterfactualPlanV1,
    profile: ExecutionProfileV1,
    snapshot: TrustPolicySnapshotV1,
    claim: ReplayClaimEvaluationV1,
    facts: CounterfactualFactsV1,
    receipt: CounterfactualGenerationReceiptV1,
}

struct Setup<B> {
    store: B,
    source: Source,
    fixture: Fixture,
    /// The [`declarations`] of `source` from [`FRONTIER_TICK`].
    declared: BTreeMap<u64, Declaration>,
}

fn admission_request<'a>(
    plan: &'a CounterfactualPlanV1,
    profile: &'a ExecutionProfileV1,
    snapshot: &'a TrustPolicySnapshotV1,
    claim: &'a ReplayClaimEvaluationV1,
) -> CounterfactualAdmissionRequestV1<'a> {
    CounterfactualAdmissionRequestV1 {
        plan,
        fork: fork_id(),
        fork_append_authority: CounterfactualForkAppendAuthorityV1::Generic,
        execution_profile: profile,
        trust_policy: snapshot,
        preflight: CounterfactualHostPreflightV1 {
            room_id: ROOM_ID,
            room_digest: ROOM_DIGEST,
            plugin_composition_digest: COMPOSITION_DIGEST,
            frozen_artifacts: &AllPresent,
            replay_claim: claim,
        },
        revocation_epoch: REVOCATION_EPOCH,
        erasure_epoch: ERASURE_EPOCH,
        frontier_id: FRONTIER_ID,
        invalidation_id: INVALIDATION_ID,
        provenance_digest: PROVENANCE,
        invalid_checkpoint_digests: &[],
        invalid_projection_digests: &[],
    }
}

/// The plan, host records, graph, and published facts of one seeded store,
/// before its generation is admitted.
struct Seeded {
    plan: CounterfactualPlanV1,
    profile: ExecutionProfileV1,
    snapshot: TrustPolicySnapshotV1,
    claim: ReplayClaimEvaluationV1,
    facts: CounterfactualFactsV1,
    source: Source,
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

/// The recorded prefix of a root whose Tick `PARENT_CUT_TICK` ends at the cut.
fn boundary_prefix() -> TestResult<Vec<SeededFactualTickV1>> {
    Ok(vec![seeded_tick(PARENT_CUT_TICK, CUT_SEQ, CUT_SEQ)?])
}

/// Seed `store` with a factual root of `cut_seq` Events and the recorded
/// `prefix`, a Fork at `Seq` `cut_seq` with fixed IDs, and the published facts
/// of the plan.
fn seed<B: Backend>(
    store: &mut B,
    edit: fn(&mut CounterfactualPlanV1),
    prefix: &[SeededFactualTickV1],
    cut_seq: u64,
) -> TestResult<Seeded> {
    store.create_timeline_with_meta(TimelineMeta {
        id: root_id(),
        ..TimelineMeta::root("factual")
    })?;
    let drafts = (1..=cut_seq)
        .map(|value| Ok(event_draft("factual.tick", vec![u8::try_from(value)?])))
        .collect::<Result<Vec<_>, std::num::TryFromIntError>>()?;
    store.append(root_id(), &drafts)?;
    store.seed_prefix(root_id(), prefix)?;
    store.create_timeline_with_meta(TimelineMeta {
        id: fork_id(),
        ..TimelineMeta::forked_from(root_id(), Seq::from_u64(cut_seq), "counterfactual")
    })?;
    seed_fork(store, edit, root_id(), fork_id())
}

/// The plan of `fork`, cut from `root`, with its host records and graph, and
/// the published facts of the plan.
fn seed_fork<B: Backend>(
    store: &mut B,
    edit: fn(&mut CounterfactualPlanV1),
    root: TimelineId,
    fork: TimelineId,
) -> TestResult<Seeded> {
    let profile = ExecutionProfileV1::from_canonical_cbor(&draft_execution_profile_bytes_v1(
        "deterministic-local-v1",
    )?)?;
    let snapshot =
        TrustPolicySnapshotV1::from_canonical_cbor(&draft_trust_policy_snapshot_bytes_v1()?)?;
    let plan = plan(root, &profile, &snapshot, edit)?;
    let claim = exact_evaluation()?;
    let source = Source::new(&plan)?;
    let facts = CounterfactualFactsV1 {
        plan_digest: Hash::from_bytes(plan.plan_digest),
        dependency_graph_digest: Hash::from_bytes(source.graph_digest(&plan)?),
        trust_epoch: snapshot.epoch,
        revocation_epoch: REVOCATION_EPOCH,
        erasure_epoch: ERASURE_EPOCH,
    };
    store.publish_counterfactual_facts(fork, facts)?;
    Ok(Seeded {
        plan,
        profile,
        snapshot,
        claim,
        facts,
        source,
    })
}

/// A seeded store with an admitted generation 1 whose first Tick is 11 and
/// whose first Tick's dependency record started the generation's set.
fn setup_in<B: RecordingBackend>(
    store: B,
    edit: fn(&mut CounterfactualPlanV1),
) -> TestResult<Setup<B>> {
    setup_prefixed_in(store, edit, &boundary_prefix()?)
}

/// [`setup_in`] over a root whose recorded prefix is `prefix`.
fn setup_prefixed_in<B: RecordingBackend>(
    store: B,
    edit: fn(&mut CounterfactualPlanV1),
    prefix: &[SeededFactualTickV1],
) -> TestResult<Setup<B>> {
    setup_cut_in(store, edit, prefix, CUT_SEQ)
}

/// [`setup_prefixed_in`] over a root of `cut_seq` Events cut at the last
/// one; `edit` must make the plan's parent cut `Seq` the same.
fn setup_cut_in<B: RecordingBackend>(
    store: B,
    edit: fn(&mut CounterfactualPlanV1),
    prefix: &[SeededFactualTickV1],
    cut_seq: u64,
) -> TestResult<Setup<B>> {
    setup_admitting(store, edit, prefix, cut_seq, Stager::default())
}

/// [`prepare`], admitting with a stager that declares `observed`.
fn setup_observing<B: RecordingBackend>(observed: &Observed) -> TestResult<Setup<B>> {
    let prefix = boundary_prefix()?;
    setup_admitting(B::open()?, |_| {}, &prefix, CUT_SEQ, observing(observed))
}

/// [`setup_cut_in`], admitting the first Tick with `inner`.
fn setup_admitting<B: RecordingBackend>(
    mut store: B,
    edit: fn(&mut CounterfactualPlanV1),
    prefix: &[SeededFactualTickV1],
    cut_seq: u64,
    inner: Stager,
) -> TestResult<Setup<B>> {
    let Seeded {
        plan,
        profile,
        snapshot,
        claim,
        facts,
        mut source,
    } = seed(&mut store, edit, prefix, cut_seq)?;
    let mut stager = DeclaringStager::new(&source, inner)?;
    let receipt = CounterfactualCoordinatorV1::new(&mut store).admit(
        &admission_request(&plan, &profile, &snapshot, &claim),
        &Authority,
        &mut source,
        &mut stager,
        &FixtureValues,
        &mut GenericForksOnlyV1,
    )?;
    Ok(Setup {
        store,
        source,
        fixture: Fixture {
            plan,
            profile,
            snapshot,
            claim,
            facts,
            receipt,
        },
        declared: stager.declarations,
    })
}

fn prepare<B: RecordingBackend>() -> TestResult<Setup<B>> {
    setup_in(B::open()?, |_| {})
}

/// Change the store and hand the setup back.
fn reopen<B: Backend>(
    mut setup: Setup<B>,
    change: impl FnOnce(&mut B) -> TestResult,
) -> TestResult<Setup<B>> {
    change(&mut setup.store)?;
    Ok(setup)
}

/// Republish the admitted facts with `change` applied.
fn republish<B: Backend>(setup: Setup<B>, change: FactsChange) -> TestResult<Setup<B>> {
    let mut facts = setup.fixture.facts;
    change(&mut facts);
    reopen(setup, |store| {
        store.publish_counterfactual_facts(fork_id(), facts)?;
        Ok(())
    })
}

/// Configure a [`Faulty`] store from now on.
fn configure<B: Backend>(
    setup: Setup<Faulty<B>>,
    fault: StoreFault,
    interference: Interference,
) -> TestResult<Setup<Faulty<B>>> {
    reopen(setup, |store| {
        store.fault = fault;
        store.interference = interference;
        store.appends = 0;
        store.in_doubt = false;
        Ok(())
    })
}

const fn suffix_request(fixture: &Fixture) -> CounterfactualSuffixRequestV1<'_> {
    CounterfactualSuffixRequestV1 {
        plan: &fixture.plan,
        receipt: fixture.receipt,
        fork_append_authority: CounterfactualForkAppendAuthorityV1::Generic,
        result_id: RESULT_ID,
        evaluator_identity_digest: EVALUATOR,
    }
}

/// Run with `stager`, declaring each Tick's base record.
fn run<B: RecordingBackend>(setup: &mut Setup<B>, stager: &mut Stager) -> Suffix {
    let mut declaring = DeclaringStager {
        inner: std::mem::take(stager),
        declarations: setup.declared.clone(),
        tamper: None,
    };
    let result = run_recording(setup, &mut declaring);
    *stager = declaring.inner;
    result
}

fn run_recording<B: RecordingBackend>(
    setup: &mut Setup<B>,
    stager: &mut DeclaringStager,
) -> Suffix {
    CounterfactualCoordinatorV1::new(&mut setup.store).recompute_suffix(
        &suffix_request(&setup.fixture),
        stager,
        &FixtureValues,
        &mut GenericForksOnlyV1,
    )
}

/// A step budget of `ticks_beyond_one + 1` Ticks.
const fn budget_of(ticks_beyond_one: u64) -> NonZeroU64 {
    NonZeroU64::MIN.saturating_add(ticks_beyond_one)
}

/// The Ticks between the frontier and the horizon.
const REMAINING_TICKS: u64 = HORIZON_TICK - FRONTIER_TICK;

/// Run one bounded step of `budget` Ticks with `stager`, from the store.
fn step<B: RecordingBackend>(
    setup: &mut Setup<B>,
    stager: &mut Stager,
    budget: NonZeroU64,
) -> Result<CounterfactualSuffixStepV1, SuffixError> {
    step_keeping(
        setup,
        stager,
        budget,
        &mut CounterfactualSuffixKeptV1::default(),
    )
}

/// [`step`] that goes on from what `kept` holds.
fn step_keeping<B: RecordingBackend>(
    setup: &mut Setup<B>,
    stager: &mut Stager,
    budget: NonZeroU64,
    kept: &mut CounterfactualSuffixKeptV1,
) -> Result<CounterfactualSuffixStepV1, SuffixError> {
    let mut declaring = DeclaringStager {
        inner: std::mem::take(stager),
        declarations: setup.declared.clone(),
        tamper: None,
    };
    let result = CounterfactualCoordinatorV1::new(&mut setup.store).recompute_suffix_step(
        &suffix_request(&setup.fixture),
        budget,
        &mut declaring,
        &FixtureValues,
        &mut GenericForksOnlyV1,
        kept,
    );
    *stager = declaring.inner;
    result
}

/// Run with a stager that must not be called and expect `error`.
fn assert_rejected<B: RecordingBackend>(setup: &mut Setup<B>, error: SuffixError) {
    let mut stager = Stager::default();
    assert_eq!(run(setup, &mut stager), Err(error));
    assert!(stager.seen.is_empty());
}

fn head<B: Backend>(setup: &Setup<B>) -> TestResult<u64> {
    let fork = setup.fixture.receipt.generation().fork;
    Ok(setup.store.logical_head(fork)?.as_u64())
}

/// The uninterrupted run every retry and recovery must reproduce.
fn reference() -> TestResult<CounterfactualSuffixRunV1> {
    let mut setup = prepare::<MemoryStore>()?;
    Ok(run(&mut setup, &mut Stager::default())?)
}

fn chain(previous: &[u8; 32], trust: u64, tick: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(STATE_DOMAIN);
    hasher.update(previous);
    for epoch in [trust, REVOCATION_EPOCH, ERASURE_EPOCH] {
        hasher.update(&epoch.to_be_bytes());
    }
    hasher.update(&tick.to_be_bytes());
    hasher.update(pipeline_draft_vector_digest_v1(&tick_drafts(tick)).as_bytes());
    *hasher.finalize().as_bytes()
}

/// The sealed `RCP1` of `tick` with chained `state`, whose last recomputed
/// Event is `seq`.
fn checkpoint_at(
    fixture: &Fixture,
    tick: u64,
    seq: u64,
    state: [u8; 32],
) -> TestResult<RecomputeCheckpointV1> {
    let mut checkpoint = RecomputeCheckpointV1 {
        plan_digest: fixture.plan.plan_digest,
        tick,
        seq,
        scheduler_position: 0,
        plugin_state_digests: Vec::new(),
        projection_digests: Vec::new(),
        state_digests: vec![CheckpointDigestEntryV1 {
            owner_id: SUFFIX_STATE_OWNER_V1.to_owned(),
            digest: state,
        }],
        exogenous_cursor: ExogenousCursorV1 {
            consumed_descriptors: 1,
            last_descriptor_digest: Some([0x50; 32]),
        },
        provenance_root: PROVENANCE,
        checkpoint_digest: [0; 32],
    };
    checkpoint.checkpoint_digest = checkpoint.digest()?;
    Ok(checkpoint)
}

/// The coordinator-owned checkpoint Event carrying `checkpoint`.
fn checkpoint_event(checkpoint: &RecomputeCheckpointV1) -> TestResult<EventDraft> {
    Ok(EventDraft::new(
        EntityId::from_ulid(fork_id().inner()),
        Kind::new(COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1),
        CanonicalBytes::from_vec(checkpoint.to_canonical_cbor()?),
    ))
}

/// The `RCP1` of every Tick from the frontier through `last`.
fn expected_checkpoints(fixture: &Fixture, last: u64) -> TestResult<Vec<RecomputeCheckpointV1>> {
    let mut state = *fixture.receipt.invalidation_digest().as_bytes();
    let mut checkpoints = Vec::new();
    for tick in FRONTIER_TICK..=last {
        state = chain(&state, fixture.plan.trust_policy.epoch, tick);
        checkpoints.push(checkpoint_at(fixture, tick, tick_seq(tick), state)?);
    }
    Ok(checkpoints)
}

/// The `CFR1` over `checkpoints`, failed with `terminal` when present.
fn expected_result(
    fixture: &Fixture,
    checkpoints: &[RecomputeCheckpointV1],
    terminal: Option<CounterfactualTerminalErrorV1>,
) -> TestResult<CounterfactualResultV1> {
    let last = checkpoints.last().ok_or("no checkpoint")?;
    let (terminal_state, replay_claim) = if terminal.is_some() {
        (
            CounterfactualTerminalStateV1::Failed,
            ReplayClaimV1::StructuralOnly,
        )
    } else {
        (
            CounterfactualTerminalStateV1::Completed,
            ReplayClaimV1::Exact,
        )
    };
    let mut result = CounterfactualResultV1 {
        result_id: RESULT_ID,
        plan_digest: fixture.plan.plan_digest,
        fork_id: fixture.receipt.generation().fork.inner().to_bytes(),
        fork_generation: 1,
        first_tick: FRONTIER_TICK,
        horizon_tick: HORIZON_TICK,
        committed_through_tick: Some(last.tick),
        checkpoints: checkpoints
            .iter()
            .map(|checkpoint| CounterfactualCheckpointRefV1 {
                tick: checkpoint.tick,
                fork_generation: 1,
                checkpoint_digest: checkpoint.checkpoint_digest,
            })
            .collect(),
        terminal_state,
        terminal_error: terminal,
        suffix_digest: last.state_digests[0].digest,
        dependency_root: *fixture.receipt.frontier_digest().as_bytes(),
        provenance_root: PROVENANCE,
        replay_claim,
        execution_profile_digest: fixture.plan.execution_profile.profile_digest,
        trust_policy_snapshot_digest: fixture.plan.trust_policy.snapshot_digest,
        evaluator_identity_digest: EVALUATOR,
        result_digest: [0; 32],
    };
    result.result_digest = result.digest()?;
    Ok(result)
}

fn decoded_checkpoints(run: &CounterfactualSuffixRunV1) -> TestResult<Vec<RecomputeCheckpointV1>> {
    run.checkpoints
        .iter()
        .map(|bytes| Ok(RecomputeCheckpointV1::from_canonical_cbor(bytes)?))
        .collect()
}

/// The node a failure names in the terminal error: the input-free step of an
/// incomplete graph, otherwise none.
const fn terminal_node(failure: &Failure) -> (u32, Option<[u8; 32]>) {
    match failure {
        Failure::DependencyGraphIncomplete(edge) => (
            edge.consumer.scheduler_position,
            Some(edge.consumer.artifact_digest),
        ),
        _ => (0, None),
    }
}

/// Assert `run` failed with `failure` at `tick` after the Ticks before it.
fn assert_run_failed_at<B: Backend>(
    setup: &Setup<B>,
    run: &CounterfactualSuffixRunV1,
    failure: Failure,
    tick: u64,
) -> TestResult {
    let checkpoints = expected_checkpoints(&setup.fixture, tick - 1)?;
    let code = failure.code();
    let (scheduler_position, safe_digest) = terminal_node(&failure);
    assert_eq!(run.failure, Some(failure));
    assert_eq!(decoded_checkpoints(run)?, checkpoints);
    let terminal = CounterfactualTerminalErrorV1 {
        code,
        tick,
        scheduler_position,
        safe_digest,
    };
    assert_eq!(
        CounterfactualResultV1::from_canonical_cbor(&run.result)?,
        expected_result(&setup.fixture, &checkpoints, Some(terminal))?
    );
    Ok(())
}

/// Assert `run` failed with `failure` and `code` at `tick` and committed
/// nothing of it.
fn assert_failed_at<B: Backend>(
    setup: &Setup<B>,
    run: &CounterfactualSuffixRunV1,
    failure: Failure,
    code: CounterfactualTerminalErrorCodeV1,
    tick: u64,
) -> TestResult {
    assert_eq!(failure.code(), code);
    assert_run_failed_at(setup, run, failure, tick)?;
    assert_eq!(head(setup)?, committed_head(tick - 1));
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

/// The committed `(entity, type, payload)` of every Event after the cut.
fn committed_events<B: Backend>(setup: &Setup<B>) -> TestResult<Vec<CommittedEvent>> {
    Ok(setup
        .store
        .read(fork_id(), SeqRange::from_seq(Seq::from_u64(CUT_SEQ + 1)))?
        .into_iter()
        .map(|event| {
            (
                event.entity,
                event.event_type,
                event.payload.as_slice().to_vec(),
            )
        })
        .collect())
}

fn recomputes_every_tick_through_the_horizon<B: RecordingBackend>() -> TestResult {
    let mut setup = prepare::<B>()?;
    let mut stager = Stager::default();
    let run = run(&mut setup, &mut stager)?;
    assert_eq!(run.failure, None);
    let generation = setup.fixture.receipt.generation();
    // Canonical Tick order under the one admitted generation, with the exact
    // frozen descriptors and every Intervention effective at or before each Tick.
    let expected_seen: Vec<Seen> = (FRONTIER_TICK + 1..=HORIZON_TICK)
        .map(|tick| Seen {
            generation,
            tick,
            interventions: if tick >= 13 {
                vec![INTERVENTION_A_ID, INTERVENTION_B_ID]
            } else {
                vec![INTERVENTION_A_ID]
            },
            exogenous: setup.fixture.plan.exogenous_descriptors.clone(),
            fixed_policy: setup.fixture.plan.fixed_policy_descriptors.clone(),
        })
        .collect();
    assert_eq!(stager.seen, expected_seen);
    let store = &setup.store;
    assert_eq!(store.current_fork_generation(fork_id())?, generation);
    assert_eq!(head(&setup)?, committed_head(HORIZON_TICK));

    let checkpoints = expected_checkpoints(&setup.fixture, HORIZON_TICK)?;
    assert_eq!(decoded_checkpoints(&run)?, checkpoints);
    let result = CounterfactualResultV1::from_canonical_cbor(&run.result)?;
    assert_eq!(result, expected_result(&setup.fixture, &checkpoints, None)?);
    assert!(result.is_complete());

    // Each later Tick committed its Events and then its exact RCP1 bytes.
    let mut expected_events = tick_drafts(FRONTIER_TICK);
    for (tick, bytes) in (FRONTIER_TICK + 1..).zip(&run.checkpoints[1..]) {
        expected_events.extend(tick_drafts(tick));
        expected_events.push(EventDraft::new(
            EntityId::from_ulid(fork_id().inner()),
            Kind::new(COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1),
            CanonicalBytes::from_vec(bytes.clone()),
        ));
    }
    let committed_drafts: Vec<_> = expected_events
        .into_iter()
        .map(|draft| {
            (
                draft.entity,
                draft.event_type,
                draft.payload.as_slice().to_vec(),
            )
        })
        .collect();
    assert_eq!(committed_events(&setup)?, committed_drafts);
    Ok(())
}
both_backends!(recomputes_every_tick_through_the_horizon);

/// The resume point after `tick` committed.
const fn resume_after(tick: u64) -> CounterfactualSuffixStepV1 {
    CounterfactualSuffixStepV1::Paused(CounterfactualSuffixResumeV1 {
        committed_through_tick: tick,
        committed_head: committed_head(tick),
    })
}

fn bounded_steps_resume_to_the_unbounded_result<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    let mut setup = prepare::<B>()?;
    let mut stager = Stager::default();
    let step_budget = budget_of(3);
    let budget = step_budget.get();
    assert_eq!(
        step(&mut setup, &mut stager, step_budget)?,
        resume_after(FRONTIER_TICK + budget)
    );
    assert_eq!(
        stager.ticks(),
        (FRONTIER_TICK + 1..=FRONTIER_TICK + budget).collect::<Vec<_>>()
    );
    assert_eq!(head(&setup)?, committed_head(FRONTIER_TICK + budget));

    let mut second = Stager::default();
    assert_eq!(
        step(&mut setup, &mut second, step_budget)?,
        resume_after(FRONTIER_TICK + 2 * budget)
    );
    assert_eq!(
        second.ticks(),
        (FRONTIER_TICK + budget + 1..=FRONTIER_TICK + 2 * budget).collect::<Vec<_>>()
    );

    let mut last = Stager::default();
    assert_eq!(
        step(&mut setup, &mut last, step_budget)?,
        CounterfactualSuffixStepV1::Sealed(reference.clone())
    );
    assert_eq!(
        last.ticks(),
        (FRONTIER_TICK + 2 * budget + 1..=HORIZON_TICK).collect::<Vec<_>>()
    );
    assert_eq!(head(&setup)?, committed_head(HORIZON_TICK));

    let mut complete = Stager::default();
    assert_eq!(
        step(&mut setup, &mut complete, budget_of(0))?,
        CounterfactualSuffixStepV1::Sealed(reference)
    );
    assert!(complete.seen.is_empty());
    Ok(())
}
both_backends!(bounded_steps_resume_to_the_unbounded_result);

/// Steps that keep their rebuilt state end as one unbounded call does. None
/// after the first reads the dependency nodes, which a rebuild does.
fn kept_steps_resume_without_rebuilding<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    let mut setup = prepare::<Faulty<B>>()?;
    let mut stager = Stager::default();
    let mut kept = CounterfactualSuffixKeptV1::default();
    let budget = budget_of(3);
    let ticks = budget.get();
    assert_eq!(
        step_keeping(&mut setup, &mut stager, budget, &mut kept)?,
        resume_after(FRONTIER_TICK + ticks)
    );
    setup.store.fault = StoreFault::DependencyNodesRead;
    assert_eq!(
        step_keeping(&mut setup, &mut stager, budget, &mut kept)?,
        resume_after(FRONTIER_TICK + 2 * ticks)
    );
    assert_eq!(
        step_keeping(&mut setup, &mut stager, budget, &mut kept)?,
        CounterfactualSuffixStepV1::Sealed(reference)
    );
    assert_eq!(head(&setup)?, committed_head(HORIZON_TICK));
    Ok(())
}
both_backends!(kept_steps_resume_without_rebuilding);

/// A state kept for an earlier Fork head isn't used: another step committed
/// Ticks in between.
fn a_kept_state_of_an_earlier_head_is_rebuilt<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    let mut setup = prepare::<Faulty<B>>()?;
    let mut stager = Stager::default();
    let mut kept = CounterfactualSuffixKeptV1::default();
    let budget = budget_of(3);
    step_keeping(&mut setup, &mut stager, budget, &mut kept)?;
    step(&mut setup, &mut stager, budget)?;
    setup.store.fault = StoreFault::DependencyNodesRead;
    assert_eq!(
        step_keeping(&mut setup, &mut stager, budget, &mut kept),
        Err(STORAGE)
    );
    setup.store.fault = StoreFault::None;
    assert_eq!(
        step_keeping(&mut setup, &mut stager, budget, &mut kept)?,
        CounterfactualSuffixStepV1::Sealed(reference)
    );
    Ok(())
}
both_backends!(a_kept_state_of_an_earlier_head_is_rebuilt);

/// A state kept under other epochs isn't used, and the step answers as one
/// that kept nothing.
fn a_kept_state_of_an_earlier_epoch_is_rebuilt<B: RecordingBackend>() -> TestResult {
    let answered = |keeping: bool, fault: StoreFault| -> TestResult<_> {
        let mut setup = prepare::<Faulty<B>>()?;
        let mut stager = Stager::default();
        let mut kept = CounterfactualSuffixKeptV1::default();
        step_keeping(&mut setup, &mut stager, budget_of(3), &mut kept)?;
        setup
            .store
            .republish(fork_id(), |facts| facts.revocation_epoch += 1)?;
        if !keeping {
            kept = CounterfactualSuffixKeptV1::default();
        }
        setup.store.fault = fault;
        let answer = step_keeping(&mut setup, &mut stager, budget_of(3), &mut kept);
        Ok((answer, head(&setup)?))
    };
    let (rebuilt, _) = answered(true, StoreFault::DependencyNodesRead)?;
    assert_eq!(rebuilt, Err(STORAGE));
    assert_eq!(
        answered(true, StoreFault::None)?,
        answered(false, StoreFault::None)?
    );
    Ok(())
}
both_backends!(a_kept_state_of_an_earlier_epoch_is_rebuilt);

fn a_budget_reaching_the_horizon_seals_in_one_step<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    for budget in [budget_of(REMAINING_TICKS - 1), budget_of(REMAINING_TICKS)] {
        let mut setup = prepare::<B>()?;
        assert_eq!(
            step(&mut setup, &mut Stager::default(), budget)?,
            CounterfactualSuffixStepV1::Sealed(reference.clone())
        );
    }
    let mut setup = prepare::<B>()?;
    assert_eq!(
        step(
            &mut setup,
            &mut Stager::default(),
            budget_of(REMAINING_TICKS - 2)
        )?,
        resume_after(HORIZON_TICK - 1)
    );
    Ok(())
}
both_backends!(a_budget_reaching_the_horizon_seals_in_one_step);

fn a_failed_tick_seals_a_bounded_step_and_resumes_after_the_retry<B: RecordingBackend>(
) -> TestResult {
    let reference = reference()?;
    let fault_tick = FRONTIER_TICK + 3;
    let mut setup = prepare::<B>()?;
    let mut attempt = Stager::failing(fault_tick, Fault::Error);
    let sealed = match step(&mut setup, &mut attempt, budget_of(4))? {
        CounterfactualSuffixStepV1::Sealed(run) => run,
        paused @ CounterfactualSuffixStepV1::Paused(_) => {
            return Err(format!("expected a sealed failure, got {paused:?}").into())
        }
    };
    assert_run_failed_at(&setup, &sealed, Failure::PluginFailure, fault_tick)?;
    assert_eq!(
        CounterfactualResultV1::from_canonical_cbor(&sealed.result)?.committed_through_tick,
        Some(fault_tick - 1)
    );
    assert_eq!(head(&setup)?, committed_head(fault_tick - 1));

    let mut retry = Stager::default();
    assert_eq!(
        step(&mut setup, &mut retry, budget_of(1))?,
        resume_after(fault_tick + 1)
    );
    assert_eq!(retry.ticks(), vec![fault_tick, fault_tick + 1]);
    assert_eq!(
        step(&mut setup, &mut Stager::default(), budget_of(99))?,
        CounterfactualSuffixStepV1::Sealed(reference)
    );
    Ok(())
}
both_backends!(a_failed_tick_seals_a_bounded_step_and_resumes_after_the_retry);

#[test]
fn runs_are_repeatable_across_calls_and_backends() -> TestResult {
    let reference = reference()?;
    let mut sqlite = prepare::<SqliteStore>()?;
    assert_eq!(run(&mut sqlite, &mut Stager::default())?, reference);

    // A completed generation recovers to the same artifacts and stages nothing.
    let head_before = head(&sqlite)?;
    let mut stager = Stager::default();
    assert_eq!(run(&mut sqlite, &mut stager)?, reference);
    assert!(stager.seen.is_empty());
    assert_eq!(head(&sqlite)?, head_before);
    Ok(())
}

/// One stager fault with the Tick failure and `CFR1` code it causes.
type TickFault = (Fault, Failure, CounterfactualTerminalErrorCodeV1);

const TICK_FAULTS: [TickFault; 6] = [
    (
        Fault::Error,
        Failure::PluginFailure,
        CounterfactualTerminalErrorCodeV1::PluginFailure,
    ),
    (
        Fault::Empty,
        Failure::StagedTickRejected(PipelineContractErrorV1::EmptyBatch),
        CounterfactualTerminalErrorCodeV1::PluginFailure,
    ),
    (
        Fault::Reserved,
        Failure::ReservedEventType,
        CounterfactualTerminalErrorCodeV1::PluginFailure,
    ),
    (
        Fault::Full,
        Failure::StagedTickRejected(PipelineContractErrorV1::BatchCountExceeded),
        CounterfactualTerminalErrorCodeV1::PluginFailure,
    ),
    // An Event type recovery could not read back is rejected while staging.
    (
        Fault::LongType,
        Failure::StagedTickRejected(PipelineContractErrorV1::FieldOutOfBounds),
        CounterfactualTerminalErrorCodeV1::PluginFailure,
    ),
    (
        Fault::Consent,
        Failure::AtomicCommitFailed,
        CounterfactualTerminalErrorCodeV1::AtomicCommitFailed,
    ),
];

/// The first suffix Tick, an intermediate Tick and the final horizon Tick.
const FAULT_TICKS: [u64; 3] = [FRONTIER_TICK + 1, FRONTIER_TICK + 2, HORIZON_TICK];

fn failed_tick_commits_nothing_and_retries_deterministically<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    for fault_tick in FAULT_TICKS {
        for (fault, failure, code) in TICK_FAULTS {
            let mut setup = prepare::<B>()?;
            let mut attempt = Stager::failing(fault_tick, fault);
            let failed = run(&mut setup, &mut attempt)?;
            assert_eq!(
                attempt.ticks(),
                (FRONTIER_TICK + 1..=fault_tick).collect::<Vec<_>>()
            );
            assert_failed_at(&setup, &failed, failure, code, fault_tick)?;

            // The failure is explicit and repeatable until the Tick succeeds,
            // and every retry stages the Tick from the same inputs.
            let mut retry = Stager::failing(fault_tick, fault);
            assert_eq!(run(&mut setup, &mut retry)?, failed);
            assert_eq!(retry.ticks(), vec![fault_tick]);
            assert_eq!(retry.seen.last(), attempt.seen.last());

            let mut finish = Stager::default();
            assert_eq!(run(&mut setup, &mut finish)?, reference);
            assert_eq!(
                finish.ticks(),
                (fault_tick..=HORIZON_TICK).collect::<Vec<_>>()
            );
            assert_eq!(finish.seen.first(), attempt.seen.last());
        }
    }
    Ok(())
}
both_backends!(failed_tick_commits_nothing_and_retries_deterministically);

/// Every published fact the Tick basis binds, with the conflict it reports.
fn fact_changes() -> [FactCase; 5] {
    [
        (
            |facts| facts.plan_digest = Hash::from_bytes([0xe1; 32]),
            InvalidationConflictV1::PlanDigest,
        ),
        (
            |facts| facts.dependency_graph_digest = Hash::from_bytes([0xe2; 32]),
            InvalidationConflictV1::DependencyGraphDigest,
        ),
        (
            |facts| facts.trust_epoch += 1,
            InvalidationConflictV1::TrustEpoch,
        ),
        (
            |facts| facts.revocation_epoch += 1,
            InvalidationConflictV1::RevocationEpoch,
        ),
        (ERASURE_CHANGE, InvalidationConflictV1::ErasureEpoch),
    ]
}

fn changed_facts_make_the_next_tick_stale<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    for (change, conflict) in fact_changes() {
        let setup = prepare::<Faulty<B>>()?;
        // The facts change right before Tick 14's append, after staging it.
        let mut setup = configure(setup, StoreFault::None, Interference::Republish(3, change))?;
        let mut stager = Stager::default();
        let failed = run(&mut setup, &mut stager)?;
        assert_eq!(stager.ticks(), vec![12, 13, 14]);
        assert_failed_at(
            &setup,
            &failed,
            Failure::InvalidationConflict(conflict),
            CounterfactualTerminalErrorCodeV1::InvalidationConflict,
            14,
        )?;
        // While the facts stay changed, every retry is stale too, and is
        // refused before the Tick is staged.
        let mut stager = Stager::default();
        assert_eq!(run(&mut setup, &mut stager)?, failed);
        assert!(stager.seen.is_empty());

        let mut setup = republish(setup, |_| {})?;
        assert_eq!(run(&mut setup, &mut Stager::default())?, reference);
    }
    Ok(())
}
both_backends!(changed_facts_make_the_next_tick_stale);

fn another_writer_is_fenced_out<B: RecordingBackend>() -> TestResult {
    let setup = prepare::<Faulty<B>>()?;
    let mut setup = configure(setup, StoreFault::None, Interference::ForeignAppend(2))?;
    let failed = run(&mut setup, &mut Stager::default())?;
    // The foreign Event moved the Fork head, so Tick 13 committed nothing.
    assert_run_failed_at(
        &setup,
        &failed,
        Failure::InvalidationConflict(InvalidationConflictV1::LogicalHead),
        13,
    )?;
    assert_eq!(head(&setup)?, committed_head(12) + 1);
    // The foreign Event closes no Tick, so the suffix no longer recovers.
    assert_rejected(&mut setup, SuffixError::RecoveryMismatch);
    Ok(())
}
both_backends!(another_writer_is_fenced_out);

fn completed_generation_rechecks_the_persisted_basis<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    for (change, conflict) in fact_changes() {
        let mut setup = prepare::<B>()?;
        assert_eq!(run(&mut setup, &mut Stager::default())?, reference);
        let mut setup = republish(setup, change)?;
        assert_rejected(&mut setup, SuffixError::InvalidationConflict(conflict));
        assert_eq!(head(&setup)?, committed_head(HORIZON_TICK));
        let mut setup = republish(setup, |_| {})?;
        assert_eq!(run(&mut setup, &mut Stager::default())?, reference);
    }
    Ok(())
}
both_backends!(completed_generation_rechecks_the_persisted_basis);

fn step_returns_the_dispatch_error<B: RecordingBackend>() -> TestResult {
    let mut setup = prepare::<B>()?;
    assert_eq!(run(&mut setup, &mut Stager::default())?, reference()?);
    let (change, conflict) = fact_changes().into_iter().next().ok_or("no fact change")?;
    let mut setup = republish(setup, change)?;
    let mut stager = Stager::default();
    assert_eq!(
        step(&mut setup, &mut stager, budget_of(0)),
        Err(SuffixError::InvalidationConflict(conflict))
    );
    assert!(stager.seen.is_empty());
    Ok(())
}
both_backends!(step_returns_the_dispatch_error);

/// A plan edit with the declared and the incomplete replay claim.
type ClaimCase = (fn(&mut CounterfactualPlanV1), ReplayClaimV1, ReplayClaimV1);

#[test]
fn incomplete_results_weaken_only_exact_claims() -> TestResult {
    let cases: [ClaimCase; 5] = [
        (|_| {}, ReplayClaimV1::Exact, ReplayClaimV1::StructuralOnly),
        (
            |plan| plan.replay_claim = ReplayClaimV1::ExactAuthoritativeWithRedactedViews,
            ReplayClaimV1::ExactAuthoritativeWithRedactedViews,
            ReplayClaimV1::StructuralOnly,
        ),
        (
            |plan| plan.replay_claim = ReplayClaimV1::StructuralOnly,
            ReplayClaimV1::StructuralOnly,
            ReplayClaimV1::StructuralOnly,
        ),
        (
            |plan| plan.replay_claim = ReplayClaimV1::UnverifiableArtifactsMissing,
            ReplayClaimV1::UnverifiableArtifactsMissing,
            ReplayClaimV1::UnverifiableArtifactsMissing,
        ),
        (
            |plan| plan.replay_claim = ReplayClaimV1::IncompatibleProfile,
            ReplayClaimV1::IncompatibleProfile,
            ReplayClaimV1::IncompatibleProfile,
        ),
    ];
    for (edit, declared, incomplete) in cases {
        let mut setup = setup_in(<MemoryStore as Backend>::open()?, edit)?;
        let failed = run(&mut setup, &mut Stager::failing(13, Fault::Error))?;
        let failed = CounterfactualResultV1::from_canonical_cbor(&failed.result)?;
        assert_eq!(failed.replay_claim, incomplete);
        let completed = run(&mut setup, &mut Stager::default())?;
        let completed = CounterfactualResultV1::from_canonical_cbor(&completed.result)?;
        assert_eq!(completed.replay_claim, declared);
    }
    Ok(())
}

#[test]
fn memory_coordinator_recovers_after_a_restart() -> TestResult {
    let reference = reference()?;
    let mut setup = prepare::<MemoryStore>()?;
    run(&mut setup, &mut Stager::failing(15, Fault::Error))?;
    let mut restarted = reopen(setup, |_| Ok(()))?;
    let mut stager = Stager::default();
    assert_eq!(run(&mut restarted, &mut stager)?, reference);
    assert_eq!(stager.ticks(), (15..=HORIZON_TICK).collect::<Vec<_>>());
    Ok(())
}

#[test]
fn sqlite_coordinator_recovers_after_reopening_the_database() -> TestResult {
    let reference = reference()?;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("suffix.db");
    let path = path.to_str().ok_or("non UTF-8 path")?;
    let mut setup = setup_in(open_sqlite(path)?, |_| {})?;
    run(&mut setup, &mut Stager::failing(15, Fault::Consent))?;
    let Setup {
        store,
        source,
        fixture,
        declared,
    } = setup;
    drop(store);
    let mut reopened = Setup {
        store: open_sqlite(path)?,
        source,
        fixture,
        declared,
    };
    let mut stager = Stager::default();
    assert_eq!(run(&mut reopened, &mut stager)?, reference);
    assert_eq!(stager.ticks(), (15..=HORIZON_TICK).collect::<Vec<_>>());
    Ok(())
}

/// Every widest honest Tick, as the first later or the last Tick.
const WIDEST_TICKS: [(Fault, u64); 4] = [
    // A widest Tick fills one batch with its checkpoint Event and pushes the
    // suffix past one recovery page.
    (Fault::Wide, FRONTIER_TICK + 1),
    (Fault::Wide, HORIZON_TICK),
    // A heaviest Tick pushes the first recovery page past its byte cap, so
    // the page is halved until it fits.
    (Fault::Heavy, FRONTIER_TICK + 1),
    // The longest accepted Event type is read back.
    (Fault::LongestType, HORIZON_TICK),
];

fn recovery_pages_through_the_widest_ticks<B: RecordingBackend>() -> TestResult {
    for (fault, wide) in WIDEST_TICKS {
        let mut setup = prepare::<B>()?;
        let completed = run(&mut setup, &mut Stager::failing(wide, fault))?;
        assert_eq!(completed.failure, None);
        if fault == Fault::Wide {
            assert!(head(&setup)? > FIRST_TICK_HEAD + MAX_PIPELINE_DRAFTS_PER_BATCH as u64);
        }
        let mut stager = Stager::default();
        assert_eq!(run(&mut setup, &mut stager)?, completed);
        assert!(stager.seen.is_empty());
    }
    Ok(())
}
both_backends!(recovery_pages_through_the_widest_ticks);

/// A foreign trailing Event's type and payload length, with the error it
/// causes.
type ForeignEvent = (String, usize, SuffixError);

/// Within the recovery read bounds a foreign trailing Event is a mismatch;
/// past them, at one byte over the page cap or the Event type bound, the
/// read fails.
fn foreign_events() -> [ForeignEvent; 4] {
    let longest = "t".repeat(MAX_FORK_EVENT_TYPE_BYTES_V1);
    let at_cap = PAGE_CAP - WORLD_TYPE.len();
    [
        (WORLD_TYPE.to_owned(), at_cap, SuffixError::RecoveryMismatch),
        (WORLD_TYPE.to_owned(), at_cap + 1, STORAGE),
        (longest.clone(), 1, SuffixError::RecoveryMismatch),
        (longest + "t", 1, STORAGE),
    ]
}

fn recovery_reads_are_bounded<B: RecordingBackend>() -> TestResult {
    for (kind, payload, expected) in foreign_events() {
        let mut setup = prepare::<B>()?;
        run(&mut setup, &mut Stager::failing(14, Fault::Error))?;
        let mut setup = reopen(setup, |store| {
            store.append(fork_id(), &[event_draft(&kind, vec![0x5b; payload])])?;
            Ok(())
        })?;
        assert_rejected(&mut setup, expected);
    }
    Ok(())
}
both_backends!(recovery_reads_are_bounded);

fn recovered_tick_past_the_horizon_is_rejected<B: RecordingBackend>() -> TestResult {
    let mut setup = prepare::<B>()?;
    assert_eq!(run(&mut setup, &mut Stager::default())?.failure, None);
    // A well-formed Tick past the horizon, with its own exact checkpoint.
    let past = HORIZON_TICK + 1;
    let checkpoint = expected_checkpoints(&setup.fixture, past)?
        .pop()
        .ok_or("no checkpoint")?;
    let mut drafts = tick_drafts(past);
    drafts.push(checkpoint_event(&checkpoint)?);
    let mut setup = reopen(setup, |store| {
        store.append(fork_id(), &drafts)?;
        Ok(())
    })?;
    assert_rejected(&mut setup, SuffixError::RecoveryMismatch);
    Ok(())
}
both_backends!(recovered_tick_past_the_horizon_is_rejected);

fn stale_generation_and_foreign_plans_are_rejected<B: RecordingBackend>() -> TestResult {
    let mut setup = prepare::<B>()?;
    let Setup {
        store,
        source,
        fixture,
        ..
    } = &mut setup;
    let mut coordinator = CounterfactualCoordinatorV1::new(store);
    let mut stager = DeclaringStager::new(source, Stager::default())?;
    coordinator.admit(
        &admission_request(
            &fixture.plan,
            &fixture.profile,
            &fixture.snapshot,
            &fixture.claim,
        ),
        &Authority,
        source,
        &mut stager,
        &FixtureValues,
        &mut GenericForksOnlyV1,
    )?;
    assert_rejected(
        &mut setup,
        SuffixError::Store(CounterfactualStoreErrorV1::MixedForkGeneration),
    );

    let mut setup = prepare::<B>()?;
    let mut foreign = setup.fixture.plan.clone();
    "room.beta".clone_into(&mut foreign.room_id);
    foreign.plan_digest = foreign.digest()?;
    let mut corrupt = setup.fixture.plan.clone();
    corrupt.plan_digest = [1; 32];
    let cases = [
        (foreign, SuffixError::PlanMismatch),
        (
            corrupt,
            SuffixError::Plan(CounterfactualPlanContractErrorV1::DigestMismatch),
        ),
    ];
    let mut stager = DeclaringStager::new(&setup.source, Stager::default())?;
    for (plan, expected) in cases {
        let request = CounterfactualSuffixRequestV1 {
            plan: &plan,
            ..suffix_request(&setup.fixture)
        };
        let result = CounterfactualCoordinatorV1::new(&mut setup.store).recompute_suffix(
            &request,
            &mut stager,
            &FixtureValues,
            &mut GenericForksOnlyV1,
        );
        assert_eq!(result, Err(expected));
    }
    assert!(stager.inner.seen.is_empty());
    assert_eq!(head(&setup)?, FIRST_TICK_HEAD);
    Ok(())
}
both_backends!(stale_generation_and_foreign_plans_are_rejected);

#[test]
fn another_generations_invalidation_is_rejected() -> TestResult {
    let mut setup = prepare::<Faulty<MemoryStore>>()?;
    let earlier = setup.fixture.receipt;
    let Setup {
        store,
        source,
        fixture,
        ..
    } = &mut setup;
    let mut coordinator = CounterfactualCoordinatorV1::new(store);
    let mut stager = DeclaringStager::new(source, Stager::default())?;
    fixture.receipt = coordinator.admit(
        &admission_request(
            &fixture.plan,
            &fixture.profile,
            &fixture.snapshot,
            &fixture.claim,
        ),
        &Authority,
        source,
        &mut stager,
        &FixtureValues,
        &mut GenericForksOnlyV1,
    )?;
    // The store serves generation 1's retained `SIV1` for generation 2's.
    let swapped = StoreFault::ArtifactSwapped(earlier.invalidation_digest());
    let mut setup = configure(setup, swapped, Interference::None)?;
    assert_rejected(&mut setup, SuffixError::RecoveryMismatch);
    let mut setup = configure(setup, StoreFault::None, Interference::None)?;
    assert_eq!(run(&mut setup, &mut Stager::default())?.failure, None);
    Ok(())
}

fn tampered_suffix_events_are_rejected<B: RecordingBackend>() -> TestResult {
    let forged = event_draft(COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1, vec![0]);
    let tampers = [
        vec![event_draft("counterfactual.world", vec![9])],
        vec![event_draft("counterfactual.world", vec![9]), forged],
    ];
    // Failing Tick 12 leaves only the first Tick, committed by admission.
    for (drafts, failing) in tampers
        .iter()
        .flat_map(|drafts| [(drafts, 12), (drafts, 14)])
    {
        let mut setup = prepare::<B>()?;
        run(&mut setup, &mut Stager::failing(failing, Fault::Error))?;
        let mut setup = reopen(setup, |store| {
            store.append(fork_id(), drafts)?;
            Ok(())
        })?;
        assert_rejected(&mut setup, SuffixError::RecoveryMismatch);
    }
    Ok(())
}
both_backends!(tampered_suffix_events_are_rejected);

/// Committed Events a forgery is made of: one Tick's drafts then its
/// checkpoint Event, or the concatenation of several Ticks.
type ForgedTick = Vec<EventDraft>;

/// The honest `RCP1` of `tick`, the last of the checkpoints through it.
fn last_checkpoint(fixture: &Fixture, tick: u64) -> TestResult<RecomputeCheckpointV1> {
    let mut checkpoints = expected_checkpoints(fixture, tick)?;
    Ok(checkpoints.pop().ok_or("no checkpoint")?)
}

/// The drafts of honest `tick` followed by its exact checkpoint Event.
fn forged_tick(fixture: &Fixture, tick: u64) -> TestResult<ForgedTick> {
    let checkpoint = last_checkpoint(fixture, tick)?;
    let mut block = tick_drafts(tick);
    block.push(checkpoint_event(&checkpoint)?);
    Ok(block)
}

/// `block` with its first draft rewritten.
fn with_first_draft_rewritten(block: &[EventDraft]) -> ForgedTick {
    let mut block = block.to_vec();
    block[0] = event_draft(WORLD_TYPE, vec![9]);
    block
}

/// The concatenation of `parts`.
fn forged_history(parts: &[&[EventDraft]]) -> ForgedTick {
    parts.concat()
}

/// Histories of Ticks 12 through 14 that a coordinator never committed, each
/// with a checkpoint chain that does not follow from its Events.
fn forged_histories(fixture: &Fixture) -> TestResult<Vec<ForgedTick>> {
    let early = forged_tick(fixture, 12)?;
    let mid = forged_tick(fixture, 13)?;
    let late = forged_tick(fixture, 14)?;
    let (early_ev, early_cp) = early.split_at(2);
    let (mid_ev, mid_cp) = mid.split_at(2);
    let (late_ev, late_cp) = late.split_at(2);
    // Tick 13's slot, relabeled with the honest state of Tick 14.
    let last = last_checkpoint(fixture, 14)?;
    let state14 = last.state_digests[0].digest;
    let relabeled = checkpoint_at(fixture, 13, tick_seq(13), state14)?;
    let relabeled = [checkpoint_event(&relabeled)?];
    let early_rewritten = with_first_draft_rewritten(&early);
    let mid_rewritten = with_first_draft_rewritten(&mid);
    let late_rewritten = with_first_draft_rewritten(&late);
    let histories = vec![
        // The first later Tick's content, then a middle one, then the last.
        forged_history(&[&early_rewritten, early_cp, &mid, &late]),
        forged_history(&[&early, &mid_rewritten, mid_cp, &late]),
        forged_history(&[&early, &mid, &late_rewritten, late_cp]),
        // Events swapped between Ticks, each keeping its own checkpoint.
        forged_history(&[&early, late_ev, mid_cp, mid_ev, late_cp]),
        forged_history(&[mid_ev, early_cp, early_ev, mid_cp, &late]),
        // Whole Ticks reordered, or Tick 13 dropped.
        forged_history(&[&early, &late, &mid]),
        forged_history(&[&early, &late]),
        // Tick 14's Events under a consistently numbered checkpoint.
        forged_history(&[&early, late_ev, &relabeled]),
    ];
    Ok(histories)
}

fn forged_tick_histories_are_rejected<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    let fixture = prepare::<MemoryStore>()?.fixture;
    for forged in forged_histories(&fixture)? {
        let mut setup = prepare::<B>()?;
        run(&mut setup, &mut Stager::failing(12, Fault::Error))?;
        let mut setup = reopen(setup, |store| {
            store.append(fork_id(), &forged)?;
            Ok(())
        })?;
        assert_rejected(&mut setup, SuffixError::RecoveryMismatch);
    }
    // Control: the same Ticks, honestly committed, recover and finish.
    let mut setup = prepare::<B>()?;
    run(&mut setup, &mut Stager::failing(12, Fault::Error))?;
    let early = forged_tick(&setup.fixture, 12)?;
    let mid = forged_tick(&setup.fixture, 13)?;
    let honest = forged_history(&[&early, &mid]);
    let mut setup = reopen(setup, |store| {
        store.append(fork_id(), &honest)?;
        Ok(())
    })?;
    assert_eq!(run(&mut setup, &mut Stager::default())?, reference);
    Ok(())
}
both_backends!(forged_tick_histories_are_rejected);

/// Events appended after the first Tick without a checkpoint Event, which no
/// honest Tick has, are a mismatch.
///
/// End to end, the trailing head check alone also rejects these; the buffer
/// bound itself is pinned at both of its boundaries by the unit tests of
/// `TickEventsV1` in `suffix.rs`. This only shows that a walk meets such
/// Events through the real paged reads of each backend.
fn reject_checkpointless_events<B: RecordingBackend>(drafts: &[EventDraft]) -> TestResult {
    let mut setup = prepare::<B>()?;
    run(&mut setup, &mut Stager::failing(12, Fault::Error))?;
    let mut setup = reopen(setup, |store| {
        store.append(fork_id(), drafts)?;
        Ok(())
    })?;
    assert_rejected(&mut setup, SuffixError::RecoveryMismatch);
    Ok(())
}

fn a_full_batch_of_checkpointless_events_is_rejected<B: RecordingBackend>() -> TestResult {
    reject_checkpointless_events::<B>(&world_drafts(99, MAX_PIPELINE_DRAFTS_PER_BATCH))
}
both_backends!(a_full_batch_of_checkpointless_events_is_rejected);

/// More than one batch of bytes appends about 16 MiB, so it runs on the Memory
/// backend only: the paged read halving with oversized Events is already
/// exercised on both backends by `recovery_reads_are_bounded`.
#[test]
fn overweight_checkpointless_events_are_rejected() -> TestResult {
    reject_checkpointless_events::<MemoryStore>(&[
        event_draft(WORLD_TYPE, vec![0x5b; HALF_BATCH + 1]),
        event_draft(WORLD_TYPE, vec![0x5b; HALF_BATCH]),
    ])
}

/// Every committed Event of every Tick, the first through the last, is bound
/// by the chained state on every later call: the recomputed Events by the
/// chain, and each checkpoint Event by its own `RCP1` decode (an altered
/// payload is not that Tick's exact checkpoint). The first Tick's checkpoint
/// seq equals its last Event, so it is visited twice.
///
/// Memory only, because fault injection sits in the read layer and wraps the
/// store the same way for every backend, and each Event costs a full run. The
/// forged-history tests cover the paged walk over both real backends.
#[test]
fn every_committed_tick_event_is_bound_by_the_chain() -> TestResult {
    for tick in FRONTIER_TICK..=HORIZON_TICK {
        for seq in [tick_seq(tick) - 1, tick_seq(tick), committed_head(tick)] {
            let mut setup = prepare::<Faulty<MemoryStore>>()?;
            assert_eq!(run(&mut setup, &mut Stager::default())?.failure, None);
            let mut setup = configure(setup, StoreFault::Altered(seq), Interference::None)?;
            assert_rejected(&mut setup, SuffixError::RecoveryMismatch);
            let mut setup = configure(setup, StoreFault::None, Interference::None)?;
            assert_eq!(run(&mut setup, &mut Stager::default())?.failure, None);
        }
    }
    Ok(())
}

fn recovered_tick_without_a_recomputed_event_is_rejected<B: RecordingBackend>() -> TestResult {
    let mut setup = prepare::<B>()?;
    run(&mut setup, &mut Stager::failing(14, Fault::Error))?;
    // An intermediate Tick 14 of only an exact checkpoint Event, then a
    // last Tick 15 whose checkpoint chains on it exactly.
    let empty_state = [0x5a; 32];
    let empty_seq = committed_head(13);
    let empty = checkpoint_at(&setup.fixture, 14, empty_seq, empty_state)?;
    let last_seq = empty_seq + 3;
    let state = chain(&empty_state, setup.fixture.plan.trust_policy.epoch, 15);
    let last = checkpoint_at(&setup.fixture, 15, last_seq, state)?;
    let mut drafts = vec![checkpoint_event(&empty)?];
    drafts.extend(tick_drafts(15));
    drafts.push(checkpoint_event(&last)?);
    let mut setup = reopen(setup, |store| {
        store.append(fork_id(), &drafts)?;
        Ok(())
    })?;
    assert_eq!(head(&setup)?, last_seq + 1);
    assert_rejected(&mut setup, SuffixError::RecoveryMismatch);
    Ok(())
}
both_backends!(recovered_tick_without_a_recomputed_event_is_rejected);

fn unknown_tick_outcomes_are_resolved_from_the_basis<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    // Tick 13 did not commit and the basis proves it: a retryable failure.
    let setup = prepare::<Faulty<B>>()?;
    let mut setup = configure(setup, StoreFault::None, Interference::LostUnknown(2))?;
    let failed = run(&mut setup, &mut Stager::default())?;
    assert_failed_at(
        &setup,
        &failed,
        Failure::AtomicCommitFailed,
        CounterfactualTerminalErrorCodeV1::AtomicCommitFailed,
        13,
    )?;
    assert_eq!(run(&mut setup, &mut Stager::default())?, reference);

    // Tick 13 committed: no result is sealed, and the next call recovers it.
    let setup = prepare::<Faulty<B>>()?;
    let mut setup = configure(setup, StoreFault::None, Interference::LandedUnknown(2))?;
    let mut stager = Stager::default();
    assert_eq!(
        run(&mut setup, &mut stager),
        Err(SuffixError::TickOutcomeUnknown)
    );
    assert_eq!(stager.ticks(), vec![12, 13]);
    assert_eq!(head(&setup)?, committed_head(13));
    let mut stager = Stager::default();
    assert_eq!(run(&mut setup, &mut stager)?, reference);
    assert_eq!(stager.ticks(), (14..=HORIZON_TICK).collect::<Vec<_>>());

    // The recovery read fails, so the outcome stays unknown.
    let setup = prepare::<Faulty<B>>()?;
    let mut setup = configure(setup, StoreFault::None, Interference::UnreadableUnknown(2))?;
    assert_eq!(
        run(&mut setup, &mut Stager::default()),
        Err(SuffixError::TickOutcomeUnknown)
    );
    assert_eq!(head(&setup)?, committed_head(12));
    let mut setup = configure(setup, StoreFault::None, Interference::None)?;
    assert_eq!(run(&mut setup, &mut Stager::default())?, reference);
    Ok(())
}
both_backends!(unknown_tick_outcomes_are_resolved_from_the_basis);

fn misreported_committed_head_is_rejected<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    let setup = prepare::<Faulty<B>>()?;
    let mut setup = configure(setup, StoreFault::None, Interference::MisreportedHead(2))?;
    assert_eq!(
        run(&mut setup, &mut Stager::default()),
        Err(SuffixError::CommittedHeadMismatch)
    );
    // Tick 13 did commit; the next call recovers it from the Event Store.
    assert_eq!(head(&setup)?, committed_head(13));
    let mut stager = Stager::default();
    assert_eq!(run(&mut setup, &mut stager)?, reference);
    assert_eq!(stager.ticks(), (14..=HORIZON_TICK).collect::<Vec<_>>());
    Ok(())
}
both_backends!(misreported_committed_head_is_rejected);

fn a_stale_binding_append_stops_without_a_result<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    let setup = prepare::<Faulty<B>>()?;
    let mut setup = configure(setup, StoreFault::None, Interference::StaleBinding(2))?;
    let mut stager = Stager::default();
    assert_eq!(
        run(&mut setup, &mut stager),
        Err(SuffixError::Store(
            CounterfactualStoreErrorV1::ModeBindingStale
        ))
    );
    assert_eq!(stager.ticks(), vec![12, 13]);
    assert_eq!(head(&setup)?, committed_head(12));
    let mut setup = configure(setup, StoreFault::None, Interference::None)?;
    assert_eq!(run(&mut setup, &mut Stager::default())?, reference);
    Ok(())
}
both_backends!(a_stale_binding_append_stops_without_a_result);

#[test]
fn zero_result_identities_are_rejected_before_staging() -> TestResult {
    let mut setup = prepare::<MemoryStore>()?;
    let cases = [
        CounterfactualSuffixRequestV1 {
            result_id: [0; 16],
            ..suffix_request(&setup.fixture)
        },
        CounterfactualSuffixRequestV1 {
            evaluator_identity_digest: [0; 32],
            ..suffix_request(&setup.fixture)
        },
    ];
    let mut stager = DeclaringStager::new(&setup.source, Stager::default())?;
    for request in cases {
        assert_eq!(
            CounterfactualCoordinatorV1::new(&mut setup.store).recompute_suffix(
                &request,
                &mut stager,
                &FixtureValues,
                &mut GenericForksOnlyV1
            ),
            Err(SuffixError::InvalidResultIdentity)
        );
    }
    assert!(stager.inner.seen.is_empty());
    assert_eq!(head(&setup)?, FIRST_TICK_HEAD);
    Ok(())
}

/// A store fault with the error recovery reports for it.
type FaultCase = (StoreFault, SuffixError);

const STORAGE: SuffixError = SuffixError::Store(CounterfactualStoreErrorV1::StorageFailure);

/// Faults while only the first Tick is committed.
const FIRST_TICK_FAULTS: [FaultCase; 6] = [
    (
        StoreFault::Basis,
        SuffixError::Store(CounterfactualStoreErrorV1::CorruptState),
    ),
    (StoreFault::ArtifactError, STORAGE),
    (StoreFault::ArtifactMissing, SuffixError::RecoveryMismatch),
    (StoreFault::ArtifactGarbage, SuffixError::RecoveryMismatch),
    (StoreFault::ReadFailsFrom(CUT_SEQ + 1), STORAGE),
    // The first Tick's exact Event range is bound.
    (
        StoreFault::Dropped(CUT_SEQ + 1),
        SuffixError::RecoveryMismatch,
    ),
];

/// Faults once Ticks 12 through 14 are committed.
const LATER_TICK_FAULTS: [FaultCase; 7] = [
    (StoreFault::ReadFailsFrom(FIRST_TICK_HEAD + 1), STORAGE),
    (
        StoreFault::Dropped(tick_seq(13)),
        SuffixError::RecoveryMismatch,
    ),
    // Tick 13's checkpoint is decoded and must be exactly its own `RCP1`.
    (
        StoreFault::Altered(committed_head(13)),
        SuffixError::RecoveryMismatch,
    ),
    // The first Tick's derived state feeds Tick 12's chain, which binds its content.
    (
        StoreFault::Altered(FIRST_TICK_HEAD),
        SuffixError::RecoveryMismatch,
    ),
    // ...and its own content.
    (
        StoreFault::Altered(tick_seq(12)),
        SuffixError::RecoveryMismatch,
    ),
    // An intermediate Tick's content is verified by the chained state; this is the
    // minimal regression case, and the Memory-only chain test covers every Tick.
    (
        StoreFault::Altered(tick_seq(13)),
        SuffixError::RecoveryMismatch,
    ),
    // The last Tick's content is bound by the chained state.
    (
        StoreFault::Altered(tick_seq(14)),
        SuffixError::RecoveryMismatch,
    ),
];

#[test]
fn store_read_faults_are_closed() -> TestResult {
    for (fault, expected) in FIRST_TICK_FAULTS {
        let setup = prepare::<Faulty<MemoryStore>>()?;
        let mut setup = configure(setup, fault, Interference::None)?;
        assert_rejected(&mut setup, expected);
    }
    for (fault, expected) in LATER_TICK_FAULTS {
        let mut setup = prepare::<Faulty<MemoryStore>>()?;
        run(&mut setup, &mut Stager::failing(15, Fault::Error))?;
        let mut setup = configure(setup, fault, Interference::None)?;
        assert_rejected(&mut setup, expected);
    }
    Ok(())
}

#[test]
fn suffix_length_is_bounded_by_the_checkpoint_limit() -> TestResult {
    let mut at_limit = setup_in(<MemoryStore as Backend>::open()?, |plan| {
        plan.horizon_tick = FRONTIER_TICK + MAX_SPAN;
    })?;
    let mut stager = Stager::failing(12, Fault::Error);
    let run_at_limit = run(&mut at_limit, &mut stager)?;
    assert_eq!(run_at_limit.failure, Some(Failure::PluginFailure));
    assert_eq!(stager.ticks(), vec![12]);

    let mut beyond = setup_in(<MemoryStore as Backend>::open()?, |plan| {
        plan.horizon_tick = FRONTIER_TICK + MAX_SPAN + 1;
    })?;
    assert_rejected(&mut beyond, SuffixError::SuffixTooLong);
    Ok(())
}

/// The Tick whose declaration the rejection cases tamper with; Tick 13 is
/// the last committed one then.
const DECLARATION_TICK: u64 = 14;

fn recording_suffix_records_every_tick<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    let mut setup = prepare::<B>()?;
    let mut stager = DeclaringStager::new(&setup.source, Stager::default())?;
    // Admission recorded the first Tick's record, with the root of Tick 10
    // riding it; later Ticks declare nothing yet.
    assert_eq!(
        recorded(&setup)?,
        declared_through(&stager.declarations, FRONTIER_TICK)
    );
    assert_eq!(run_recording(&mut setup, &mut stager)?, reference);
    assert_eq!(
        stager.inner.ticks(),
        (FRONTIER_TICK + 1..=HORIZON_TICK).collect::<Vec<_>>()
    );
    assert_eq!(head(&setup)?, committed_head(HORIZON_TICK));
    // Every Tick's record committed with its Events: eight nodes and seven
    // edges through Tick 16, and the empty records of Ticks 17 through 20.
    let all = declared_through(&stager.declarations, HORIZON_TICK);
    assert_eq!((all.0.len(), all.1.len()), (8, 7));
    assert_eq!(stager.declarations.len(), 6);
    assert_eq!(recorded(&setup)?, all);

    // A second call recovers the completed generation to the same
    // artifacts, stages nothing, and records nothing more.
    let mut again = DeclaringStager::new(&setup.source, Stager::default())?;
    assert_eq!(run_recording(&mut setup, &mut again)?, reference);
    assert!(again.inner.seen.is_empty());
    assert_eq!(recorded(&setup)?, all);
    Ok(())
}
both_backends!(recording_suffix_records_every_tick);

/// Tamperings of Tick 14's declaration with the contract error each must
/// report; every one is detected by the seam before any store call.
const SUFFIX_DECLARATION_CASES: [DeclarationCase; 5] = [
    // A root at the last committed Tick; one at the staged Tick is admitted.
    (
        |declaration| {
            declaration.0.insert(0, root_at(DECLARATION_TICK - 1)?);
            Ok(())
        },
        DependencyError::BindingMismatch,
    ),
    // A root after the staged Tick.
    (
        |declaration| {
            declaration.0.push(root_at(DECLARATION_TICK + 1)?);
            Ok(())
        },
        DependencyError::BindingMismatch,
    ),
    (
        |declaration| {
            declaration.1.swap(0, 1);
            Ok(())
        },
        DependencyError::NonCanonicalOrder,
    ),
    (
        |declaration| {
            let repeated = declaration.1[0].clone();
            declaration.1.insert(0, repeated);
            Ok(())
        },
        DependencyError::DuplicateIdentity,
    ),
    // Edges whose consumer is not a node of the record.
    (
        |declaration| {
            declaration.0.clear();
            Ok(())
        },
        DependencyError::UnknownConsumer,
    ),
];

fn rejected_declarations_fail_the_tick_and_retry_from_the_same_inputs<B: RecordingBackend>(
) -> TestResult {
    let reference = reference()?;
    for (tamper, expected) in SUFFIX_DECLARATION_CASES {
        let mut setup = prepare::<B>()?;
        let mut attempt = DeclaringStager::tampering(&setup.source, DECLARATION_TICK, tamper)?;
        let failed = run_recording(&mut setup, &mut attempt)?;
        assert_eq!(attempt.inner.ticks(), vec![12, 13, DECLARATION_TICK]);
        assert_failed_at(
            &setup,
            &failed,
            Failure::DependencyDeclarationRejected(expected),
            CounterfactualTerminalErrorCodeV1::PluginFailure,
            DECLARATION_TICK,
        )?;
        assert_eq!(
            recorded(&setup)?,
            declared_through(&attempt.declarations, DECLARATION_TICK - 1)
        );

        // The failure is repeatable until the declaration is repaired, and
        // every retry stages the Tick from the same inputs.
        let mut retry = DeclaringStager::tampering(&setup.source, DECLARATION_TICK, tamper)?;
        assert_eq!(run_recording(&mut setup, &mut retry)?, failed);
        assert_eq!(retry.inner.ticks(), vec![DECLARATION_TICK]);
        assert_eq!(retry.inner.seen.last(), attempt.inner.seen.last());

        let mut finish = DeclaringStager::new(&setup.source, Stager::default())?;
        assert_eq!(run_recording(&mut setup, &mut finish)?, reference);
        assert_eq!(
            finish.inner.ticks(),
            (DECLARATION_TICK..=HORIZON_TICK).collect::<Vec<_>>()
        );
        assert_eq!(
            recorded(&setup)?,
            declared_through(&finish.declarations, HORIZON_TICK)
        );
    }
    Ok(())
}
both_backends!(rejected_declarations_fail_the_tick_and_retry_from_the_same_inputs);

/// Add a fresh root at the staged Tick itself.
fn root_at_the_staged_tick(declaration: &mut Declaration) -> TestResult {
    declaration.0.push(root_at(DECLARATION_TICK)?);
    Ok(())
}

fn a_root_at_the_staged_tick_rides_its_record<B: RecordingBackend>() -> TestResult {
    let mut setup = prepare::<B>()?;
    let mut stager =
        DeclaringStager::tampering(&setup.source, DECLARATION_TICK, root_at_the_staged_tick)?;
    assert_eq!(run_recording(&mut setup, &mut stager)?, reference()?);
    let mut expected = declared_through(&stager.declarations, HORIZON_TICK);
    expected.0.push(root_at(DECLARATION_TICK)?);
    sort_declaration(&mut expected);
    assert_eq!(recorded(&setup)?, expected);
    Ok(())
}
both_backends!(a_root_at_the_staged_tick_rides_its_record);

/// Declare Tick 12's output under Tick 11's artifact digest, which the
/// generation's set already holds; the record is valid on its own.
fn repeated_digest(declaration: &mut Declaration) -> TestResult {
    declaration.0 = vec![node_at(
        12,
        "world",
        [0xd3; 32],
        RecordedDependencyClassV1::EndogenousRecomputed,
    )?];
    declaration.1.clear();
    Ok(())
}

fn store_rejected_record_fails_the_tick_atomically<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    let mut setup = prepare::<B>()?;
    let mut attempt = DeclaringStager::tampering(&setup.source, 12, repeated_digest)?;
    let failed = run_recording(&mut setup, &mut attempt)?;
    // The store rejects the record against the set, so nothing of Tick 12
    // committed, neither its Events nor its record.
    assert_failed_at(
        &setup,
        &failed,
        Failure::AtomicCommitFailed,
        CounterfactualTerminalErrorCodeV1::AtomicCommitFailed,
        12,
    )?;
    assert_eq!(
        recorded(&setup)?,
        declared_through(&attempt.declarations, FRONTIER_TICK)
    );
    let mut retry = DeclaringStager::tampering(&setup.source, 12, repeated_digest)?;
    assert_eq!(run_recording(&mut setup, &mut retry)?, failed);
    let mut finish = DeclaringStager::new(&setup.source, Stager::default())?;
    assert_eq!(run_recording(&mut setup, &mut finish)?, reference);
    assert_eq!(
        recorded(&setup)?,
        declared_through(&finish.declarations, HORIZON_TICK)
    );
    Ok(())
}
both_backends!(store_rejected_record_fails_the_tick_atomically);

fn a_stale_tick_basis_records_nothing<B: RecordingBackend>() -> TestResult {
    let setup = prepare::<Faulty<B>>()?;
    let interference = Interference::Republish(3, ERASURE_CHANGE);
    let mut setup = configure(setup, StoreFault::None, interference)?;
    let mut stager = DeclaringStager::new(&setup.source, Stager::default())?;
    let failed = run_recording(&mut setup, &mut stager)?;
    assert_failed_at(
        &setup,
        &failed,
        Failure::InvalidationConflict(InvalidationConflictV1::ErasureEpoch),
        CounterfactualTerminalErrorCodeV1::InvalidationConflict,
        14,
    )?;
    assert_eq!(
        recorded(&setup)?,
        declared_through(&stager.declarations, 13)
    );
    Ok(())
}
both_backends!(a_stale_tick_basis_records_nothing);

fn recording_suffix_recovers_committed_ticks_and_records<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    let mut setup = prepare::<B>()?;
    let mut stager = DeclaringStager::new(&setup.source, Stager::failing(15, Fault::Error))?;
    let failed = run_recording(&mut setup, &mut stager)?;
    assert_eq!(failed.failure, Some(Failure::PluginFailure));
    assert_eq!(
        recorded(&setup)?,
        declared_through(&stager.declarations, 14)
    );
    // A new coordinator over the same store recovers Ticks 11 through 14
    // and their records from the Event Store and finishes the suffix.
    let mut restarted = reopen(setup, |_| Ok(()))?;
    let mut finish = DeclaringStager::new(&restarted.source, Stager::default())?;
    assert_eq!(run_recording(&mut restarted, &mut finish)?, reference);
    assert_eq!(
        finish.inner.ticks(),
        (15..=HORIZON_TICK).collect::<Vec<_>>()
    );
    assert_eq!(
        recorded(&restarted)?,
        declared_through(&finish.declarations, HORIZON_TICK)
    );

    // Tamper evidence is unchanged: a forged Tick is rejected by the
    // recording call too.
    let mut setup = prepare::<B>()?;
    let mut early = DeclaringStager::new(&setup.source, Stager::failing(12, Fault::Error))?;
    run_recording(&mut setup, &mut early)?;
    let forged = with_first_draft_rewritten(&forged_tick(&setup.fixture, 12)?);
    let mut setup = reopen(setup, |store| {
        store.append(fork_id(), &forged)?;
        Ok(())
    })?;
    let mut stager = DeclaringStager::new(&setup.source, Stager::default())?;
    assert_eq!(
        run_recording(&mut setup, &mut stager),
        Err(SuffixError::RecoveryMismatch)
    );
    assert!(stager.inner.seen.is_empty());
    Ok(())
}
both_backends!(recording_suffix_recovers_committed_ticks_and_records);

fn unknown_recording_tick_outcomes_are_resolved_from_the_basis<B: RecordingBackend>() -> TestResult
{
    let reference = reference()?;
    // Tick 13 did not commit, its record included, and the basis proves it.
    let setup = prepare::<Faulty<B>>()?;
    let mut setup = configure(setup, StoreFault::None, Interference::LostUnknown(2))?;
    let mut stager = DeclaringStager::new(&setup.source, Stager::default())?;
    let failed = run_recording(&mut setup, &mut stager)?;
    assert_failed_at(
        &setup,
        &failed,
        Failure::AtomicCommitFailed,
        CounterfactualTerminalErrorCodeV1::AtomicCommitFailed,
        13,
    )?;
    assert_eq!(
        recorded(&setup)?,
        declared_through(&stager.declarations, 12)
    );
    let mut finish = DeclaringStager::new(&setup.source, Stager::default())?;
    assert_eq!(run_recording(&mut setup, &mut finish)?, reference);
    assert_eq!(
        recorded(&setup)?,
        declared_through(&finish.declarations, HORIZON_TICK)
    );

    // Tick 13 committed with its record: no result is sealed, and the next
    // call recovers it from the Event Store.
    let setup = prepare::<Faulty<B>>()?;
    let mut setup = configure(setup, StoreFault::None, Interference::LandedUnknown(2))?;
    let mut stager = DeclaringStager::new(&setup.source, Stager::default())?;
    assert_eq!(
        run_recording(&mut setup, &mut stager),
        Err(SuffixError::TickOutcomeUnknown)
    );
    assert_eq!(head(&setup)?, committed_head(13));
    assert_eq!(
        recorded(&setup)?,
        declared_through(&stager.declarations, 13)
    );
    let mut finish = DeclaringStager::new(&setup.source, Stager::default())?;
    assert_eq!(run_recording(&mut setup, &mut finish)?, reference);
    assert_eq!(
        finish.inner.ticks(),
        (14..=HORIZON_TICK).collect::<Vec<_>>()
    );
    assert_eq!(
        recorded(&setup)?,
        declared_through(&finish.declarations, HORIZON_TICK)
    );
    Ok(())
}
both_backends!(unknown_recording_tick_outcomes_are_resolved_from_the_basis);

/// Tick 9 ends before the cut and Event 2 is an unrecorded tail Event.
fn trailing_tail_prefix() -> TestResult<Vec<SeededFactualTickV1>> {
    Ok(vec![seeded_tick(PARENT_CUT_TICK, 1, CUT_SEQ - 1)?])
}

/// Parent cuts the prefix read may report that are not the plan's: a cut
/// inside a Tick, a boundary of another Tick, and a prefix without a Tick.
/// The real prefixes behind them are covered by the admission tests, which
/// share the check.
const REFUSED_CUTS: [FactualCutV1; 3] = [
    FactualCutV1::MidTick {
        cut_tick: PARENT_CUT_TICK,
        split_tick: PARENT_CUT_TICK + 1,
    },
    FactualCutV1::Boundary {
        cut_tick: PARENT_CUT_TICK - 1,
    },
    FactualCutV1::Boundary { cut_tick: 0 },
];

fn the_parent_cut_must_be_a_recorded_tick_boundary<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    for cut in REFUSED_CUTS {
        let setup = prepare::<Faulty<B>>()?;
        let mut setup = configure(setup, StoreFault::Cut(cut), Interference::None)?;
        assert_rejected(&mut setup, SuffixError::ParentCutNotFound);
        assert_eq!(head(&setup)?, FIRST_TICK_HEAD);
        // The rejection commits nothing: the true cut recomputes the suffix.
        let mut setup = configure(setup, StoreFault::None, Interference::None)?;
        assert_eq!(run(&mut setup, &mut Stager::default())?, reference);
    }

    // A cut after the last recorded Tick, in the unrecorded tail, is a
    // boundary of that Tick.
    let mut setup = setup_prefixed_in(B::open()?, |_| {}, &trailing_tail_prefix()?)?;
    assert_eq!(run(&mut setup, &mut Stager::default())?, reference);
    Ok(())
}
both_backends!(the_parent_cut_must_be_a_recorded_tick_boundary);

/// One Event per Tick, `Seq` equal to the Tick, for Ticks `1..=DENSE_EVENTS`.
fn dense_prefix() -> TestResult<Vec<SeededFactualTickV1>> {
    (1..=DENSE_EVENTS)
        .map(|tick| seeded_tick(tick, tick, tick))
        .collect()
}

fn a_dense_recorded_prefix_is_accepted<B: RecordingBackend>() -> TestResult {
    // The root has DENSE_EVENTS Events and is cut after the last one.
    let mut setup = setup_cut_in(
        B::open()?,
        |plan| plan.parent_cut_seq = DENSE_EVENTS,
        &dense_prefix()?,
        DENSE_EVENTS,
    )?;
    let mut stager = DeclaringStager::new(&setup.source, Stager::default())?;
    assert!(run_recording(&mut setup, &mut stager).is_ok());
    assert!(!stager.inner.seen.is_empty());
    Ok(())
}
both_backends!(a_dense_recorded_prefix_is_accepted);

#[test]
fn a_failed_prefix_read_is_a_store_failure_before_staging() -> TestResult {
    let setup = prepare::<Faulty<MemoryStore>>()?;
    let mut setup = configure(setup, StoreFault::PrefixRead, Interference::None)?;
    assert_rejected(&mut setup, STORAGE);
    assert_eq!(head(&setup)?, FIRST_TICK_HEAD);
    Ok(())
}

/// Lends a classified world's live session and one permit, records every
/// call, and refuses its `refuse_from`th call and every later one.
struct Lender<'a> {
    authority: &'a classified::Authority,
    permit: &'a ForkAppendSourcePermitV1,
    calls: Vec<ForkGenerationV1>,
    refuse_from: usize,
}

impl<'a> Lender<'a> {
    /// A lender that never refuses.
    const fn new(
        authority: &'a classified::Authority,
        permit: &'a ForkAppendSourcePermitV1,
    ) -> Self {
        Self::refusing_from(authority, permit, usize::MAX)
    }

    const fn refusing_from(
        authority: &'a classified::Authority,
        permit: &'a ForkAppendSourcePermitV1,
        refuse_from: usize,
    ) -> Self {
        Self {
            authority,
            permit,
            calls: Vec::new(),
            refuse_from,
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
        if self.calls.len() >= self.refuse_from {
            Err(ClassifiedProvenanceErrorV1::Unauthenticated)
        } else {
            Ok(self.authority.lend(self.permit))
        }
    }
}

/// Refuses every call as `Unauthenticated`, and counts the calls.
#[derive(Default)]
struct Counting {
    calls: usize,
}

impl CounterfactualClassifiedSourceResolverV1 for Counting {
    fn authority_for(
        &mut self,
        _fork: TimelineId,
        _generation: ForkGenerationV1,
    ) -> Result<ClassifiedTickAuthorityV1<'_>, ClassifiedProvenanceErrorV1> {
        self.calls += 1;
        Err(ClassifiedProvenanceErrorV1::Unauthenticated)
    }
}

/// An admitted generation 1 in a store with a live Fork admission authority.
struct ClassifiedSetup<B> {
    setup: Setup<B>,
    authority: classified::Authority,
    /// The host-internal permit of the store's classified Fork.
    permit: ForkAppendSourcePermitV1,
    /// A permit of the classified Fork's external route.
    external: ForkAppendSourcePermitV1,
    /// The Fork the generation was admitted on.
    fork: TimelineId,
}

/// A store with a live Fork admission authority and one classified Fork,
/// admitted at the cut of a parent whose recorded prefix ends Tick
/// `PARENT_CUT_TICK` there, with generation 1 admitted on that Fork, declared
/// `ClassifiedAdmission`; or, with `generic_fork`, on an ordinary Fork at the
/// same cut, declared `Generic`.
fn setup_classified<B: ClassifiedBackend>(generic_fork: bool) -> TestResult<ClassifiedSetup<B>> {
    let (mut world, stager) =
        setup_classified_with::<B, _, _>(generic_fork, NO_EDIT, declaring_stager)?;
    world.setup.declared = stager.declarations;
    Ok(world)
}

/// A plan edit that changes nothing.
const NO_EDIT: fn(&mut CounterfactualPlanV1) = |_| {};

fn declaring_stager<B>(_: &B, _: TimelineId, source: &Source) -> TestResult<DeclaringStager> {
    DeclaringStager::new(source, Stager::default())
}

/// [`setup_classified`] under the plan `edit` changes, admitting the first
/// Tick with the stager `stager_for` builds; the stager is returned.
fn setup_classified_with<B, S, F>(
    generic_fork: bool,
    edit: fn(&mut CounterfactualPlanV1),
    stager_for: F,
) -> TestResult<(ClassifiedSetup<B>, S)>
where
    B: ClassifiedBackend,
    S: CounterfactualDeclaringTickStagerV1,
    F: FnOnce(&B, TimelineId, &Source) -> TestResult<S>,
{
    let mut store = B::open()?;
    let mut authority = classified::Authority::open(store.host())?;
    let classified_fork = authority.admit(store.host(), 0xb1)?;
    let (root, cut) = store
        .get_timeline(classified_fork)?
        .and_then(|timeline| timeline.meta.fork_point)
        .ok_or("an admitted Fork has a parent cut")?;
    assert_eq!(cut, Seq::from_u64(CUT_SEQ), "cut where the plan cuts");
    store.seed_prefix(root, &boundary_prefix()?)?;
    let permit = authority.host_permit(store.host(), classified_fork)?;
    let external = authority.external_permit(store.host(), classified_fork)?;
    let (fork, declared) = if generic_fork {
        let generic = store.fork(root, cut, "generic")?.id();
        (generic, CounterfactualForkAppendAuthorityV1::Generic)
    } else {
        let admission = CounterfactualForkAppendAuthorityV1::ClassifiedAdmission;
        (classified_fork, admission)
    };
    let Seeded {
        plan,
        profile,
        snapshot,
        claim,
        facts,
        mut source,
    } = seed_fork(&mut store, edit, root, fork)?;
    let mut stager = stager_for(&store, fork, &source)?;
    let receipt = {
        let mut lender = Lender::new(&authority, &permit);
        let receipt = CounterfactualCoordinatorV1::new(&mut store).admit(
            &CounterfactualAdmissionRequestV1 {
                fork,
                fork_append_authority: declared,
                ..admission_request(&plan, &profile, &snapshot, &claim)
            },
            &Authority,
            &mut source,
            &mut stager,
            &FixtureValues,
            &mut lender,
        )?;
        let lends = usize::from(!generic_fork);
        assert_eq!(lender.calls.len(), lends, "only classified commits lend");
        receipt
    };
    let setup = Setup {
        store,
        source,
        fixture: Fixture {
            plan,
            profile,
            snapshot,
            claim,
            facts,
            receipt,
        },
        declared: BTreeMap::new(),
    };
    let world = ClassifiedSetup {
        setup,
        authority,
        permit,
        external,
        fork,
    };
    Ok((world, stager))
}

/// Recompute the suffix declared `ClassifiedAdmission` with `stager`, each
/// Tick declaring its base record, and `resolver`.
fn run_classified<B: RecordingBackend>(
    setup: &mut Setup<B>,
    stager: &mut Stager,
    resolver: &mut impl CounterfactualClassifiedSourceResolverV1,
) -> Suffix {
    let mut declaring = DeclaringStager {
        inner: std::mem::take(stager),
        declarations: setup.declared.clone(),
        tamper: None,
    };
    let request = CounterfactualSuffixRequestV1 {
        fork_append_authority: CounterfactualForkAppendAuthorityV1::ClassifiedAdmission,
        ..suffix_request(&setup.fixture)
    };
    let result = CounterfactualCoordinatorV1::new(&mut setup.store).recompute_suffix(
        &request,
        &mut declaring,
        &FixtureValues,
        resolver,
    );
    *stager = declaring.inner;
    result
}

/// The Logical Head of the world's Fork.
fn classified_head<B: Backend>(world: &ClassifiedSetup<B>) -> TestResult<u64> {
    let store = &world.setup.store;
    Ok(store.logical_head(world.fork)?.as_u64())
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

/// The operation IDs of every Event of the generation through `last`: two
/// Events on the first Tick, two and the checkpoint Event on every later one.
fn suffix_operation_ids(fixture: &Fixture, last: u64) -> Vec<Hash> {
    let generation = fixture.receipt.generation();
    (FRONTIER_TICK..=last)
        .flat_map(|tick| {
            let events = if tick == FRONTIER_TICK { 2 } else { 3 };
            operation_ids(generation, tick, &fixture.plan, events)
        })
        .collect()
}

/// Assert the Fork's Events carry exactly host-internal `FOP1` rows under
/// `expected` operation IDs, in Timeline Order.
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

fn classified_suffix_commits_with_provenance<B: ClassifiedBackend>() -> TestResult {
    let mut world = setup_classified::<B>(false)?;
    let mut lender = Lender::new(&world.authority, &world.permit);
    let mut stager = Stager::default();
    let run = run_classified(&mut world.setup, &mut stager, &mut lender)?;
    assert_eq!(run.failure, None);
    let later: Vec<u64> = (FRONTIER_TICK + 1..=HORIZON_TICK).collect();
    assert_eq!(stager.ticks(), later);
    // One lend per appended Tick, under the admitted generation.
    let generation = world.setup.fixture.receipt.generation();
    assert_eq!(lender.calls, vec![generation; later.len()]);
    let fixture = &world.setup.fixture;
    assert_eq!(
        decoded_checkpoints(&run)?,
        expected_checkpoints(fixture, HORIZON_TICK)?
    );
    assert_eq!(classified_head(&world)?, committed_head(HORIZON_TICK));
    // Every Event, each checkpoint Event included, carries its provenance.
    let expected = suffix_operation_ids(fixture, HORIZON_TICK);
    let store = &world.setup.store;
    assert_classified_provenance(store.host_ref(), world.fork, &expected)
}
both_backends!(classified_suffix_commits_with_provenance);

fn a_refused_lend_stops_the_suffix_without_a_result<B: ClassifiedBackend>() -> TestResult {
    let mut world = setup_classified::<B>(false)?;
    // The lend for Tick 13 is refused: Tick 12 stays committed, Tick 13
    // commits nothing, and no `CFR1` is sealed.
    let mut refusing = Lender::refusing_from(&world.authority, &world.permit, 2);
    let mut stager = Stager::default();
    assert_eq!(
        run_classified(&mut world.setup, &mut stager, &mut refusing),
        Err(SuffixError::ClassifiedProvenance(
            ClassifiedProvenanceErrorV1::Unauthenticated
        ))
    );
    assert_eq!(stager.ticks(), vec![12, 13]);
    assert_eq!(classified_head(&world)?, committed_head(12));
    // A second call with a fresh resolver recovers Tick 12 and resumes.
    let mut fresh = Lender::new(&world.authority, &world.permit);
    let mut stager = Stager::default();
    let run = run_classified(&mut world.setup, &mut stager, &mut fresh)?;
    assert_eq!(run.failure, None);
    assert_eq!(stager.ticks(), (13..=HORIZON_TICK).collect::<Vec<_>>());
    let fixture = &world.setup.fixture;
    assert_eq!(
        decoded_checkpoints(&run)?,
        expected_checkpoints(fixture, HORIZON_TICK)?
    );
    let expected = suffix_operation_ids(fixture, HORIZON_TICK);
    let store = &world.setup.store;
    assert_classified_provenance(store.host_ref(), world.fork, &expected)
}
both_backends!(a_refused_lend_stops_the_suffix_without_a_result);

fn a_stale_binding_classified_append_stops_without_a_result<B: ClassifiedBackend>() -> TestResult {
    let mut world = setup_classified::<Faulty<B>>(false)?;
    world.setup.store.interference = Interference::StaleBinding(2);
    let mut lender = Lender::new(&world.authority, &world.permit);
    let mut stager = Stager::default();
    assert_eq!(
        run_classified(&mut world.setup, &mut stager, &mut lender),
        Err(SuffixError::Store(
            CounterfactualStoreErrorV1::ModeBindingStale
        ))
    );
    assert_eq!(stager.ticks(), vec![12, 13]);
    assert_eq!(classified_head(&world)?, committed_head(12));
    world.setup.store.interference = Interference::None;
    let mut stager = Stager::default();
    let run = run_classified(&mut world.setup, &mut stager, &mut lender)?;
    assert_eq!(run.failure, None);
    assert_eq!(stager.ticks(), (13..=HORIZON_TICK).collect::<Vec<_>>());
    let expected = suffix_operation_ids(&world.setup.fixture, HORIZON_TICK);
    let store = &world.setup.store;
    assert_classified_provenance(store.host_ref(), world.fork, &expected)
}
both_backends!(a_stale_binding_classified_append_stops_without_a_result);

fn a_non_internal_permit_is_an_invalid_request<B: ClassifiedBackend>() -> TestResult {
    let mut world = setup_classified::<B>(false)?;
    let invalid = ClassifiedProvenanceErrorV1::InvalidRequest;
    let mut external = Lender::new(&world.authority, &world.external);
    let mut stager = Stager::default();
    assert_eq!(
        run_classified(&mut world.setup, &mut stager, &mut external),
        Err(SuffixError::ClassifiedProvenance(invalid))
    );
    assert_eq!(stager.ticks(), vec![FRONTIER_TICK + 1]);
    assert_eq!(classified_head(&world)?, FIRST_TICK_HEAD);
    // An admission under that permit commits nothing either.
    let Setup {
        store,
        source,
        fixture,
        ..
    } = &mut world.setup;
    let mut coordinator = CounterfactualCoordinatorV1::new(store);
    let mut stager = DeclaringStager::new(source, Stager::default())?;
    let admitted = coordinator.admit(
        &CounterfactualAdmissionRequestV1 {
            fork: world.fork,
            fork_append_authority: CounterfactualForkAppendAuthorityV1::ClassifiedAdmission,
            ..admission_request(
                &fixture.plan,
                &fixture.profile,
                &fixture.snapshot,
                &fixture.claim,
            )
        },
        &Authority,
        source,
        &mut stager,
        &FixtureValues,
        &mut external,
    );
    assert_eq!(
        admitted.err(),
        Some(AdmissionError::ClassifiedProvenance(invalid))
    );
    let generation = coordinator.store().current_fork_generation(world.fork)?;
    assert_eq!(generation, fixture.receipt.generation());
    assert_eq!(external.calls.len(), 2);
    Ok(())
}
both_backends!(a_non_internal_permit_is_an_invalid_request);

fn a_wrongly_declared_suffix_authority_fails_closed<B: ClassifiedBackend>() -> TestResult {
    // Generic declared on a classified Fork: the store's reservation guard
    // fails the Tick, which commits nothing.
    let mut world = setup_classified::<B>(false)?;
    let mut stager = Stager::default();
    let failed = run(&mut world.setup, &mut stager)?;
    assert_eq!(failed.failure, Some(Failure::AtomicCommitFailed));
    assert_eq!(stager.ticks(), vec![FRONTIER_TICK + 1]);
    assert_eq!(classified_head(&world)?, FIRST_TICK_HEAD);

    // Classified declared on a Generic Fork, with a live session and permit.
    let mut world = setup_classified::<B>(true)?;
    let mut lender = Lender::new(&world.authority, &world.permit);
    let mut stager = Stager::default();
    assert_eq!(
        run_classified(&mut world.setup, &mut stager, &mut lender),
        Err(SuffixError::ClassifiedProvenance(
            ClassifiedProvenanceErrorV1::InvalidRequest
        ))
    );
    assert_eq!(lender.calls.len(), 1);
    assert_eq!(classified_head(&world)?, FIRST_TICK_HEAD);
    Ok(())
}
both_backends!(a_wrongly_declared_suffix_authority_fails_closed);

fn generic_forks_never_ask_the_resolver<B: RecordingBackend>() -> TestResult {
    // A bare store: no Fork admission session exists.
    let mut setup = prepare::<B>()?;
    let mut resolver = Counting::default();
    let Setup {
        store,
        source,
        fixture,
        ..
    } = &mut setup;
    let mut coordinator = CounterfactualCoordinatorV1::new(store);
    let mut stager = DeclaringStager::new(source, Stager::default())?;
    fixture.receipt = coordinator.admit(
        &admission_request(
            &fixture.plan,
            &fixture.profile,
            &fixture.snapshot,
            &fixture.claim,
        ),
        &Authority,
        source,
        &mut stager,
        &FixtureValues,
        &mut resolver,
    )?;
    let request = suffix_request(fixture);
    let run = coordinator.recompute_suffix(&request, &mut stager, &FixtureValues, &mut resolver)?;
    assert_eq!(run.failure, None);
    assert_eq!(fixture.receipt.generation().generation, 2);
    assert_eq!(resolver.calls, 0, "a Generic Fork never asks the resolver");
    Ok(())
}
both_backends!(generic_forks_never_ask_the_resolver);

fn unknown_classified_outcomes_resolve_from_the_basis<B: ClassifiedBackend>() -> TestResult {
    // Tick 13 committed but reported an unknown outcome: no result is
    // sealed, and the next call, with a fresh resolver, recovers it.
    let ClassifiedSetup {
        setup,
        authority,
        permit,
        fork,
        ..
    } = setup_classified::<Faulty<B>>(false)?;
    let mut setup = configure(setup, StoreFault::None, Interference::LandedUnknown(2))?;
    let mut lender = Lender::new(&authority, &permit);
    let mut stager = Stager::default();
    assert_eq!(
        run_classified(&mut setup, &mut stager, &mut lender),
        Err(SuffixError::TickOutcomeUnknown)
    );
    assert_eq!(stager.ticks(), vec![12, 13]);
    let store = &setup.store;
    assert_eq!(store.logical_head(fork)?.as_u64(), committed_head(13));
    let mut fresh = Lender::new(&authority, &permit);
    let mut stager = Stager::default();
    let run = run_classified(&mut setup, &mut stager, &mut fresh)?;
    assert_eq!(run.failure, None);
    assert_eq!(stager.ticks(), (14..=HORIZON_TICK).collect::<Vec<_>>());
    let expected = suffix_operation_ids(&setup.fixture, HORIZON_TICK);
    assert_classified_provenance(setup.store.host_ref(), fork, &expected)?;

    // Tick 13 did not commit and the basis proves it: a retryable failure.
    let ClassifiedSetup {
        setup,
        authority,
        permit,
        fork,
        ..
    } = setup_classified::<Faulty<B>>(false)?;
    let mut setup = configure(setup, StoreFault::None, Interference::LostUnknown(2))?;
    let mut lender = Lender::new(&authority, &permit);
    let failed = run_classified(&mut setup, &mut Stager::default(), &mut lender)?;
    assert_eq!(failed.failure, Some(Failure::AtomicCommitFailed));
    let store = &setup.store;
    assert_eq!(store.logical_head(fork)?.as_u64(), committed_head(12));
    let run = run_classified(&mut setup, &mut Stager::default(), &mut lender)?;
    assert_eq!(run.failure, None);
    Ok(())
}
both_backends!(unknown_classified_outcomes_resolve_from_the_basis);

/// The admitted creator of every classified fixture Fork: its `POC1` Owner.
const CREATOR: &str = classified::OWNER;
/// The operation ID of every fixture manifest publication.
const PUBLICATION_OPERATION: [u8; 32] = [0x5c; 32];

/// The creator's attribution-signing key and its registry snapshot.
struct Creator {
    identity: KeyIdentityV1,
    material: SigningKeyMaterial,
    registry: KeyRegistryStateV1,
}

impl Creator {
    /// Register a fresh attribution-signing key of [`CREATOR`] in `store`.
    fn register(store: &mut impl EventStore) -> TestResult<Self> {
        let (private_key, _) = generate_keypair();
        let material = SigningKeyMaterial::new(private_key);
        let identity = KeyIdentityV1::new(CREATOR, KeyRoleV1::SubjectAttributionSigning, 1);
        let mut registry = KeyRegistryStateV1::new();
        registry.register_key(KeyRegistrationV1::new(
            identity,
            material.material_digest(),
            Some(material.public_verification_key()),
        ))?;
        store.save_key_registry(&registry)?;
        Ok(Self {
            identity,
            material,
            registry,
        })
    }

    /// The publication request of `fork` at `head`.
    fn request(&self, fork: TimelineId, head: u64) -> ForkManifestPublicationRequestV1 {
        ForkManifestPublicationRequestV1 {
            operation_id: Hash::from_bytes(PUBLICATION_OPERATION),
            child_timeline_id: fork,
            expected_final_logical_head: head,
            signing_identity: self.identity,
            private_material_digest: self.material.material_digest(),
            public_verification_key: self.material.public_verification_key(),
            expected_registry: self.registry.clone(),
        }
    }

    /// Publish the manifest of `fork` at `head` and read it back.
    ///
    /// The store's producer derives the manifest from the stored provenance;
    /// the result is the manifest the trusted read accepts.
    fn publish(
        &self,
        store: &mut impl ForkManifestPublicationPortV1,
        fork: TimelineId,
        head: u64,
    ) -> TestResult<ForkReproManifestInputV1> {
        let mut signing = self.registry.clone();
        let request = self.request(fork, head);
        let receipt = store.commit_authorized(request, |held, bytes| {
            sign_for_registered_role(
                &mut signing,
                &self.material,
                held.identity(),
                &CanonicalBytes::from_vec(bytes.to_vec()),
            )
        })?;
        let committed = store.read_committed(fork, head)?;
        assert_eq!(
            committed.receipt, receipt,
            "the trusted read returns the issued receipt"
        );
        let signed = SignedForkReproManifestV1::from_canonical_cbor(&committed.outer_bytes)?;
        Ok(signed.manifest().input().clone())
    }
}

/// Assert the suffix read of `fork` through `head`.
///
/// Every Event after the cut reads back through `read_fork_event_suffix` as
/// host-internal `(0,0)`, with one `EOR1` and one `FOP1` under its `expected`
/// derived operation ID, and with no `FIA1`.
fn assert_host_internal_suffix(
    store: &(impl ForkEventProvenanceAuthorityPortV1 + EventStore),
    fork: TimelineId,
    head: u64,
    expected: &[Hash],
) -> TestResult {
    assert_classified_provenance(store, fork, expected)?;
    let internal = ForkEventClassificationV1::new(ForkEventOriginKindV1::HostInternal, false)?;
    let suffix = store.read_fork_event_suffix(fork, 0)?;
    for (origin, _, operation) in &suffix {
        let (recorded, appended) = (origin.input(), operation.input());
        assert_eq!(recorded.fork_timeline_id, fork, "the EOR1 names the Fork");
        assert_eq!(
            recorded.classification, internal,
            "every EOR1 is host-internal (0,0)"
        );
        assert_eq!(
            appended.logical_seq, recorded.logical_seq,
            "the FOP1 and the EOR1 name one Seq"
        );
        assert_eq!(
            appended.event_id, recorded.event_id,
            "the FOP1 and the EOR1 name one Event"
        );
        assert_eq!(
            appended.intervention_admission_digest, None,
            "no FOP1 binds an FIA1"
        );
    }
    let provenance: Vec<_> = suffix
        .iter()
        .map(|(origin, _, _)| (origin.input().logical_seq, origin.input().event_id))
        .collect();
    let stored: Vec<_> = store
        .read(fork, SeqRange::from_seq(Seq::from_u64(CUT_SEQ + 1)))?
        .iter()
        .map(|event| (event.seq.as_u64(), event.id))
        .collect();
    let sequences: Vec<u64> = stored.iter().map(|(seq, _)| *seq).collect();
    let committed: Vec<u64> = (CUT_SEQ + 1..=head).collect();
    assert_eq!(
        sequences, committed,
        "the Fork stores every Event through its head"
    );
    assert_eq!(
        provenance, stored,
        "every stored Event has its EOR1 and FOP1, under its own id"
    );
    Ok(())
}

/// Assert the provenance of `fork` through the suffix read and the producer.
///
/// The manifest is published at the Fork's head through the store's producer
/// and must list no Intervention.
fn assert_conformance<H>(store: &mut H, fork: TimelineId, expected: &[Hash]) -> TestResult
where
    H: EventStore + ForkEventProvenanceAuthorityPortV1 + ForkManifestPublicationPortV1,
{
    let head = store.logical_head(fork)?.as_u64();
    assert_eq!(head, committed_head(HORIZON_TICK), "the suffix completed");
    assert_host_internal_suffix(store, fork, head, expected)?;
    let creator = Creator::register(store)?;
    let manifest = creator.publish(store, fork, head)?;
    assert_eq!(manifest.fork_timeline_id, fork, "the manifest's Fork");
    assert_eq!(manifest.parent_logical_head, CUT_SEQ, "the manifest's cut");
    assert_eq!(
        manifest.final_fork_logical_head, head,
        "the manifest's final head"
    );
    assert!(
        manifest.intervention_sequences.is_empty(),
        "a host-internal suffix lists no Intervention"
    );
    Ok(())
}

fn classified_ticks_conform_to_the_suffix_read_and_manifest<B: ClassifiedBackend>() -> TestResult {
    // One `admit` with a resolver, then every later Tick.
    let mut world = setup_classified::<B>(false)?;
    let mut lender = Lender::new(&world.authority, &world.permit);
    let run = run_classified(&mut world.setup, &mut Stager::default(), &mut lender)?;
    assert_eq!(run.failure, None, "the classified suffix completes");
    let expected = suffix_operation_ids(&world.setup.fixture, HORIZON_TICK);
    let mut store = world.setup.store;
    assert_conformance(store.host(), world.fork, &expected)
}
both_backends!(classified_ticks_conform_to_the_suffix_read_and_manifest);

fn recovered_ticks_conform_to_the_suffix_read_and_manifest<B: ClassifiedBackend>() -> TestResult {
    // Tick 13 commits but reports an unknown outcome; the next call, with a
    // fresh resolver, recovers it from the basis and completes the suffix.
    let ClassifiedSetup {
        setup,
        authority,
        permit,
        fork,
        ..
    } = setup_classified::<Faulty<B>>(false)?;
    let mut setup = configure(setup, StoreFault::None, Interference::LandedUnknown(2))?;
    let mut lender = Lender::new(&authority, &permit);
    assert_eq!(
        run_classified(&mut setup, &mut Stager::default(), &mut lender),
        Err(SuffixError::TickOutcomeUnknown),
        "the landed Tick reports an unknown outcome"
    );
    let mut fresh = Lender::new(&authority, &permit);
    let run = run_classified(&mut setup, &mut Stager::default(), &mut fresh)?;
    assert_eq!(run.failure, None, "the recovered suffix completes");
    let expected = suffix_operation_ids(&setup.fixture, HORIZON_TICK);
    let mut store = setup.store;
    assert_conformance(store.host(), fork, &expected)
}
both_backends!(recovered_ticks_conform_to_the_suffix_read_and_manifest);

fn target(target_schema_id: u32, field: &str) -> InterventionTargetV1 {
    InterventionTargetV1 {
        target_schema_id,
        target_field: field.to_owned(),
    }
}

fn observed_driver(prefix: bool, kinds: &[&str]) -> DeclaredDriverObservationV1 {
    DeclaredDriverObservationV1 {
        verified_prefix_required: prefix,
        event_subscriptions: kinds.iter().copied().map(Kind::new).collect(),
    }
}

/// Two targets, a subscribing Driver, and a Driver without subscriptions.
fn admitted_observation() -> Observed {
    let targets = vec![target(1, "a"), target(2, "b")];
    let drivers = vec![
        observed_driver(false, &["society.signal"]),
        observed_driver(false, &[]),
    ];
    (targets, drivers)
}

/// [`admitted_observation`] with its targets changed by `change`.
fn with_targets(change: fn(&mut Vec<InterventionTargetV1>)) -> Observed {
    let mut observed = admitted_observation();
    change(&mut observed.0);
    observed
}

/// [`admitted_observation`] with its Drivers changed by `change`.
fn with_drivers(change: fn(&mut Vec<DeclaredDriverObservationV1>)) -> Observed {
    let mut observed = admitted_observation();
    change(&mut observed.1);
    observed
}

/// One observation per way a registry can differ from the admitted one.
fn other_observations() -> [Observed; 7] {
    [
        with_targets(|targets| targets.push(target(3, "c"))),
        with_targets(|targets| targets.truncate(1)),
        with_targets(|targets| targets.reverse()),
        with_drivers(|drivers| {
            drivers[0]
                .event_subscriptions
                .push(Kind::new("world.observation"));
        }),
        with_drivers(|drivers| drivers.push(observed_driver(false, &[]))),
        with_drivers(|drivers| drivers[0].verified_prefix_required = true),
        with_drivers(|drivers| drivers.reverse()),
    ]
}

/// A stager that declares `observed`.
fn observing(observed: &Observed) -> Stager {
    Stager {
        observed: observed.clone(),
        ..Stager::default()
    }
}

/// One bounded step of one Tick with a stager declaring `observed`, which
/// must be refused before the stager stages anything.
fn assert_mismatch<B: RecordingBackend>(setup: &mut Setup<B>, observed: &Observed) {
    let mut stager = observing(observed);
    assert_eq!(
        step(setup, &mut stager, budget_of(0)),
        Err(SuffixError::DeclaredObservationMismatch)
    );
    assert!(stager.seen.is_empty());
}

#[test]
fn a_records_form_generation_binds_the_empty_observation() -> TestResult {
    let setup = prepare::<MemoryStore>()?;
    assert_eq!(
        setup.fixture.receipt.declared_observation_digest(),
        declared_observation_digest_v1(&[], &[])
    );
    Ok(())
}

/// The persisted basis and recorded rows of the admitted generation.
fn stored_state<B: RecordingBackend>(
    setup: &Setup<B>,
) -> TestResult<(CounterfactualBasisV1, Declaration)> {
    let basis = setup.store.current_counterfactual_basis(fork_id())?;
    Ok((basis, recorded(setup)?))
}

/// Every other observation is refused before the first suffix Tick and after
/// it, and leaves the stored state as it was.
fn assert_others_refused_around_one_tick<B: RecordingBackend>(setup: &mut Setup<B>) -> TestResult {
    assert_mismatch(setup, &(Vec::new(), Vec::new()));
    assert_eq!(
        step(setup, &mut observing(&admitted_observation()), budget_of(0))?,
        resume_after(FRONTIER_TICK + 1)
    );
    let before = stored_state(setup)?;
    for other in other_observations() {
        assert_mismatch(setup, &other);
    }
    assert_eq!(stored_state(setup)?, before);
    Ok(())
}

fn a_changed_observation_is_refused_and_the_admitted_one_resumes<B: RecordingBackend>() -> TestResult
{
    let reference = reference()?;
    let admitted = admitted_observation();
    let mut setup = setup_observing::<B>(&admitted)?;
    assert_eq!(
        setup.fixture.receipt.declared_observation_digest(),
        declared_observation_digest_v1(&admitted.0, &admitted.1)
    );
    assert_others_refused_around_one_tick(&mut setup)?;
    assert_eq!(run(&mut setup, &mut observing(&admitted))?, reference);
    Ok(())
}
both_backends!(a_changed_observation_is_refused_and_the_admitted_one_resumes);

fn a_complete_or_stale_generation_still_refuses_first<B: RecordingBackend>() -> TestResult {
    let admitted = admitted_observation();
    let other = with_targets(|targets| targets.truncate(1));
    let mut setup = setup_observing::<B>(&admitted)?;
    run(&mut setup, &mut observing(&admitted))?;
    assert_mismatch(&mut setup, &other);
    let mut setup = republish(setup, ERASURE_CHANGE)?;
    assert_mismatch(&mut setup, &other);
    assert_eq!(
        run(&mut setup, &mut observing(&admitted)),
        Err(SuffixError::InvalidationConflict(
            InvalidationConflictV1::ErasureEpoch
        ))
    );
    Ok(())
}
both_backends!(a_complete_or_stale_generation_still_refuses_first);

#[test]
fn the_observation_check_precedes_every_store_read() -> TestResult {
    let setup = setup_observing::<Faulty<MemoryStore>>(&admitted_observation())?;
    let mut setup = configure(setup, StoreFault::Basis, Interference::None)?;
    assert_mismatch(&mut setup, &(Vec::new(), Vec::new()));
    Ok(())
}

#[test]
fn an_invalid_result_identity_is_reported_before_the_observation() -> TestResult {
    let mut setup = setup_observing::<MemoryStore>(&admitted_observation())?;
    let request = CounterfactualSuffixRequestV1 {
        result_id: [0; 16],
        ..suffix_request(&setup.fixture)
    };
    let mut stager = DeclaringStager::new(&setup.source, Stager::default())?;
    assert_eq!(
        CounterfactualCoordinatorV1::new(&mut setup.store).recompute_suffix(
            &request,
            &mut stager,
            &FixtureValues,
            &mut GenericForksOnlyV1
        ),
        Err(SuffixError::InvalidResultIdentity)
    );
    Ok(())
}

/// Admit a further generation of the same plan, which makes the setup's
/// receipt stale.
fn admit_again<B: RecordingBackend>(setup: &mut Setup<B>) -> TestResult {
    let mut stager = DeclaringStager::new(&setup.source, Stager::default())?;
    let request = admission_request(
        &setup.fixture.plan,
        &setup.fixture.profile,
        &setup.fixture.snapshot,
        &setup.fixture.claim,
    );
    CounterfactualCoordinatorV1::new(&mut setup.store).admit(
        &request,
        &Authority,
        &mut setup.source,
        &mut stager,
        &FixtureValues,
        &mut GenericForksOnlyV1,
    )?;
    Ok(())
}

fn the_observation_is_checked_before_the_stale_generation<B: RecordingBackend>() -> TestResult {
    let admitted = admitted_observation();
    let mut setup = setup_observing::<B>(&admitted)?;
    admit_again(&mut setup)?;
    assert_mismatch(&mut setup, &with_targets(|targets| targets.truncate(1)));
    assert_eq!(
        run(&mut setup, &mut observing(&admitted)),
        Err(SuffixError::Store(
            CounterfactualStoreErrorV1::MixedForkGeneration
        ))
    );
    Ok(())
}
both_backends!(the_observation_is_checked_before_the_stale_generation);

const OBSERVED_EVENT: &str = "agent.observed.output";

struct ObservedPlugin;

impl Plugin for ObservedPlugin {
    fn id(&self) -> PluginId {
        PluginId::from_ulid(Ulid::from(0x7201_u128))
    }

    fn name(&self) -> &'static str {
        "observed"
    }

    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: vec![Kind::new(OBSERVED_EVENT)],
            owned_entity_kinds: Vec::new(),
            has_driver: true,
            has_reducer: false,
        }
    }
}

/// A Driver with one target and the given subscriptions whose one output
/// consumes the first Intervention.
struct ObservedDriver {
    target: InterventionTargetV1,
    subscriptions: Vec<Kind>,
}

impl Driver for ObservedDriver {
    fn name(&self) -> &'static str {
        "observed"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        let output = DeclaredOutputV1 {
            draft: event_draft(OBSERVED_EVENT, vec![1]),
            direct_inputs: vec![root_input(11, INTERVENTION_A_ID)],
        };
        let step_inputs = vec![root_input(11, INTERVENTION_A_ID)];
        Ok(StepOutput::declared(step_inputs, vec![output]))
    }

    fn event_subscriptions(&self) -> &[Kind] {
        &self.subscriptions
    }

    fn intervention_targets(&self) -> Vec<InterventionTargetV1> {
        vec![self.target.clone()]
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

/// A registry of one generated Plugin whose Driver declares one `value_micro`
/// target and subscribes to `society.signal`.
fn observed_registry() -> TestResult<PluginRegistry> {
    let driver = ObservedDriver {
        target: target(0x4749_5631, "value_micro"),
        subscriptions: vec![Kind::new("society.signal")],
    };
    let mut registry = PluginRegistry::new().with_erasure_gate(open_gate());
    registry.register_generated(&ObservedPlugin, None, Some(Box::new(driver)))?;
    registry.compose_non_participant_drivers()?;
    Ok(registry)
}

/// The Fork's ancestry and the Events it inherits through the cut.
fn inherited<S: EventStore>(store: &S) -> TestResult<(Vec<TimelineMeta>, Vec<Event>)> {
    let ancestry = fork_ancestry(store, fork_id())?;
    let range = SeqRange::bounded(Seq::from_u64(1), Seq::from_u64(CUT_SEQ));
    Ok((ancestry, store.read(root_id(), range)?))
}

/// A seeded Memory store, before its generation is admitted.
fn seeded_memory() -> TestResult<(MemoryStore, Seeded)> {
    let mut store = <MemoryStore as Backend>::open()?;
    let seeded = seed(&mut store, |_| {}, &boundary_prefix()?, CUT_SEQ)?;
    Ok((store, seeded))
}

/// [`inherited`], with `registry` restored over those Events.
fn restored_inherited<S: EventStore>(
    store: &S,
    registry: &mut PluginRegistry,
) -> TestResult<(Vec<TimelineMeta>, Vec<Event>)> {
    let (ancestry, events) = inherited(store)?;
    let segment = TimelineHistorySegment::new(root_id(), Seq::from_u64(CUT_SEQ));
    registry.restore_driver_state(&[segment], &events)?;
    Ok((ancestry, events))
}

/// Admit generation 1 with the registry-backed stager over `registry`.
fn admit_registry_backed(
    registry: &mut PluginRegistry,
) -> TestResult<CounterfactualGenerationReceiptV1> {
    let (mut store, mut seeded) = seeded_memory()?;
    let (ancestry, events) = restored_inherited(&store, registry)?;
    let cut = Seq::from_u64(CUT_SEQ);
    let mut stager = RegistryBackedStagerV1::new(registry, fork_id(), ancestry, cut, events);
    let request = admission_request(
        &seeded.plan,
        &seeded.profile,
        &seeded.snapshot,
        &seeded.claim,
    );
    Ok(CounterfactualCoordinatorV1::new(&mut store).admit(
        &request,
        &Authority,
        &mut seeded.source,
        &mut stager,
        &FixtureValues,
        &mut GenericForksOnlyV1,
    )?)
}

#[test]
fn a_registry_backed_admission_binds_the_declared_observation() -> TestResult {
    let receipt = admit_registry_backed(&mut observed_registry()?)?;
    let preimage = [
        &b"PiglorOS.DeclaredObservation.v1\0"[..],
        b"\x82\x81\x82\x1a\x47\x49\x56\x31\x6bvalue_micro",
        b"\x81\x82\xf4\x81\x6esociety.signal",
    ]
    .concat();
    assert_eq!(
        receipt.declared_observation_digest().as_bytes(),
        blake3::hash(&preimage).as_bytes()
    );
    Ok(())
}

/// A registry whose two Drivers, registered in `fields` order, differ only in
/// the field each targets.
fn ordered_registry(fields: [&str; 2]) -> TestResult<PluginRegistry> {
    let mut registry = PluginRegistry::new();
    for field in fields {
        registry.register_driver(Box::new(ObservedDriver {
            target: target(1, field),
            subscriptions: Vec::new(),
        }))?;
    }
    Ok(registry)
}

#[test]
fn reordering_the_registration_of_two_drivers_is_refused() -> TestResult {
    let admitted = ordered_registry(["a", "b"])?;
    let observed = (
        admitted.declared_intervention_targets(),
        admitted.declared_driver_observations(),
    );
    let mut setup = setup_observing::<MemoryStore>(&observed)?;
    let mut reordered = ordered_registry(["b", "a"])?;
    assert_eq!(reordered.declared_driver_observations(), observed.1);
    let mut stager =
        RegistryBackedStagerV1::new(&mut reordered, fork_id(), Vec::new(), Seq::ZERO, Vec::new());
    assert_eq!(
        CounterfactualCoordinatorV1::new(&mut setup.store).recompute_suffix_step(
            &suffix_request(&setup.fixture),
            budget_of(0),
            &mut stager,
            &FixtureValues,
            &mut GenericForksOnlyV1,
            &mut CounterfactualSuffixKeptV1::default(),
        ),
        Err(SuffixError::DeclaredObservationMismatch)
    );
    assert_eq!(head(&setup)?, FIRST_TICK_HEAD);
    Ok(())
}

fn a_classified_suffix_refuses_a_changed_observation<B: ClassifiedBackend>() -> TestResult {
    let admitted = admitted_observation();
    let (mut world, stager) = setup_classified_with::<B, _, _>(false, NO_EDIT, |_, _, source| {
        DeclaringStager::new(source, observing(&admitted_observation()))
    })?;
    world.setup.declared = stager.declarations;
    let mut lender = Lender::new(&world.authority, &world.permit);
    let mut changed = observing(&with_targets(|targets| targets.push(target(3, "c"))));
    assert_eq!(
        run_classified(&mut world.setup, &mut changed, &mut lender),
        Err(SuffixError::DeclaredObservationMismatch)
    );
    assert!(changed.seen.is_empty());
    assert!(lender.calls.is_empty());
    let run = run_classified(&mut world.setup, &mut observing(&admitted), &mut lender)?;
    assert_eq!(run.failure, None);
    assert_eq!(
        decoded_checkpoints(&run)?,
        expected_checkpoints(&world.setup.fixture, HORIZON_TICK)?
    );
    Ok(())
}
both_backends!(a_classified_suffix_refuses_a_changed_observation);

#[test]
fn every_error_has_a_distinct_safe_message() {
    let errors = [
        SuffixError::Plan(CounterfactualPlanContractErrorV1::DigestMismatch),
        SuffixError::SuffixTooLong,
        SuffixError::PlanMismatch,
        SuffixError::RecoveryMismatch,
        SuffixError::InvalidationConflict(InvalidationConflictV1::TrustEpoch),
        SuffixError::ArtifactEncoding,
        STORAGE,
        SuffixError::InvalidResultIdentity,
        SuffixError::TickOutcomeUnknown,
        SuffixError::CommittedHeadMismatch,
        SuffixError::ParentCutNotFound,
        SuffixError::ClassifiedProvenance(ClassifiedProvenanceErrorV1::InvalidRequest),
        SuffixError::DeclaredObservationMismatch,
    ];
    let messages: std::collections::BTreeSet<String> =
        errors.iter().map(ToString::to_string).collect();
    assert_eq!(messages.len(), errors.len());
    assert!(messages.iter().all(|message| !message.is_empty()));
    let with_source = [0, 6, 11];
    for (position, error) in errors.iter().enumerate() {
        assert_eq!(error.source().is_some(), with_source.contains(&position));
    }
}

const STEP_OWNER: &str = "factual";
const LATE_OWNER: &str = "late";
const POLICY_IDENTITY: [u8; 32] = [0x44; 32];

/// The declared steps of one Tick.
type Shape = Box<dyn Fn(u64) -> Vec<CounterfactualDeclaredStepV1>>;

/// Stages the declared steps `shape` gives for each Tick, and records what the
/// base [`Stager`] would have seen.
struct StepsStager {
    inner: Stager,
    shape: Shape,
}

impl CounterfactualDeclaringTickStagerV1 for StepsStager {
    fn stage_tick_with_dependencies(
        &mut self,
        inputs: &CounterfactualTickInputsV1<'_>,
    ) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1> {
        self.inner.stage_tick(inputs)?;
        Ok(CounterfactualStagedTickV1 {
            drafts: Vec::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            steps: (self.shape)(inputs.tick()),
        })
    }

    fn declared_observation(&self) -> DeclaredObservationV1 {
        DeclaredObservationV1 {
            intervention_targets: self.inner.observed.0.clone(),
            driver_observations: self.inner.observed.1.clone(),
        }
    }
}

/// A seeded store whose first Tick is declared as `shape` gives it.
fn prepare_steps<B: RecordingBackend>(shape: Shape) -> TestResult<Setup<B>> {
    let mut store = B::open()?;
    let Seeded {
        plan,
        profile,
        snapshot,
        claim,
        facts,
        mut source,
    } = seed(&mut store, |_| {}, &boundary_prefix()?, CUT_SEQ)?;
    let mut stager = StepsStager {
        inner: Stager::default(),
        shape,
    };
    let receipt = CounterfactualCoordinatorV1::new(&mut store).admit(
        &admission_request(&plan, &profile, &snapshot, &claim),
        &Authority,
        &mut source,
        &mut stager,
        &FixtureValues,
        &mut GenericForksOnlyV1,
    )?;
    Ok(Setup {
        store,
        source,
        fixture: Fixture {
            plan,
            profile,
            snapshot,
            claim,
            facts,
            receipt,
        },
        declared: BTreeMap::new(),
    })
}

fn run_steps_with<B: RecordingBackend>(
    setup: &mut Setup<B>,
    inner: Stager,
    shape: Shape,
) -> Suffix {
    let mut stager = StepsStager { inner, shape };
    CounterfactualCoordinatorV1::new(&mut setup.store).recompute_suffix(
        &suffix_request(&setup.fixture),
        &mut stager,
        &FixtureValues,
        &mut GenericForksOnlyV1,
    )
}

fn run_steps<B: RecordingBackend>(setup: &mut Setup<B>, shape: Shape) -> Suffix {
    run_steps_with(setup, Stager::default(), shape)
}

const fn event_input(seq: u64) -> DirectInputRefV1 {
    DirectInputRefV1::CommittedEvent {
        seq: Seq::from_u64(seq),
    }
}

fn root_input(effective_tick: u64, id: [u8; 16]) -> DirectInputRefV1 {
    let digest = intervention(effective_tick, id)
        .digest()
        .unwrap_or_default();
    DirectInputRefV1::NodeDigest {
        digest: Hash::from_bytes(digest),
    }
}

/// The Tick's two Events as outputs, the first one declaring `first_inputs`.
fn tick_outputs(tick: u64, first_inputs: &[DirectInputRefV1]) -> Vec<DeclaredOutputV1> {
    tick_drafts(tick)
        .into_iter()
        .enumerate()
        .map(|(index, draft)| DeclaredOutputV1 {
            draft,
            direct_inputs: if index == 0 {
                first_inputs.to_vec()
            } else {
                Vec::new()
            },
        })
        .collect()
}

fn declared_step(
    owner: &str,
    position: u32,
    step_inputs: Vec<DirectInputRefV1>,
    outputs: Vec<DeclaredOutputV1>,
) -> CounterfactualDeclaredStepV1 {
    CounterfactualDeclaredStepV1 {
        owner: FactualOwnerIdV1::new(owner.to_owned()),
        scheduler_position: position,
        policy_identity: Hash::from_bytes(POLICY_IDENTITY),
        output_authorities: vec![OutputAuthorityV1::Authoritative; outputs.len()],
        output: StepOutput {
            step_inputs,
            outputs,
        },
    }
}

/// The Interventions a Tick records: Tick 11's and Tick 13's ride their own
/// Tick, and Tick 14 also reads Tick 13's, which then rode an earlier record.
fn roots_at(tick: u64) -> Vec<DirectInputRefV1> {
    let first = root_input(11, INTERVENTION_A_ID);
    let second = root_input(13, INTERVENTION_B_ID);
    match tick {
        11 => vec![first],
        13 | 14 => vec![second],
        _ => Vec::new(),
    }
}

/// One step per Tick that reads the last Event of the Tick before it.
fn plain_steps(tick: u64) -> Vec<CounterfactualDeclaredStepV1> {
    let previous = if tick >= 13 {
        vec![event_input(tick_seq(tick - 1))]
    } else {
        Vec::new()
    };
    vec![declared_step(
        STEP_OWNER,
        1,
        previous,
        tick_outputs(tick, &roots_at(tick)),
    )]
}

/// [`plain_steps`], and on Ticks 11 and 12 a second Driver that has no
/// inherited step node and records no output.
fn chained_steps(tick: u64) -> Vec<CounterfactualDeclaredStepV1> {
    let mut steps = plain_steps(tick);
    if (11..=12).contains(&tick) {
        let inputs = if tick == 11 {
            vec![root_input(11, INTERVENTION_A_ID)]
        } else {
            Vec::new()
        };
        steps.push(declared_step(LATE_OWNER, 2, inputs, Vec::new()));
    }
    steps
}

/// A node of the recorded generation by its coordinate.
fn recorded_node(
    nodes: &[DependencyNodeRecordV1],
    key: (u64, &str, u32),
) -> TestResult<DependencyNodeRecordV1> {
    nodes
        .iter()
        .find(|node| {
            let at = node.coordinate();
            (at.tick(), at.owner_id(), at.output_ordinal()) == key
        })
        .cloned()
        .ok_or_else(|| "the node is not recorded".into())
}

const fn artifact(node: &DependencyNodeRecordV1) -> Hash {
    node.coordinate().artifact_digest()
}

fn declared_steps_recompute_the_suffix_through_the_carry<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    let mut setup = prepare_steps::<B>(Box::new(chained_steps))?;
    let run = run_steps(&mut setup, Box::new(chained_steps))?;
    assert_eq!(run.failure, None);
    assert_eq!(run, reference);
    assert_eq!(head(&setup)?, committed_head(HORIZON_TICK));

    // Each owner's step of Tick 12 reads its step of Tick 11, which the
    // first call committed; the second Driver has no inherited step node.
    let (nodes, edges) = recorded(&setup)?;
    for owner in [STEP_OWNER, LATE_OWNER] {
        let before = artifact(&recorded_node(&nodes, (11, owner, 0))?);
        let step = recorded_node(&nodes, (12, owner, 0))?;
        assert!(step.input_digests().contains(&before), "{owner}");
        let linked = edges.iter().any(|edge| {
            edge.consumer().tick() == 12
                && edge.consumer().owner_id() == owner
                && edge.source_digest() == before
        });
        assert!(linked, "{owner}");
    }
    Ok(())
}
both_backends!(declared_steps_recompute_the_suffix_through_the_carry);

fn a_resumed_run_records_what_an_uninterrupted_run_records<B: RecordingBackend>() -> TestResult {
    let mut whole = prepare_steps::<B>(Box::new(chained_steps))?;
    let finished = run_steps(&mut whole, Box::new(chained_steps))?;
    let expected = recorded(&whole)?;

    let mut crashed = prepare_steps::<B>(Box::new(chained_steps))?;
    let stopped = run_steps_with(
        &mut crashed,
        Stager::failing(15, Fault::Error),
        Box::new(chained_steps),
    )?;
    assert_eq!(stopped.failure, Some(Failure::PluginFailure));
    let mut restarted = reopen(crashed, |_| Ok(()))?;
    let resumed = run_steps(&mut restarted, Box::new(chained_steps))?;
    assert_eq!(resumed, finished);
    assert_eq!(recorded(&restarted)?, expected);
    Ok(())
}
both_backends!(a_resumed_run_records_what_an_uninterrupted_run_records);

fn a_node_digest_resolves_through_the_rebuilt_carry<B: RecordingBackend>() -> TestResult {
    let mut setup = prepare_steps::<B>(Box::new(chained_steps))?;
    let stopped = run_steps_with(
        &mut setup,
        Stager::failing(15, Fault::Error),
        Box::new(chained_steps),
    )?;
    assert_eq!(stopped.failure, Some(Failure::PluginFailure));
    let (nodes, _) = recorded(&setup)?;
    let earlier = artifact(&recorded_node(&nodes, (14, STEP_OWNER, 1))?);
    let reading: Shape = Box::new(move |tick| {
        let mut steps = chained_steps(tick);
        if tick == 15 {
            let first = &mut steps[0].output.outputs[0];
            first.direct_inputs = vec![DirectInputRefV1::NodeDigest { digest: earlier }];
        }
        steps
    });
    let run = run_steps(&mut setup, reading)?;
    assert_eq!(run.failure, None);
    let (nodes, _) = recorded(&setup)?;
    let output = recorded_node(&nodes, (15, STEP_OWNER, 1))?;
    assert!(output.input_digests().contains(&earlier));
    Ok(())
}
both_backends!(a_node_digest_resolves_through_the_rebuilt_carry);

/// [`chained_steps`] at every Tick, followed on Tick 11 by `WIDE` further
/// Drivers that each read the Intervention.
fn wide_steps(tick: u64) -> Vec<CounterfactualDeclaredStepV1> {
    let mut steps = chained_steps(tick);
    if tick == 11 {
        let root = root_input(11, INTERVENTION_A_ID);
        steps.extend(
            (0..WIDE).map(|index| declared_step(&tail_owner(index), 3, vec![root], Vec::new())),
        );
    }
    steps
}

/// More step nodes than one page of dependency rows holds.
const WIDE: usize = MAX_DEPENDENCY_PAGE_ROWS_V1 + 6;

fn tail_owner(index: usize) -> String {
    format!("p{index:05}")
}

/// [`chained_steps`], and on Tick 12 the last Driver of [`wide_steps`] stepping
/// again with no declared input: under `Reject` it is only accepted when its
/// previous step node is found.
fn tail_steps(tick: u64) -> Vec<CounterfactualDeclaredStepV1> {
    let mut steps = chained_steps(tick);
    if tick == 12 {
        steps.push(declared_step(
            &tail_owner(WIDE - 1),
            3,
            Vec::new(),
            Vec::new(),
        ));
    }
    steps
}

fn a_generation_wider_than_a_page_is_rebuilt<B: RecordingBackend>() -> TestResult {
    let reference = reference()?;
    let mut setup = prepare_steps::<B>(Box::new(wide_steps))?;
    let run = run_steps(&mut setup, Box::new(tail_steps))?;
    assert_eq!(run.failure, None);
    assert_eq!(run, reference);
    let (nodes, _) = recorded(&setup)?;
    assert!(
        nodes.len() > MAX_DEPENDENCY_PAGE_ROWS_V1,
        "{} nodes",
        nodes.len()
    );

    // The tail Driver's step node of Tick 11 lies on the second page.
    let owner = tail_owner(WIDE - 1);
    let before = artifact(&recorded_node(&nodes, (11, &owner, 0))?);
    let step = recorded_node(&nodes, (12, &owner, 0))?;
    assert_eq!(step.input_digests(), [before]);
    Ok(())
}
both_backends!(a_generation_wider_than_a_page_is_rebuilt);

/// [`chained_steps`], and on Tick 12 a new Driver that reads `input`.
fn reading_steps(input: DirectInputRefV1) -> Shape {
    Box::new(move |tick| {
        let mut steps = chained_steps(tick);
        if tick == 12 {
            steps.push(declared_step("fresh", 3, vec![input], Vec::new()));
        }
        steps
    })
}

fn assert_nothing_committed<B: Backend>(setup: &Setup<B>) -> TestResult {
    assert_eq!(head(setup)?, FIRST_TICK_HEAD);
    Ok(())
}

fn a_failed_staging_read_is_a_store_error_and_commits_nothing<B: RecordingBackend>() -> TestResult {
    let unknown = DirectInputRefV1::NodeDigest {
        digest: Hash::from_bytes([0xee; 32]),
    };
    let cases = [
        (StoreFault::StepNodeRead, unknown),
        (StoreFault::EventNodesRead, event_input(1)),
        (StoreFault::DigestNodesRead, unknown),
    ];
    for (fault, input) in cases {
        let setup = prepare_steps::<Faulty<B>>(reading_steps(input))?;
        let mut setup = configure(setup, fault, Interference::None)?;
        let run = run_steps(&mut setup, reading_steps(input));
        assert_eq!(run, Err(STORAGE), "{fault:?}");
        assert_nothing_committed(&setup)?;
    }
    Ok(())
}
both_backends!(a_failed_staging_read_is_a_store_error_and_commits_nothing);

fn a_failed_carry_rebuild_is_a_store_error_and_commits_nothing<B: RecordingBackend>() -> TestResult
{
    for fault in [
        StoreFault::DependencyNodesRead,
        StoreFault::DependencyEdgesRead,
    ] {
        let setup = prepare_steps::<Faulty<B>>(Box::new(chained_steps))?;
        let mut setup = configure(setup, fault, Interference::None)?;
        let run = run_steps(&mut setup, Box::new(chained_steps));
        assert_eq!(run, Err(STORAGE), "{fault:?}");
        assert_nothing_committed(&setup)?;
    }
    Ok(())
}
both_backends!(a_failed_carry_rebuild_is_a_store_error_and_commits_nothing);

fn policy_shape(policy: [u8; 32]) -> Shape {
    Box::new(move |tick| {
        let mut steps = chained_steps(tick);
        for step in &mut steps {
            step.policy_identity = Hash::from_bytes(policy);
        }
        steps
    })
}

fn a_step_node_binds_the_declared_policy_identity<B: RecordingBackend>() -> TestResult {
    let mut digests = Vec::new();
    for policy in [POLICY_IDENTITY, [0x45; 32], POLICY_IDENTITY] {
        let setup = prepare_steps::<B>(policy_shape(policy))?;
        let (nodes, _) = recorded(&setup)?;
        digests.push(artifact(&recorded_node(&nodes, (11, STEP_OWNER, 0))?));
    }
    assert_eq!(digests[0], digests[2]);
    assert_ne!(digests[0], digests[1]);
    Ok(())
}
both_backends!(a_step_node_binds_the_declared_policy_identity);

/// [`plain_steps`], except that Tick 12 reads an Event that does not exist.
fn undeclarable_steps(tick: u64) -> Vec<CounterfactualDeclaredStepV1> {
    if tick == 12 {
        vec![declared_step(
            STEP_OWNER,
            1,
            vec![event_input(1_000)],
            tick_outputs(tick, &[]),
        )]
    } else {
        plain_steps(tick)
    }
}

/// [`plain_steps`], plus a second Driver on Tick 12 that declares no input.
fn orphan_steps(tick: u64) -> Vec<CounterfactualDeclaredStepV1> {
    let mut steps = plain_steps(tick);
    if tick == 12 {
        let output = DeclaredOutputV1 {
            draft: event_draft("counterfactual.world", vec![9]),
            direct_inputs: Vec::new(),
        };
        steps.push(declared_step("orphan", 2, Vec::new(), vec![output]));
    }
    steps
}

/// [`orphan_steps`] whose first Driver also reads an Event that does not
/// exist.
fn orphan_and_undeclarable_steps(tick: u64) -> Vec<CounterfactualDeclaredStepV1> {
    let mut steps = orphan_steps(tick);
    if tick == 12 {
        steps[0].output.step_inputs = vec![event_input(1_000)];
    }
    steps
}

/// [`plain_steps`], except that Tick 13 does not read the Intervention that
/// rides it.
fn unconsumed_steps(tick: u64) -> Vec<CounterfactualDeclaredStepV1> {
    if tick == 13 {
        vec![declared_step(
            STEP_OWNER,
            1,
            vec![event_input(tick_seq(12))],
            tick_outputs(tick, &[]),
        )]
    } else {
        plain_steps(tick)
    }
}

/// [`plain_steps`], except that Tick 12 declares its step at position zero.
fn misplaced_steps(tick: u64) -> Vec<CounterfactualDeclaredStepV1> {
    let mut steps = plain_steps(tick);
    if tick == 12 {
        steps[0].scheduler_position = 0;
    }
    steps
}

type FailureCase = (fn(u64) -> Vec<CounterfactualDeclaredStepV1>, Failure, u64);

fn failure_cases() -> [FailureCase; 4] {
    [
        (
            undeclarable_steps,
            Failure::DriverDeclarationRejected(FactualDependencyErrorV1::UndeclarableInput),
            12,
        ),
        (
            orphan_and_undeclarable_steps,
            Failure::DriverDeclarationRejected(FactualDependencyErrorV1::UndeclarableInput),
            12,
        ),
        (unconsumed_steps, Failure::FrontierBindingMismatch, 13),
        (
            misplaced_steps,
            Failure::DependencyDeclarationRejected(DependencyError::FieldOutOfBounds),
            12,
        ),
    ]
}

fn a_refused_declaration_fails_the_tick_as_a_plugin_failure<B: RecordingBackend>() -> TestResult {
    for (shape, failure, tick) in failure_cases() {
        let mut setup = prepare::<B>()?;
        let run = run_steps(&mut setup, Box::new(shape))?;
        let code = CounterfactualTerminalErrorCodeV1::PluginFailure;
        assert_failed_at(&setup, &run, failure, code, tick)?;
    }
    Ok(())
}
both_backends!(a_refused_declaration_fails_the_tick_as_a_plugin_failure);

/// The failure of a run that was refused at the input-free step of
/// [`orphan_steps`].
fn input_free_failure(run: &CounterfactualSuffixRunV1) -> TestResult<Failure> {
    let Some(failure) = run.failure.clone() else {
        return Err("the run did not fail".into());
    };
    let Failure::DependencyGraphIncomplete(edge) = &failure else {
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
        (12, 2, "orphan", 0)
    );
    Ok(failure)
}

fn reject_fails_an_input_free_step_and_the_fallback_records_it<B: RecordingBackend>() -> TestResult
{
    let mut setup = prepare::<B>()?;
    let run = run_steps(&mut setup, Box::new(orphan_steps))?;
    let failure = input_free_failure(&run)?;
    assert_failed_at(
        &setup,
        &run,
        failure,
        CounterfactualTerminalErrorCodeV1::DependencyGraphIncomplete,
        12,
    )?;

    let mut fallback = setup_in(B::open()?, |plan| {
        plan.unknown_edge_policy = UnknownEdgePolicyV1::FullSuffixFromCut;
    })?;
    let run = run_steps(&mut fallback, Box::new(orphan_steps))?;
    assert_eq!(run.failure, None);
    assert_eq!(head(&fallback)?, committed_head(HORIZON_TICK) + 1);
    Ok(())
}
both_backends!(reject_fails_an_input_free_step_and_the_fallback_records_it);

fn declared_steps_recompute_a_classified_suffix<B: ClassifiedBackend>() -> TestResult {
    let mut world = setup_classified::<B>(false)?;
    let mut lender = Lender::new(&world.authority, &world.permit);
    let request = CounterfactualSuffixRequestV1 {
        fork_append_authority: CounterfactualForkAppendAuthorityV1::ClassifiedAdmission,
        ..suffix_request(&world.setup.fixture)
    };
    let mut stager = StepsStager {
        inner: Stager::default(),
        shape: Box::new(plain_steps),
    };
    let run = CounterfactualCoordinatorV1::new(&mut world.setup.store).recompute_suffix(
        &request,
        &mut stager,
        &FixtureValues,
        &mut lender,
    )?;
    assert_eq!(run.failure, None);
    assert_eq!(classified_head(&world)?, committed_head(HORIZON_TICK));
    Ok(())
}
both_backends!(declared_steps_recompute_a_classified_suffix);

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

const fn append_authority(generic: bool) -> CounterfactualForkAppendAuthorityV1 {
    if generic {
        CounterfactualForkAppendAuthorityV1::Generic
    } else {
        CounterfactualForkAppendAuthorityV1::ClassifiedAdmission
    }
}

/// A world whose first Tick was admitted as the declared steps `shape` gives
/// it, under the plan `edit` changes.
fn steps_world_with<B: ClassifiedBackend>(
    generic: bool,
    edit: fn(&mut CounterfactualPlanV1),
    shape: Shape,
) -> TestResult<ClassifiedSetup<B>> {
    let (world, _) = setup_classified_with::<B, _, _>(generic, edit, |_, _, _| {
        Ok(StepsStager {
            inner: Stager::default(),
            shape,
        })
    })?;
    Ok(world)
}

fn steps_world<B: ClassifiedBackend>(
    generic: bool,
    shape: Shape,
) -> TestResult<ClassifiedSetup<B>> {
    steps_world_with(generic, NO_EDIT, shape)
}

/// Recompute the suffix of the world's Fork as `shape` declares each Tick.
fn run_steps_in<B: ClassifiedBackend>(
    world: &mut ClassifiedSetup<B>,
    generic: bool,
    inner: Stager,
    shape: Shape,
) -> Suffix {
    let mut lender = Lender::new(&world.authority, &world.permit);
    let request = CounterfactualSuffixRequestV1 {
        fork_append_authority: append_authority(generic),
        ..suffix_request(&world.setup.fixture)
    };
    let mut stager = StepsStager { inner, shape };
    CounterfactualCoordinatorV1::new(&mut world.setup.store).recompute_suffix(
        &request,
        &mut stager,
        &FixtureValues,
        &mut lender,
    )
}

/// A new coordinator over the world's store.
fn restart<B: Backend>(world: ClassifiedSetup<B>) -> TestResult<ClassifiedSetup<B>> {
    Ok(ClassifiedSetup {
        setup: reopen(world.setup, |_| Ok(()))?,
        ..world
    })
}

fn configure_world<B: Backend>(
    world: ClassifiedSetup<Faulty<B>>,
    fault: StoreFault,
    interference: Interference,
) -> TestResult<ClassifiedSetup<Faulty<B>>> {
    Ok(ClassifiedSetup {
        setup: configure(world.setup, fault, interference)?,
        ..world
    })
}

fn faulty_world<B: ClassifiedBackend>(
    generic: bool,
    interference: Interference,
) -> TestResult<ClassifiedSetup<Faulty<B>>> {
    let world = steps_world::<Faulty<B>>(generic, Box::new(chained_steps))?;
    configure_world(world, StoreFault::None, interference)
}

/// Assert the generation records Ticks through `tick` and the Fork holds the
/// Events of exactly those Ticks.
fn assert_atomic_through<B: ClassifiedBackend>(
    world: &ClassifiedSetup<B>,
    tick: u64,
) -> TestResult {
    let (nodes, _) = recorded(&world.setup)?;
    let newest = nodes.iter().map(|node| node.coordinate().tick()).max();
    assert_eq!(newest, Some(tick));
    assert_eq!(classified_head(world)?, committed_head(tick));
    Ok(())
}

/// A world admitted and recomputed to the horizon in one run.
fn whole_world<B: ClassifiedBackend>(generic: bool) -> TestResult<ClassifiedSetup<B>> {
    let mut world = steps_world::<B>(generic, Box::new(chained_steps))?;
    let run = run_steps_in(
        &mut world,
        generic,
        Stager::default(),
        Box::new(chained_steps),
    )?;
    assert_eq!(run.failure, None);
    Ok(world)
}

/// A world admitted and recomputed until Tick 15 fails to stage.
fn crashed_world<B: ClassifiedBackend>(generic: bool) -> TestResult<ClassifiedSetup<B>> {
    let mut world = steps_world::<B>(generic, Box::new(chained_steps))?;
    let crashing = Stager::failing(15, Fault::Error);
    let stopped = run_steps_in(&mut world, generic, crashing, Box::new(chained_steps))?;
    assert_eq!(stopped.failure, Some(Failure::PluginFailure));
    Ok(world)
}

/// A crashed world finished by a new coordinator.
fn resumed_world<B: ClassifiedBackend>(generic: bool) -> TestResult<ClassifiedSetup<B>> {
    let mut world = restart(crashed_world::<B>(generic)?)?;
    let run = run_steps_in(
        &mut world,
        generic,
        Stager::default(),
        Box::new(chained_steps),
    )?;
    assert_eq!(run.failure, None);
    Ok(world)
}

/// The frontier and the validated graph `pos-time` derives from the recorded
/// generation alone.
fn derive_recorded<B: RecordingBackend>(
    setup: Setup<B>,
) -> TestResult<(
    CounterfactualFrontierDerivationV1,
    ValidatedDependencyGraphV1,
)> {
    let Setup { store, fixture, .. } = setup;
    let generation = fixture.receipt.generation();
    let mut source = RecordedFrontierSourceV1::new(store, generation, BOUNDS);
    let graph = source.recorded_graph(&fixture.plan)?;
    let derived = source.derive_frontier(&fixture.plan, FRONTIER_ID, PROVENANCE)?;
    Ok((derived, graph))
}

fn an_input_free_step_is_refused_under_reject_on_every_route<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let mut world = steps_world::<B>(generic, Box::new(plain_steps))?;
    let run = run_steps_in(
        &mut world,
        generic,
        Stager::default(),
        Box::new(orphan_steps),
    )?;
    let failure = input_free_failure(&run)?;
    let code = CounterfactualTerminalErrorCodeV1::DependencyGraphIncomplete;
    assert_failed_at(&world.setup, &run, failure, code, 12)
}
every_route!(an_input_free_step_is_refused_under_reject_on_every_route);

const FALLBACK_PLAN: fn(&mut CounterfactualPlanV1) =
    |plan| plan.unknown_edge_policy = UnknownEdgePolicyV1::FullSuffixFromCut;

fn an_input_free_step_is_recorded_under_the_fallback_on_every_route<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let mut world = steps_world_with::<B>(generic, FALLBACK_PLAN, Box::new(plain_steps))?;
    let run = run_steps_in(
        &mut world,
        generic,
        Stager::default(),
        Box::new(orphan_steps),
    )?;
    assert_eq!(run.failure, None);
    assert_fallback_recorded(world)
}
every_route!(an_input_free_step_is_recorded_under_the_fallback_on_every_route);

/// Assert the orphan step was recorded with the Tick's Events, and that the
/// recorded graph falls back to the full suffix from the cut with that step
/// node as its only unknown edge.
fn assert_fallback_recorded<B: ClassifiedBackend>(world: ClassifiedSetup<B>) -> TestResult {
    assert_eq!(classified_head(&world)?, committed_head(HORIZON_TICK) + 1);
    let (derived, graph) = derive_recorded(world.setup)?;
    assert_eq!(derived.frontier.global_frontier_tick, FIRST_TICK);
    let unknown: Vec<_> = graph
        .unknown_edge_coordinates()
        .iter()
        .map(|edge| {
            let node = &edge.consumer;
            let key = (node.tick, node.scheduler_position, node.owner_id.as_str());
            (key, node.output_ordinal, edge.missing_source_digest)
        })
        .collect();
    assert_eq!(unknown, [((12, 2, "orphan"), 0, None)]);
    Ok(())
}

/// Whether an edge links the step node of the owner at the Tick to `source`.
fn chained(edges: &[DependencyEdgeRecordV1], key: (u64, &str), source: Hash) -> bool {
    edges.iter().any(|edge| {
        let consumer = edge.consumer();
        (
            consumer.tick(),
            consumer.owner_id(),
            consumer.output_ordinal(),
        ) == (key.0, key.1, 0)
            && edge.source_digest() == source
    })
}

/// Assert each step node of the owner over `ticks` inputs, and has an edge
/// from, the owner's step node of the Tick before.
fn assert_chain(rows: &Declaration, owner: &str, ticks: RangeInclusive<u64>) -> TestResult {
    let (nodes, edges) = rows;
    for tick in ticks {
        let before = artifact(&recorded_node(nodes, (tick - 1, owner, 0))?);
        let step = recorded_node(nodes, (tick, owner, 0))?;
        assert!(step.input_digests().contains(&before), "{owner} {tick}");
        assert!(chained(edges, (tick, owner), before), "{owner} {tick}");
    }
    Ok(())
}

/// Assert the first step of the owner with an inherited step node links to it.
fn assert_inherited_step(rows: &Declaration) -> TestResult {
    let (nodes, edges) = rows;
    let inherited = Hash::from_bytes([u8::try_from(PARENT_CUT_TICK)?; 32]);
    let step = recorded_node(nodes, (FRONTIER_TICK, STEP_OWNER, 0))?;
    assert!(step.input_digests().contains(&inherited));
    assert!(chained(edges, (FRONTIER_TICK, STEP_OWNER), inherited));
    Ok(())
}

/// Assert every step node chains to the owner's step node before it, from the
/// first Tick, which `admit` committed, through the horizon.
fn assert_step_chains(rows: &Declaration) -> TestResult {
    assert_chain(rows, STEP_OWNER, FRONTIER_TICK + 1..=HORIZON_TICK)?;
    assert_chain(rows, LATE_OWNER, 12..=12)?;
    assert_inherited_step(rows)
}

/// Assert an edge out of a root carries the Intervention's consent decision,
/// every other edge carries the plan digest, and there are four root edges.
fn assert_plan_authorizations(graph: &ValidatedDependencyGraphV1, plan: &CounterfactualPlanV1) {
    let mut from_roots = 0;
    for edge in graph.edges() {
        let from_root = edge.dependency_class == DependencyClassV1::InterventionAssigned;
        let expected = if from_root {
            CONSENT_DECISION
        } else {
            plan.plan_digest
        };
        assert_eq!(edge.authorization_digest, expected, "{:?}", edge.consumer);
        from_roots += usize::from(from_root);
    }
    assert_eq!(from_roots, 4);
    assert!(graph.unknown_edge_coordinates().is_empty());
}

fn the_reject_frontier_accepts_the_recorded_steps_graph<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let world = resumed_world::<B>(generic)?;
    assert_step_chains(&recorded(&world.setup)?)?;
    let plan = world.setup.fixture.plan.clone();
    let (derived, graph) = derive_recorded(world.setup)?;
    assert_eq!(derived.frontier.global_frontier_tick, FRONTIER_TICK);
    assert_plan_authorizations(&graph, &plan);
    Ok(())
}
every_route!(the_reject_frontier_accepts_the_recorded_steps_graph);

type NodeKey = (u64, u32, String, u32);
/// An input a record names: the node of the generation it is, or the digest of
/// a node outside the generation.
type Cause = Result<NodeKey, [u8; 32]>;
type Structure = (Vec<(NodeKey, Vec<Cause>)>, Vec<(NodeKey, Cause)>);

fn node_key(coordinate: &DependencyNodeCoordinateV1) -> NodeKey {
    (
        coordinate.tick(),
        coordinate.scheduler_position(),
        coordinate.owner_id().to_owned(),
        coordinate.output_ordinal(),
    )
}

/// What a generation records, with every digest of its own nodes replaced by
/// the position of the node: worlds with other Fork identities share it.
fn structure(rows: &Declaration) -> Structure {
    let (nodes, edges) = rows;
    let keys: BTreeMap<[u8; 32], NodeKey> = nodes
        .iter()
        .map(|node| {
            let at = node.coordinate();
            (*at.artifact_digest().as_bytes(), node_key(at))
        })
        .collect();
    let recorded_nodes: Vec<(NodeKey, Vec<Cause>)> = nodes
        .iter()
        .map(|node| {
            let inputs = node.input_digests().iter();
            let causes: Vec<Cause> = inputs.map(|digest| cause(&keys, *digest)).collect();
            (node_key(node.coordinate()), sorted(causes))
        })
        .collect();
    let recorded_edges: Vec<(NodeKey, Cause)> = edges
        .iter()
        .map(|edge| {
            (
                node_key(edge.consumer()),
                cause(&keys, edge.source_digest()),
            )
        })
        .collect();
    (sorted(recorded_nodes), sorted(recorded_edges))
}

/// `rows` sorted, so lists compare equal across worlds whose digests order
/// differently.
fn sorted<T: Ord>(mut rows: Vec<T>) -> Vec<T> {
    rows.sort();
    rows
}

fn cause(by_digest: &BTreeMap<[u8; 32], NodeKey>, digest: Hash) -> Cause {
    by_digest
        .get(digest.as_bytes())
        .cloned()
        .ok_or(*digest.as_bytes())
}

fn structure_of<B: ClassifiedBackend>(world: &ClassifiedSetup<B>) -> TestResult<Structure> {
    Ok(structure(&recorded(&world.setup)?))
}

fn the_carry_across_operations_records_what_an_uninterrupted_run_records<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let whole = whole_world::<B>(generic)?;
    let resumed = resumed_world::<B>(generic)?;
    assert_eq!(structure_of(&resumed)?, structure_of(&whole)?);
    Ok(())
}
every_route!(the_carry_across_operations_records_what_an_uninterrupted_run_records);

/// The artifact digests of the first and the last output of the Tick `admit`
/// committed.
fn admitted_outputs<B: ClassifiedBackend>(world: &ClassifiedSetup<B>) -> TestResult<(Hash, Hash)> {
    let (nodes, _) = recorded(&world.setup)?;
    let output = |ordinal| recorded_node(&nodes, (FRONTIER_TICK, STEP_OWNER, ordinal));
    Ok((artifact(&output(1)?), artifact(&output(2)?)))
}

/// [`chained_steps`], and on the Tick after the first one the step of the
/// first Driver also reads the first output by digest and the last by `Seq`.
fn reading_admitted_outputs(first: Hash) -> Shape {
    Box::new(move |tick| {
        let mut steps = chained_steps(tick);
        if tick == FRONTIER_TICK + 1 {
            steps[0].output.step_inputs = vec![
                DirectInputRefV1::NodeDigest { digest: first },
                event_input(tick_seq(FRONTIER_TICK)),
            ];
        }
        steps
    })
}

fn step_inputs_at<B: ClassifiedBackend>(
    world: &ClassifiedSetup<B>,
    tick: u64,
) -> TestResult<Vec<Hash>> {
    let (nodes, _) = recorded(&world.setup)?;
    let step = recorded_node(&nodes, (tick, STEP_OWNER, 0))?;
    Ok(step.input_digests().to_vec())
}

/// Recompute with the first step reading `first` and the last output of the
/// admitted Tick, and return the inputs of the step node that reads them.
fn read_admitted_outputs<B: ClassifiedBackend>(
    world: &mut ClassifiedSetup<B>,
    generic: bool,
    first: Hash,
) -> TestResult<Vec<Hash>> {
    let shape = reading_admitted_outputs(first);
    let run = run_steps_in(world, generic, Stager::default(), shape)?;
    assert_eq!(run.failure, None);
    step_inputs_at(world, FRONTIER_TICK + 1)
}

fn the_first_suffix_step_resolves_the_outputs_admit_committed<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let mut world = steps_world::<B>(generic, Box::new(chained_steps))?;
    let (first, last) = admitted_outputs(&world)?;
    let inputs = read_admitted_outputs(&mut world, generic, first)?;
    assert!(inputs.contains(&first));
    assert!(inputs.contains(&last));
    Ok(())
}
every_route!(the_first_suffix_step_resolves_the_outputs_admit_committed);

/// A lost call writes nothing: the store never sees it, and the Tick is
/// retried from the basis. The store's own refusal is proven below.
fn a_lost_tick_call_leaves_the_generation_unchanged<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let mut world = faulty_world::<B>(generic, Interference::LostUnknown(2))?;
    assert_atomic_through(&world, FRONTIER_TICK)?;
    let run = run_steps_in(
        &mut world,
        generic,
        Stager::default(),
        Box::new(chained_steps),
    )?;
    assert_eq!(run.failure, Some(Failure::AtomicCommitFailed));
    assert_atomic_through(&world, FRONTIER_TICK + 1)
}
every_route!(a_lost_tick_call_leaves_the_generation_unchanged);

/// Assert `run` stopped at the refused Tick with the erasure conflict.
fn assert_refused_at_conflict<B: ClassifiedBackend>(
    world: &ClassifiedSetup<B>,
    run: &CounterfactualSuffixRunV1,
) -> TestResult {
    let failure = Failure::InvalidationConflict(InvalidationConflictV1::ErasureEpoch);
    let code = CounterfactualTerminalErrorCodeV1::InvalidationConflict;
    assert_failed_at(&world.setup, run, failure, code, FRONTIER_TICK + 2)
}

/// The store receives the Tick's one commit call and refuses it, because the
/// Fork's facts changed since the basis was read. This proves refusal before
/// any write, not the rollback of a partial write: neither the Events nor the
/// record of the refused Tick exist, and the sealed result names the Tick.
fn a_store_refused_tick_call_commits_neither_events_nor_record<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let interference = Interference::Republish(2, ERASURE_CHANGE);
    let mut world = faulty_world::<B>(generic, interference)?;
    let run = run_steps_in(
        &mut world,
        generic,
        Stager::default(),
        Box::new(chained_steps),
    )?;
    assert_refused_at_conflict(&world, &run)?;
    assert_atomic_through(&world, FRONTIER_TICK + 1)
}
every_route!(a_store_refused_tick_call_commits_neither_events_nor_record);

/// A world whose second Tick call was lost and retried.
fn retried_world<B: ClassifiedBackend>(generic: bool) -> TestResult<ClassifiedSetup<Faulty<B>>> {
    let mut world = faulty_world::<B>(generic, Interference::LostUnknown(2))?;
    let failed = run_steps_in(
        &mut world,
        generic,
        Stager::default(),
        Box::new(chained_steps),
    )?;
    assert_eq!(failed.failure, Some(Failure::AtomicCommitFailed));
    let run = run_steps_in(
        &mut world,
        generic,
        Stager::default(),
        Box::new(chained_steps),
    )?;
    assert_eq!(run.failure, None);
    Ok(world)
}

fn assert_same_structure<B, C>(left: &ClassifiedSetup<B>, right: &ClassifiedSetup<C>) -> TestResult
where
    B: ClassifiedBackend,
    C: ClassifiedBackend,
{
    assert_eq!(structure_of(left)?, structure_of(right)?);
    Ok(())
}

fn a_retried_tick_call_commits_events_and_record_together<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let world = retried_world::<B>(generic)?;
    assert_atomic_through(&world, HORIZON_TICK)?;
    let whole = whole_world::<B>(generic)?;
    assert_same_structure(&world, &whole)
}
every_route!(a_retried_tick_call_commits_events_and_record_together);

/// The receipt fields that identify a committed generation.
type ReceiptKey = (ForkGenerationV1, Hash, Hash, u64, Seq);
/// A receipt, the suffix run, and the Events committed after the cut.
type Produced = (ReceiptKey, CounterfactualSuffixRunV1, Vec<CommittedEvent>);

const fn receipt_key(receipt: &CounterfactualGenerationReceiptV1) -> ReceiptKey {
    (
        receipt.generation(),
        receipt.invalidation_digest(),
        receipt.frontier_digest(),
        receipt.first_tick(),
        receipt.first_tick_head(),
    )
}

/// Admit and recompute directly over a coordinator that owns its store.
fn direct_production<B: RecordingBackend>() -> TestResult<Produced> {
    let mut setup = prepare::<B>()?;
    let run = run(&mut setup, &mut Stager::default())?;
    Ok((
        receipt_key(&setup.fixture.receipt),
        run,
        committed_events(&setup)?,
    ))
}

/// The Events of the Fork after the cut, read through the lent read port.
fn lent_events(ports: &dyn CounterfactualHostPortsV1) -> TestResult<Vec<CommittedEvent>> {
    let bounds = EventReadBounds::new(1 << 20, 256, 64, 4_096);
    let range = SeqRange::from_seq(Seq::from_u64(CUT_SEQ + 1));
    Ok(ports
        .read_bounded(fork_id(), range, bounds)?
        .into_iter()
        .map(|event| {
            (
                event.entity,
                event.event_type,
                event.payload.as_slice().to_vec(),
            )
        })
        .collect())
}

/// Admit through the lent ports.
fn lend(ports: &mut dyn CounterfactualHostPortsV1, seeded: Seeded) -> TestResult<Produced> {
    let Seeded {
        plan,
        profile,
        snapshot,
        claim,
        facts,
        mut source,
    } = seeded;
    let mut stager = DeclaringStager::new(&source, Stager::default())?;
    let receipt = CounterfactualCoordinatorV1::new(&mut *ports).admit(
        &admission_request(&plan, &profile, &snapshot, &claim),
        &Authority,
        &mut source,
        &mut stager,
        &FixtureValues,
        &mut GenericForksOnlyV1,
    )?;
    let fixture = Fixture {
        plan,
        profile,
        snapshot,
        claim,
        facts,
        receipt,
    };
    let (run, events) = lend_suffix(ports, &fixture, &source)?;
    Ok((receipt_key(&fixture.receipt), run, events))
}

/// Recompute the suffix through the lent ports with a fresh stager, as the
/// direct run does, and read the committed Events.
fn lend_suffix(
    ports: &mut dyn CounterfactualHostPortsV1,
    fixture: &Fixture,
    source: &Source,
) -> TestResult<(CounterfactualSuffixRunV1, Vec<CommittedEvent>)> {
    let mut stager = DeclaringStager::new(source, Stager::default())?;
    let run = CounterfactualCoordinatorV1::new(&mut *ports).recompute_suffix(
        &suffix_request(fixture),
        &mut stager,
        &FixtureValues,
        &mut GenericForksOnlyV1,
    )?;
    Ok((run, lent_events(ports)?))
}

/// Run `seeded` through the host's lending of the Fork's store.
fn lent_production(host: &mut ErasureExecutionHostV1, seeded: Seeded) -> TestResult<Produced> {
    let mut sender = host.command_sender()?;
    sender.with_counterfactual_store(fork_id(), |ports| lend(ports, seeded))?
}

const STORE_IDENTITY: [u8; 32] = [0x5a; 32];

fn assert_same_production(lent: &Produced, expected: &Produced) {
    assert_eq!(lent.0, expected.0);
    assert_eq!(lent.1.result, expected.1.result);
    assert_eq!(lent.1.checkpoints, expected.1.checkpoints);
    assert_eq!(lent.2, expected.2);
    assert_eq!(lent, expected);
}

fn open_standard_host(path: &str) -> Result<ErasureExecutionHostV1, ErasureHostErrorV1> {
    ErasureExecutionHostV1::open_with_authority(
        StoreConfig::Sqlite {
            path: path.to_owned(),
        },
        &ErasureCoordinatorCompositionV1::closed(),
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
}

fn open_gateway_host(path: &str) -> Result<ErasureExecutionHostV1, ErasureHostErrorV1> {
    ErasureExecutionHostV1::open_gateway_with_authority(
        StoreConfig::Sqlite {
            path: path.to_owned(),
        },
        &ErasureCoordinatorCompositionV1::closed(),
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
}

/// Seed the file-backed store at `path` and record its identity.
fn seed_sqlite_file(path: &str) -> TestResult<Seeded> {
    let mut store = open_sqlite(path)?;
    let seeded = seed(&mut store, |_| {}, &boundary_prefix()?, CUT_SEQ)?;
    ErasureInventoryPersistencePortV1::init_erasure_store_identity(
        &mut store,
        Hash::from_bytes(STORE_IDENTITY),
    )?;
    Ok(seeded)
}

/// Seed the file at `path`, reopen it under `open`, and run through the lending.
fn lent_in_file(
    open: fn(&str) -> Result<ErasureExecutionHostV1, ErasureHostErrorV1>,
    path: &str,
) -> TestResult<Produced> {
    let seeded = seed_sqlite_file(path)?;
    let mut host = open(path)?;
    lent_production(&mut host, seeded)
}

fn lent_sqlite_matches_direct(
    open: fn(&str) -> Result<ErasureExecutionHostV1, ErasureHostErrorV1>,
) -> TestResult {
    let expected = direct_production::<SqliteStore>()?;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("lent.db");
    let path = path.to_str().ok_or("non UTF-8 path")?;
    assert_same_production(&lent_in_file(open, path)?, &expected);
    Ok(())
}

#[test]
fn a_lent_memory_store_produces_what_the_direct_run_produces() -> TestResult {
    let expected = direct_production::<MemoryStore>()?;
    let mut store = <MemoryStore as Backend>::open()?;
    let seeded = seed(&mut store, |_| {}, &boundary_prefix()?, CUT_SEQ)?;
    ErasureInventoryPersistencePortV1::init_erasure_store_identity(
        &mut store,
        Hash::from_bytes(STORE_IDENTITY),
    )?;
    let mut host = ErasureExecutionHostV1::recover_memory_fixture_with_authority(
        store,
        &ErasureCoordinatorCompositionV1::closed(),
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    assert_same_production(&lent_production(&mut host, seeded)?, &expected);
    Ok(())
}

#[test]
fn a_lent_sqlite_store_produces_what_the_direct_run_produces() -> TestResult {
    lent_sqlite_matches_direct(open_standard_host)
}

#[test]
fn a_lent_gateway_store_produces_what_the_direct_run_produces() -> TestResult {
    lent_sqlite_matches_direct(open_gateway_host)
}

/// The Event type of the seeded factual prefix.
const PREFIX_TYPE: &str = "factual.tick";
/// The Event type of a classified Fork's factual prefix.
const CLASSIFIED_PREFIX_TYPE: &str = "factual";

/// What one [`EchoDriver`] step observed.
struct EchoSeen {
    observed_through: Option<Seq>,
    events: Vec<Event>,
    verified: Option<Vec<Event>>,
    values: Vec<Vec<u8>>,
}

type EchoLog = Arc<Mutex<Vec<EchoSeen>>>;

/// The `causation_id` an [`EchoDriver`] sets on its draft.
#[derive(Clone, Copy)]
enum EchoCause {
    Absent,
    /// The first Event it is forwarded.
    Forwarded,
    /// The first Event of its verified prefix.
    Prefix,
}

/// A Driver subscribed to its own output and the prefix type, which names the
/// last Event it is forwarded.
struct EchoDriver {
    subscriptions: Vec<Kind>,
    verified: bool,
    cause: EchoCause,
    log: EchoLog,
}

impl Driver for EchoDriver {
    fn name(&self) -> &'static str {
        "observed"
    }

    fn step(
        &mut self,
        _: TimelineId,
        view: ObservationView<'_>,
    ) -> Result<StepOutput, RuntimeError> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(echo_seen(&view));
        let step_inputs = view
            .interventions()
            .iter()
            .map(|input| DirectInputRefV1::NodeDigest {
                digest: input.root(),
            })
            .collect();
        let named = view
            .events()
            .last()
            .map(|event| event_input(event.seq.as_u64()));
        let mut draft = event_draft(OBSERVED_EVENT, vec![1]);
        draft.causation_id = match self.cause {
            EchoCause::Absent => None,
            EchoCause::Forwarded => view.events().first().map(|event| event.id),
            EchoCause::Prefix => view.verified_prefix_events().and_then(first_id),
        };
        let output = DeclaredOutputV1 {
            draft,
            direct_inputs: named.into_iter().collect(),
        };
        Ok(StepOutput::declared(step_inputs, vec![output]))
    }

    fn event_subscriptions(&self) -> &[Kind] {
        &self.subscriptions
    }

    fn requires_verified_event_prefix(&self) -> bool {
        self.verified
    }

    fn intervention_targets(&self) -> Vec<InterventionTargetV1> {
        vec![target(7, "velocity")]
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

fn first_id(events: &[Event]) -> Option<EventId> {
    events.first().map(|event| event.id)
}

fn echo_seen(view: &ObservationView<'_>) -> EchoSeen {
    EchoSeen {
        observed_through: view
            .anchor()
            .map(pos_runtime::SnapshotAnchor::observed_through),
        events: view.events().to_vec(),
        verified: view.verified_prefix_events().map(<[Event]>::to_vec),
        values: view
            .interventions()
            .iter()
            .map(|input| input.value().to_vec())
            .collect(),
    }
}

fn echo_registry(verified: bool, cause: EchoCause) -> TestResult<(PluginRegistry, EchoLog)> {
    let log = EchoLog::default();
    let driver = EchoDriver {
        subscriptions: [OBSERVED_EVENT, PREFIX_TYPE, CLASSIFIED_PREFIX_TYPE]
            .map(Kind::new)
            .to_vec(),
        verified,
        cause,
        log: Arc::clone(&log),
    };
    let mut registry = PluginRegistry::new().with_erasure_gate(open_gate());
    registry.register_generated(&ObservedPlugin, None, Some(Box::new(driver)))?;
    registry.compose_non_participant_drivers()?;
    Ok((registry, log))
}

fn echo_stager<'a, S: EventStore>(
    store: &S,
    registry: &'a mut PluginRegistry,
) -> TestResult<RegistryBackedStagerV1<'a>> {
    let (ancestry, events) = inherited(store)?;
    let cut = Seq::from_u64(CUT_SEQ);
    Ok(RegistryBackedStagerV1::new(
        registry,
        fork_id(),
        ancestry,
        cut,
        events,
    ))
}

/// Admit generation 1 with the registry, restored at the cut.
fn echo_setup<B: RecordingBackend>(registry: &mut PluginRegistry) -> TestResult<Setup<B>> {
    let mut store = B::open()?;
    let seeded = seed(&mut store, |_| {}, &boundary_prefix()?, CUT_SEQ)?;
    restored_inherited(&store, registry)?;
    admit_echo(store, seeded, registry)
}

fn admit_echo<B: RecordingBackend>(
    mut store: B,
    mut seeded: Seeded,
    registry: &mut PluginRegistry,
) -> TestResult<Setup<B>> {
    let mut stager = echo_stager(&store, registry)?;
    let request = admission_request(
        &seeded.plan,
        &seeded.profile,
        &seeded.snapshot,
        &seeded.claim,
    );
    let receipt = CounterfactualCoordinatorV1::new(&mut store).admit(
        &request,
        &Authority,
        &mut seeded.source,
        &mut stager,
        &FixtureValues,
        &mut GenericForksOnlyV1,
    )?;
    Ok(Setup {
        store,
        source: seeded.source,
        fixture: Fixture {
            plan: seeded.plan,
            profile: seeded.profile,
            snapshot: seeded.snapshot,
            claim: seeded.claim,
            facts: seeded.facts,
            receipt,
        },
        declared: BTreeMap::new(),
    })
}

/// One bounded step with a stager built anew, as after a restart.
fn echo_step<B: RecordingBackend>(
    setup: &mut Setup<B>,
    registry: &mut PluginRegistry,
    budget: NonZeroU64,
) -> TestResult<CounterfactualSuffixStepV1> {
    let mut stager = echo_stager(&setup.store, registry)?;
    let mut kept = CounterfactualSuffixKeptV1::default();
    let step = CounterfactualCoordinatorV1::new(&mut setup.store).recompute_suffix_step(
        &suffix_request(&setup.fixture),
        budget,
        &mut stager,
        &FixtureValues,
        &mut GenericForksOnlyV1,
        &mut kept,
    )?;
    Ok(step)
}

/// Call [`echo_step`] until the result is sealed.
fn echo_run<B: RecordingBackend>(
    setup: &mut Setup<B>,
    registry: &mut PluginRegistry,
    budget: NonZeroU64,
) -> TestResult<CounterfactualSuffixRunV1> {
    loop {
        if let CounterfactualSuffixStepV1::Sealed(run) = echo_step(setup, registry, budget)? {
            return Ok(run);
        }
    }
}

/// The committed non-checkpoint Events of `fork` after the cut.
fn stored_window<S: EventStore>(store: &S, fork: TimelineId) -> TestResult<Vec<Event>> {
    let range = SeqRange::from_seq(Seq::from_u64(CUT_SEQ + 1));
    let events = store.read(fork, range)?;
    Ok(events
        .into_iter()
        .filter(|event| event.event_type.as_str() != COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1)
        .collect())
}

/// The Fork head after the `index`th Tick of an echo generation: the cut, the
/// first Tick's one Event, then one Event and a checkpoint per Tick.
fn echo_head(index: usize) -> TestResult<Seq> {
    let ticks = u64::try_from(index)?;
    Ok(Seq::from_u64(
        CUT_SEQ + ticks.min(1) + 2 * ticks.saturating_sub(1),
    ))
}

/// Require the `index`th step to have observed exactly the Events of the
/// earlier Ticks as stored.
fn assert_echo_step(
    seen: &EchoSeen,
    index: usize,
    window: &[Event],
    verified_prefix: Option<&[Event]>,
) -> TestResult {
    assert_eq!(seen.observed_through, Some(echo_head(index)?));
    assert_eq!(seen.events, window[..index]);
    let verified = verified_prefix.map(|prefix| [prefix, &window[..index]].concat());
    assert_eq!(seen.verified, verified);
    Ok(())
}

fn assert_echo_window<S: EventStore>(
    store: &S,
    (root, fork): (TimelineId, TimelineId),
    log: &EchoLog,
    verified: bool,
) -> TestResult {
    let window = stored_window(store, fork)?;
    let range = SeqRange::bounded(Seq::from_u64(1), Seq::from_u64(CUT_SEQ));
    let prefix = store.read(root, range)?;
    let seen = log.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(seen.len(), window.len());
    assert_eq!(seen.len() as u64, HORIZON_TICK - FRONTIER_TICK + 1);
    seen.iter().enumerate().try_for_each(|(index, step)| {
        let prefix = verified.then_some(prefix.as_slice());
        assert_echo_step(step, index, &window, prefix)
    })
}

/// The output of `tick` names the output of the Tick before it.
fn assert_echo_edge<B: RecordingBackend>(
    setup: &Setup<B>,
    registry: &PluginRegistry,
    tick: u64,
) -> TestResult {
    let owners = registry.factual_owner_ids();
    let owner = owners.first().ok_or("no owner")?.1.as_str();
    let (nodes, _) = recorded(setup)?;
    let before = artifact(&recorded_node(&nodes, (tick - 1, owner, 1))?);
    let after = recorded_node(&nodes, (tick, owner, 1))?;
    assert!(after.input_digests().contains(&before));
    Ok(())
}

fn later_ticks_observe_the_window<B: RecordingBackend>(
    verified: bool,
    budget: NonZeroU64,
) -> TestResult {
    let (mut registry, log) = echo_registry(verified, EchoCause::Absent)?;
    let mut setup = echo_setup::<B>(&mut registry)?;
    let run = echo_run(&mut setup, &mut registry, budget)?;
    assert_eq!(run.failure, None);
    assert_echo_window(&setup.store, (root_id(), fork_id()), &log, verified)?;
    assert_echo_edge(&setup, &registry, HORIZON_TICK)
}

fn later_ticks_forward_the_stored_window<B: RecordingBackend>() -> TestResult {
    later_ticks_observe_the_window::<B>(false, NonZeroU64::MAX)?;
    later_ticks_observe_the_window::<B>(false, NonZeroU64::MIN)
}
both_backends!(later_ticks_forward_the_stored_window);

fn a_verified_prefix_driver_reads_the_prefix_then_the_window<B: RecordingBackend>() -> TestResult {
    later_ticks_observe_the_window::<B>(true, NonZeroU64::MAX)?;
    later_ticks_observe_the_window::<B>(true, NonZeroU64::MIN)
}
both_backends!(a_verified_prefix_driver_reads_the_prefix_then_the_window);

fn echo_causation_run<B: RecordingBackend>(
    verified: bool,
    cause: EchoCause,
) -> TestResult<(Option<Failure>, u64)> {
    let (mut registry, _) = echo_registry(verified, cause)?;
    let mut setup = echo_setup::<B>(&mut registry)?;
    let run = echo_run(&mut setup, &mut registry, NonZeroU64::MAX)?;
    Ok((run.failure, head(&setup)?))
}

const WINDOW_CAUSATION: Failure =
    Failure::DependencyDeclarationRejected(DependencyError::BindingMismatch);

fn a_declared_step_may_not_name_a_window_event_as_its_cause<B: RecordingBackend>() -> TestResult {
    let refused = echo_causation_run::<B>(false, EchoCause::Forwarded)?;
    assert_eq!(refused, (Some(WINDOW_CAUSATION), CUT_SEQ + 1));
    assert_eq!(echo_causation_run::<B>(true, EchoCause::Prefix)?.0, None);
    Ok(())
}
both_backends!(a_declared_step_may_not_name_a_window_event_as_its_cause);

/// A stager that declares Drivers subscribed to the world type.
fn world_subscriber() -> Observed {
    let driver = DeclaredDriverObservationV1 {
        verified_prefix_required: false,
        event_subscriptions: vec![Kind::new(WORLD_TYPE)],
    };
    (Vec::new(), vec![driver])
}

/// A records-form stager whose first draft names the first window Event, or
/// `fallback` when the window is empty.
struct CausingStager {
    inner: DeclaringStager,
    fallback: Option<EventId>,
}

impl CounterfactualDeclaringTickStagerV1 for CausingStager {
    fn stage_tick_with_dependencies(
        &mut self,
        inputs: &CounterfactualTickInputsV1<'_>,
    ) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1> {
        let mut staged = self.inner.stage_tick_with_dependencies(inputs)?;
        let window = inputs.provisional_events().first().map(|event| event.id);
        staged
            .drafts
            .iter_mut()
            .take(1)
            .for_each(|draft| draft.causation_id = window.or(self.fallback));
        Ok(staged)
    }

    fn declared_observation(&self) -> DeclaredObservationV1 {
        self.inner.declared_observation()
    }
}

fn run_causing<B: RecordingBackend>(
    setup: &mut Setup<B>,
    observed: &Observed,
    fallback: Option<EventId>,
) -> TestResult<Suffix> {
    let inner = DeclaringStager::new(&setup.source, observing(observed))?;
    let mut stager = CausingStager { inner, fallback };
    Ok(
        CounterfactualCoordinatorV1::new(&mut setup.store).recompute_suffix(
            &suffix_request(&setup.fixture),
            &mut stager,
            &FixtureValues,
            &mut GenericForksOnlyV1,
        ),
    )
}

fn a_records_draft_may_not_name_a_window_event_as_its_cause<B: RecordingBackend>() -> TestResult {
    let observed = world_subscriber();
    let mut setup = setup_observing::<B>(&observed)?;
    let refused = run_causing(&mut setup, &observed, None)??;
    assert_eq!(refused.failure, Some(WINDOW_CAUSATION));
    assert_eq!(head(&setup)?, FIRST_TICK_HEAD);
    Ok(())
}
both_backends!(a_records_draft_may_not_name_a_window_event_as_its_cause);

fn a_records_draft_may_name_a_prefix_event_as_its_cause<B: RecordingBackend>() -> TestResult {
    let mut setup = prepare::<B>()?;
    let cause = first_id(&inherited(&setup.store)?.1);
    let run = run_causing(&mut setup, &(Vec::new(), Vec::new()), cause)??;
    assert_eq!(run.failure, None);
    Ok(())
}
both_backends!(a_records_draft_may_name_a_prefix_event_as_its_cause);

fn changed_epochs_stop_the_next_tick_before_it_is_staged<B: RecordingBackend>() -> TestResult {
    let mut setup = prepare::<Faulty<B>>()?;
    step(&mut setup, &mut Stager::default(), budget_of(0))?;
    let mut setup = republish(setup, ERASURE_CHANGE)?;
    setup.store.basis_reads.set(0);
    let mut stager = Stager::default();
    let failed = run(&mut setup, &mut stager)?;
    assert!(stager.seen.is_empty());
    // One read binds the generation; one checks the Tick.
    assert_eq!(setup.store.basis_reads.get(), 2);
    assert_failed_at(
        &setup,
        &failed,
        Failure::InvalidationConflict(InvalidationConflictV1::ErasureEpoch),
        CounterfactualTerminalErrorCodeV1::InvalidationConflict,
        13,
    )
}
both_backends!(changed_epochs_stop_the_next_tick_before_it_is_staged);

/// A generation whose reads fail after the first Tick's Events.
fn unreadable_after_the_first_tick<B: RecordingBackend>() -> TestResult<Setup<Faulty<B>>> {
    let setup = prepare::<Faulty<B>>()?;
    let fault = StoreFault::ReadFailsFrom(FIRST_TICK_HEAD + 1);
    configure(setup, fault, Interference::None)
}

fn an_unreadable_committed_tick_stops_the_call_and_stays_committed<B: RecordingBackend>(
) -> TestResult {
    let setup = stopped_after_an_unreadable_tick::<B>()?;
    let mut setup = configure(setup, StoreFault::None, Interference::None)?;
    assert_eq!(run(&mut setup, &mut Stager::default())?, reference()?);
    Ok(())
}

/// Run into the unreadable Tick: it stops the call and stays committed.
fn stopped_after_an_unreadable_tick<B: RecordingBackend>() -> TestResult<Setup<Faulty<B>>> {
    let mut setup = unreadable_after_the_first_tick::<B>()?;
    let mut stager = Stager::default();
    assert_eq!(run(&mut setup, &mut stager), Err(STORAGE));
    assert_eq!(stager.ticks(), vec![12]);
    assert_eq!(head(&setup)?, committed_head(12));
    Ok(setup)
}
both_backends!(an_unreadable_committed_tick_stops_the_call_and_stays_committed);

/// A stager that fills every later Tick's batch, noting the window it is lent.
struct WideStager {
    inner: DeclaringStager,
    windows: Vec<usize>,
}

impl CounterfactualDeclaringTickStagerV1 for WideStager {
    fn stage_tick_with_dependencies(
        &mut self,
        inputs: &CounterfactualTickInputsV1<'_>,
    ) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1> {
        self.windows.push(inputs.provisional_events().len());
        let mut staged = self.inner.stage_tick_with_dependencies(inputs)?;
        staged.drafts = world_drafts(inputs.tick(), MAX_PIPELINE_DRAFTS_PER_BATCH - 1);
        Ok(staged)
    }

    fn declared_observation(&self) -> DeclaredObservationV1 {
        self.inner.declared_observation()
    }
}

fn run_wide(
    setup: &mut Setup<MemoryStore>,
    observed: &Observed,
) -> TestResult<(CounterfactualSuffixRunV1, Vec<usize>)> {
    let inner = DeclaringStager::new(&setup.source, observing(observed))?;
    let mut stager = WideStager {
        inner,
        windows: Vec::new(),
    };
    let run = CounterfactualCoordinatorV1::new(&mut setup.store).recompute_suffix(
        &suffix_request(&setup.fixture),
        &mut stager,
        &FixtureValues,
        &mut GenericForksOnlyV1,
    )?;
    Ok((run, stager.windows))
}

#[test]
fn a_window_over_the_count_bound_fails_the_tick_before_staging() -> TestResult {
    let observed = world_subscriber();
    let mut setup = setup_observing::<MemoryStore>(&observed)?;
    let (failed, windows) = run_wide(&mut setup, &observed)?;
    let full = Failure::DriverDeclarationRejected(FactualDependencyErrorV1::SetExhausted);
    assert_eq!(failed.failure, Some(full));
    // The first Tick's two Events, then 1023 per Tick: Tick 16 would see 4094.
    assert_eq!(windows, vec![2, 1_025, 2_048, 3_071]);
    // A resumed call rebuilds the same full window and stages nothing.
    let (resumed, windows) = run_wide(&mut setup, &observed)?;
    assert_eq!(resumed, failed);
    assert_eq!(windows, Vec::<usize>::new());
    Ok(())
}

#[test]
fn drivers_that_subscribe_to_nothing_never_fill_the_window() -> TestResult {
    let mut setup = prepare::<MemoryStore>()?;
    let (run, windows) = run_wide(&mut setup, &(Vec::new(), Vec::new()))?;
    assert_eq!(run.failure, None);
    assert_eq!(windows, vec![0; 9]);
    Ok(())
}

/// The Timeline `fork` was cut from.
fn parent_of<S: EventStore>(store: &S, fork: TimelineId) -> TestResult<TimelineId> {
    let timeline = store.get_timeline(fork)?;
    let (parent, _) = timeline
        .and_then(|timeline| timeline.meta.fork_point)
        .ok_or("the Fork has a parent")?;
    Ok(parent)
}

/// The registry-backed stager of `fork`, restored at the cut.
fn classified_stager<'a, S: EventStore>(
    store: &S,
    fork: TimelineId,
    registry: &'a mut PluginRegistry,
) -> TestResult<RegistryBackedStagerV1<'a>> {
    let root = parent_of(store, fork)?;
    let (ancestry, events) = restored_on(store, (root, fork), registry)?;
    let cut = Seq::from_u64(CUT_SEQ);
    Ok(RegistryBackedStagerV1::new(
        registry, fork, ancestry, cut, events,
    ))
}

/// An echo generation on a classified Fork, with its Fork's parent.
fn classified_echo<B: ClassifiedBackend>(
    registry: &mut PluginRegistry,
) -> TestResult<(ClassifiedSetup<B>, TimelineId)> {
    let (world, _) = setup_classified_with::<B, _, _>(false, NO_EDIT, |store, fork, _| {
        classified_stager(store, fork, registry)
    })?;
    let root = parent_of(&world.setup.store, world.fork)?;
    Ok((world, root))
}

/// `registry` restored over `root` through the cut, with the ancestry of
/// `fork` and the Events it inherits.
fn restored_on<S: EventStore>(
    store: &S,
    (root, fork): (TimelineId, TimelineId),
    registry: &mut PluginRegistry,
) -> TestResult<(Vec<TimelineMeta>, Vec<Event>)> {
    let ancestry = fork_ancestry(store, fork)?;
    let range = SeqRange::bounded(Seq::from_u64(1), Seq::from_u64(CUT_SEQ));
    let events = store.read(root, range)?;
    let segment = TimelineHistorySegment::new(root, Seq::from_u64(CUT_SEQ));
    registry.restore_driver_state(&[segment], &events)?;
    Ok((ancestry, events))
}

/// One bounded classified step with a stager built anew.
fn classified_echo_step<B: ClassifiedBackend>(
    world: &mut ClassifiedSetup<B>,
    registry: &mut PluginRegistry,
    budget: NonZeroU64,
) -> TestResult<CounterfactualSuffixStepV1> {
    let mut stager = classified_stager(&world.setup.store, world.fork, registry)?;
    let request = CounterfactualSuffixRequestV1 {
        fork_append_authority: CounterfactualForkAppendAuthorityV1::ClassifiedAdmission,
        ..suffix_request(&world.setup.fixture)
    };
    let mut lender = Lender::new(&world.authority, &world.permit);
    let mut kept = CounterfactualSuffixKeptV1::default();
    let step = CounterfactualCoordinatorV1::new(&mut world.setup.store).recompute_suffix_step(
        &request,
        budget,
        &mut stager,
        &FixtureValues,
        &mut lender,
        &mut kept,
    )?;
    Ok(step)
}

fn classified_echo_run<B: ClassifiedBackend>(
    world: &mut ClassifiedSetup<B>,
    registry: &mut PluginRegistry,
    budget: NonZeroU64,
) -> TestResult<CounterfactualSuffixRunV1> {
    loop {
        let step = classified_echo_step(world, registry, budget)?;
        if let CounterfactualSuffixStepV1::Sealed(run) = step {
            return Ok(run);
        }
    }
}

fn classified_ticks_observe_the_window<B: ClassifiedBackend>(
    verified: bool,
    budget: NonZeroU64,
) -> TestResult {
    let (mut registry, log) = echo_registry(verified, EchoCause::Absent)?;
    let (mut world, root) = classified_echo::<B>(&mut registry)?;
    let run = classified_echo_run(&mut world, &mut registry, budget)?;
    assert_eq!(run.failure, None);
    assert_echo_window(&world.setup.store, (root, world.fork), &log, verified)?;
    assert_echo_edge(&world.setup, &registry, HORIZON_TICK)
}

fn a_classified_fork_forwards_the_window<B: ClassifiedBackend>() -> TestResult {
    classified_ticks_observe_the_window::<B>(false, NonZeroU64::MAX)?;
    classified_ticks_observe_the_window::<B>(false, NonZeroU64::MIN)
}
both_backends!(a_classified_fork_forwards_the_window);

fn a_classified_verified_prefix_driver_reads_the_window<B: ClassifiedBackend>() -> TestResult {
    classified_ticks_observe_the_window::<B>(true, NonZeroU64::MAX)?;
    classified_ticks_observe_the_window::<B>(true, NonZeroU64::MIN)
}
both_backends!(a_classified_verified_prefix_driver_reads_the_window);

fn a_failed_basis_read_before_staging_stops_the_call<B: RecordingBackend>() -> TestResult {
    let setup = prepare::<Faulty<B>>()?;
    // The first read binds the generation; the second checks the Tick.
    let mut setup = configure(setup, StoreFault::BasisFrom(2), Interference::None)?;
    setup.store.basis_reads.set(0);
    let failed = SuffixError::Store(CounterfactualStoreErrorV1::CorruptState);
    assert_rejected(&mut setup, failed);
    assert_eq!(head(&setup)?, FIRST_TICK_HEAD);
    Ok(())
}
both_backends!(a_failed_basis_read_before_staging_stops_the_call);

/// Admit a further echo generation over the same registry.
fn admit_echo_again<B: RecordingBackend>(
    setup: &mut Setup<B>,
    registry: &mut PluginRegistry,
) -> TestResult {
    let mut stager = echo_stager(&setup.store, registry)?;
    let request = admission_request(
        &setup.fixture.plan,
        &setup.fixture.profile,
        &setup.fixture.snapshot,
        &setup.fixture.claim,
    );
    setup.fixture.receipt = CounterfactualCoordinatorV1::new(&mut setup.store).admit(
        &request,
        &Authority,
        &mut setup.source,
        &mut stager,
        &FixtureValues,
        &mut GenericForksOnlyV1,
    )?;
    Ok(())
}

/// The next generation's first two Ticks observe nothing, then only its own
/// first Event, after every Event of the earlier generation.
fn assert_fresh_window<B: Backend>(setup: &Setup<B>, log: &EchoLog, before: u64) -> TestResult {
    let range = SeqRange::bounded(Seq::from_u64(before + 1), Seq::from_u64(before + 1));
    let own = setup.store.read(fork_id(), range)?;
    let seen = std::mem::take(&mut *log.lock().unwrap_or_else(PoisonError::into_inner));
    let observed: Vec<&[Event]> = seen.iter().map(|step| step.events.as_slice()).collect();
    assert_eq!(observed, vec![&[][..], own.as_slice()]);
    assert_eq!(seen[1].observed_through, Some(Seq::from_u64(before + 1)));
    Ok(())
}

/// An echo generation with one Tick committed after its admitted one.
fn echo_after_one_tick<B: RecordingBackend>() -> TestResult<(PluginRegistry, EchoLog, Setup<B>)> {
    let (mut registry, log) = echo_registry(false, EchoCause::Absent)?;
    let mut setup = echo_setup::<B>(&mut registry)?;
    echo_step(&mut setup, &mut registry, NonZeroU64::MIN)?;
    Ok((registry, log, setup))
}

fn a_new_generation_starts_with_an_empty_window<B: RecordingBackend>() -> TestResult {
    let (mut registry, log, mut setup) = echo_after_one_tick::<B>()?;
    let before = head(&setup)?;
    log.lock().unwrap_or_else(PoisonError::into_inner).clear();
    admit_echo_again(&mut setup, &mut registry)?;
    echo_step(&mut setup, &mut registry, NonZeroU64::MIN)?;
    assert_fresh_window(&setup, &log, before)
}
both_backends!(a_new_generation_starts_with_an_empty_window);

/// Run the suffix over a stager whose prefix lacks its last Event.
fn run_with_a_short_prefix<B: RecordingBackend>(
    setup: &mut Setup<B>,
    registry: &mut PluginRegistry,
) -> TestResult<CounterfactualSuffixRunV1> {
    let (ancestry, mut events) = inherited(&setup.store)?;
    events.pop();
    let cut = Seq::from_u64(CUT_SEQ);
    let mut stager = RegistryBackedStagerV1::new(registry, fork_id(), ancestry, cut, events);
    Ok(
        CounterfactualCoordinatorV1::new(&mut setup.store).recompute_suffix(
            &suffix_request(&setup.fixture),
            &mut stager,
            &FixtureValues,
            &mut GenericForksOnlyV1,
        )?,
    )
}

fn a_prefix_short_of_the_cut_fails_a_verified_prefix_driver<B: RecordingBackend>() -> TestResult {
    let (mut registry, _) = echo_registry(true, EchoCause::Absent)?;
    let mut setup = echo_setup::<B>(&mut registry)?;
    let run = run_with_a_short_prefix(&mut setup, &mut registry)?;
    assert_eq!(run.failure, Some(Failure::PluginFailure));
    assert_eq!(head(&setup)?, CUT_SEQ + 1);
    Ok(())
}
both_backends!(a_prefix_short_of_the_cut_fails_a_verified_prefix_driver);

/// What a value port answers for every digest.
#[derive(Clone, Copy)]
enum Answer {
    /// The bytes of [`VALUE`].
    Held,
    Nothing,
    /// The canonical bytes of the integer -1, which the fixture digest does
    /// not bind.
    Other,
    /// Exactly the largest accepted value.
    Largest,
    /// One byte more than the largest accepted value.
    Oversize,
    StorageDown,
    StaleBinding,
    UnknownOutcome,
}

fn largest_bytes() -> Vec<u8> {
    vec![0x5a; MAX_INTERVENTION_VALUE_BYTES_V1]
}

fn oversize_bytes() -> Vec<u8> {
    vec![0x5a; MAX_INTERVENTION_VALUE_BYTES_V1 + 1]
}

/// A value port that gives every digest the same answer and records the
/// digests it is asked for.
struct ScriptedValues {
    answer: Answer,
    calls: RefCell<Vec<[u8; 32]>>,
}

impl ScriptedValues {
    const fn answering(answer: Answer) -> Self {
        Self {
            answer,
            calls: RefCell::new(Vec::new()),
        }
    }

    fn calls(&self) -> usize {
        self.calls.borrow().len()
    }
}

impl CounterfactualInterventionValueReadPortV1 for ScriptedValues {
    fn value_bytes(&self, value_digest: &[u8; 32]) -> Result<Option<Vec<u8>>, CoreError> {
        self.calls.borrow_mut().push(*value_digest);
        match self.answer {
            Answer::Held => Ok(Some(VALUE.to_vec())),
            Answer::Nothing => Ok(None),
            Answer::Other => Ok(Some(vec![0x20])),
            Answer::Largest => Ok(Some(largest_bytes())),
            Answer::Oversize => Ok(Some(oversize_bytes())),
            Answer::StorageDown => Err(CoreError::Storage("down".to_owned())),
            Answer::StaleBinding => Err(CoreError::ModeBindingStale),
            Answer::UnknownOutcome => Err(CoreError::StorageOutcomeUnknown("lost".to_owned())),
        }
    }
}

/// A stager observation whose one target matches the fixture Interventions.
fn targeted() -> Observed {
    (vec![target(7, "velocity")], Vec::new())
}

fn targeted_stager<B>(_: &B, _: TimelineId, source: &Source) -> TestResult<DeclaringStager> {
    DeclaringStager::new(source, observing(&targeted()))
}

/// A world on either route whose first Tick delivered [`VALUE`], with what
/// that Tick's stager saw.
fn targeted_world<B: ClassifiedBackend>(
    generic: bool,
    edit: fn(&mut CounterfactualPlanV1),
) -> TestResult<(ClassifiedSetup<B>, Stager)> {
    let (mut world, stager) = setup_classified_with::<B, _, _>(generic, edit, targeted_stager)?;
    world.setup.declared = stager.declarations;
    Ok((world, stager.inner))
}

/// Recompute the world's suffix with a targeted stager reading `values`.
fn run_targeted<B: ClassifiedBackend>(
    world: &mut ClassifiedSetup<B>,
    generic: bool,
    values: &dyn CounterfactualInterventionValueReadPortV1,
) -> (Suffix, Stager) {
    let mut lender = Lender::new(&world.authority, &world.permit);
    let request = CounterfactualSuffixRequestV1 {
        fork_append_authority: append_authority(generic),
        ..suffix_request(&world.setup.fixture)
    };
    let mut stager = DeclaringStager {
        inner: observing(&targeted()),
        declarations: world.setup.declared.clone(),
        tamper: None,
    };
    let result = CounterfactualCoordinatorV1::new(&mut world.setup.store).recompute_suffix(
        &request,
        &mut stager,
        values,
        &mut lender,
    );
    (result, stager.inner)
}

/// Every Tick reads and checks its delivered values again, one read per
/// delivered Intervention.
fn every_tick_reads_and_delivers_the_value<B: ClassifiedBackend>(generic: bool) -> TestResult {
    let (mut world, admitted) = targeted_world::<B>(generic, NO_EDIT)?;
    let first = (INTERVENTION_A_ID, VALUE.to_vec());
    let both = vec![first.clone(), (INTERVENTION_B_ID, VALUE.to_vec())];
    assert_eq!(admitted.delivered, vec![vec![first.clone()]]);
    let values = ScriptedValues::answering(Answer::Held);
    let (result, stager) = run_targeted(&mut world, generic, &values);
    assert_eq!(result?.failure, None);
    let expected: Vec<Vec<Delivery>> = (FRONTIER_TICK + 1..=HORIZON_TICK)
        .map(|tick| {
            if tick >= 13 {
                both.clone()
            } else {
                vec![first.clone()]
            }
        })
        .collect();
    assert_eq!(stager.delivered, expected);
    assert_eq!(values.calls(), 1 + 2 * 8);
    Ok(())
}
every_route!(every_tick_reads_and_delivers_the_value);

/// A value that fails its check seals the suffix at the Tick it rides, which
/// commits nothing.
fn a_rejected_value_seals_the_suffix_at_its_tick<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let rows: [(
        Answer,
        InterventionValueRejectionV1,
        CounterfactualTerminalErrorCodeV1,
    ); 3] = [
        (
            Answer::Nothing,
            InterventionValueRejectionV1::Missing,
            CounterfactualTerminalErrorCodeV1::FrozenArtifactMissing,
        ),
        (
            Answer::Other,
            InterventionValueRejectionV1::DigestMismatch,
            CounterfactualTerminalErrorCodeV1::FrozenArtifactDigestMismatch,
        ),
        (
            Answer::Oversize,
            InterventionValueRejectionV1::OutOfBounds,
            CounterfactualTerminalErrorCodeV1::ResourceLimitExceeded,
        ),
    ];
    for (answer, rejection, code) in rows {
        let (mut world, _) = targeted_world::<B>(generic, NO_EDIT)?;
        let (result, stager) =
            run_targeted(&mut world, generic, &ScriptedValues::answering(answer));
        assert!(stager.delivered.is_empty());
        let failure = Failure::InterventionValueRejected(rejection);
        assert_failed_at(&world.setup, &result?, failure, code, FRONTIER_TICK + 1)?;
    }
    Ok(())
}
every_route!(a_rejected_value_seals_the_suffix_at_its_tick);

fn second_assigns_an_artifact(plan: &mut CounterfactualPlanV1) {
    plan.interventions[1].operation = InterventionOperationV1::AssignArtifact;
}

fn an_artifact_assignment_fails_the_tick_it_first_rides<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let (mut world, _) = targeted_world::<B>(generic, second_assigns_an_artifact)?;
    let (result, stager) = run_targeted(&mut world, generic, &FixtureValues);
    assert_eq!(
        stager.delivered,
        vec![vec![(INTERVENTION_A_ID, VALUE.to_vec())]]
    );
    let failure =
        Failure::InterventionValueRejected(InterventionValueRejectionV1::UnsupportedOperation);
    assert_failed_at(
        &world.setup,
        &result?,
        failure,
        CounterfactualTerminalErrorCodeV1::SchemaUnsupported,
        13,
    )
}
every_route!(an_artifact_assignment_fails_the_tick_it_first_rides);

/// A failed read is a call error that commits nothing, so the call is
/// retried.
fn a_failed_value_read_leaves_the_tick_to_be_retried<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let (mut world, _) = targeted_world::<B>(generic, NO_EDIT)?;
    let values = ScriptedValues::answering(Answer::StorageDown);
    let (result, stager) = run_targeted(&mut world, generic, &values);
    assert_eq!(result, Err(STORAGE));
    assert!(stager.delivered.is_empty());
    assert_eq!(classified_head(&world)?, FIRST_TICK_HEAD);
    let (retried, _) = run_targeted(&mut world, generic, &FixtureValues);
    assert_eq!(retried?.failure, None);
    Ok(())
}
every_route!(a_failed_value_read_leaves_the_tick_to_be_retried);

fn a_value_missing_at_a_later_admission_writes_nothing<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let (mut world, _) = targeted_world::<B>(generic, NO_EDIT)?;
    let mut lender = Lender::new(&world.authority, &world.permit);
    let mut stager = DeclaringStager::new(&world.setup.source, observing(&targeted()))?;
    let fixture = &world.setup.fixture;
    let request = CounterfactualAdmissionRequestV1 {
        fork: world.fork,
        fork_append_authority: append_authority(generic),
        ..admission_request(
            &fixture.plan,
            &fixture.profile,
            &fixture.snapshot,
            &fixture.claim,
        )
    };
    let admitted = CounterfactualCoordinatorV1::new(&mut world.setup.store).admit(
        &request,
        &Authority,
        &mut world.setup.source,
        &mut stager,
        &ScriptedValues::answering(Answer::Nothing),
        &mut lender,
    );
    assert_eq!(
        admitted,
        Err(AdmissionError::InterventionValueRejected(
            InterventionValueRejectionV1::Missing
        ))
    );
    assert!(lender.calls.is_empty());
    assert!(stager.inner.seen.is_empty());
    assert_eq!(classified_head(&world)?, FIRST_TICK_HEAD);
    Ok(())
}
every_route!(a_value_missing_at_a_later_admission_writes_nothing);

/// A store after the first admission of the plan `edit` changes, with the
/// stager that staged it and the admission's answer.
type FirstAdmission<B> = (
    B,
    Stager,
    Result<CounterfactualGenerationReceiptV1, AdmissionError>,
);

fn admit_reading<B: RecordingBackend>(
    edit: fn(&mut CounterfactualPlanV1),
    observed: &Observed,
    values: &dyn CounterfactualInterventionValueReadPortV1,
) -> TestResult<FirstAdmission<B>> {
    let mut store = B::open()?;
    let mut seeded = seed(&mut store, edit, &boundary_prefix()?, CUT_SEQ)?;
    let mut stager = DeclaringStager::new(&seeded.source, observing(observed))?;
    let request = admission_request(
        &seeded.plan,
        &seeded.profile,
        &seeded.snapshot,
        &seeded.claim,
    );
    let admitted = CounterfactualCoordinatorV1::new(&mut store).admit(
        &request,
        &Authority,
        &mut seeded.source,
        &mut stager,
        values,
        &mut GenericForksOnlyV1,
    );
    Ok((store, stager.inner, admitted))
}

const fn rejected(rejection: InterventionValueRejectionV1) -> AdmissionError {
    AdmissionError::InterventionValueRejected(rejection)
}

fn a_refused_value_writes_nothing_at_admission<B: RecordingBackend>() -> TestResult {
    let rows: [(Answer, AdmissionError); 6] = [
        (
            Answer::Nothing,
            rejected(InterventionValueRejectionV1::Missing),
        ),
        (
            Answer::Other,
            rejected(InterventionValueRejectionV1::DigestMismatch),
        ),
        (
            Answer::Oversize,
            rejected(InterventionValueRejectionV1::OutOfBounds),
        ),
        (
            Answer::StorageDown,
            AdmissionError::Store(CounterfactualStoreErrorV1::StorageFailure),
        ),
        (
            Answer::StaleBinding,
            AdmissionError::Store(CounterfactualStoreErrorV1::ModeBindingStale),
        ),
        (
            Answer::UnknownOutcome,
            AdmissionError::Store(CounterfactualStoreErrorV1::OutcomeUnknown),
        ),
    ];
    for (answer, error) in rows {
        let values = ScriptedValues::answering(answer);
        let (store, stager, admitted) = admit_reading::<B>(NO_EDIT, &targeted(), &values)?;
        assert_eq!(admitted, Err(error));
        assert!(stager.seen.is_empty());
        let asked = intervention_value_digest_of_bytes_v1(&VALUE);
        assert_eq!(values.calls.into_inner(), vec![asked]);
        assert_eq!(store.logical_head(fork_id())?.as_u64(), CUT_SEQ);
    }
    Ok(())
}
both_backends!(a_refused_value_writes_nothing_at_admission);

fn first_binds_the_largest_value(plan: &mut CounterfactualPlanV1) {
    plan.interventions[0].value_digest = intervention_value_digest_of_bytes_v1(&largest_bytes());
}

fn first_binds_an_oversize_value(plan: &mut CounterfactualPlanV1) {
    plan.interventions[0].value_digest = intervention_value_digest_of_bytes_v1(&oversize_bytes());
}

fn a_value_of_the_largest_size_is_delivered_and_one_byte_more_is_not<B: RecordingBackend>(
) -> TestResult {
    let values = ScriptedValues::answering(Answer::Largest);
    let (_, stager, admitted) =
        admit_reading::<B>(first_binds_the_largest_value, &targeted(), &values)?;
    assert!(admitted.is_ok());
    assert_eq!(
        stager.delivered,
        vec![vec![(INTERVENTION_A_ID, largest_bytes())]]
    );
    let values = ScriptedValues::answering(Answer::Oversize);
    let (_, _, refused) = admit_reading::<B>(first_binds_an_oversize_value, &targeted(), &values)?;
    assert_eq!(
        refused,
        Err(rejected(InterventionValueRejectionV1::OutOfBounds))
    );
    Ok(())
}
both_backends!(a_value_of_the_largest_size_is_delivered_and_one_byte_more_is_not);

fn first_assigns_an_artifact(plan: &mut CounterfactualPlanV1) {
    plan.interventions[0].operation = InterventionOperationV1::AssignArtifact;
}

/// The value is read before the operation is checked.
fn an_artifact_assignment_is_refused_after_its_read<B: RecordingBackend>() -> TestResult {
    let rows: [(Answer, InterventionValueRejectionV1); 2] = [
        (
            Answer::Held,
            InterventionValueRejectionV1::UnsupportedOperation,
        ),
        (Answer::Nothing, InterventionValueRejectionV1::Missing),
    ];
    for (answer, rejection) in rows {
        let values = ScriptedValues::answering(answer);
        let (_, _, admitted) = admit_reading::<B>(first_assigns_an_artifact, &targeted(), &values)?;
        assert_eq!(admitted, Err(rejected(rejection)));
    }
    Ok(())
}
both_backends!(an_artifact_assignment_is_refused_after_its_read);

/// With no declared target no value is read, at admission or after it.
fn an_untargeted_value_is_never_read<B: RecordingBackend>() -> TestResult {
    let values = ScriptedValues::answering(Answer::Nothing);
    let (_, stager, admitted) = admit_reading::<B>(NO_EDIT, &(Vec::new(), Vec::new()), &values)?;
    assert!(admitted.is_ok());
    assert_eq!(stager.delivered, vec![Vec::new()]);
    let mut setup = prepare::<B>()?;
    let mut declaring = DeclaringStager {
        inner: Stager::default(),
        declarations: setup.declared.clone(),
        tamper: None,
    };
    let run = CounterfactualCoordinatorV1::new(&mut setup.store).recompute_suffix(
        &suffix_request(&setup.fixture),
        &mut declaring,
        &values,
        &mut GenericForksOnlyV1,
    )?;
    assert_eq!(run.failure, None);
    assert_eq!(values.calls(), 0);
    Ok(())
}
both_backends!(an_untargeted_value_is_never_read);

/// A stale basis is reported before any value is read.
fn a_stale_basis_is_reported_before_a_missing_value<B: ClassifiedBackend>(
    generic: bool,
) -> TestResult {
    let (mut world, _) = targeted_world::<B>(generic, NO_EDIT)?;
    let mut facts = world.setup.fixture.facts;
    ERASURE_CHANGE(&mut facts);
    world
        .setup
        .store
        .publish_counterfactual_facts(world.fork, facts)?;
    let values = ScriptedValues::answering(Answer::Nothing);
    let (result, _) = run_targeted(&mut world, generic, &values);
    assert_failed_at(
        &world.setup,
        &result?,
        Failure::InvalidationConflict(InvalidationConflictV1::ErasureEpoch),
        CounterfactualTerminalErrorCodeV1::InvalidationConflict,
        FRONTIER_TICK + 1,
    )?;
    assert_eq!(values.calls(), 0);
    Ok(())
}
every_route!(a_stale_basis_is_reported_before_a_missing_value);

/// The dry run refuses what the admission refuses, and otherwise declares the
/// rows the admission records.
fn the_dry_run_declares_the_rows_the_admission_records<B: RecordingBackend>() -> TestResult {
    let (mut registry, _) = echo_registry(false, EchoCause::Absent)?;
    let setup = echo_setup::<B>(&mut registry)?;
    let (nodes, edges) = recorded(&setup)?;
    let (mut fresh, log) = echo_registry(false, EchoCause::Absent)?;
    let mut store = B::open()?;
    let seeded = seed(&mut store, |_| {}, &boundary_prefix()?, CUT_SEQ)?;
    restored_inherited(&store, &mut fresh)?;
    let mut stager = echo_stager(&store, &mut fresh)?;
    let generation = setup.fixture.receipt.generation();
    let ticks = (FRONTIER_TICK, CUT_SEQ);
    let missing = declare_generation(
        &mut stager,
        &NoInterventionValuesV1,
        &store,
        &seeded.plan,
        generation,
        ticks,
    );
    assert_eq!(
        missing,
        Err(rejected(InterventionValueRejectionV1::Missing))
    );
    let declared = declare_generation(
        &mut stager,
        &FixtureValues,
        &store,
        &seeded.plan,
        generation,
        ticks,
    )?;
    let admitted = |tick: u64| tick <= FRONTIER_TICK;
    let first_nodes = declared
        .nodes
        .iter()
        .filter(|row| admitted(row.coordinate().tick()))
        .count();
    assert_eq!(first_nodes, nodes.len());
    assert!(nodes.iter().all(|row| declared.nodes.contains(row)));
    assert!(edges.iter().all(|row| declared.edges.contains(row)));
    // The refused Tick ran no Driver, so only the declared Ticks are logged.
    let seen: Vec<Vec<Vec<u8>>> = log
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|step| step.values.clone())
        .collect();
    let one = vec![VALUE.to_vec()];
    let two = vec![VALUE.to_vec(), VALUE.to_vec()];
    let expected: Vec<Vec<Vec<u8>>> = (FRONTIER_TICK..=HORIZON_TICK)
        .map(|tick| if tick >= 13 { two.clone() } else { one.clone() })
        .collect();
    assert_eq!(seen, expected);
    Ok(())
}
both_backends!(the_dry_run_declares_the_rows_the_admission_records);
