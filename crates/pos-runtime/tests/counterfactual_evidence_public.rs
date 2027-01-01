//! The Fork read and the room Plugin accessor behind Preview Evidence, over
//! the Memory and `SQLite` stores.
//!
//! Three Drivers run a Fork of a factual root that holds one recorded Tick.
//! `signal` reacts to assigned values and to `echo`, `echo` reacts to
//! `signal`, and an observer that owns no Event type steps with them. In one
//! world `echo` writes a type the public may not read, which `signal`
//! subscribes to as a verified-prefix Driver.

use std::cell::RefCell;
use std::error::Error;
use std::sync::{Arc, OnceLock};

use pos_conformance::counterfactual::dependency::{
    validate_input_dependency_order_v1, InputDependencyV1,
};
use pos_conformance::counterfactual::plan::{
    CounterfactualPlanContractErrorV1, CounterfactualPlanV1, FrozenArtifactDescriptorV1,
    PlanExecutionProfileRefV1, PlanTrustPolicyRefV1,
};
use pos_conformance::counterfactual::{InterventionOperationV1, InterventionV1};
use pos_conformance::{
    draft_execution_profile_bytes_v1, draft_trust_policy_snapshot_bytes_v1, ExecutionProfileV1,
    ReplayClaimV1, TrustPolicySnapshotV1, UnknownEdgePolicyV1,
};
use pos_core::counterfactual_store::test_fixtures::SeededFactualTickV1;
use pos_core::{
    factual_classification_bundle_digest, factual_event_schema_id, fork_ancestry,
    ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
    ArtifactTransitionRuleV1, CanonicalBytes, Capability, ConsentCapabilityToken, ConsentError,
    ConsentGate, CoreError, CounterfactualDependencyReadPortV1,
    CounterfactualDependencyRecordingPortV1, CounterfactualFactsV1, CounterfactualStoreErrorV1,
    CounterfactualStorePortV1, DependencyEdgeRecordV1, DependencyNodeCoordinateV1,
    DependencyNodeRecordV1, DependencyPageRequestV1, DependencyPageV1, DependencyReadScopeV1,
    EntityId, ErasureArtifactClassV1, ErasureContainmentGateV1, ErasureReferenceV1,
    ErasureReplayClaimV1, Event, EventDraft, EventReadBounds, EventStore, FactualCutV1,
    FactualFoldCursorV1, FactualFoldWindowV1, FactualHeadV1, FactualNextSegmentV1,
    FactualOwnerIdV1, FactualPrefixReadPortV1, ForkGenerationV1, Hash, Kind, Plugin, PluginId,
    RecordedDependencyClassV1, RecordedNodeOriginV1, RegisteredArtifactV1, ReplayClaimEvaluationV1,
    ReplayClaimEvaluatorV1, Seq, SeqRange, TickDependencyRecordV1, Timeline, TimelineId,
    TimelineMeta, FACTUAL_PROVIDER_REQUEST_SCHEMA_ID_V1, FACTUAL_PROVIDER_RESPONSE_SCHEMA_ID_V1,
    FACTUAL_STEP_SCHEMA_ID_V1, MAX_DEPENDENCY_PAGE_ROWS_V1, MAX_PIPELINE_DRAFTS_PER_BATCH,
};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualAdmissionErrorV1, CounterfactualAdmissionRequestV1, CounterfactualCoordinatorV1,
    CounterfactualForkAppendAuthorityV1, CounterfactualFrontierDerivationV1,
    CounterfactualFrontierSourceV1, CounterfactualFrozenArtifactsV1, CounterfactualHostPreflightV1,
    CounterfactualInterventionAuthorityV1, FrozenArtifactAvailabilityV1, GenericForksOnlyV1,
    InterventionDecisionV1,
};
use pos_runtime::counterfactual::declared_generation::declare_generation;
use pos_runtime::counterfactual::evidence::{
    CounterfactualEvidenceErrorV1 as EvidenceError, EvidenceChangeV1, EvidenceInputV1,
    EvidenceKnowledgeV1, EvidenceReactionV1, ForkEvidenceHostV1, ForkEvidenceReadV1,
    ForkEvidenceV1, MAX_EVIDENCE_DECLARED_INPUTS_V1,
};
use pos_runtime::counterfactual::host_ports::CounterfactualEventReadPortV1;
use pos_runtime::counterfactual::intervention_value::intervention_value_cbor_v1;
use pos_runtime::counterfactual::registry_stager::RegistryBackedStagerV1;
use pos_runtime::counterfactual::request_plan::intervention_value_digest_of_bytes_v1;
use pos_runtime::counterfactual::suffix::{
    CounterfactualSuffixErrorV1, CounterfactualSuffixRequestV1,
};
use pos_runtime::driver::{DeclaredOutputV1, DirectInputRefV1, InterventionTargetV1, StepOutput};
use pos_runtime::{
    CounterfactualInterventionValueReadPortV1, DomainImplementationKindV1, Driver,
    NoInterventionValuesV1, ObservationView, PluginAvailabilityV1, PluginIsolationV1, PluginPinV1,
    PluginRegistrationV1, PluginRegistry, RoomCorrelationIdV1, RoomParticipantKindV1,
    RoomParticipantV1, RoomPluginEvidenceV1, RoomPluginRefV1, RoomPluginTrustV1, RuntimeError,
    ScenarioRoomDescriptorV1, ScenarioRoomInputV1, TimelineHistorySegment,
};
use pos_store::memory::MemoryStore;
use pos_store::sqlite::SqliteStore;
use pos_store::ClassifiedCounterfactualStorePortV1;
use pos_time::counterfactual::dependency_graph::DependencyGraphBoundsV1;
use pos_time::counterfactual::prefix_seeded_source::PrefixSeededFrontierSourceV1;
use ulid::Ulid;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SIGNAL_TYPE: &str = "agent.probe.signal";
const ECHO_TYPE: &str = "agent.probe.echo";
const REQUEST_TYPE: &str = "agent.request_issued.v1";
const RESPONSE_TYPE: &str = "runtime.recorded_output";
/// A consent-sensitive type, which the public may not read.
const HIDDEN_TYPE: &str = "persona.probe.echo";
const TARGET_SCHEMA: u32 = 9001;
const COMPOSITION: [u8; 32] = [6; 32];
const ROOM_ID: &str = "room.probe";
const ROOM_DIGEST: [u8; 32] = [2; 32];
const PROVENANCE: [u8; 32] = [0x82; 32];
/// The artifact digest of the recorded factual Tick's one node.
const PREFIX_NODE: [u8; 32] = [1; 32];
/// The first Tick the Fork recomputes.
const FIRST_TICK: u64 = 2;
const BOUNDS: DependencyGraphBoundsV1 = DependencyGraphBoundsV1 {
    max_nodes: 100_000,
    max_edges: 100_000,
};

const fn root_id() -> TimelineId {
    TimelineId::from_ulid(Ulid(0x6100))
}

const fn fork_id() -> TimelineId {
    TimelineId::from_ulid(Ulid(0x6200))
}

const fn generation() -> ForkGenerationV1 {
    ForkGenerationV1 {
        fork: fork_id(),
        generation: 1,
    }
}

const fn entity() -> EntityId {
    EntityId::from_ulid(Ulid(9))
}

trait Backend:
    EventStore
    + CounterfactualStorePortV1
    + CounterfactualDependencyRecordingPortV1
    + ClassifiedCounterfactualStorePortV1
    + CounterfactualDependencyReadPortV1
    + FactualPrefixReadPortV1
    + Sized
{
    fn open() -> TestResult<Self>;

    fn seed_prefix(&mut self, ticks: &[SeededFactualTickV1]) -> TestResult;
}

impl Backend for MemoryStore {
    fn open() -> TestResult<Self> {
        Ok(Self::new())
    }

    fn seed_prefix(&mut self, ticks: &[SeededFactualTickV1]) -> TestResult {
        Ok(self.seed_factual_prefix(root_id(), ticks)?)
    }
}

impl Backend for SqliteStore {
    fn open() -> TestResult<Self> {
        Ok(Self::open_in_memory()?)
    }

    fn seed_prefix(&mut self, ticks: &[SeededFactualTickV1]) -> TestResult {
        Ok(self.seed_factual_prefix(root_id(), ticks)?)
    }
}

struct ProbePlugin {
    id: PluginId,
    name: &'static str,
    owned: Vec<String>,
    has_driver: bool,
}

impl ProbePlugin {
    fn new(name: &'static str, owned: &[&str]) -> Self {
        Self {
            id: PluginId::new(),
            name,
            owned: owned.iter().map(|kind| (*kind).to_owned()).collect(),
            has_driver: false,
        }
    }

    /// A Plugin that is registered with a Driver.
    fn driven(name: &'static str, owned: &[&str]) -> Self {
        Self {
            has_driver: true,
            ..Self::new(name, owned)
        }
    }
}

impl Plugin for ProbePlugin {
    fn id(&self) -> PluginId {
        self.id
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: self.owned.iter().map(Kind::new).collect(),
            has_driver: self.has_driver,
            ..Capability::default()
        }
    }
}

/// Emits `outputs` drafts, each naming every Event it sees, and the `extra`
/// nodes once it sees an Event. It names every Intervention it sees in each
/// draft if `names_interventions`, and in its step only otherwise.
struct ProbeDriver {
    name: &'static str,
    event_type: Option<&'static str>,
    outputs: u64,
    subscriptions: Vec<Kind>,
    targets: Vec<&'static str>,
    names_interventions: bool,
    extra: Arc<OnceLock<Vec<Hash>>>,
}

impl ProbeDriver {
    /// The inputs of the step, then those of each draft.
    fn inputs(
        &self,
        observations: &ObservationView<'_>,
    ) -> (Vec<DirectInputRefV1>, Vec<DirectInputRefV1>) {
        let node = |digest| DirectInputRefV1::NodeDigest { digest };
        let events = observations.events();
        let roots: Vec<DirectInputRefV1> = observations
            .interventions()
            .iter()
            .map(|intervention| node(intervention.root()))
            .collect();
        let (step_inputs, mut inputs) = if self.names_interventions {
            (Vec::new(), roots)
        } else {
            (roots, Vec::new())
        };
        inputs.extend(
            events
                .iter()
                .map(|event| DirectInputRefV1::CommittedEvent { seq: event.seq }),
        );
        let extra = self.extra.get().filter(|_| !events.is_empty());
        inputs.extend(extra.into_iter().flatten().copied().map(node));
        (step_inputs, inputs)
    }
}

impl Driver for ProbeDriver {
    fn name(&self) -> &'static str {
        self.name
    }

    fn step(
        &mut self,
        _: TimelineId,
        observations: ObservationView<'_>,
    ) -> Result<StepOutput, RuntimeError> {
        let (step_inputs, direct_inputs) = self.inputs(&observations);
        let outputs = self
            .event_type
            .into_iter()
            .flat_map(|event_type| (0..self.outputs).map(move |index| (event_type, index)))
            .map(|(event_type, index)| DeclaredOutputV1 {
                draft: EventDraft::new(
                    entity(),
                    Kind::new(event_type),
                    CanonicalBytes::from_vec(index.to_be_bytes().to_vec()),
                ),
                direct_inputs: direct_inputs.clone(),
            })
            .collect();
        Ok(StepOutput::declared(step_inputs, outputs))
    }

    fn event_subscriptions(&self) -> &[Kind] {
        &self.subscriptions
    }

    /// Only a verified-prefix Driver may subscribe to a consent-sensitive type.
    fn requires_verified_event_prefix(&self) -> bool {
        self.subscriptions
            .iter()
            .any(|kind| kind.as_str() == HIDDEN_TYPE)
    }

    fn intervention_targets(&self) -> Vec<InterventionTargetV1> {
        self.targets
            .iter()
            .map(|field| InterventionTargetV1 {
                target_schema_id: TARGET_SCHEMA,
                target_field: (*field).to_owned(),
            })
            .collect()
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

/// A host policy that lets a Driver draft a type the public may not read.
struct AllowsEveryDraft;

impl ConsentGate for AllowsEveryDraft {
    fn check_consent(
        &self,
        _: TimelineId,
        _: EntityId,
        _: &Kind,
        _: u64,
        _: u64,
    ) -> Result<ConsentCapabilityToken, ConsentError> {
        Err(ConsentError::NoConsent)
    }

    fn authorize_event(
        &self,
        _: TimelineId,
        _: EntityId,
        _: &Kind,
        _: u64,
        _: u64,
    ) -> Result<(), ConsentError> {
        Ok(())
    }
}

/// The `signal` and `echo` Plugins and the observer Driver, in that order;
/// `echo` writes `echo_type`.
fn world_registry(
    signal_outputs: u64,
    echo_type: &'static str,
    extra: &Arc<OnceLock<Vec<Hash>>>,
) -> TestResult<PluginRegistry> {
    observed(probe_registry(signal_outputs, echo_type, extra)?)
}

/// The `signal` and `echo` Plugins of [`world_registry`].
fn probe_registry(
    signal_outputs: u64,
    echo_type: &'static str,
    extra: &Arc<OnceLock<Vec<Hash>>>,
) -> TestResult<PluginRegistry> {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    let mut registry = PluginRegistry::new().with_erasure_gate(gate);
    let signal = ProbeDriver {
        name: "signal-driver",
        event_type: Some(SIGNAL_TYPE),
        outputs: signal_outputs,
        subscriptions: vec![Kind::new(echo_type)],
        targets: vec!["signal", "bias"],
        names_interventions: true,
        extra: Arc::clone(extra),
    };
    let echo = ProbeDriver {
        name: "echo-driver",
        event_type: Some(echo_type),
        outputs: 1,
        subscriptions: vec![Kind::new(SIGNAL_TYPE)],
        targets: vec!["echo-bias"],
        names_interventions: false,
        extra: Arc::default(),
    };
    let signal_plugin = ProbePlugin::driven("probe-signal", &[SIGNAL_TYPE]);
    let echo_plugin = ProbePlugin::driven("probe-echo", &[echo_type]);
    registry.register_generated(&signal_plugin, None, Some(Box::new(signal)))?;
    registry.register_generated(&echo_plugin, None, Some(Box::new(echo)))?;
    Ok(registry)
}

/// `registry` with the observer Driver last, composed.
fn observed(mut registry: PluginRegistry) -> TestResult<PluginRegistry> {
    let observer = ProbeDriver {
        name: "observer-driver",
        event_type: None,
        outputs: 0,
        subscriptions: Vec::new(),
        targets: Vec::new(),
        names_interventions: false,
        extra: Arc::default(),
    };
    registry.register_driver(Box::new(observer))?;
    registry.compose_non_participant_drivers()?;
    Ok(registry)
}

fn value_micro(index: u8) -> i64 {
    100 + i64::from(index)
}

struct Values(Vec<Vec<u8>>);

impl Values {
    fn of(indexes: impl Iterator<Item = u8>) -> Self {
        Self(
            indexes
                .map(|index| intervention_value_cbor_v1(value_micro(index)))
                .collect(),
        )
    }
}

impl CounterfactualInterventionValueReadPortV1 for Values {
    fn value_bytes(&self, value_digest: &[u8; 32]) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self
            .0
            .iter()
            .find(|value| intervention_value_digest_of_bytes_v1(value) == *value_digest)
            .cloned())
    }
}

/// The `index`th Intervention: the `ordinal`th of `tick` on `field`.
fn intervention(index: u8, tick: u64, ordinal: u32, field: &str) -> InterventionV1 {
    let bytes = intervention_value_cbor_v1(value_micro(index));
    InterventionV1 {
        intervention_id: [index + 1; 16],
        target_schema_id: TARGET_SCHEMA,
        target_entity_id: "probe-entity".to_owned(),
        target_field: field.to_owned(),
        operation: InterventionOperationV1::AssignValue,
        value_digest: intervention_value_digest_of_bytes_v1(&bytes),
        effective_tick: tick,
        ordinal,
        principal_id: "principal:operator".to_owned(),
        capability: "intervene".to_owned(),
        consent_epoch: 3,
        consent_decision_digest: [4; 32],
        rationale: "what if".to_owned(),
        provenance_digest: [6; 32],
    }
}

/// Twelve values on `signal` and `bias` at the first Tick, one more at the
/// second, and one on `echo-bias`, which `echo` names in its step only.
fn many_interventions() -> Vec<InterventionV1> {
    let mut interventions: Vec<InterventionV1> = (0..12_u8)
        .map(|index| {
            let field = if index % 2 == 0 { "signal" } else { "bias" };
            intervention(index, FIRST_TICK, u32::from(index), field)
        })
        .collect();
    interventions.push(intervention(12, FIRST_TICK + 1, 0, "signal"));
    interventions.push(intervention(13, FIRST_TICK + 1, 1, "echo-bias"));
    interventions
}

fn execution_profile() -> TestResult<ExecutionProfileV1> {
    let bytes = draft_execution_profile_bytes_v1("deterministic-local-v1")?;
    Ok(ExecutionProfileV1::from_canonical_cbor(&bytes)?)
}

fn trust_snapshot() -> TestResult<TrustPolicySnapshotV1> {
    let bytes = draft_trust_policy_snapshot_bytes_v1()?;
    Ok(TrustPolicySnapshotV1::from_canonical_cbor(&bytes)?)
}

/// The sealed plan of `ticks` Ticks after the recorded Tick.
fn sealed_plan(ticks: u64, interventions: Vec<InterventionV1>) -> TestResult<CounterfactualPlanV1> {
    let mut plan = CounterfactualPlanV1 {
        plan_id: [1; 16],
        room_id: ROOM_ID.to_owned(),
        room_digest: ROOM_DIGEST,
        parent_timeline_id: root_id().inner().to_bytes(),
        parent_cut_seq: 1,
        parent_cut_tick: FIRST_TICK - 1,
        parent_cut_digest: [4; 32],
        first_tick: FIRST_TICK,
        horizon_tick: FIRST_TICK + ticks - 1,
        interventions,
        exogenous_descriptors: Vec::new(),
        fixed_policy_descriptors: Vec::new(),
        classification_bundle_digest: *factual_classification_bundle_digest().as_bytes(),
        unknown_edge_policy: UnknownEdgePolicyV1::FullSuffixFromCut,
        execution_profile: PlanExecutionProfileRefV1::from_execution_profile_v1(
            &execution_profile()?,
        )?,
        trust_policy: PlanTrustPolicyRefV1::from_trust_policy_snapshot_v1(&trust_snapshot()?)?,
        plugin_composition_digest: COMPOSITION,
        scheduler_digest: [7; 32],
        numeric_profile_digest: [8; 32],
        budget_digest: [9; 32],
        failure_policy_digest: [10; 32],
        replay_claim: ReplayClaimV1::Exact,
        previous_plan_digest: None,
        plan_digest: [0; 32],
    };
    plan.plan_digest = plan.digest()?;
    plan.validate()?;
    Ok(plan)
}

/// A committed factual Tick over the root's first `last` Events, with one node
/// for each `bound` Event. Their schema is one `signal` subscribes to.
fn recorded_tick(
    last: u64,
    bound: &[(u64, RecordedDependencyClassV1, [u8; 32])],
) -> TestResult<SeededFactualTickV1> {
    let tick = FIRST_TICK - 1;
    let mut nodes = Vec::new();
    for (ordinal, (_, class, digest)) in (0..).zip(bound) {
        nodes.push(DependencyNodeRecordV1::try_new(
            DependencyNodeCoordinateV1::try_new(
                tick,
                0,
                "factual".to_owned(),
                ordinal,
                factual_event_schema_id(ECHO_TYPE),
                Hash::from_bytes(*digest),
            )?,
            *class,
            RecordedNodeOriginV1::Committed,
            Vec::new(),
            Hash::from_bytes([0x71; 32]),
        )?);
    }
    Ok(SeededFactualTickV1 {
        record: TickDependencyRecordV1::try_new(
            tick,
            RecordedNodeOriginV1::Committed,
            nodes,
            Vec::new(),
        )?,
        first_seq: Seq::from_u64(1),
        last_seq: Seq::from_u64(last),
        event_nodes: bound
            .iter()
            .map(|(seq, _, digest)| (Seq::from_u64(*seq), Hash::from_bytes(*digest)))
            .collect(),
    })
}

/// The recorded Tick of one node that stands for the root's one Event.
fn seeded_tick() -> TestResult<SeededFactualTickV1> {
    let class = RecordedDependencyClassV1::EndogenousRecomputed;
    recorded_tick(1, &[(1, class, PREFIX_NODE)])
}

struct ReadView<'a, B>(&'a B);

impl<B: CounterfactualDependencyReadPortV1> CounterfactualDependencyReadPortV1 for ReadView<'_, B> {
    fn read_sealed_prefix(
        &self,
        timeline: pos_core::TimelineId,
        through_tick: u64,
        digests: &[pos_core::Hash],
    ) -> Result<Option<pos_core::SealedPrefixV1>, CounterfactualStoreErrorV1> {
        self.0.read_sealed_prefix(timeline, through_tick, digests)
    }

    fn read_dependency_nodes(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, CounterfactualStoreErrorV1> {
        self.0.read_dependency_nodes(request)
    }

    fn read_dependency_edges(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, CounterfactualStoreErrorV1> {
        self.0.read_dependency_edges(request)
    }

    fn count_dependency_edges(
        &self,
        scope: DependencyReadScopeV1,
    ) -> Result<u64, CounterfactualStoreErrorV1> {
        self.0.count_dependency_edges(scope)
    }
}

struct Precomputed(CounterfactualFrontierDerivationV1);

impl CounterfactualFrontierSourceV1 for Precomputed {
    fn derive_frontier(
        &mut self,
        _: &CounterfactualPlanV1,
        _: [u8; 16],
        _: [u8; 32],
    ) -> Result<CounterfactualFrontierDerivationV1, CounterfactualAdmissionErrorV1> {
        Ok(self.0.clone())
    }
}

struct AllPresent;

impl CounterfactualFrozenArtifactsV1 for AllPresent {
    fn availability(&self, _: &FrozenArtifactDescriptorV1) -> FrozenArtifactAvailabilityV1 {
        FrozenArtifactAvailabilityV1::Present
    }
}

struct Authority;

impl CounterfactualInterventionAuthorityV1 for Authority {
    fn decide(&self, _: &InterventionV1) -> InterventionDecisionV1 {
        InterventionDecisionV1::Authorized
    }
}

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

/// A recomputed Fork and what reading it needs.
struct World<B> {
    store: B,
    registry: PluginRegistry,
    plan: CounterfactualPlanV1,
    values: Values,
}

/// The root with its recorded Tick, the restored registry, and an empty Fork.
fn forked<B: Backend>(
    registry: &mut PluginRegistry,
    recorded: SeededFactualTickV1,
) -> TestResult<(B, Vec<Event>)> {
    let mut store = B::open()?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    store.create_timeline_with_meta(TimelineMeta {
        id: root_id(),
        ..TimelineMeta::root("factual")
    })?;
    let cut = recorded.last_seq;
    for _ in 0..cut.as_u64() {
        let input = EventDraft::new(
            entity(),
            Kind::new("agent.probe.input"),
            CanonicalBytes::from_static(b"input"),
        );
        store.append(root_id(), &[input])?;
    }
    store.seed_prefix(&[recorded])?;
    let prefix = store.read(root_id(), SeqRange::bounded(Seq::from_u64(1), cut))?;
    registry.restore_driver_state(&[TimelineHistorySegment::new(root_id(), cut)], &prefix)?;
    store.create_timeline_with_meta(TimelineMeta {
        id: fork_id(),
        ..TimelineMeta::forked_from(root_id(), cut, "counterfactual")
    })?;
    Ok((store, prefix))
}

/// Admit and recompute `plan`. `signal` also names the recorded Tick's node
/// and the step node `echo` had in the first Tick.
fn recomputed<B: Backend>(signal_outputs: u64, plan: CounterfactualPlanV1) -> TestResult<World<B>> {
    let extra = Arc::default();
    let registry = world_registry(signal_outputs, ECHO_TYPE, &extra)?;
    recomputed_in(registry, &extra, plan, seeded_tick()?)
}

/// [`recomputed`] with an `echo` whose Events the public may not read.
fn recomputed_hidden<B: Backend>(plan: CounterfactualPlanV1) -> TestResult<World<B>> {
    let extra = Arc::default();
    let registry =
        world_registry(2, HIDDEN_TYPE, &extra)?.with_consent_gate(Arc::new(AllowsEveryDraft));
    recomputed_in(registry, &extra, plan, seeded_tick()?)
}

fn recomputed_in<B: Backend>(
    mut registry: PluginRegistry,
    extra: &Arc<OnceLock<Vec<Hash>>>,
    mut plan: CounterfactualPlanV1,
    recorded: SeededFactualTickV1,
) -> TestResult<World<B>> {
    let cut = recorded.last_seq;
    plan.parent_cut_seq = cut.as_u64();
    plan.plan_digest = plan.digest()?;
    let bound: Vec<Hash> = recorded.event_nodes.iter().map(|(_, node)| *node).collect();
    let (mut store, prefix) = forked::<B>(&mut registry, recorded)?;
    let values = Values::of(0..14);
    let mut stager = RegistryBackedStagerV1::new(
        &mut registry,
        fork_id(),
        fork_ancestry(&store, fork_id())?,
        cut,
        prefix,
    );
    let at = (plan.first_tick, plan.parent_cut_seq);
    let first_pass = declare_generation(&mut stager, &values, &store, &plan, generation(), at)?;
    let echo_step = first_pass
        .nodes
        .iter()
        .map(DependencyNodeRecordV1::coordinate)
        .find(|node| {
            (
                node.tick(),
                node.scheduler_position(),
                node.output_ordinal(),
            ) == (FIRST_TICK, 2, 0)
        })
        .ok_or("echo recorded no step node")?
        .artifact_digest();
    extra
        .set([bound, vec![echo_step]].concat())
        .map_err(|_| "the extra nodes were set twice")?;
    let declared = declare_generation(&mut stager, &values, &store, &plan, generation(), at)?;
    let derivation =
        PrefixSeededFrontierSourceV1::from_declared(ReadView(&store), &declared, BOUNDS)?
            .derive_frontier(&plan, [0x81; 16], PROVENANCE)?;
    admit_and_recompute(&mut store, &plan, &mut stager, &values, derivation)?;
    Ok(World {
        store,
        registry,
        plan,
        values,
    })
}

fn admit_and_recompute<B: Backend>(
    store: &mut B,
    plan: &CounterfactualPlanV1,
    stager: &mut RegistryBackedStagerV1<'_>,
    values: &Values,
    derivation: CounterfactualFrontierDerivationV1,
) -> TestResult {
    let facts = CounterfactualFactsV1 {
        plan_digest: Hash::from_bytes(plan.plan_digest),
        dependency_graph_digest: Hash::from_bytes(derivation.frontier.dependency_graph_digest),
        trust_epoch: plan.trust_policy.epoch,
        revocation_epoch: 7,
        erasure_epoch: 8,
    };
    store.publish_counterfactual_facts(fork_id(), facts)?;
    let profile = execution_profile()?;
    let snapshot = trust_snapshot()?;
    let claim = exact_evaluation()?;
    let request = CounterfactualAdmissionRequestV1 {
        plan,
        fork: fork_id(),
        fork_append_authority: CounterfactualForkAppendAuthorityV1::Generic,
        execution_profile: &profile,
        trust_policy: &snapshot,
        preflight: CounterfactualHostPreflightV1 {
            room_id: ROOM_ID,
            room_digest: ROOM_DIGEST,
            plugin_composition_digest: COMPOSITION,
            frozen_artifacts: &AllPresent,
            replay_claim: &claim,
        },
        revocation_epoch: 7,
        erasure_epoch: 8,
        frontier_id: [0x81; 16],
        invalidation_id: [0x91; 16],
        provenance_digest: PROVENANCE,
        invalid_checkpoint_digests: &[],
        invalid_projection_digests: &[],
    };
    let mut coordinator = CounterfactualCoordinatorV1::new(store);
    let receipt = coordinator.admit(
        &request,
        &Authority,
        &mut Precomputed(derivation),
        stager,
        values,
        &mut GenericForksOnlyV1,
    )?;
    let run = coordinator.recompute_suffix(
        &CounterfactualSuffixRequestV1 {
            plan,
            receipt,
            fork_append_authority: CounterfactualForkAppendAuthorityV1::Generic,
            result_id: [0xa1; 16],
            evaluator_identity_digest: [0xa2; 32],
        },
        stager,
        values,
        &mut GenericForksOnlyV1,
    )?;
    assert_eq!(run.failure, None);
    Ok(())
}

impl<B: Backend> World<B> {
    fn host<'a>(&'a self, values: &'a Values) -> ForkEvidenceHostV1<'a> {
        ForkEvidenceHostV1 {
            registry: &self.registry,
            plugin_composition_digest: COMPOSITION,
            values,
        }
    }

    fn begin(&self, limit: usize) -> Result<ForkEvidenceReadV1<'_>, EvidenceError> {
        ForkEvidenceReadV1::begin(&self.store, &self.plan, generation(), limit)
    }

    /// Every step of a read through `ports`.
    fn stepped<P>(&self, ports: &P) -> Result<ForkEvidenceReadV1<'_>, EvidenceError>
    where
        P: CounterfactualEventReadPortV1
            + CounterfactualDependencyReadPortV1
            + FactualPrefixReadPortV1,
    {
        let mut read = self.begin(MAX_EVIDENCE_DECLARED_INPUTS_V1)?;
        drive(&mut read, ports)?;
        Ok(read)
    }

    fn evidence(&self) -> TestResult<ForkEvidenceV1> {
        Ok(self
            .stepped(&self.store)?
            .finish(&self.host(&self.values))?)
    }

    /// The `Seq` of every Event the Fork's Drivers emitted, with its type.
    fn suffix(&self) -> TestResult<Vec<(Seq, Kind)>> {
        Ok(self
            .store
            .read(fork_id(), SeqRange::from_seq(Seq::from_u64(2)))?
            .into_iter()
            .filter(|event| [SIGNAL_TYPE, ECHO_TYPE].contains(&event.event_type.as_str()))
            .map(|event| (event.seq, event.event_type))
            .collect())
    }

    /// Every node of the generation.
    fn nodes(&self) -> TestResult<Vec<DependencyNodeRecordV1>> {
        let scope = DependencyReadScopeV1::ForkGeneration(generation());
        let mut after = None;
        let mut nodes = Vec::new();
        loop {
            let request =
                DependencyPageRequestV1::try_new(scope, after, MAX_DEPENDENCY_PAGE_ROWS_V1)?;
            let page = self.store.read_dependency_nodes(&request)?;
            nodes.extend_from_slice(page.items());
            after = page.next().cloned();
            if after.is_none() {
                return Ok(nodes);
            }
        }
    }
}

/// Step `read` until it finishes or fails, at most 100 times; whether it
/// finished.
fn drive<P>(read: &mut ForkEvidenceReadV1<'_>, ports: &P) -> Result<bool, EvidenceError>
where
    P: CounterfactualEventReadPortV1 + CounterfactualDependencyReadPortV1 + FactualPrefixReadPortV1,
{
    for _ in 0..100 {
        if read.step(ports)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn event_inputs(seqs: &[Seq]) -> Vec<EvidenceInputV1> {
    seqs.iter()
        .map(|seq| EvidenceInputV1::Event { seq: *seq })
        .collect()
}

fn change(intervention: &InterventionV1, index: u8) -> EvidenceChangeV1 {
    EvidenceChangeV1 {
        effective_tick: intervention.effective_tick,
        ordinal: intervention.ordinal,
        entity_id: "probe-entity".to_owned(),
        field: intervention.target_field.clone(),
        value_micro: value_micro(index),
    }
}

/// The inputs that name the first `count` Interventions of the plan.
fn change_inputs(interventions: &[InterventionV1], count: u8) -> Vec<EvidenceInputV1> {
    interventions
        .iter()
        .zip(0..count)
        .map(|(intervention, index)| EvidenceInputV1::Intervention {
            change: change(intervention, index),
            rationale: "what if".to_owned(),
        })
        .collect()
}

const fn other(class: RecordedDependencyClassV1) -> EvidenceInputV1 {
    EvidenceInputV1::Other { class }
}

/// Three Ticks of nine `signal` outputs and one `echo` output.
fn assert_reactions<B: Backend>(world: &World<B>, evidence: &ForkEvidenceV1) -> TestResult {
    let suffix = world.suffix()?;
    let reactions = &evidence.reactions;
    assert_eq!(reactions.len(), 30);
    let listed: Vec<(Seq, Kind)> = reactions
        .iter()
        .map(|reaction| (reaction.seq, reaction.event_type.clone()))
        .collect();
    assert_eq!(listed, suffix);
    let ticks: Vec<u64> = reactions.iter().map(|reaction| reaction.tick).collect();
    assert_eq!(ticks, [[2; 10], [3; 10], [4; 10]].concat());
    assert!(reactions
        .iter()
        .all(|reaction| reaction.entity_id == entity()));

    let interventions = &world.plan.interventions;
    let seqs: Vec<Seq> = suffix.iter().map(|(seq, _)| *seq).collect();
    assert_eq!(reactions[0].inputs_total, 12);
    assert_eq!(reactions[0].inputs, change_inputs(interventions, 12));
    assert_eq!(
        (reactions[9].inputs_total, reactions[9].inputs.len()),
        (0, 0)
    );
    assert_eq!(reactions[19].inputs, event_inputs(&seqs[..9]));

    // The recorded Tick's node and `echo`'s first step node.
    let others = vec![other(RecordedDependencyClassV1::EndogenousRecomputed); 2];
    let second = [
        others.clone(),
        change_inputs(interventions, 13),
        event_inputs(&seqs[9..10]),
    ];
    assert_eq!(reactions[10].inputs_total, 16);
    assert_eq!(reactions[10].inputs, second.concat());
    let third = [
        others[1..].to_vec(),
        change_inputs(interventions, 13),
        event_inputs(&[seqs[9], seqs[19]]),
    ];
    assert_eq!(reactions[20].inputs_total, 17);
    assert_eq!(reactions[20].inputs, third.concat());

    let echoed = &reactions[29];
    assert_eq!(echoed.inputs_total, 18);
    assert_eq!(
        echoed.inputs,
        event_inputs(&[&seqs[2..9], &seqs[10..19]].concat())
    );
    Ok(())
}

fn assert_knowledge<B: Backend>(world: &World<B>, evidence: &ForkEvidenceV1) -> TestResult {
    let suffix = world.suffix()?;
    let interventions = &world.plan.interventions;
    let kinds = |kind: &str| vec![Kind::new(kind)];
    let signal = EvidenceKnowledgeV1 {
        plugin_id: "probe-signal".to_owned(),
        writes: kinds(SIGNAL_TYPE),
        reads: kinds(ECHO_TYPE),
        from_seq: Some(suffix[9].0),
        through_seq: Some(suffix[19].0),
        changes_total: 13,
        changes: (5..13_u8)
            .map(|index| change(&interventions[usize::from(index)], index))
            .collect(),
    };
    let echo = EvidenceKnowledgeV1 {
        plugin_id: "probe-echo".to_owned(),
        writes: kinds(ECHO_TYPE),
        reads: kinds(SIGNAL_TYPE),
        from_seq: Some(suffix[0].0),
        through_seq: Some(suffix[18].0),
        changes_total: 1,
        changes: vec![change(&interventions[13], 13)],
    };
    assert_eq!(evidence.knowledge, Some(vec![signal, echo]));
    Ok(())
}

fn a_fork_reads_back_what_it_recorded<B: Backend>() -> TestResult {
    let world = recomputed::<B>(9, sealed_plan(3, many_interventions())?)?;
    let evidence = world.evidence()?;
    assert_reactions(&world, &evidence)?;
    assert_knowledge(&world, &evidence)?;

    let mut read = world.stepped(&world.store)?;
    assert!(read.step(&world.store)?);
    assert_eq!(read.finish(&world.host(&world.values))?, evidence);
    Ok(())
}

#[test]
fn memory_reads_back_what_a_fork_recorded() -> TestResult {
    a_fork_reads_back_what_it_recorded::<MemoryStore>()
}

#[test]
fn sqlite_reads_back_what_a_fork_recorded() -> TestResult {
    a_fork_reads_back_what_it_recorded::<SqliteStore>()
}

/// A Fork whose `echo` issues provider requests records them under their
/// fixed schema ID, reads them back, and stores every edge as `IDP1`.
fn a_fork_reads_back_its_provider_requests<B: Backend>() -> TestResult {
    let extra = Arc::default();
    let registry = world_registry(2, REQUEST_TYPE, &extra)?;
    let plan = sealed_plan(3, many_interventions())?;
    let world = recomputed_in::<B>(registry, &extra, plan, seeded_tick()?)?;

    let evidence = world.evidence()?;
    let issued = evidence
        .reactions
        .iter()
        .filter(|reaction| reaction.event_type.as_str() == REQUEST_TYPE);
    assert_eq!(issued.count(), 3);
    let nodes = world.nodes()?;
    let requests = nodes
        .iter()
        .filter(|node| node.coordinate().schema_id() == FACTUAL_PROVIDER_REQUEST_SCHEMA_ID_V1);
    assert_eq!(requests.count(), 3);

    let scope = DependencyReadScopeV1::ForkGeneration(generation());
    let page = DependencyPageRequestV1::try_new(scope, None, MAX_DEPENDENCY_PAGE_ROWS_V1)?;
    let rows = world.store.read_dependency_edges(&page)?;
    assert!(rows.next().is_none());
    let edges = rows
        .items()
        .iter()
        .map(|edge| InputDependencyV1::from_canonical_cbor(edge.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    validate_input_dependency_order_v1(&edges)?;
    assert!(!edges.is_empty());
    Ok(())
}

#[test]
fn memory_reads_back_the_provider_requests_of_a_fork() -> TestResult {
    a_fork_reads_back_its_provider_requests::<MemoryStore>()
}

#[test]
fn sqlite_reads_back_the_provider_requests_of_a_fork() -> TestResult {
    a_fork_reads_back_its_provider_requests::<SqliteStore>()
}

/// The node of Driver output `ordinal` at `(tick, position)`; ordinal zero is
/// the step node.
fn node_at(
    nodes: &[DependencyNodeRecordV1],
    tick: u64,
    position: u32,
    ordinal: u32,
) -> TestResult<&DependencyNodeRecordV1> {
    let wanted = (tick, position, ordinal);
    let found = nodes.iter().find(|node| {
        let at = node.coordinate();
        (at.tick(), at.scheduler_position(), at.output_ordinal()) == wanted
    });
    Ok(found.ok_or("the generation has no such node")?)
}

/// The reactions of `event_type`, in `Seq` order.
fn reactions_of<'a>(evidence: &'a ForkEvidenceV1, event_type: &str) -> Vec<&'a EvidenceReactionV1> {
    evidence
        .reactions
        .iter()
        .filter(|reaction| reaction.event_type.as_str() == event_type)
        .collect()
}

/// A Fork whose third Driver answers every request it has seen records each
/// answer under the fixed response schema ID, reads it back with the requests
/// it answers, and stores every edge as `IDP1`.
fn a_fork_reads_back_its_deferred_responses<B: Backend>() -> TestResult {
    let extra = Arc::default();
    let mut registry = probe_registry(2, REQUEST_TYPE, &extra)?;
    let recorder = ProbeDriver {
        name: "recorder-driver",
        event_type: Some(RESPONSE_TYPE),
        outputs: 1,
        subscriptions: vec![Kind::new(REQUEST_TYPE)],
        targets: Vec::new(),
        names_interventions: false,
        extra: Arc::default(),
    };
    let plugin = ProbePlugin::driven("probe-recorder", &[RESPONSE_TYPE]);
    registry.register_generated(&plugin, None, Some(Box::new(recorder)))?;
    let plan = sealed_plan(3, many_interventions())?;
    let world = recomputed_in::<B>(observed(registry)?, &extra, plan, seeded_tick()?)?;

    let evidence = world.evidence()?;
    let asked = reactions_of(&evidence, REQUEST_TYPE);
    let seqs: Vec<Seq> = asked.iter().map(|reaction| reaction.seq).collect();
    assert_eq!(seqs.len(), 3);
    let read_back: Vec<Vec<EvidenceInputV1>> = reactions_of(&evidence, RESPONSE_TYPE)
        .iter()
        .map(|reaction| reaction.inputs.clone())
        .collect();
    let named = [&seqs[..0], &seqs[..1], &seqs[..2]].map(event_inputs);
    assert_eq!(read_back, named);

    let nodes = world.nodes()?;
    let first = node_at(&nodes, FIRST_TICK, 3, 1)?;
    assert_eq!(
        first.coordinate().schema_id(),
        factual_event_schema_id(RESPONSE_TYPE)
    );
    for tick in [FIRST_TICK + 1, FIRST_TICK + 2] {
        let response = node_at(&nodes, tick, 3, 1)?;
        assert_eq!(
            response.coordinate().schema_id(),
            FACTUAL_PROVIDER_RESPONSE_SCHEMA_ID_V1
        );
        let mut expected = vec![node_at(&nodes, tick, 3, 0)?.coordinate().artifact_digest()];
        for asked_at in FIRST_TICK..tick {
            let request = node_at(&nodes, asked_at, 2, 1)?.coordinate();
            assert_eq!(request.schema_id(), FACTUAL_PROVIDER_REQUEST_SCHEMA_ID_V1);
            expected.push(request.artifact_digest());
        }
        expected.sort_unstable();
        assert_eq!(response.input_digests(), expected);
    }

    let scope = DependencyReadScopeV1::ForkGeneration(generation());
    let page = DependencyPageRequestV1::try_new(scope, None, MAX_DEPENDENCY_PAGE_ROWS_V1)?;
    let rows = world.store.read_dependency_edges(&page)?;
    assert!(rows.next().is_none());
    let edges = rows
        .items()
        .iter()
        .map(|edge| InputDependencyV1::from_canonical_cbor(edge.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    validate_input_dependency_order_v1(&edges)?;
    let answering = edges
        .iter()
        .filter(|edge| edge.consumer.scheduler_position == 3)
        .filter(|edge| edge.source.scheduler_position == 2)
        .count();
    assert_eq!(answering, 3);
    Ok(())
}

#[test]
fn memory_reads_back_the_deferred_responses_of_a_fork() -> TestResult {
    a_fork_reads_back_its_deferred_responses::<MemoryStore>()
}

#[test]
fn sqlite_reads_back_the_deferred_responses_of_a_fork() -> TestResult {
    a_fork_reads_back_its_deferred_responses::<SqliteStore>()
}

/// One Tick: the Interventions are effective at the last committed Tick, and
/// no earlier Tick has a readable Event.
fn a_single_tick_has_no_readable_range<B: Backend>() -> TestResult {
    let interventions = vec![intervention(0, FIRST_TICK, 0, "signal")];
    let world = recomputed::<B>(1, sealed_plan(1, interventions)?)?;
    let evidence = world.evidence()?;
    assert_eq!(evidence.reactions.len(), 2);
    let knowledge = evidence.knowledge.ok_or("no knowledge")?;
    let ranges: Vec<_> = knowledge
        .iter()
        .map(|entry| (entry.from_seq, entry.through_seq, entry.changes_total))
        .collect();
    assert_eq!(ranges, vec![(None, None, 1), (None, None, 0)]);
    Ok(())
}

#[test]
fn memory_a_single_tick_has_no_readable_range() -> TestResult {
    a_single_tick_has_no_readable_range::<MemoryStore>()
}

#[test]
fn sqlite_a_single_tick_has_no_readable_range() -> TestResult {
    a_single_tick_has_no_readable_range::<SqliteStore>()
}

/// More Events and nodes than one page of either holds.
fn a_fork_longer_than_one_page_is_read_whole<B: Backend>() -> TestResult {
    let interventions = vec![intervention(0, FIRST_TICK, 0, "signal")];
    let world = recomputed::<B>(600, sealed_plan(2, interventions)?)?;
    let evidence = world.evidence()?;
    assert_eq!(evidence.reactions.len(), 1_202);
    let listed: Vec<Seq> = evidence.reactions.iter().map(|one| one.seq).collect();
    let suffix: Vec<Seq> = world.suffix()?.iter().map(|(seq, _)| *seq).collect();
    assert_eq!(listed, suffix);
    let echoed = &evidence.reactions[1_201];
    assert_eq!(echoed.inputs_total, 600);
    assert_eq!(echoed.inputs, event_inputs(&suffix[584..600]));

    let knowledge = evidence.knowledge.ok_or("no knowledge")?;
    let ranges: Vec<_> = knowledge
        .iter()
        .map(|entry| (entry.from_seq, entry.through_seq, entry.changes_total))
        .collect();
    let signal = (Some(suffix[600]), Some(suffix[600]), 1);
    let echo = (Some(suffix[0]), Some(suffix[599]), 0);
    assert_eq!(ranges, vec![signal, echo]);

    // The Events take more than one step, and partial Events give nothing.
    let mut read = world.begin(MAX_EVIDENCE_DECLARED_INPUTS_V1)?;
    assert!(!read.step_events(&world.store)?);
    let partial = read.finish_knowledge(&world.host(&world.values));
    assert_eq!(partial.err(), Some(EvidenceError::Incomplete));
    Ok(())
}

#[test]
fn memory_a_fork_longer_than_one_page_is_read_whole() -> TestResult {
    a_fork_longer_than_one_page_is_read_whole::<MemoryStore>()
}

#[test]
fn sqlite_a_fork_longer_than_one_page_is_read_whole() -> TestResult {
    a_fork_longer_than_one_page_is_read_whole::<SqliteStore>()
}

/// A later page names nodes the read already holds: each node outside the
/// generation is looked up once, and no other node at all, whether the public
/// may read its Event or not.
fn only_unknown_outside_nodes_are_looked_up<B: Backend>() -> TestResult {
    let interventions = vec![intervention(0, FIRST_TICK, 0, "signal")];
    let world = recomputed::<B>(600, sealed_plan(2, interventions)?)?;
    for (fault, inputs) in [(Fault::Nothing, 4), (Fault::HiddenPrefixEvent, 3)] {
        let ports = Faulty::new(&world.store, fault);
        let evidence = world.stepped(&ports)?.finish(&world.host(&world.values))?;
        // The last `signal` output of the second Tick, on the second page.
        assert_eq!(evidence.reactions[1_200].inputs_total, inputs, "{fault:?}");
        let looked_up = ports.looked_up.into_inner();
        assert_eq!(looked_up, vec![Hash::from_bytes(PREFIX_NODE)], "{fault:?}");
    }
    Ok(())
}

#[test]
fn memory_only_unknown_outside_nodes_are_looked_up() -> TestResult {
    only_unknown_outside_nodes_are_looked_up::<MemoryStore>()
}

#[test]
fn sqlite_only_unknown_outside_nodes_are_looked_up() -> TestResult {
    only_unknown_outside_nodes_are_looked_up::<SqliteStore>()
}

fn a_withheld_event_is_neither_listed_nor_named<B: Backend>() -> TestResult {
    let interventions = vec![intervention(0, FIRST_TICK, 0, "signal")];
    let world = recomputed_hidden::<B>(sealed_plan(2, interventions)?)?;
    let hidden = world
        .nodes()?
        .iter()
        .filter(|node| is_of_type(node, HIDDEN_TYPE))
        .count();
    assert_eq!(hidden, 2);

    let evidence = world.evidence()?;
    let listed: Vec<(Seq, Kind)> = evidence
        .reactions
        .iter()
        .map(|reaction| (reaction.seq, reaction.event_type.clone()))
        .collect();
    assert_eq!(listed.len(), 4);
    let suffix = world.suffix()?;
    assert_eq!(listed, suffix);

    // `signal` reads the hidden type, so its range holds none of those Events.
    let knowledge = evidence.knowledge.as_deref().ok_or("no knowledge")?;
    assert_eq!(knowledge[0].reads, vec![Kind::new(HIDDEN_TYPE)]);
    let ranges: Vec<_> = knowledge
        .iter()
        .map(|entry| (entry.from_seq, entry.through_seq))
        .collect();
    let echo = (Some(suffix[0].0), Some(suffix[1].0));
    assert_eq!(ranges, vec![(None, None), echo]);

    // A node that names a withheld reaction reads as if it did not.
    let named = Faulty::new(&world.store, Fault::NamesHidden);
    let read = world.stepped(&named)?.finish(&world.host(&world.values))?;
    assert_eq!(read, evidence);
    Ok(())
}

#[test]
fn memory_a_withheld_event_is_neither_listed_nor_named() -> TestResult {
    a_withheld_event_is_neither_listed_nor_named::<MemoryStore>()
}

#[test]
fn sqlite_a_withheld_event_is_neither_listed_nor_named() -> TestResult {
    a_withheld_event_is_neither_listed_nor_named::<SqliteStore>()
}

/// A read of the Events alone gives the same reactions and knowledge, and
/// goes on to the same evidence.
fn the_events_alone_give_the_reactions_and_knowledge<B: Backend>() -> TestResult {
    let interventions = vec![intervention(0, FIRST_TICK, 0, "signal")];
    let world = recomputed_hidden::<B>(sealed_plan(2, interventions)?)?;
    let evidence = world.evidence()?;
    let listed: Vec<Seq> = evidence.reactions.iter().map(|one| one.seq).collect();
    let begin = || {
        ForkEvidenceReadV1::begin_owned(
            &world.store,
            world.plan.clone(),
            generation(),
            MAX_EVIDENCE_DECLARED_INPUTS_V1,
        )
    };

    let unread = begin()?.finish_knowledge(&world.host(&world.values));
    assert_eq!(unread.err(), Some(EvidenceError::Incomplete));

    let mut read = begin()?;
    assert!(read.step_events(&world.store)?);
    assert!(read.step_events(&world.store)?);
    assert_eq!(read.reaction_seqs().collect::<Vec<_>>(), listed);
    let knowledge = read.finish_knowledge(&world.host(&world.values))?;
    assert_eq!(knowledge, evidence.knowledge);

    let mut read = begin()?;
    assert!(read.step_events(&world.store)?);
    assert!(drive(&mut read, &world.store)?);
    let knowledge = read.finish_knowledge(&world.host(&world.values))?;
    assert_eq!(knowledge, evidence.knowledge);

    let mut read = begin()?;
    assert!(drive(&mut read, &world.store)?);
    assert_eq!(read.finish(&world.host(&world.values))?, evidence);

    let mut refused =
        ForkEvidenceReadV1::begin_owned(&world.store, world.plan.clone(), generation(), 0)?;
    assert!(refused.step_events(&world.store)?);
    let failed = drive(&mut refused, &world.store);
    assert_eq!(failed, Err(EvidenceError::DeclaredInputLimit));
    let stepped = refused.step_events(&world.store);
    assert_eq!(stepped, Err(EvidenceError::Incomplete));
    let finished = refused.finish_knowledge(&world.host(&world.values));
    assert_eq!(finished.err(), Some(EvidenceError::Incomplete));
    Ok(())
}

#[test]
fn memory_the_events_alone_give_the_reactions_and_knowledge() -> TestResult {
    the_events_alone_give_the_reactions_and_knowledge::<MemoryStore>()
}

#[test]
fn sqlite_the_events_alone_give_the_reactions_and_knowledge() -> TestResult {
    the_events_alone_give_the_reactions_and_knowledge::<SqliteStore>()
}

/// A node of the inherited prefix is an input only when it stands for an
/// Event the public may read.
fn a_prefix_node_is_listed_only_for_a_readable_event<B: Backend>() -> TestResult {
    let world = recomputed::<B>(9, sealed_plan(3, many_interventions())?)?;
    let read = world.evidence()?;
    let listed = &read.reactions[10];
    assert_eq!(listed.inputs_total, 16);
    for fault in [Fault::UnboundPrefix, Fault::HiddenPrefixEvent] {
        let ports = Faulty::new(&world.store, fault);
        let evidence = world.stepped(&ports)?.finish(&world.host(&world.values))?;
        let reaction = &evidence.reactions[10];
        assert_eq!(reaction.inputs_total, 15, "{fault:?}");
        assert_eq!(reaction.inputs, listed.inputs[1..], "{fault:?}");
    }
    Ok(())
}

#[test]
fn memory_a_prefix_node_is_listed_only_for_a_readable_event() -> TestResult {
    a_prefix_node_is_listed_only_for_a_readable_event::<MemoryStore>()
}

#[test]
fn sqlite_a_prefix_node_is_listed_only_for_a_readable_event() -> TestResult {
    a_prefix_node_is_listed_only_for_a_readable_event::<SqliteStore>()
}

/// Named prefix Events are read page by page, past an Event no node stands
/// for and past a page's end, and `other` inputs are listed by class.
fn named_prefix_events_are_read_by_page<B: Backend>() -> TestResult {
    let endogenous = RecordedDependencyClassV1::EndogenousRecomputed;
    let frozen = RecordedDependencyClassV1::ExogenousFrozen;
    let far = u64::try_from(MAX_PIPELINE_DRAFTS_PER_BATCH)? + 4;
    let recorded = recorded_tick(
        far,
        &[
            (1, endogenous, PREFIX_NODE),
            (3, frozen, [2; 32]),
            (far, endogenous, [3; 32]),
        ],
    )?;
    let extra = Arc::default();
    let registry = world_registry(2, ECHO_TYPE, &extra)?;
    let interventions = vec![intervention(0, FIRST_TICK, 0, "signal")];
    let plan = sealed_plan(2, interventions)?;
    let world = recomputed_in::<B>(registry, &extra, plan, recorded)?;

    let evidence = world.evidence()?;
    let reaction = &evidence.reactions[3];
    // The three prefix nodes and `echo`'s first step node.
    let mut inputs = vec![other(frozen)];
    inputs.extend(vec![other(endogenous); 3]);
    inputs.extend(change_inputs(&world.plan.interventions, 1));
    inputs.extend(event_inputs(&[world.suffix()?[2].0]));
    assert_eq!(reaction.inputs_total, 6);
    assert_eq!(reaction.inputs, inputs);
    Ok(())
}

#[test]
fn memory_named_prefix_events_are_read_by_page() -> TestResult {
    named_prefix_events_are_read_by_page::<MemoryStore>()
}

#[test]
fn sqlite_named_prefix_events_are_read_by_page() -> TestResult {
    named_prefix_events_are_read_by_page::<SqliteStore>()
}

/// An Event appended after the last checkpoint belongs to no committed Tick.
fn an_event_after_the_last_tick_is_refused<B: Backend>() -> TestResult {
    let mut world = recomputed::<B>(9, sealed_plan(3, many_interventions())?)?;
    let late = EventDraft::new(
        entity(),
        Kind::new(SIGNAL_TYPE),
        CanonicalBytes::from_static(b"late"),
    );
    world.store.append(fork_id(), &[late])?;
    let mut read = world.begin(MAX_EVIDENCE_DECLARED_INPUTS_V1)?;
    assert_eq!(read.step(&world.store), Err(EvidenceError::Mismatch));
    let mut read = world.begin(MAX_EVIDENCE_DECLARED_INPUTS_V1)?;
    let stepped = read.step_events(&world.store);
    assert_eq!(stepped, Err(EvidenceError::Mismatch));
    Ok(())
}

#[test]
fn memory_an_event_after_the_last_tick_is_refused() -> TestResult {
    an_event_after_the_last_tick_is_refused::<MemoryStore>()
}

#[test]
fn sqlite_an_event_after_the_last_tick_is_refused() -> TestResult {
    an_event_after_the_last_tick_is_refused::<SqliteStore>()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    AlteredPayload,
    OutputTurnedIntoCheckpoint,
    FailedEventRead,
    BusyEventRead,
    FrozenEventRead,
    OversizedEventRead,
    HiddenStepNodes,
    HiddenLastOutput,
    FailedNodeRead,
    FailedPrefixRead,
    ForgottenPrefix,
    UnboundPrefix,
    HiddenPrefixEvent,
    FailedPrefixEventRead,
    ForeignStepOwner,
    UnnamedStep,
    ForeignSchema,
    NamesHidden,
    EmptyEventRead,
    Nothing,
}

/// The reads of a store, with one fault.
struct Faulty<'a, B> {
    store: &'a B,
    fault: Fault,
    /// Every prefix node digest that was looked up.
    looked_up: RefCell<Vec<Hash>>,
}

impl<'a, B> Faulty<'a, B> {
    const fn new(store: &'a B, fault: Fault) -> Self {
        Self {
            store,
            fault,
            looked_up: RefCell::new(Vec::new()),
        }
    }
}

fn injected() -> CoreError {
    CoreError::Storage("injected".to_owned())
}

impl<B: Backend> CounterfactualEventReadPortV1 for Faulty<'_, B> {
    fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
        EventStore::get_timeline(self.store, id)
    }

    fn read_bounded(
        &self,
        timeline: TimelineId,
        range: SeqRange,
        bounds: EventReadBounds,
    ) -> Result<Vec<Event>, CoreError> {
        let mut events = EventStore::read_bounded(self.store, timeline, range, bounds)?;
        match self.fault {
            Fault::FailedEventRead => return Err(injected()),
            Fault::BusyEventRead => return Err(CoreError::StoreBusy),
            Fault::FrozenEventRead => return Err(CoreError::ErasureAccessFrozen),
            Fault::OversizedEventRead => return Err(CoreError::ReadBytesTooLarge { size: 1 }),
            Fault::EmptyEventRead => events.clear(),
            // Only the read of the prefix Event starts at the root's Event.
            Fault::FailedPrefixEventRead if range.from == Seq::from_u64(1) => {
                return Err(injected())
            }
            Fault::HiddenPrefixEvent => {
                for event in &mut events {
                    if event.seq == Seq::from_u64(1) {
                        event.event_type = Kind::new(HIDDEN_TYPE);
                    }
                }
            }
            Fault::AlteredPayload => {
                if let Some(first) = events.first_mut() {
                    first.payload = CanonicalBytes::from_static(b"altered");
                }
            }
            Fault::OutputTurnedIntoCheckpoint => {
                let last_output = events.len().checked_sub(2);
                if let Some(event) = last_output.and_then(|at| events.get_mut(at)) {
                    event.event_type = Kind::new("counterfactual.checkpoint");
                }
            }
            _ => {}
        }
        Ok(events)
    }
}

const fn is_step(node: &DependencyNodeRecordV1) -> bool {
    node.coordinate().scheduler_position() != 0 && node.coordinate().output_ordinal() == 0
}

const fn is_output(node: &DependencyNodeRecordV1) -> bool {
    node.coordinate().scheduler_position() != 0 && node.coordinate().output_ordinal() != 0
}

fn is_of_type(node: &DependencyNodeRecordV1, event_type: &str) -> bool {
    node.coordinate().schema_id() == factual_event_schema_id(event_type)
}

/// `node` as a faulty store would return it.
fn rebuilt(
    node: &DependencyNodeRecordV1,
    owner: &str,
    schema_id: u32,
    mut inputs: Vec<Hash>,
) -> Result<DependencyNodeRecordV1, CounterfactualStoreErrorV1> {
    inputs.sort_unstable();
    inputs.dedup();
    let at = node.coordinate();
    DependencyNodeCoordinateV1::try_new(
        at.tick(),
        at.scheduler_position(),
        owner.to_owned(),
        at.output_ordinal(),
        schema_id,
        at.artifact_digest(),
    )
    .and_then(|coordinate| {
        DependencyNodeRecordV1::try_new(
            coordinate,
            node.class(),
            node.origin(),
            inputs,
            node.provenance_digest(),
        )
    })
    .or(Err(CounterfactualStoreErrorV1::CorruptState))
}

/// Alter the nodes of one page for the faults that change what they record.
fn alter(
    items: &mut [DependencyNodeRecordV1],
    fault: Fault,
) -> Result<(), CounterfactualStoreErrorV1> {
    let steps: Vec<Hash> = items
        .iter()
        .filter(|node| is_step(node))
        .map(|node| node.coordinate().artifact_digest())
        .collect();
    let mut hidden = Vec::new();
    for node in items {
        let at = node.coordinate();
        let mut owner = at.owner_id().to_owned();
        let mut schema_id = at.schema_id();
        let mut inputs = node.input_digests().to_vec();
        match fault {
            // Sorts before every Driver's owner, so the page stays ordered.
            Fault::ForeignStepOwner if is_step(node) => "0".clone_into(&mut owner),
            Fault::UnnamedStep => inputs.retain(|input| !steps.contains(input)),
            Fault::ForeignSchema if is_output(node) => schema_id = FACTUAL_STEP_SCHEMA_ID_V1,
            Fault::NamesHidden if is_of_type(node, HIDDEN_TYPE) => {
                hidden.push(at.artifact_digest());
            }
            // Only earlier nodes: a node cannot name a later one.
            Fault::NamesHidden if is_output(node) => inputs.extend_from_slice(&hidden),
            _ => {}
        }
        *node = rebuilt(node, &owner, schema_id, inputs)?;
    }
    Ok(())
}

impl<B: Backend> CounterfactualDependencyReadPortV1 for Faulty<'_, B> {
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
        let page = self.store.read_dependency_nodes(request)?;
        let mut items = page.items().to_vec();
        match self.fault {
            Fault::FailedNodeRead => return Err(CounterfactualStoreErrorV1::StorageFailure),
            Fault::HiddenStepNodes => items.retain(|node| !is_step(node)),
            Fault::HiddenLastOutput => {
                let last = items
                    .iter()
                    .rposition(|node| node.coordinate().output_ordinal() != 0);
                if let Some(at) = last {
                    items.remove(at);
                }
            }
            _ => alter(&mut items, self.fault)?,
        }
        DependencyPageV1::try_new(request, items, page.next().cloned())
            .or(Err(CounterfactualStoreErrorV1::CorruptState))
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

impl<B: Backend> FactualPrefixReadPortV1 for Faulty<'_, B> {
    fn last_committed_factual_tick(
        &self,
        timeline: TimelineId,
    ) -> Result<FactualHeadV1, CoreError> {
        self.store.last_committed_factual_tick(timeline)
    }

    fn cut_tick_at(&self, timeline: TimelineId, seq: Seq) -> Result<FactualCutV1, CoreError> {
        self.store.cut_tick_at(timeline, seq)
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
    ) -> Result<Vec<Option<(DependencyNodeRecordV1, Option<Seq>)>>, CoreError> {
        self.looked_up.borrow_mut().extend_from_slice(digests);
        let mut found = self.store.nodes_by_digest(timeline, digests)?;
        match self.fault {
            Fault::FailedPrefixRead => return Err(injected()),
            Fault::ForgottenPrefix => found.iter_mut().for_each(|node| *node = None),
            Fault::UnboundPrefix => {
                for (_, seq) in found.iter_mut().flatten() {
                    *seq = None;
                }
            }
            _ => {}
        }
        Ok(found)
    }

    fn last_step_node(
        &self,
        timeline: TimelineId,
        owner: &FactualOwnerIdV1,
    ) -> Result<Option<DependencyNodeRecordV1>, CoreError> {
        self.store.last_step_node(timeline, owner)
    }

    fn next_factual_segment(
        &self,
        timeline: TimelineId,
    ) -> Result<FactualNextSegmentV1, CoreError> {
        self.store.next_factual_segment(timeline)
    }

    fn fold_cursor(&self, timeline: TimelineId) -> Result<Option<FactualFoldCursorV1>, CoreError> {
        self.store.fold_cursor(timeline)
    }

    fn fold_window(
        &self,
        timeline: TimelineId,
        after: Seq,
        through: Seq,
    ) -> Result<FactualFoldWindowV1, CoreError> {
        self.store.fold_window(timeline, after, through)
    }
}

/// The error of a read of `world` through a faulty store.
fn faulty_read<B: Backend>(world: &World<B>, fault: Fault) -> Option<EvidenceError> {
    let ports = Faulty::new(&world.store, fault);
    world
        .stepped(&ports)
        .and_then(|read| read.finish(&world.host(&world.values)))
        .err()
}

fn a_disagreement_is_an_error<B: Backend>() -> TestResult {
    let world = recomputed::<B>(9, sealed_plan(3, many_interventions())?)?;
    let storage = EvidenceError::Read(CounterfactualSuffixErrorV1::Store(
        CounterfactualStoreErrorV1::StorageFailure,
    ));
    // A store failure carries only text, so it reads as damage.
    let damaged = EvidenceError::Read(CounterfactualSuffixErrorV1::Store(
        CounterfactualStoreErrorV1::CorruptState,
    ));
    let cases = [
        (Fault::AlteredPayload, EvidenceError::Mismatch),
        (Fault::OutputTurnedIntoCheckpoint, EvidenceError::Mismatch),
        (Fault::FailedEventRead, damaged),
        (Fault::BusyEventRead, storage),
        (Fault::FrozenEventRead, EvidenceError::Erased),
        (Fault::OversizedEventRead, damaged),
        (
            Fault::EmptyEventRead,
            EvidenceError::Read(CounterfactualSuffixErrorV1::RecoveryMismatch),
        ),
        (Fault::HiddenStepNodes, EvidenceError::Mismatch),
        (Fault::HiddenLastOutput, EvidenceError::Mismatch),
        (Fault::FailedNodeRead, storage),
        (Fault::FailedPrefixRead, damaged),
        (Fault::ForgottenPrefix, EvidenceError::Mismatch),
        (Fault::FailedPrefixEventRead, damaged),
        (Fault::ForeignStepOwner, EvidenceError::Mismatch),
        (Fault::UnnamedStep, EvidenceError::Mismatch),
        (Fault::ForeignSchema, EvidenceError::Mismatch),
    ];
    for (fault, expected) in cases {
        assert_eq!(faulty_read(&world, fault), Some(expected), "{fault:?}");
    }
    Ok(())
}

#[test]
fn memory_a_disagreement_is_an_error() -> TestResult {
    a_disagreement_is_an_error::<MemoryStore>()
}

#[test]
fn sqlite_a_disagreement_is_an_error() -> TestResult {
    a_disagreement_is_an_error::<SqliteStore>()
}

#[test]
fn a_fork_over_the_declared_input_limit_is_refused() -> TestResult {
    let world = recomputed::<MemoryStore>(9, sealed_plan(3, many_interventions())?)?;
    let declared: usize = world
        .nodes()?
        .iter()
        .map(|node| node.input_digests().len())
        .sum();
    let mut within = world.begin(declared)?;
    assert!(drive(&mut within, &world.store)?);
    let mut over = world.begin(declared - 1)?;
    let refused = drive(&mut over, &world.store);
    assert_eq!(refused, Err(EvidenceError::DeclaredInputLimit));
    assert_eq!(over.step(&world.store), Err(EvidenceError::Incomplete));
    let finished = over.finish(&world.host(&world.values));
    assert_eq!(finished.err(), Some(EvidenceError::Incomplete));
    assert_eq!(MAX_EVIDENCE_DECLARED_INPUTS_V1, 3_000_000);
    Ok(())
}

#[test]
fn an_unfinished_read_or_a_missing_value_gives_no_evidence() -> TestResult {
    let world = recomputed::<MemoryStore>(9, sealed_plan(3, many_interventions())?)?;
    let unfinished = world
        .begin(MAX_EVIDENCE_DECLARED_INPUTS_V1)?
        .finish(&world.host(&world.values));
    assert_eq!(unfinished.err(), Some(EvidenceError::Incomplete));

    let none = ForkEvidenceHostV1 {
        values: &NoInterventionValuesV1,
        ..world.host(&world.values)
    };
    let no_values = world.stepped(&world.store)?.finish(&none);
    assert_eq!(no_values.err(), Some(EvidenceError::InterventionValue));

    // Only the knowledge of `echo` lists the last value.
    let all_but_last = Values::of(0..13);
    let no_change = world
        .stepped(&world.store)?
        .finish(&world.host(&all_but_last));
    assert_eq!(no_change.err(), Some(EvidenceError::InterventionValue));
    Ok(())
}

#[test]
fn knowledge_is_withheld_unless_the_fork_ran_as_admitted() -> TestResult {
    let world = recomputed::<MemoryStore>(9, sealed_plan(3, many_interventions())?)?;
    let other_composition = ForkEvidenceHostV1 {
        plugin_composition_digest: [5; 32],
        ..world.host(&world.values)
    };
    let mut observed_more = world_registry(9, ECHO_TYPE, &Arc::default())?;
    observed_more.register_driver(Box::new(ProbeDriver {
        name: "late-driver",
        event_type: None,
        outputs: 0,
        subscriptions: vec![Kind::new(SIGNAL_TYPE)],
        targets: Vec::new(),
        names_interventions: false,
        extra: Arc::default(),
    }))?;
    let other_registry = ForkEvidenceHostV1 {
        registry: &observed_more,
        ..world.host(&world.values)
    };
    for host in [other_composition, other_registry] {
        let evidence = world.stepped(&world.store)?.finish(&host)?;
        assert_eq!(evidence.knowledge, None);
        assert_eq!(evidence.reactions.len(), 30);
    }
    Ok(())
}

#[test]
fn a_read_that_is_not_of_the_committed_generation_does_not_begin() -> TestResult {
    let interventions = vec![intervention(0, FIRST_TICK, 0, "signal")];
    let world = recomputed::<SqliteStore>(1, sealed_plan(1, interventions)?)?;
    let begin = |plan: &CounterfactualPlanV1, at: ForkGenerationV1| {
        ForkEvidenceReadV1::begin(&world.store, plan, at, 1).err()
    };

    let mut unsealed = world.plan.clone();
    unsealed.plan_digest = [1; 32];
    assert_eq!(
        begin(&unsealed, generation()),
        Some(EvidenceError::Plan(
            CounterfactualPlanContractErrorV1::DigestMismatch
        ))
    );
    let absent = ForkGenerationV1 {
        generation: 2,
        ..generation()
    };
    assert_eq!(
        begin(&world.plan, absent),
        Some(EvidenceError::NotCommitted)
    );
    let not_a_fork = ForkGenerationV1 {
        fork: root_id(),
        generation: 1,
    };
    assert_eq!(
        begin(&world.plan, not_a_fork),
        Some(EvidenceError::Read(CounterfactualSuffixErrorV1::Store(
            CounterfactualStoreErrorV1::ForkNotFound
        )))
    );
    let interventions = vec![intervention(1, FIRST_TICK, 0, "signal")];
    let another = sealed_plan(1, interventions)?;
    assert_eq!(
        begin(&another, generation()),
        Some(EvidenceError::Read(
            CounterfactualSuffixErrorV1::PlanMismatch
        ))
    );
    Ok(())
}

fn pin() -> TestResult<PluginPinV1> {
    Ok(PluginPinV1::try_new(
        DomainImplementationKindV1::Plugin,
        PluginIsolationV1::GovernedCommunity,
        Hash::from_bytes([9; 32]),
        vec!["role.probe".to_owned()],
    )?)
}

/// `agent.room.00`, `agent.room.01`, ... up to `count`.
fn room_types(prefix: &str, count: usize) -> Vec<String> {
    (0..count)
        .map(|index| format!("agent.{prefix}.{index:02}"))
        .collect()
}

/// `zeta`, pinned, with two types, and `wide` with `count` types.
fn room_registry(zeta: &ProbePlugin, count: usize) -> TestResult<PluginRegistry> {
    let mut registry = PluginRegistry::new();
    let registration = PluginRegistrationV1::new(pin()?, PluginAvailabilityV1::Available);
    registry.register_pinned_generated(zeta, registration, None, None)?;
    let wide = ProbePlugin {
        id: PluginId::new(),
        name: "wide",
        owned: room_types("wide", count),
        has_driver: false,
    };
    registry.register_generated(&wide, None, None)?;
    Ok(registry)
}

fn zeta() -> ProbePlugin {
    ProbePlugin::new("zeta", &["agent.zeta.z", "agent.zeta.a"])
}

fn room(registry: &PluginRegistry) -> TestResult<ScenarioRoomDescriptorV1> {
    let reference = |plugin_id: &str| RoomPluginRefV1 {
        plugin_id: plugin_id.to_owned(),
        version: "0.1.0".to_owned(),
    };
    let input = ScenarioRoomInputV1 {
        schema_version: 1,
        tick_duration_ms: 100,
        max_ticks: 600,
        scheduler_seed: [4; 32],
        scheduler_policy: 0,
        intervention_policy: 1,
        plugins: vec![reference("zeta"), reference("wide")],
        rules: Vec::new(),
        participants: vec![RoomParticipantV1 {
            entity_id: entity(),
            kind: RoomParticipantKindV1::Society,
        }],
        initial_conditions: Vec::new(),
        governance_ref: entity(),
        privacy_export_ref: entity(),
        resident_key_backup: None,
        model_residents: pos_runtime::RoomResidentsV1::default(),
    };
    Ok(ScenarioRoomDescriptorV1::admit_first(
        entity(),
        RoomCorrelationIdV1::generate()?,
        input,
        &registry.scenario_room_catalogue_v1(),
    )?)
}

/// What each of the room's Plugins reads, without its hash.
type Described = (bool, Option<Vec<String>>, Option<RoomPluginTrustV1>);

fn described(plugins: &[RoomPluginEvidenceV1]) -> Vec<Described> {
    plugins
        .iter()
        .map(|plugin| {
            (
                plugin.capability_set_hash.is_some(),
                plugin.may_write.clone(),
                plugin.trust_state,
            )
        })
        .collect()
}

fn zeta_types() -> Vec<String> {
    vec!["agent.zeta.a".to_owned(), "agent.zeta.z".to_owned()]
}

#[test]
fn the_room_plugins_are_read_from_the_installed_registry() -> TestResult {
    use RoomPluginTrustV1::{Admitted, Revoked};

    let zeta = zeta();
    let mut registry = room_registry(&zeta, 32)?;
    let room = room(&registry)?;
    let wide = (true, Some(room_types("wide", 32)), Some(Admitted));
    let states = [
        (PluginAvailabilityV1::Available, Some(Admitted)),
        (PluginAvailabilityV1::Revoked, Some(Revoked)),
        (PluginAvailabilityV1::Disabled, None),
    ];
    for (availability, trust) in states {
        registry.set_availability(zeta.id, availability)?;
        let plugins = registry.scenario_room_plugin_evidence_v1(&room);
        assert_eq!(
            described(&plugins),
            vec![wide.clone(), (true, Some(zeta_types()), trust)]
        );
    }
    let plugins = registry.scenario_room_plugin_evidence_v1(&room);
    let names: Vec<_> = plugins
        .iter()
        .map(|plugin| (plugin.plugin_id.as_str(), plugin.version.as_str()))
        .collect();
    assert_eq!(names, vec![("wide", "0.1.0"), ("zeta", "0.1.0")]);
    Ok(())
}

#[test]
fn a_composition_the_room_did_not_admit_gives_no_capabilities() -> TestResult {
    use RoomPluginTrustV1::Admitted;

    let room = room(&room_registry(&zeta(), 2)?)?;
    let unchanged = (false, None, Some(Admitted));

    let changed = room_registry(&zeta(), 3)?;
    let plugins = changed.scenario_room_plugin_evidence_v1(&room);
    assert_eq!(
        described(&plugins),
        vec![unchanged.clone(), unchanged.clone()]
    );

    let mut without_wide = PluginRegistry::new();
    without_wide.register_generated(&zeta(), None, None)?;
    let plugins = without_wide.scenario_room_plugin_evidence_v1(&room);
    let missing = (false, None, None);
    assert_eq!(
        described(&plugins),
        vec![missing.clone(), unchanged.clone()]
    );

    let mut twice = room_registry(&zeta(), 2)?;
    let second = ProbePlugin::new("zeta", &["agent.zeta.other"]);
    twice.register_generated(&second, None, None)?;
    let plugins = twice.scenario_room_plugin_evidence_v1(&room);
    assert_eq!(described(&plugins), vec![unchanged, missing]);
    Ok(())
}

#[test]
fn more_types_than_may_write_lists_are_not_cut() -> TestResult {
    let zeta = zeta();
    let registry = room_registry(&zeta, 33)?;
    let room = room(&registry)?;
    let plugins = registry.scenario_room_plugin_evidence_v1(&room);
    let trust = Some(RoomPluginTrustV1::Admitted);
    assert_eq!(
        described(&plugins),
        vec![(true, None, trust), (true, Some(zeta_types()), trust)]
    );
    Ok(())
}
