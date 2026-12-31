#![cfg(target_os = "linux")]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pos_conformance::counterfactual::dependency::{
    DependencyClassificationRuleV1, DependencyTickRangeV1, InputDependencyV1,
};
use pos_conformance::counterfactual::frontier_artifacts::UnknownEdgeCoordinateV1;
use pos_conformance::counterfactual::plan::{
    CounterfactualPlanV1, FrozenArtifactDescriptorV1, PlanExecutionProfileRefV1,
    PlanTrustPolicyRefV1,
};
use pos_conformance::counterfactual::{InterventionOperationV1, InterventionV1};
use pos_conformance::{
    draft_execution_profile_bytes_v1, draft_trust_policy_snapshot_bytes_v1, DependencyClassV1,
    DependencyNodeV1, ExecutionProfileV1, ReplayClaimV1, TrustPolicySnapshotV1,
    UnknownEdgePolicyV1,
};
use pos_core::counterfactual_store::test_fixtures::SeededFactualTickV1;
use pos_core::factual_dependency::BoundFactualNodeV1;
use pos_core::{
    generation_graph_digest_v1, prefix_commitment_digest_v1, referenced_root_closure_digest_v1,
    referenced_roots_digest_v1, ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1,
    ArtifactStateV1, ArtifactTransitionRuleV1, CanonicalBytes, CoreError, CounterfactualBasisV1,
    CounterfactualDependencyReadPortV1, CounterfactualDependencyRecordingPortV1,
    CounterfactualFactsV1, CounterfactualGenerationReceiptV1, CounterfactualInvalidationCommandV1,
    CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1 as StoreError,
    CounterfactualStorePortV1, CounterfactualTickOutcomeV1, DependencyEdgeRecordV1,
    DependencyNodeCoordinateV1, DependencyNodeRecordV1, DependencyPageRequestV1, DependencyPageV1,
    DependencyPagedRowV1, DependencyReadScopeV1, EntityId, ErasureArtifactClassV1,
    ErasureContainmentGateV1, ErasureReferenceV1, ErasureReplayClaimV1, Event, EventDraft,
    EventReadBounds, EventStore, FactualCutV1, FactualHeadV1, FactualNextSegmentV1,
    FactualOwnerIdV1, FactualPrefixReadPortV1, ForkGenerationV1, Hash, Kind, PipelineDraftBatchV1,
    PrefixCommitmentEntryV1, RecordedDependencyClassV1, RecordedNodeOriginV1,
    ReferencedRootProofV1, ReferencedRootV1, RegisteredArtifactV1, ReplayClaimEvaluationV1,
    ReplayClaimEvaluatorV1, SealedPrefixV1, Seq, SeqRange, TickDependencyRecordV1, Timeline,
    TimelineId, TimelineMeta, MAX_DEPENDENCY_PAGE_ROWS_V1,
};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualAdmissionErrorV1 as AdmissionError, CounterfactualAdmissionRequestV1,
    CounterfactualCoordinatorV1, CounterfactualDeclaringTickStagerV1,
    CounterfactualForkAppendAuthorityV1, CounterfactualFrontierDerivationV1,
    CounterfactualFrontierSourceV1, CounterfactualFrozenArtifactsV1, CounterfactualHostPreflightV1,
    CounterfactualInterventionAuthorityV1, CounterfactualProvisionalOutputV1,
    CounterfactualStagedTickV1, CounterfactualTickFailureV1, CounterfactualTickInputsV1,
    FrozenArtifactAvailabilityV1, GenericForksOnlyV1, InterventionDecisionV1,
};
use pos_runtime::counterfactual::declared_generation::{
    declare_generation, CounterfactualDeclaredGenerationV1,
};
use pos_runtime::counterfactual::declared_observation::DeclaredObservationV1;
use pos_runtime::counterfactual::suffix::CounterfactualSuffixRequestV1;
use pos_runtime::NoInterventionValuesV1;
use pos_store::memory::MemoryStore;
use pos_store::sqlite::SqliteStore;
use pos_store::{
    ClassifiedCounterfactualErrorV1, ClassifiedCounterfactualStorePortV1, ClassifiedTickAuthorityV1,
};
use pos_time::counterfactual::dependency_graph::{
    validate_dependency_graph_v1, DependencyGraphBoundsV1 as Bounds, DependencyGraphErrorV1,
    DependencyGraphNodeOriginV1 as Origin, DependencyGraphNodeV1 as Node,
    ValidatedDependencyGraphV1, MAX_DEPENDENCY_GRAPH_NODES_V1,
};
use pos_time::counterfactual::frontier::{
    dependency_graph_digest_v1, derive_recomputation_frontier_v1,
};
use pos_time::counterfactual::frontier_source::{
    RecordedFrontierSourceV1, RecordedGraphScanV1, MAX_GRAPH_SCAN_BYTES_V1, MAX_GRAPH_SCAN_ROWS_V1,
};
use pos_time::counterfactual::prefix_seeded_source::PrefixSeededFrontierSourceV1;
use ulid::Ulid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type EdgeKey = (u64, u32, String, u32, [u8; 32]);
type Rows = (Vec<DependencyNodeRecordV1>, Vec<DependencyEdgeRecordV1>);
type Declaration = Rows;
type Request = (DependencyReadScopeV1, RowKind, usize);

const EXOGENOUS: usize = 0;
const PARENT: usize = 1;
const FIXED: usize = 2;
const EARLY_WORLD: usize = 3;
const INTERVENTION_A: usize = 4;
const WORLD_A: usize = 5;
const AGENT_C: usize = 6;
const INTERVENTION_B: usize = 7;
const AGENT_B: usize = 8;
const WORLD_D: usize = 9;
const VIEW: usize = 10;
const WEATHER: usize = 11;
const EDGE_SPECS: [(usize, usize); 14] = [
    (PARENT, EXOGENOUS),
    (EARLY_WORLD, PARENT),
    (EARLY_WORLD, FIXED),
    (WORLD_A, EARLY_WORLD),
    (WORLD_A, INTERVENTION_A),
    (WORLD_A, FIXED),
    (AGENT_C, WORLD_A),
    (AGENT_C, INTERVENTION_A),
    (AGENT_B, EARLY_WORLD),
    (AGENT_B, INTERVENTION_B),
    (WORLD_D, WORLD_A),
    (WORLD_D, AGENT_B),
    (VIEW, WORLD_D),
    (WEATHER, EXOGENOUS),
];
const BOUNDS: Bounds = Bounds {
    max_nodes: 5_000,
    max_edges: 5_000,
};
const DESCRIPTOR_AUTHORIZATION: [u8; 32] = [0x61; 32];
const DESCRIPTOR_PROVENANCE: [u8; 32] = [0x62; 32];
const CONSENT_DECISION: [u8; 32] = [4; 32];
const INTERVENTION_PROVENANCE: [u8; 32] = [6; 32];
const ENDOGENOUS_AUTHORIZATION: [u8; 32] = [0x72; 32];
const NODE_PROVENANCE: [u8; 32] = [0x71; 32];
const ROOM_ID: &str = "room.alpha";
const ROOM_DIGEST: [u8; 32] = [2; 32];
const COMPOSITION_DIGEST: [u8; 32] = [6; 32];
const PARENT_CUT_TICK: u64 = 9;
const FIRST_TICK: u64 = 10;
const HORIZON_TICK: u64 = 20;
const FRONTIER_TICK: u64 = 11;
const CUT_SEQ: u64 = 9;
const FRONTIER_ID: [u8; 16] = [0x81; 16];
const INVALIDATION_ID: [u8; 16] = [0x91; 16];
const PROVENANCE: [u8; 32] = [0x82; 32];
const REVOCATION_EPOCH: u64 = 7;
const ERASURE_EPOCH: u64 = 8;
const RESULT_ID: [u8; 16] = [0xa1; 16];
const EVALUATOR: [u8; 32] = [0xa2; 32];
const UNKNOWN_CLASS_CODE: u8 = 0x05;

fn root_id() -> TimelineId {
    TimelineId::from_ulid(Ulid::from(0x5100_u128))
}

fn fork_id() -> TimelineId {
    TimelineId::from_ulid(Ulid::from(0x5200_u128))
}

fn other_fork_id() -> TimelineId {
    TimelineId::from_ulid(Ulid::from(0x5300_u128))
}

/// Sorts below the root, so identity order differs from stitching order.
fn later_segment_id() -> TimelineId {
    TimelineId::from_ulid(Ulid::from(0x5000_u128))
}

fn generation(number: u64) -> ForkGenerationV1 {
    ForkGenerationV1 {
        fork: fork_id(),
        generation: number,
    }
}

fn event_draft(kind: &str, payload: Vec<u8>) -> EventDraft {
    EventDraft::new(
        EntityId::from_ulid(Ulid::from(9_u128)),
        Kind::new(kind),
        CanonicalBytes::from_vec(payload),
    )
}

fn tick_drafts(tick: u64) -> Vec<EventDraft> {
    (0..2_u64)
        .map(|ordinal| {
            let mut payload = tick.to_be_bytes().to_vec();
            payload.extend_from_slice(&ordinal.to_be_bytes());
            event_draft("counterfactual.world", payload)
        })
        .collect()
}

fn intervention(effective_tick: u64, id_seed: u8) -> InterventionV1 {
    InterventionV1 {
        intervention_id: [id_seed; 16],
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

struct Host {
    plan: CounterfactualPlanV1,
    profile: ExecutionProfileV1,
    snapshot: TrustPolicySnapshotV1,
    claim: ReplayClaimEvaluationV1,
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

fn host(edit: fn(&mut CounterfactualPlanV1)) -> TestResult<Host> {
    let profile = ExecutionProfileV1::from_canonical_cbor(&draft_execution_profile_bytes_v1(
        "deterministic-local-v1",
    )?)?;
    let snapshot =
        TrustPolicySnapshotV1::from_canonical_cbor(&draft_trust_policy_snapshot_bytes_v1()?)?;
    let mut plan = CounterfactualPlanV1 {
        plan_id: [1; 16],
        room_id: ROOM_ID.to_owned(),
        room_digest: ROOM_DIGEST,
        parent_timeline_id: root_id().inner().to_bytes(),
        parent_cut_seq: CUT_SEQ,
        parent_cut_tick: PARENT_CUT_TICK,
        parent_cut_digest: [4; 32],
        first_tick: FIRST_TICK,
        horizon_tick: HORIZON_TICK,
        interventions: vec![intervention(11, 1), intervention(13, 2)],
        exogenous_descriptors: vec![descriptor(1, 0x50)],
        fixed_policy_descriptors: vec![descriptor(3, 0x30)],
        classification_bundle_digest: [5; 32],
        unknown_edge_policy: UnknownEdgePolicyV1::Reject,
        execution_profile: PlanExecutionProfileRefV1::from_execution_profile_v1(&profile)?,
        trust_policy: PlanTrustPolicyRefV1::from_trust_policy_snapshot_v1(&snapshot)?,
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
    Ok(Host {
        plan,
        profile,
        snapshot,
        claim: exact_evaluation()?,
    })
}

fn plan(edit: fn(&mut CounterfactualPlanV1)) -> TestResult<CounterfactualPlanV1> {
    Ok(host(edit)?.plan)
}

const fn endogenous_digest(seed: u8) -> [u8; 32] {
    [0xd0 + seed; 32]
}

fn node(
    tick: u64,
    scheduler_position: u32,
    owner_id: &str,
    artifact_digest: [u8; 32],
    class: DependencyClassV1,
) -> Node {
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
            scheduler_position,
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

fn endogenous(tick: u64, scheduler_position: u32, owner_id: &str, seed: u8) -> Node {
    node(
        tick,
        scheduler_position,
        owner_id,
        endogenous_digest(seed),
        DependencyClassV1::EndogenousRecomputed,
    )
}

fn intervention_node(plan: &CounterfactualPlanV1, position: usize) -> TestResult<Node> {
    let intervention = &plan.interventions[position];
    Ok(node(
        intervention.effective_tick,
        0,
        "intervention",
        intervention.digest()?,
        DependencyClassV1::InterventionAssigned,
    ))
}

fn base_nodes(plan: &CounterfactualPlanV1) -> TestResult<Vec<Node>> {
    Ok(vec![
        node(5, 0, "env", [0x50; 32], DependencyClassV1::ExogenousFrozen),
        endogenous(9, 1, "world", 1),
        node(10, 0, "policy", [0x30; 32], DependencyClassV1::FixedPolicy),
        endogenous(10, 1, "world", 2),
        intervention_node(plan, 0)?,
        endogenous(12, 0, "world", 3),
        endogenous(12, 1, "agent", 4),
        intervention_node(plan, 1)?,
        endogenous(14, 0, "agent", 5),
        endogenous(14, 1, "world", 6),
        node(
            15,
            0,
            "ui",
            endogenous_digest(7),
            DependencyClassV1::PresentationOnly,
        ),
        endogenous(16, 0, "weather", 8),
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

fn edge_key(edge: &InputDependencyV1) -> EdgeKey {
    (
        edge.consumer.tick,
        edge.consumer.scheduler_position,
        edge.consumer.owner_id.clone(),
        edge.consumer.output_ordinal,
        edge.source.artifact_digest,
    )
}

struct Graph {
    nodes: Vec<Node>,
    edges: Vec<InputDependencyV1>,
}

fn connect(mut nodes: Vec<Node>, specs: &[(usize, usize)], omitted: &[(usize, usize)]) -> Graph {
    for &(consumer, source) in specs {
        let digest = nodes[source].node.artifact_digest;
        nodes[consumer].input_digests.push(digest);
    }
    for node in &mut nodes {
        node.input_digests.sort_unstable();
    }
    let mut edges: Vec<_> = specs
        .iter()
        .filter(|spec| !omitted.contains(spec))
        .map(|&(consumer, source)| edge(&nodes[consumer], &nodes[source]))
        .collect();
    edges.sort_by_key(edge_key);
    Graph { nodes, edges }
}

fn graph_with(plan: &CounterfactualPlanV1, omitted: &[(usize, usize)]) -> TestResult<Graph> {
    Ok(connect(base_nodes(plan)?, &EDGE_SPECS, omitted))
}

fn recordable_graph(plan: &CounterfactualPlanV1) -> TestResult<Graph> {
    let mut nodes = base_nodes(plan)?;
    nodes.remove(EARLY_WORLD);
    let shift = |position: usize| position - usize::from(position > EARLY_WORLD);
    let specs: Vec<(usize, usize)> = EDGE_SPECS
        .iter()
        .filter(|&&(consumer, source)| consumer != EARLY_WORLD && source != EARLY_WORLD)
        .map(|&(consumer, source)| (shift(consumer), shift(source)))
        .collect();
    Ok(connect(nodes, &specs, &[]))
}

const fn in_prefix(edge: &InputDependencyV1) -> bool {
    edge.consumer.tick <= PARENT_CUT_TICK
}

fn fork_part(full: &Graph) -> Graph {
    Graph {
        nodes: full
            .nodes
            .iter()
            .filter(|node| node.origin == Origin::Provisional)
            .cloned()
            .collect(),
        edges: full
            .edges
            .iter()
            .filter(|edge| !in_prefix(edge))
            .cloned()
            .collect(),
    }
}

// `graph_error` and `Graph::derive_frontier` below are a deliberate,
// independent oracle for the differential test: they re-derive the expected
// outcome straight from the validator and must not share code with the source.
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

impl Graph {
    fn graph(
        &self,
        plan: &CounterfactualPlanV1,
    ) -> Result<ValidatedDependencyGraphV1, DependencyGraphErrorV1> {
        validate_dependency_graph_v1(plan, BOUNDS, self.nodes.clone(), self.edges.clone())
    }

    fn graph_digest(&self, plan: &CounterfactualPlanV1) -> TestResult<[u8; 32]> {
        Ok(dependency_graph_digest_v1(&self.graph(plan)?))
    }
}

impl CounterfactualFrontierSourceV1 for Graph {
    fn derive_frontier(
        &mut self,
        plan: &CounterfactualPlanV1,
        frontier_id: [u8; 16],
        provenance_digest: [u8; 32],
    ) -> Result<CounterfactualFrontierDerivationV1, AdmissionError> {
        let graph = self.graph(plan).map_err(graph_error)?;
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

macro_rules! derivation {
    ($source:expr_2021, $plan:expr_2021) => {
        $source.derive_frontier($plan, FRONTIER_ID, PROVENANCE)
    };
}

const fn recorded_class(class: DependencyClassV1) -> RecordedDependencyClassV1 {
    match class {
        DependencyClassV1::ExogenousFrozen => RecordedDependencyClassV1::ExogenousFrozen,
        DependencyClassV1::InterventionAssigned => RecordedDependencyClassV1::InterventionAssigned,
        DependencyClassV1::EndogenousRecomputed => RecordedDependencyClassV1::EndogenousRecomputed,
        DependencyClassV1::FixedPolicy => RecordedDependencyClassV1::FixedPolicy,
        DependencyClassV1::PresentationOnly => RecordedDependencyClassV1::PresentationOnly,
    }
}

const fn recorded_origin(origin: Origin) -> RecordedNodeOriginV1 {
    match origin {
        Origin::Committed => RecordedNodeOriginV1::Committed,
        Origin::Provisional => RecordedNodeOriginV1::Provisional,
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

fn node_record(node: &Node) -> TestResult<DependencyNodeRecordV1> {
    Ok(DependencyNodeRecordV1::try_new(
        coordinate(&node.node)?,
        recorded_class(node.class),
        recorded_origin(node.origin),
        node.input_digests
            .iter()
            .copied()
            .map(Hash::from_bytes)
            .collect(),
        Hash::from_bytes(node.provenance_digest),
    )?)
}

fn edge_record(edge: &InputDependencyV1) -> TestResult<DependencyEdgeRecordV1> {
    Ok(DependencyEdgeRecordV1::try_from_canonical(
        edge.to_canonical_cbor()?,
        coordinate(&edge.consumer)?,
        Hash::from_bytes(edge.source.artifact_digest),
    )?)
}

fn corrupted_edge_record(edge: &InputDependencyV1) -> TestResult<DependencyEdgeRecordV1> {
    let mut bytes = edge.to_canonical_cbor()?;
    let digest = edge.source.artifact_digest;
    let class_at = bytes
        .windows(32)
        .position(|window| window == digest.as_slice())
        .ok_or("source digest not found")?
        + 32;
    assert_eq!(bytes[class_at], edge.dependency_class.wire_code());
    bytes[class_at] = UNKNOWN_CLASS_CODE;
    Ok(DependencyEdgeRecordV1::try_from_canonical(
        bytes,
        coordinate(&edge.consumer)?,
        Hash::from_bytes(digest),
    )?)
}

fn split_rows(graph: &Graph) -> TestResult<(Rows, Rows)> {
    let mut prefix: Rows = (Vec::new(), Vec::new());
    let mut fork: Rows = (Vec::new(), Vec::new());
    for node in &graph.nodes {
        let record = node_record(node)?;
        if node.origin == Origin::Committed {
            prefix.0.push(record);
        } else {
            fork.0.push(record);
        }
    }
    for edge in &graph.edges {
        let record = edge_record(edge)?;
        if in_prefix(edge) {
            prefix.1.push(record);
        } else {
            fork.1.push(record);
        }
    }
    Ok((prefix, fork))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RowKind {
    Nodes,
    Edges,
}

static NO_ROWS: Rows = (Vec::new(), Vec::new());

#[derive(Default)]
struct FakePort {
    prefixes: BTreeMap<TimelineId, Rows>,
    forks: BTreeMap<TimelineId, (u64, BTreeMap<u64, Rows>)>,
    fault: Option<StoreError>,
    /// Edges that the count claims beyond those stored.
    miscount: u64,
    /// Edges that the count leaves out of those stored.
    uncounted: u64,
    requests: RefCell<Vec<Request>>,
}

impl FakePort {
    fn recorded(prefix: Rows, current: u64, generations: Vec<(u64, Rows)>) -> Self {
        let mut port = Self::default();
        port.prefixes.insert(root_id(), prefix);
        port.forks
            .insert(fork_id(), (current, generations.into_iter().collect()));
        port
    }

    fn rows(&self, scope: DependencyReadScopeV1) -> Result<&Rows, StoreError> {
        match scope {
            DependencyReadScopeV1::ParentPrefix { timeline, .. } => {
                self.prefixes.get(&timeline).ok_or(StoreError::ForkNotFound)
            }
            DependencyReadScopeV1::ForkGeneration(at) => {
                let (current, generations) =
                    self.forks.get(&at.fork).ok_or(StoreError::ForkNotFound)?;
                scope.ensure_current(*current)?;
                Ok(generations.get(&at.generation).unwrap_or(&NO_ROWS))
            }
        }
    }

    fn page<T: DependencyPagedRowV1 + Clone>(
        &self,
        kind: RowKind,
        request: &DependencyPageRequestV1,
        rows: &[T],
    ) -> Result<DependencyPageV1<T>, StoreError> {
        self.requests
            .borrow_mut()
            .push((request.scope(), kind, request.limit()));
        self.fault.map_or(Ok(()), Err)?;
        Ok(DependencyPageV1::from_ordered(request, rows)?)
    }

    fn pages(&self, fork_scope: bool, kind: RowKind) -> usize {
        self.requests
            .borrow()
            .iter()
            .filter(|&&(scope, seen, _)| {
                matches!(scope, DependencyReadScopeV1::ForkGeneration(_)) == fork_scope
                    && seen == kind
            })
            .count()
    }
}

impl CounterfactualDependencyReadPortV1 for FakePort {
    fn read_sealed_prefix(
        &self,
        _: pos_core::TimelineId,
        _: u64,
        _: &[pos_core::Hash],
    ) -> Result<Option<pos_core::SealedPrefixV1>, StoreError> {
        Ok(None)
    }

    fn read_dependency_nodes(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, StoreError> {
        let (nodes, _) = self.rows(request.scope())?;
        self.page(RowKind::Nodes, request, nodes)
    }

    fn read_dependency_edges(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, StoreError> {
        let (_, edges) = self.rows(request.scope())?;
        self.page(RowKind::Edges, request, edges)
    }

    fn count_dependency_edges(&self, scope: DependencyReadScopeV1) -> Result<u64, StoreError> {
        let (_, edges) = self.rows(scope)?;
        let within = edges.iter().filter(|edge| {
            scope
                .through_tick()
                .is_none_or(|tick| edge.consumer().tick() <= tick)
        });
        let counted = u64::try_from(within.count()).unwrap_or(u64::MAX);
        Ok(counted.saturating_sub(self.uncounted) + self.miscount)
    }
}

fn production(
    port: FakePort,
    number: u64,
    page_limit: usize,
) -> RecordedFrontierSourceV1<FakePort> {
    RecordedFrontierSourceV1::new(port, generation(number), BOUNDS).with_page_limit(page_limit)
}

fn recorded_source(
    graph: &Graph,
    page_limit: usize,
) -> TestResult<RecordedFrontierSourceV1<FakePort>> {
    let (prefix, fork) = split_rows(graph)?;
    Ok(production(
        FakePort::recorded(prefix, 1, vec![(1, fork)]),
        1,
        page_limit,
    ))
}

#[test]
fn matches_the_hand_built_source_for_every_page_size() -> TestResult {
    let plan = plan(|_| {})?;
    let mut hand_built = graph_with(&plan, &[])?;
    let expected = derivation!(&mut hand_built, &plan)?;
    let expected_graph = hand_built.graph(&plan)?;
    let (prefix, fork) = split_rows(&hand_built)?;
    let counts = [prefix.0.len(), prefix.1.len(), fork.0.len(), fork.1.len()];
    assert_eq!(counts, [2, 1, 10, 13]);
    for limit in [1, 2, 3, 7, MAX_DEPENDENCY_PAGE_ROWS_V1] {
        let port = FakePort::recorded(prefix.clone(), 1, vec![(1, fork.clone())]);
        let mut source = production(port, 1, limit);
        assert_eq!(source.page_limit(), limit);
        assert_eq!(derivation!(&mut source, &plan)?, expected);
        assert_eq!(source.recorded_graph(&plan)?, expected_graph);
        assert_eq!(
            source.recorded_graph_digest(&plan)?,
            dependency_graph_digest_v1(&expected_graph)
        );
        assert_eq!(
            source.recorded_graph_digest(&plan)?,
            expected.frontier.dependency_graph_digest
        );
        let requests = source.port().requests.borrow();
        assert!(requests.iter().all(|&(_, _, asked)| asked == limit));
        let pages: usize = counts
            .iter()
            .map(|&count| count.div_ceil(limit).max(1))
            .sum();
        assert_eq!(requests.len(), 4 * pages);
    }
    assert_eq!(production(FakePort::default(), 1, 0).page_limit(), 1);
    assert_eq!(
        production(FakePort::default(), 1, usize::MAX).page_limit(),
        MAX_DEPENDENCY_PAGE_ROWS_V1
    );
    let source = production(FakePort::default(), 3, 4);
    assert_eq!(source.generation(), generation(3));
    assert_eq!(source.bounds(), BOUNDS);
    Ok(())
}

#[test]
fn reads_only_the_committed_generation() -> TestResult {
    let plan = plan(|_| {})?;
    let mut hand_built = graph_with(&plan, &[])?;
    let expected = derivation!(&mut hand_built, &plan)?;
    let (prefix, fork) = split_rows(&hand_built)?;
    let both = || vec![(1, fork.clone()), (2, fork.clone())];
    let mut stale = production(FakePort::recorded(prefix.clone(), 2, both()), 1, 3);
    assert_eq!(
        derivation!(&mut stale, &plan),
        Err(AdmissionError::Store(StoreError::MixedForkGeneration))
    );
    let mut current = production(FakePort::recorded(prefix.clone(), 2, both()), 2, 3);
    assert_eq!(derivation!(&mut current, &plan)?, expected);
    let quarantined = vec![(1, fork)];
    let mut source = production(FakePort::recorded(prefix, 2, quarantined), 2, 3);
    assert_eq!(
        derivation!(&mut source, &plan),
        Err(AdmissionError::DependencyGraphInvalid)
    );
    Ok(())
}

#[test]
fn reports_a_missing_edge_under_reject_and_falls_back_under_full_suffix() -> TestResult {
    let omitted = (WORLD_D, WORLD_A);
    let reject = plan(|_| {})?;
    let incomplete = graph_with(&reject, &[omitted])?;
    let mut source = recorded_source(&incomplete, 4)?;
    assert_eq!(
        derivation!(&mut source, &reject),
        Err(AdmissionError::DependencyGraphIncomplete(
            UnknownEdgeCoordinateV1 {
                consumer: incomplete.nodes[WORLD_D].node.clone(),
                missing_source_digest: Some(incomplete.nodes[WORLD_A].node.artifact_digest),
            }
        ))
    );
    let fallback = plan(|plan| plan.unknown_edge_policy = UnknownEdgePolicyV1::FullSuffixFromCut)?;
    let mut hand_built = graph_with(&fallback, &[omitted])?;
    let expected = derivation!(&mut hand_built, &fallback)?;
    assert_eq!(
        expected.frontier.unknown_edge_policy,
        UnknownEdgePolicyV1::FullSuffixFromCut
    );
    assert_eq!(derivation!(&mut source, &fallback)?, expected);
    assert_eq!(
        source.recorded_graph_digest(&fallback)?,
        hand_built.graph_digest(&fallback)?
    );
    Ok(())
}

#[test]
fn reports_an_edge_whose_consumer_is_not_recorded() -> TestResult {
    let plan = plan(|_| {})?;
    let hand_built = graph_with(&plan, &[])?;
    let (prefix, mut fork) = split_rows(&hand_built)?;
    let view = coordinate(&hand_built.nodes[VIEW].node)?;
    fork.0.retain(|node| *node.coordinate() != view);
    let mut source = production(FakePort::recorded(prefix, 1, vec![(1, fork)]), 1, 4);
    assert_eq!(
        derivation!(&mut source, &plan),
        Err(AdmissionError::UnknownDependencyEdge(
            UnknownEdgeCoordinateV1 {
                consumer: hand_built.nodes[VIEW].node.clone(),
                missing_source_digest: Some(hand_built.nodes[WORLD_D].node.artifact_digest),
            }
        ))
    );
    Ok(())
}

#[test]
fn other_rejections_are_invalid_graphs() -> TestResult {
    let plan = plan(|_| {})?;
    let empty = FakePort::recorded((Vec::new(), Vec::new()), 1, Vec::new());
    assert_eq!(
        derivation!(&mut production(empty, 1, 4), &plan),
        Err(AdmissionError::DependencyGraphInvalid)
    );
    let hand_built = graph_with(&plan, &[])?;
    let (prefix, fork) = split_rows(&hand_built)?;
    let bounds = Bounds {
        max_nodes: MAX_DEPENDENCY_GRAPH_NODES_V1 + 1,
        max_edges: 5_000,
    };
    let port = FakePort::recorded(prefix, 1, vec![(1, fork)]);
    let mut oversized = RecordedFrontierSourceV1::new(port, generation(1), bounds);
    assert_eq!(oversized.bounds(), bounds);
    assert_eq!(
        derivation!(&mut oversized, &plan),
        Err(AdmissionError::DependencyGraphInvalid)
    );
    let mut source = recorded_source(&hand_built, 4)?;
    assert_eq!(
        source.derive_frontier(&plan, FRONTIER_ID, [0; 32]),
        Err(AdmissionError::DependencyGraphInvalid)
    );
    assert_eq!(source.recorded_graph(&plan)?, hand_built.graph(&plan)?);
    Ok(())
}

#[test]
fn port_failures_are_store_errors() -> TestResult {
    let plan = plan(|_| {})?;
    let hand_built = graph_with(&plan, &[])?;
    let (prefix, fork) = split_rows(&hand_built)?;
    let recorded = || FakePort::recorded(prefix.clone(), 1, vec![(1, fork.clone())]);
    let mut port = recorded();
    port.prefixes.clear();
    assert_eq!(
        derivation!(&mut production(port, 1, 4), &plan),
        Err(AdmissionError::Store(StoreError::ForkNotFound))
    );
    let mut port = recorded();
    port.forks.clear();
    assert_eq!(
        derivation!(&mut production(port, 1, 4), &plan),
        Err(AdmissionError::Store(StoreError::ForkNotFound))
    );
    let mut port = recorded();
    port.fault = Some(StoreError::StorageFailure);
    assert_eq!(
        derivation!(&mut production(port, 1, 4), &plan),
        Err(AdmissionError::Store(StoreError::StorageFailure))
    );
    Ok(())
}

type Scanned = Result<([u8; 32], usize), Box<AdmissionError>>;

/// Step `scan` until it finishes or fails; the digest and the number of steps.
fn scanned(
    source: &RecordedFrontierSourceV1<FakePort>,
    plan: &CounterfactualPlanV1,
    scan: &mut RecordedGraphScanV1,
) -> Scanned {
    let mut steps = 1;
    loop {
        if let Some(digest) = source.scan_recorded_graph(plan, scan)? {
            return Ok((digest, steps));
        }
        steps += 1;
    }
}

#[test]
fn a_scan_in_bounded_steps_finishes_with_the_digest_of_one_read() -> TestResult {
    let plan = plan(|_| {})?;
    let hand_built = graph_with(&plan, &[])?;
    let expected = hand_built.graph_digest(&plan)?;
    for rows in [1, 2, 5, 13, MAX_GRAPH_SCAN_ROWS_V1] {
        for limit in [1, 3, MAX_DEPENDENCY_PAGE_ROWS_V1] {
            let source = recorded_source(&hand_built, limit)?;
            let mut scan = RecordedGraphScanV1::new(rows);
            let (digest, steps) = scanned(&source, &plan, &mut scan)?;
            assert_eq!(digest, expected);
            assert_eq!(steps > 1, rows < MAX_GRAPH_SCAN_ROWS_V1);
            let requests = source.port().requests.borrow().len();
            assert!(source
                .port()
                .requests
                .borrow()
                .iter()
                .all(|&(_, _, asked)| asked <= rows.min(limit)));
            // A finished scan keeps its digest and reads nothing more.
            assert_eq!(source.scan_recorded_graph(&plan, &mut scan)?, Some(digest));
            assert_eq!(source.port().requests.borrow().len(), requests);
        }
    }
    // A step's byte bound caps a page before its row bound does.
    let source = recorded_source(&hand_built, MAX_DEPENDENCY_PAGE_ROWS_V1)?;
    let mut scan = RecordedGraphScanV1::new(MAX_GRAPH_SCAN_ROWS_V1);
    scanned(&source, &plan, &mut scan)?;
    assert_eq!(source.port().requests.borrow()[0].2, 63);
    Ok(())
}

#[test]
fn a_scan_goes_on_at_the_page_that_a_store_error_stopped() -> TestResult {
    let plan = plan(|_| {})?;
    let hand_built = graph_with(&plan, &[])?;
    let (prefix, fork) = split_rows(&hand_built)?;
    let healthy = recorded_source(&hand_built, 2)?;
    let mut port = FakePort::recorded(prefix, 1, vec![(1, fork)]);
    port.fault = Some(StoreError::StorageFailure);
    let faulty = production(port, 1, 2);
    let mut scan = RecordedGraphScanV1::new(3);
    let failed = Err(Box::new(AdmissionError::Store(StoreError::StorageFailure)));
    let mut steps = 0;
    while healthy.scan_recorded_graph(&plan, &mut scan)?.is_none() {
        assert_eq!(faulty.scan_recorded_graph(&plan, &mut scan), failed);
        steps += 1;
    }
    assert!(steps > 1);
    assert_eq!(
        healthy.scan_recorded_graph(&plan, &mut scan)?,
        Some(hand_built.graph_digest(&plan)?)
    );
    Ok(())
}

#[test]
fn a_scan_refuses_the_graphs_that_one_read_refuses() -> TestResult {
    let reject = plan(|_| {})?;
    let omitted = (WORLD_D, WORLD_A);
    let incomplete = graph_with(&reject, &[omitted])?;
    let source = recorded_source(&incomplete, 4)?;
    assert_eq!(
        scanned(&source, &reject, &mut RecordedGraphScanV1::new(3)),
        Err(Box::new(AdmissionError::DependencyGraphIncomplete(
            UnknownEdgeCoordinateV1 {
                consumer: incomplete.nodes[WORLD_D].node.clone(),
                missing_source_digest: Some(incomplete.nodes[WORLD_A].node.artifact_digest),
            }
        )))
    );
    let fallback = plan(|plan| plan.unknown_edge_policy = UnknownEdgePolicyV1::FullSuffixFromCut)?;
    let allowed = graph_with(&fallback, &[omitted])?;
    let source = recorded_source(&allowed, 4)?;
    let mut scan = RecordedGraphScanV1::new(3);
    assert_eq!(
        scanned(&source, &fallback, &mut scan)?.0,
        allowed.graph_digest(&fallback)?
    );

    let hand_built = graph_with(&reject, &[])?;
    let (prefix, fork) = split_rows(&hand_built)?;
    let recorded = || FakePort::recorded(prefix.clone(), 1, vec![(1, fork.clone())]);
    let invalid = Err(Box::new(AdmissionError::DependencyGraphInvalid));
    let refused = |source: &RecordedFrontierSourceV1<FakePort>| {
        scanned(source, &reject, &mut RecordedGraphScanV1::new(3))
    };

    let mut orphaned = fork.clone();
    let view = coordinate(&hand_built.nodes[VIEW].node)?;
    orphaned.0.retain(|node| *node.coordinate() != view);
    let port = FakePort::recorded(prefix.clone(), 1, vec![(1, orphaned)]);
    assert_eq!(
        refused(&production(port, 1, 4)),
        Err(Box::new(AdmissionError::UnknownDependencyEdge(
            UnknownEdgeCoordinateV1 {
                consumer: hand_built.nodes[VIEW].node.clone(),
                missing_source_digest: Some(hand_built.nodes[WORLD_D].node.artifact_digest),
            }
        )))
    );

    // The count of the generation's edges must equal the edges that are read.
    let mut port = recorded();
    port.miscount = 1;
    assert_eq!(refused(&production(port, 1, 4)), invalid);

    let mut repeated = fork.clone();
    repeated.1.insert(0, prefix.1[0].clone());
    let port = FakePort::recorded(prefix.clone(), 1, vec![(1, repeated)]);
    assert_eq!(refused(&production(port, 1, 4)), invalid);

    let mut port = recorded();
    port.forks.clear();
    assert_eq!(
        refused(&production(port, 1, 4)),
        Err(Box::new(AdmissionError::Store(StoreError::ForkNotFound)))
    );

    for (max_nodes, max_edges) in [
        (3, 5_000),
        (5_000, 2),
        (MAX_DEPENDENCY_GRAPH_NODES_V1 + 1, 2),
    ] {
        let bounds = Bounds {
            max_nodes,
            max_edges,
        };
        let source = RecordedFrontierSourceV1::new(recorded(), generation(1), bounds);
        assert_eq!(refused(&source), invalid);
    }
    Ok(())
}

/// A step stops reading nodes once their inputs take its share of bytes.
#[test]
fn a_step_reads_large_nodes_in_parts() -> TestResult {
    let plan = plan(|_| {})?;
    let mut graph = graph_with(&plan, &[])?;
    let last = graph.nodes.last().ok_or("the graph has nodes")?.node.tick;
    let inputs: Vec<[u8; 32]> = (1..=4_096_u32)
        .map(|number| {
            let mut digest = [0; 32];
            digest[..4].copy_from_slice(&number.to_be_bytes());
            digest
        })
        .collect();
    // About 6 MiB of nodes, in pages of eight.
    for position in 0..48 {
        let mut large = endogenous(last, 1_000 + position, "large", 40);
        large.input_digests.clone_from(&inputs);
        graph.nodes.push(large);
    }
    let source = recorded_source(&graph, 8)?;
    let mut scan = RecordedGraphScanV1::new(MAX_GRAPH_SCAN_ROWS_V1);
    assert_eq!(source.scan_recorded_graph(&plan, &mut scan)?, None);
    assert_eq!(source.port().pages(true, RowKind::Nodes), 4);
    Ok(())
}

/// The bytes that a step counts for the row of `node`.
const fn row_bytes(node: &Node) -> usize {
    node.node.owner_id.len() + 32 * node.input_digests.len() + 128
}

/// A step reads no further page once its node bytes are exactly its share.
#[test]
fn a_step_reads_no_node_past_its_share_of_bytes() -> TestResult {
    let plan = plan(|_| {})?;
    let mut graph = graph_with(&plan, &[])?;
    let last = graph.nodes.last().ok_or("the graph has nodes")?.node.tick;
    let inputs: Vec<[u8; 32]> = (1..=4_096_u32)
        .map(|number| {
            let mut digest = [0; 32];
            digest[..4].copy_from_slice(&number.to_be_bytes());
            digest
        })
        .collect();
    for position in 0..15 {
        let mut large = endogenous(last, 1_000 + position, "large", 40);
        large.input_digests.clone_from(&inputs);
        graph.nodes.push(large);
    }
    // One node that ends exactly at a step's node bytes, and one after it.
    let read: usize = graph.nodes.iter().map(row_bytes).sum();
    let rest = MAX_GRAPH_SCAN_BYTES_V1 / 4 - read - 128;
    let owner = "f".repeat((rest - 1) % 32 + 1);
    let mut filler = endogenous(last, 1_015, &owner, 40);
    filler.input_digests = inputs[..(rest - owner.len()) / 32].to_vec();
    graph.nodes.push(filler);
    graph.nodes.push(endogenous(last, 1_016, "after", 40));
    let source = recorded_source(&graph, 1)?;
    let mut scan = RecordedGraphScanV1::new(MAX_GRAPH_SCAN_ROWS_V1);
    assert_eq!(source.scan_recorded_graph(&plan, &mut scan)?, None);
    assert_eq!(source.port().requests.borrow().len(), graph.nodes.len() - 1);
    Ok(())
}

/// The node rows that a step reads count against its row bound.
#[test]
fn a_step_reads_at_most_its_rows_of_nodes() -> TestResult {
    let plan = plan(|_| {})?;
    let hand_built = graph_with(&plan, &[])?;
    let source = recorded_source(&hand_built, MAX_DEPENDENCY_PAGE_ROWS_V1)?;
    let mut scan = RecordedGraphScanV1::new(3);
    assert_eq!(source.scan_recorded_graph(&plan, &mut scan)?, None);
    let requests = source.port().requests.borrow();
    let asked: Vec<usize> = requests.iter().map(|&(_, _, asked)| asked).collect();
    // The two prefix nodes leave one row for the generation's.
    assert_eq!(asked, [3, 1]);
    Ok(())
}

/// A step checks nodes until their bytes reach its share, and none after.
#[test]
fn a_step_checks_nodes_up_to_its_share_of_bytes() -> TestResult {
    let plan = plan(|_| {})?;
    let hand_built = graph_with(&plan, &[])?;
    let (_, earlier) = hand_built.nodes.split_last().ok_or("the graph has nodes")?;
    let earlier: usize = earlier.iter().map(row_bytes).sum();
    for (check_bytes, expected) in [(earlier, 2), (earlier + 1, 1)] {
        let source = recorded_source(&hand_built, MAX_DEPENDENCY_PAGE_ROWS_V1)?;
        let mut scan =
            RecordedGraphScanV1::new(MAX_GRAPH_SCAN_ROWS_V1).with_check_bytes(check_bytes);
        let (_, steps) = scanned(&source, &plan, &mut scan)?;
        assert_eq!(steps, expected, "{check_bytes}");
    }
    Ok(())
}

/// A scan reads no page after the one with the row past a bound.
#[test]
fn a_scan_stops_reading_at_the_row_past_its_bounds() -> TestResult {
    let plan = plan(|_| {})?;
    // Nodes that declare no input and a count that leaves every edge out, so
    // that only the rows read can pass a bound.
    let mut bare = graph_with(&plan, &[])?;
    for node in &mut bare.nodes {
        node.input_digests.clear();
    }
    let (prefix, fork) = split_rows(&bare)?;
    // The fourth node; all twelve nodes and then the third edge.
    for (max_nodes, max_edges, pages) in [(3, 5_000, 4), (5_000, 2, 15)] {
        let mut port = FakePort::recorded(prefix.clone(), 1, vec![(1, fork.clone())]);
        port.uncounted = u64::MAX;
        let bounds = Bounds {
            max_nodes,
            max_edges,
        };
        let source = RecordedFrontierSourceV1::new(port, generation(1), bounds).with_page_limit(1);
        let mut scan = RecordedGraphScanV1::new(MAX_GRAPH_SCAN_ROWS_V1);
        assert_eq!(
            scanned(&source, &plan, &mut scan),
            Err(Box::new(AdmissionError::DependencyGraphInvalid))
        );
        assert_eq!(source.port().requests.borrow().len(), pages);
    }
    Ok(())
}

/// A scan that checks one node in a step finishes with the digest of one read.
#[test]
fn a_scan_that_checks_one_node_in_a_step_keeps_the_digest() -> TestResult {
    let plan = plan(|_| {})?;
    let hand_built = graph_with(&plan, &[])?;
    let source = recorded_source(&hand_built, MAX_DEPENDENCY_PAGE_ROWS_V1)?;
    let mut scan = RecordedGraphScanV1::new(MAX_GRAPH_SCAN_ROWS_V1).with_check_bytes(0);
    let (digest, steps) = scanned(&source, &plan, &mut scan)?;
    assert_eq!(digest, hand_built.graph_digest(&plan)?);
    assert!(steps > 1, "{steps}");
    Ok(())
}

/// A scan that checks one node in a step refuses a node where one read does.
#[test]
fn a_scan_refuses_a_bad_node_that_a_later_step_checks() -> TestResult {
    let plan = plan(|_| {})?;
    // A node that isn't bound by the plan, and an Intervention without one.
    let mut unbound = graph_with(&plan, &[])?;
    unbound.nodes[INTERVENTION_B].provenance_digest = [9; 32];
    let mut missing = graph_with(&plan, &[])?;
    missing.nodes.remove(INTERVENTION_B);
    for graph in [unbound, missing] {
        let source = recorded_source(&graph, 4)?;
        let refused = source.recorded_graph(&plan).err();
        assert!(refused.is_some());
        let mut scan = RecordedGraphScanV1::new(1).with_check_bytes(1);
        assert_eq!(scanned(&source, &plan, &mut scan).err(), refused);
    }
    Ok(())
}

#[test]
fn a_scan_checks_the_plan_of_every_step() -> TestResult {
    let good = plan(|_| {})?;
    let mut broken = good.clone();
    broken.plan_digest = [0; 32];
    let hand_built = graph_with(&good, &[])?;
    let invalid = Err(Box::new(AdmissionError::DependencyGraphInvalid));
    // The twelve nodes, without and with the first edge.
    for rows in [12, 13] {
        let source = recorded_source(&hand_built, MAX_DEPENDENCY_PAGE_ROWS_V1)?;
        let mut scan = RecordedGraphScanV1::new(rows);
        assert_eq!(source.scan_recorded_graph(&good, &mut scan)?, None);
        assert_eq!(source.scan_recorded_graph(&broken, &mut scan), invalid);
    }
    Ok(())
}

#[test]
fn corrupt_stored_rows_are_corrupt_state() -> TestResult {
    let plan = plan(|_| {})?;
    let hand_built = graph_with(&plan, &[])?;
    let (prefix, fork) = split_rows(&hand_built)?;
    let mut corrupt = prefix.clone();
    corrupt.1[0] = corrupted_edge_record(&hand_built.edges[0])?;
    let mut source = production(
        FakePort::recorded(corrupt, 1, vec![(1, fork.clone())]),
        1,
        4,
    );
    assert_eq!(
        derivation!(&mut source, &plan),
        Err(AdmissionError::Store(StoreError::CorruptState))
    );
    let mut beyond = prefix;
    beyond.0.extend(fork.0.clone());
    let mut source = production(FakePort::recorded(beyond, 1, vec![(1, fork)]), 1, 1);
    assert_eq!(
        derivation!(&mut source, &plan),
        Err(AdmissionError::Store(StoreError::CorruptState))
    );
    Ok(())
}

#[test]
fn stops_reading_one_row_past_the_bounds() -> TestResult {
    let plan = plan(|_| {})?;
    let hand_built = graph_with(&plan, &[])?;
    let (prefix, fork) = split_rows(&hand_built)?;
    let recorded = || FakePort::recorded(prefix.clone(), 1, vec![(1, fork.clone())]);
    let node_bound = Bounds {
        max_nodes: 3,
        max_edges: 5_000,
    };
    let source =
        RecordedFrontierSourceV1::new(recorded(), generation(1), node_bound).with_page_limit(2);
    assert_eq!(
        source.recorded_graph_digest(&plan),
        Err(Box::new(AdmissionError::DependencyGraphInvalid))
    );
    let port = source.port();
    assert_eq!(port.requests.borrow().len(), 3);
    assert_eq!(port.pages(true, RowKind::Nodes), 1);
    assert_eq!(port.pages(true, RowKind::Edges), 0);
    let edge_bound = Bounds {
        max_nodes: 5_000,
        max_edges: 2,
    };
    let source =
        RecordedFrontierSourceV1::new(recorded(), generation(1), edge_bound).with_page_limit(2);
    assert_eq!(
        source.recorded_graph_digest(&plan),
        Err(Box::new(AdmissionError::DependencyGraphInvalid))
    );
    let port = source.port();
    assert_eq!(port.requests.borrow().len(), 8);
    assert_eq!(port.pages(true, RowKind::Nodes), 5);
    assert_eq!(port.pages(true, RowKind::Edges), 1);
    let exact = Bounds {
        max_nodes: 12,
        max_edges: 14,
    };
    let tight = RecordedFrontierSourceV1::new(recorded(), generation(1), exact).with_page_limit(2);
    assert_eq!(tight.recorded_graph(&plan)?, hand_built.graph(&plan)?);
    Ok(())
}

#[test]
fn bounds_the_generation_at_the_plan_horizon() -> TestResult {
    let short = plan(|plan| plan.horizon_tick = 15)?;
    let full = graph_with(&plan(|_| {})?, &[])?;
    let (prefix, mut fork) = split_rows(&full)?;
    for (tick, seed) in [(17, 9), (18, 10)] {
        fork.0
            .push(node_record(&endogenous(tick, 0, "late", seed))?);
    }
    assert_eq!(fork.0.len(), 12);
    let mut nodes = base_nodes(&short)?;
    nodes.truncate(WEATHER);
    let specs: Vec<(usize, usize)> = EDGE_SPECS
        .iter()
        .copied()
        .filter(|&(consumer, _)| consumer != WEATHER)
        .collect();
    let mut hand_built = connect(nodes, &specs, &[]);
    let expected = derivation!(&mut hand_built, &short)?;
    let mut source = production(FakePort::recorded(prefix, 1, vec![(1, fork)]), 1, 1);
    assert_eq!(derivation!(&mut source, &short)?, expected);
    assert_eq!(
        source.recorded_graph_digest(&short)?,
        hand_built.graph_digest(&short)?
    );
    assert_eq!(source.port().pages(true, RowKind::Nodes), 2 * 10);
    assert_eq!(source.port().pages(true, RowKind::Edges), 2 * 13);
    Ok(())
}

struct Shared<B>(Arc<Mutex<B>>);

impl<B> Clone for Shared<B> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<B> Shared<B> {
    fn new(store: B) -> Self {
        Self(Arc::new(Mutex::new(store)))
    }

    fn lock(&self) -> MutexGuard<'_, B> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<B: EventStore> EventStore for Shared<B> {
    fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError> {
        self.lock().create_timeline(name)
    }

    fn create_timeline_with_meta(&mut self, meta: TimelineMeta) -> Result<Timeline, CoreError> {
        let mut store = self.lock();
        store.create_timeline_with_meta(meta)
    }

    fn append(
        &mut self,
        timeline: TimelineId,
        drafts: &[EventDraft],
    ) -> Result<Vec<Event>, CoreError> {
        self.lock().append(timeline, drafts)
    }

    fn read(&self, timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError> {
        self.lock().read(timeline, range)
    }

    fn read_bounded(
        &self,
        timeline: TimelineId,
        range: SeqRange,
        bounds: EventReadBounds,
    ) -> Result<Vec<Event>, CoreError> {
        self.lock().read_bounded(timeline, range, bounds)
    }

    fn fork(&mut self, parent: TimelineId, at_seq: Seq, name: &str) -> Result<Timeline, CoreError> {
        self.lock().fork(parent, at_seq, name)
    }

    fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
        self.lock().list_timelines()
    }

    fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
        self.lock().get_timeline(id)
    }

    fn logical_head(&self, id: TimelineId) -> Result<Seq, CoreError> {
        self.lock().logical_head(id)
    }
}

impl<B: CounterfactualStorePortV1> CounterfactualStorePortV1 for Shared<B> {
    fn publish_counterfactual_facts(
        &mut self,
        fork: TimelineId,
        facts: CounterfactualFactsV1,
    ) -> Result<ForkGenerationV1, StoreError> {
        self.lock().publish_counterfactual_facts(fork, facts)
    }

    fn commit_counterfactual_invalidation(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
    ) -> Result<CounterfactualInvalidationOutcomeV1, StoreError> {
        self.lock().commit_counterfactual_invalidation(command)
    }

    fn append_counterfactual_tick(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
    ) -> Result<CounterfactualTickOutcomeV1, StoreError> {
        self.lock()
            .append_counterfactual_tick(fork, expected, drafts)
    }

    fn current_fork_generation(&self, fork: TimelineId) -> Result<ForkGenerationV1, StoreError> {
        self.lock().current_fork_generation(fork)
    }

    fn current_counterfactual_basis(
        &self,
        fork: TimelineId,
    ) -> Result<CounterfactualBasisV1, StoreError> {
        self.lock().current_counterfactual_basis(fork)
    }

    fn committed_generation_receipt(
        &self,
        at: ForkGenerationV1,
    ) -> Result<Option<CounterfactualGenerationReceiptV1>, StoreError> {
        self.lock().committed_generation_receipt(at)
    }

    fn last_committed_tick(&self, at: ForkGenerationV1) -> Result<Option<u64>, StoreError> {
        self.lock().last_committed_tick(at)
    }

    fn read_generation_artifact(
        &self,
        at: ForkGenerationV1,
        artifact_digest: Hash,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        self.lock().read_generation_artifact(at, artifact_digest)
    }
}

impl<B: CounterfactualDependencyRecordingPortV1> CounterfactualDependencyRecordingPortV1
    for Shared<B>
{
    fn commit_counterfactual_invalidation_with_dependencies(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualInvalidationOutcomeV1, StoreError> {
        self.lock()
            .commit_counterfactual_invalidation_with_dependencies(command, record)
    }

    fn append_counterfactual_tick_with_dependencies(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualTickOutcomeV1, StoreError> {
        self.lock()
            .append_counterfactual_tick_with_dependencies(fork, expected, drafts, record)
    }
}

impl<B: ClassifiedCounterfactualStorePortV1> ClassifiedCounterfactualStorePortV1 for Shared<B> {
    fn commit_classified_counterfactual_invalidation(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
        authority: &ClassifiedTickAuthorityV1<'_>,
        base: Hash,
    ) -> Result<CounterfactualInvalidationOutcomeV1, ClassifiedCounterfactualErrorV1> {
        self.lock()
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
    ) -> Result<CounterfactualTickOutcomeV1, ClassifiedCounterfactualErrorV1> {
        self.lock()
            .append_classified_counterfactual_tick(fork, expected, drafts, record, authority, base)
    }
}

impl<B: CounterfactualDependencyReadPortV1> CounterfactualDependencyReadPortV1 for Shared<B> {
    fn read_sealed_prefix(
        &self,
        timeline: pos_core::TimelineId,
        through_tick: u64,
        digests: &[pos_core::Hash],
    ) -> Result<Option<pos_core::SealedPrefixV1>, StoreError> {
        self.lock()
            .read_sealed_prefix(timeline, through_tick, digests)
    }

    fn read_dependency_nodes(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, StoreError> {
        self.lock().read_dependency_nodes(request)
    }

    fn read_dependency_edges(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, StoreError> {
        self.lock().read_dependency_edges(request)
    }

    fn count_dependency_edges(&self, scope: DependencyReadScopeV1) -> Result<u64, StoreError> {
        self.lock().count_dependency_edges(scope)
    }
}

impl<B: FactualPrefixReadPortV1> FactualPrefixReadPortV1 for Shared<B> {
    fn last_committed_factual_tick(
        &self,
        timeline: TimelineId,
    ) -> Result<FactualHeadV1, CoreError> {
        self.lock().last_committed_factual_tick(timeline)
    }

    fn cut_tick_at(&self, timeline: TimelineId, seq: Seq) -> Result<FactualCutV1, CoreError> {
        self.lock().cut_tick_at(timeline, seq)
    }

    fn nodes_for_committed_events(
        &self,
        timeline: TimelineId,
        seqs: &[Seq],
    ) -> Result<Vec<Option<DependencyNodeRecordV1>>, CoreError> {
        self.lock().nodes_for_committed_events(timeline, seqs)
    }

    fn nodes_by_digest(
        &self,
        timeline: TimelineId,
        digests: &[Hash],
    ) -> Result<Vec<Option<BoundFactualNodeV1>>, CoreError> {
        self.lock().nodes_by_digest(timeline, digests)
    }

    fn last_step_node(
        &self,
        timeline: TimelineId,
        owner: &FactualOwnerIdV1,
    ) -> Result<Option<DependencyNodeRecordV1>, CoreError> {
        self.lock().last_step_node(timeline, owner)
    }

    fn next_factual_segment(
        &self,
        timeline: TimelineId,
    ) -> Result<FactualNextSegmentV1, CoreError> {
        self.lock().next_factual_segment(timeline)
    }

    fn fold_cursor(
        &self,
        timeline: TimelineId,
    ) -> Result<Option<pos_core::FactualFoldCursorV1>, CoreError> {
        self.lock().fold_cursor(timeline)
    }

    fn fold_window(
        &self,
        timeline: TimelineId,
        after: Seq,
        through: Seq,
    ) -> Result<pos_core::FactualFoldWindowV1, CoreError> {
        self.lock().fold_window(timeline, after, through)
    }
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

    fn seed_prefix(&mut self, timeline: TimelineId, ticks: &[SeededFactualTickV1]) -> TestResult;
}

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

struct AllPresent;

impl CounterfactualFrozenArtifactsV1 for AllPresent {
    fn availability(&self, _: &FrozenArtifactDescriptorV1) -> FrozenArtifactAvailabilityV1 {
        FrozenArtifactAvailabilityV1::Present
    }
}

struct Authority;

impl CounterfactualInterventionAuthorityV1 for Authority {
    fn decide(&self, _intervention: &InterventionV1) -> InterventionDecisionV1 {
        InterventionDecisionV1::Authorized
    }
}

fn sort_declaration(declaration: &mut Declaration) {
    declaration.0.sort_by(|left, right| {
        left.coordinate()
            .position_key()
            .cmp(&right.coordinate().position_key())
    });
    declaration.1.sort_by(DependencyEdgeRecordV1::order_cmp);
}

fn declarations(graph: &Graph, first: u64) -> TestResult<BTreeMap<u64, Declaration>> {
    let mut by_tick: BTreeMap<u64, Declaration> = BTreeMap::new();
    let mut record_ticks: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    for node in &graph.nodes {
        let tick = if recorded_class(node.class).is_root() {
            node.node.tick.max(first)
        } else {
            node.node.tick
        };
        assert!(node.origin == Origin::Provisional && tick >= first);
        by_tick.entry(tick).or_default().0.push(node_record(node)?);
        record_ticks.insert(node.node.artifact_digest, tick);
    }
    for edge in &graph.edges {
        let tick = record_ticks
            .get(&edge.consumer.artifact_digest)
            .ok_or("edge consumer is not a node")?;
        by_tick.entry(*tick).or_default().1.push(edge_record(edge)?);
    }
    for declaration in by_tick.values_mut() {
        sort_declaration(declaration);
    }
    Ok(by_tick)
}

struct DeclaringStager {
    declarations: BTreeMap<u64, Declaration>,
}

impl DeclaringStager {
    fn new(graph: &Graph) -> TestResult<Self> {
        Ok(Self {
            declarations: declarations(graph, FRONTIER_TICK)?,
        })
    }
}

impl CounterfactualDeclaringTickStagerV1 for DeclaringStager {
    fn stage_tick_with_dependencies(
        &mut self,
        inputs: &CounterfactualTickInputsV1<'_>,
    ) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1> {
        let tick = inputs.tick();
        let (nodes, edges) = self.declarations.get(&tick).cloned().unwrap_or_default();
        Ok(CounterfactualStagedTickV1 {
            drafts: tick_drafts(tick),
            nodes,
            edges,
            steps: Vec::new(),
        })
    }

    fn declared_observation(&self) -> DeclaredObservationV1 {
        DeclaredObservationV1 {
            intervention_targets: Vec::new(),
            driver_observations: Vec::new(),
        }
    }
}

struct Seeded {
    host: Host,
    graph: Graph,
    fork: Graph,
    facts: CounterfactualFactsV1,
}

fn seed<B: Backend>(store: &mut Shared<B>) -> TestResult<Seeded> {
    store.create_timeline_with_meta(TimelineMeta {
        id: root_id(),
        ..TimelineMeta::root("factual")
    })?;
    let raw: Vec<EventDraft> = (1..=CUT_SEQ)
        .map(|number| event_draft("factual.tick", number.to_be_bytes().to_vec()))
        .collect();
    store.append(root_id(), &raw)?;
    let host = host(|_| {})?;
    let graph = recordable_graph(&host.plan)?;
    store
        .lock()
        .seed_prefix(root_id(), &prefix_ticks(&graph)?)?;
    store.create_timeline_with_meta(TimelineMeta {
        id: fork_id(),
        ..TimelineMeta::forked_from(root_id(), Seq::from_u64(CUT_SEQ), "counterfactual")
    })?;
    let fork = fork_part(&graph);
    let facts = CounterfactualFactsV1 {
        plan_digest: Hash::from_bytes(host.plan.plan_digest),
        dependency_graph_digest: Hash::from_bytes(graph.graph_digest(&host.plan)?),
        trust_epoch: host.snapshot.epoch,
        revocation_epoch: REVOCATION_EPOCH,
        erasure_epoch: ERASURE_EPOCH,
    };
    store.publish_counterfactual_facts(fork_id(), facts)?;
    Ok(Seeded {
        host,
        graph,
        fork,
        facts,
    })
}

fn admission_request(host: &Host) -> CounterfactualAdmissionRequestV1<'_> {
    CounterfactualAdmissionRequestV1 {
        plan: &host.plan,
        fork: fork_id(),
        fork_append_authority: CounterfactualForkAppendAuthorityV1::Generic,
        execution_profile: &host.profile,
        trust_policy: &host.snapshot,
        preflight: CounterfactualHostPreflightV1 {
            room_id: ROOM_ID,
            room_digest: ROOM_DIGEST,
            plugin_composition_digest: COMPOSITION_DIGEST,
            frozen_artifacts: &AllPresent,
            replay_claim: &host.claim,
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

const fn suffix_request(
    plan: &CounterfactualPlanV1,
    receipt: CounterfactualGenerationReceiptV1,
) -> CounterfactualSuffixRequestV1<'_> {
    CounterfactualSuffixRequestV1 {
        plan,
        receipt,
        fork_append_authority: CounterfactualForkAppendAuthorityV1::Generic,
        result_id: RESULT_ID,
        evaluator_identity_digest: EVALUATOR,
    }
}

fn recorded<B: Backend>(store: &Shared<B>) -> TestResult<RecordedFrontierSourceV1<Shared<B>>> {
    let at = store.current_fork_generation(fork_id())?;
    Ok(RecordedFrontierSourceV1::new(store.clone(), at, BOUNDS))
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

fn admits_the_next_generation_from_the_recorded_graph<B: Backend>() -> TestResult {
    let mut store = Shared::new(B::open()?);
    let Seeded {
        host,
        mut graph,
        fork,
        facts,
    } = seed(&mut store)?;
    let plan = &host.plan;
    let expected = derivation!(&mut graph, plan)?;
    let mut lent = store.clone();
    let mut coordinator = CounterfactualCoordinatorV1::new(&mut lent);
    let request = admission_request(&host);
    let mut stager = DeclaringStager::new(&fork)?;
    let first = coordinator.admit(
        &request,
        &Authority,
        &mut graph,
        &mut stager,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    )?;
    assert_eq!(first.generation(), generation(1));
    let mut early = recorded(&store)?;
    assert_eq!(
        derivation!(&mut early, plan),
        Err(AdmissionError::DependencyGraphInvalid)
    );
    let run = coordinator.recompute_suffix(
        &suffix_request(plan, first),
        &mut stager,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    )?;
    assert_eq!(run.failure, None);
    let mut complete = recorded(&store)?;
    assert_eq!(complete.generation(), generation(1));
    assert_eq!(
        complete.recorded_graph_digest(plan)?,
        *facts.dependency_graph_digest.as_bytes()
    );
    assert_eq!(derivation!(&mut complete, plan)?, expected);
    let mut again = DeclaringStager::new(&fork)?;
    let second = coordinator.admit(
        &request,
        &Authority,
        &mut complete,
        &mut again,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    )?;
    assert_eq!(second.generation(), generation(2));
    assert_eq!(second.frontier_digest(), first.frontier_digest());
    let run = coordinator.recompute_suffix(
        &suffix_request(plan, second),
        &mut again,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    )?;
    assert_eq!(run.failure, None);
    let mut third = recorded(&store)?;
    assert_eq!(third.generation(), generation(2));
    assert_eq!(
        third.recorded_graph_digest(plan)?,
        expected.frontier.dependency_graph_digest
    );
    assert_eq!(derivation!(&mut third, plan)?, expected);
    assert_eq!(
        derivation!(&mut complete, plan),
        Err(AdmissionError::Store(StoreError::MixedForkGeneration))
    );
    let unknown = ForkGenerationV1 {
        fork: other_fork_id(),
        generation: 0,
    };
    let mut source = RecordedFrontierSourceV1::new(store.clone(), unknown, BOUNDS);
    assert_eq!(
        derivation!(&mut source, plan),
        Err(AdmissionError::Store(StoreError::ForkNotFound))
    );
    Ok(())
}
both_backends!(admits_the_next_generation_from_the_recorded_graph);

const UNBOUND_ROOT_DIGEST: [u8; 32] = [0x51; 32];
const UNBOUND_ROOT_TICK: u64 = 6;
const UNBOUND_ROOT_POSITION: u32 = 0;
const UNBOUND_ROOT_INDEX: usize = 1;

fn unbound_root_graph(plan: &CounterfactualPlanV1) -> TestResult<Graph> {
    let mut nodes = base_nodes(plan)?;
    nodes.insert(
        UNBOUND_ROOT_INDEX,
        node(
            UNBOUND_ROOT_TICK,
            UNBOUND_ROOT_POSITION,
            "env",
            UNBOUND_ROOT_DIGEST,
            DependencyClassV1::ExogenousFrozen,
        ),
    );
    let shift = |position: usize| position + usize::from(position >= UNBOUND_ROOT_INDEX);
    let mut specs: Vec<(usize, usize)> = EDGE_SPECS
        .iter()
        .map(|&(consumer, source)| (shift(consumer), shift(source)))
        .collect();
    specs.push((shift(PARENT), UNBOUND_ROOT_INDEX));
    Ok(connect(nodes, &specs, &[]))
}

fn prefix_ticks(graph: &Graph) -> TestResult<Vec<SeededFactualTickV1>> {
    let mut by_tick: BTreeMap<u64, Declaration> = BTreeMap::new();
    for node in graph
        .nodes
        .iter()
        .filter(|node| node.origin == Origin::Committed)
    {
        by_tick
            .entry(node.node.tick)
            .or_default()
            .0
            .push(node_record(node)?);
    }
    for edge in graph.edges.iter().filter(|edge| in_prefix(edge)) {
        by_tick
            .entry(edge.consumer.tick)
            .or_default()
            .1
            .push(edge_record(edge)?);
    }
    if by_tick.keys().next_back() != Some(&PARENT_CUT_TICK) {
        return Err("the committed prefix does not end at the cut Tick".into());
    }
    let mut ticks = Vec::new();
    for (tick, mut declaration) in by_tick {
        sort_declaration(&mut declaration);
        let (nodes, edges) = declaration;
        let seq = Seq::from_u64(tick);
        ticks.push(SeededFactualTickV1 {
            record: TickDependencyRecordV1::try_new(
                tick,
                RecordedNodeOriginV1::Committed,
                nodes,
                edges,
            )?,
            first_seq: seq,
            last_seq: seq,
            event_nodes: Vec::new(),
        });
    }
    Ok(ticks)
}

struct PrefixOverStore<B> {
    store: B,
    fork: FakePort,
}

impl<B: CounterfactualDependencyReadPortV1> CounterfactualDependencyReadPortV1
    for PrefixOverStore<B>
{
    fn read_sealed_prefix(
        &self,
        timeline: pos_core::TimelineId,
        through_tick: u64,
        digests: &[pos_core::Hash],
    ) -> Result<Option<pos_core::SealedPrefixV1>, StoreError> {
        self.store
            .read_sealed_prefix(timeline, through_tick, digests)
    }

    fn read_dependency_nodes(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, StoreError> {
        match request.scope() {
            DependencyReadScopeV1::ParentPrefix { .. } => self.store.read_dependency_nodes(request),
            DependencyReadScopeV1::ForkGeneration(_) => self.fork.read_dependency_nodes(request),
        }
    }

    fn read_dependency_edges(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, StoreError> {
        match request.scope() {
            DependencyReadScopeV1::ParentPrefix { .. } => self.store.read_dependency_edges(request),
            DependencyReadScopeV1::ForkGeneration(_) => self.fork.read_dependency_edges(request),
        }
    }

    fn count_dependency_edges(&self, scope: DependencyReadScopeV1) -> Result<u64, StoreError> {
        match scope {
            DependencyReadScopeV1::ParentPrefix { .. } => self.store.count_dependency_edges(scope),
            DependencyReadScopeV1::ForkGeneration(_) => self.fork.count_dependency_edges(scope),
        }
    }
}

fn derives_over_a_seeded_prefix_with_an_unbound_committed_root<B: Backend>() -> TestResult {
    let plan = plan(|_| {})?;
    let mut hand_built = unbound_root_graph(&plan)?;
    let expected = derivation!(&mut hand_built, &plan)?;
    let mut store = B::open()?;
    store.create_timeline_with_meta(TimelineMeta {
        id: root_id(),
        ..TimelineMeta::root("factual")
    })?;
    store.seed_prefix(root_id(), &prefix_ticks(&hand_built)?)?;
    let (_, fork) = split_rows(&hand_built)?;
    let port = PrefixOverStore {
        store,
        fork: FakePort::recorded((Vec::new(), Vec::new()), 1, vec![(1, fork)]),
    };
    let mut source = RecordedFrontierSourceV1::new(port, generation(1), BOUNDS);
    assert_eq!(derivation!(&mut source, &plan)?, expected);
    let recorded = source.recorded_graph(&plan)?;
    assert_eq!(recorded, hand_built.graph(&plan)?);
    assert!(
        recorded
            .nodes()
            .iter()
            .any(|node| node.node.artifact_digest == UNBOUND_ROOT_DIGEST),
        "the unbound root must survive the round trip"
    );
    Ok(())
}
both_backends!(derives_over_a_seeded_prefix_with_an_unbound_committed_root);

fn bare_root<B: Backend>() -> TestResult<B> {
    let mut store = B::open()?;
    store.create_timeline_with_meta(TimelineMeta {
        id: root_id(),
        ..TimelineMeta::root("factual")
    })?;
    Ok(store)
}

fn composite_matches_the_hand_built_source_for_every_page_size<B: Backend>() -> TestResult {
    let plan = plan(|_| {})?;
    let mut hand_built = graph_with(&plan, &[])?;
    let expected = derivation!(&mut hand_built, &plan)?;
    let expected_graph = hand_built.graph(&plan)?;
    let mut store = bare_root::<B>()?;
    store.seed_prefix(root_id(), &prefix_ticks(&hand_built)?)?;
    let store = Shared::new(store);
    let fork = fork_part(&hand_built);
    for limit in [1, 2, 3, 7, MAX_DEPENDENCY_PAGE_ROWS_V1] {
        let mut source = PrefixSeededFrontierSourceV1::new(
            store.clone(),
            fork.nodes.clone(),
            fork.edges.clone(),
            BOUNDS,
        )
        .with_page_limit(limit);
        assert_eq!(source.page_limit(), limit);
        assert_eq!(source.bounds(), BOUNDS);
        assert_eq!(derivation!(&mut source, &plan)?, expected);
        assert_eq!(source.recorded_graph(&plan)?, expected_graph);
        assert_eq!(
            source.recorded_graph_digest(&plan)?,
            dependency_graph_digest_v1(&expected_graph)
        );
        assert_eq!(
            source.recorded_graph_digest(&plan)?,
            expected.frontier.dependency_graph_digest
        );
    }
    let clamped = |limit| {
        PrefixSeededFrontierSourceV1::new(FakePort::default(), Vec::new(), Vec::new(), BOUNDS)
            .with_page_limit(limit)
    };
    assert_eq!(clamped(0).page_limit(), 1);
    assert_eq!(
        clamped(usize::MAX).page_limit(),
        MAX_DEPENDENCY_PAGE_ROWS_V1
    );
    assert!(clamped(4).port().requests.borrow().is_empty());
    Ok(())
}
both_backends!(composite_matches_the_hand_built_source_for_every_page_size);

fn composite_over_an_empty_prefix_is_an_invalid_graph<B: Backend>() -> TestResult {
    let plan = plan(|_| {})?;
    let mut source = PrefixSeededFrontierSourceV1::new(
        Shared::new(bare_root::<B>()?),
        Vec::new(),
        Vec::new(),
        BOUNDS,
    );
    assert_eq!(
        derivation!(&mut source, &plan),
        Err(AdmissionError::DependencyGraphInvalid)
    );
    assert_eq!(
        source.recorded_graph(&plan).map_err(|error| *error),
        Err(AdmissionError::DependencyGraphInvalid)
    );
    let mut unknown =
        PrefixSeededFrontierSourceV1::new(Shared::new(B::open()?), Vec::new(), Vec::new(), BOUNDS);
    assert_eq!(
        derivation!(&mut unknown, &plan),
        Err(AdmissionError::Store(StoreError::ForkNotFound))
    );
    Ok(())
}
both_backends!(composite_over_an_empty_prefix_is_an_invalid_graph);

fn admits_the_first_generation_through_the_composite_source<B: Backend>() -> TestResult {
    let mut store = Shared::new(B::open()?);
    let Seeded {
        host,
        mut graph,
        fork,
        facts,
    } = seed(&mut store)?;
    let plan = &host.plan;
    let expected = derivation!(&mut graph, plan)?;
    let mut composite = PrefixSeededFrontierSourceV1::new(
        store.clone(),
        fork.nodes.clone(),
        fork.edges.clone(),
        BOUNDS,
    );
    let digest = composite.recorded_graph_digest(plan)?;
    assert_eq!(digest, *facts.dependency_graph_digest.as_bytes());
    assert_eq!(derivation!(&mut composite, plan)?, expected);
    let mut lent = store.clone();
    let mut coordinator = CounterfactualCoordinatorV1::new(&mut lent);
    let request = admission_request(&host);
    let mut stager = DeclaringStager::new(&fork)?;
    let first = coordinator.admit(
        &request,
        &Authority,
        &mut composite,
        &mut stager,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    )?;
    assert_eq!(first.generation(), generation(1));
    let run = coordinator.recompute_suffix(
        &suffix_request(plan, first),
        &mut stager,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    )?;
    assert_eq!(run.failure, None);
    let mut complete = recorded(&store)?;
    assert_eq!(complete.recorded_graph_digest(plan)?, digest);
    let mut again = DeclaringStager::new(&fork)?;
    let second = coordinator.admit(
        &request,
        &Authority,
        &mut complete,
        &mut again,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    )?;
    assert_eq!(second.generation(), generation(2));
    assert_eq!(second.frontier_digest(), first.frontier_digest());
    Ok(())
}
both_backends!(admits_the_first_generation_through_the_composite_source);

fn declared(graph: &Graph) -> TestResult<CounterfactualDeclaredGenerationV1> {
    let (nodes, edges) = split_rows(graph)?.1;
    Ok(CounterfactualDeclaredGenerationV1 { nodes, edges })
}

fn declared_source_matches_the_provisional_graph_source<B: Backend>() -> TestResult {
    let plan = plan(|_| {})?;
    let mut hand_built = recordable_graph(&plan)?;
    let expected = derivation!(&mut hand_built, &plan)?;
    let mut store = bare_root::<B>()?;
    store.seed_prefix(root_id(), &prefix_ticks(&hand_built)?)?;
    let store = Shared::new(store);
    let fork = fork_part(&hand_built);
    let generation = declared(&hand_built)?;
    let mut source =
        PrefixSeededFrontierSourceV1::from_declared(store.clone(), &generation, BOUNDS)?;
    let provisional = PrefixSeededFrontierSourceV1::new(store, fork.nodes, fork.edges, BOUNDS);
    assert_eq!(source.bounds(), BOUNDS);
    assert_eq!(derivation!(&mut source, &plan)?, expected);
    assert_eq!(
        source.recorded_graph_digest(&plan)?,
        provisional.recorded_graph_digest(&plan)?
    );
    assert_eq!(
        source.recorded_graph_digest(&plan)?,
        expected.frontier.dependency_graph_digest
    );
    Ok(())
}
both_backends!(declared_source_matches_the_provisional_graph_source);

#[test]
fn declared_source_refuses_a_corrupt_declared_edge() -> TestResult {
    let plan = plan(|_| {})?;
    let hand_built = recordable_graph(&plan)?;
    let fork = fork_part(&hand_built);
    let mut generation = declared(&hand_built)?;
    generation.edges[0] = corrupted_edge_record(&fork.edges[0])?;
    let refused =
        PrefixSeededFrontierSourceV1::from_declared(FakePort::default(), &generation, BOUNDS);
    assert_eq!(
        refused.map(|_| ()).map_err(|error| *error),
        Err(AdmissionError::Store(StoreError::CorruptState))
    );
    Ok(())
}

fn declares_then_derives_the_digest_the_recorded_source_reads<B: Backend>() -> TestResult {
    let mut store = Shared::new(B::open()?);
    let Seeded {
        host, graph, fork, ..
    } = seed(&mut store)?;
    let plan = &host.plan;
    let mut stager = DeclaringStager::new(&fork)?;
    let dry_run = declare_generation(
        &mut stager,
        &NoInterventionValuesV1,
        &store,
        plan,
        generation(1),
        (FRONTIER_TICK, CUT_SEQ),
    )?;
    assert_eq!(dry_run.nodes.len(), fork.nodes.len());
    assert_eq!(dry_run.edges.len(), fork.edges.len());
    assert!(dry_run
        .nodes
        .iter()
        .all(|record| record.origin() == RecordedNodeOriginV1::Provisional));
    let mut source = PrefixSeededFrontierSourceV1::from_declared(store.clone(), &dry_run, BOUNDS)?;
    let mut hand_built = graph;
    let expected = derivation!(&mut hand_built, plan)?;
    assert_eq!(derivation!(&mut source, plan)?, expected);
    let digest = source.recorded_graph_digest(plan)?;
    assert_eq!(digest, expected.frontier.dependency_graph_digest);
    let mut lent = store.clone();
    let mut coordinator = CounterfactualCoordinatorV1::new(&mut lent);
    let first = coordinator.admit(
        &admission_request(&host),
        &Authority,
        &mut source,
        &mut stager,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    )?;
    assert_eq!(first.generation(), generation(1));
    let run = coordinator.recompute_suffix(
        &suffix_request(plan, first),
        &mut stager,
        &NoInterventionValuesV1,
        &mut GenericForksOnlyV1,
    )?;
    assert_eq!(run.failure, None);
    assert_eq!(recorded(&store)?.recorded_graph_digest(plan)?, digest);
    Ok(())
}
both_backends!(declares_then_derives_the_digest_the_recorded_source_reads);

/// `port` with its parent prefix sealed: the prefix is served only by the
/// sealed read, so a row or count read of it fails.
struct SealedPort {
    port: FakePort,
    /// The nodes proven by their input edges rather than by a chain row.
    legacy: Vec<Hash>,
    /// The nodes whose chain row is missing.
    missing: Vec<Hash>,
    /// A node that a second stitched segment recorded.
    later: Option<Hash>,
    failing: Cell<bool>,
}

impl SealedPort {
    const fn generation_only(scope: DependencyReadScopeV1) -> Result<(), StoreError> {
        match scope {
            DependencyReadScopeV1::ParentPrefix { .. } => Err(StoreError::CorruptState),
            DependencyReadScopeV1::ForkGeneration(_) => Ok(()),
        }
    }

    fn available(&self) -> Result<(), StoreError> {
        (!self.failing.get())
            .then_some(())
            .ok_or(StoreError::StorageFailure)
    }

    fn recorder(&self, node: &DependencyNodeRecordV1) -> TimelineId {
        if self.later == Some(node.coordinate().artifact_digest()) {
            later_segment_id()
        } else {
            root_id()
        }
    }

    /// The root's entry, then that of the second segment if the port has one.
    fn stitched(&self) -> Vec<PrefixCommitmentEntryV1> {
        let mut entries = commitment();
        if self.later.is_some() {
            entries.extend(
                commitment()
                    .into_iter()
                    .map(|entry| PrefixCommitmentEntryV1 {
                        timeline_id: later_segment_id(),
                        ..entry
                    }),
            );
        }
        entries
    }

    fn proof(&self, node: &DependencyNodeRecordV1) -> ReferencedRootProofV1 {
        let digest = node.coordinate().artifact_digest();
        let edges = || -> Vec<DependencyEdgeRecordV1> {
            let prefix = &self.port.prefixes[&root_id()].1;
            let own = prefix
                .iter()
                .filter(|edge| edge.consumer() == node.coordinate());
            own.cloned().collect()
        };
        if self.missing.contains(&digest) {
            ReferencedRootProofV1::Missing
        } else if self.legacy.contains(&digest) {
            ReferencedRootProofV1::Legacy(edges())
        } else {
            ReferencedRootProofV1::CommitChain
        }
    }
}

fn commitment() -> Vec<PrefixCommitmentEntryV1> {
    vec![PrefixCommitmentEntryV1 {
        timeline_id: root_id(),
        cut_tick: PARENT_CUT_TICK,
        seal_digest: Hash::from_bytes([1; 32]),
        chain_digest: Hash::from_bytes([2; 32]),
    }]
}

impl CounterfactualDependencyReadPortV1 for SealedPort {
    fn read_sealed_prefix(
        &self,
        timeline: TimelineId,
        through_tick: u64,
        digests: &[Hash],
    ) -> Result<Option<SealedPrefixV1>, StoreError> {
        self.available()?;
        assert_eq!((timeline, through_tick), (root_id(), PARENT_CUT_TICK));
        let prefix = &self.port.prefixes[&root_id()].0;
        let roots = digests
            .iter()
            .filter_map(|digest| {
                prefix
                    .iter()
                    .find(|node| node.coordinate().artifact_digest() == *digest)
            })
            .map(|node| ReferencedRootV1 {
                timeline_id: self.recorder(node),
                node: node.clone(),
                proof: self.proof(node),
            })
            .collect();
        Ok(Some(SealedPrefixV1 {
            commitment: self.stitched(),
            roots,
        }))
    }

    fn read_dependency_nodes(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, StoreError> {
        Self::generation_only(request.scope())?;
        self.available()?;
        self.port.read_dependency_nodes(request)
    }

    fn read_dependency_edges(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, StoreError> {
        Self::generation_only(request.scope())?;
        self.available()?;
        self.port.read_dependency_edges(request)
    }

    fn count_dependency_edges(&self, scope: DependencyReadScopeV1) -> Result<u64, StoreError> {
        Self::generation_only(scope)?;
        self.available()?;
        self.port.count_dependency_edges(scope)
    }
}

fn sealed_port(graph: &Graph, legacy: &[usize], missing: &[usize]) -> TestResult<SealedPort> {
    let (prefix, fork) = split_rows(graph)?;
    let digests = |positions: &[usize]| -> Vec<Hash> {
        positions
            .iter()
            .map(|&at| Hash::from_bytes(graph.nodes[at].node.artifact_digest))
            .collect()
    };
    Ok(SealedPort {
        port: FakePort::recorded(prefix, 1, vec![(1, fork)]),
        legacy: digests(legacy),
        missing: digests(missing),
        later: None,
        failing: Cell::new(false),
    })
}

fn sealed_source(port: SealedPort, limit: usize) -> RecordedFrontierSourceV1<SealedPort> {
    RecordedFrontierSourceV1::new(port, generation(1), BOUNDS).with_page_limit(limit)
}

/// The prefix sources of the generation's edges, in coordinate order.
fn prefix_sources(graph: &Graph) -> Vec<DependencyNodeV1> {
    let mut sources: Vec<DependencyNodeV1> = fork_part(graph)
        .edges
        .into_iter()
        .map(|edge| edge.source)
        .filter(|source| source.tick <= PARENT_CUT_TICK)
        .collect();
    sources.sort();
    sources.dedup();
    sources
}

/// The closure digest of `graph` over the root alone, built from the core
/// digests: its referenced roots are the prefix sources of the generation's
/// edges.
fn closure_digest(graph: &Graph) -> [u8; 32] {
    let roots: Vec<(TimelineId, Hash)> = prefix_sources(graph)
        .iter()
        .map(|node| (root_id(), Hash::from_bytes(node.artifact_digest)))
        .collect();
    closure_digest_over(graph, &commitment(), &roots)
}

fn closure_digest_over(
    graph: &Graph,
    commitment: &[PrefixCommitmentEntryV1],
    roots: &[(TimelineId, Hash)],
) -> [u8; 32] {
    let fork = fork_part(graph);
    let hash = |node: &DependencyNodeV1| Hash::from_bytes(node.artifact_digest);
    let nodes: Vec<Hash> = fork.nodes.iter().map(|node| hash(&node.node)).collect();
    let edges: Vec<(Hash, Hash)> = fork
        .edges
        .iter()
        .map(|edge| (hash(&edge.consumer), hash(&edge.source)))
        .collect();
    *referenced_root_closure_digest_v1(
        prefix_commitment_digest_v1(commitment),
        referenced_roots_digest_v1(roots),
        generation_graph_digest_v1(&nodes, &edges),
    )
    .as_bytes()
}

/// `whole` as derived over the sealed prefix: only the graph digest, the
/// version and so the frontier digest differ.
fn closed_over(
    whole: &CounterfactualFrontierDerivationV1,
    sealed: &CounterfactualFrontierDerivationV1,
) -> CounterfactualFrontierDerivationV1 {
    let mut expected = whole.clone();
    expected.frontier.dependency_graph_digest = sealed.frontier.dependency_graph_digest;
    expected.frontier.frontier_digest = sealed.frontier.frontier_digest;
    expected.frontier.sealed_prefix = true;
    expected
}

/// The graph with a root that only a legacy input names: no generation edge
/// takes the exogenous node.
fn input_only_graph(plan: &CounterfactualPlanV1) -> TestResult<Graph> {
    let elsewhere = |spec: (usize, usize)| {
        if spec == (WEATHER, EXOGENOUS) {
            (WEATHER, FIXED)
        } else {
            spec
        }
    };
    let specs = EDGE_SPECS.map(elsewhere);
    Ok(connect(base_nodes(plan)?, &specs, &[]))
}

#[test]
fn a_frontier_over_a_sealed_prefix_is_the_whole_prefix_frontier_closed_over_its_roots() -> TestResult
{
    let plan = plan(|_| {})?;
    for graph in [graph_with(&plan, &[])?, input_only_graph(&plan)?] {
        let whole = derivation!(&mut recorded_source(&graph, 4)?, &plan)?;
        let expected = closure_digest(&graph);
        assert_ne!(expected, whole.frontier.dependency_graph_digest);
        // A chained root and a legacy one give the same frontier.
        for legacy in [&[PARENT][..], &[]] {
            for limit in [1, 3, MAX_DEPENDENCY_PAGE_ROWS_V1] {
                let port = sealed_port(&graph, legacy, &[])?;
                let mut source = sealed_source(port, limit);
                let sealed = derivation!(&mut source, &plan)?;
                assert_eq!(sealed, closed_over(&whole, &sealed));
                assert_eq!(sealed.frontier.dependency_graph_digest, expected);
                assert_eq!(source.recorded_graph_digest(&plan)?, expected);
            }
        }
    }
    Ok(())
}

/// Roots are digested in the stitching order of the segments that recorded
/// them, and only then in coordinate order.
#[test]
fn a_root_of_a_later_segment_is_digested_after_the_earlier_segment_s() -> TestResult {
    let plan = plan(|_| {})?;
    let graph = graph_with(&plan, &[])?;
    let sources = prefix_sources(&graph);
    let [first, second] = &sources[..] else {
        return Err("the generation names two prefix sources".into());
    };
    let [first, second] = [first, second].map(|node| Hash::from_bytes(node.artifact_digest));
    let mut port = sealed_port(&graph, &[], &[])?;
    port.later = Some(first);
    let entries = port.stitched();
    let roots = [(root_id(), second), (later_segment_id(), first)];

    let source = sealed_source(port, MAX_DEPENDENCY_PAGE_ROWS_V1);

    assert_eq!(
        source.recorded_graph_digest(&plan)?,
        closure_digest_over(&graph, &entries, &roots)
    );
    Ok(())
}

#[test]
fn a_declared_generation_over_a_sealed_prefix_has_the_recorded_digest() -> TestResult {
    let plan = plan(|_| {})?;
    let graph = graph_with(&plan, &[])?;
    let fork = fork_part(&graph);
    for limit in [1, MAX_DEPENDENCY_PAGE_ROWS_V1] {
        let port = sealed_port(&graph, &[PARENT], &[])?;
        let source =
            PrefixSeededFrontierSourceV1::new(port, fork.nodes.clone(), fork.edges.clone(), BOUNDS)
                .with_page_limit(limit);
        assert_eq!(source.recorded_graph_digest(&plan)?, closure_digest(&graph));
    }
    Ok(())
}

#[test]
fn a_legacy_root_is_checked_by_its_own_edges_and_a_chained_one_by_its_row() -> TestResult {
    let omitted = (PARENT, EXOGENOUS);
    let reject = plan(|_| {})?;
    let graph = graph_with(&reject, &[omitted])?;
    let incomplete = |missing_source_digest| {
        AdmissionError::DependencyGraphIncomplete(UnknownEdgeCoordinateV1 {
            consumer: graph.nodes[PARENT].node.clone(),
            missing_source_digest,
        })
    };
    let mut legacy = sealed_source(sealed_port(&graph, &[PARENT], &[])?, 4);
    let source = graph.nodes[EXOGENOUS].node.artifact_digest;
    assert_eq!(
        derivation!(&mut legacy, &reject),
        Err(incomplete(Some(source)))
    );
    let mut unproven = sealed_source(sealed_port(&graph, &[], &[PARENT])?, 4);
    assert_eq!(derivation!(&mut unproven, &reject), Err(incomplete(None)));
    // A chain row proves the root, whose own edges are then not loaded.
    let mut chained = sealed_source(sealed_port(&graph, &[], &[])?, 4);
    let proven = derivation!(&mut chained, &reject)?;
    assert_eq!(
        proven.frontier.dependency_graph_digest,
        closure_digest(&graph)
    );

    let fallback = plan(|plan| plan.unknown_edge_policy = UnknownEdgePolicyV1::FullSuffixFromCut)?;
    let graph = graph_with(&fallback, &[omitted])?;
    let whole = derivation!(&mut recorded_source(&graph, 4)?, &fallback)?;
    let mut legacy = sealed_source(sealed_port(&graph, &[PARENT], &[])?, 4);
    let sealed = derivation!(&mut legacy, &fallback)?;
    assert_eq!(sealed, closed_over(&whole, &sealed));
    assert!(!sealed.frontier.unknown_edge_coordinates.is_empty());
    Ok(())
}

#[test]
fn a_scan_over_a_sealed_prefix_finishes_in_steps_with_the_closure_digest() -> TestResult {
    let plan = plan(|_| {})?;
    for graph in [graph_with(&plan, &[])?, input_only_graph(&plan)?] {
        let expected = closure_digest(&graph);
        for rows in [1, 2, 5, MAX_GRAPH_SCAN_ROWS_V1] {
            for limit in [1, 3, MAX_DEPENDENCY_PAGE_ROWS_V1] {
                let source = sealed_source(sealed_port(&graph, &[PARENT], &[])?, limit);
                let mut scan = RecordedGraphScanV1::new(rows);
                let mut steps = 1;
                // Every other step fails at its first read and is taken again.
                let digest = loop {
                    source.port().failing.set(steps % 2 == 0);
                    match source.scan_recorded_graph(&plan, &mut scan) {
                        Ok(Some(digest)) => break digest,
                        Ok(None) => {}
                        Err(error) => {
                            assert_eq!(*error, AdmissionError::Store(StoreError::StorageFailure));
                        }
                    }
                    steps += 1;
                    assert!(steps < 1_000);
                };
                assert_eq!(digest, expected);
                assert_eq!(steps > 1, rows < MAX_GRAPH_SCAN_ROWS_V1);
                source.port().failing.set(true);
                assert_eq!(source.scan_recorded_graph(&plan, &mut scan)?, Some(digest));
            }
        }
    }
    Ok(())
}

#[test]
fn a_scan_over_a_sealed_prefix_refuses_what_one_read_refuses() -> TestResult {
    let plan = plan(|_| {})?;
    let graph = graph_with(&plan, &[(PARENT, EXOGENOUS)])?;
    let source = sealed_source(sealed_port(&graph, &[PARENT], &[])?, 4);
    let mut scan = RecordedGraphScanV1::new(MAX_GRAPH_SCAN_ROWS_V1);
    let refused = source.scan_recorded_graph(&plan, &mut scan);
    assert!(matches!(
        refused.map_err(|error| *error),
        Err(AdmissionError::DependencyGraphIncomplete(_))
    ));

    // The generation alone has more edges than the bound.
    let graph = graph_with(&plan, &[])?;
    let bounds = Bounds {
        max_edges: 3,
        ..BOUNDS
    };
    let port = sealed_port(&graph, &[PARENT], &[])?;
    let source = RecordedFrontierSourceV1::new(port, generation(1), bounds).with_page_limit(2);
    let mut scan = RecordedGraphScanV1::new(MAX_GRAPH_SCAN_ROWS_V1);
    assert_eq!(
        source
            .scan_recorded_graph(&plan, &mut scan)
            .map_err(|error| *error),
        Err(AdmissionError::DependencyGraphInvalid)
    );
    Ok(())
}

#[path = "support/sealed_history.rs"]
mod sealed_history;
