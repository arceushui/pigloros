use pos_conformance::counterfactual::dependency::InputDependencyV1;
use pos_conformance::counterfactual::plan::CounterfactualPlanV1;
use pos_conformance::{DependencyClassV1, DependencyNodeV1};
use pos_core::{
    CounterfactualDependencyErrorV1, CounterfactualDependencyReadPortV1,
    CounterfactualStoreErrorV1, DependencyEdgeRecordV1, DependencyNodeRecordV1,
    DependencyPageCursorV1, DependencyPageRequestV1, DependencyPageV1, DependencyPagedRowV1,
    DependencyReadScopeV1, ForkGenerationV1, RecordedDependencyClassV1, RecordedNodeOriginV1,
    TimelineId, MAX_DEPENDENCY_PAGE_ROWS_V1,
};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualAdmissionErrorV1, CounterfactualFrontierDerivationV1,
    CounterfactualFrontierSourceV1, CounterfactualProvisionalOutputV1,
};
use ulid::Ulid;

use super::dependency_graph::{
    validate_dependency_graph_v1, DependencyGraphBoundsV1, DependencyGraphErrorV1,
    DependencyGraphNodeOriginV1, DependencyGraphNodeV1, ValidatedDependencyGraphV1,
    MAX_DEPENDENCY_GRAPH_EDGES_V1, MAX_DEPENDENCY_GRAPH_NODES_V1,
};
use super::frontier::{dependency_graph_digest_v1, derive_recomputation_frontier_v1};

#[derive(Clone, Debug)]
pub struct RecordedFrontierSourceV1<P> {
    port: P,
    generation: ForkGenerationV1,
    bounds: DependencyGraphBoundsV1,
    page_limit: usize,
}

pub(super) enum RecordedGraphFaultV1 {
    Store(CounterfactualStoreErrorV1),
    Graph(DependencyGraphErrorV1),
}

impl From<CounterfactualStoreErrorV1> for RecordedGraphFaultV1 {
    fn from(error: CounterfactualStoreErrorV1) -> Self {
        Self::Store(error)
    }
}

impl From<DependencyGraphErrorV1> for RecordedGraphFaultV1 {
    fn from(error: DependencyGraphErrorV1) -> Self {
        Self::Graph(error)
    }
}

#[derive(Clone, Copy)]
pub(super) struct ScopeReadV1 {
    scope: DependencyReadScopeV1,
    through_tick: u64,
}

pub(super) trait RecordedRowV1: DependencyPagedRowV1 + Sized {
    type Graph;

    fn read<P: CounterfactualDependencyReadPortV1>(
        port: &P,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<Self>, CounterfactualStoreErrorV1>;

    fn tick(&self) -> u64;

    fn convert(&self) -> Result<Self::Graph, CounterfactualStoreErrorV1>;
}

impl RecordedRowV1 for DependencyNodeRecordV1 {
    type Graph = DependencyGraphNodeV1;

    fn read<P: CounterfactualDependencyReadPortV1>(
        port: &P,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<Self>, CounterfactualStoreErrorV1> {
        port.read_dependency_nodes(request)
    }

    fn tick(&self) -> u64 {
        self.coordinate().tick()
    }

    fn convert(&self) -> Result<DependencyGraphNodeV1, CounterfactualStoreErrorV1> {
        Ok(graph_node(self))
    }
}

impl RecordedRowV1 for DependencyEdgeRecordV1 {
    type Graph = InputDependencyV1;

    fn read<P: CounterfactualDependencyReadPortV1>(
        port: &P,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<Self>, CounterfactualStoreErrorV1> {
        port.read_dependency_edges(request)
    }

    fn tick(&self) -> u64 {
        self.consumer().tick()
    }

    fn convert(&self) -> Result<InputDependencyV1, CounterfactualStoreErrorV1> {
        InputDependencyV1::from_canonical_cbor(self.as_bytes())
            .or(Err(CounterfactualDependencyErrorV1::READ_BACK_FAULT))
    }
}

impl<P> RecordedFrontierSourceV1<P> {
    #[must_use]
    pub const fn new(
        port: P,
        generation: ForkGenerationV1,
        bounds: DependencyGraphBoundsV1,
    ) -> Self {
        Self {
            port,
            generation,
            bounds,
            page_limit: MAX_DEPENDENCY_PAGE_ROWS_V1,
        }
    }

    #[must_use]
    pub fn with_page_limit(self, page_limit: usize) -> Self {
        Self {
            page_limit: page_limit.clamp(1, MAX_DEPENDENCY_PAGE_ROWS_V1),
            ..self
        }
    }

    #[must_use]
    pub const fn port(&self) -> &P {
        &self.port
    }

    #[must_use]
    pub const fn generation(&self) -> ForkGenerationV1 {
        self.generation
    }

    #[must_use]
    pub const fn bounds(&self) -> DependencyGraphBoundsV1 {
        self.bounds
    }

    #[must_use]
    pub const fn page_limit(&self) -> usize {
        self.page_limit
    }
}

impl<P: CounterfactualDependencyReadPortV1> RecordedFrontierSourceV1<P> {
    /// # Errors
    /// Returns a boxed error on incomplete or invalid dependency graphs, unknown
    /// edges, store port failures, or corrupt stored rows.
    pub fn recorded_graph(
        &self,
        plan: &CounterfactualPlanV1,
    ) -> Result<ValidatedDependencyGraphV1, Box<CounterfactualAdmissionErrorV1>> {
        self.read_graph(plan)
            .map_err(|fault| Box::new(admission_error(fault)))
    }

    /// # Errors
    /// Fails with the same error conditions as [`Self::recorded_graph`].
    pub fn recorded_graph_digest(
        &self,
        plan: &CounterfactualPlanV1,
    ) -> Result<[u8; 32], Box<CounterfactualAdmissionErrorV1>> {
        self.recorded_graph(plan)
            .map(|graph| dependency_graph_digest_v1(&graph))
    }

    fn read_graph(
        &self,
        plan: &CounterfactualPlanV1,
    ) -> Result<ValidatedDependencyGraphV1, RecordedGraphFaultV1> {
        let caps = row_caps(self.bounds);
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        for read in scope_reads(plan, self.generation) {
            read_scope(
                &self.port,
                self.page_limit,
                read,
                caps,
                &mut nodes,
                &mut edges,
            )?;
        }
        validate_dependency_graph_v1(plan, self.bounds, nodes, edges)
            .map_err(RecordedGraphFaultV1::Graph)
    }
}

pub(super) fn row_caps(bounds: DependencyGraphBoundsV1) -> (usize, usize) {
    (
        bounds.max_nodes.min(MAX_DEPENDENCY_GRAPH_NODES_V1),
        bounds.max_edges.min(MAX_DEPENDENCY_GRAPH_EDGES_V1),
    )
}

pub(super) fn read_scope<P: CounterfactualDependencyReadPortV1>(
    port: &P,
    page_limit: usize,
    read: ScopeReadV1,
    caps: (usize, usize),
    nodes: &mut Vec<DependencyGraphNodeV1>,
    edges: &mut Vec<InputDependencyV1>,
) -> Result<(), RecordedGraphFaultV1> {
    collect_rows::<P, DependencyNodeRecordV1>(port, page_limit, read, caps.0, nodes)?;
    collect_rows::<P, DependencyEdgeRecordV1>(port, page_limit, read, caps.1, edges)
}

fn collect_rows<P: CounterfactualDependencyReadPortV1, R: RecordedRowV1>(
    port: &P,
    page_limit: usize,
    read: ScopeReadV1,
    max_rows: usize,
    out: &mut Vec<R::Graph>,
) -> Result<(), RecordedGraphFaultV1> {
    let mut after: Option<DependencyPageCursorV1> = None;
    loop {
        // The cursor came from the port, so one outside its own scope is
        // corrupt stored state, not a caller fault.
        let request = DependencyPageRequestV1::try_new(read.scope, after.take(), page_limit)
            .or(Err(CounterfactualDependencyErrorV1::READ_BACK_FAULT))?;
        let page = R::read(port, &request)?;
        let rows = page.items();
        // `partition_point` relies on the port contract: nodes are ordered
        // by their own Tick and edges by consumer Tick first, so the rows
        // within the bound form a prefix of the page.
        let within = rows.partition_point(|row| row.tick() <= read.through_tick);
        if out.len() + within > max_rows {
            return Err(DependencyGraphErrorV1::ResourceLimitExceeded.into());
        }
        for row in &rows[..within] {
            out.push(row.convert()?);
        }
        match page.next() {
            Some(cursor) if within == rows.len() => after = Some(cursor.clone()),
            _ => return Ok(()),
        }
    }
}

impl<P: CounterfactualDependencyReadPortV1> CounterfactualFrontierSourceV1
    for RecordedFrontierSourceV1<P>
{
    fn derive_frontier(
        &mut self,
        plan: &CounterfactualPlanV1,
        frontier_id: [u8; 16],
        provenance_digest: [u8; 32],
    ) -> Result<CounterfactualFrontierDerivationV1, CounterfactualAdmissionErrorV1> {
        let graph = self.read_graph(plan).map_err(admission_error)?;
        derive_validated(plan, &graph, frontier_id, provenance_digest)
            .ok_or(CounterfactualAdmissionErrorV1::DependencyGraphInvalid)
    }
}

pub(super) fn derive_validated(
    plan: &CounterfactualPlanV1,
    graph: &ValidatedDependencyGraphV1,
    frontier_id: [u8; 16],
    provenance_digest: [u8; 32],
) -> Option<CounterfactualFrontierDerivationV1> {
    derive_recomputation_frontier_v1(plan, graph, frontier_id, provenance_digest)
        .ok()
        .map(|frontier| CounterfactualFrontierDerivationV1 {
            frontier,
            provisional_outputs: provisional_outputs(graph),
        })
}

pub(super) const fn prefix_read(plan: &CounterfactualPlanV1) -> ScopeReadV1 {
    ScopeReadV1 {
        scope: DependencyReadScopeV1::ParentPrefix {
            timeline: TimelineId::from_ulid(Ulid::from_bytes(plan.parent_timeline_id)),
            through_tick: plan.parent_cut_tick,
        },
        through_tick: u64::MAX,
    }
}

const fn scope_reads(
    plan: &CounterfactualPlanV1,
    generation: ForkGenerationV1,
) -> [ScopeReadV1; 2] {
    [
        prefix_read(plan),
        ScopeReadV1 {
            scope: DependencyReadScopeV1::ForkGeneration(generation),
            through_tick: plan.horizon_tick,
        },
    ]
}

pub(super) fn admission_error(fault: RecordedGraphFaultV1) -> CounterfactualAdmissionErrorV1 {
    match fault {
        RecordedGraphFaultV1::Store(error) => CounterfactualAdmissionErrorV1::Store(error),
        RecordedGraphFaultV1::Graph(DependencyGraphErrorV1::DependencyGraphIncomplete(
            coordinate,
        )) => CounterfactualAdmissionErrorV1::DependencyGraphIncomplete(*coordinate),
        RecordedGraphFaultV1::Graph(DependencyGraphErrorV1::UnknownDependencyEdge(coordinate)) => {
            CounterfactualAdmissionErrorV1::UnknownDependencyEdge(*coordinate)
        }
        RecordedGraphFaultV1::Graph(_) => CounterfactualAdmissionErrorV1::DependencyGraphInvalid,
    }
}

fn graph_node(record: &DependencyNodeRecordV1) -> DependencyGraphNodeV1 {
    let coordinate = record.coordinate();
    DependencyGraphNodeV1 {
        node: DependencyNodeV1 {
            tick: coordinate.tick(),
            scheduler_position: coordinate.scheduler_position(),
            owner_id: coordinate.owner_id().to_owned(),
            output_ordinal: coordinate.output_ordinal(),
            schema_id: coordinate.schema_id(),
            artifact_digest: *coordinate.artifact_digest().as_bytes(),
        },
        class: graph_class(record.class()),
        origin: graph_origin(record.origin()),
        input_digests: record
            .input_digests()
            .iter()
            .map(|digest| *digest.as_bytes())
            .collect(),
        provenance_digest: *record.provenance_digest().as_bytes(),
    }
}

const fn graph_class(class: RecordedDependencyClassV1) -> DependencyClassV1 {
    match class {
        RecordedDependencyClassV1::ExogenousFrozen => DependencyClassV1::ExogenousFrozen,
        RecordedDependencyClassV1::InterventionAssigned => DependencyClassV1::InterventionAssigned,
        RecordedDependencyClassV1::EndogenousRecomputed => DependencyClassV1::EndogenousRecomputed,
        RecordedDependencyClassV1::FixedPolicy => DependencyClassV1::FixedPolicy,
        RecordedDependencyClassV1::PresentationOnly => DependencyClassV1::PresentationOnly,
    }
}

const fn graph_origin(origin: RecordedNodeOriginV1) -> DependencyGraphNodeOriginV1 {
    match origin {
        RecordedNodeOriginV1::Committed => DependencyGraphNodeOriginV1::Committed,
        RecordedNodeOriginV1::Provisional => DependencyGraphNodeOriginV1::Provisional,
    }
}

fn provisional_outputs(
    graph: &ValidatedDependencyGraphV1,
) -> Vec<CounterfactualProvisionalOutputV1> {
    graph
        .nodes()
        .iter()
        .filter(|node| node.origin == DependencyGraphNodeOriginV1::Provisional)
        .map(|node| CounterfactualProvisionalOutputV1 {
            node: node.node.clone(),
            class: node.class,
        })
        .collect()
}
