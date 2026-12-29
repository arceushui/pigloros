use pos_conformance::counterfactual::dependency::InputDependencyV1;
use pos_conformance::counterfactual::plan::CounterfactualPlanV1;
use pos_conformance::{DependencyClassV1, DependencyNodeV1};
use pos_core::{
    CounterfactualDependencyErrorV1, CounterfactualDependencyReadPortV1,
    CounterfactualStoreErrorV1, DependencyEdgeRecordV1, DependencyNodeRecordV1,
    DependencyPageCursorV1, DependencyPageRequestV1, DependencyPageV1, DependencyPagedRowV1,
    DependencyReadScopeV1, ForkGenerationV1, RecordedDependencyClassV1, RecordedNodeOriginV1,
    TimelineId, MAX_DEPENDENCY_EDGE_BYTES_V1, MAX_DEPENDENCY_NODE_INPUTS_V1,
    MAX_DEPENDENCY_OWNER_ID_BYTES_V1, MAX_DEPENDENCY_PAGE_ROWS_V1,
};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualAdmissionErrorV1, CounterfactualFrontierDerivationV1,
    CounterfactualFrontierSourceV1, CounterfactualProvisionalOutputV1,
};
use ulid::Ulid;

use super::dependency_graph::{
    validate_dependency_graph_v1, DependencyEdgeCheckV1, DependencyGraphBoundsV1,
    DependencyGraphErrorV1, DependencyGraphNodeOriginV1, DependencyGraphNodeV1,
    ValidatedDependencyGraphV1, MAX_DEPENDENCY_GRAPH_EDGES_V1, MAX_DEPENDENCY_GRAPH_NODES_V1,
};
use super::frontier::{dependency_graph_digest_v1, derive_recomputation_frontier_v1};

#[derive(Clone, Debug)]
pub struct RecordedFrontierSourceV1<P> {
    port: P,
    generation: ForkGenerationV1,
    bounds: DependencyGraphBoundsV1,
    page_limit: usize,
}

/// The most rows that one step of a [`RecordedGraphScanV1`] reads.
pub const MAX_GRAPH_SCAN_ROWS_V1: usize = 8_192;

/// The most row bytes that one step of a [`RecordedGraphScanV1`] reads.
pub const MAX_GRAPH_SCAN_BYTES_V1: usize = 8 * 1024 * 1024;

/// The most node bytes that one step reads. A node row holds its inputs, and
/// reading [`MAX_GRAPH_SCAN_BYTES_V1`] of them takes longer than a step should.
const NODE_STEP_BYTES: usize = MAX_GRAPH_SCAN_BYTES_V1 / 2;

/// The bytes of a node row besides its owner text and input digests.
const NODE_ROW_BYTES: usize = 128;

const MAX_NODE_ROW_BYTES: usize =
    MAX_DEPENDENCY_OWNER_ID_BYTES_V1 + 32 * MAX_DEPENDENCY_NODE_INPUTS_V1 + NODE_ROW_BYTES;

/// The reads of a scan: the nodes of both scopes, then their edges.
const NODE_READS: usize = 2;
const ALL_READS: usize = 4;

/// How far a recorded graph was read and checked in bounded steps. A step
/// that fails on a store error leaves the scan at the page it asked for.
pub struct RecordedGraphScanV1 {
    step_rows: usize,
    read: usize,
    after: Option<DependencyPageCursorV1>,
    edge_total: Option<usize>,
    nodes: Vec<DependencyGraphNodeV1>,
    /// The node bytes one step checks.
    check_bytes: usize,
    /// Whether the nodes were checked.
    checked: bool,
    edges_seen: usize,
    check: Option<DependencyEdgeCheckV1>,
    digest: Option<[u8; 32]>,
}

/// What a scan does after a page.
enum ScanNextV1 {
    /// Read on in this step.
    Page,
    /// This step has read enough.
    Later,
    /// The whole graph was read and this is its digest.
    Done([u8; 32]),
}

/// The stored bytes of the nodes that one step checks. A step reads more than
/// this, but a byte costs far more to check than to read.
const CHECK_STEP_BYTES: usize = MAX_GRAPH_SCAN_BYTES_V1 / 4;

/// What one step has read and checked.
#[derive(Default)]
struct StepReadV1 {
    rows: usize,
    bytes: usize,
    checked_bytes: usize,
}

impl StepReadV1 {
    /// Count the check of `node` in this step, unless the step has checked
    /// `check_bytes`.
    const fn take(&mut self, node: &DependencyGraphNodeV1, check_bytes: usize) -> bool {
        let fits = self.checked_bytes < check_bytes;
        if fits {
            self.checked_bytes +=
                node.node.owner_id.len() + 32 * node.input_digests.len() + NODE_ROW_BYTES;
        }
        fits
    }
}

impl RecordedGraphScanV1 {
    /// A scan whose steps read at most `step_rows` rows, and at least one.
    #[must_use]
    pub fn new(step_rows: usize) -> Self {
        Self {
            step_rows: step_rows.clamp(1, MAX_GRAPH_SCAN_ROWS_V1),
            read: 0,
            after: None,
            edge_total: None,
            nodes: Vec::new(),
            check_bytes: CHECK_STEP_BYTES,
            checked: false,
            edges_seen: 0,
            check: None,
            digest: None,
        }
    }

    /// Check at most `check_bytes` of nodes in one step, and at least one
    /// node.
    #[must_use]
    pub fn with_check_bytes(mut self, check_bytes: usize) -> Self {
        self.check_bytes = check_bytes.max(1);
        self
    }

    /// The size of the next page, or `None` when this step has read enough: its
    /// rows, or `step_bytes` of them.
    fn page(
        &self,
        step: &StepReadV1,
        page_limit: usize,
        row_bytes: usize,
        step_bytes: usize,
    ) -> Option<usize> {
        let limit = page_limit
            .min(self.step_rows.saturating_sub(step.rows))
            .min(step_bytes.saturating_sub(step.bytes) / row_bytes);
        (limit > 0).then_some(limit)
    }
}

fn node_bytes(node: &DependencyNodeRecordV1) -> usize {
    node.coordinate().owner_id().len() + 32 * node.input_digests().len() + NODE_ROW_BYTES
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

    /// Read and check the next part of the recorded graph, as
    /// [`Self::recorded_graph_digest`] does at once. Returns the digest once
    /// the whole graph was read, and the same one for every later call.
    ///
    /// # Errors
    /// Fails with the same error conditions as [`Self::recorded_graph`], and
    /// when the edges read aren't as many as the generation records.
    pub fn scan_recorded_graph(
        &self,
        plan: &CounterfactualPlanV1,
        scan: &mut RecordedGraphScanV1,
    ) -> Result<Option<[u8; 32]>, Box<CounterfactualAdmissionErrorV1>> {
        self.scan_step(plan, scan)
            .map_err(|fault| Box::new(admission_error(fault)))
    }

    fn scan_step(
        &self,
        plan: &CounterfactualPlanV1,
        scan: &mut RecordedGraphScanV1,
    ) -> Result<Option<[u8; 32]>, RecordedGraphFaultV1> {
        if scan.digest.is_some() {
            return Ok(scan.digest);
        }
        let reads = scope_reads(plan, self.generation);
        if scan.edge_total.is_none() {
            let mut total = 0_u64;
            for read in reads {
                let edges = self.port.count_dependency_edges(read.scope)?;
                total = total.saturating_add(edges);
            }
            scan.edge_total = Some(usize::try_from(total).unwrap_or(usize::MAX));
        }
        let mut step = StepReadV1::default();
        loop {
            let read = reads[scan.read % reads.len()];
            let next = if scan.read < NODE_READS {
                self.scan_nodes(read, scan, &mut step)?
            } else if !scan.checked {
                self.check_nodes(plan, scan, &mut step)?
            } else {
                self.scan_edges(plan, read, scan, &mut step)?
            };
            match next {
                ScanNextV1::Page => {}
                ScanNextV1::Later => return Ok(None),
                ScanNextV1::Done(digest) => {
                    scan.digest = Some(digest);
                    return Ok(scan.digest);
                }
            }
        }
    }

    /// Check the next of the nodes read, as many as this step may still take.
    fn check_nodes(
        &self,
        plan: &CounterfactualPlanV1,
        scan: &mut RecordedGraphScanV1,
        step: &mut StepReadV1,
    ) -> Result<ScanNextV1, RecordedGraphFaultV1> {
        let mut check = self.edge_check(plan, scan)?;
        let check_bytes = scan.check_bytes;
        scan.checked = check.check_nodes(plan, |node| step.take(node, check_bytes))?;
        scan.check = Some(check);
        Ok(if scan.checked {
            ScanNextV1::Page
        } else {
            ScanNextV1::Later
        })
    }

    /// The edge check of the nodes read, built once they are all there.
    fn edge_check(
        &self,
        plan: &CounterfactualPlanV1,
        scan: &mut RecordedGraphScanV1,
    ) -> Result<DependencyEdgeCheckV1, DependencyGraphErrorV1> {
        scan.check.take().map_or_else(
            || {
                let nodes = std::mem::take(&mut scan.nodes);
                let total = scan.edge_total.unwrap_or_default();
                DependencyEdgeCheckV1::start(plan, self.bounds, nodes, total)
            },
            Ok,
        )
    }

    /// Read one page of nodes.
    fn scan_nodes(
        &self,
        read: ScopeReadV1,
        scan: &mut RecordedGraphScanV1,
        step: &mut StepReadV1,
    ) -> Result<ScanNextV1, RecordedGraphFaultV1> {
        let limit = scan.page(step, self.page_limit, MAX_NODE_ROW_BYTES, NODE_STEP_BYTES);
        let Some(limit) = limit else {
            return Ok(ScanNextV1::Later);
        };
        let after = scan.after.clone();
        let page = read_page::<P, DependencyNodeRecordV1>(&self.port, read, after, limit)?;
        let within = page
            .items()
            .partition_point(|row| row.tick() <= read.through_tick);
        if scan.nodes.len() + within > row_caps(self.bounds).0 {
            return Err(DependencyGraphErrorV1::ResourceLimitExceeded.into());
        }
        step.rows += page.items().len();
        step.bytes += page.items().iter().map(node_bytes).sum::<usize>();
        scan.nodes
            .extend(page.items()[..within].iter().map(graph_node));
        advance(scan, &page, within);
        Ok(ScanNextV1::Page)
    }

    /// Read and check one page of edges, and finish after the last one.
    fn scan_edges(
        &self,
        plan: &CounterfactualPlanV1,
        read: ScopeReadV1,
        scan: &mut RecordedGraphScanV1,
        step: &mut StepReadV1,
    ) -> Result<ScanNextV1, RecordedGraphFaultV1> {
        let (row_bytes, step_bytes) = (MAX_DEPENDENCY_EDGE_BYTES_V1, MAX_GRAPH_SCAN_BYTES_V1);
        let Some(limit) = scan.page(step, self.page_limit, row_bytes, step_bytes) else {
            return Ok(ScanNextV1::Later);
        };
        let after = scan.after.clone();
        let page = read_page::<P, DependencyEdgeRecordV1>(&self.port, read, after, limit)?;
        let within = page
            .items()
            .partition_point(|row| row.tick() <= read.through_tick);
        if scan.edges_seen + within > row_caps(self.bounds).1 {
            return Err(DependencyGraphErrorV1::ResourceLimitExceeded.into());
        }
        step.rows += page.items().len();
        let sizes = page.items().iter().map(|row| row.as_bytes().len());
        step.bytes += sizes.sum::<usize>();
        let edges = page.items()[..within]
            .iter()
            .map(RecordedRowV1::convert)
            .collect::<Result<Vec<_>, _>>()?;
        let mut check = self.edge_check(plan, scan)?;
        check.edges(plan, edges)?;
        scan.edges_seen += within;
        advance(scan, &page, within);
        if scan.read == ALL_READS {
            return Ok(ScanNextV1::Done(check.finish(plan, scan.edges_seen)?));
        }
        scan.check = Some(check);
        Ok(ScanNextV1::Page)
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
        let page = read_page::<P, R>(port, read, after.take(), page_limit)?;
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

fn read_page<P: CounterfactualDependencyReadPortV1, R: RecordedRowV1>(
    port: &P,
    read: ScopeReadV1,
    after: Option<DependencyPageCursorV1>,
    limit: usize,
) -> Result<DependencyPageV1<R>, RecordedGraphFaultV1> {
    // The cursor came from the port, so one outside its own scope is corrupt
    // stored state, not a caller fault.
    let request = DependencyPageRequestV1::try_new(read.scope, after, limit)
        .or(Err(CounterfactualDependencyErrorV1::READ_BACK_FAULT))?;
    Ok(R::read(port, &request)?)
}

/// Move the scan past `page`, whose first `within` rows belong to the graph:
/// to its next page, or to the next read when the scope ends here.
fn advance<R: RecordedRowV1>(
    scan: &mut RecordedGraphScanV1,
    page: &DependencyPageV1<R>,
    within: usize,
) {
    scan.after = page
        .next()
        .filter(|_| within == page.items().len())
        .cloned();
    if scan.after.is_none() {
        scan.read += 1;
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
