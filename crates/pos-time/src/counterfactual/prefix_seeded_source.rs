use pos_conformance::counterfactual::dependency::InputDependencyV1;
use pos_conformance::counterfactual::plan::CounterfactualPlanV1;
use pos_core::{CounterfactualDependencyReadPortV1, MAX_DEPENDENCY_PAGE_ROWS_V1};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualAdmissionErrorV1, CounterfactualFrontierDerivationV1,
    CounterfactualFrontierSourceV1,
};
use pos_runtime::counterfactual::declared_generation::CounterfactualDeclaredGenerationV1;

use super::dependency_graph::{
    DependencyGraphBoundsV1, DependencyGraphNodeV1, ValidatedDependencyGraphV1,
};
use super::frontier::dependency_graph_digest_v1;
use super::frontier_source::{
    admission_error, derive_validated, prefix_read, read_scope, row_caps, RecordedGraphFaultV1,
    RecordedRowV1,
};
use super::sealed_closure::{plan_graph, sealed_commitment, GraphRowsV1};

#[derive(Clone, Debug)]
pub struct PrefixSeededFrontierSourceV1<P> {
    port: P,
    nodes: Vec<DependencyGraphNodeV1>,
    edges: Vec<InputDependencyV1>,
    bounds: DependencyGraphBoundsV1,
    page_limit: usize,
}

impl<P> PrefixSeededFrontierSourceV1<P> {
    #[must_use]
    pub const fn new(
        port: P,
        nodes: Vec<DependencyGraphNodeV1>,
        edges: Vec<InputDependencyV1>,
        bounds: DependencyGraphBoundsV1,
    ) -> Self {
        Self {
            port,
            nodes,
            edges,
            bounds,
            page_limit: MAX_DEPENDENCY_PAGE_ROWS_V1,
        }
    }

    /// # Errors
    /// Returns a store `CorruptState` error if any declared edge cannot be decoded.
    pub fn from_declared(
        port: P,
        declared: &CounterfactualDeclaredGenerationV1,
        bounds: DependencyGraphBoundsV1,
    ) -> Result<Self, Box<CounterfactualAdmissionErrorV1>> {
        convert_rows(&declared.nodes)
            .and_then(|nodes| convert_rows(&declared.edges).map(|edges| (nodes, edges)))
            .map(|(nodes, edges)| Self::new(port, nodes, edges, bounds))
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
    pub const fn bounds(&self) -> DependencyGraphBoundsV1 {
        self.bounds
    }

    #[must_use]
    pub const fn page_limit(&self) -> usize {
        self.page_limit
    }
}

impl<P: CounterfactualDependencyReadPortV1> PrefixSeededFrontierSourceV1<P> {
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

    /// The parent's prefix commitment when its prefix is sealed, and the rows
    /// of the whole prefix when it is not: a sealed prefix is not read whole,
    /// only what the declared edges name.
    fn prefix_rows(
        &self,
        plan: &CounterfactualPlanV1,
    ) -> Result<GraphRowsV1, RecordedGraphFaultV1> {
        let commitment = sealed_commitment(&self.port, plan)?;
        let mut rows = GraphRowsV1 {
            commitment,
            nodes: Vec::new(),
            edges: Vec::new(),
        };
        if rows.commitment.is_none() {
            read_scope(
                &self.port,
                self.page_limit,
                prefix_read(plan),
                row_caps(self.bounds),
                &mut rows.nodes,
                &mut rows.edges,
            )?;
        }
        Ok(rows)
    }

    fn read_graph(
        &self,
        plan: &CounterfactualPlanV1,
    ) -> Result<ValidatedDependencyGraphV1, RecordedGraphFaultV1> {
        let mut rows = self.prefix_rows(plan)?;
        rows.nodes.extend(self.nodes.iter().cloned());
        rows.edges.extend(self.edges.iter().cloned());
        plan_graph(&self.port, plan, self.bounds, self.page_limit, rows)
    }
}

impl<P: CounterfactualDependencyReadPortV1> CounterfactualFrontierSourceV1
    for PrefixSeededFrontierSourceV1<P>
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

fn convert_rows<R: RecordedRowV1>(
    rows: &[R],
) -> Result<Vec<R::Graph>, Box<CounterfactualAdmissionErrorV1>> {
    rows.iter()
        .map(RecordedRowV1::convert)
        .collect::<Result<_, _>>()
        .map_err(|error| Box::new(admission_error(RecordedGraphFaultV1::Store(error))))
}
