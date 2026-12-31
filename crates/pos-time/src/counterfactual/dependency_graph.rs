use pos_conformance::counterfactual::dependency::{
    validate_input_dependency_list_order_v1, InputDependencyContractErrorV1, InputDependencyV1,
};
use pos_conformance::counterfactual::frontier_artifacts::{
    UnknownEdgeCoordinateV1, MAX_CAUSE_DIGESTS_V1, MAX_UNKNOWN_EDGE_COORDINATES_V1,
};
use pos_conformance::counterfactual::plan::{
    CounterfactualPlanContractErrorV1, CounterfactualPlanV1, FrozenArtifactDescriptorV1,
};
use pos_conformance::{DependencyClassV1, DependencyNodeV1, UnknownEdgePolicyV1};
use std::cmp::Ordering;
use std::collections::BTreeMap;

use super::frontier::{dependency_graph_header, hash_node, length};

pub const MAX_DEPENDENCY_GRAPH_NODES_V1: usize = 1_000_000;
pub const MAX_DEPENDENCY_GRAPH_EDGES_V1: usize = 4_000_000;

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DependencyGraphErrorV1 {
    #[error("dependency-graph field is out of bounds")]
    FieldOutOfBounds,
    #[error("dependency graph exceeds its work bound")]
    ResourceLimitExceeded,
    #[error("dependency-graph counterfactual plan is invalid")]
    Plan(#[source] CounterfactualPlanContractErrorV1),
    #[error("dependency-graph edge is invalid")]
    Dependency(#[source] InputDependencyContractErrorV1),
    #[error("dependency-graph nodes are not canonical")]
    NonCanonicalOrder,
    #[error("dependency-graph identity is duplicated")]
    DuplicateIdentity,
    #[error("dependency-graph node provenance is missing")]
    ProvenanceMissing,
    #[error("dependency-graph coordinate is out of range")]
    OutOfRange,
    #[error("dependency-graph root node is not bound by the plan")]
    RootNotInPlan,
    #[error("dependency-graph root node consumes an input")]
    UnclosedEndogenousInput,
    #[error("dependency-graph Intervention node is missing")]
    InterventionNodeMissing,
    #[error("dependency-graph edge is unknown")]
    UnknownDependencyEdge(Box<UnknownEdgeCoordinateV1>),
    #[error("dependency-graph edge violates a class rule")]
    ClassRuleViolation(Box<UnknownEdgeCoordinateV1>),
    #[error("dependency-graph edge is not authorized by the plan")]
    UnauthorizedDependency(Box<UnknownEdgeCoordinateV1>),
    #[error("dependency graph is incomplete")]
    DependencyGraphIncomplete(Box<UnknownEdgeCoordinateV1>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DependencyGraphBoundsV1 {
    pub max_nodes: usize,
    pub max_edges: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DependencyGraphNodeOriginV1 {
    Committed,
    Provisional,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DependencyGraphNodeV1 {
    pub node: DependencyNodeV1,
    pub class: DependencyClassV1,
    pub origin: DependencyGraphNodeOriginV1,
    pub input_digests: Vec<[u8; 32]>,
    pub provenance_digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedDependencyGraphV1 {
    plan_digest: [u8; 32],
    parent_cut_digest: [u8; 32],
    classification_bundle_digest: [u8; 32],
    first_tick: u64,
    horizon_tick: u64,
    unknown_edge_policy: UnknownEdgePolicyV1,
    nodes: Vec<DependencyGraphNodeV1>,
    edges: Vec<InputDependencyV1>,
    edge_digests: Vec<[u8; 32]>,
    unknown_edge_coordinates: Vec<UnknownEdgeCoordinateV1>,
    by_digest: BTreeMap<[u8; 32], usize>,
    outgoing: Vec<(usize, usize)>,
    closure_digest: Option<[u8; 32]>,
}

impl ValidatedDependencyGraphV1 {
    /// The graph of a closure over a sealed prefix, which takes `digest` as its
    /// own.
    pub(super) const fn over_sealed_prefix(mut self, digest: [u8; 32]) -> Self {
        self.closure_digest = Some(digest);
        self
    }

    /// The digest of the closure, when the graph is over a sealed prefix.
    pub(super) const fn closure_digest(&self) -> Option<[u8; 32]> {
        self.closure_digest
    }

    #[must_use]
    pub const fn plan_digest(&self) -> [u8; 32] {
        self.plan_digest
    }

    #[must_use]
    pub const fn parent_cut_digest(&self) -> [u8; 32] {
        self.parent_cut_digest
    }

    #[must_use]
    pub const fn classification_bundle_digest(&self) -> [u8; 32] {
        self.classification_bundle_digest
    }

    #[must_use]
    pub const fn first_tick(&self) -> u64 {
        self.first_tick
    }

    #[must_use]
    pub const fn horizon_tick(&self) -> u64 {
        self.horizon_tick
    }

    #[must_use]
    pub const fn unknown_edge_policy(&self) -> UnknownEdgePolicyV1 {
        self.unknown_edge_policy
    }

    #[must_use]
    pub fn nodes(&self) -> &[DependencyGraphNodeV1] {
        &self.nodes
    }

    #[must_use]
    pub fn edges(&self) -> &[InputDependencyV1] {
        &self.edges
    }

    #[must_use]
    pub fn edge_digests(&self) -> &[[u8; 32]] {
        &self.edge_digests
    }

    #[must_use]
    pub fn unknown_edge_coordinates(&self) -> &[UnknownEdgeCoordinateV1] {
        &self.unknown_edge_coordinates
    }

    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.unknown_edge_coordinates.is_empty()
    }

    #[must_use]
    pub fn node(&self, artifact_digest: &[u8; 32]) -> Option<&DependencyGraphNodeV1> {
        self.by_digest
            .get(artifact_digest)
            .map(|&position| &self.nodes[position])
    }

    pub fn consumers(
        &self,
        source_digest: [u8; 32],
    ) -> impl Iterator<Item = &DependencyGraphNodeV1> + '_ {
        let source = self.by_digest.get(&source_digest).copied();
        let start = self
            .outgoing
            .partition_point(|&(position, _)| Some(position) < source);
        self.outgoing[start..]
            .iter()
            .take_while(move |&&(position, _)| Some(position) == source)
            .map(move |&(_, consumer)| &self.nodes[consumer])
    }
}

/// # Errors
/// Returns the first validation error across bounds, plan binding, node order,
/// edge order, and unknown-edge policy checks.
pub fn validate_dependency_graph_v1(
    plan: &CounterfactualPlanV1,
    bounds: DependencyGraphBoundsV1,
    nodes: Vec<DependencyGraphNodeV1>,
    edges: Vec<InputDependencyV1>,
) -> Result<ValidatedDependencyGraphV1, DependencyGraphErrorV1> {
    check_work_bounds(bounds, &nodes, edges.len())?;
    let places = intervention_places(plan).map_err(DependencyGraphErrorV1::Plan)?;
    let bindings = PlanBindings {
        plan,
        places: &places,
    };
    let by_digest = validate_nodes(&bindings, &nodes)?;
    let EdgeScan {
        edge_digests,
        outgoing,
        present,
        first_error,
    } = validate_edges(&bindings, &nodes, &by_digest, &edges)?;
    let unknown_edge_policy = plan.unknown_edge_policy;
    let unknown_edge_coordinates =
        missing_edges(unknown_edge_policy, &nodes, &present, first_error)?;
    Ok(ValidatedDependencyGraphV1 {
        plan_digest: plan.plan_digest,
        parent_cut_digest: plan.parent_cut_digest,
        classification_bundle_digest: plan.classification_bundle_digest,
        first_tick: plan.first_tick,
        horizon_tick: plan.horizon_tick,
        unknown_edge_policy,
        nodes,
        edges,
        edge_digests,
        unknown_edge_coordinates,
        by_digest,
        outgoing,
        closure_digest: None,
    })
}

/// [`validate_dependency_graph_v1`] with the nodes checked in parts and the
/// edges fed in pages, for a graph that isn't checked at once. It accepts the
/// graphs that one accepts and finishes with their digest.
pub(super) struct DependencyEdgeCheckV1 {
    /// The plan the check started with. Validating it and digesting its
    /// Interventions costs as much as many pages of edges, so it is done once.
    plan: CounterfactualPlanV1,
    places: BTreeMap<[u8; 32], usize>,
    nodes: Vec<DependencyGraphNodeV1>,
    /// How many of the nodes were checked.
    checked: usize,
    by_digest: BTreeMap<[u8; 32], usize>,
    /// Which declared inputs of each checked node have an edge.
    present: Vec<Vec<bool>>,
    first_error: Option<KeyedEdgeError>,
    last: Option<InputDependencyV1>,
    expected: usize,
    hasher: blake3::Hasher,
}

impl DependencyEdgeCheckV1 {
    /// Start on the nodes of a graph that is to have `expected` edges. They
    /// are checked by [`Self::check_nodes`].
    pub(super) fn start(
        plan: &CounterfactualPlanV1,
        bounds: DependencyGraphBoundsV1,
        nodes: Vec<DependencyGraphNodeV1>,
        expected: usize,
    ) -> Result<Self, DependencyGraphErrorV1> {
        check_work_bounds(bounds, &nodes, expected)?;
        let places = intervention_places(plan).map_err(DependencyGraphErrorV1::Plan)?;
        check_node_order(&nodes)?;
        let hasher = dependency_graph_header(plan.plan_digest, nodes.len());
        Ok(Self {
            plan: plan.clone(),
            places,
            nodes,
            checked: 0,
            by_digest: BTreeMap::new(),
            present: Vec::new(),
            first_error: None,
            last: None,
            expected,
            hasher,
        })
    }

    /// The check, when `plan` is the one it started with.
    pub(super) fn of(self, plan: &CounterfactualPlanV1) -> Result<Self, DependencyGraphErrorV1> {
        if self.plan == *plan {
            Ok(self)
        } else {
            Err(DependencyGraphErrorV1::Plan(
                CounterfactualPlanContractErrorV1::DigestMismatch,
            ))
        }
    }

    /// Check the next nodes for as long as `take` accepts them, and answer
    /// whether that was the last of them. No edge is checked before that, and
    /// it is not called again after.
    pub(super) fn check_nodes(
        &mut self,
        mut take: impl FnMut(&DependencyGraphNodeV1) -> bool,
    ) -> Result<bool, DependencyGraphErrorV1> {
        let bindings = PlanBindings {
            plan: &self.plan,
            places: &self.places,
        };
        while let Some(node) = self.nodes.get(self.checked) {
            if !take(node) {
                return Ok(false);
            }
            check_node(&bindings, self.checked, node, &mut self.by_digest)?;
            hash_node(&mut self.hasher, node);
            self.present.push(vec![false; node.input_digests.len()]);
            self.checked += 1;
        }
        check_intervention_nodes(&bindings, &self.nodes)?;
        self.hasher.update(&length(self.expected));
        Ok(true)
    }

    /// Check the edges that follow those checked before.
    pub(super) fn edges(
        &mut self,
        edges: Vec<InputDependencyV1>,
    ) -> Result<(), DependencyGraphErrorV1> {
        let bindings = PlanBindings {
            plan: &self.plan,
            places: &self.places,
        };
        for edge in edges {
            let last = self.last.take();
            let digest = edge
                .digest()
                .and_then(|digest| {
                    last.map_or(Ok(()), |last| {
                        validate_input_dependency_list_order_v1(&[last, edge.clone()])
                    })
                    .map(|()| digest)
                })
                .map_err(DependencyGraphErrorV1::Dependency)?;
            match validate_edge(&bindings, &self.nodes, &self.by_digest, &edge) {
                Ok(ends) => self.present[ends.consumer][ends.input] = true,
                Err(error) => keep_first(&mut self.first_error, &edge, error),
            }
            self.hasher.update(&digest);
            self.last = Some(edge);
        }
        Ok(())
    }

    /// The graph digest, once `seen` edges were checked.
    pub(super) fn finish(self, seen: usize) -> Result<[u8; 32], DependencyGraphErrorV1> {
        if seen != self.expected {
            return Err(DependencyGraphErrorV1::FieldOutOfBounds);
        }
        let policy = self.plan.unknown_edge_policy;
        missing_edges(policy, &self.nodes, &self.present, self.first_error)
            .map(|_| *self.hasher.finalize().as_bytes())
    }
}

/// Keep the error of the edge that comes first by its coordinate.
fn keep_first(
    first: &mut Option<KeyedEdgeError>,
    edge: &InputDependencyV1,
    error: DependencyGraphErrorV1,
) {
    *first = first
        .take()
        .into_iter()
        .chain(std::iter::once((edge_coordinate(edge), error)))
        .min_by(|left, right| left.0.cmp(&right.0));
}

fn check_work_bounds(
    bounds: DependencyGraphBoundsV1,
    nodes: &[DependencyGraphNodeV1],
    edges: usize,
) -> Result<(), DependencyGraphErrorV1> {
    if bounds.max_nodes > MAX_DEPENDENCY_GRAPH_NODES_V1
        || bounds.max_edges > MAX_DEPENDENCY_GRAPH_EDGES_V1
    {
        Err(DependencyGraphErrorV1::FieldOutOfBounds)
    } else if nodes.len() > bounds.max_nodes
        || edges > bounds.max_edges
        || nodes
            .iter()
            .any(|node| node.input_digests.len() > MAX_CAUSE_DIGESTS_V1)
        || declared_inputs(nodes) > bounds.max_edges
    {
        Err(DependencyGraphErrorV1::ResourceLimitExceeded)
    } else {
        Ok(())
    }
}

fn declared_inputs(nodes: &[DependencyGraphNodeV1]) -> usize {
    nodes.iter().fold(0_usize, |total, node| {
        total.saturating_add(node.input_digests.len())
    })
}

struct RootBinding {
    authorization_digest: [u8; 32],
    provenance_digest: [u8; 32],
}

/// Where each Intervention of `plan` is, by its digest. Only a valid plan
/// answers.
fn intervention_places(
    plan: &CounterfactualPlanV1,
) -> Result<BTreeMap<[u8; 32], usize>, CounterfactualPlanContractErrorV1> {
    plan.validate()?;
    plan.interventions
        .iter()
        .enumerate()
        .map(|(place, intervention)| intervention.digest().map(|id| (id, place)))
        .collect::<Result<BTreeMap<_, _>, _>>()
        .map_err(CounterfactualPlanContractErrorV1::Intervention)
}

/// A valid plan and the [`intervention_places`] in it.
struct PlanBindings<'p> {
    plan: &'p CounterfactualPlanV1,
    places: &'p BTreeMap<[u8; 32], usize>,
}

impl PlanBindings<'_> {
    fn root_binding(&self, node: &DependencyGraphNodeV1) -> Option<RootBinding> {
        let coordinate = &node.node;
        match node.class {
            DependencyClassV1::ExogenousFrozen => {
                descriptor_binding(&self.plan.exogenous_descriptors, coordinate)
            }
            DependencyClassV1::FixedPolicy => {
                descriptor_binding(&self.plan.fixed_policy_descriptors, coordinate)
            }
            DependencyClassV1::InterventionAssigned => self
                .places
                .get(&coordinate.artifact_digest)
                .map(|&place| &self.plan.interventions[place])
                .filter(|intervention| {
                    intervention.effective_tick == coordinate.tick
                        && intervention.target_schema_id == coordinate.schema_id
                })
                .map(|intervention| RootBinding {
                    authorization_digest: intervention.consent_decision_digest,
                    provenance_digest: intervention.provenance_digest,
                }),
            DependencyClassV1::EndogenousRecomputed | DependencyClassV1::PresentationOnly => None,
        }
    }
}

fn descriptor_binding(
    descriptors: &[FrozenArtifactDescriptorV1],
    coordinate: &DependencyNodeV1,
) -> Option<RootBinding> {
    // Descriptor validation enforces strictly ascending `(schema_id,
    // artifact_digest)` order (`validate_descriptor_order`) for binary search.
    descriptors
        .binary_search_by(|descriptor| {
            (descriptor.schema_id, &descriptor.artifact_digest)
                .cmp(&(coordinate.schema_id, &coordinate.artifact_digest))
        })
        .ok()
        .map(|position| RootBinding {
            authorization_digest: descriptors[position].authorization_digest,
            provenance_digest: descriptors[position].provenance_digest,
        })
}

fn validate_nodes(
    bindings: &PlanBindings<'_>,
    nodes: &[DependencyGraphNodeV1],
) -> Result<BTreeMap<[u8; 32], usize>, DependencyGraphErrorV1> {
    check_node_order(nodes)?;
    let mut by_digest = BTreeMap::new();
    for (position, node) in nodes.iter().enumerate() {
        check_node(bindings, position, node, &mut by_digest)?;
    }
    check_intervention_nodes(bindings, nodes).map(|()| by_digest)
}

fn check_node_order(nodes: &[DependencyGraphNodeV1]) -> Result<(), DependencyGraphErrorV1> {
    nodes.windows(2).try_for_each(|pair| {
        ordered(
            pair[0]
                .node
                .coordinate_key()
                .cmp(&pair[1].node.coordinate_key()),
        )
    })
}

/// Check the node at `position` and enter its digest.
fn check_node(
    bindings: &PlanBindings<'_>,
    position: usize,
    node: &DependencyGraphNodeV1,
    by_digest: &mut BTreeMap<[u8; 32], usize>,
) -> Result<(), DependencyGraphErrorV1> {
    validate_node(bindings, node)?;
    if by_digest
        .insert(node.node.artifact_digest, position)
        .is_some()
    {
        Err(DependencyGraphErrorV1::DuplicateIdentity)
    } else {
        Ok(())
    }
}

/// Every Intervention of the plan has one node.
fn check_intervention_nodes(
    bindings: &PlanBindings<'_>,
    nodes: &[DependencyGraphNodeV1],
) -> Result<(), DependencyGraphErrorV1> {
    let intervention_nodes = nodes
        .iter()
        .filter(|node| node.class == DependencyClassV1::InterventionAssigned)
        .count();
    if intervention_nodes == bindings.plan.interventions.len() {
        Ok(())
    } else {
        Err(DependencyGraphErrorV1::InterventionNodeMissing)
    }
}

fn validate_node(
    bindings: &PlanBindings<'_>,
    node: &DependencyGraphNodeV1,
) -> Result<(), DependencyGraphErrorV1> {
    validate_node_fields(node)
        .and_then(|()| validate_node_range(bindings.plan, node))
        .and_then(|()| validate_root(bindings, node))
}

fn validate_node_fields(node: &DependencyGraphNodeV1) -> Result<(), DependencyGraphErrorV1> {
    if !node.node.is_valid_coordinate() || node.input_digests.contains(&[0; 32]) {
        Err(DependencyGraphErrorV1::FieldOutOfBounds)
    } else if node.provenance_digest == [0; 32] {
        Err(DependencyGraphErrorV1::ProvenanceMissing)
    } else {
        node.input_digests
            .windows(2)
            .try_for_each(|pair| ordered(pair[0].cmp(&pair[1])))
    }
}

fn validate_node_range(
    plan: &CounterfactualPlanV1,
    node: &DependencyGraphNodeV1,
) -> Result<(), DependencyGraphErrorV1> {
    let tick = node.node.tick;
    let in_range = match node.origin {
        DependencyGraphNodeOriginV1::Committed => tick <= plan.parent_cut_tick,
        DependencyGraphNodeOriginV1::Provisional => {
            (plan.first_tick..=plan.horizon_tick).contains(&tick)
        }
    };
    if in_range {
        Ok(())
    } else {
        Err(DependencyGraphErrorV1::OutOfRange)
    }
}

fn validate_root(
    bindings: &PlanBindings<'_>,
    node: &DependencyGraphNodeV1,
) -> Result<(), DependencyGraphErrorV1> {
    if !is_root(node.class) {
        return Ok(());
    }
    if !node.input_digests.is_empty() {
        return Err(DependencyGraphErrorV1::UnclosedEndogenousInput);
    }
    let accepts_unbound = node.origin == DependencyGraphNodeOriginV1::Committed;
    let matches_plan = bindings
        .root_binding(node)
        .map_or(accepts_unbound, |binding| {
            binding.provenance_digest == node.provenance_digest
        });
    if matches_plan {
        Ok(())
    } else {
        Err(DependencyGraphErrorV1::RootNotInPlan)
    }
}

const fn is_root(class: DependencyClassV1) -> bool {
    matches!(
        class,
        DependencyClassV1::ExogenousFrozen
            | DependencyClassV1::FixedPolicy
            | DependencyClassV1::InterventionAssigned
    )
}

type KeyedEdgeError = (UnknownEdgeCoordinateV1, DependencyGraphErrorV1);

struct EdgeScan {
    edge_digests: Vec<[u8; 32]>,
    outgoing: Vec<(usize, usize)>,
    present: Vec<Vec<bool>>,
    first_error: Option<KeyedEdgeError>,
}

/// Where a valid edge joins the graph: the positions of its two nodes and of
/// its source among the consumer's inputs.
struct EdgeEndsV1 {
    source: usize,
    consumer: usize,
    input: usize,
}

fn validate_edges(
    bindings: &PlanBindings<'_>,
    nodes: &[DependencyGraphNodeV1],
    by_digest: &BTreeMap<[u8; 32], usize>,
    edges: &[InputDependencyV1],
) -> Result<EdgeScan, DependencyGraphErrorV1> {
    let edge_digests = edges
        .iter()
        .map(InputDependencyV1::digest)
        .collect::<Result<Vec<_>, _>>()
        .and_then(|digests| validate_input_dependency_list_order_v1(edges).map(|()| digests))
        .map_err(DependencyGraphErrorV1::Dependency)?;
    let mut outgoing = Vec::with_capacity(edges.len());
    let mut present: Vec<Vec<bool>> = nodes
        .iter()
        .map(|node| vec![false; node.input_digests.len()])
        .collect();
    let mut first_error: Option<KeyedEdgeError> = None;
    for edge in edges {
        match validate_edge(bindings, nodes, by_digest, edge) {
            Ok(ends) => {
                present[ends.consumer][ends.input] = true;
                outgoing.push((ends.source, ends.consumer));
            }
            Err(error) => keep_first(&mut first_error, edge, error),
        }
    }
    outgoing.sort_unstable();
    Ok(EdgeScan {
        edge_digests,
        outgoing,
        present,
        first_error,
    })
}

fn validate_edge(
    bindings: &PlanBindings<'_>,
    nodes: &[DependencyGraphNodeV1],
    by_digest: &BTreeMap<[u8; 32], usize>,
    edge: &InputDependencyV1,
) -> Result<EdgeEndsV1, DependencyGraphErrorV1> {
    declared(nodes, by_digest, &edge.consumer)
        .zip(declared(nodes, by_digest, &edge.source))
        .and_then(|(consumer, source)| {
            nodes[consumer]
                .input_digests
                .binary_search(&edge.source.artifact_digest)
                .ok()
                .map(|input| EdgeEndsV1 {
                    source,
                    consumer,
                    input,
                })
        })
        .ok_or_else(|| {
            DependencyGraphErrorV1::UnknownDependencyEdge(Box::new(edge_coordinate(edge)))
        })
        .and_then(|ends| {
            let (consumer, source) = (&nodes[ends.consumer], &nodes[ends.source]);
            check_edge_rules(bindings, consumer, source, edge).map(|()| ends)
        })
}

fn declared(
    nodes: &[DependencyGraphNodeV1],
    by_digest: &BTreeMap<[u8; 32], usize>,
    coordinate: &DependencyNodeV1,
) -> Option<usize> {
    by_digest
        .get(&coordinate.artifact_digest)
        .copied()
        .filter(|&position| nodes[position].node == *coordinate)
}

fn check_edge_rules(
    bindings: &PlanBindings<'_>,
    consumer: &DependencyGraphNodeV1,
    source: &DependencyGraphNodeV1,
    edge: &InputDependencyV1,
) -> Result<(), DependencyGraphErrorV1> {
    if edge.tick_range.last_tick > bindings.plan.horizon_tick {
        Err(DependencyGraphErrorV1::OutOfRange)
    } else if edge.dependency_class != source.class
        || (source.class == DependencyClassV1::PresentationOnly
            && consumer.class != DependencyClassV1::PresentationOnly)
    {
        Err(DependencyGraphErrorV1::ClassRuleViolation(Box::new(
            edge_coordinate(edge),
        )))
    } else if bindings
        .root_binding(source)
        .is_some_and(|binding| binding.authorization_digest != edge.authorization_digest)
    {
        Err(DependencyGraphErrorV1::UnauthorizedDependency(Box::new(
            edge_coordinate(edge),
        )))
    } else {
        Ok(())
    }
}

fn missing_edges(
    policy: UnknownEdgePolicyV1,
    nodes: &[DependencyGraphNodeV1],
    present: &[Vec<bool>],
    first_error: Option<KeyedEdgeError>,
) -> Result<Vec<UnknownEdgeCoordinateV1>, DependencyGraphErrorV1> {
    let mut gaps = nodes
        .iter()
        .zip(present)
        .flat_map(|(node, present)| node_gaps(node, present));
    match (policy, first_error) {
        (UnknownEdgePolicyV1::Reject, first_error) => {
            let first_gap = gaps.next().map(|gap| {
                (
                    gap.clone(),
                    DependencyGraphErrorV1::DependencyGraphIncomplete(Box::new(gap)),
                )
            });
            // `min_by` keeps the first of equal keys, so an edge error wins a tie.
            first_error
                .into_iter()
                .chain(first_gap)
                .min_by(|left, right| left.0.cmp(&right.0))
                .map_or(Ok(Vec::new()), |(_, error)| Err(error))
        }
        (UnknownEdgePolicyV1::FullSuffixFromCut, Some((_, error))) => Err(error),
        (UnknownEdgePolicyV1::FullSuffixFromCut, None) => {
            let recorded: Vec<_> = gaps.take(MAX_UNKNOWN_EDGE_COORDINATES_V1 + 1).collect();
            if recorded.len() > MAX_UNKNOWN_EDGE_COORDINATES_V1 {
                Err(DependencyGraphErrorV1::ResourceLimitExceeded)
            } else {
                Ok(recorded)
            }
        }
    }
}

fn node_gaps<'g>(
    node: &'g DependencyGraphNodeV1,
    present: &'g [bool],
) -> impl Iterator<Item = UnknownEdgeCoordinateV1> + 'g {
    // A committed no-input node is initial state of the parent prefix, not a gap.
    let unknown_closure = node.class == DependencyClassV1::EndogenousRecomputed
        && node.origin == DependencyGraphNodeOriginV1::Provisional
        && node.input_digests.is_empty();
    unknown_closure.then(|| gap(node, None)).into_iter().chain(
        node.input_digests
            .iter()
            .zip(present)
            .filter(|&(_, &present)| !present)
            .map(move |(source, _)| gap(node, Some(*source))),
    )
}

fn gap(node: &DependencyGraphNodeV1, source: Option<[u8; 32]>) -> UnknownEdgeCoordinateV1 {
    UnknownEdgeCoordinateV1 {
        consumer: node.node.clone(),
        missing_source_digest: source,
    }
}

fn edge_coordinate(edge: &InputDependencyV1) -> UnknownEdgeCoordinateV1 {
    UnknownEdgeCoordinateV1 {
        consumer: edge.consumer.clone(),
        missing_source_digest: Some(edge.source.artifact_digest),
    }
}

const fn ordered(ordering: Ordering) -> Result<(), DependencyGraphErrorV1> {
    match ordering {
        Ordering::Less => Ok(()),
        Ordering::Equal => Err(DependencyGraphErrorV1::DuplicateIdentity),
        Ordering::Greater => Err(DependencyGraphErrorV1::NonCanonicalOrder),
    }
}
