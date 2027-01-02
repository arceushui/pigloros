use super::dependency_graph::{
    DependencyGraphNodeOriginV1, DependencyGraphNodeV1, ValidatedDependencyGraphV1,
};
use pos_conformance::counterfactual::frontier_artifacts::FrontierArtifactErrorV1;
use pos_conformance::counterfactual::plan::CounterfactualPlanV1;
use pos_conformance::{
    DependencyClassV1, DependencyNodeV1, OwnerFrontierV1, RecomputationFrontierV1,
    UnknownEdgePolicyV1,
};
use std::collections::{BTreeMap, BTreeSet};

const DEPENDENCY_GRAPH_DIGEST_DOMAIN_V1: &[u8] = b"PiglorOS.CounterfactualDependencyGraph.v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RecomputationFrontierErrorV1 {
    #[error("recomputation-frontier plan does not match the dependency graph")]
    PlanMismatch,
    #[error("recomputation-frontier provenance is missing")]
    ProvenanceMissing,
    #[error("recomputation frontier violates the RCF1 contract")]
    Frontier(#[source] FrontierArtifactErrorV1),
}

/// # Errors
/// Returns an error if `provenance_digest` is zero, `plan` does not match
/// `graph`, or the derived frontier exceeds encoded bounds.
pub fn derive_recomputation_frontier_v1(
    plan: &CounterfactualPlanV1,
    graph: &ValidatedDependencyGraphV1,
    frontier_id: [u8; 16],
    provenance_digest: [u8; 32],
) -> Result<RecomputationFrontierV1, RecomputationFrontierErrorV1> {
    check_inputs(plan, graph, provenance_digest)?;
    unsealed_frontier(graph, frontier_id, provenance_digest)
        .seal()
        .map_err(RecomputationFrontierErrorV1::Frontier)
}

#[must_use]
pub fn affected_presentation_outputs_v1(
    graph: &ValidatedDependencyGraphV1,
) -> Vec<DependencyNodeV1> {
    let outputs: Vec<&DependencyGraphNodeV1> = if graph.is_complete() {
        reachable(
            graph,
            affected_nodes(graph),
            DependencyClassV1::PresentationOnly,
        )
        .into_values()
        .filter(|node| node.class == DependencyClassV1::PresentationOnly)
        .collect()
    } else {
        graph
            .nodes()
            .iter()
            .filter(|node| {
                node.class == DependencyClassV1::PresentationOnly
                    && node.origin == DependencyGraphNodeOriginV1::Provisional
            })
            .collect()
    };
    outputs.into_iter().map(|node| node.node.clone()).collect()
}

#[must_use]
pub fn dependency_graph_digest_v1(graph: &ValidatedDependencyGraphV1) -> [u8; 32] {
    graph.closure_digest().unwrap_or_else(|| row_digest(graph))
}

/// The digest of a graph that holds every row of its history.
fn row_digest(graph: &ValidatedDependencyGraphV1) -> [u8; 32] {
    let edges = graph.edge_digests();
    let mut hasher = dependency_graph_header(graph.plan_digest(), graph.nodes().len());
    for node in graph.nodes() {
        hash_node(&mut hasher, node);
    }
    hasher.update(&length(edges.len()));
    for digest in edges {
        hasher.update(digest);
    }
    *hasher.finalize().as_bytes()
}

/// The graph digest up to its nodes: [`hash_node`] adds each of the `nodes`
/// nodes, and then the edge count and each edge digest follow, in edge order.
pub(super) fn dependency_graph_header(plan_digest: [u8; 32], nodes: usize) -> blake3::Hasher {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DEPENDENCY_GRAPH_DIGEST_DOMAIN_V1);
    hasher.update(&[0]);
    hasher.update(&plan_digest);
    hasher.update(&length(nodes));
    hasher
}

fn check_inputs(
    plan: &CounterfactualPlanV1,
    graph: &ValidatedDependencyGraphV1,
    provenance_digest: [u8; 32],
) -> Result<(), RecomputationFrontierErrorV1> {
    if provenance_digest == [0; 32] {
        Err(RecomputationFrontierErrorV1::ProvenanceMissing)
    } else if plan.plan_digest == graph.plan_digest() {
        Ok(())
    } else {
        Err(RecomputationFrontierErrorV1::PlanMismatch)
    }
}

fn unsealed_frontier(
    graph: &ValidatedDependencyGraphV1,
    frontier_id: [u8; 16],
    provenance_digest: [u8; 32],
) -> RecomputationFrontierV1 {
    let affected = affected_nodes(graph);
    let fallback = !graph.is_complete();
    // The plan has at least one Intervention and the graph one node for each,
    // so `affected` is never empty; its lowest node is the lowest owner
    // frontier.
    let earliest = &affected[0].node;
    let (global_frontier_tick, global_frontier_scheduler_position, unknown_edge_policy) =
        if fallback {
            (
                graph.first_tick(),
                0,
                UnknownEdgePolicyV1::FullSuffixFromCut,
            )
        } else {
            (
                earliest.tick,
                earliest.scheduler_position,
                UnknownEdgePolicyV1::Reject,
            )
        };
    RecomputationFrontierV1 {
        frontier_id,
        plan_digest: graph.plan_digest(),
        parent_cut_digest: graph.parent_cut_digest(),
        dependency_graph_digest: dependency_graph_digest_v1(graph),
        intervention_seed_nodes: seeds(graph).map(|node| node.node.clone()).collect(),
        affected_nodes: affected.iter().map(|node| node.node.clone()).collect(),
        owner_frontiers: owner_frontiers(&affected),
        global_frontier_tick,
        global_frontier_scheduler_position,
        unknown_edge_policy,
        unknown_edge_coordinates: graph.unknown_edge_coordinates().to_vec(),
        endogenous_suffix_end_tick: graph.horizon_tick(),
        classification_bundle_digest: graph.classification_bundle_digest(),
        provenance_digest,
        frontier_digest: [0; 32],
        sealed_prefix: graph.closure_digest().is_some(),
    }
}

fn seeds(graph: &ValidatedDependencyGraphV1) -> impl Iterator<Item = &DependencyGraphNodeV1> + '_ {
    graph
        .nodes()
        .iter()
        .filter(|node| node.class == DependencyClassV1::InterventionAssigned)
}

type NodeSet<'g> = BTreeMap<&'g DependencyNodeV1, &'g DependencyGraphNodeV1>;

fn affected_nodes(graph: &ValidatedDependencyGraphV1) -> Vec<&DependencyGraphNodeV1> {
    reachable(
        graph,
        seeds(graph).collect(),
        DependencyClassV1::EndogenousRecomputed,
    )
    .into_values()
    .collect()
}

fn reachable<'g>(
    graph: &'g ValidatedDependencyGraphV1,
    start: Vec<&'g DependencyGraphNodeV1>,
    enter: DependencyClassV1,
) -> NodeSet<'g> {
    let mut visited: NodeSet<'g> = start.iter().map(|node| (&node.node, *node)).collect();
    let mut layer = start;
    while !layer.is_empty() {
        let next: NodeSet<'g> = layer
            .iter()
            .flat_map(|node| graph.consumers(node.node.artifact_digest))
            .filter(|consumer| consumer.class == enter && !visited.contains_key(&consumer.node))
            .map(|consumer| (&consumer.node, consumer))
            .collect();
        layer = next.values().copied().collect();
        visited.extend(next);
    }
    visited
}

fn owner_frontiers(affected: &[&DependencyGraphNodeV1]) -> Vec<OwnerFrontierV1> {
    let digests: BTreeSet<[u8; 32]> = affected
        .iter()
        .map(|node| node.node.artifact_digest)
        .collect();
    let mut owners = BTreeSet::new();
    affected
        .iter()
        .filter(|node| owners.insert(node.node.owner_id.as_str()))
        .map(|node| owner_frontier(node, &digests))
        .collect()
}

fn owner_frontier(node: &DependencyGraphNodeV1, affected: &BTreeSet<[u8; 32]>) -> OwnerFrontierV1 {
    let causes: Vec<[u8; 32]> = node
        .input_digests
        .iter()
        .filter(|digest| affected.contains(*digest))
        .copied()
        .collect();
    OwnerFrontierV1 {
        owner_id: node.node.owner_id.clone(),
        earliest_tick: node.node.tick,
        earliest_scheduler_position: node.node.scheduler_position,
        earliest_output_ordinal: node.node.output_ordinal,
        cause_node_digests: if causes.is_empty() {
            vec![node.node.artifact_digest]
        } else {
            causes
        },
    }
}

pub(super) fn hash_node(hasher: &mut blake3::Hasher, node: &DependencyGraphNodeV1) {
    // Node origin is omitted because the plan's parent cut tick determines it.
    let coordinate = &node.node;
    hasher.update(&coordinate.tick.to_be_bytes());
    hasher.update(&coordinate.scheduler_position.to_be_bytes());
    hasher.update(&length(coordinate.owner_id.len()));
    hasher.update(coordinate.owner_id.as_bytes());
    hasher.update(&coordinate.output_ordinal.to_be_bytes());
    hasher.update(&coordinate.schema_id.to_be_bytes());
    hasher.update(&coordinate.artifact_digest);
    hasher.update(&[node.class.wire_code()]);
    hasher.update(&length(node.input_digests.len()));
    for digest in &node.input_digests {
        hasher.update(digest);
    }
    hasher.update(&node.provenance_digest);
}

pub(super) const fn length(count: usize) -> [u8; 8] {
    (count as u64).to_be_bytes()
}
