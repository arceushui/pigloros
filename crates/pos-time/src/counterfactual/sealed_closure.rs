//! The dependency graph of a plan whose parent prefix is sealed: the
//! generation's rows, plus the committed nodes of the prefix that their edges
//! name as sources.
//!
//! A source on a chained Tick is taken without its own inputs, because only a
//! checked commit writes its chain row. A source on a Tick without a chain
//! keeps its inputs, and they are checked with the rest of the graph.

use std::collections::BTreeSet;

use pos_conformance::counterfactual::dependency::InputDependencyV1;
use pos_conformance::counterfactual::frontier_artifacts::UnknownEdgeCoordinateV1;
use pos_conformance::counterfactual::plan::CounterfactualPlanV1;
use pos_core::{
    generation_graph_digest_v1, prefix_commitment_digest_v1, referenced_root_closure_digest_v1,
    referenced_roots_digest_v1, CounterfactualDependencyReadPortV1, Hash, PrefixCommitmentEntryV1,
    ReferencedRootProofV1, ReferencedRootV1, SealedPrefixV1, TimelineId,
};
use ulid::Ulid;

use super::dependency_graph::{
    validate_dependency_graph_v1, DependencyGraphBoundsV1, DependencyGraphErrorV1,
    DependencyGraphNodeV1, ValidatedDependencyGraphV1,
};
use super::frontier_source::{graph_node, node_bytes, RecordedGraphFaultV1, RecordedRowV1};

/// The rows a plan's graph is built from.
pub(super) struct GraphRowsV1 {
    /// The parent's prefix commitment, when its prefix is sealed.
    pub(super) commitment: Option<Vec<PrefixCommitmentEntryV1>>,
    pub(super) nodes: Vec<DependencyGraphNodeV1>,
    pub(super) edges: Vec<InputDependencyV1>,
}

/// A node of the prefix that a generation edge names.
struct LoadedRootV1 {
    timeline_id: TimelineId,
    node: DependencyGraphNodeV1,
    /// The input edges of a node without commit evidence.
    legacy: Vec<InputDependencyV1>,
}

/// The rows of a closure, in the order the graph takes them.
pub(super) struct ClosedRowsV1 {
    pub(super) nodes: Vec<DependencyGraphNodeV1>,
    pub(super) edges: Vec<InputDependencyV1>,
    /// The digest of the graph, which replaces that of its rows.
    pub(super) digest: [u8; 32],
}

/// What one read of prefix nodes took.
pub(super) struct ClosureReadV1 {
    /// The row bytes read.
    pub(super) bytes: usize,
    /// Whether no prefix node is left to read.
    pub(super) last: bool,
}

/// Gathers the prefix nodes that a generation's edges reach, a part of their
/// digests at a time.
pub(super) struct ClosureBuilderV1 {
    commitment: Vec<PrefixCommitmentEntryV1>,
    nodes: Vec<DependencyGraphNodeV1>,
    edges: Vec<InputDependencyV1>,
    /// Every digest that is a node of the graph or is to be read.
    named: BTreeSet<[u8; 32]>,
    wanted: Vec<[u8; 32]>,
    /// Whether `wanted` holds the sources of the legacy roots rather than of
    /// the generation.
    inputs_wanted: bool,
    roots: Vec<LoadedRootV1>,
    inputs: Vec<DependencyGraphNodeV1>,
}

impl ClosureBuilderV1 {
    pub(super) fn new(
        commitment: Vec<PrefixCommitmentEntryV1>,
        nodes: Vec<DependencyGraphNodeV1>,
        edges: Vec<InputDependencyV1>,
    ) -> Self {
        let mut named: BTreeSet<[u8; 32]> =
            nodes.iter().map(|node| node.node.artifact_digest).collect();
        let wanted = unnamed(&mut named, &edges);
        Self {
            commitment,
            nodes,
            edges,
            named,
            wanted,
            inputs_wanted: false,
            roots: Vec::new(),
            inputs: Vec::new(),
        }
    }

    /// Read at most `limit` more prefix nodes. A failed read leaves them
    /// wanted.
    pub(super) fn load<P: CounterfactualDependencyReadPortV1>(
        &mut self,
        port: &P,
        plan: &CounterfactualPlanV1,
        limit: usize,
    ) -> Result<ClosureReadV1, RecordedGraphFaultV1> {
        let keep = self.wanted.len().saturating_sub(limit);
        let digests: Vec<Hash> = self.wanted[keep..]
            .iter()
            .map(|digest| Hash::from_bytes(*digest))
            .collect();
        let found = sealed_prefix(port, plan, &digests)?
            .map(|prefix| prefix.roots)
            .unwrap_or_default();
        let bytes: usize = found.iter().map(root_bytes).sum();
        let loaded = found
            .iter()
            .map(loaded_root)
            .collect::<Result<Vec<_>, _>>()?;
        self.wanted.truncate(keep);
        self.keep(loaded);
        let last = self.wanted.is_empty();
        Ok(ClosureReadV1 { bytes, last })
    }

    /// Keep the nodes read, and want the sources of the legacy roots once every
    /// root is there.
    fn keep(&mut self, loaded: Vec<LoadedRootV1>) {
        if self.inputs_wanted {
            let nodes = loaded.into_iter().map(|root| without_inputs(root.node));
            self.inputs.extend(nodes);
            return;
        }
        self.roots.extend(loaded);
        if self.wanted.is_empty() {
            let edges = self.roots.iter().flat_map(|root| &root.legacy);
            self.wanted = unnamed(&mut self.named, edges);
            self.inputs_wanted = true;
        }
    }

    /// The closure, once [`Self::load`] has read every prefix node.
    pub(super) fn build(mut self) -> ClosedRowsV1 {
        let digest = self.digest();
        self.roots
            .sort_by(|left, right| left.node.node.cmp(&right.node.node));
        let mut edges = Vec::new();
        let mut nodes = self.inputs;
        for root in self.roots {
            edges.extend(root.legacy);
            nodes.push(root.node);
        }
        edges.append(&mut self.edges);
        nodes.sort_by(|left, right| left.node.cmp(&right.node));
        nodes.append(&mut self.nodes);
        ClosedRowsV1 {
            nodes,
            edges,
            digest,
        }
    }

    /// The digest over the prefix commitment, the referenced roots in stitching
    /// and coordinate order, and the generation's own nodes and edges.
    fn digest(&self) -> [u8; 32] {
        let place = |timeline: TimelineId| {
            self.commitment
                .iter()
                .position(|entry| entry.timeline_id == timeline)
        };
        let mut roots: Vec<_> = self
            .roots
            .iter()
            .map(|root| (place(root.timeline_id), &root.node.node, root.timeline_id))
            .collect();
        roots.sort_by_key(|root| (root.0, root.1));
        let roots: Vec<(TimelineId, Hash)> = roots
            .into_iter()
            .map(|(_, node, timeline)| (timeline, Hash::from_bytes(node.artifact_digest)))
            .collect();
        let nodes: Vec<Hash> = self
            .nodes
            .iter()
            .map(|node| Hash::from_bytes(node.node.artifact_digest))
            .collect();
        let edges: Vec<(Hash, Hash)> = self
            .edges
            .iter()
            .map(|edge| {
                (
                    Hash::from_bytes(edge.consumer.artifact_digest),
                    Hash::from_bytes(edge.source.artifact_digest),
                )
            })
            .collect();
        let digest = referenced_root_closure_digest_v1(
            prefix_commitment_digest_v1(&self.commitment),
            referenced_roots_digest_v1(&roots),
            generation_graph_digest_v1(&nodes, &edges),
        );
        *digest.as_bytes()
    }
}

/// The sources of `edges` that are not yet named, which names them.
fn unnamed<'e>(
    named: &mut BTreeSet<[u8; 32]>,
    edges: impl IntoIterator<Item = &'e InputDependencyV1>,
) -> Vec<[u8; 32]> {
    edges
        .into_iter()
        .map(|edge| edge.source.artifact_digest)
        .filter(|digest| named.insert(*digest))
        .collect()
}

/// The sealed state of the plan's parent prefix, or `None` when it is not
/// sealed.
pub(super) fn sealed_prefix<P: CounterfactualDependencyReadPortV1>(
    port: &P,
    plan: &CounterfactualPlanV1,
    digests: &[Hash],
) -> Result<Option<SealedPrefixV1>, RecordedGraphFaultV1> {
    let parent = TimelineId::from_ulid(Ulid::from_bytes(plan.parent_timeline_id));
    Ok(port.read_sealed_prefix(parent, plan.parent_cut_tick, digests)?)
}

/// The prefix commitment of the plan's parent, when its prefix is sealed.
pub(super) fn sealed_commitment<P: CounterfactualDependencyReadPortV1>(
    port: &P,
    plan: &CounterfactualPlanV1,
) -> Result<Option<Vec<PrefixCommitmentEntryV1>>, RecordedGraphFaultV1> {
    sealed_prefix(port, plan, &[]).map(|found| found.map(|prefix| prefix.commitment))
}

/// Validate the graph of `rows`. With a prefix commitment they are the
/// generation's rows alone, and the graph is closed over the sealed prefix.
pub(super) fn plan_graph<P: CounterfactualDependencyReadPortV1>(
    port: &P,
    plan: &CounterfactualPlanV1,
    bounds: DependencyGraphBoundsV1,
    page_limit: usize,
    rows: GraphRowsV1,
) -> Result<ValidatedDependencyGraphV1, RecordedGraphFaultV1> {
    let Some(commitment) = rows.commitment else {
        return validate_dependency_graph_v1(plan, bounds, rows.nodes, rows.edges)
            .map_err(RecordedGraphFaultV1::Graph);
    };
    let mut closure = ClosureBuilderV1::new(commitment, rows.nodes, rows.edges);
    loop {
        if closure.load(port, plan, page_limit)?.last {
            break;
        }
    }
    let closed = closure.build();
    validate_dependency_graph_v1(plan, bounds, closed.nodes, closed.edges)
        .map(|graph| graph.over_sealed_prefix(closed.digest))
        .map_err(RecordedGraphFaultV1::Graph)
}

/// The row bytes of a root and of the edges that prove it.
fn root_bytes(root: &ReferencedRootV1) -> usize {
    let edges: usize = match &root.proof {
        ReferencedRootProofV1::Legacy(edges) => {
            edges.iter().map(|edge| edge.as_bytes().len()).sum()
        }
        ReferencedRootProofV1::CommitChain | ReferencedRootProofV1::Missing => 0,
    };
    node_bytes(&root.node) + edges
}

/// A root with what proves it: its chain row, or its own input edges.
fn loaded_root(root: &ReferencedRootV1) -> Result<LoadedRootV1, RecordedGraphFaultV1> {
    let node = graph_node(&root.node);
    let proven = match &root.proof {
        ReferencedRootProofV1::CommitChain => Ok((without_inputs(node), Vec::new())),
        ReferencedRootProofV1::Legacy(edges) => edges
            .iter()
            .map(RecordedRowV1::convert)
            .collect::<Result<Vec<_>, _>>()
            .map_err(RecordedGraphFaultV1::Store)
            .map(|edges| (node, edges)),
        ReferencedRootProofV1::Missing => {
            let gap = UnknownEdgeCoordinateV1 {
                consumer: node.node,
                missing_source_digest: None,
            };
            Err(DependencyGraphErrorV1::DependencyGraphIncomplete(Box::new(gap)).into())
        }
    };
    proven.map(|(node, legacy)| LoadedRootV1 {
        timeline_id: root.timeline_id,
        node,
        legacy,
    })
}

/// The node as the closure takes one whose inputs it does not load.
fn without_inputs(mut node: DependencyGraphNodeV1) -> DependencyGraphNodeV1 {
    node.input_digests.clear();
    node
}

#[cfg(test)]
mod tests {
    use pos_core::counterfactual_store::test_fixtures::{coord_at, edge_row, node_row};
    use pos_core::{
        Hash, RecordedNodeOriginV1, ReferencedRootProofV1, ReferencedRootV1, TimelineId,
    };
    use ulid::Ulid;

    use super::{node_bytes, root_bytes};

    #[test]
    fn a_root_costs_its_node_row_and_its_edges() {
        let consumer = coord_at(1, "ab", 0, Hash::from_bytes([3; 32]));
        let source = coord_at(1, "cd", 0, Hash::from_bytes([4; 32]));
        let edge = edge_row(&consumer, &source);
        let inputs = vec![Hash::from_bytes([4; 32])];
        let node = node_row(consumer, RecordedNodeOriginV1::Committed, inputs);
        let row = node_bytes(&node);
        let root = |proof| ReferencedRootV1 {
            timeline_id: TimelineId::from_ulid(Ulid::from(1_u128)),
            node: node.clone(),
            proof,
        };
        let chained = root(ReferencedRootProofV1::CommitChain);
        assert_eq!(root_bytes(&chained), row);
        let legacy = root(ReferencedRootProofV1::Legacy(vec![edge.clone(); 2]));
        assert_eq!(root_bytes(&legacy), row + 2 * edge.as_bytes().len());
    }
}
