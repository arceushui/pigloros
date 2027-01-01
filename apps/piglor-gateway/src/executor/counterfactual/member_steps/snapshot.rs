//! The reads and Intervention values of one dry run, taken in one guarded step.
//!
//! [`DryRunSnapshotV1`] answers the three read traits the declaration takes, so
//! the dry run can run with no fence held. A read the capture did not make is a
//! store error.

use std::collections::{BTreeMap, BTreeSet};

use pos_conformance::counterfactual::plan::CounterfactualPlanV1;
use pos_core::factual_dependency::BoundFactualNodeV1;
use pos_core::{
    CoreError, CounterfactualDependencyErrorV1, CounterfactualDependencyReadPortV1,
    CounterfactualStoreErrorV1, DependencyEdgeRecordV1, DependencyNodeRecordV1,
    DependencyPageRequestV1, DependencyPageV1, DependencyPagedRowV1, DependencyReadScopeV1, Event,
    EventReadBounds, FactualCutV1, FactualFoldCursorV1, FactualFoldWindowV1, FactualHeadV1,
    FactualNextSegmentV1, FactualOwnerIdV1, FactualPrefixReadPortV1, Hash, PrefixCommitmentEntryV1,
    ReferencedRootV1, SealedPrefixV1, Seq, SeqRange, Timeline, TimelineId, TimelineMeta,
    MAX_DEPENDENCY_PAGE_ROWS_V1,
};
use pos_runtime::counterfactual::host_ports::{fork_ancestry_over, CounterfactualEventReadPortV1};
use pos_time::counterfactual::dependency_graph::{
    DependencyGraphBoundsV1, MAX_DEPENDENCY_GRAPH_EDGES_V1, MAX_DEPENDENCY_GRAPH_NODES_V1,
};
use ulid::Ulid;

use crate::executor::counterfactual::{
    commit::GatewayInterventionValuesV1,
    run::{read_prefix, DeclarationReadPortsV1, StepFailureV1, PREFIX_READ_BOUNDS},
};

/// The pages one paged read made, in order.
type Pages<T> = Vec<(DependencyPageRequestV1, DependencyPageV1<T>)>;

/// The sealed parent prefix through its cut, with each of its captured nodes.
#[derive(Debug)]
struct SealedCaptureV1 {
    commitment: Vec<PrefixCommitmentEntryV1>,
    roots: BTreeMap<Hash, ReferencedRootV1>,
}

/// The owned reads and Intervention values of one dry run.
#[derive(Debug)]
pub struct DryRunSnapshotV1 {
    revocation_epoch: u64,
    fork: TimelineId,
    parent: TimelineId,
    cut: SeqRange,
    cut_tick: u64,
    sealed: Option<SealedCaptureV1>,
    ancestry: Vec<TimelineMeta>,
    prefix: Vec<Event>,
    node_pages: Pages<DependencyNodeRecordV1>,
    edge_pages: Pages<DependencyEdgeRecordV1>,
    event_nodes: BTreeMap<Seq, DependencyNodeRecordV1>,
    digest_nodes: BTreeMap<Hash, BoundFactualNodeV1>,
    step_nodes: BTreeMap<FactualOwnerIdV1, DependencyNodeRecordV1>,
    values: GatewayInterventionValuesV1,
}

/// The most node and edge rows the frontier derivation accepts under `bounds`.
fn row_caps(bounds: DependencyGraphBoundsV1) -> (usize, usize) {
    (
        bounds.max_nodes.min(MAX_DEPENDENCY_GRAPH_NODES_V1),
        bounds.max_edges.min(MAX_DEPENDENCY_GRAPH_EDGES_V1),
    )
}

/// Read the pages of one row kind of `scope`, `limit` rows each, giving each to
/// `keep`, through the last page or the first one after which `keep` stops.
fn walk_pages<T: DependencyPagedRowV1>(
    scope: DependencyReadScopeV1,
    limit: usize,
    read: impl Fn(&DependencyPageRequestV1) -> Result<DependencyPageV1<T>, CounterfactualStoreErrorV1>,
    mut keep: impl FnMut(DependencyPageRequestV1, DependencyPageV1<T>) -> bool,
) -> Result<(), CounterfactualStoreErrorV1> {
    let mut after = None;
    loop {
        let (request, page) = DependencyPageRequestV1::try_new(scope, after, limit)
            .or(Err(CounterfactualDependencyErrorV1::READ_BACK_FAULT))
            .and_then(|request| read(&request).map(|page| (request, page)))?;
        let next = page.next().cloned();
        let wanted = keep(request, page);
        let Some(cursor) = next.filter(|_| wanted) else {
            return Ok(());
        };
        after = Some(cursor);
    }
}

/// The pages of one row kind of `scope`, `limit` rows each, through the last
/// page or the first that passes `cap` rows. The frontier derivation refuses
/// more than `cap` rows, so it asks for no page after that one.
fn scope_pages<T: DependencyPagedRowV1>(
    scope: DependencyReadScopeV1,
    limit: usize,
    cap: usize,
    read: impl Fn(&DependencyPageRequestV1) -> Result<DependencyPageV1<T>, CounterfactualStoreErrorV1>,
) -> Result<Pages<T>, CounterfactualStoreErrorV1> {
    let mut pages = Vec::new();
    let mut rows = 0_usize;
    walk_pages(scope, limit, read, |request, page| {
        rows = rows.saturating_add(page.items().len());
        pages.push((request, page));
        rows <= cap
    })?;
    Ok(pages)
}

/// The page captured for `request`.
fn page_of<T: Clone>(
    pages: &Pages<T>,
    request: &DependencyPageRequestV1,
) -> Result<DependencyPageV1<T>, CounterfactualStoreErrorV1> {
    pages
        .iter()
        .find(|(captured, _)| captured == request)
        .map(|(_, page)| page.clone())
        .ok_or(CounterfactualStoreErrorV1::StorageFailure)
}

/// The digest and owner of each node read from the parent prefix.
#[derive(Debug, Default)]
struct NodeKeysV1 {
    digests: Vec<Hash>,
    owners: BTreeSet<FactualOwnerIdV1>,
}

impl NodeKeysV1 {
    fn add(&mut self, page: &DependencyPageV1<DependencyNodeRecordV1>) {
        for node in page.items() {
            let coordinate = node.coordinate();
            self.digests.push(coordinate.artifact_digest());
            let owner = FactualOwnerIdV1::new(coordinate.owner_id().to_owned());
            self.owners.insert(owner);
        }
    }
}

/// What a capture keeps of the parent prefix through its cut. The frontier
/// derivation reads the pages of an unsealed prefix, and of a sealed one only
/// the roots its edges name, so no page of a sealed prefix is kept.
struct PrefixCaptureV1 {
    sealed: Option<SealedCaptureV1>,
    node_pages: Pages<DependencyNodeRecordV1>,
    edge_pages: Pages<DependencyEdgeRecordV1>,
    keys: NodeKeysV1,
}

/// The node and edge pages of an unsealed prefix, up to the row caps.
fn unsealed_capture<P: DeclarationReadPortsV1 + ?Sized>(
    ports: &P,
    scope: DependencyReadScopeV1,
    bounds: DependencyGraphBoundsV1,
    limit: usize,
) -> Result<PrefixCaptureV1, CounterfactualStoreErrorV1> {
    let (max_nodes, max_edges) = row_caps(bounds);
    let node_pages = scope_pages(scope, limit, max_nodes, |request| {
        ports.read_dependency_nodes(request)
    })?;
    let edge_pages = scope_pages(scope, limit, max_edges, |request| {
        ports.read_dependency_edges(request)
    })?;
    let mut keys = NodeKeysV1::default();
    for (_, page) in &node_pages {
        keys.add(page);
    }
    Ok(PrefixCaptureV1 {
        sealed: None,
        node_pages,
        edge_pages,
        keys,
    })
}

/// The root of every node of a sealed prefix, read `limit` of them at a time.
/// Every node page is read, and no edge page.
fn sealed_capture<P: DeclarationReadPortsV1 + ?Sized>(
    ports: &P,
    (parent, cut_tick): (TimelineId, u64),
    scope: DependencyReadScopeV1,
    commitment: Vec<PrefixCommitmentEntryV1>,
    limit: usize,
) -> Result<PrefixCaptureV1, CounterfactualStoreErrorV1> {
    let mut keys = NodeKeysV1::default();
    let read = |request: &DependencyPageRequestV1| ports.read_dependency_nodes(request);
    walk_pages(scope, limit, read, |_, page| {
        keys.add(&page);
        true
    })?;
    let mut roots = BTreeMap::new();
    for chunk in keys.digests.chunks(limit) {
        let found = ports.read_sealed_prefix(parent, cut_tick, chunk)?;
        let found = found.into_iter().flat_map(|prefix| prefix.roots);
        roots.extend(found.map(|root| (root.node.coordinate().artifact_digest(), root)));
    }
    Ok(PrefixCaptureV1 {
        sealed: Some(SealedCaptureV1 { commitment, roots }),
        node_pages: Vec::new(),
        edge_pages: Vec::new(),
        keys,
    })
}

/// The capture of the parent prefix of `plan`, sealed or not.
fn prefix_capture<P: DeclarationReadPortsV1 + ?Sized>(
    ports: &P,
    plan: &CounterfactualPlanV1,
    bounds: DependencyGraphBoundsV1,
    limit: usize,
) -> Result<PrefixCaptureV1, CounterfactualStoreErrorV1> {
    let parent = TimelineId::from_ulid(Ulid::from_bytes(plan.parent_timeline_id));
    let cut_tick = plan.parent_cut_tick;
    let scope = DependencyReadScopeV1::ParentPrefix {
        timeline: parent,
        through_tick: cut_tick,
    };
    let Some(state) = ports.read_sealed_prefix(parent, cut_tick, &[])? else {
        return unsealed_capture(ports, scope, bounds, limit);
    };
    sealed_capture(ports, (parent, cut_tick), scope, state.commitment, limit)
}

fn not_captured() -> CoreError {
    CoreError::Storage("the dry run snapshot did not capture this read".to_owned())
}

/// The keys the store answered with a node.
fn found<K: Ord, V>(keys: impl IntoIterator<Item = K>, answers: Vec<Option<V>>) -> BTreeMap<K, V> {
    keys.into_iter()
        .zip(answers)
        .filter_map(|(key, answer)| answer.map(|node| (key, node)))
        .collect()
}

impl DryRunSnapshotV1 {
    /// Make every read the dry run of `plan` on `fork` can ask for, and keep
    /// the `values` loaded for it.
    ///
    /// Nodes are asked for by each parent Event, by each artifact digest and
    /// for the last step of each owner of the parent prefix. Of a sealed
    /// prefix every node is asked for and its root kept, and no page is.
    ///
    /// # Errors
    /// The step failure of the first read that fails.
    pub fn capture<P: DeclarationReadPortsV1 + ?Sized>(
        ports: &P,
        plan: &CounterfactualPlanV1,
        fork: TimelineId,
        bounds: DependencyGraphBoundsV1,
        revocation_epoch: u64,
        values: GatewayInterventionValuesV1,
    ) -> Result<Self, StepFailureV1> {
        let limit = MAX_DEPENDENCY_PAGE_ROWS_V1;
        Self::capture_paged(ports, plan, fork, bounds, revocation_epoch, values, limit)
    }

    /// [`Self::capture`] with `limit` rows in each dependency page.
    fn capture_paged<P: DeclarationReadPortsV1 + ?Sized>(
        ports: &P,
        plan: &CounterfactualPlanV1,
        fork: TimelineId,
        bounds: DependencyGraphBoundsV1,
        revocation_epoch: u64,
        values: GatewayInterventionValuesV1,
        limit: usize,
    ) -> Result<Self, StepFailureV1> {
        let parent = TimelineId::from_ulid(Ulid::from_bytes(plan.parent_timeline_id));
        let ancestry = fork_ancestry_over(ports, fork)?;
        let prefix = read_prefix(ports, plan, PREFIX_READ_BOUNDS)?;
        let PrefixCaptureV1 {
            sealed,
            node_pages,
            edge_pages,
            keys: NodeKeysV1 { digests, owners },
        } = prefix_capture(ports, plan, bounds, limit)?;

        let seqs: Vec<Seq> = prefix.iter().map(|event| event.seq).collect();
        let event_answers = ports.nodes_for_committed_events(fork, &seqs)?;
        let event_nodes = found(seqs.iter().copied(), event_answers);

        let digest_answers = ports.nodes_by_digest(fork, &digests)?;
        let digest_nodes = found(digests, digest_answers);

        let step_answers = owners
            .iter()
            .map(|owner| ports.last_step_node(fork, owner))
            .collect::<Result<Vec<_>, _>>()?;
        let step_nodes = found(owners, step_answers);

        Ok(Self {
            revocation_epoch,
            fork,
            parent,
            cut: SeqRange::bounded(Seq::from_u64(1), Seq::from_u64(plan.parent_cut_seq)),
            cut_tick: plan.parent_cut_tick,
            sealed,
            ancestry,
            prefix,
            node_pages,
            edge_pages,
            event_nodes,
            digest_nodes,
            step_nodes,
            values,
        })
    }

    /// The Intervention values loaded for the dry run.
    #[must_use]
    pub const fn values(&self) -> &GatewayInterventionValuesV1 {
        &self.values
    }

    /// The host revocation epoch the guarded read saw.
    #[must_use]
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    /// Factual nodes were captured for the Fork only.
    fn of_fork(&self, timeline: TimelineId) -> Result<(), CoreError> {
        (timeline == self.fork)
            .then_some(())
            .ok_or_else(not_captured)
    }
}

impl CounterfactualEventReadPortV1 for DryRunSnapshotV1 {
    fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
        let meta = self.ancestry.iter().find(|meta| meta.id == id);
        Ok(meta.cloned().map(Timeline::new))
    }

    /// The captured read used the bounds of the declaration, so they are not
    /// applied again.
    fn read_bounded(
        &self,
        timeline: TimelineId,
        range: SeqRange,
        _: EventReadBounds,
    ) -> Result<Vec<Event>, CoreError> {
        (timeline == self.parent && range == self.cut)
            .then(|| self.prefix.clone())
            .ok_or_else(not_captured)
    }
}

impl FactualPrefixReadPortV1 for DryRunSnapshotV1 {
    fn last_committed_factual_tick(&self, _: TimelineId) -> Result<FactualHeadV1, CoreError> {
        Err(not_captured())
    }

    fn cut_tick_at(&self, _: TimelineId, _: Seq) -> Result<FactualCutV1, CoreError> {
        Err(not_captured())
    }

    fn nodes_for_committed_events(
        &self,
        timeline: TimelineId,
        seqs: &[Seq],
    ) -> Result<Vec<Option<DependencyNodeRecordV1>>, CoreError> {
        self.of_fork(timeline)?;
        Ok(seqs
            .iter()
            .map(|seq| self.event_nodes.get(seq).cloned())
            .collect())
    }

    fn nodes_by_digest(
        &self,
        timeline: TimelineId,
        digests: &[Hash],
    ) -> Result<Vec<Option<BoundFactualNodeV1>>, CoreError> {
        self.of_fork(timeline)?;
        Ok(digests
            .iter()
            .map(|digest| self.digest_nodes.get(digest).cloned())
            .collect())
    }

    fn last_step_node(
        &self,
        timeline: TimelineId,
        owner: &FactualOwnerIdV1,
    ) -> Result<Option<DependencyNodeRecordV1>, CoreError> {
        self.of_fork(timeline)?;
        Ok(self.step_nodes.get(owner).cloned())
    }

    fn next_factual_segment(&self, _: TimelineId) -> Result<FactualNextSegmentV1, CoreError> {
        Err(not_captured())
    }

    fn fold_cursor(&self, _: TimelineId) -> Result<Option<FactualFoldCursorV1>, CoreError> {
        Err(not_captured())
    }

    fn fold_window(&self, _: TimelineId, _: Seq, _: Seq) -> Result<FactualFoldWindowV1, CoreError> {
        Err(not_captured())
    }
}

impl CounterfactualDependencyReadPortV1 for DryRunSnapshotV1 {
    fn read_sealed_prefix(
        &self,
        timeline: TimelineId,
        through_tick: u64,
        digests: &[Hash],
    ) -> Result<Option<SealedPrefixV1>, CounterfactualStoreErrorV1> {
        let answer = || {
            self.sealed.as_ref().map(|captured| SealedPrefixV1 {
                commitment: captured.commitment.clone(),
                roots: digests
                    .iter()
                    .filter_map(|digest| captured.roots.get(digest).cloned())
                    .collect(),
            })
        };
        (timeline == self.parent && through_tick == self.cut_tick)
            .then(answer)
            .ok_or(CounterfactualStoreErrorV1::StorageFailure)
    }

    fn read_dependency_nodes(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, CounterfactualStoreErrorV1> {
        page_of(&self.node_pages, request)
    }

    fn read_dependency_edges(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, CounterfactualStoreErrorV1> {
        page_of(&self.edge_pages, request)
    }

    fn count_dependency_edges(
        &self,
        scope: DependencyReadScopeV1,
    ) -> Result<u64, CounterfactualStoreErrorV1> {
        let mut captured = self
            .edge_pages
            .iter()
            .filter(|(request, _)| request.scope() == scope)
            .peekable();
        captured
            .peek()
            .is_some()
            .then(|| captured.map(|(_, page)| page.items().len()).sum::<usize>())
            .and_then(|edges| u64::try_from(edges).ok())
            .ok_or(CounterfactualStoreErrorV1::StorageFailure)
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
