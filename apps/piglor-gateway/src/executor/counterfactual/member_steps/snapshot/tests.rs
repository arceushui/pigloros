use std::sync::{atomic::AtomicBool, Arc};

use pos_core::{
    fork_ancestry, AuthorityTrustRootSealV1, CanonicalBytes, EntityId, ErasureContainmentGateV1,
    EventDraft, EventStore, Kind, RecordedSetCountsV1, MAX_RECORDED_DEPENDENCY_NODES_V1,
    MAX_TICK_DEPENDENCY_NODES_V1,
};
use pos_runtime::{
    LocalScheduledAdmissionHostV1, PluginRegistry, ScheduledAdmissionPortsV1,
    TimelineHistorySegment,
};
use pos_store::memory::MemoryStore;
use pos_store::sqlite::SqliteStore;
use pos_store::StoreConfig;

use super::*;
use crate::executor::counterfactual::{
    claim_records::ClaimRefV1,
    commit::{sources::tests::must, GatewayInterventionValuesV1},
    host_inputs::authority::DeclaredTargetsV1,
    member_fork::ForkedMemberV1,
    member_steps::{
        tests::{consent, registry, Lab, BOUNDS, EPOCH},
        MemberStepsV1,
    },
    plan_rebuild::RebuiltMemberV1,
    run::{FailureAnswerV1, FailureCodeV1},
};

const INPUT_EVENT: &str = "agent.run.input";

/// A store with a factual history recorded by the Driver, and a Fork at its
/// head.
struct History<S> {
    store: S,
    gate: Arc<ErasureContainmentGateV1>,
    root: TimelineId,
    cut: Seq,
    fork: TimelineId,
    plan: CounterfactualPlanV1,
    values: GatewayInterventionValuesV1,
}

trait RecordingStore: EventStore + ScheduledAdmissionPortsV1 + DeclarationReadPortsV1 {}

impl<S: EventStore + ScheduledAdmissionPortsV1 + DeclarationReadPortsV1> RecordingStore for S {}

fn run_pass<S: RecordingStore>(store: &mut S, registry: &mut PluginRegistry, root: TimelineId) {
    let seal = AuthorityTrustRootSealV1::for_composition_root();
    let host = must(LocalScheduledAdmissionHostV1::shared(&seal));
    let revisions = must(host.observe(registry, store, root));
    let events = must(store.read(root, SeqRange::all()));
    let ancestry = must(fork_ancestry(store, root));
    let through = must(store.logical_head(root));
    let drafts = must(registry.step_all_anchored_with_events(root, &ancestry, through, &events));
    assert!(!drafts.is_empty());
    let head = must(store.logical_head(root));
    must(host.admit(registry, store, revisions, head, 0));
}

fn restored<S: RecordingStore>(history: &History<S>) -> PluginRegistry {
    let mut registry = registry(&history.gate, &[INPUT_EVENT]);
    let range = SeqRange::bounded(Seq::from_u64(1), history.cut);
    let events = must(history.store.read(history.root, range));
    let segment = TimelineHistorySegment::new(history.root, history.cut);
    must(registry.restore_driver_state(&[segment], &events));
    registry
}

fn history<S: RecordingStore>(store: S) -> History<S> {
    history_with(store, |_, _| {})
}

/// [`history`], with `between` run on the root between its two recorded passes.
fn history_with<S: RecordingStore>(
    mut store: S,
    between: impl FnOnce(&mut S, TimelineId),
) -> History<S> {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    must(store.bind_erasure_gate(Arc::clone(&gate)));
    let root = must(store.create_timeline("factual")).id();
    let input = EventDraft::new(
        EntityId::from_ulid(Ulid::from(20_u128)),
        Kind::new(INPUT_EVENT),
        CanonicalBytes::from_static(b"input"),
    );
    must(store.append(root, &[input]));
    let mut recording = registry(&gate, &[INPUT_EVENT]);
    run_pass(&mut store, &mut recording, root);
    between(&mut store, root);
    run_pass(&mut store, &mut recording, root);
    let head = must(store.last_committed_factual_tick(root));

    let mut forking = registry(&gate, &[INPUT_EVENT]);
    let range = SeqRange::bounded(Seq::from_u64(1), head.last_seq);
    let events = must(store.read(root, range));
    let segment = TimelineHistorySegment::new(root, head.last_seq);
    must(forking.restore_driver_state(&[segment], &events));
    let child = forking.fork_restored_timeline(&mut store, root, head.last_seq, "fork");
    let fork = must(child).id();

    let mut lab = Lab::new(StoreConfig::Memory);
    let values = must(GatewayInterventionValuesV1::load(
        &mut lab.fixture.sources.host,
        lab.fixture.entity,
        &lab.fixture.committed.claim,
    ));
    let mut plan = lab.forked.rebuilt.plan;
    plan.parent_timeline_id = root.inner().to_bytes();
    plan.parent_cut_seq = head.last_seq.as_u64();
    plan.parent_cut_tick = head.tick;
    plan.first_tick = head.tick + 1;
    plan.horizon_tick = head.tick + 3;
    for intervention in &mut plan.interventions {
        intervention.effective_tick = head.tick + 1;
    }
    plan.plan_digest = must(plan.digest());
    History {
        store,
        gate,
        root,
        cut: head.last_seq,
        fork,
        plan,
        values,
    }
}

fn capture<S: RecordingStore>(history: &History<S>) -> DryRunSnapshotV1 {
    must(DryRunSnapshotV1::capture(
        &history.store,
        &history.plan,
        history.fork,
        BOUNDS,
        EPOCH,
        history.values.clone(),
    ))
}

fn scope<S>(history: &History<S>) -> DependencyReadScopeV1 {
    DependencyReadScopeV1::ParentPrefix {
        timeline: history.root,
        through_tick: history.plan.parent_cut_tick,
    }
}

fn first_page(scope: DependencyReadScopeV1, limit: usize) -> DependencyPageRequestV1 {
    must(DependencyPageRequestV1::try_new(scope, None, limit))
}

fn assert_events_and_pages<S: RecordingStore>(history: &History<S>) {
    let snapshot = capture(history);
    let store = &history.store;
    let timeline = must(snapshot.get_timeline(history.fork));
    let stored = must(EventStore::get_timeline(store, history.fork));
    assert_eq!(
        timeline.map(|found| found.meta),
        stored.map(|found| found.meta)
    );
    let root = must(snapshot.get_timeline(history.root));
    assert_eq!(root.map(|found| found.meta.id), Some(history.root));
    let unknown = TimelineId::from_ulid(Ulid::from(99_u128));
    assert_eq!(must(snapshot.get_timeline(unknown)), None);

    let range = SeqRange::bounded(Seq::from_u64(1), history.cut);
    let events = must(snapshot.read_bounded(history.root, range, PREFIX_READ_BOUNDS));
    let stored = must(EventStore::read(store, history.root, range));
    assert!(!events.is_empty());
    assert_eq!(events, stored);

    let request = first_page(scope(history), MAX_DEPENDENCY_PAGE_ROWS_V1);
    let nodes = must(snapshot.read_dependency_nodes(&request));
    assert!(!nodes.items().is_empty());
    assert_eq!(nodes, must(store.read_dependency_nodes(&request)));
    let edges = must(snapshot.read_dependency_edges(&request));
    assert_eq!(edges, must(store.read_dependency_edges(&request)));

    let other = first_page(scope(history), 1);
    let missing = Err(CounterfactualStoreErrorV1::StorageFailure);
    assert_eq!(snapshot.read_dependency_nodes(&other), missing);
    assert_eq!(
        snapshot.read_dependency_edges(&other).map(drop),
        Err(CounterfactualStoreErrorV1::StorageFailure)
    );
}

fn assert_factual_nodes<S: RecordingStore>(history: &History<S>) {
    let snapshot = capture(history);
    let store = &history.store;
    let fork = history.fork;
    let seqs: Vec<Seq> = (1..=history.cut.as_u64() + 1).map(Seq::from_u64).collect();
    let by_event = must(snapshot.nodes_for_committed_events(fork, &seqs));
    assert!(by_event.iter().any(Option::is_some));
    assert_eq!(
        by_event,
        must(store.nodes_for_committed_events(fork, &seqs))
    );

    let request = first_page(scope(history), MAX_DEPENDENCY_PAGE_ROWS_V1);
    let page = must(store.read_dependency_nodes(&request));
    let mut digests: Vec<Hash> = page
        .items()
        .iter()
        .map(|node| node.coordinate().artifact_digest())
        .collect();
    digests.push(Hash::from_bytes([9; 32]));
    let by_digest = must(snapshot.nodes_by_digest(fork, &digests));
    assert!(by_digest.iter().any(Option::is_some));
    assert_eq!(by_digest, must(store.nodes_by_digest(fork, &digests)));

    let mut owners: Vec<FactualOwnerIdV1> = page
        .items()
        .iter()
        .map(|node| FactualOwnerIdV1::new(node.coordinate().owner_id().to_owned()))
        .collect();
    owners.push(FactualOwnerIdV1::new("nobody".to_owned()));
    let mut steps = 0;
    for owner in &owners {
        let node = must(snapshot.last_step_node(fork, owner));
        steps += usize::from(node.is_some());
        assert_eq!(node, must(store.last_step_node(fork, owner)));
    }
    assert!(steps > 0);
}

/// Every read the capture did not make is refused.
fn assert_uncaptured<S: RecordingStore>(history: &History<S>) {
    let snapshot = capture(history);
    let (root, fork, cut) = (history.root, history.fork, history.cut);
    let range = SeqRange::bounded(Seq::from_u64(1), cut);
    let owner = FactualOwnerIdV1::new("nobody".to_owned());
    let refused = [
        snapshot
            .read_bounded(fork, range, PREFIX_READ_BOUNDS)
            .map(drop),
        snapshot
            .read_bounded(root, SeqRange::all(), PREFIX_READ_BOUNDS)
            .map(drop),
        snapshot.nodes_for_committed_events(root, &[cut]).map(drop),
        snapshot.nodes_by_digest(root, &[]).map(drop),
        snapshot.last_step_node(root, &owner).map(drop),
        snapshot.last_committed_factual_tick(fork).map(drop),
        snapshot.cut_tick_at(root, cut).map(drop),
        snapshot.next_factual_segment(fork).map(drop),
        snapshot.fold_cursor(fork).map(drop),
        snapshot.fold_window(fork, Seq::ZERO, cut).map(drop),
    ];
    let expected = not_captured().to_string();
    for answer in refused {
        assert_eq!(
            answer.map_err(|error| error.to_string()),
            Err(expected.clone())
        );
    }
}

/// The dry run over the snapshot is the dry run over the store. Answers
/// whether its frontier is over a sealed prefix.
fn assert_same_dry_run<S: RecordingStore>(history: &History<S>) -> bool {
    let lab = Lab::new(StoreConfig::Memory);
    let forked = ForkedMemberV1 {
        timeline_id: history.fork,
        rebuilt: RebuiltMemberV1 {
            plan: history.plan.clone(),
            ..lab.forked.rebuilt.clone()
        },
    };
    let steps = MemberStepsV1 {
        claim: ClaimRefV1 {
            claim_event_id: lab.fixture.committed.claim_event_id,
            entity: lab.fixture.entity,
            record: &lab.fixture.committed.claim,
        },
        member: 0,
        forked: &forked,
        inputs: &lab.inputs,
        replay_claim: &lab.replay_claim,
    };
    let mut registry = restored(history).with_consent_gate(consent());
    let targets = DeclaredTargetsV1::new(
        registry
            .declared_intervention_targets()
            .into_iter()
            .map(|target| (target.target_schema_id, target.target_field)),
    );
    let direct = steps.with_execution(EPOCH, &targets, &history.values, |execution| {
        let abandoned = AtomicBool::new(false);
        execution.declare(&history.store, &mut registry, &history.values, &abandoned)
    });
    let snapshot = capture(history);
    let mut replaying = restored(history).with_consent_gate(consent());
    let replayed = steps.declare(&snapshot, &mut replaying, &AtomicBool::new(false));
    assert_eq!(replayed, direct);
    let declared = must(replayed);
    assert_eq!(
        declared.derivation.frontier.global_frontier_tick,
        history.plan.first_tick
    );
    declared.derivation.frontier.sealed_prefix
}

fn assert_snapshot<S: RecordingStore>(store: S) {
    let history = history(store);
    assert_events_and_pages(&history);
    assert_factual_nodes(&history);
    assert_uncaptured(&history);
    assert!(!assert_same_dry_run(&history));
}

/// Node counts that leave the open factual set no room for one more Tick.
const fn full_set() -> RecordedSetCountsV1 {
    RecordedSetCountsV1 {
        nodes: MAX_RECORDED_DEPENDENCY_NODES_V1 - MAX_TICK_DEPENDENCY_NODES_V1 + 1,
        edges: 0,
        inputs: 0,
    }
}

/// The snapshot of a sealed prefix answers as its store, and the dry run over
/// either derives the frontier over that sealed prefix.
fn assert_sealed_snapshot<S: RecordingStore>(history: &History<S>) {
    let snapshot = capture(history);
    let (root, cut) = (history.root, history.plan.parent_cut_tick);
    let request = first_page(scope(history), MAX_DEPENDENCY_PAGE_ROWS_V1);
    let page = must(history.store.read_dependency_nodes(&request));
    let digests: Vec<Hash> = page
        .items()
        .iter()
        .map(|node| node.coordinate().artifact_digest())
        .collect();
    let stored = must(history.store.read_sealed_prefix(root, cut, &digests));
    assert!(stored.is_some());
    assert_eq!(
        must(snapshot.read_sealed_prefix(root, cut, &digests)),
        stored
    );
    let refused = Err(CounterfactualStoreErrorV1::StorageFailure);
    assert_eq!(snapshot.read_sealed_prefix(root, 0, &digests), refused);
    assert_eq!(
        snapshot.read_sealed_prefix(history.fork, cut, &digests),
        refused
    );
    assert!(assert_same_dry_run(history));
}

#[test]
fn a_snapshot_of_a_sealed_prefix_gives_the_dry_run_of_its_store() {
    let memory = history_with(MemoryStore::new(), |store, root| {
        store.fill_factual_set_for_test(root, full_set());
    });
    assert_sealed_snapshot(&memory);
    let sqlite = history_with(must(SqliteStore::open_in_memory()), |store, root| {
        must(store.fill_factual_set_for_test(root, full_set()));
    });
    assert_sealed_snapshot(&sqlite);
}

/// A sealed prefix is captured whole although it holds more nodes than the
/// bounds take, and no page of it is kept.
#[test]
fn a_capture_of_a_sealed_prefix_keeps_the_roots_and_no_page() {
    let history = history_with(MemoryStore::new(), |store, root| {
        store.fill_factual_set_for_test(root, full_set());
    });
    let (root, cut, fork) = (history.root, history.plan.parent_cut_tick, history.fork);
    let request = first_page(scope(&history), MAX_DEPENDENCY_PAGE_ROWS_V1);
    let page = must(history.store.read_dependency_nodes(&request));
    let digests: Vec<Hash> = page
        .items()
        .iter()
        .map(|node| node.coordinate().artifact_digest())
        .collect();
    assert!(digests.len() > 1);

    let bounds = DependencyGraphBoundsV1 {
        max_nodes: 1,
        max_edges: 0,
    };
    let captured = must(DryRunSnapshotV1::capture_paged(
        &history.store,
        &history.plan,
        fork,
        bounds,
        EPOCH,
        history.values.clone(),
        1,
    ));
    assert!(captured.node_pages.is_empty());
    assert!(captured.edge_pages.is_empty());
    let stored = must(history.store.read_sealed_prefix(root, cut, &digests));
    assert_eq!(
        must(captured.read_sealed_prefix(root, cut, &digests)),
        stored
    );
    assert_eq!(
        must(captured.nodes_by_digest(fork, &digests)),
        must(history.store.nodes_by_digest(fork, &digests))
    );
    for node in page.items() {
        let owner = FactualOwnerIdV1::new(node.coordinate().owner_id().to_owned());
        assert_eq!(
            must(captured.last_step_node(fork, &owner)),
            must(history.store.last_step_node(fork, &owner))
        );
    }

    let port = Faulty {
        store: &history.store,
        fails: "node pages",
    };
    let values = history.values.clone();
    let failed = DryRunSnapshotV1::capture(&port, &history.plan, fork, BOUNDS, EPOCH, values);
    assert_eq!(failed.map(drop), Err(retried_read()));
}

#[test]
fn a_snapshot_answers_as_the_store_it_was_read_from() {
    assert_snapshot(MemoryStore::new());
}

#[test]
fn a_snapshot_answers_as_the_sqlite_store_it_was_read_from() {
    assert_snapshot(must(SqliteStore::open_in_memory()));
}

#[test]
fn the_paged_read_stops_after_the_page_that_passes_the_cap() {
    let history = history(MemoryStore::new());
    let store = &history.store;
    let read = |request: &DependencyPageRequestV1| store.read_dependency_nodes(request);
    let whole = must(scope_pages(
        scope(&history),
        MAX_DEPENDENCY_PAGE_ROWS_V1,
        usize::MAX,
        read,
    ));
    assert_eq!(whole.len(), 1);
    let total: usize = whole.iter().map(|(_, page)| page.items().len()).sum();
    assert!(total > 2);
    for cap in [0, 1, 2] {
        let pages = must(scope_pages(scope(&history), 1, cap, read));
        assert_eq!(pages.len(), cap + 1);
    }
    let all = must(scope_pages(scope(&history), 1, usize::MAX, read));
    let rows: usize = all.iter().map(|(_, page)| page.items().len()).sum();
    assert_eq!(rows, total);
    let refused = scope_pages(scope(&history), 0, usize::MAX, read);
    assert_eq!(
        refused.map(drop),
        Err(CounterfactualDependencyErrorV1::READ_BACK_FAULT)
    );
}

#[test]
fn the_row_caps_never_pass_the_graph_ceilings() {
    let oversized = DependencyGraphBoundsV1 {
        max_nodes: usize::MAX,
        max_edges: usize::MAX,
    };
    let ceilings = (MAX_DEPENDENCY_GRAPH_NODES_V1, MAX_DEPENDENCY_GRAPH_EDGES_V1);
    assert_eq!(row_caps(oversized), ceilings);
    let small = DependencyGraphBoundsV1 {
        max_nodes: 3,
        max_edges: 4,
    };
    assert_eq!(row_caps(small), (3, 4));
}

fn row_count<T: DependencyPagedRowV1>(pages: &Pages<T>) -> usize {
    pages.iter().map(|(_, page)| page.items().len()).sum()
}

#[test]
fn a_capture_pages_each_row_kind_up_to_its_bound() {
    let history = history(MemoryStore::new());
    let paged = |bounds| {
        must(DryRunSnapshotV1::capture_paged(
            &history.store,
            &history.plan,
            history.fork,
            bounds,
            EPOCH,
            history.values.clone(),
            1,
        ))
    };
    let whole = capture(&history);
    let (nodes, edges) = (row_count(&whole.node_pages), row_count(&whole.edge_pages));
    assert!(nodes > 1);
    assert!(edges > 1);
    let all = paged(BOUNDS);
    assert_eq!(row_count(&all.node_pages), nodes);
    assert_eq!(row_count(&all.edge_pages), edges);
    let capped = paged(DependencyGraphBoundsV1 {
        max_nodes: 1,
        max_edges: 0,
    });
    assert_eq!(capped.node_pages.len(), 2);
    assert_eq!(capped.edge_pages.len(), 1);
}

/// The store, failing the one read `fails` names.
struct Faulty<'a> {
    store: &'a MemoryStore,
    fails: &'static str,
}

impl Faulty<'_> {
    fn core(&self, read: &str) -> Result<(), CoreError> {
        (self.fails != read)
            .then_some(())
            .ok_or_else(|| CoreError::Storage(read.to_owned()))
    }

    fn stored(&self, read: &str) -> Result<(), CounterfactualStoreErrorV1> {
        (self.fails != read)
            .then_some(())
            .ok_or(CounterfactualStoreErrorV1::StorageFailure)
    }
}

impl CounterfactualEventReadPortV1 for Faulty<'_> {
    fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
        self.core("timeline")
            .and_then(|()| EventStore::get_timeline(self.store, id))
    }

    fn read_bounded(
        &self,
        timeline: TimelineId,
        range: SeqRange,
        bounds: EventReadBounds,
    ) -> Result<Vec<Event>, CoreError> {
        self.core("prefix")
            .and_then(|()| EventStore::read_bounded(self.store, timeline, range, bounds))
    }
}

impl FactualPrefixReadPortV1 for Faulty<'_> {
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
        self.core("event nodes")
            .and_then(|()| self.store.nodes_for_committed_events(timeline, seqs))
    }

    fn nodes_by_digest(
        &self,
        timeline: TimelineId,
        digests: &[Hash],
    ) -> Result<Vec<Option<BoundFactualNodeV1>>, CoreError> {
        self.core("digest nodes")
            .and_then(|()| self.store.nodes_by_digest(timeline, digests))
    }

    fn last_step_node(
        &self,
        timeline: TimelineId,
        owner: &FactualOwnerIdV1,
    ) -> Result<Option<DependencyNodeRecordV1>, CoreError> {
        self.core("step nodes")
            .and_then(|()| self.store.last_step_node(timeline, owner))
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

impl CounterfactualDependencyReadPortV1 for Faulty<'_> {
    fn read_sealed_prefix(
        &self,
        timeline: pos_core::TimelineId,
        through_tick: u64,
        digests: &[pos_core::Hash],
    ) -> Result<Option<pos_core::SealedPrefixV1>, CounterfactualStoreErrorV1> {
        self.stored("sealed prefix").and_then(|()| {
            self.store
                .read_sealed_prefix(timeline, through_tick, digests)
        })
    }

    fn read_dependency_nodes(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, CounterfactualStoreErrorV1> {
        self.stored("node pages")
            .and_then(|()| self.store.read_dependency_nodes(request))
    }

    fn read_dependency_edges(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, CounterfactualStoreErrorV1> {
        self.stored("edge pages")
            .and_then(|()| self.store.read_dependency_edges(request))
    }

    fn count_dependency_edges(
        &self,
        scope: pos_core::DependencyReadScopeV1,
    ) -> Result<u64, CounterfactualStoreErrorV1> {
        self.stored("edge pages")
            .and_then(|()| self.store.count_dependency_edges(scope))
    }
}

/// The step failure of a dependency read the store failed.
const fn retried_read() -> StepFailureV1 {
    StepFailureV1::Retry {
        then: FailureAnswerV1::Code {
            code: FailureCodeV1::TemporarilyUnavailable,
            retryable: true,
        },
    }
}

#[test]
fn a_failed_read_fails_the_capture_with_its_cause() {
    let history = history(MemoryStore::new());
    let retried = retried_read();
    let core = |read: &str| StepFailureV1::from(CoreError::Storage(read.to_owned()));
    let cases = [
        ("timeline", core("timeline")),
        ("prefix", core("prefix")),
        ("node pages", retried),
        ("edge pages", retried),
        ("sealed prefix", retried),
        ("event nodes", core("event nodes")),
        ("digest nodes", core("digest nodes")),
        ("step nodes", core("step nodes")),
    ];
    for (fails, expected) in cases {
        let port = Faulty {
            store: &history.store,
            fails,
        };
        let values = history.values.clone();
        let captured =
            DryRunSnapshotV1::capture(&port, &history.plan, history.fork, BOUNDS, EPOCH, values);
        assert_eq!(captured.map(drop), Err(expected), "{fails}");
    }
}

#[test]
fn a_capture_counts_the_edges_of_a_captured_scope_only() {
    let history = history(MemoryStore::new());
    let snapshot = capture(&history);
    let captured = must(u64::try_from(row_count(&snapshot.edge_pages)));
    assert!(captured > 0);
    assert_eq!(
        snapshot.count_dependency_edges(scope(&history)),
        Ok(captured)
    );
    assert_eq!(
        history.store.count_dependency_edges(scope(&history)),
        Ok(captured)
    );
    let uncaptured = DependencyReadScopeV1::ParentPrefix {
        timeline: history.root,
        through_tick: 0,
    };
    assert_eq!(
        snapshot.count_dependency_edges(uncaptured),
        Err(CounterfactualStoreErrorV1::StorageFailure)
    );
}
