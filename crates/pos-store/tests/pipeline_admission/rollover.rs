//! Dependency-set rollover, the same on `MemoryStore` and `SqliteStore`: the
//! next segment opens when the open one has no room for one more Tick.
//!
//! The expected seals, frontiers and chain rows are built here from the public
//! digests alone, so both stores are held to the same bytes.

use std::error::Error;
use std::path::PathBuf;

use pos_core::counterfactual_store::test_fixtures::{FactualSegmentRowsV1, SeededFactualTickV1};
use pos_core::{
    factual_record_chain_digest_v1, ErasureLifecycleV1, SegmentFoldBindingV1, SegmentFrontierV1,
    SegmentSealV1, TimelineMeta, TimelineMode,
};
use pos_store::factual_segment_plan::SegmentRolloverV1;
use tempfile::TempDir;

use super::*;
use crate::failing_keys::{fails_whole, KeyedStoreV1};

mod closure;
mod steps;

/// The fewest recorded nodes that leave no room for one more Tick.
const FULL_NODES: usize = MAX_RECORDED_DEPENDENCY_NODES_V1 - MAX_TICK_DEPENDENCY_NODES_V1 + 1;

/// The counts of `nodes` nodes with no edge and no input.
const fn nodes_only(nodes: usize) -> RecordedSetCountsV1 {
    RecordedSetCountsV1 {
        nodes,
        edges: 0,
        inputs: 0,
    }
}

/// The counts of a segment a test filled and that holds no edge.
const FULL: RecordedSetCountsV1 = nodes_only(FULL_NODES);

const INVALID: PipelineOutcomeV1 = PipelineOutcomeV1::InvalidDependencyDeclaration;

/// A store whose open segment a test can fill and whose segment rows it can
/// read.
trait Segmented {
    type Store: Harness + KeyedStoreV1;

    fn new(clock: &TestClock) -> Self;

    fn store(&mut self) -> &mut Self::Store;

    /// The segment rows the store serves.
    fn held(store: &Self::Store, timeline: TimelineId) -> Result<FactualSegmentRowsV1, CoreError>;

    /// The number of seals, frontiers and chain rows kept, read past every
    /// fence.
    fn kept(&self, timeline: TimelineId) -> [usize; 3];

    /// Count `nodes` more in the open segment, as if its Ticks recorded them.
    fn add_nodes(&mut self, timeline: TimelineId, nodes: usize);

    /// Turn rollover off, as a host that opens the store so does.
    fn turn_rollover_off(&mut self);
}

struct MemoryBackend(MemoryStore);

impl Segmented for MemoryBackend {
    type Store = MemoryStore;

    fn new(clock: &TestClock) -> Self {
        Self(MemoryStore::with_clock(Box::new(clock.clone())))
    }

    fn store(&mut self) -> &mut MemoryStore {
        &mut self.0
    }

    fn held(store: &MemoryStore, timeline: TimelineId) -> Result<FactualSegmentRowsV1, CoreError> {
        store.factual_segment_rows_for_test(timeline)
    }

    fn kept(&self, timeline: TimelineId) -> [usize; 3] {
        self.0.segment_row_counts(timeline)
    }

    fn add_nodes(&mut self, timeline: TimelineId, nodes: usize) {
        let counts = nodes_only(nodes);
        self.0.fill_factual_set_for_test(timeline, counts);
    }

    fn turn_rollover_off(&mut self) {
        self.0 = std::mem::take(&mut self.0).with_segment_rollover(SegmentRolloverV1::Off);
    }
}

struct SqliteBackend {
    path: PathBuf,
    store: SqliteStore,
    _directory: TempDir,
}

impl Segmented for SqliteBackend {
    type Store = SqliteStore;

    fn new(clock: &TestClock) -> Self {
        let directory = ok(tempdir());
        let path = directory.path().join("rollover.db");
        let store = ok(SqliteStore::open_with_clock(
            path.to_str().unwrap_or_default(),
            Box::new(clock.clone()),
        ));
        Self {
            path,
            store,
            _directory: directory,
        }
    }

    fn store(&mut self) -> &mut SqliteStore {
        &mut self.store
    }

    fn held(store: &SqliteStore, timeline: TimelineId) -> Result<FactualSegmentRowsV1, CoreError> {
        store.factual_segment_rows_for_test(timeline)
    }

    fn kept(&self, timeline: TimelineId) -> [usize; 3] {
        let connection = ok(rusqlite::Connection::open(&self.path));
        ["segment_seals", "segment_frontiers", "record_chain"].map(|table| {
            let sql = format!(
                "SELECT count(*) FROM counterfactual_dependency_{table} WHERE timeline_id = ?1"
            );
            let count: i64 =
                ok(connection.query_row(&sql, [timeline.to_string()], |row| row.get(0)));
            ok(usize::try_from(count))
        })
    }

    fn add_nodes(&mut self, timeline: TimelineId, nodes: usize) {
        let counts = nodes_only(nodes);
        ok(self.store.fill_factual_set_for_test(timeline, counts));
    }

    fn turn_rollover_off(&mut self) {
        let spare = ok(SqliteStore::open_in_memory());
        let store = std::mem::replace(&mut self.store, spare);
        self.store = store.with_segment_rollover(SegmentRolloverV1::Off);
    }
}

/// Fill the open segment until it has no room for one more Tick, less `short`
/// nodes.
fn fill<B: Segmented>(backend: &mut B, timeline: TimelineId, short: usize) {
    let recorded = ok(backend.store().next_factual_segment(timeline))
        .open_counts
        .nodes;
    backend.add_nodes(timeline, FULL_NODES - short - recorded);
}

/// The fixture of a new Timeline of `meta`, which `SQLite` creates only behind
/// a bound gate when it is owned.
fn prepare_meta(store: &mut dyn Harness, meta: TimelineMeta) -> Fixture {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    ok(store.bind_erasure_gate(Arc::clone(&gate)));
    let timeline = ok(store.create_timeline_with_meta(meta)).id();
    secured(store, timeline, gate)
}

/// A root Timeline with the same ID in every store, so that both stores build
/// the same digests.
fn prepare_fixed(store: &mut dyn Harness) -> Fixture {
    let meta = TimelineMeta {
        id: timeline_id(900),
        mode: TimelineMode::Live,
        name: Some("rollover".to_owned()),
        owner: None,
        fork_point: None,
    };
    prepare_meta(store, meta)
}

/// The first attempt of a Timeline: one Event, so that the fence budget lasts.
fn start(fixture: &Fixture) -> Attempt {
    Attempt {
        drafts: drafts(&[b"one"]),
        ..attempt(fixture, 1, 0)
    }
}

/// The attempt after `previous` on a Timeline whose head is `head`.
fn next(previous: &Attempt, head: u64) -> Attempt {
    let key = ok(u8::try_from(previous.tick + 1));
    attempt_after(previous, key, head)
}

/// The declaration of `shape` for `attempt` in the segment `segment`.
fn declared_in(
    attempt: &Attempt,
    segment: FactualSegmentBindingV1,
    shape: &FactualTickShapeV1,
) -> FactualTickDependenciesV1 {
    let context = FactualTickContextV1 {
        timeline_id: attempt.timeline,
        tick: attempt.tick,
        attempt_id: ok(PipelineAttemptIdV1::try_new([attempt.key; 16])),
        evidence_digest: hash(60),
        authority_grant: hash(1),
        segment,
    };
    ok(assemble_factual_tick(&context, shape))
}

fn human_in(attempt: &Attempt, segment: FactualSegmentBindingV1) -> FactualTickDependenciesV1 {
    declared_in(
        attempt,
        segment,
        &FactualTickShapeV1::Human(attempt.drafts.clone()),
    )
}

/// A scheduled declaration with the fold part the store reads, whose Driver
/// also consumes `extra`.
fn folded_in(
    store: &dyn Harness,
    attempt: &Attempt,
    segment: FactualSegmentBindingV1,
    extra: Vec<FactualInputV1>,
) -> FactualTickDependenciesV1 {
    let source = fold_source(store, attempt.timeline, attempt.observed_through);
    let mut shape = scheduled_shape_of(&attempt.drafts, hash(61), Vec::new(), extra);
    if let FactualTickShapeV1::Scheduled(tick) = &mut shape {
        tick.fold = Some(Box::new(source));
    }
    declared_in(attempt, segment, &shape)
}

/// What the store must hold after the Ticks a test commits.
struct Model {
    timeline: TimelineId,
    /// The frontier that opened the open segment.
    frontier: Option<SegmentFrontierV1>,
    first_tick: u64,
    /// The first chained Tick of the open segment and the latest chain digest.
    chain: Option<(u64, Hash)>,
    rows: FactualSegmentRowsV1,
}

impl Model {
    fn new(timeline: TimelineId, first_tick: u64) -> Self {
        Self {
            timeline,
            frontier: None,
            first_tick,
            chain: None,
            rows: FactualSegmentRowsV1::default(),
        }
    }

    fn binding(&self) -> FactualSegmentBindingV1 {
        let opened = self.frontier.map(|frontier| frontier.binding());
        opened.unwrap_or(FactualSegmentBindingV1::FIRST)
    }

    /// The chain row of a committed Tick.
    fn chain(&mut self, tick: u64, declaration: &FactualTickDependenciesV1) {
        let opening = self.binding().opening_frontier_digest;
        let (from, previous) = self.chain.unwrap_or((tick, opening));
        let dependencies = declaration.digest();
        let digest = factual_record_chain_digest_v1(self.timeline, tick, previous, dependencies);
        self.rows.chain.push((tick, dependencies, digest));
        self.chain = Some((from, digest));
    }

    /// The seal and frontier due after the Tick `last` of a segment that holds
    /// `counts`.
    fn boundary(
        &self,
        last: u64,
        counts: RecordedSetCountsV1,
        fold: SegmentFoldBindingV1,
    ) -> (SegmentSealV1, SegmentFrontierV1) {
        let index = self.binding().index;
        let previous_seal = self.frontier.map(|frontier| frontier.previous_seal_digest);
        let seal = SegmentSealV1 {
            timeline_id: self.timeline,
            segment_index: index,
            first_tick: self.first_tick,
            last_tick: last,
            counts,
            chain_from_tick: self.chain.map_or(last + 1, |(from, _)| from),
            record_chain_digest: self.chain.map_or_else(Hash::zero, |(_, latest)| latest),
            opening_frontier_digest: self.binding().opening_frontier_digest,
            previous_seal_digest: previous_seal.unwrap_or_else(Hash::zero),
        };
        let frontier = SegmentFrontierV1 {
            timeline_id: self.timeline,
            segment_index: index + 1,
            opening_tick: last + 1,
            previous_seal_digest: seal.digest(),
            fold,
            previous_counts: counts,
        };
        (seal, frontier)
    }

    fn open(&mut self, seal: &SegmentSealV1, frontier: SegmentFrontierV1) {
        self.rows.seals.push((*seal, seal.digest()));
        let stored = (frontier.encode(), frontier.digest());
        self.rows.frontiers.push(stored);
        self.first_tick = frontier.opening_tick;
        self.chain = None;
        self.frontier = Some(frontier);
    }
}

/// Commit a Tick of the open segment and record it in the model.
fn commit_in<B: Segmented>(
    backend: &mut B,
    model: &mut Model,
    attempt: &Attempt,
    declaration: FactualTickDependenciesV1,
) {
    model.chain(attempt.tick, &declaration);
    commit_declared(backend.store(), attempt, declaration);
    assert_eq!(ok(B::held(backend.store(), model.timeline)), model.rows);
}

/// A new Timeline with its first Tick, a human one, committed.
fn started<B: Segmented>(backend: &mut B) -> (Fixture, Attempt, Model) {
    let fixture = prepare_fixed(backend.store());
    let first = start(&fixture);
    let mut model = Model::new(fixture.timeline, 1);
    let declaration = human_in(&first, FactualSegmentBindingV1::FIRST);
    commit_in(backend, &mut model, &first, declaration);
    (fixture, first, model)
}

/// Fill the open segment and commit a human Tick that opens the next one.
fn roll_over<B: Segmented>(backend: &mut B, model: &mut Model, attempt: &Attempt) {
    fill(backend, model.timeline, 0);
    let boundary = model.boundary(attempt.tick - 1, FULL, SegmentFoldBindingV1::NONE);
    let declaration = human_in(attempt, boundary.1.binding());
    model.open(&boundary.0, boundary.1);
    commit_in(backend, model, attempt, declaration);
}

/// Without rollover the open segment is the bound: a segment after the first
/// takes its Ticks, and once it is full a Tick is exhausted and none opens the
/// next one.
fn without_rollover_the_open_segment_is_the_bound<B: Segmented>() {
    let clock = TestClock::at(1_000);
    let mut backend = B::new(&clock);
    let (fixture, first, mut model) = started(&mut backend);
    let second = next(&first, 1);
    roll_over(&mut backend, &mut model, &second);
    backend.turn_rollover_off();

    // Segment 0 is full, and segment 1 counts alone.
    let third = next(&second, 2);
    fill(&mut backend, fixture.timeline, 1);
    let declaration = human_in(&third, model.binding());
    commit_in(&mut backend, &mut model, &third, declaration);

    // One more node is past the segment's cap itself.
    let room = MAX_RECORDED_DEPENDENCY_NODES_V1 - FULL_NODES;
    backend.add_nodes(fixture.timeline, room);
    let fourth = next(&third, 3);
    let declaration = human_in(&fourth, model.binding());
    assert_refused(
        "rollover",
        "off and full",
        backend.store(),
        &fourth,
        declaration,
        &PipelineOutcomeV1::DependencySetExhausted,
    );
    let due = model.boundary(fourth.tick - 1, FULL, SegmentFoldBindingV1::NONE);
    refused_in(&mut backend, &fourth, due.1.binding(), "rollover is off");
}

#[test]
fn a_store_without_rollover_refuses_at_the_open_segment_s_bound() {
    without_rollover_the_open_segment_is_the_bound::<MemoryBackend>();
    without_rollover_the_open_segment_is_the_bound::<SqliteBackend>();
}

/// Require that the store refuses `attempt` in `segment` and writes nothing.
fn refused_in<B: Segmented>(
    backend: &mut B,
    attempt: &Attempt,
    segment: FactualSegmentBindingV1,
    case: &str,
) {
    let declaration = human_in(attempt, segment);
    let kept = backend.kept(attempt.timeline);
    assert_refused(
        "rollover",
        case,
        backend.store(),
        attempt,
        declaration,
        &INVALID,
    );
    assert_eq!(backend.kept(attempt.timeline), kept, "{case}");
}

/// Three boundaries, each refused one node early, with the old binding once it
/// is due, and with another frontier digest.
fn three_boundaries<B: Segmented>() -> FactualSegmentRowsV1 {
    let clock = TestClock::at(1_000);
    let mut backend = B::new(&clock);
    let (fixture, mut previous, mut model) = started(&mut backend);
    let timeline = fixture.timeline;
    for head in 1..=3 {
        let attempt = next(&previous, head);
        let boundary = model.boundary(head, FULL, SegmentFoldBindingV1::NONE);
        let opening = boundary.1.binding();
        fill(&mut backend, timeline, 1);
        refused_in(&mut backend, &attempt, opening, "one node early");
        backend.add_nodes(timeline, 1);
        refused_in(&mut backend, &attempt, model.binding(), "old segment");
        let other = FactualSegmentBindingV1 {
            opening_frontier_digest: hash(9),
            ..opening
        };
        refused_in(&mut backend, &attempt, other, "another frontier");
        let declaration = human_in(&attempt, opening);
        model.open(&boundary.0, boundary.1);
        commit_in(&mut backend, &mut model, &attempt, declaration);
        previous = attempt;
    }
    assert_eq!(
        ok(backend.store().next_factual_segment(timeline)).open_counts,
        nodes_only(1)
    );
    assert_eq!(head_of(backend.store(), timeline), head(4, 4));
    model.rows
}

#[test]
fn both_stores_roll_over_at_the_same_ticks_with_the_same_rows() {
    let memory = three_boundaries::<MemoryBackend>();
    let sqlite = three_boundaries::<SqliteBackend>();
    assert_eq!(memory.seals.len(), 3);
    assert_eq!(memory.chain.len(), 4);
    assert_eq!(memory, sqlite);
}

/// An owned Timeline seals every row of the boundary, so a key service that
/// stops at any step stops the commit somewhere inside it.
fn boundary_fails_whole<B: Segmented>() -> Result<(), Box<dyn Error>> {
    let clock = TestClock::at(1_000);
    let mut backend = B::new(&clock);
    let meta = TimelineMeta::root_owned("rollover-owned", entity(77));
    let fixture = prepare_meta(backend.store(), meta);
    let timeline = fixture.timeline;
    let first = start(&fixture);
    let declaration = human_in(&first, FactualSegmentBindingV1::FIRST);
    let mut model = Model::new(timeline, 1);
    commit_in(&mut backend, &mut model, &first, declaration);
    fill(&mut backend, timeline, 0);
    let attempt = next(&first, 1);
    let boundary = model.boundary(1, FULL, SegmentFoldBindingV1::NONE);
    let declaration = human_in(&attempt, boundary.1.binding());
    model.open(&boundary.0, boundary.1);
    model.chain(2, &declaration);
    let basis = basis_declaring(&attempt, declaration);

    let seen = |store: &B::Store| -> Result<_, Box<dyn Error>> {
        Ok((state_of(store, timeline), B::held(store, timeline)?))
    };
    let admitted = |store: &mut B::Store| store.admit_pipeline_batch(&basis);
    let (outcome, refused) = fails_whole(backend.store(), seen, admitted)?;

    assert!(!refused.is_empty());
    committed(outcome);
    assert_eq!(B::held(backend.store(), timeline)?, model.rows);
    Ok(())
}

#[test]
fn a_boundary_commit_fails_whole_when_the_key_service_stops() -> Result<(), Box<dyn Error>> {
    boundary_fails_whole::<MemoryBackend>()?;
    boundary_fails_whole::<SqliteBackend>()
}

#[test]
fn sqlite_a_fault_inside_the_boundary_commit_leaves_no_seal_frontier_or_tick() {
    let clock = TestClock::at(1_000);
    let mut backend = SqliteBackend::new(&clock);
    let (fixture, first, mut model) = started(&mut backend);
    let timeline = fixture.timeline;
    fill(&mut backend, timeline, 0);
    let attempt = next(&first, 1);
    let boundary = model.boundary(1, FULL, SegmentFoldBindingV1::NONE);
    let declaration = human_in(&attempt, boundary.1.binding());
    let before = state_of(&backend.store, timeline);
    for table in [
        "counterfactual_dependency_segment_seals",
        "counterfactual_dependency_segment_frontiers",
        "counterfactual_dependency_record_chain",
        "events",
    ] {
        execute(&backend.path, &insert_fault(table));
        // Another connection's write makes an open store refuse every call.
        backend.store = open_file(&backend.path, &clock);
        let basis = basis_declaring(&attempt, declaration.clone());
        let refused = error_text(backend.store.admit_pipeline_batch(&basis));
        assert!(
            refused.is_some_and(|text| text.contains("injected fault")),
            "{table}"
        );
        assert_eq!(state_of(&backend.store, timeline), before, "{table}");
        assert_eq!(backend.kept(timeline), [0, 0, 1], "{table}");
        execute(&backend.path, "DROP TRIGGER injected_fault;");
    }

    backend.store = open_file(&backend.path, &clock);
    model.open(&boundary.0, boundary.1);
    commit_in(&mut backend, &mut model, &attempt, declaration);
}

/// Two boundaries, a Fork cut in segment 2 and a Fork that is erased.
fn erasure_fences_every_segment<B: Segmented>() {
    let clock = TestClock::at(1_000);
    let mut backend = B::new(&clock);
    let (fixture, first, mut model) = started(&mut backend);
    let timeline = fixture.timeline;
    let second = next(&first, 1);
    roll_over(&mut backend, &mut model, &second);
    roll_over(&mut backend, &mut model, &next(&second, 2));
    let child = ok(backend.store().fork(timeline, Seq::from_u64(3), "cut")).id();
    let other = ok(backend.store().fork(timeline, Seq::from_u64(2), "other")).id();
    let kept = backend.kept(timeline);
    assert_eq!(kept, [2, 2, 3]);
    let seqs = [Seq::from_u64(1)];

    let completed = fixture.gate.complete_timeline_erasure_for_test(other);
    assert_eq!(completed, Ok(ErasureLifecycleV1::Complete));
    assert_eq!(ok(B::held(backend.store(), timeline)), model.rows);

    let completed = fixture.gate.complete_timeline_erasure_for_test(timeline);
    assert_eq!(completed, Ok(ErasureLifecycleV1::Complete));
    assert!(B::held(backend.store(), timeline).is_err());
    assert!(backend.store().next_factual_segment(timeline).is_err());
    for erased in [timeline, child] {
        let found = backend.store().nodes_for_committed_events(erased, &seqs);
        assert!(found.is_err());
    }
    assert_eq!(backend.kept(timeline), kept);
}

#[test]
fn an_erasure_fences_the_rows_of_every_segment() {
    erasure_fences_every_segment::<MemoryBackend>();
    erasure_fences_every_segment::<SqliteBackend>();
}

/// A scheduled Tick two boundaries on names a node of segment 0, and counts in
/// its own segment.
fn a_source_two_segments_back<B: Segmented>() {
    let clock = TestClock::at(1_000);
    let mut backend = B::new(&clock);
    let (fixture, first, mut model) = started(&mut backend);
    let timeline = fixture.timeline;
    let second = next(&first, 1);
    roll_over(&mut backend, &mut model, &second);
    let third = next(&second, 2);
    roll_over(&mut backend, &mut model, &third);
    let attempt = Attempt {
        ingress: PipelineIngressV1::ScheduledAiDriver,
        ..next(&third, 3)
    };
    let nodes = recorded_nodes(backend.store(), timeline);
    let old = nodes.iter().find(|node| node.coordinate().tick() == 1);
    let old = old.unwrap_or_else(|| std::panic::resume_unwind(Box::new("no node")));
    let prior = FactualPriorNodeV1::new(old.coordinate().clone(), old.class());
    let extra = vec![FactualInputV1::Prior(prior)];
    let declaration = folded_in(backend.store(), &attempt, model.binding(), extra);
    let record = declaration.record().clone();
    assert!(record
        .edges()
        .iter()
        .any(|edge| edge.source_digest() == old.coordinate().artifact_digest()));

    commit_in(&mut backend, &mut model, &attempt, declaration);

    let inputs = record.nodes().iter().map(|node| node.input_digests().len());
    let counts = RecordedSetCountsV1 {
        nodes: 1 + record.nodes().len(),
        edges: record.edges().len(),
        inputs: inputs.sum(),
    };
    assert_eq!(
        ok(backend.store().next_factual_segment(timeline)).open_counts,
        counts
    );
}

#[test]
fn a_record_resolves_a_source_of_an_older_segment() {
    a_source_two_segments_back::<MemoryBackend>();
    a_source_two_segments_back::<SqliteBackend>();
}

/// A node of segment 0 is refused in a later segment of the Timeline and in a
/// Fork of it.
fn a_digest_of_an_old_segment_is_taken<B: Segmented>() {
    let clock = TestClock::at(1_000);
    let mut backend = B::new(&clock);
    let (fixture, first, mut model) = started(&mut backend);
    let timeline = fixture.timeline;
    let second = next(&first, 1);
    roll_over(&mut backend, &mut model, &second);
    let third = next(&second, 2);
    roll_over(&mut backend, &mut model, &third);
    let child = ok(backend.store().fork(timeline, Seq::from_u64(3), "child")).id();
    ok(backend
        .store()
        .set_pipeline_admission_fence(child, fixture.fence));
    let nodes = recorded_nodes(backend.store(), timeline);
    let old = nodes[0].clone();
    assert_eq!(old.coordinate().tick(), 1);
    for (target, segment, key) in [
        (timeline, model.binding(), 4),
        (child, FactualSegmentBindingV1::FIRST, 5),
    ] {
        let attempt = Attempt {
            timeline: target,
            key,
            ingress: PipelineIngressV1::ScheduledAiDriver,
            ..next(&third, 3)
        };
        let valid = folded_in(backend.store(), &attempt, segment, Vec::new());
        let repeated = with_node(&valid, old.clone());
        // The old node sorts first, which moves the fold nodes up by one.
        let mut fold = valid.fold().clone();
        let named = fold.checkpoints.iter_mut().chain(fold.history.iter_mut());
        named.for_each(|index| *index += 1);
        let repeated = FactualTickDependenciesV1::new(
            repeated.tick(),
            repeated.record().clone(),
            repeated.output_bindings().to_vec(),
            repeated.event_nodes().to_vec(),
            fold,
            repeated.segment(),
        );
        let case = "node of an older segment";
        assert_refused(
            "rollover",
            case,
            backend.store(),
            &attempt,
            repeated,
            &INVALID,
        );
        commit_declared(backend.store(), &attempt, valid);
    }
}

#[test]
fn a_digest_stays_taken_across_segments_and_forks() {
    a_digest_of_an_old_segment_is_taken::<MemoryBackend>();
    a_digest_of_an_old_segment_is_taken::<SqliteBackend>();
}

/// A Tick committed before segments existed: one Event, one node and no chain
/// row.
fn seeded_first_tick() -> SeededFactualTickV1 {
    let coordinate = ok(DependencyNodeCoordinateV1::try_new(
        1,
        1,
        "plugin:legacy".to_owned(),
        0,
        7,
        hash(0x51),
    ));
    let node = ok(DependencyNodeRecordV1::try_new(
        coordinate,
        RecordedDependencyClassV1::EndogenousRecomputed,
        RecordedNodeOriginV1::Committed,
        Vec::new(),
        hash(8),
    ));
    let record = ok(TickDependencyRecordV1::try_new(
        1,
        RecordedNodeOriginV1::Committed,
        vec![node],
        Vec::new(),
    ));
    SeededFactualTickV1 {
        record,
        first_seq: Seq::from_u64(1),
        last_seq: Seq::from_u64(1),
        event_nodes: Vec::new(),
    }
}

/// A Timeline whose first Tick is from before segments goes on: segment 0 is
/// sealed with the Tick its record chain starts from, whether the set was
/// already full or filled later.
fn an_older_set_goes_on<S, B>(seed: S)
where
    B: Segmented,
    S: Fn(&mut B::Store, TimelineId),
{
    let clock = TestClock::at(1_000);
    for chained in [0, 1] {
        let mut backend = B::new(&clock);
        let fixture = prepare_fixed(backend.store());
        let timeline = fixture.timeline;
        ok(backend.store().append(timeline, &drafts(&[b"legacy"])));
        seed(backend.store(), timeline);
        let mut model = Model::new(timeline, 1);
        let mut previous = start(&fixture);
        for head in 1..=chained {
            previous = next(&previous, head);
            let declaration = human_in(&previous, FactualSegmentBindingV1::FIRST);
            commit_in(&mut backend, &mut model, &previous, declaration);
        }
        let attempt = next(&previous, 1 + chained);
        roll_over(&mut backend, &mut model, &attempt);
        let seal = model.rows.seals[0].0;
        assert_eq!((seal.first_tick, seal.last_tick), (1, 1 + chained));
        assert_eq!(seal.chain_from_tick, 2);
    }
}

#[test]
fn a_set_from_before_segments_rolls_over() {
    an_older_set_goes_on::<_, MemoryBackend>(|store, timeline| {
        ok(store.seed_factual_prefix(timeline, &[seeded_first_tick()]));
    });
    an_older_set_goes_on::<_, SqliteBackend>(|store, timeline| {
        ok(store.seed_factual_prefix(timeline, &[seeded_first_tick()]));
    });
}

/// The fold binding of the latest fold-head row the Timeline reads, which the
/// Tick `tick` wrote.
fn fold_of(store: &dyn Harness, timeline: TimelineId, tick: u64) -> SegmentFoldBindingV1 {
    let (scanned_through, head) = cursor_of(store, timeline)
        .unwrap_or_else(|| std::panic::resume_unwind(Box::new("no fold-head row")));
    SegmentFoldBindingV1 {
        fold_head_tick: tick,
        scanned_through: Seq::from_u64(scanned_through),
        head_artifact_digest: head,
        last_fold_node_digest: head,
    }
}

/// A scheduled Tick, then a human one and a boundary, on the Timeline itself or
/// on a Fork of it taken after the scheduled Tick.
fn a_boundary_after_a_human_tick<B: Segmented>(forked: bool) {
    let clock = TestClock::at(1_000);
    let mut backend = B::new(&clock);
    let fixture = prepare_fixed(backend.store());
    let root = fixture.timeline;
    let first = Attempt {
        ingress: PipelineIngressV1::ScheduledAiDriver,
        ..start(&fixture)
    };
    let mut model = Model::new(root, 1);
    let binding = FactualSegmentBindingV1::FIRST;
    let declaration = folded_in(backend.store(), &first, binding, Vec::new());
    commit_in(&mut backend, &mut model, &first, declaration);
    let timeline = if forked {
        let child = ok(backend.store().fork(root, Seq::from_u64(1), "child")).id();
        ok(backend
            .store()
            .set_pipeline_admission_fence(child, fixture.fence));
        model = Model::new(child, 2);
        child
    } else {
        root
    };
    let second = Attempt {
        timeline,
        ingress: PipelineIngressV1::HumanProposedAction,
        ..next(&first, 1)
    };
    let declaration = human_in(&second, binding);
    commit_in(&mut backend, &mut model, &second, declaration);
    let third = next(&second, 2);
    let fold = fold_of(backend.store(), timeline, 1);
    let recorded = ok(backend.store().next_factual_segment(timeline)).open_counts;
    fill(&mut backend, timeline, 0);
    let counts = RecordedSetCountsV1 {
        nodes: FULL_NODES,
        ..recorded
    };
    let boundary = model.boundary(2, counts, fold);
    let declaration = human_in(&third, boundary.1.binding());
    model.open(&boundary.0, boundary.1);
    commit_in(&mut backend, &mut model, &third, declaration);
}

#[test]
fn a_frontier_binds_the_latest_fold_head_also_from_the_parent() {
    for forked in [false, true] {
        a_boundary_after_a_human_tick::<MemoryBackend>(forked);
        a_boundary_after_a_human_tick::<SqliteBackend>(forked);
    }
}

/// A Fork is bound by a profile that is on its prefix when it is made: one
/// bound later, or after its cut, leaves it unbound.
#[cfg(target_os = "linux")]
#[test]
fn a_fork_takes_only_a_binding_already_on_its_prefix() {
    let clock = TestClock::at(1_000);
    let mut backend = MemoryBackend::new(&clock);
    let (fixture, first, mut model) = started(&mut backend);
    let timeline = fixture.timeline;
    let second = next(&first, 1);
    let declaration = human_in(&second, FactualSegmentBindingV1::FIRST);
    commit_in(&mut backend, &mut model, &second, declaration);
    let fork = |store: &mut MemoryStore, parent: TimelineId, at: u64, name: &str| {
        ok(store.fork(parent, Seq::from_u64(at), name)).id()
    };
    let earlier = fork(&mut backend.0, timeline, 2, "before the binding");

    backend.0.bind_community_profile_for_test(timeline);

    let after_earlier = fork(&mut backend.0, earlier, 2, "Fork of an unbound Fork");
    let below = fork(&mut backend.0, timeline, 1, "cut before the binding Tick");
    let later = fork(&mut backend.0, timeline, 2, "after the binding");
    let heir = fork(&mut backend.0, later, 2, "Fork of a bound Fork");
    let cut_inherited = fork(&mut backend.0, later, 1, "cut before the inherited Tick");
    let forks = [earlier, after_earlier, below, cut_inherited, later, heir];
    let bindings = forks.map(|child| backend.0.community_binding_for_test(child));
    assert_eq!(bindings, [None, None, None, None, Some(2), Some(2)]);
    // A bound Fork is counted with its prefix, an unbound one alone.
    let counts =
        [earlier, later].map(|child| ok(backend.0.next_factual_segment(child)).open_counts);
    assert_eq!(counts, [nodes_only(0), nodes_only(2)]);
}

/// Only the Memory store holds community profiles.
#[cfg(target_os = "linux")]
#[test]
fn a_bound_timeline_with_room_for_one_tick_takes_it() {
    let clock = TestClock::at(1_000);
    let mut backend = MemoryBackend::new(&clock);
    let (fixture, first, mut model) = started(&mut backend);
    let timeline = fixture.timeline;
    fill(&mut backend, timeline, 1);
    backend.0.bind_community_profile_for_test(timeline);

    let second = next(&first, 1);
    let declaration = human_in(&second, model.binding());
    commit_in(&mut backend, &mut model, &second, declaration);
}

/// Only the Memory store holds community profiles.
#[cfg(target_os = "linux")]
#[test]
fn a_community_bound_timeline_counts_every_segment_and_never_rolls_over() {
    let clock = TestClock::at(1_000);
    let mut backend = MemoryBackend::new(&clock);
    let (fixture, first, mut model) = started(&mut backend);
    let timeline = fixture.timeline;
    let second = next(&first, 1);
    roll_over(&mut backend, &mut model, &second);
    let third = next(&second, 2);
    roll_over(&mut backend, &mut model, &third);
    let one = nodes_only(1);
    assert_eq!(
        ok(backend.0.next_factual_segment(timeline)).open_counts,
        one
    );

    backend.0.bind_community_profile_for_test(timeline);

    assert_eq!(backend.0.community_binding_for_test(timeline), Some(3));
    // Two sealed segments as they were filled, and the open one.
    let all = RecordedSetCountsV1 {
        nodes: 2 * FULL_NODES + 1,
        ..one
    };
    assert_eq!(
        ok(backend.0.next_factual_segment(timeline)).open_counts,
        all
    );
    let attempt = next(&third, 3);
    let exhausted = PipelineOutcomeV1::DependencySetExhausted;
    let declaration = human_in(&attempt, model.binding());
    let case = "bound and full";
    assert_refused(
        "memory",
        case,
        &mut backend.0,
        &attempt,
        declaration,
        &exhausted,
    );
    let opening = model
        .boundary(3, one, SegmentFoldBindingV1::NONE)
        .1
        .binding();
    refused_in(&mut backend, &attempt, opening, "bound never rolls over");

    let child = ok(backend.0.fork(timeline, Seq::from_u64(3), "child")).id();
    ok(backend.0.set_pipeline_admission_fence(child, fixture.fence));
    assert_eq!(ok(backend.0.next_factual_segment(child)).open_counts, all);
    let attempt = Attempt {
        timeline: child,
        ..attempt
    };
    let declaration = human_in(&attempt, FactualSegmentBindingV1::FIRST);
    let case = "a Fork of a bound Timeline";
    assert_refused(
        "memory",
        case,
        &mut backend.0,
        &attempt,
        declaration,
        &exhausted,
    );
}
