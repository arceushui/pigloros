//! What a sealed prefix answers to a counterfactual derivation and to Fork
//! reads, the same on `MemoryStore` and `SqliteStore`.

use pos_core::counterfactual_store::test_fixtures::{
    coord_at, edge_row, frame, hash_field, id_field, invalidation_frame, invalidation_middle,
    node_row, uint, FRONTIER_DOMAIN, FRONTIER_HEADS,
};
use pos_core::{
    CounterfactualFactsV1, CounterfactualInvalidationCommandV1, CounterfactualInvalidationInputV1,
    CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1, CounterfactualStorePortV1,
    FactualOwnerIdV1, PipelineDraftBatchV1, PrefixCommitmentEntryV1, RecomputationFrontierBytesV1,
    ReferencedRootProofV1, ReferencedRootV1, SealedPrefixV1, SuffixInvalidationBytesV1,
};

use super::*;

/// A store whose chain rows and edges a test can remove.
trait LosableRows: Segmented {
    fn drop_chain_row(&mut self, timeline: TimelineId, tick: u64);

    fn drop_record_edges(&mut self, timeline: TimelineId, tick: u64);
}

impl LosableRows for MemoryBackend {
    fn drop_chain_row(&mut self, timeline: TimelineId, tick: u64) {
        self.0.drop_chain_row_for_test(timeline, tick);
    }

    fn drop_record_edges(&mut self, timeline: TimelineId, tick: u64) {
        self.0.drop_record_edges_for_test(timeline, tick);
    }
}

impl LosableRows for SqliteBackend {
    fn drop_chain_row(&mut self, timeline: TimelineId, tick: u64) {
        ok(self.store.drop_chain_row_for_test(timeline, tick));
    }

    fn drop_record_edges(&mut self, timeline: TimelineId, tick: u64) {
        ok(self.store.drop_record_edges_for_test(timeline, tick));
    }
}

fn sealed<B: Segmented>(
    backend: &mut B,
    timeline: TimelineId,
    through_tick: u64,
    digests: &[Hash],
) -> Option<SealedPrefixV1> {
    let store = backend.store();
    ok(store.read_sealed_prefix(timeline, through_tick, digests))
}

const fn entry(
    timeline: TimelineId,
    cut_tick: u64,
    seal: Hash,
    chain: Hash,
) -> PrefixCommitmentEntryV1 {
    PrefixCommitmentEntryV1 {
        timeline_id: timeline,
        cut_tick,
        seal_digest: seal,
        chain_digest: chain,
    }
}

fn root(
    timeline: TimelineId,
    node: &DependencyNodeRecordV1,
    proof: ReferencedRootProofV1,
) -> ReferencedRootV1 {
    ReferencedRootV1 {
        timeline_id: timeline,
        node: node.clone(),
        proof,
    }
}

const fn digest_of(node: &DependencyNodeRecordV1) -> Hash {
    node.coordinate().artifact_digest()
}

/// Three human Ticks, the second of which opens segment 1, then a Fork cut at
/// that Tick and one chain row lost.
fn sealed_prefix_answers<B: LosableRows>() -> Vec<Option<SealedPrefixV1>> {
    let clock = TestClock::at(1_000);
    let mut backend = B::new(&clock);
    let (fixture, first, mut model) = started(&mut backend);
    let timeline = fixture.timeline;
    assert_eq!(sealed(&mut backend, timeline, 1, &[]), None);
    let second = next(&first, 1);
    roll_over(&mut backend, &mut model, &second);
    let third = next(&second, 2);
    let declaration = human_in(&third, model.binding());
    commit_in(&mut backend, &mut model, &third, declaration);

    let nodes = recorded_nodes(backend.store(), timeline);
    let digests = [digest_of(&nodes[0]), hash(0x99), digest_of(&nodes[2])];
    let seal = model.rows.seals[0].1;
    let chain = [model.rows.chain[1].2, model.rows.chain[2].2];
    let proven = |node| root(timeline, node, ReferencedRootProofV1::CommitChain);

    let before_the_opening = sealed(&mut backend, timeline, 1, &digests);
    assert_eq!(before_the_opening, None);
    let whole = sealed(&mut backend, timeline, 3, &digests);
    assert_eq!(
        whole,
        Some(SealedPrefixV1 {
            commitment: vec![entry(timeline, 3, seal, chain[1])],
            roots: vec![proven(&nodes[0]), proven(&nodes[2])],
        })
    );
    let at_the_opening = sealed(&mut backend, timeline, 2, &[]);
    assert_eq!(
        at_the_opening,
        Some(SealedPrefixV1 {
            commitment: vec![entry(timeline, 2, seal, chain[0])],
            roots: Vec::new(),
        })
    );

    let child = ok(backend.store().fork(timeline, Seq::from_u64(2), "child")).id();
    let cut = [
        entry(timeline, 2, seal, chain[0]),
        entry(child, 9, Hash::zero(), Hash::zero()),
    ];
    assert_eq!(
        sealed(&mut backend, child, 9, &digests),
        Some(SealedPrefixV1 {
            commitment: cut.to_vec(),
            roots: vec![proven(&nodes[0])],
        })
    );

    backend.drop_chain_row(timeline, 3);
    let lost = sealed(&mut backend, timeline, 3, &[digest_of(&nodes[2])]);
    let missing = root(timeline, &nodes[2], ReferencedRootProofV1::Missing);
    assert_eq!(
        lost,
        Some(SealedPrefixV1 {
            commitment: vec![entry(timeline, 3, seal, chain[0])],
            roots: vec![missing],
        })
    );
    vec![whole, at_the_opening, lost]
}

#[test]
fn both_stores_answer_a_sealed_prefix_alike() {
    let memory = sealed_prefix_answers::<MemoryBackend>();
    let sqlite = sealed_prefix_answers::<SqliteBackend>();
    assert_eq!(memory, sqlite);
}

/// A Tick committed before segments existed, whose second node takes the
/// first as its input.
fn linked_first_tick() -> (SeededFactualTickV1, DependencyEdgeRecordV1) {
    let source = coord_at(1, "plugin:a", 0, hash(0x52));
    let consumer = coord_at(1, "plugin:b", 0, hash(0x53));
    let edge = edge_row(&consumer, &source);
    let committed = RecordedNodeOriginV1::Committed;
    let nodes = vec![
        node_row(source, committed, Vec::new()),
        node_row(consumer, committed, vec![hash(0x52)]),
    ];
    let record = ok(TickDependencyRecordV1::try_new(
        1,
        committed,
        nodes,
        vec![edge.clone()],
    ));
    let tick = SeededFactualTickV1 {
        record,
        first_seq: Seq::from_u64(1),
        last_seq: Seq::from_u64(1),
        event_nodes: Vec::new(),
    };
    (tick, edge)
}

/// A root from before the record chain is proven by its stored input edges,
/// and by what is left of them when the store has lost them.
fn a_legacy_root_keeps_its_edges<B, S>(seed: S)
where
    B: LosableRows,
    S: Fn(&mut B::Store, TimelineId, SeededFactualTickV1),
{
    let clock = TestClock::at(1_000);
    let mut backend = B::new(&clock);
    let fixture = prepare_fixed(backend.store());
    let timeline = fixture.timeline;
    ok(backend.store().append(timeline, &drafts(&[b"legacy"])));
    let (tick, edge) = linked_first_tick();
    seed(backend.store(), timeline, tick);
    let second = next(&start(&fixture), 1);
    fill(&mut backend, timeline, 0);
    let segment = ok(backend.store().next_factual_segment(timeline)).binding;
    commit_declared(backend.store(), &second, human_in(&second, segment));

    let nodes = recorded_nodes(backend.store(), timeline);
    let found = sealed(&mut backend, timeline, 2, &[digest_of(&nodes[1])]);
    let proof = ReferencedRootProofV1::Legacy(vec![edge]);
    assert_eq!(
        found.map(|prefix| prefix.roots),
        Some(vec![root(timeline, &nodes[1], proof)])
    );

    backend.drop_record_edges(timeline, 1);
    let found = sealed(&mut backend, timeline, 2, &[digest_of(&nodes[1])]);
    let proof = ReferencedRootProofV1::Legacy(Vec::new());
    assert_eq!(
        found.map(|prefix| prefix.roots),
        Some(vec![root(timeline, &nodes[1], proof)])
    );
}

#[test]
fn a_root_from_before_the_chain_is_answered_with_its_edges() {
    a_legacy_root_keeps_its_edges::<MemoryBackend, _>(|store, timeline, tick| {
        ok(store.seed_factual_prefix(timeline, &[tick]));
    });
    a_legacy_root_keeps_its_edges::<SqliteBackend, _>(|store, timeline, tick| {
        ok(store.seed_factual_prefix(timeline, &[tick]));
    });
}

/// A commit of the first Tick of `fork` at `head` with a frontier of
/// `version`.
fn command(fork: TimelineId, head: u64, version: u8) -> CounterfactualInvalidationCommandV1 {
    let fields = [
        id_field([1; 16]),
        hash_field(hash(5)),
        hash_field(hash(2)),
        hash_field(hash(3)),
        vec![0x01],
    ];
    let prefix = [0x64, b'R', b'C', b'F', b'1', version];
    let frontier = ok(RecomputationFrontierBytesV1::try_from_canonical(frame(
        FRONTIER_HEADS,
        prefix,
        FRONTIER_DOMAIN,
        &fields.concat(),
        0,
    )));
    let fields = [
        id_field([1; 16]),
        hash_field(hash(5)),
        id_field(fork.inner().to_bytes()),
        uint(0),
        uint(1),
        hash_field(frontier.digest()),
        invalidation_middle(),
        vec![0x83],
        id_field(fork.inner().to_bytes()),
        uint(head),
        uint(17),
    ];
    let invalidation = ok(SuffixInvalidationBytesV1::try_from_canonical(
        invalidation_frame(&fields.concat(), 0),
    ));
    ok(CounterfactualInvalidationCommandV1::try_new(
        CounterfactualInvalidationInputV1 {
            fork,
            fork_logical_head: Seq::from_u64(head),
            trust_epoch: 6,
            revocation_epoch: 7,
            erasure_epoch: 8,
            frontier,
            invalidation,
            invalid_artifacts: vec![hash(10)],
            evictions: Vec::new(),
            first_tick: 17,
            first_tick_drafts: ok(PipelineDraftBatchV1::try_new(drafts(&[b"first"]))),
            declared_observation_digest: hash(9),
        },
    ))
}

/// A commit over a sealed prefix takes a version 2 frontier only, and one
/// over an unsealed prefix a version 1 frontier only.
fn a_frontier_version_names_the_prefix_kind<B>()
where
    B: Segmented,
    B::Store: CounterfactualStorePortV1,
{
    let clock = TestClock::at(1_000);
    let mut backend = B::new(&clock);
    let (fixture, first, mut model) = started(&mut backend);
    let timeline = fixture.timeline;
    roll_over(&mut backend, &mut model, &next(&first, 1));
    let facts = CounterfactualFactsV1 {
        plan_digest: hash(5),
        dependency_graph_digest: hash(3),
        trust_epoch: 6,
        revocation_epoch: 7,
        erasure_epoch: 8,
    };
    for (head, version, other) in [(1, 1, 2), (2, 2, 1)] {
        let store = backend.store();
        let fork = ok(store.fork(timeline, Seq::from_u64(head), "counterfactual")).id();
        ok(store.publish_counterfactual_facts(fork, facts));
        let refused = store.commit_counterfactual_invalidation(&command(fork, head, other));
        assert_eq!(
            refused.map(drop),
            Err(CounterfactualStoreErrorV1::FieldOutOfBounds)
        );
        let committed = store.commit_counterfactual_invalidation(&command(fork, head, version));
        assert!(matches!(
            committed,
            Ok(CounterfactualInvalidationOutcomeV1::Committed(_))
        ));
    }
}

#[test]
fn a_commit_refuses_a_frontier_of_the_other_prefix_kind() {
    a_frontier_version_names_the_prefix_kind::<MemoryBackend>();
    a_frontier_version_names_the_prefix_kind::<SqliteBackend>();
}

/// The next scheduled Tick of the Timeline, in the segment the store names.
fn scheduled<B: Segmented>(backend: &mut B, previous: &Attempt, timeline: TimelineId) -> Attempt {
    let head = head_of(backend.store(), timeline).last_seq.as_u64();
    let attempt = Attempt {
        timeline,
        ingress: PipelineIngressV1::ScheduledAiDriver,
        ..next(previous, head)
    };
    commit_scheduled(backend, &attempt);
    attempt
}

fn commit_scheduled<B: Segmented>(backend: &mut B, attempt: &Attempt) {
    let segment = ok(backend.store().next_factual_segment(attempt.timeline)).binding;
    let declaration = folded_in(backend.store(), attempt, segment, Vec::new());
    commit_declared(backend.store(), attempt, declaration);
}

/// Every Fork read of `timeline`, as one text.
fn fork_reads<B: Segmented>(
    backend: &mut B,
    timeline: TimelineId,
    digests: &[Hash],
    owners: &[FactualOwnerIdV1],
) -> String {
    let store = backend.store();
    let seqs: Vec<Seq> = (1..=10).map(Seq::from_u64).collect();
    let steps: Vec<_> = owners
        .iter()
        .map(|owner| ok(store.last_step_node(timeline, owner)))
        .collect();
    let by_digest = ok(store.nodes_by_digest(timeline, digests));
    let by_event = ok(store.nodes_for_committed_events(timeline, &seqs));
    let fold = ok(store.fold_cursor(timeline));
    let window = ok(store.fold_window(timeline, Seq::ZERO, Seq::from_u64(10)));
    assert!(steps.iter().any(Option::is_some));
    assert!(by_digest.iter().all(Option::is_some));
    assert!(fold.is_some());
    assert!(!window.events.is_empty());
    format!("{steps:?} {by_digest:?} {by_event:?} {fold:?} {window:?}")
}

/// Six scheduled Ticks, then Forks at the last Tick of segment 1, the first of
/// segment 2 and the middle of segment 2, the last of which rolls over twice
/// on its own. With `rollover`, Ticks 2 and 4 open the root's segments;
/// without it the store never opens one.
fn forked_history<B: Segmented>(rollover: bool) -> Vec<String> {
    let clock = TestClock::at(1_000);
    let mut backend = B::new(&clock);
    if !rollover {
        backend.turn_rollover_off();
    }
    let fixture = prepare_fixed(backend.store());
    let timeline = fixture.timeline;
    let first = Attempt {
        ingress: PipelineIngressV1::ScheduledAiDriver,
        ..start(&fixture)
    };
    commit_scheduled(&mut backend, &first);
    let mut ticks = vec![first];
    for tick in 2..=6 {
        if rollover && (tick == 2 || tick == 4) {
            fill(&mut backend, timeline, 0);
        }
        let attempt = scheduled(&mut backend, &ticks[ticks.len() - 1], timeline);
        ticks.push(attempt);
    }
    let kept = if rollover { [2, 2, 6] } else { [0, 0, 6] };
    assert_eq!(backend.kept(timeline), kept);

    let nodes = recorded_nodes(backend.store(), timeline);
    let owners: Vec<FactualOwnerIdV1> = nodes
        .iter()
        .map(|node| FactualOwnerIdV1::new(node.coordinate().owner_id().to_owned()))
        .collect();
    let mut answers = Vec::new();
    for seq in [3, 4, 5] {
        let fork = ok(backend.store().fork(timeline, Seq::from_u64(seq), "fork")).id();
        assert_eq!(
            ok(backend.store().next_factual_segment(fork)).open_counts,
            RecordedSetCountsV1::default()
        );
        let digests: Vec<Hash> = nodes
            .iter()
            .filter(|node| node.coordinate().tick() <= seq)
            .map(digest_of)
            .collect();
        answers.push(fork_reads(&mut backend, fork, &digests, &owners));
    }

    // A fixed ID: the digests of the Fork's own nodes bind it.
    let meta = TimelineMeta {
        id: timeline_id(901),
        mode: TimelineMode::Live,
        name: Some("rolls".to_owned()),
        owner: None,
        fork_point: Some((timeline, Seq::from_u64(5))),
    };
    let fork = ok(backend.store().create_timeline_with_meta(meta)).id();
    ok(backend
        .store()
        .set_pipeline_admission_fence(fork, fixture.fence));
    let mut previous = Attempt {
        timeline: fork,
        key: 40,
        ingress: PipelineIngressV1::ScheduledAiDriver,
        ..next(&ticks[4], 5)
    };
    commit_scheduled(&mut backend, &previous);
    for _ in 0..2 {
        if rollover {
            fill(&mut backend, fork, 0);
        }
        previous = scheduled(&mut backend, &previous, fork);
    }
    let kept = if rollover { [2, 2, 3] } else { [0, 0, 3] };
    assert_eq!(backend.kept(fork), kept);
    let digests: Vec<Hash> = recorded_nodes(backend.store(), fork)
        .iter()
        .map(digest_of)
        .collect();
    answers.push(fork_reads(&mut backend, fork, &digests, &owners));
    answers
}

#[test]
fn a_fork_of_a_segmented_history_reads_as_one_of_an_unsegmented_history() {
    let memory = forked_history::<MemoryBackend>(true);
    assert_eq!(memory, forked_history::<MemoryBackend>(false));
    assert_eq!(memory, forked_history::<SqliteBackend>(true));
    assert_eq!(memory, forked_history::<SqliteBackend>(false));
}
