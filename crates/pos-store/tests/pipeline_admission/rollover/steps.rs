//! The step chain of a Driver across segments and Forks: its latest step node
//! is found however far back it is, a Fork declares it, and finding it costs no
//! more over a larger sealed segment.

use pos_core::FactualOwnerIdV1;

use super::*;

/// The Driver that steps on the first Tick and then stays idle.
const IDLE: &str = "plugin:idle";

/// The Driver that steps on every later Tick.
const BUSY: &str = "plugin:busy";

fn latest_step(
    store: &dyn Harness,
    timeline: TimelineId,
    owner: &str,
) -> Option<DependencyNodeRecordV1> {
    let owner = FactualOwnerIdV1::new(owner.to_owned());
    ok(store.last_step_node(timeline, &owner))
}

const fn digest_of_step(node: &DependencyNodeRecordV1) -> Hash {
    node.coordinate().artifact_digest()
}

/// Whether `node` declares `source` as an input.
fn takes(node: Option<&DependencyNodeRecordV1>, source: Option<Hash>) -> bool {
    node.zip(source)
        .is_some_and(|(node, source)| node.input_digests().contains(&source))
}

/// Commit `attempt` as a scheduled Tick of the one Driver `owner`, which takes
/// its latest step node, and return that node's digest.
fn commit_step<B: Segmented>(backend: &mut B, attempt: &Attempt, owner: &str) -> Option<Hash> {
    let store = backend.store();
    let latest = latest_step(store, attempt.timeline, owner);
    let inputs = latest
        .iter()
        .map(|node| FactualInputV1::Prior(FactualPriorNodeV1::from_record(node)))
        .collect();
    let mut shape = scheduled_shape_of(&attempt.drafts, hash(61), Vec::new(), inputs);
    let source = fold_source(store, attempt.timeline, attempt.observed_through);
    if let FactualTickShapeV1::Scheduled(tick) = &mut shape {
        tick.fold = Some(Box::new(source));
        tick.drivers[0].owner = FactualOwnerIdV1::new(owner.to_owned());
    }
    let segment = ok(store.next_factual_segment(attempt.timeline)).binding;
    commit_declared(store, attempt, declared_in(attempt, segment, &shape));
    latest.as_ref().map(digest_of_step)
}

/// Commit the next step of `owner` after `previous` as the attempt `key`.
fn step<B: Segmented>(
    backend: &mut B,
    previous: &Attempt,
    key: u8,
    owner: &str,
) -> (Attempt, Option<Hash>) {
    let head = head_of(backend.store(), previous.timeline)
        .last_seq
        .as_u64();
    let attempt = Attempt {
        key,
        ..next(previous, head)
    };
    let taken = commit_step(backend, &attempt, owner);
    (attempt, taken)
}

/// The first Tick of a new Timeline as a scheduled one.
fn scheduled_start(fixture: &Fixture) -> Attempt {
    Attempt {
        ingress: PipelineIngressV1::ScheduledAiDriver,
        ..start(fixture)
    }
}

/// A Fork of the fixture's Timeline at its head, with a fixed ID: the digests
/// of the Fork's own nodes bind it.
fn fork_at_head<B: Segmented>(backend: &mut B, fixture: &Fixture) -> TimelineId {
    let at = head_of(backend.store(), fixture.timeline).last_seq;
    let meta = TimelineMeta {
        id: timeline_id(902),
        mode: TimelineMode::Live,
        name: Some("steps".to_owned()),
        owner: None,
        fork_point: Some((fixture.timeline, at)),
    };
    let fork = ok(backend.store().create_timeline_with_meta(meta)).id();
    ok(backend
        .store()
        .set_pipeline_admission_fence(fork, fixture.fence));
    fork
}

/// The Fork's first Tick takes `owner`'s step of the parent's history, and the
/// first Tick after the Fork's own rollover takes the Fork's step from its
/// sealed segment. `cut` is the parent attempt the Fork was cut after.
fn a_fork_takes_the_step_chain<B: Segmented>(
    backend: &mut B,
    fork: TimelineId,
    cut: &Attempt,
    owner: &str,
    inherited: Option<&DependencyNodeRecordV1>,
) {
    assert!(inherited.is_some());
    assert_eq!(
        latest_step(backend.store(), fork, owner).as_ref(),
        inherited
    );
    let at_the_cut = Attempt {
        timeline: fork,
        ..cut.clone()
    };
    let (first, taken) = step(backend, &at_the_cut, 40, owner);
    assert_eq!(taken, inherited.map(digest_of_step));
    let own = latest_step(backend.store(), fork, owner);
    assert!(takes(own.as_ref(), taken));

    fill(backend, fork, 0);
    let (_, again) = step(backend, &first, 41, owner);
    assert_eq!(again, own.as_ref().map(digest_of_step));
    assert_eq!(backend.kept(fork)[0], 1);
    let latest = latest_step(backend.store(), fork, owner);
    assert!(takes(latest.as_ref(), again));
}

/// An idle Driver's step stays two segments back on the Timeline and on a Fork
/// of its head.
fn an_idle_driver_s_step_is_found_two_segments_back<B: Segmented>() {
    let clock = TestClock::at(1_000);
    let mut backend = B::new(&clock);
    let fixture = prepare_fixed(backend.store());
    let timeline = fixture.timeline;
    let mut previous = scheduled_start(&fixture);
    commit_step(&mut backend, &previous, IDLE);
    let idle = latest_step(backend.store(), timeline, IDLE);
    for key in 2..=3 {
        fill(&mut backend, timeline, 0);
        previous = step(&mut backend, &previous, key, BUSY).0;
    }
    assert_eq!(backend.kept(timeline)[0], 2);
    assert_eq!(latest_step(backend.store(), timeline, IDLE), idle);
    assert_eq!(idle.as_ref().map(|node| node.coordinate().tick()), Some(1));

    let fork = fork_at_head(&mut backend, &fixture);
    a_fork_takes_the_step_chain(&mut backend, fork, &previous, IDLE, idle.as_ref());
}

/// A Fork cut from a history of before segments takes its step chain after the
/// parent has rolled over, and after it has rolled over itself.
fn a_fork_from_before_segments_takes_the_step_chain<B, S>(seed: S)
where
    B: Segmented,
    S: Fn(&mut B::Store, TimelineId),
{
    let clock = TestClock::at(1_000);
    let mut backend = B::new(&clock);
    let fixture = prepare_fixed(backend.store());
    let timeline = fixture.timeline;
    ok(backend.store().append(timeline, &drafts(&[b"legacy"])));
    seed(backend.store(), timeline);
    let legacy = latest_step(backend.store(), timeline, "plugin:legacy");
    let fork = fork_at_head(&mut backend, &fixture);
    assert_eq!(backend.kept(timeline), [0, 0, 0]);

    let cut = scheduled_start(&fixture);
    let mut previous = cut.clone();
    for key in 2..=3 {
        fill(&mut backend, timeline, 0);
        previous = step(&mut backend, &previous, key, BUSY).0;
    }
    assert_eq!(backend.kept(timeline)[0], 2);
    a_fork_takes_the_step_chain(&mut backend, fork, &cut, "plugin:legacy", legacy.as_ref());
}

#[test]
fn a_fork_declares_the_step_chain_across_segments() {
    an_idle_driver_s_step_is_found_two_segments_back::<MemoryBackend>();
    an_idle_driver_s_step_is_found_two_segments_back::<SqliteBackend>();
}

#[test]
fn a_fork_made_before_segments_declares_the_step_chain() {
    a_fork_from_before_segments_takes_the_step_chain::<MemoryBackend, _>(|store, timeline| {
        ok(store.seed_factual_prefix(timeline, &[seeded_first_tick()]));
    });
    a_fork_from_before_segments_takes_the_step_chain::<SqliteBackend, _>(|store, timeline| {
        ok(store.seed_factual_prefix(timeline, &[seeded_first_tick()]));
    });
}

/// The `SQLite` virtual-machine steps that `read` takes.
fn steps_of<T>(backend: &mut SqliteBackend, read: impl FnOnce(&SqliteStore) -> T) -> u64 {
    let (_, steps) = ok(backend.store.counted_steps_for_test(read));
    steps
}

/// The steps of the reads a Tick is built and planned from, over a sealed
/// segment of `sealed` Ticks and an open segment of one Tick.
fn read_steps(sealed: u8) -> [u64; 7] {
    let clock = TestClock::at(1_000);
    let mut backend = SqliteBackend::new(&clock);
    let fixture = prepare_fixed(backend.store());
    let timeline = fixture.timeline;
    let mut previous = scheduled_start(&fixture);
    commit_step(&mut backend, &previous, IDLE);
    for key in 2..=sealed {
        previous = step(&mut backend, &previous, key, BUSY).0;
    }
    fill(&mut backend, timeline, 0);
    step(&mut backend, &previous, sealed + 1, BUSY);
    assert_eq!(backend.kept(timeline)[0], 1);
    let fork = fork_at_head(&mut backend, &fixture);
    let [idle, busy] = [IDLE, BUSY].map(|owner| FactualOwnerIdV1::new(owner.to_owned()));

    let next_segment = steps_of(&mut backend, |store| {
        ok(store.next_factual_segment(timeline))
    });
    let head = steps_of(&mut backend, |store| {
        ok(store.last_committed_factual_tick(timeline))
    });
    let sealed_step = steps_of(&mut backend, |store| {
        ok(store.last_step_node(timeline, &idle))
    });
    let open_step = steps_of(&mut backend, |store| {
        ok(store.last_step_node(timeline, &busy))
    });
    let inherited_step = steps_of(&mut backend, |store| ok(store.last_step_node(fork, &idle)));
    let fold = steps_of(&mut backend, |store| ok(store.fold_cursor(timeline)));
    fill(&mut backend, timeline, 0);
    let boundary = steps_of(&mut backend, |store| {
        ok(store.next_factual_segment(timeline))
    });
    [
        next_segment,
        head,
        sealed_step,
        open_step,
        inherited_step,
        fold,
        boundary,
    ]
}

/// The steps of the reads that find a frontier, over `sealed` segments of one
/// Tick each and an open segment of one Tick. The fence's budget allows ten
/// Ticks of one Event.
fn frontier_read_steps(sealed: u8) -> [u64; 6] {
    let clock = TestClock::at(1_000);
    let mut backend = SqliteBackend::new(&clock);
    let fixture = prepare_fixed(backend.store());
    let timeline = fixture.timeline;
    let mut previous = scheduled_start(&fixture);
    commit_step(&mut backend, &previous, IDLE);
    for key in 2..=sealed + 1 {
        fill(&mut backend, timeline, 0);
        previous = step(&mut backend, &previous, key, BUSY).0;
    }
    assert_eq!(backend.kept(timeline)[1], usize::from(sealed));
    let fork = fork_at_head(&mut backend, &fixture);
    let last = u64::from(sealed) + 1;

    let next_segment = steps_of(&mut backend, |store| {
        ok(store.next_factual_segment(timeline))
    });
    let last_cut = steps_of(&mut backend, |store| {
        ok(store.read_sealed_prefix(timeline, last, &[]))
    });
    let first_cut = steps_of(&mut backend, |store| {
        ok(store.read_sealed_prefix(timeline, 1, &[]))
    });
    let fork_cut = steps_of(&mut backend, |store| {
        ok(store.read_sealed_prefix(fork, last, &[]))
    });
    let fork_segment = steps_of(&mut backend, |store| ok(store.next_factual_segment(fork)));
    fill(&mut backend, timeline, 0);
    let boundary = steps_of(&mut backend, |store| {
        ok(store.next_factual_segment(timeline))
    });
    [
        next_segment,
        last_cut,
        first_cut,
        fork_cut,
        fork_segment,
        boundary,
    ]
}

#[test]
fn the_reads_of_a_frontier_do_not_grow_with_the_segments() {
    let few = frontier_read_steps(2);
    assert!(few.iter().all(|&steps| steps > 0), "{few:?}");
    assert_eq!(frontier_read_steps(8), few);
}

#[test]
fn the_reads_of_a_tick_do_not_grow_with_a_sealed_segment() {
    let small = read_steps(2);
    assert!(small.iter().all(|&steps| steps > 0), "{small:?}");
    assert_eq!(read_steps(8), small);
}
