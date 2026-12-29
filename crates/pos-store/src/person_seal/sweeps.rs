//! The key service stops at any step of a command on an owned Timeline: the
//! command then writes nothing.

use std::error::Error;
use std::sync::Arc;

use pos_core::store::{
    AppendDedupKey, AppendDedupScope, AppendIdentity, EventReadBounds, SeqRange,
};
use pos_core::{
    CanonicalBytes, CounterfactualDependencyReadPortV1, CounterfactualInvalidationOutcomeV1,
    CounterfactualTickOutcomeV1, DependencyPageRequestV1, DependencyReadScopeV1, EntityId,
    ErasureContainmentGateV1, Event, EventDraft, EventStore, ForkAdmissionOperationResultV1, Kind,
    PersonSealErrorV1, Seq, Timeline, TimelineId, TimelineMeta, WallTime,
    MAX_DEPENDENCY_PAGE_ROWS_V1,
};

use crate::classified_fork_fixture::{
    batch, draft, facts, hash, node_record, Authority, Host, Spec, PARENT_CUT, TICK_KIND,
};
use crate::fae1_fixture::{pin_policy, request_for, Port, Shape, World};
use crate::failing_keys::{fails_whole, fails_whole_with, KeyedStoreV1};
use crate::memory::MemoryStore;
#[cfg(feature = "sqlite")]
use crate::sqlite::SqliteStore;
use crate::{
    ClassifiedCounterfactualStorePortV1, ForkAttributionIssuerPolicyInstallationPortV1,
    ForkEventAuthorityErrorV1,
};

type TestResult = Result<(), Box<dyn Error>>;

type Seen = Vec<(Timeline, Option<Vec<Event>>)>;

/// Every Timeline with its Events, which a command that failed must not change.
fn seen<S: EventStore>(store: &S) -> Result<Seen, Box<dyn Error>> {
    let mut timelines = store.list_timelines()?;
    timelines.sort_by_key(|timeline| timeline.id().to_string());
    Ok(timelines
        .into_iter()
        .map(|timeline| {
            let events = store.read(timeline.id(), SeqRange::all()).ok();
            (timeline, events)
        })
        .collect())
}

fn gated<S: EventStore>(mut store: S) -> Result<S, Box<dyn Error>> {
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    Ok(store)
}

fn note(payload: &[u8]) -> EventDraft {
    EventDraft::new(
        EntityId::new(),
        Kind::new("note.kept"),
        CanonicalBytes::from_vec(payload.to_vec()),
    )
}

/// Creating, appending to, forking, reading and copying an owned Timeline.
fn timeline_commands_fail_whole<S>(store: S, copy: S) -> TestResult
where
    S: EventStore + KeyedStoreV1,
{
    let mut store = gated(store)?;
    let person = EntityId::new();
    let create =
        |store: &mut S| store.create_timeline_with_meta(TimelineMeta::root_owned("owned", person));
    let (root, refused) = fails_whole(&mut store, seen, create)?;
    assert!(!refused.is_empty());
    let root = root.id();
    let drafts = [note(b"one"), note(b"two")];
    let (appended, refused) = fails_whole(&mut store, seen, |store: &mut S| {
        store.append(root, &drafts)
    })?;
    assert!(!refused.is_empty());
    let first = appended.first().ok_or("no Event")?.id;
    let identity = AppendIdentity::new(
        AppendDedupKey::from_keyed_hash([3; 32]),
        AppendDedupScope::from_keyed_hash([4; 32]),
    );
    let same = note(b"once");
    for _ in 0..2 {
        let (_, refused) = fails_whole(&mut store, seen, |store: &mut S| {
            let now = WallTime::from_micros(1);
            store.append_or_duplicate(root, identity, now, same.clone())
        })?;
        assert!(!refused.is_empty());
    }
    let (child, refused) = fails_whole(&mut store, seen, |store: &mut S| {
        store.fork(root, Seq::from_u64(1), "child")
    })?;
    assert!(!refused.is_empty());
    let child = child.id();
    let (_, refused) = fails_whole(&mut store, seen, |store: &mut S| {
        store.append(child, &[note(b"own")])
    })?;
    assert!(!refused.is_empty());

    let (_, refused) = fails_whole(&mut store, seen, |store: &mut S| {
        let bounds = EventReadBounds::new(128, 128, 8, 8);
        store
            .read(child, SeqRange::all())
            .and_then(|_| store.read_own(child, SeqRange::all()))
            .and_then(|_| store.read_bounded(child, SeqRange::all(), bounds))
            .and_then(|_| store.read_event_by_id(child, first))
            .and_then(|_| store.chain_hash_at(child, Seq::from_u64(2)))
    })?;
    assert!(!refused.is_empty());

    let source = store.get_timeline(root)?.ok_or("no root")?;
    let events = store.read(root, SeqRange::all())?;
    let mut copy = gated(copy)?;
    let (_, refused) = fails_whole(&mut copy, seen, |copy: &mut S| {
        copy.import_committed(source.meta.clone(), &events)
    })?;
    assert!(!refused.is_empty());
    Ok(())
}

#[test]
fn memory_timeline_commands_fail_whole_when_the_key_service_stops() -> TestResult {
    timeline_commands_fail_whole(MemoryStore::new(), MemoryStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_timeline_commands_fail_whole_when_the_key_service_stops() -> TestResult {
    timeline_commands_fail_whole(
        SqliteStore::open_in_memory()?,
        SqliteStore::open_in_memory()?,
    )
}

/// An owned factual parent with two Events.
fn owned_parent<S: EventStore>(store: &mut S) -> Result<TimelineId, Box<dyn Error>> {
    let meta = TimelineMeta::root_owned("classified-owned", EntityId::new());
    let parent = store.create_timeline_with_meta(meta)?.id();
    store.append(parent, &[draft(1, "factual"), draft(2, "factual")])?;
    Ok(parent)
}

/// Admit a classified Fork of an owned parent, with the fixture classifier and
/// facts, while the key service stops at any step.
fn owned_fork<S>(
    store: &mut S,
    authority: &Authority,
    seed: u8,
) -> Result<TimelineId, Box<dyn Error>>
where
    S: Host + KeyedStoreV1,
{
    let parent = owned_parent(store)?;
    let mut operation = seed;
    let (admitted, refused) = fails_whole(store, seen, |store: &mut S| {
        // A refused admission keeps its operation ID, so each run takes a new one.
        operation = operation.wrapping_add(1);
        authority
            .fork(store, parent, PARENT_CUT, operation)
            .and_then(|admitted| admitted.map_err(Box::<dyn Error>::from))
    })?;
    assert!(!refused.is_empty());
    let ForkAdmissionOperationResultV1::Fork(receipt) = admitted else {
        return Err("FCC1 did not admit a Fork".into());
    };
    let fork = receipt.child_id;
    authority.register(store, fork, seed)?;
    store.publish_counterfactual_facts(fork, facts())?;
    Ok(fork)
}

/// Every write and read of a classified Fork of an owned Timeline.
fn classified_commands_fail_whole<S>(store: S) -> TestResult
where
    S: Host
        + KeyedStoreV1
        + ClassifiedCounterfactualStorePortV1
        + CounterfactualDependencyReadPortV1,
{
    let mut store = gated(store)?;
    let authority = Authority::open(&mut store)?;
    let fork = owned_fork(&mut store, &authority, 0x10)?;
    let permit = authority.host_permit(&store, fork)?;
    let (_, refused) = fails_whole(&mut store, seen, |store: &mut S| {
        store.append_classified(
            &authority.session,
            &permit,
            hash(0x71),
            draft(30, TICK_KIND),
        )
    })?;
    assert!(!refused.is_empty());
    let (_, refused) = fails_whole(&mut store, seen, |store: &mut S| {
        store.read_fork_event_suffix(fork, PARENT_CUT + 1)
    })?;
    assert!(!refused.is_empty());

    let ticked = owned_fork(&mut store, &authority, 0x60)?;
    let permit = authority.host_permit(&store, ticked)?;
    let lent = authority.lend(&permit);
    let command = Spec::new(ticked).command()?;
    let first = node_record(17, "a", 1)?;
    let (committed, refused) = fails_whole(&mut store, seen, |store: &mut S| {
        store.commit_classified_counterfactual_invalidation(&command, &first, &lent, hash(0x61))
    })?;
    assert!(!refused.is_empty());
    assert!(matches!(
        committed,
        CounterfactualInvalidationOutcomeV1::Committed(_)
    ));
    let basis = store.current_counterfactual_basis(ticked)?;
    let pair = batch(vec![draft(20, TICK_KIND), draft(21, TICK_KIND)])?;
    let later = node_record(18, "b", 2)?;
    let (appended, refused) = fails_whole(&mut store, seen, |store: &mut S| {
        store.append_classified_counterfactual_tick(
            ticked,
            &basis,
            &pair,
            &later,
            &lent,
            hash(0x62),
        )
    })?;
    assert!(!refused.is_empty());
    assert!(matches!(
        appended,
        CounterfactualTickOutcomeV1::Committed { .. }
    ));

    let at = store.current_fork_generation(ticked)?;
    let scope = DependencyReadScopeV1::ForkGeneration(at);
    let request = DependencyPageRequestV1::try_new(scope, None, MAX_DEPENDENCY_PAGE_ROWS_V1)?;
    let (_, refused) = fails_whole(&mut store, seen, |store: &mut S| {
        store
            .read_dependency_nodes(&request)
            .and_then(|_| store.read_dependency_edges(&request))
    })?;
    assert!(!refused.is_empty());
    Ok(())
}

#[test]
fn memory_classified_commands_fail_whole_when_the_key_service_stops() -> TestResult {
    classified_commands_fail_whole(MemoryStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_classified_commands_fail_whole_when_the_key_service_stops() -> TestResult {
    classified_commands_fail_whole(SqliteStore::open_in_memory()?)
}

/// An imported Fork of an owned Timeline is sealed as a whole, and a second
/// import of it opens what the first one stored.
fn an_import_fails_whole<S>(store: S) -> TestResult
where
    S: Port + KeyedStoreV1 + ForkAttributionIssuerPolicyInstallationPortV1,
{
    let mut store = store;
    let world = World::new(Shape::Mixed, true)?;
    let built = world.build(&crate::fae1_fixture::Spec::default())?;
    world.seed_sealed_destination(&mut store)?;
    pin_policy(&mut store, &built.policy)?;
    let import = |store: &mut S| store.import_verified(&request_for(&world, &built));
    let (_, refused) = fails_whole(&mut store, seen, import)?;
    assert!(!refused.is_empty());
    let (_, refused) = fails_whole(&mut store, seen, import)?;
    assert!(!refused.is_empty());
    Ok(())
}

#[test]
fn a_memory_import_fails_whole_when_the_key_service_stops() -> TestResult {
    an_import_fails_whole(MemoryStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn a_sqlite_import_fails_whole_when_the_key_service_stops() -> TestResult {
    an_import_fails_whole(SqliteStore::open_in_memory()?)
}

/// Each way a key fails, and what a Fork's history answers for it.
const HISTORY_KEY_FAILURES: [(PersonSealErrorV1, ForkEventAuthorityErrorV1); 2] = [
    (
        PersonSealErrorV1::Unavailable,
        ForkEventAuthorityErrorV1::Unavailable,
    ),
    (
        PersonSealErrorV1::KeyNotActive,
        ForkEventAuthorityErrorV1::Erased,
    ),
];

/// `run`, failing at each of its key uses, answers every time with the key
/// failure and never with corrupt authority.
fn reports_key_failures<S, T>(
    store: &mut S,
    mut run: impl FnMut(&mut S) -> Result<T, ForkEventAuthorityErrorV1>,
) -> TestResult
where
    S: EventStore + KeyedStoreV1,
{
    for (failure, expected) in HISTORY_KEY_FAILURES {
        let (_, refused) = fails_whole_with(store, failure, seen, &mut run)?;
        assert!(!refused.is_empty());
        assert_eq!(refused, vec![expected; refused.len()]);
    }
    Ok(())
}

/// The suffix read of a classified Fork, the repeat of an append and its
/// recovery all report a key failure as such.
fn classified_history_reads_report_key_failures<S>(store: S) -> TestResult
where
    S: Host + KeyedStoreV1,
{
    let mut store = gated(store)?;
    let authority = Authority::open(&mut store)?;
    let fork = owned_fork(&mut store, &authority, 0x10)?;
    let permit = authority.host_permit(&store, fork)?;
    let append = |store: &mut S| {
        store.append_classified(
            &authority.session,
            &permit,
            hash(0x71),
            draft(30, TICK_KIND),
        )
    };
    append(&mut store)?;
    reports_key_failures(&mut store, |store: &mut S| {
        store.read_fork_event_suffix(fork, PARENT_CUT + 1)
    })?;
    reports_key_failures(&mut store, append)?;
    reports_key_failures(&mut store, |store: &mut S| {
        store.recover_classified_append(
            &authority.session,
            &permit,
            hash(0x71),
            &draft(30, TICK_KIND),
        )
    })
}

#[test]
fn a_memory_classified_history_read_reports_a_key_failure() -> TestResult {
    classified_history_reads_report_key_failures(MemoryStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn a_sqlite_classified_history_read_reports_a_key_failure() -> TestResult {
    classified_history_reads_report_key_failures(SqliteStore::open_in_memory()?)
}

/// The suffix read of an imported Fork reports a key failure as such.
fn an_imported_suffix_read_reports_key_failures<S>(store: S) -> TestResult
where
    S: Port + KeyedStoreV1 + ForkAttributionIssuerPolicyInstallationPortV1,
{
    let mut store = store;
    let world = World::new(Shape::Mixed, true)?;
    let built = world.build(&crate::fae1_fixture::Spec::default())?;
    world.seed_sealed_destination(&mut store)?;
    pin_policy(&mut store, &built.policy)?;
    store.import_verified(&request_for(&world, &built))?;
    let child = world.child_at(0)?.id;
    reports_key_failures(&mut store, |store: &mut S| {
        store.read_fork_event_suffix(child, PARENT_CUT + 1)
    })
}

#[test]
fn a_memory_imported_suffix_read_reports_a_key_failure() -> TestResult {
    an_imported_suffix_read_reports_key_failures(MemoryStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn a_sqlite_imported_suffix_read_reports_a_key_failure() -> TestResult {
    an_imported_suffix_read_reports_key_failures(SqliteStore::open_in_memory()?)
}

/// An append that is not a repeat writes nothing when a key fails, and answers
/// with the key failure and never with an unknown outcome.
fn a_fresh_classified_append_reports_key_failures<S>(store: S) -> TestResult
where
    S: Host + KeyedStoreV1,
{
    let mut store = gated(store)?;
    let authority = Authority::open(&mut store)?;
    let fork = owned_fork(&mut store, &authority, 0x10)?;
    let permit = authority.host_permit(&store, fork)?;
    // Each failure ends with an accepted append, so the next one takes a new
    // operation.
    for (operation, (failure, expected)) in (0x71..).zip(HISTORY_KEY_FAILURES) {
        let append = |store: &mut S| {
            store.append_classified(
                &authority.session,
                &permit,
                hash(operation),
                draft(30, TICK_KIND),
            )
        };
        let (_, refused) = fails_whole_with(&mut store, failure, seen, append)?;
        assert!(!refused.is_empty());
        assert_eq!(refused, vec![expected; refused.len()]);
    }
    Ok(())
}

#[test]
fn a_memory_fresh_classified_append_reports_a_key_failure() -> TestResult {
    a_fresh_classified_append_reports_key_failures(MemoryStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn a_sqlite_fresh_classified_append_reports_a_key_failure() -> TestResult {
    a_fresh_classified_append_reports_key_failures(SqliteStore::open_in_memory()?)
}
