use std::sync::Arc;

use pos_core::{
    store::{export_timeline_raw, EventStore, SeqRange},
    ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
    ArtifactTransitionRuleV1, CanonicalBytes, EntityId, ErasureArtifactClassV1,
    ErasureContainmentGateV1, ErasureGate, ErasureProtectedOperationV1, ErasureReferenceV1,
    ErasureReplayClaimV1, EventDraft, HostTimelineReadPermitV1, HostTimelineScopeRowV1,
    KeyRegistryStateV1, Kind, RegisteredArtifactV1, ReplayClaimEvaluatorV1, SchemaVersion, Seq,
    TimelineId, TimelineMeta,
};
use pos_store::{memory::MemoryStore, sqlite::SqliteStore};

const EXPORT_DIGEST: ErasureReferenceV1 = ErasureReferenceV1::from_digest([211; 32]);

fn export_evaluation() -> pos_core::ReplayClaimEvaluationV1 {
    ReplayClaimEvaluatorV1::evaluate(
        ErasureReplayClaimV1::Exact,
        &[ArtifactClaimInputV1 {
            registration: RegisteredArtifactV1::new(
                ErasureArtifactClassV1::Export,
                EXPORT_DIGEST,
                ArtifactDataClassV1::StructuralAuditMetadata,
                None,
                ErasureReferenceV1::from_digest([212; 32]),
                ArtifactOptionalityV1::Required,
                ArtifactTransitionRuleV1::PreserveExact,
            ),
            current_claim: ErasureReplayClaimV1::Exact,
            state: ArtifactStateV1::Retained,
        }],
    )
    .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
}

fn draft() -> EventDraft {
    EventDraft {
        entity: EntityId::new(),
        event_type: Kind::new("world.test"),
        payload: CanonicalBytes::from_vec(vec![1]),
        wall_time: None,
        causation_id: None,
        correlation_id: None,
        schema_version: SchemaVersion::V1,
    }
}

fn assert_blocked<S: EventStore>(mut store: S) -> Result<(), Box<dyn std::error::Error>> {
    let timeline = store.create_timeline("erasure-containment")?;
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    gate.block_timeline(timeline.id());
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let second_binding =
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()));
    assert!(second_binding.is_err());

    let append_error = store.append(timeline.id(), &[draft()]).err();
    assert_eq!(
        append_error.map(|error| error.to_string()),
        Some("erasure containment boundary is unavailable".to_owned())
    );
    let read_error = store.read(timeline.id(), SeqRange::all()).err();
    assert_eq!(
        read_error.map(|error| error.to_string()),
        Some("erasure containment boundary is unavailable".to_owned())
    );
    let export_error =
        export_timeline_raw(&store, timeline.id(), EXPORT_DIGEST, &export_evaluation()).err();
    assert_eq!(
        export_error.map(|error| error.to_string()),
        Some("erasure containment boundary is unavailable".to_owned())
    );
    assert_eq!(
        store.list_timelines().err().map(|error| error.to_string()),
        Some("erasure containment boundary is unavailable".to_owned())
    );
    assert_eq!(
        store
            .root_timeline_count_bounded(usize::MAX)
            .err()
            .map(|error| error.to_string()),
        Some("erasure containment boundary is unavailable".to_owned())
    );
    assert_eq!(
        gate.authorize(timeline.id(), ErasureProtectedOperationV1::Export),
        Err(pos_core::ErasureContainmentErrorV1::RecoveryUnavailable)
    );
    Ok(())
}

fn assert_listing_filters_frozen_scope<S: EventStore>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let blocked = store.create_timeline("blocked")?;
    let available = store.create_timeline("available")?;
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    gate.freeze_timeline_for_test(blocked.id());
    store.bind_erasure_gate(gate)?;

    let listed = store.list_timelines()?;
    assert!(listed
        .iter()
        .any(|timeline| timeline.id() == available.id()));
    assert!(!listed.iter().any(|timeline| timeline.id() == blocked.id()));
    assert_eq!(store.root_timeline_count_bounded(0)?, 1);
    assert_eq!(store.root_timeline_count_bounded(usize::MAX)?, 1);
    Ok(())
}

fn assert_unbound_fails_closed<S: EventStore>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let timeline = store.create_timeline("unbound")?;
    let expected = Some("erasure containment boundary is unavailable".to_owned());
    assert_eq!(
        store
            .append(timeline.id(), &[draft()])
            .err()
            .map(|error| error.to_string()),
        expected
    );
    assert_eq!(
        store
            .read(timeline.id(), SeqRange::all())
            .err()
            .map(|error| error.to_string()),
        expected
    );
    assert_eq!(
        store.list_timelines().err().map(|error| error.to_string()),
        expected
    );
    assert_eq!(
        store
            .list_subject_timeline_scope_for_host(
                &ErasureContainmentGateV1::new_test_open().host_timeline_read_permit(),
                EntityId::new(),
                &[],
                None,
                1,
            )
            .err()
            .map(|error| error.to_string()),
        expected
    );
    assert_eq!(
        store
            .root_timeline_count_bounded(usize::MAX)
            .err()
            .map(|error| error.to_string()),
        expected
    );
    Ok(())
}

#[test]
fn memory_store_fails_closed_for_unavailable_erasure_boundary(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_blocked(MemoryStore::new())
}

#[test]
fn sqlite_store_fails_closed_for_unavailable_erasure_boundary(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_blocked(SqliteStore::open_in_memory()?)
}

#[test]
fn memory_store_filters_frozen_scopes_from_listing_and_count(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_listing_filters_frozen_scope(MemoryStore::new())
}

#[test]
fn sqlite_store_filters_frozen_scopes_from_listing_and_count(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_listing_filters_frozen_scope(SqliteStore::open_in_memory()?)
}

#[test]
fn memory_store_without_erasure_gate_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    assert_unbound_fails_closed(MemoryStore::new().without_erasure_gate())
}

#[test]
fn sqlite_store_without_erasure_gate_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    assert_unbound_fails_closed(SqliteStore::open_in_memory()?.without_erasure_gate())
}

fn assert_gate_removal_cannot_rebind<S: RemoveGate>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let timeline = store.create_timeline("bound-then-removed")?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_fail_closed()))?;
    let mut removed = store.without_erasure_gate();
    let replacement =
        removed.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()));
    assert!(replacement.is_err());
    assert_eq!(
        removed
            .create_timeline("unpermitted-after-gate-removal")
            .err()
            .map(|error| error.to_string()),
        Some("erasure containment boundary is unavailable".to_owned())
    );
    assert_eq!(
        removed
            .append(timeline.id(), &[draft()])
            .err()
            .map(|error| error.to_string()),
        Some("erasure containment boundary is unavailable".to_owned())
    );
    assert_eq!(
        removed
            .save_key_registry(&KeyRegistryStateV1::new())
            .err()
            .map(|error| error.to_string()),
        Some("erasure containment boundary is unavailable".to_owned())
    );
    Ok(())
}

trait RemoveGate: EventStore {
    fn without_erasure_gate(self) -> Self;
}

impl RemoveGate for MemoryStore {
    fn without_erasure_gate(self) -> Self {
        Self::without_erasure_gate(self)
    }
}

impl RemoveGate for SqliteStore {
    fn without_erasure_gate(self) -> Self {
        Self::without_erasure_gate(self)
    }
}

#[test]
fn memory_store_gate_removal_cannot_rebind() -> Result<(), Box<dyn std::error::Error>> {
    assert_gate_removal_cannot_rebind(MemoryStore::new())
}

#[test]
fn sqlite_store_gate_removal_cannot_rebind() -> Result<(), Box<dyn std::error::Error>> {
    assert_gate_removal_cannot_rebind(SqliteStore::open_in_memory()?)
}

struct SubjectScopeFixture {
    gate: Arc<ErasureContainmentGateV1>,
    owner: EntityId,
    open: TimelineId,
    frozen: TimelineId,
    foreign: TimelineId,
    child: TimelineId,
}

fn subject_scope_fixture<S: EventStore>(
    store: &mut S,
) -> Result<SubjectScopeFixture, Box<dyn std::error::Error>> {
    let owner = EntityId::new();
    let other = EntityId::new();
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let open = store.create_timeline_with_meta(TimelineMeta::root_owned("open", owner))?;
    let frozen = store.create_timeline_with_meta(TimelineMeta::root_owned("frozen", owner))?;
    let foreign = store.create_timeline_with_meta(TimelineMeta::root_owned("foreign", other))?;
    let child_meta = TimelineMeta {
        owner: Some(other),
        ..TimelineMeta::forked_from(frozen.id(), Seq::ZERO, "child")
    };
    let child = store.create_timeline_with_meta(child_meta)?;
    gate.freeze_timeline_for_test(frozen.id());
    Ok(SubjectScopeFixture {
        gate,
        owner,
        open: open.id(),
        frozen: frozen.id(),
        foreign: foreign.id(),
        child: child.id(),
    })
}

fn subject_scope_list<S: EventStore>(
    store: &S,
    gate: &ErasureContainmentGateV1,
    owner: EntityId,
    excluded: &[TimelineId],
    maximum: usize,
) -> Result<Vec<HostTimelineScopeRowV1>, pos_core::CoreError> {
    let permit = gate.host_timeline_read_permit();
    store.list_subject_timeline_scope_for_host(&permit, owner, excluded, None, maximum)
}

fn subject_scope_row(
    rows: &[HostTimelineScopeRowV1],
    id: TimelineId,
) -> Option<&HostTimelineScopeRowV1> {
    rows.iter().find(|row| row.id == id)
}

fn assert_subject_scope_ids(rows: &[HostTimelineScopeRowV1], fixture: &SubjectScopeFixture) {
    let mut expected = vec![fixture.open, fixture.frozen, fixture.child];
    expected.sort();
    assert_eq!(rows.iter().map(|row| row.id).collect::<Vec<_>>(), expected);
    assert!(rows.iter().all(|row| !row.withheld));
}

fn assert_subject_scope_frozen_row(rows: &[HostTimelineScopeRowV1], fixture: &SubjectScopeFixture) {
    assert_eq!(
        subject_scope_row(rows, fixture.frozen),
        Some(&HostTimelineScopeRowV1 {
            id: fixture.frozen,
            owner: Some(fixture.owner),
            fork_point: None,
            frozen: true,
            withheld: false,
        })
    );
}

fn assert_subject_scope_open_row(rows: &[HostTimelineScopeRowV1], fixture: &SubjectScopeFixture) {
    assert_eq!(
        subject_scope_row(rows, fixture.open).map(|row| (row.owner, row.frozen)),
        Some((Some(fixture.owner), false))
    );
}

fn assert_subject_scope_child_row(rows: &[HostTimelineScopeRowV1], fixture: &SubjectScopeFixture) {
    let child = subject_scope_row(rows, fixture.child);
    assert_eq!(
        child.map(|row| row.fork_point),
        Some(Some((fixture.frozen, Seq::ZERO)))
    );
    assert_eq!(child.map(|row| row.frozen), Some(false));
}

fn assert_hidden_from_the_ordinary_listing<S: EventStore>(
    store: &S,
    id: TimelineId,
) -> Result<(), Box<dyn std::error::Error>> {
    let listed = store.list_timelines()?;
    assert!(!listed.iter().any(|timeline| timeline.id() == id));
    Ok(())
}

fn assert_subject_scope_lists_frozen_and_descendants<S: EventStore>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = subject_scope_fixture(&mut store)?;
    let rows = subject_scope_list(&store, &fixture.gate, fixture.owner, &[], 10)?;
    assert_subject_scope_ids(&rows, &fixture);
    assert_subject_scope_frozen_row(&rows, &fixture);
    assert_subject_scope_open_row(&rows, &fixture);
    assert_subject_scope_child_row(&rows, &fixture);
    assert!(subject_scope_row(&rows, fixture.foreign).is_none());
    assert_hidden_from_the_ordinary_listing(&store, fixture.frozen)
}

fn assert_subject_scope_reports_a_frozen_fork_of_a_frozen_root<S: EventStore>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let owner = EntityId::new();
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let root = store.create_timeline_with_meta(TimelineMeta::root_owned("root", owner))?;
    let child = store.fork(root.id(), Seq::ZERO, "child")?;
    gate.freeze_timeline_for_test(root.id());
    gate.freeze_timeline_for_test(child.id());
    let rows = subject_scope_list(&store, &gate, owner, &[], 10)?;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.frozen));
    Ok(())
}

fn assert_subject_scope_fails_on_an_unavailable_fence<S: EventStore>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let owner = EntityId::new();
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let root = store.create_timeline_with_meta(TimelineMeta::root_owned("root", owner))?;
    gate.block_timeline(root.id());
    let error = subject_scope_list(&store, &gate, owner, &[], 10).err();
    assert_eq!(
        error.map(|error| error.to_string()),
        Some("erasure containment boundary is unavailable".to_owned())
    );
    Ok(())
}

fn assert_subject_scope_starts_from_a_timeline<S: EventStore>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = subject_scope_fixture(&mut store)?;
    let mut expected = vec![fixture.open, fixture.frozen, fixture.child];
    expected.sort();
    let permit = fixture.gate.host_timeline_read_permit();
    let rows = store.list_subject_timeline_scope_for_host(
        &permit,
        fixture.owner,
        &[],
        Some(expected[1]),
        10,
    )?;
    let listed = rows.iter().map(|row| row.id).collect::<Vec<_>>();
    assert_eq!(listed, expected[1..]);
    Ok(())
}

#[test]
fn memory_subject_scope_starts_from_a_timeline() -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_starts_from_a_timeline(MemoryStore::new())
}

#[test]
fn sqlite_subject_scope_starts_from_a_timeline() -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_starts_from_a_timeline(SqliteStore::open_in_memory()?)
}

fn assert_subject_scope_needs_the_bound_gates_permit<S: EventStore>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = subject_scope_fixture(&mut store)?;
    let other_gate = ErasureContainmentGateV1::new_test_open();
    let error = subject_scope_list(&store, &other_gate, fixture.owner, &[], 10).err();
    assert_eq!(
        error.map(|error| error.to_string()),
        Some("erasure containment boundary is unavailable".to_owned())
    );
    Ok(())
}

fn assert_subject_scope_len<S: EventStore>(
    store: &S,
    fixture: &SubjectScopeFixture,
    maximum: usize,
    expected: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let rows = subject_scope_list(store, &fixture.gate, fixture.owner, &[], maximum)?;
    assert_eq!(rows.len(), expected);
    Ok(())
}

fn assert_subject_scope_is_bounded<S: EventStore>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = subject_scope_fixture(&mut store)?;
    assert_subject_scope_len(&store, &fixture, 3, 3)?;
    assert_subject_scope_len(&store, &fixture, 2, 3)?;
    assert_subject_scope_len(&store, &fixture, 1, 2)
}

fn assert_subject_scope_excludes_hosts<S: EventStore>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = subject_scope_fixture(&mut store)?;
    let excluded = [fixture.frozen];
    let rows = subject_scope_list(&store, &fixture.gate, fixture.owner, &excluded, 10)?;
    assert_eq!(
        rows.iter().map(|row| row.id).collect::<Vec<_>>(),
        [fixture.open]
    );
    let stranger = subject_scope_list(&store, &fixture.gate, EntityId::new(), &[], 10)?;
    assert!(stranger.is_empty());
    Ok(())
}

fn assert_subject_scope_validates_the_gate_for_an_empty_selection<S: EventStore>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let gate = Arc::new(ErasureContainmentGateV1::new_fail_closed());
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let error = subject_scope_list(&store, &gate, EntityId::new(), &[], 10).err();
    assert_eq!(
        error.map(|error| error.to_string()),
        Some("erasure containment boundary is unavailable".to_owned())
    );
    Ok(())
}

fn assert_subject_scope_of_an_empty_store_is_empty<S: EventStore>(
    mut store: S,
) -> Result<(), Box<dyn std::error::Error>> {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let rows = subject_scope_list(&store, &gate, EntityId::new(), &[], 10)?;
    assert!(rows.is_empty());
    Ok(())
}

#[test]
fn memory_store_subject_scope_lists_frozen_and_descendants(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_lists_frozen_and_descendants(MemoryStore::new())
}

#[test]
fn sqlite_store_subject_scope_lists_frozen_and_descendants(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_lists_frozen_and_descendants(SqliteStore::open_in_memory()?)
}

#[test]
fn memory_store_subject_scope_reports_a_frozen_fork_of_a_frozen_root(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_reports_a_frozen_fork_of_a_frozen_root(MemoryStore::new())
}

#[test]
fn sqlite_store_subject_scope_reports_a_frozen_fork_of_a_frozen_root(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_reports_a_frozen_fork_of_a_frozen_root(SqliteStore::open_in_memory()?)
}

#[test]
fn memory_store_subject_scope_fails_on_an_unavailable_fence(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_fails_on_an_unavailable_fence(MemoryStore::new())
}

#[test]
fn sqlite_store_subject_scope_fails_on_an_unavailable_fence(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_fails_on_an_unavailable_fence(SqliteStore::open_in_memory()?)
}

#[test]
fn memory_store_subject_scope_needs_the_bound_gates_permit(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_needs_the_bound_gates_permit(MemoryStore::new())
}

#[test]
fn sqlite_store_subject_scope_needs_the_bound_gates_permit(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_needs_the_bound_gates_permit(SqliteStore::open_in_memory()?)
}

#[test]
fn memory_store_subject_scope_is_bounded() -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_is_bounded(MemoryStore::new())
}

#[test]
fn memory_store_subject_scope_excludes_hosts() -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_excludes_hosts(MemoryStore::new())
}

#[test]
fn memory_store_subject_scope_validates_the_gate_for_an_empty_selection(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_validates_the_gate_for_an_empty_selection(MemoryStore::new())
}

#[test]
fn sqlite_store_subject_scope_is_bounded() -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_is_bounded(SqliteStore::open_in_memory()?)
}

#[test]
fn sqlite_store_subject_scope_excludes_hosts() -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_excludes_hosts(SqliteStore::open_in_memory()?)
}

#[test]
fn sqlite_store_subject_scope_validates_the_gate_for_an_empty_selection(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_subject_scope_validates_the_gate_for_an_empty_selection(SqliteStore::open_in_memory()?)
}

#[test]
fn memory_store_subject_scope_of_an_empty_store_is_empty() -> Result<(), Box<dyn std::error::Error>>
{
    assert_subject_scope_of_an_empty_store_is_empty(MemoryStore::new())
}

#[test]
fn sqlite_store_subject_scope_of_an_empty_store_is_empty() -> Result<(), Box<dyn std::error::Error>>
{
    assert_subject_scope_of_an_empty_store_is_empty(SqliteStore::open_in_memory()?)
}

type PrefixList<S> =
    fn(&S, &HostTimelineReadPermitV1, &str) -> Result<Vec<TimelineId>, pos_core::CoreError>;

/// A name prefix finds open and frozen Timelines, for the bound gate only.
fn assert_name_prefix_listing<S: EventStore>(
    mut store: S,
    list: PrefixList<S>,
) -> Result<(), Box<dyn std::error::Error>> {
    let other = ErasureContainmentGateV1::new_test_open().host_timeline_read_permit();
    assert!(list(&store, &other, "kind/").is_err());
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let open = store.create_timeline("kind/open")?.id();
    let frozen = store.create_timeline("kind/frozen")?.id();
    store.create_timeline("other kind/")?;
    gate.freeze_timeline_for_test(frozen);
    let mut found = list(&store, &gate.host_timeline_read_permit(), "kind/")?;
    found.sort();
    let mut expected = [open, frozen];
    expected.sort();
    assert_eq!(found, expected);
    assert!(list(&store, &other, "kind/").is_err());
    Ok(())
}

fn assert_name_prefix_listing_needs_an_available_gate<S: EventStore>(
    mut store: S,
    list: PrefixList<S>,
) -> Result<(), Box<dyn std::error::Error>> {
    let gate = Arc::new(ErasureContainmentGateV1::new_fail_closed());
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let permit = gate.host_timeline_read_permit();
    assert!(list(&store, &permit, "kind/").is_err());
    Ok(())
}

#[test]
fn memory_store_lists_timelines_by_name_prefix() -> Result<(), Box<dyn std::error::Error>> {
    assert_name_prefix_listing(
        MemoryStore::new(),
        MemoryStore::timeline_ids_with_name_prefix,
    )?;
    assert_name_prefix_listing_needs_an_available_gate(
        MemoryStore::new(),
        MemoryStore::timeline_ids_with_name_prefix,
    )
}

#[test]
fn sqlite_store_lists_timelines_by_name_prefix() -> Result<(), Box<dyn std::error::Error>> {
    assert_name_prefix_listing(
        SqliteStore::open_in_memory()?,
        SqliteStore::timeline_ids_with_name_prefix,
    )?;
    assert_name_prefix_listing_needs_an_available_gate(
        SqliteStore::open_in_memory()?,
        SqliteStore::timeline_ids_with_name_prefix,
    )
}
