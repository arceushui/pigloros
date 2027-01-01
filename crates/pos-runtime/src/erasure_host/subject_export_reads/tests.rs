//! The ADR-142 S1 host export reads, on a real host over a Memory store.
//!
//! The expected costs, sequences and payloads are literal values of the
//! fixtures below; a chain hash is read straight from the owned store, never
//! through the read under test.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use pos_core::{
    CanonicalBytes, CorrelationId, EntityId, ErasureHostErrorV1, ErasureRecoveryLimitsV1,
    ErasureReferenceV1, Event, EventDraft, Hash, HostTimelineScopeRowV1, Kind, PersonSealPortV1,
    Seq, Timeline, TimelineId, TimelineMeta,
};
use pos_store::person_seal_test_support::TestPersonKeyServiceV1;
use pos_store::StoreConfig;

use super::{check_export_deadline_at, export_logical_history_v1, CHUNK_BOUNDS, CHUNK_SPAN};
use crate::erasure_host::{ErasureExecutionHostV1, ErasureReadSenderV1};
use crate::subject_export::{ExportReadBudgetV1, ExportReadErrorV1};

/// The read bytes of one fixture Event: 1 payload byte, 12 type bytes and 64.
const FIXTURE_COST: u64 = 77;

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
}

fn host() -> ErasureExecutionHostV1 {
    ok(ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ))
}

fn draft(payload: Vec<u8>) -> EventDraft {
    EventDraft::new(
        EntityId::new(),
        Kind::new("note.fixture"),
        CanonicalBytes::from_vec(payload),
    )
}

/// `count` fixture drafts whose one-byte payloads are `first`, `first + 1`, …
fn drafts(first: u8, count: u8) -> Vec<EventDraft> {
    (0..count)
        .map(|offset| draft(vec![first.wrapping_add(offset)]))
        .collect()
}

fn root(host: &mut ErasureExecutionHostV1, events: &[EventDraft]) -> TimelineMeta {
    let mut commands = ok(host.command_sender());
    let timeline = ok(commands.create_timeline("export root"));
    ok(commands.append(timeline.id(), events));
    timeline.meta
}

fn fork(
    host: &mut ErasureExecutionHostV1,
    parent: TimelineId,
    at: u64,
    events: &[EventDraft],
) -> TimelineMeta {
    let mut commands = ok(host.command_sender());
    let timeline = ok(commands.fork_timeline(parent, Seq::from_u64(at), "export fork"));
    if !events.is_empty() {
        ok(commands.append(timeline.id(), events));
    }
    timeline.meta
}

fn budget(remaining_read_bytes: u64) -> ExportReadBudgetV1 {
    ExportReadBudgetV1 {
        deadline: Instant::now() + Duration::from_mins(1),
        remaining_read_bytes,
    }
}

/// Every call of one member read, from local sequence 1 to `local_head`, or
/// to the first call that answers no Event.
fn read(
    host: &mut ErasureExecutionHostV1,
    meta: &TimelineMeta,
    local_head: u64,
    budget: &mut ExportReadBudgetV1,
) -> Result<Vec<Event>, ExportReadErrorV1> {
    let mut events = Vec::new();
    loop {
        let first = 1 + ok(u64::try_from(events.len()));
        let mut sender = ok(host.read_sender());
        let page = sender.read_export_timeline_member(meta, first, local_head, budget)?;
        let ended = page.is_empty();
        events.extend(page);
        if ended || ok(u64::try_from(events.len())) >= local_head {
            return Ok(events);
        }
    }
}

fn sequences(events: &[Event]) -> Vec<u64> {
    events.iter().map(|event| event.seq.as_u64()).collect()
}

fn payloads(events: &[Event]) -> Vec<u8> {
    events
        .iter()
        .flat_map(|event| event.payload.as_slice().to_vec())
        .collect()
}

fn stored_chain_hash(host: &mut ErasureExecutionHostV1, timeline: TimelineId, at: u64) -> Hash {
    ok(host
        .store
        .host_store()
        .chain_hash_at(timeline, Seq::from_u64(at)))
}

#[test]
fn a_root_member_reads_its_own_events_and_charges_each_one() {
    let mut host = host();
    let meta = root(&mut host, &drafts(1, 3));
    let mut budget = budget(1_000);
    let member = ok(read(&mut host, &meta, 3, &mut budget));
    assert_eq!(sequences(&member), [1, 2, 3]);
    assert_eq!(payloads(&member), [1, 2, 3]);
    assert_eq!(budget.remaining_read_bytes, 1_000 - 3 * FIXTURE_COST);
}

#[test]
fn a_fork_member_reads_only_its_own_segment_renumbered_from_one() {
    let mut host = host();
    let parent = root(&mut host, &drafts(1, 3));
    let child = fork(&mut host, parent.id, 2, &drafts(7, 2));
    let mut budget = budget(1_000);
    let member = ok(read(&mut host, &child, 2, &mut budget));
    assert_eq!(sequences(&member), [1, 2]);
    assert_eq!(payloads(&member), [7, 8]);
    assert_eq!(budget.remaining_read_bytes, 1_000 - 2 * FIXTURE_COST);
}

#[test]
fn a_member_of_257_events_reads_in_two_chunks() {
    let mut host = host();
    let parent = root(&mut host, &drafts(1, 3));
    let mut events = drafts(0, 255);
    events.extend(drafts(255, 2));
    let child = fork(&mut host, parent.id, 3, &events);
    let mut budget = budget(u64::MAX);
    let member = ok(read(&mut host, &child, 257, &mut budget));
    assert_eq!(sequences(&member), (1..=257).collect::<Vec<u64>>());
    let expected: Vec<u8> = (0..=255).chain([0]).collect();
    assert_eq!(payloads(&member), expected);
    assert_eq!(budget.remaining_read_bytes, u64::MAX - 257 * FIXTURE_COST);
}

/// Eight Events of 256 KiB counted bytes are exactly 2 MiB, so one call
/// answers them and the next one the ninth.
#[test]
fn one_call_stops_after_the_event_that_brings_it_to_two_mebibytes() {
    let mut host = host();
    let events: Vec<EventDraft> = (0..9).map(|_| draft(vec![0; 262_068])).collect();
    let meta = root(&mut host, &events);
    let mut budget = budget(u64::MAX);
    let mut sender = ok(host.read_sender());
    let first = ok(sender.read_export_timeline_member(&meta, 1, 9, &mut budget));
    assert_eq!(sequences(&first), (1..=8).collect::<Vec<u64>>());
    assert_eq!(budget.remaining_read_bytes, u64::MAX - 2_097_152);
    let rest = ok(sender.read_export_timeline_member(&meta, 9, 9, &mut budget));
    assert_eq!(sequences(&rest), [9]);
    assert_eq!(budget.remaining_read_bytes, u64::MAX - 9 * 262_144);
}

#[test]
fn a_fork_member_with_head_zero_reads_no_event() {
    let mut host = host();
    let parent = root(&mut host, &drafts(1, 2));
    let child = fork(&mut host, parent.id, 1, &[]);
    let mut budget = budget(5);
    let member = ok(read(&mut host, &child, 0, &mut budget));
    assert!(member.is_empty());
    assert_eq!(budget.remaining_read_bytes, 5);
}

#[test]
fn a_store_holding_fewer_events_than_the_pinned_head_is_incomplete() {
    let mut host = host();
    let meta = root(&mut host, &drafts(1, 3));
    let mut budget = budget(1_000);
    assert_eq!(
        read(&mut host, &meta, 4, &mut budget),
        Err(ExportReadErrorV1::Incomplete)
    );
}

#[test]
fn the_build_read_bytes_bound_its_reads_exactly() {
    let mut host = host();
    let meta = root(&mut host, &drafts(1, 3));
    let mut exact = budget(3 * FIXTURE_COST);
    assert_eq!(read(&mut host, &meta, 3, &mut exact).map(|_| ()), Ok(()));
    assert_eq!(exact.remaining_read_bytes, 0);
    let mut short = budget(3 * FIXTURE_COST - 1);
    assert_eq!(
        read(&mut host, &meta, 3, &mut short),
        Err(ExportReadErrorV1::ReadBytesExceeded)
    );
}

fn expired_budget(remaining_read_bytes: u64) -> ExportReadBudgetV1 {
    ExportReadBudgetV1 {
        deadline: Instant::now(),
        remaining_read_bytes,
    }
}

/// Only the chunk's own check can stop a member read: the chunk is charged
/// before its deadline check.
#[test]
fn a_passed_deadline_stops_a_root_after_its_first_chunk() {
    let mut host = host();
    let meta = root(&mut host, &drafts(1, 1));
    let mut budget = expired_budget(1_000);
    assert_eq!(
        read(&mut host, &meta, 1, &mut budget),
        Err(ExportReadErrorV1::DeadlineExceeded)
    );
    assert_eq!(budget.remaining_read_bytes, 1_000 - FIXTURE_COST);
    let mut empty = expired_budget(1_000);
    assert_eq!(read(&mut host, &meta, 0, &mut empty).map(|_| ()), Ok(()));
}

/// A Fork of head 0 reads no chunk and no parent hash, so it checks nothing.
#[test]
fn a_fork_of_head_zero_checks_no_deadline() {
    let mut host = host();
    let parent = root(&mut host, &drafts(1, 2));
    let child = fork(&mut host, parent.id, 1, &[]);
    let mut budget = expired_budget(1_000);
    assert_eq!(read(&mut host, &child, 0, &mut budget).map(|_| ()), Ok(()));
    assert_eq!(budget.remaining_read_bytes, 1_000);
}

#[test]
fn the_chain_hash_read_of_a_frozen_parent_is_refused_by_the_store_fence() {
    let mut host = host();
    let parent = root(&mut host, &drafts(1, 2));
    host.freeze_timeline_for_test(parent.id);
    let read = ok(host.read_sender()).export_chain_hash_at(parent.id, Seq::from_u64(1));
    assert_eq!(read, Err(ErasureHostErrorV1::AccessFrozen));
}

#[test]
fn a_frozen_member_or_parent_answers_access_frozen() {
    let mut host = host();
    let parent = root(&mut host, &drafts(1, 2));
    let child = fork(&mut host, parent.id, 1, &drafts(5, 1));
    let frozen = Err(ExportReadErrorV1::Host(ErasureHostErrorV1::AccessFrozen));
    host.freeze_timeline_for_test(child.id);
    assert_eq!(read(&mut host, &child, 1, &mut budget(1_000)), frozen);
    let mut host = self::host();
    let parent = root(&mut host, &drafts(1, 2));
    let child = fork(&mut host, parent.id, 1, &drafts(5, 1));
    host.freeze_timeline_for_test(parent.id);
    assert_eq!(read(&mut host, &child, 1, &mut budget(1_000)), frozen);
    assert_eq!(read(&mut host, &child, 0, &mut budget(1_000)), frozen);
}

#[test]
fn a_store_read_error_is_a_host_error() {
    let mut host = host();
    let meta = root(&mut host, &[draft(vec![0; 262_145])]);
    let failed = Err(ExportReadErrorV1::Host(ErasureHostErrorV1::AdapterFailure));
    assert_eq!(read(&mut host, &meta, 1, &mut budget(u64::MAX)), failed);
}

#[test]
fn the_redaction_generation_starts_at_zero_and_follows_an_elcg1_commit() {
    let mut host = host();
    assert_eq!(ok(host.read_sender()).export_redaction_generation(), Ok(0));
    ok(host.raise_redaction_generation_for_test());
    assert_eq!(ok(host.read_sender()).export_redaction_generation(), Ok(1));
}

#[test]
fn a_stale_sender_reads_neither_the_generation_nor_a_chain_hash() {
    let mut host = host();
    let parent = root(&mut host, &drafts(1, 1));
    let mut stale = ErasureReadSenderV1 {
        host: &mut host,
        generation: ErasureReferenceV1::from_digest([129; 32]),
    };
    assert_eq!(
        stale.export_redaction_generation(),
        Err(ErasureHostErrorV1::StaleGeneration)
    );
    assert_eq!(
        stale.export_chain_hash_at(parent.id, Seq::from_u64(1)),
        Err(ErasureHostErrorV1::StaleGeneration)
    );
}

#[test]
fn the_chain_hash_read_returns_the_stored_hash() {
    let mut host = host();
    let parent = root(&mut host, &drafts(1, 2));
    let expected = stored_chain_hash(&mut host, parent.id, 1);
    let read = ok(host.read_sender()).export_chain_hash_at(parent.id, Seq::from_u64(1));
    assert_eq!(read, Ok(expected));
}

/// The per-call chunk bounds are the literal `listEvents` values, and the
/// call's total is 256 × (256 KiB + 64 KiB).
#[test]
fn the_chunk_bounds_are_the_list_events_bounds() {
    assert_eq!(CHUNK_BOUNDS.max_payload_bytes(), 262_144);
    assert_eq!(CHUNK_BOUNDS.max_event_type_bytes(), 65_536);
    assert_eq!(CHUNK_BOUNDS.max_fork_depth(), 64);
    assert_eq!(CHUNK_BOUNDS.max_events(), 256);
    assert_eq!(CHUNK_BOUNDS.max_total_bytes(), 83_886_080);
    assert_eq!(CHUNK_BOUNDS.max_elapsed_micros(), 5_000_000);
    assert!(CHUNK_BOUNDS.stops_at_bytes());
    assert_eq!(CHUNK_SPAN, 255);
}

/// The deadline has passed at the deadline itself, not one instant before.
#[test]
fn the_deadline_passes_at_the_deadline_itself() {
    let budget = budget(0);
    let earlier = ok(budget
        .deadline
        .checked_sub(Duration::from_millis(1))
        .ok_or("no earlier instant"));
    let later = budget.deadline + Duration::from_millis(1);
    assert_eq!(check_export_deadline_at(&budget, earlier), Ok(()));
    assert_eq!(
        check_export_deadline_at(&budget, budget.deadline),
        Err(ExportReadErrorV1::DeadlineExceeded)
    );
    assert_eq!(
        check_export_deadline_at(&budget, later),
        Err(ExportReadErrorV1::DeadlineExceeded)
    );
}

fn subject_owned_root(host: &mut ErasureExecutionHostV1, owner: EntityId) -> TimelineMeta {
    let mut commands = ok(host.command_sender());
    ok(commands.create_owned_timeline("scope root", owner)).meta
}

fn subject_scope_read(
    host: &mut ErasureExecutionHostV1,
    owner: EntityId,
    host_roots: &[TimelineId],
    maximum: usize,
) -> Vec<HostTimelineScopeRowV1> {
    let mut sender = ok(host.read_sender());
    ok(sender.export_subject_timeline_scope(owner, host_roots, None, maximum))
}

fn subject_scope_ids(rows: &[HostTimelineScopeRowV1]) -> Vec<TimelineId> {
    rows.iter().map(|row| row.id).collect()
}

fn subject_scope_frozen_of(rows: &[HostTimelineScopeRowV1], id: TimelineId) -> Option<bool> {
    rows.iter().find(|row| row.id == id).map(|row| row.frozen)
}

#[test]
fn the_subject_scope_lists_a_frozen_owned_root_the_ordinary_listing_hides() {
    let mut host = host();
    let owner = EntityId::new();
    let open = subject_owned_root(&mut host, owner);
    let frozen = subject_owned_root(&mut host, owner);
    let foreign = subject_owned_root(&mut host, EntityId::new());
    host.freeze_timeline_for_test(frozen.id);
    let rows = subject_scope_read(&mut host, owner, &[], 10);
    let mut expected = vec![open.id, frozen.id];
    expected.sort();
    assert_eq!(subject_scope_ids(&rows), expected);
    assert_eq!(subject_scope_frozen_of(&rows, open.id), Some(false));
    assert_eq!(subject_scope_frozen_of(&rows, frozen.id), Some(true));
    assert_eq!(subject_scope_frozen_of(&rows, foreign.id), None);
    let listed = subject_listed_timeline_ids(&mut host);
    assert!(listed.contains(&open.id));
    assert!(!listed.contains(&frozen.id));
}

fn subject_listed_timeline_ids(host: &mut ErasureExecutionHostV1) -> Vec<TimelineId> {
    let mut sender = ok(host.read_sender());
    let timelines = ok(sender.timelines());
    timelines.iter().map(Timeline::id).collect()
}

#[test]
fn the_subject_scope_lists_a_fork_of_a_frozen_root_with_its_fork_point() {
    let mut host = host();
    let owner = EntityId::new();
    let root = subject_owned_root(&mut host, owner);
    let child = fork(&mut host, root.id, 0, &[]);
    host.freeze_timeline_for_test(root.id);
    let rows = subject_scope_read(&mut host, owner, &[], 10);
    assert_eq!(subject_scope_frozen_of(&rows, root.id), Some(true));
    assert_eq!(subject_scope_frozen_of(&rows, child.id), Some(false));
    let listed = rows.iter().find(|row| row.id == child.id);
    assert_eq!(listed.map(|row| row.owner), Some(Some(owner)));
    assert_eq!(
        listed.map(|row| row.fork_point),
        Some(Some((root.id, Seq::ZERO)))
    );
}

#[test]
fn the_subject_scope_reports_a_frozen_root_and_its_frozen_fork_both_frozen() {
    let mut host = host();
    let owner = EntityId::new();
    let root = subject_owned_root(&mut host, owner);
    let child = fork(&mut host, root.id, 0, &[]);
    host.freeze_timeline_for_test(root.id);
    host.freeze_timeline_for_test(child.id);
    let rows = subject_scope_read(&mut host, owner, &[], 10);
    assert_eq!(subject_scope_frozen_of(&rows, root.id), Some(true));
    assert_eq!(subject_scope_frozen_of(&rows, child.id), Some(true));
}

#[test]
fn the_subject_scope_holds_one_row_past_its_maximum_and_leaves_hosts_out() {
    let mut host = host();
    let owner = EntityId::new();
    let first = subject_owned_root(&mut host, owner);
    subject_owned_root(&mut host, owner);
    subject_owned_root(&mut host, owner);
    assert_eq!(subject_scope_read(&mut host, owner, &[], 3).len(), 3);
    assert_eq!(subject_scope_read(&mut host, owner, &[], 2).len(), 3);
    assert_eq!(subject_scope_read(&mut host, owner, &[], 1).len(), 2);
    let rest = subject_scope_read(&mut host, owner, &[first.id], 10);
    assert_eq!(rest.len(), 2);
    assert_eq!(subject_scope_frozen_of(&rest, first.id), None);
}

#[test]
fn the_subject_scope_of_an_empty_store_or_a_stranger_is_empty() {
    let mut host = host();
    assert!(subject_scope_read(&mut host, EntityId::new(), &[], 10).is_empty());
    subject_owned_root(&mut host, EntityId::new());
    assert!(subject_scope_read(&mut host, EntityId::new(), &[], 10).is_empty());
}

#[test]
fn the_subject_scope_starts_from_the_named_timeline() {
    let mut host = host();
    let owner = EntityId::new();
    let mut expected = [
        subject_owned_root(&mut host, owner).id,
        subject_owned_root(&mut host, owner).id,
        subject_owned_root(&mut host, owner).id,
    ];
    expected.sort();
    let mut sender = ok(host.read_sender());
    let rows = ok(sender.export_subject_timeline_scope(owner, &[], Some(expected[1]), 10));
    assert_eq!(subject_scope_ids(&rows), expected[1..]);
}

fn claim_draft(entity: EntityId, event_type: &str, correlation: CorrelationId) -> EventDraft {
    let mut draft = EventDraft::new(
        entity,
        Kind::new(event_type),
        CanonicalBytes::from_vec(vec![1]),
    );
    draft.correlation_id = Some(correlation);
    draft
}

#[test]
fn the_export_claim_reads_reach_the_store() {
    let mut host = host();
    let entities = [EntityId::new(), EntityId::new()];
    let correlation = CorrelationId::new();
    let (exports, committed) = {
        let mut commands = ok(host.command_sender());
        let exports = ok(commands.create_timeline("exports")).meta.id;
        let drafts = [
            claim_draft(entities[0], "export.request.v1", CorrelationId::new()),
            claim_draft(entities[1], "export.volume.v1", correlation),
        ];
        (exports, ok(commands.append(exports, &drafts)))
    };
    let mut sender = ok(host.read_sender());
    let by_entity = ok(sender.export_claim_by_entity(exports, entities[0]));
    assert_eq!(by_entity.map(|event| event.id), Some(committed[0].id));
    let by_correlation = ok(sender.export_claim_by_correlation(exports, correlation));
    assert_eq!(by_correlation.map(|event| event.id), Some(committed[1].id));
    assert_eq!(sender.export_request_count(exports, 10), Ok(1));
}

#[test]
fn a_stale_sender_reads_no_export_claim() {
    let mut host = host();
    let mut stale = ErasureReadSenderV1 {
        host: &mut host,
        generation: ErasureReferenceV1::from_digest([129; 32]),
    };
    let claims = [
        stale
            .export_claim_by_entity(TimelineId::new(), EntityId::new())
            .map(drop),
        stale
            .export_claim_by_correlation(TimelineId::new(), CorrelationId::new())
            .map(drop),
        stale.export_request_count(TimelineId::new(), 1).map(drop),
    ];
    assert_eq!(claims, [Err(ErasureHostErrorV1::StaleGeneration); 3]);
}

#[test]
fn a_stale_sender_reads_no_subject_scope() {
    let mut host = host();
    let mut stale = ErasureReadSenderV1 {
        host: &mut host,
        generation: ErasureReferenceV1::from_digest([129; 32]),
    };
    assert_eq!(
        stale.export_subject_timeline_scope(EntityId::new(), &[], None, 1),
        Err(ErasureHostErrorV1::StaleGeneration)
    );
}

#[test]
fn a_name_prefix_finds_the_open_and_the_frozen_timelines() {
    let mut host = host();
    let named = |host: &mut ErasureExecutionHostV1, name: &str| {
        ok(ok(host.command_sender()).create_timeline(name)).meta.id
    };
    let open = named(&mut host, "kind/open");
    let frozen = named(&mut host, "kind/frozen");
    named(&mut host, "other kind/");
    host.freeze_timeline_for_test(frozen);
    let mut found = ok(ok(host.read_sender()).timeline_ids_with_name_prefix("kind/"));
    found.sort();
    let mut expected = [open, frozen];
    expected.sort();
    assert_eq!(found, expected);
}

#[test]
fn the_current_key_epochs_follow_the_key_rows() {
    let mut host = host();
    let person = EntityId::new();
    assert!(ok(ok(host.read_sender()).person_key_epochs()).is_empty());
    ok(host.assign_test_person_key(person));
    ok(host.destroy_test_person_key(person));
    ok(host.renew_test_person_key(person));
    let epochs = ok(ok(host.read_sender()).person_key_epochs());
    assert_eq!(epochs.into_iter().collect::<Vec<_>>(), [(person, 2)]);
}

#[test]
fn a_stale_sender_lists_no_names_and_no_key_epochs() {
    let mut host = host();
    let mut stale = ErasureReadSenderV1 {
        host: &mut host,
        generation: ErasureReferenceV1::from_digest([129; 32]),
    };
    assert_eq!(
        stale.timeline_ids_with_name_prefix("kind/"),
        Err(ErasureHostErrorV1::StaleGeneration)
    );
    assert_eq!(
        stale.person_key_epochs(),
        Err(ErasureHostErrorV1::StaleGeneration)
    );
}

/// The keyed digest that the test key service's first key of `person` makes.
fn first_key_mac(person: EntityId, digest: &[u8; 32]) -> (u64, [u8; 32]) {
    let service = TestPersonKeyServiceV1;
    let key = ok(service.person_key(person, Some(1), None));
    (1, ok(ok(service.lend(&key)).room_request_mac(digest)))
}

#[test]
fn the_host_answers_what_a_person_has_over_either_store() {
    for config in [StoreConfig::Memory, StoreConfig::SqliteInMemory] {
        let mut host = ok(ErasureExecutionHostV1::open_verified_empty(
            config,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        ));
        let person = EntityId::new();
        let owned = subject_owned_root(&mut host, person).id;
        let unowned = ok(ok(host.command_sender()).create_timeline("clear root"))
            .meta
            .id;
        ok(host.assign_test_person_key(person));
        let digest = [7; 32];
        assert_eq!(
            host.room_request_mac(person, None, &digest),
            Ok(first_key_mac(person, &digest))
        );
        let mut sender = ok(host.read_sender());
        assert_eq!(
            ok(sender.person_key_epochs()),
            BTreeMap::from([(person, 1)])
        );
        assert_eq!(ok(sender.timeline_ids_with_name_prefix("scope ")), [owned]);
        assert_eq!(sender.recorded_timeline_owner(owned), Ok(Some(person)));
        assert_eq!(sender.recorded_timeline_owner(unowned), Ok(None));
    }
}

fn history(
    host: &mut ErasureExecutionHostV1,
    meta: &TimelineMeta,
    local_head: u64,
    budget: &mut ExportReadBudgetV1,
) -> Result<Vec<Event>, ExportReadErrorV1> {
    let own = ok(read(host, meta, local_head, &mut self::budget(u64::MAX)));
    ok(host.read_sender())
        .read_export_inherited_history(meta, 1, budget)
        .map(|inherited| export_logical_history_v1(meta, inherited, own))
}

#[test]
fn a_root_history_is_its_own_segment_and_reads_nothing_more() {
    let mut host = host();
    let meta = root(&mut host, &drafts(1, 3));
    let mut budget = expired_budget(0);
    let events = ok(history(&mut host, &meta, 3, &mut budget));
    assert_eq!(sequences(&events), [1, 2, 3]);
    assert_eq!(payloads(&events), [1, 2, 3]);
    assert_eq!(budget.remaining_read_bytes, 0);
}

#[test]
fn a_fork_of_a_fork_reads_each_ancestor_up_to_its_fork_point() {
    let mut host = host();
    let parent = root(&mut host, &drafts(1, 3));
    let child = fork(&mut host, parent.id, 2, &drafts(7, 2));
    let grandchild = fork(&mut host, child.id, 3, &drafts(9, 1));
    let mut budget = budget(3 * FIXTURE_COST);
    let events = ok(history(&mut host, &grandchild, 1, &mut budget));
    assert_eq!(sequences(&events), [1, 2, 3, 4]);
    assert_eq!(payloads(&events), [1, 2, 7, 9]);
    assert_eq!(budget.remaining_read_bytes, 0);
}

#[test]
fn inherited_events_are_bounded_by_their_own_read_bytes_and_deadline() {
    let mut host = host();
    let parent = root(&mut host, &drafts(1, 3));
    let child = fork(&mut host, parent.id, 3, &[]);
    let mut short = budget(3 * FIXTURE_COST - 1);
    assert_eq!(
        history(&mut host, &child, 0, &mut short),
        Err(ExportReadErrorV1::ReadBytesExceeded)
    );
    assert_eq!(
        history(&mut host, &child, 0, &mut expired_budget(1_000)),
        Err(ExportReadErrorV1::DeadlineExceeded)
    );
}

#[test]
fn the_history_of_a_fork_of_a_frozen_parent_is_access_frozen() {
    let mut host = host();
    let parent = root(&mut host, &drafts(1, 2));
    let child = fork(&mut host, parent.id, 1, &[]);
    host.freeze_timeline_for_test(parent.id);
    let refused =
        ok(host.read_sender()).read_export_inherited_history(&child, 1, &mut budget(1_000));
    assert_eq!(
        refused,
        Err(ExportReadErrorV1::Host(ErasureHostErrorV1::AccessFrozen))
    );
}
