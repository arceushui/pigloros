//! The on-demand Projection read on the production composition: a bound
//! `SQLite` host, a provisioned Local Principal and World observations
//! seeded through the host port.

use std::time::Duration;

use pos_core::{decision_previews_timeline, CanonicalBytes, CoreError, EventDraft, Kind};
use pos_plugin_world::{WorldObservationV1, EVENT_TYPE_OBSERVATION_V1};
use pos_store::StoreConfig;

use super::*;
use crate::{
    decision_preview::tests::{on_host, served_with, Served},
    executor::{decision_preview::tests::actor, StoreExecutorError},
    simulated_action::ReleaseActionCatalogueV1,
    telemetry::tests::series,
    GatewayOperationV1,
};

/// The time budget the direct store steps run under.
const FIVE: Duration = Duration::from_secs(5);

/// The next chunk of `run`, which must not fail.
fn next<E: Fn() -> Duration>(run: &mut ProjectionRunV1<E>) -> Option<(SeqRange, EventReadBounds)> {
    must(run.next_chunk())
}

/// A clock that always reads `time`.
fn clock_at(time: Duration) -> impl Fn() -> Duration {
    move || time
}

/// The operations of a Principal that reads Projections and may not act.
const READING: [GatewayOperationV1; 1] = [GatewayOperationV1::READ_PROJECTION];
/// The operations of a Principal that reads Projections and may act.
const SEEING: [GatewayOperationV1; 2] = [
    GatewayOperationV1::READ_PROJECTION,
    GatewayOperationV1::SUBMIT_WORLD_ACTION,
];

/// The value of `result`; a fixture failure ends the test with its Debug
/// text (these tests end with an explicit shutdown, so they cannot use `?`).
pub(crate) fn must<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        use std::io::Write as _;
        drop(writeln!(
            std::io::stderr().lock(),
            "fixture failure: {error:?}"
        ));
        std::panic::resume_unwind(Box::new(format!("{error:?}")))
    })
}

/// A served Gateway whose Principal holds `grants` beyond the fixture ones.
pub(crate) async fn served_granting(
    directory: &tempfile::TempDir,
    grants: &[GatewayOperationV1],
) -> Served {
    let catalogue = (
        &ReleaseActionCatalogueV1 { registers: false }
            as &dyn crate::simulated_action::InstalledActionCatalogueV1,
        &[][..],
    );
    must(served_with(directory, grants, catalogue).await)
}

/// A served Gateway whose Principal may read Projections and act.
async fn seeing(directory: &tempfile::TempDir) -> Served {
    served_granting(directory, &SEEING).await
}

/// One World observation of `body` at `tick`, as its draft.
pub(crate) fn observation(body: EntityId, tick: u64) -> EventDraft {
    observation_at(body, tick, 1.0)
}

/// [`observation`] of a body at `pos_x`.
pub(crate) fn observation_at(body: EntityId, tick: u64, pos_x: f32) -> EventDraft {
    let payload = WorldObservationV1 {
        body_entity_id: body,
        tick,
        step_index: 0,
        pos_x,
        pos_y: 2.0,
        pos_z: 3.0,
        orient_w: 1.0,
        orient_x: 0.0,
        orient_y: 0.0,
        orient_z: 0.0,
        vel_lin_x: 0.0,
        vel_lin_y: 0.0,
        vel_lin_z: 0.0,
        vel_ang_x: 0.0,
        vel_ang_y: 0.0,
        vel_ang_z: 0.0,
        sensor_kind: 0,
        sensor_value: Vec::new(),
    }
    .encode();
    EventDraft::new(body, Kind::new(EVENT_TYPE_OBSERVATION_V1), must(payload))
}

/// Create a root Timeline owned by the fixture actor and append one
/// observation per body of `bodies`, at the tick of its position.
pub(crate) async fn root_with(gateway: &Gateway, bodies: &[EntityId]) -> TimelineId {
    let timeline = TimelineId::new();
    let drafts = (1..)
        .zip(bodies)
        .map(|(tick, body)| observation(*body, tick))
        .collect();
    root_holding(gateway, timeline, drafts).await;
    timeline
}

/// Create the root `timeline`, owned by the fixture actor, holding `drafts`.
pub(crate) async fn root_holding(gateway: &Gateway, timeline: TimelineId, drafts: Vec<EventDraft>) {
    let owner = must(actor());
    must(
        on_host(gateway, move |host| {
            host.command_sender()
                .and_then(|mut commands| {
                    commands.create_owned_root_with_id(timeline, "root", owner)
                })
                .map_err(|error| format!("{error:?}"))?;
            host.command_sender()
                .and_then(|mut commands| commands.append(timeline, &drafts))
                .map(drop)
                .map_err(|error| format!("{error:?}"))
        })
        .await,
    );
}

/// `count` fresh body entities.
pub(crate) fn bodies(count: usize) -> Vec<EntityId> {
    (0..count).map(|_| EntityId::new()).collect()
}

/// The digest a withheld entry of `body` serves, computed from its bytes.
pub(crate) fn withheld_digest_of(body: EntityId) -> pos_core::Hash {
    let mut preimage = b"PiglorOS.GatewayProjectionStateWithheld.v1\0".to_vec();
    preimage.extend_from_slice(&body.inner().to_bytes());
    pos_core::Hash::from_bytes(*blake3::hash(&preimage).as_bytes())
}

/// The `state_root` of a withheld cut of `bodies`, computed from their bytes.
pub(crate) fn withheld_root_of(bodies: &[EntityId]) -> pos_core::Hash {
    let mut cut = Vec::new();
    for body in sorted(bodies.to_vec()) {
        cut.extend_from_slice(&body.inner().to_bytes());
        cut.extend_from_slice(withheld_digest_of(body).as_bytes());
    }
    pos_core::Hash::from_bytes(*blake3::hash(&cut).as_bytes())
}

/// The entries of a withheld page of `bodies`.
pub(crate) fn withheld_entries(bodies: &[EntityId]) -> serde_json::Value {
    sorted(bodies.to_vec())
        .into_iter()
        .map(|body| {
            let digest = blake3::Hash::from_bytes(*withheld_digest_of(body).as_bytes()).to_hex();
            serde_json::json!({
                "owner": "world",
                "entity_id": body.to_string(),
                "state_schema_id": "world.body.v1",
                "state_digest": digest.as_str(),
            })
        })
        .collect()
}

/// The permit of the fixture actor's Projection read decision.
pub(crate) async fn permit_for(
    gateway: &Gateway,
    timeline: TimelineId,
) -> GatewayOperationPermitV1 {
    must(
        gateway
            .authorize_operation(
                GatewayOperationV1::READ_PROJECTION,
                Some(must(actor())),
                Some(timeline),
                None,
            )
            .await,
    )
}

/// The request for the cut `at_seq` of `timeline`.
fn request_at(timeline: TimelineId, at_seq: Option<u64>) -> ProjectionRequestV1 {
    ProjectionRequestV1 {
        timeline_id: timeline,
        at_seq: at_seq.map(Seq::from_u64),
        after: None,
        limit: must(ProjectionPageLimitV1::from_entry_count_v1(100).ok_or("limit")),
    }
}

/// The read of `request` under a fresh permit of the fixture actor.
async fn read_page(
    gateway: &Gateway,
    request: ProjectionRequestV1,
) -> Result<ProjectionV1, GatewayError> {
    let permit = permit_for(gateway, request.timeline_id).await;
    gateway.read_projection(permit, request).await
}

/// The read of `timeline` after a permit was decided and the store stopped.
async fn read_after_stop(
    served: &Served,
    timeline: TimelineId,
) -> Result<ProjectionV1, GatewayError> {
    let permit = permit_for(&served.gateway, timeline).await;
    must(served.gateway.store.shutdown().await);
    served
        .gateway
        .read_projection(permit, request_at(timeline, None))
        .await
}

/// The read of the cut `at_seq` of `timeline` under `budgets`.
async fn read_within(
    served: &Served,
    (timeline, at_seq): (TimelineId, Option<u64>),
    budgets: ProjectionBudgetsV1,
) -> Result<ProjectionV1, GatewayError> {
    let permit = permit_for(&served.gateway, timeline).await;
    let request = request_at(timeline, at_seq);
    served
        .gateway
        .read_projection_within(permit, request, budgets)
        .await
}

/// The read of the cut `at_seq` of `timeline`, which must be answered.
async fn read_cut(served: &Served, timeline: TimelineId, at_seq: Option<u64>) -> ProjectionV1 {
    must(read_within(served, (timeline, at_seq), ProjectionBudgetsV1::default()).await)
}

/// The entities of the entries of `view`.
fn entities_of(view: &ProjectionV1) -> Vec<EntityId> {
    view.page
        .entries
        .iter()
        .map(|entry| entry.entity_id)
        .collect()
}

/// `bodies` in entity order.
fn sorted(mut bodies: Vec<EntityId>) -> Vec<EntityId> {
    bodies.sort_by_key(|body| body.inner().to_bytes());
    bodies
}

/// Freeze `timeline` as an erasure of its owner does.
pub(crate) async fn freeze(gateway: &Gateway, timeline: TimelineId) {
    must(
        on_host(gateway, move |host| {
            host.freeze_timeline_for_test(timeline);
            Ok(())
        })
        .await,
    );
}

/// The payload and type bytes of one observation Event.
fn observation_cost() -> usize {
    observation(EntityId::new(), 1).payload.as_slice().len() + EVENT_TYPE_OBSERVATION_V1.len()
}

/// Stop the Gateway of `served`.
async fn stop(served: &Served) {
    must(served.gateway.shutdown().await);
}

#[tokio::test]
async fn an_empty_root_folds_to_an_empty_page() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = root_with(&served.gateway, &[]).await;
    let view = read_cut(&served, timeline, None).await;
    assert_eq!(view.at_seq, Seq::ZERO);
    assert!(view.page.entries.is_empty() && !view.page.more_remain);
    let empty = pos_core::Hash::from_bytes(*blake3::hash(b"").as_bytes());
    assert_eq!(view.page.state_root, empty);
    assert_eq!(view.page.withheld_state_root, empty);
    assert_eq!(view.timeline_id, timeline);
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn observations_fold_in_entity_order_at_the_head() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let bodies = bodies(3);
    let timeline = root_with(&served.gateway, &bodies).await;
    let view = read_cut(&served, timeline, None).await;
    assert_eq!(view.at_seq, Seq::from_u64(3));
    assert_eq!(entities_of(&view), sorted(bodies));
    let entry = &view.page.entries[0];
    assert!(entry.state.get("tick").is_some());
    assert!(view.values_shown);
    assert_eq!(
        view.mode.disclosure()["mode_profile_id"],
        "gateway-mode-local-v1"
    );
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_cut_folds_only_its_prefix() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let bodies = bodies(3);
    let timeline = root_with(&served.gateway, &bodies).await;
    let prefix = sorted(bodies[..2].to_vec());
    assert_eq!(
        entities_of(&read_cut(&served, timeline, Some(2)).await),
        prefix
    );
    assert!(entities_of(&read_cut(&served, timeline, Some(0)).await).is_empty());
    let at_head = read_cut(&served, timeline, Some(3)).await;
    assert_eq!(at_head.page.entries.len(), 3);
    stop(&served).await;
    drop(served);
}

/// A read of a cut behind the head counts how far behind it is.
#[tokio::test]
async fn a_cut_behind_the_head_counts_its_lag() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = root_with(&served.gateway, &bodies(12)).await;
    let view = read_cut(&served, timeline, Some(5)).await;
    assert_eq!(view.at_seq, Seq::from_u64(5));
    let text = series(&served.gateway.telemetry);
    assert!(text.contains("piglor_projection_lag_events_bucket{le=\"1\"} 0\n"));
    assert!(text.contains("piglor_projection_lag_events_bucket{le=\"10\"} 1\n"));
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_cut_above_the_head_does_not_exist() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = root_with(&served.gateway, &bodies(3)).await;
    let above = read_within(&served, (timeline, Some(4)), ProjectionBudgetsV1::default()).await;
    assert!(matches!(above, Err(GatewayError::ResourceUnavailable)));
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_page_continues_after_its_last_entity() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let bodies = bodies(3);
    let timeline = root_with(&served.gateway, &bodies).await;
    let mut request = request_at(timeline, None);
    request.limit = must(ProjectionPageLimitV1::from_entry_count_v1(2).ok_or("limit"));
    let first = must(read_page(&served.gateway, request).await);
    assert!(first.page.more_remain);
    request.after = first.page.entries.last().map(|entry| entry.entity_id);
    let second = must(read_page(&served.gateway, request).await);
    let all = [entities_of(&first), entities_of(&second)].concat();
    assert_eq!(first.page.withheld_state_root, withheld_root_of(&bodies));
    assert_eq!((all, second.page.more_remain), (sorted(bodies), false));
    assert_eq!(first.page.state_root, second.page.state_root);
    assert_eq!(
        first.page.withheld_state_root,
        second.page.withheld_state_root
    );
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn only_a_recorded_root_client_timeline_is_folded() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let budgets = ProjectionBudgetsV1::default();
    for timeline in [decision_previews_timeline(), TimelineId::new()] {
        let read = read_within(&served, (timeline, None), budgets).await;
        assert!(matches!(read, Err(GatewayError::ResourceUnavailable)));
    }
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_frozen_timeline_is_deleted() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = root_with(&served.gateway, &bodies(2)).await;
    freeze(&served.gateway, timeline).await;
    let read = read_within(&served, (timeline, None), ProjectionBudgetsV1::default()).await;
    assert!(matches!(
        read,
        Err(GatewayError::Store(CoreError::ErasureAccessFrozen))
    ));
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn the_value_filter_follows_the_submit_grant() {
    let (reading, seeing_directory) = (must(tempfile::tempdir()), must(tempfile::tempdir()));
    let (without, with) = (
        served_granting(&reading, &READING).await,
        seeing(&seeing_directory).await,
    );
    for (served, shown) in [(&without, false), (&with, true)] {
        let timeline = root_with(&served.gateway, &bodies(1)).await;
        assert_eq!(read_cut(served, timeline, None).await.values_shown, shown);
        stop(served).await;
    }
    drop((without, with));
}

#[tokio::test]
async fn a_permit_covers_world_actions_only_when_the_grant_does() {
    let (reading, seeing_directory) = (must(tempfile::tempdir()), must(tempfile::tempdir()));
    let without = served_granting(&reading, &READING).await;
    let with = seeing(&seeing_directory).await;
    let timeline = TimelineId::new();
    let open = Gateway::new(must(pos_store::open_store(StoreConfig::Memory)));
    let undecided = permit_for(&open, timeline).await;
    let denied = permit_for(&without.gateway, timeline).await;
    let granted = permit_for(&with.gateway, timeline).await;
    let (without_authorization, with_authorization) = (
        without.gateway.authorization.as_deref(),
        with.gateway.authorization.as_deref(),
    );
    assert!(!undecided.covers_world_actions(with_authorization, timeline));
    assert!(undecided.covers_world_actions(None, timeline));
    assert!(denied.covers_world_actions(None, timeline));
    assert!(!denied.covers_world_actions(without_authorization, timeline));
    assert!(granted.covers_world_actions(with_authorization, timeline));
    let unfenced = granted.without_fence_for_test();
    assert!(!unfenced.covers_world_actions(with_authorization, timeline));
    drop((undecided, denied, granted, unfenced));
    stop(&without).await;
    stop(&with).await;
    must(open.shutdown().await);
    drop((open, without, with));
}

#[tokio::test]
async fn chunking_does_not_change_the_page() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = root_with(&served.gateway, &bodies(5)).await;
    let whole = read_cut(&served, timeline, None).await;
    let budgets = ProjectionBudgetsV1 {
        chunk_events: 2,
        ..ProjectionBudgetsV1::default()
    };
    let chunked = must(read_within(&served, (timeline, None), budgets).await);
    assert_eq!(chunked.page, whole.page);
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_prefix_over_the_byte_budget_is_refused_at_every_later_cut() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = root_with(&served.gateway, &bodies(3)).await;
    let tight = ProjectionBudgetsV1 {
        bytes: 2 * observation_cost() - 1,
        ..ProjectionBudgetsV1::default()
    };
    let exact = ProjectionBudgetsV1 {
        bytes: 2 * observation_cost(),
        ..tight
    };
    assert!(read_within(&served, (timeline, Some(2)), exact)
        .await
        .is_ok());
    assert!(read_within(&served, (timeline, Some(0)), tight)
        .await
        .is_ok());
    for at_seq in [2, 3] {
        let read = read_within(&served, (timeline, Some(at_seq)), tight).await;
        assert!(matches!(
            read,
            Err(GatewayError::ProjectionFoldTooLarge { .. })
        ));
    }
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_fold_over_the_time_budget_is_refused() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = root_with(&served.gateway, &bodies(2)).await;
    let budgets = ProjectionBudgetsV1 {
        time: Duration::ZERO,
        ..ProjectionBudgetsV1::default()
    };
    let read = read_within(&served, (timeline, None), budgets).await;
    assert!(matches!(
        read,
        Err(GatewayError::EventReadTimeExceeded { maximum_micros: 0 })
    ));
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_stopped_store_answers_every_step_as_unavailable() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = root_with(&served.gateway, &bodies(1)).await;
    let read = read_after_stop(&served, timeline).await;
    assert!(matches!(read, Err(GatewayError::StoreExecutorClosed)));
    let bounds = EventReadBounds::new(MAX_EVENT_PAYLOAD_BYTES, MAX_EVENT_TYPE_BYTES, 0, 1);
    assert!(matches!(
        served
            .gateway
            .projection_cut(timeline, false, None, FIVE)
            .await,
        Err(GatewayError::StoreExecutorClosed)
    ));
    assert!(matches!(
        served
            .gateway
            .projection_chunk(timeline, SeqRange::all(), bounds, FIVE)
            .await,
        Err(GatewayError::StoreExecutorClosed)
    ));
    assert!(matches!(
        served.gateway.projection_mode(FIVE).await,
        Err(GatewayError::StoreExecutorClosed)
    ));
    drop(served);
}

#[tokio::test]
async fn a_host_timeline_is_unavailable_before_any_store_command() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let read = read_after_stop(&served, decision_previews_timeline()).await;
    assert!(matches!(read, Err(GatewayError::ResourceUnavailable)));
    drop(served);
}

#[tokio::test]
async fn a_chunk_read_of_a_frozen_timeline_is_deleted() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = root_with(&served.gateway, &bodies(1)).await;
    freeze(&served.gateway, timeline).await;
    let bounds = EventReadBounds::new(MAX_EVENT_PAYLOAD_BYTES, MAX_EVENT_TYPE_BYTES, 0, 1);
    let chunk = served
        .gateway
        .projection_chunk(timeline, SeqRange::all(), bounds, FIVE)
        .await;
    assert!(matches!(
        chunk,
        Err(GatewayError::Store(CoreError::ErasureAccessFrozen))
    ));
    stop(&served).await;
    drop(served);
}

#[test]
fn the_cut_is_the_head_or_a_requested_cut_up_to_it() {
    let head = Seq::from_u64(5);
    assert_eq!(cut_of(head, None).ok(), Some(head));
    assert_eq!(cut_of(head, Some(head)).ok(), Some(head));
    assert_eq!(cut_of(head, Some(Seq::ZERO)).ok(), Some(Seq::ZERO));
    let above = cut_of(head, Some(Seq::from_u64(6)));
    assert!(matches!(above, Err(GatewayError::ResourceUnavailable)));
}

#[test]
fn a_command_past_the_executor_deadline_is_the_reads_time_failure() {
    assert!(matches!(
        projection_read_error(StoreExecutorError::DeadlineExceeded, Duration::from_secs(2)),
        GatewayError::EventReadTimeExceeded {
            maximum_micros: 2_000_000
        }
    ));
    assert!(matches!(
        projection_read_error(StoreExecutorError::Closed, FIVE),
        GatewayError::StoreExecutorClosed
    ));
}

#[test]
fn the_defaults_are_the_documented_budgets() {
    let budgets = ProjectionBudgetsV1::default();
    assert_eq!(budgets.bytes, 16 * 1024 * 1024);
    assert_eq!(budgets.time, Duration::from_secs(5));
    assert_eq!(budgets.chunk_events, 1_000);
}

#[test]
fn a_fold_overruns_only_past_a_budget() {
    let budgets = ProjectionBudgetsV1 {
        bytes: 10,
        time: Duration::from_secs(2),
        chunk_events: 4,
    };
    let a_microsecond_left = Duration::from_secs(2) - Duration::from_micros(1);
    assert!(fold_overrun(10, a_microsecond_left, &budgets).is_none());
    let half_a_microsecond_left = Duration::from_secs(2) - Duration::from_nanos(500);
    assert!(fold_overrun(10, half_a_microsecond_left, &budgets).is_some());
    let bytes = fold_overrun(11, Duration::ZERO, &budgets);
    assert!(matches!(
        bytes,
        Some(GatewayError::ProjectionFoldTooLarge { maximum: 10 })
    ));
    let time = fold_overrun(0, Duration::from_secs(2), &budgets);
    assert!(matches!(
        time,
        Some(GatewayError::EventReadTimeExceeded {
            maximum_micros: 2_000_000
        })
    ));
    let both = fold_overrun(11, Duration::from_secs(3), &budgets);
    assert!(matches!(
        both,
        Some(GatewayError::ProjectionFoldTooLarge { .. })
    ));
}

#[test]
fn a_chunk_holds_as_many_events_as_the_bytes_left_allow_in_the_worst_case() {
    let budgets = ProjectionBudgetsV1::default();
    assert_eq!(chunk_events_for(&budgets, MAX_PROJECTION_FOLD_BYTES), 1);
    let one_left = MAX_PROJECTION_FOLD_BYTES - MAX_EVENT_BYTES;
    assert_eq!(chunk_events_for(&budgets, one_left), 2);
    assert_eq!(chunk_events_for(&budgets, 0), 52);
    let small = ProjectionBudgetsV1 {
        chunk_events: 3,
        ..budgets
    };
    assert_eq!(chunk_events_for(&small, 0), 3);
}

#[test]
fn the_chunks_cover_the_prefix_once() {
    let budgets = ProjectionBudgetsV1 {
        chunk_events: 2,
        ..ProjectionBudgetsV1::default()
    };
    let mut run = ProjectionRunV1::start(Seq::from_u64(5), budgets, clock_at(Duration::ZERO));
    let ranges = std::iter::from_fn(|| next(&mut run))
        .map(|(range, bounds)| {
            (
                range.from.as_u64(),
                range.to.map(Seq::as_u64),
                bounds.max_events(),
            )
        })
        .collect::<Vec<_>>();
    let expected = [(1, Some(2), 2), (3, Some(4), 2), (5, Some(5), 2)];
    assert_eq!(ranges, expected);
}

#[test]
fn a_chunk_is_read_under_bounds_it_cannot_exceed() {
    let budgets = ProjectionBudgetsV1 {
        time: Duration::from_secs(3),
        ..ProjectionBudgetsV1::default()
    };
    let clock = clock_at(Duration::from_secs(1));
    let mut run = ProjectionRunV1::start(Seq::from_u64(5), budgets, clock);
    let bounds = next(&mut run).map(|(_, bounds)| bounds);
    let expected = EventReadBounds::new_with_total_bytes_and_elapsed(
        MAX_EVENT_PAYLOAD_BYTES,
        MAX_EVENT_TYPE_BYTES,
        MAX_FORK_DEPTH,
        52,
        52 * MAX_EVENT_BYTES,
        2_000_000,
    );
    assert_eq!(bounds, Some(expected));
}

#[test]
fn a_chunk_out_of_timeline_order_is_the_internal_failure() {
    let budgets = ProjectionBudgetsV1::default();
    let mut run = ProjectionRunV1::start(Seq::from_u64(2), budgets, clock_at(Duration::ZERO));
    let body = EntityId::new();
    let events = [observation(body, 1), observation(body, 2)]
        .into_iter()
        .zip([2, 1])
        .map(|(draft, seq)| event_of(draft, seq))
        .collect::<Vec<_>>();
    assert!(matches!(
        run.absorb(&events),
        Err(GatewayError::StoreExecutorUnhealthy)
    ));
}

/// The Event a store would commit for `draft` at `seq`.
fn event_of(draft: EventDraft, seq: u64) -> Event {
    Event {
        id: pos_core::EventId::new(),
        entity: draft.entity,
        event_type: draft.event_type,
        payload: draft.payload,
        wall_time: pos_core::WallTime::from_micros(0),
        seq: Seq::from_u64(seq),
        causation_id: None,
        correlation_id: None,
        schema_version: pos_core::SchemaVersion::V1,
        signature: None,
        signature_identity: None,
        origin: None,
        payload_hash: pos_core::Hash::from_bytes([0; 32]),
    }
}

#[test]
fn the_bytes_of_events_are_their_payloads_and_types() {
    let body = EntityId::new();
    let draft = observation(body, 1);
    let expected = draft.payload.as_slice().len() + EVENT_TYPE_OBSERVATION_V1.len();
    let events = [event_of(observation(body, 1), 1), event_of(draft, 2)];
    assert_eq!(event_bytes(&events), 2 * expected);
}

#[tokio::test]
async fn a_fold_fails_with_the_first_failed_chunk_read() {
    let budgets = ProjectionBudgetsV1 {
        chunk_events: 1,
        ..ProjectionBudgetsV1::default()
    };
    let calls = std::cell::Cell::new(0_u32);
    let folded = fold_chunks(Seq::from_u64(3), budgets, Instant::now(), |_, _| {
        calls.set(calls.get() + 1);
        let answer = if calls.get() == 2 {
            Err(GatewayError::Store(CoreError::ErasureAccessFrozen))
        } else {
            Ok(Vec::new())
        };
        async move { answer }
    })
    .await;
    assert!(matches!(
        folded,
        Err(GatewayError::Store(CoreError::ErasureAccessFrozen))
    ));
    assert_eq!(calls.get(), 2);
}

#[tokio::test]
async fn a_fold_reads_every_chunk_of_its_prefix() {
    let budgets = ProjectionBudgetsV1 {
        chunk_events: 1,
        ..ProjectionBudgetsV1::default()
    };
    let calls = std::cell::Cell::new(0_u32);
    let folded = fold_chunks(Seq::from_u64(3), budgets, Instant::now(), |_, _| {
        calls.set(calls.get() + 1);
        async { Ok(Vec::new()) }
    })
    .await;
    assert!(folded.is_ok());
    assert_eq!(calls.get(), 3);
}

#[tokio::test]
async fn a_fold_without_a_prefix_reads_nothing() {
    let folded = fold_chunks(
        Seq::ZERO,
        ProjectionBudgetsV1::default(),
        Instant::now(),
        |_, _| async { Err(GatewayError::StoreExecutorClosed) },
    )
    .await;
    assert!(folded.is_ok());
}

#[tokio::test]
async fn the_time_budget_runs_from_the_start_of_the_read() {
    let budgets = ProjectionBudgetsV1 {
        time: Duration::from_millis(500),
        ..ProjectionBudgetsV1::default()
    };
    let started = must(
        Instant::now()
            .checked_sub(Duration::from_secs(1))
            .ok_or("clock"),
    );
    let calls = std::cell::Cell::new(0_u32);
    let folded = fold_chunks(Seq::from_u64(2), budgets, started, |_, _| {
        calls.set(calls.get() + 1);
        async { Ok(Vec::new()) }
    })
    .await;
    assert!(matches!(
        folded,
        Err(GatewayError::EventReadTimeExceeded {
            maximum_micros: 500_000
        })
    ));
    assert_eq!(calls.get(), 0);
}

#[test]
fn the_time_budget_is_checked_again_after_the_reducer_step() {
    let budgets = ProjectionBudgetsV1 {
        time: Duration::from_secs(1),
        ..ProjectionBudgetsV1::default()
    };
    let calls = std::cell::Cell::new(0_u32);
    let clock = || {
        calls.set(calls.get() + 1);
        if calls.get() == 1 {
            Duration::ZERO
        } else {
            Duration::from_secs(2)
        }
    };
    let mut run = ProjectionRunV1::start(Seq::from_u64(1), budgets, clock);
    let events = [event_of(observation(EntityId::new(), 1), 1)];
    assert!(matches!(
        run.absorb(&events),
        Err(GatewayError::EventReadTimeExceeded {
            maximum_micros: 1_000_000
        })
    ));
}

#[test]
fn a_chunk_always_holds_an_event() {
    let budgets = ProjectionBudgetsV1 {
        chunk_events: 0,
        ..ProjectionBudgetsV1::default()
    };
    assert_eq!(chunk_events_for(&budgets, 0), 1);
    let mut run = ProjectionRunV1::start(Seq::from_u64(2), budgets, clock_at(Duration::ZERO));
    let chunk = next(&mut run).map(|(range, bounds)| {
        (
            range.from.as_u64(),
            range.to.map(Seq::as_u64),
            bounds.max_events(),
        )
    });
    assert_eq!(chunk, Some((1, Some(1), 1)));
}

#[test]
fn an_event_is_bounded_by_its_payload_and_type_bytes() {
    assert_eq!(
        MAX_EVENT_BYTES,
        MAX_EVENT_PAYLOAD_BYTES + MAX_EVENT_TYPE_BYTES
    );
}

/// Every error but a frozen Timeline is the time failure once the budget is
/// spent: the host reports a read bound error as an internal failure.
#[test]
fn a_failed_read_past_the_time_budget_is_the_time_failure() {
    let budgets = ProjectionBudgetsV1 {
        time: Duration::from_secs(1),
        ..ProjectionBudgetsV1::default()
    };
    let late = ProjectionRunV1::start(Seq::from_u64(1), budgets, clock_at(Duration::from_secs(1)));
    let failure = late.read_failure(GatewayError::Store(CoreError::Storage("bound".into())));
    assert!(matches!(
        failure,
        GatewayError::EventReadTimeExceeded {
            maximum_micros: 1_000_000
        }
    ));
    let frozen = late.read_failure(GatewayError::Store(CoreError::ErasureAccessFrozen));
    assert!(matches!(
        frozen,
        GatewayError::Store(CoreError::ErasureAccessFrozen)
    ));
    let nearly = Duration::from_secs(1) - Duration::from_nanos(500);
    let spent = ProjectionRunV1::start(Seq::from_u64(1), budgets, clock_at(nearly));
    let sub_micro = spent.read_failure(GatewayError::Store(CoreError::Storage("bound".into())));
    assert!(matches!(
        sub_micro,
        GatewayError::EventReadTimeExceeded { .. }
    ));
    let early = ProjectionRunV1::start(Seq::from_u64(1), budgets, clock_at(Duration::ZERO));
    let kept = early.read_failure(GatewayError::Store(CoreError::Storage("bound".into())));
    assert!(matches!(kept, GatewayError::Store(CoreError::Storage(_))));
}

#[tokio::test]
async fn a_chunk_read_that_fails_after_the_budget_is_a_504() {
    let budgets = ProjectionBudgetsV1 {
        time: Duration::from_millis(40),
        ..ProjectionBudgetsV1::default()
    };
    let folded = fold_chunks(Seq::from_u64(1), budgets, Instant::now(), |_, _| async {
        tokio::time::sleep(Duration::from_millis(80)).await;
        Err(GatewayError::Store(CoreError::Storage("bound".into())))
    })
    .await;
    assert!(matches!(
        folded,
        Err(GatewayError::EventReadTimeExceeded {
            maximum_micros: 40_000
        })
    ));
}

#[test]
fn the_last_possible_sequence_ends_the_chunks() {
    let mut run = ProjectionRunV1::start(
        Seq::from_u64(u64::MAX),
        ProjectionBudgetsV1::default(),
        clock_at(Duration::ZERO),
    );
    run.next_from = Some(u64::MAX);
    let chunk = next(&mut run).map(|(range, _)| (range.from.as_u64(), range.to.map(Seq::as_u64)));
    assert_eq!(chunk, Some((u64::MAX, Some(u64::MAX))));
    assert!(next(&mut run).is_none());
}

#[test]
fn the_byte_bound_of_a_chunk_saturates() {
    let budgets = ProjectionBudgetsV1 {
        bytes: usize::MAX,
        time: Duration::from_secs(1),
        chunk_events: usize::MAX,
    };
    let events = chunk_events_for(&budgets, 0);
    let mut run =
        ProjectionRunV1::start(Seq::from_u64(u64::MAX), budgets, clock_at(Duration::ZERO));
    let bounds = next(&mut run).map(|(_, bounds)| bounds);
    let expected = EventReadBounds::new_with_total_bytes_and_elapsed(
        MAX_EVENT_PAYLOAD_BYTES,
        MAX_EVENT_TYPE_BYTES,
        MAX_FORK_DEPTH,
        events,
        usize::MAX,
        1_000_000,
    );
    assert_eq!(bounds, Some(expected));
}

#[test]
fn a_chunk_is_bounded_by_the_one_clock_sample_it_was_checked_under() {
    let budgets = ProjectionBudgetsV1 {
        time: Duration::from_secs(1),
        chunk_events: 1,
        ..ProjectionBudgetsV1::default()
    };
    let calls = std::cell::Cell::new(0_u32);
    let clock = || {
        calls.set(calls.get() + 1);
        if calls.get() == 1 {
            Duration::from_secs(1) - Duration::from_micros(1)
        } else {
            Duration::from_secs(1)
        }
    };
    let mut run = ProjectionRunV1::start(Seq::from_u64(1), budgets, clock);
    let bounds = next(&mut run).map(|(_, bounds)| bounds);
    let expected = EventReadBounds::new_with_total_bytes_and_elapsed(
        MAX_EVENT_PAYLOAD_BYTES,
        MAX_EVENT_TYPE_BYTES,
        MAX_FORK_DEPTH,
        1,
        MAX_EVENT_BYTES,
        1,
    );
    assert_eq!(bounds, Some(expected));
    assert_eq!(calls.get(), 1);
}

#[test]
fn no_chunk_is_started_with_no_time_left() {
    let budgets = ProjectionBudgetsV1 {
        time: Duration::from_secs(1),
        ..ProjectionBudgetsV1::default()
    };
    let nearly = Duration::from_secs(1) - Duration::from_nanos(500);
    let mut run = ProjectionRunV1::start(Seq::from_u64(3), budgets, clock_at(nearly));
    assert!(matches!(
        run.next_chunk(),
        Err(GatewayError::EventReadTimeExceeded {
            maximum_micros: 1_000_000
        })
    ));
    assert_eq!(run.next_from, Some(1));
}

#[test]
fn the_time_left_is_the_budget_less_the_time_spent() {
    let (time, spent) = (Duration::from_secs(2), Duration::from_millis(500));
    assert_eq!(time_left_micros(time, spent), 1_500_000);
    assert_eq!(time_left_micros(spent, time), 0);
}

#[tokio::test]
async fn a_zero_time_budget_folds_an_empty_prefix_to_nothing() {
    let budgets = ProjectionBudgetsV1 {
        time: Duration::ZERO,
        ..ProjectionBudgetsV1::default()
    };
    let folded = fold_chunks(Seq::ZERO, budgets, Instant::now(), |_, _| async {
        Err(GatewayError::StoreExecutorClosed)
    })
    .await;
    assert!(folded.is_ok());
}

/// A read folds a long sealed history within its served budget. With
/// `PIGLOROS_MEASURE_LARGEST` set, the history is the largest the limits name,
/// 20,000 Events of about 16 MiB, and the time is printed.
#[tokio::test]
async fn a_long_sealed_history_is_folded_within_the_served_budget() {
    let measured = std::env::var_os("PIGLOROS_MEASURE_LARGEST").is_some();
    let events: u64 = if measured { 20_000 } else { 200 };
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = TimelineId::new();
    let body = EntityId::new();
    let note = EventDraft::new(
        body,
        Kind::new("note.kept"),
        CanonicalBytes::from_vec(vec![7; 820]),
    );
    let drafts: Vec<EventDraft> = (1..=events)
        .map(|tick| {
            if tick % 100 == 0 {
                observation(body, tick)
            } else {
                note.clone()
            }
        })
        .collect();
    let mut batches = drafts.chunks(1_000).map(<[EventDraft]>::to_vec);
    root_holding(
        &served.gateway,
        timeline,
        batches.next().unwrap_or_default(),
    )
    .await;
    for batch in batches {
        must(
            on_host(&served.gateway, move |host| {
                host.command_sender()
                    .and_then(|mut commands| commands.append(timeline, &batch))
                    .map(drop)
                    .map_err(|error| format!("{error:?}"))
            })
            .await,
        );
    }
    let started = std::time::Instant::now();
    let read = read_page(&served.gateway, request_at(timeline, None)).await;
    let took = started.elapsed();
    {
        use std::io::Write as _;
        must(writeln!(
            std::io::stderr().lock(),
            "projection of {events} Events: {took:?}"
        ));
    }
    assert_eq!(must(read).at_seq, Seq::from_u64(events));
    must(served.gateway.shutdown().await);
}
