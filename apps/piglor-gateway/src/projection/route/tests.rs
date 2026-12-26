//! The served `getProjection` route: its query grammar, the problem of
//! every refusal, the value filter, the paging cursor and the page bounds,
//! on the production composition.

use axum::{
    body::Body,
    http::{header, HeaderMap, Request},
    Router,
};
use pos_core::{
    decision_previews_timeline, CanonicalBytes, ErasureRecoveryLimitsV1, EventId, Hash, Seq, State,
};
use pos_runtime::ErasureExecutionHostV1;
use pos_state::ProjectedEventV1;
use pos_store::StoreConfig;
use tower::ServiceExt;

use super::*;
use crate::{
    decision_preview::tests::Served,
    executor::decision_preview::tests::ACTOR,
    mode_profile::{test_bound_host, GatewayModeProfileIdV1},
    operation::ACTOR_ENTITY_HEADER,
    projection::{
        tests::{
            bodies, entity_root_of, freeze, must, observation_at, root_holding, root_with,
            served_granting,
        },
        ProjectionV1,
    },
    GatewayError, GatewayOperationV1,
};

/// One answer of the router.
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or_default()
    }
}

/// The answer of `app` to a `GET` of `uri`.
async fn get(app: &Router, uri: &str) -> Answer {
    let request = Request::builder()
        .header("host", "localhost")
        .method("GET")
        .uri(uri)
        .header(ACTOR_ENTITY_HEADER, ACTOR)
        .body(Body::empty());
    let response = must(app.clone().oneshot(must(request)).await);
    let (status, headers) = (response.status(), response.headers().clone());
    let bytes = must(axum::body::to_bytes(response.into_body(), 1 << 20).await);
    Answer {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

/// The route of `timeline` with `query`.
fn uri_of(timeline: TimelineId, query: &str) -> String {
    format!("/v1/timelines/{timeline}/projection{query}")
}

/// The Projection of `timeline` with `query`, which must be answered.
async fn page_of(served: &Served, timeline: TimelineId, query: &str) -> Value {
    let answer = get(&served.app, &uri_of(timeline, query)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.body
}

fn assert_problem(answer: &Answer, status: u16, code: &str, case: &str) {
    assert_eq!(answer.status.as_u16(), status, "{case}");
    assert_eq!(answer.code(), code, "{case}");
    assert_eq!(answer.headers[header::CACHE_CONTROL], "no-store", "{case}");
}

/// A served Gateway whose Principal reads Projections and may act.
async fn seeing(directory: &tempfile::TempDir) -> Served {
    let grants = [
        GatewayOperationV1::READ_PROJECTION,
        GatewayOperationV1::SUBMIT_WORLD_ACTION,
    ];
    served_granting(directory, &grants).await
}

/// A served Gateway whose Principal reads Projections and may not act.
async fn reading(directory: &tempfile::TempDir) -> Served {
    served_granting(directory, &[GatewayOperationV1::READ_PROJECTION]).await
}

/// The entity IDs of the entries of `page`.
fn entity_ids(page: &Value) -> Vec<String> {
    page["entries"]
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| entry["entity_id"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// How many entries of `page` carry a `value` or a `state_digest`.
fn digest_or_value(page: &Value) -> usize {
    page["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| entry.get("value").is_some() || entry.get("state_digest").is_some())
        .count()
}

/// `bodies` as sorted ULID text.
fn sorted_text(bodies: &[pos_core::EntityId]) -> Vec<String> {
    let mut text = bodies.iter().map(ToString::to_string).collect::<Vec<_>>();
    text.sort();
    text
}

async fn stop(served: &Served) {
    must(served.gateway.shutdown().await);
}

#[tokio::test]
async fn an_empty_root_answers_the_projection_resource() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = root_with(&served.gateway, &[]).await;
    let answer = get(&served.app, &uri_of(timeline, "")).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.headers[header::CACHE_CONTROL], "no-store");
    let body = &answer.body;
    assert_eq!(body["schema_id"], PROJECTION_SCHEMA_ID);
    assert_eq!(body["id"], timeline.to_string());
    assert_eq!(body["timeline_id"], timeline.to_string());
    assert_eq!(
        (&body["generation"], &body["at_seq"]),
        (&json!(0), &json!(0))
    );
    assert_eq!(body["fold_cursor"], 0);
    assert_eq!(body["entries"], json!([]));
    assert_eq!(body["next_cursor"], Value::Null);
    assert_eq!(
        body["availability"],
        json!({"state": "available", "withheld": []})
    );
    assert_eq!(body["provenance"]["origin"], "host-derived");
    assert_eq!(
        body["provenance"]["digest"].as_str().map(str::len),
        Some(64)
    );
    assert_eq!(
        body["mode_profile"]["mode_profile_id"],
        "gateway-mode-local-v1"
    );
    assert_eq!(body["execution_profile"]["reason"], "not-installed");
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn world_entries_page_by_cursor_and_survive_another_root() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let bodies = bodies(3);
    let timeline = root_with(&served.gateway, &bodies).await;
    let first = page_of(&served, timeline, "?limit=2").await;
    let entry = &first["entries"][0];
    assert_eq!(entry["owner"], PROJECTION_OWNER);
    assert_eq!(entry["state_schema_id"], PROJECTION_STATE_SCHEMA_ID);
    assert!(entry["value"]["tick"].is_u64());
    assert_eq!(entry["state_digest"].as_str().map(str::len), Some(64));
    let cursor = first["next_cursor"].as_str().unwrap_or_default().to_owned();
    let last = first["entries"][1]["entity_id"]
        .as_str()
        .unwrap_or_default();
    assert_eq!(cursor, format!("p1.{timeline}.3.{last}"));
    root_with(&served.gateway, &[]).await;
    let second = page_of(&served, timeline, &format!("?cursor={cursor}&at_seq=3")).await;
    let all = [entity_ids(&first), entity_ids(&second)].concat();
    assert_eq!(all, sorted_text(&bodies));
    assert_eq!(second["next_cursor"], Value::Null);
    assert_eq!(
        second["provenance"]["digest"],
        first["provenance"]["digest"]
    );
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_cut_below_the_head_folds_its_prefix() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = root_with(&served.gateway, &bodies(3)).await;
    let page = page_of(&served, timeline, "?at_seq=2").await;
    assert_eq!(
        (page["at_seq"].as_u64(), page["fold_cursor"].as_u64()),
        (Some(2), Some(2))
    );
    assert_eq!(entity_ids(&page).len(), 2);
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_principal_without_the_submit_grant_sees_withheld_values() {
    let directory = must(tempfile::tempdir());
    let served = reading(&directory).await;
    let bodies = bodies(2);
    let timeline = root_with(&served.gateway, &bodies).await;
    let page = page_of(&served, timeline, "").await;
    assert_eq!(entity_ids(&page), sorted_text(&bodies));
    assert_eq!(digest_or_value(&page), 0);
    let digest = projection_withheld_provenance_digest_v1(
        timeline,
        Seq::from_u64(2),
        PROJECTION_OWNER,
        &entity_root_of(&bodies),
    );
    assert_eq!(page["provenance"]["digest"], hash_hex(&digest));
    let withheld = json!([
        {"member": "/entries/0/value", "reason": "unauthorized"},
        {"member": "/entries/1/value", "reason": "unauthorized"},
    ]);
    assert_eq!(
        page["availability"],
        json!({"state": "partial", "withheld": withheld})
    );
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_page_stops_before_the_sixty_fifth_withheld_member() {
    let directory = must(tempfile::tempdir());
    let served = reading(&directory).await;
    let timeline = root_with(&served.gateway, &bodies(65)).await;
    let first = page_of(&served, timeline, "").await;
    assert_eq!(entity_ids(&first).len(), 64);
    assert_eq!(
        first["availability"]["withheld"].as_array().map(Vec::len),
        Some(64)
    );
    let cursor = first["next_cursor"].as_str().unwrap_or_default();
    let second = page_of(&served, timeline, &format!("?cursor={cursor}")).await;
    assert_eq!(second["provenance"], first["provenance"]);
    assert_eq!(digest_or_value(&first) + digest_or_value(&second), 0);
    assert_eq!(entity_ids(&second).len(), 1);
    assert_eq!(second["next_cursor"], Value::Null);
    stop(&served).await;
    drop(served);
}

/// The queries `getProjection` refuses as malformed.
fn malformed_queries(timeline: TimelineId) -> Vec<(String, &'static str)> {
    let entity = pos_core::EntityId::new();
    let cursor = |position: &str| format!("?cursor=p1.{timeline}.{position}");
    vec![
        ("?at_seq=-1".to_owned(), "negative at_seq"),
        ("?at_seq=abc".to_owned(), "non-numeric at_seq"),
        (
            "?at_seq=9007199254740992".to_owned(),
            "at_seq above 2^53 - 1",
        ),
        ("?at_seq=1&at_seq=1".to_owned(), "duplicate at_seq"),
        ("?limit=0".to_owned(), "limit below 1"),
        ("?limit=101".to_owned(), "limit above 100"),
        ("?limit=x".to_owned(), "non-numeric limit"),
        ("?limit=1&limit=1".to_owned(), "duplicate limit"),
        ("?from_seq=1".to_owned(), "unknown member"),
        ("?at_seq".to_owned(), "member without a value"),
        ("?cursor=a&cursor=b".to_owned(), "duplicate cursor"),
        (format!("?cursor=p1.{timeline}.1"), "cursor of three parts"),
        (cursor(&format!("1.{entity}.x")), "cursor of five parts"),
        (cursor(&format!("x.{entity}")), "cursor with a bad cut"),
        (cursor("1.NOTAULID"), "cursor with a bad entity"),
        (
            format!("?cursor=p2.{timeline}.1.{entity}"),
            "cursor of another version",
        ),
        (
            format!("?cursor=p1.{}.1.{entity}", TimelineId::new()),
            "cursor of another Timeline",
        ),
        (
            format!("{}&at_seq=2", cursor(&format!("1.{entity}"))),
            "cursor and cut that differ",
        ),
    ]
}

#[tokio::test]
async fn a_malformed_request_is_a_400_before_the_authority_decision() {
    let directory = must(tempfile::tempdir());
    let served = served_granting(&directory, &[]).await;
    let timeline = TimelineId::new();
    for (query, case) in malformed_queries(timeline) {
        let answer = get(&served.app, &uri_of(timeline, &query)).await;
        assert_problem(&answer, 400, "invalid-request", case);
    }
    let path = get(&served.app, "/v1/timelines/not-a-ulid/projection").await;
    assert_problem(&path, 400, "invalid-request", "malformed Timeline ID");
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn an_empty_query_and_a_matching_cut_are_answered() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = root_with(&served.gateway, &bodies(1)).await;
    let page = page_of(&served, timeline, "?").await;
    let entity = entity_ids(&page).remove(0);
    let cursor = format!("?at_seq=1&cursor=p1.{timeline}.1.{entity}");
    let after = page_of(&served, timeline, &cursor).await;
    assert!(entity_ids(&after).is_empty());
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_caller_without_the_grant_is_a_403_unauthorized() {
    let directory = must(tempfile::tempdir());
    let served = served_granting(&directory, &[]).await;
    let timeline = root_with(&served.gateway, &[]).await;
    let answer = get(&served.app, &uri_of(timeline, "")).await;
    assert_problem(&answer, 403, "unauthorized", "no grant");
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn every_unavailable_timeline_answers_the_same_404() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = root_with(&served.gateway, &bodies(2)).await;
    let known = get(&served.app, &uri_of(decision_previews_timeline(), "")).await;
    assert_problem(&known, 404, "not-found-or-unavailable", "host Timeline");
    let cases = [
        (TimelineId::new(), "", "unknown Timeline"),
        (timeline, "?at_seq=3", "cut above the head"),
    ];
    for (target, query, case) in cases {
        let answer = get(&served.app, &uri_of(target, query)).await;
        assert_problem(&answer, 404, "not-found-or-unavailable", case);
        assert_eq!(answer.body["detail"], known.body["detail"], "{case}");
    }
    stop(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_frozen_timeline_is_a_403_deleted() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let timeline = root_with(&served.gateway, &bodies(1)).await;
    freeze(&served.gateway, timeline).await;
    let answer = get(&served.app, &uri_of(timeline, "")).await;
    assert_problem(&answer, 403, "deleted", "frozen Timeline");
    stop(&served).await;
    drop(served);
}

#[test]
fn a_fold_over_its_byte_budget_is_a_409_that_cannot_be_retried() {
    let problem =
        crate::problem::ProblemV1::from(GatewayError::ProjectionFoldTooLarge { maximum: 7 });
    assert_eq!(problem.status(), StatusCode::CONFLICT);
    let body = problem.body("/v1/timelines/{timeline_id}/projection");
    assert_eq!(body["code"], "resource-limit-exceeded");
    assert_eq!(body["retryable"], false);
    let late = GatewayError::EventReadTimeExceeded { maximum_micros: 1 }.into_response();
    assert_eq!(late.status(), StatusCode::GATEWAY_TIMEOUT);
}

/// An entry whose State holds `value` under `name`.
fn entry_of(entity: pos_core::EntityId, name: &str, value: &Value) -> ProjectionEntryV1 {
    let mut state = State::new();
    state.set(name, value.clone());
    ProjectionEntryV1 {
        entity_id: entity,
        state,
        last_projected: ProjectedEventV1 {
            payload: CanonicalBytes::from_vec(vec![1]),
            event_id: EventId::new(),
            seq: Seq::from_u64(1),
            causation_id: None,
        },
        state_digest: Hash::from_bytes([7; 32]),
    }
}

/// `count` entries of fresh entities.
fn entries_of(count: usize) -> Vec<ProjectionEntryV1> {
    (0..count)
        .map(|_| entry_of(pos_core::EntityId::new(), "k", &json!("v")))
        .collect()
}

#[test]
fn a_value_is_the_states_fields_by_name() {
    let mut entry = entry_of(pos_core::EntityId::new(), "b", &json!(1));
    entry.state.set("a", json!(2));
    assert_eq!(value_json(&entry).to_string(), r#"{"a":2,"b":1}"#);
}

#[test]
fn a_page_stops_before_an_entry_over_its_byte_budget() {
    let entries = entries_of(3);
    let size = entry_json(&entries[0], true).to_string().len();
    let fits = shown_page(&entries, true, 2 * size);
    assert_eq!((fits.entries.len(), fits.stopped), (2, true));
    let tight = shown_page(&entries, true, 2 * size - 1);
    assert_eq!((tight.entries.len(), tight.stopped), (1, true));
    let all = shown_page(&entries, true, 3 * size);
    assert_eq!((all.entries.len(), all.stopped), (3, false));
}

#[test]
fn a_page_always_shows_its_first_entry() {
    let entries = entries_of(2);
    let shown = shown_page(&entries, true, 0);
    assert_eq!((shown.entries.len(), shown.stopped), (1, true));
    assert_eq!(shown.last, Some(entries[0].entity_id));
}

#[test]
fn a_sequence_is_an_unsigned_integer_up_to_two_to_the_fifty_third_minus_one() {
    assert_eq!(parse_sequence("0"), Some(0));
    assert_eq!(
        parse_sequence("9007199254740991"),
        Some(9_007_199_254_740_991)
    );
    for refused in ["9007199254740992", "-1", "abc", ""] {
        assert_eq!(parse_sequence(refused), None, "{refused}");
    }
}

/// The page size a request for `query` asks for.
fn limit_of(timeline: TimelineId, query: &str) -> Option<usize> {
    parse_projection_request(&timeline.to_string(), Some(query))
        .ok()
        .map(|request| request.limit.projection_page_entries_v1())
}

#[test]
fn the_page_size_defaults_to_a_hundred_and_is_bounded_from_one_to_a_hundred() {
    let timeline = TimelineId::new();
    assert_eq!(limit_of(timeline, ""), Some(100));
    assert_eq!(limit_of(timeline, "limit=1"), Some(1));
    assert_eq!(limit_of(timeline, "limit=100"), Some(100));
    assert_eq!(limit_of(timeline, "limit=0"), None);
    assert_eq!(limit_of(timeline, "limit=101"), None);
}

#[test]
fn a_cursor_names_its_cut_up_to_the_largest_sequence() {
    let (timeline, entity) = (TimelineId::new(), pos_core::EntityId::new());
    let text = timeline.to_string();
    let largest = next_cursor(timeline, Seq::from_u64(MAX_AT_SEQ), entity);
    let parsed = parse_cursor(&largest, &text);
    assert_eq!(parsed.map(|named| named.at_seq), Some(MAX_AT_SEQ));
    let above = format!("p1.{timeline}.{}.{entity}", MAX_AT_SEQ + 1);
    assert!(parse_cursor(&above, &text).is_none());
    let request = parse_projection_request(
        &text,
        Some(&format!("cursor={largest}&at_seq={MAX_AT_SEQ}")),
    );
    assert_eq!(
        request.ok().and_then(|r| r.at_seq),
        Some(Seq::from_u64(MAX_AT_SEQ))
    );
}

#[test]
fn the_page_constants_are_the_documented_sizes() {
    assert_eq!(ENVELOPE_RESERVE_BYTES, 16_384);
    assert_eq!(MAX_ENTRY_BYTES, 1_048_576 - 16_384);
}

/// An entry whose serialized member is `size` bytes.
fn entry_of_size(size: usize) -> ProjectionEntryV1 {
    let empty = entry_json(&entry_of(pos_core::EntityId::new(), "k", &json!("")), true);
    let text = "x".repeat(size - empty.to_string().len());
    entry_of(pos_core::EntityId::new(), "k", &json!(text))
}

#[test]
fn a_page_holds_entries_up_to_the_exact_entry_byte_limit() {
    let first = entry_of_size(1_000);
    let fits = entry_of_size(MAX_ENTRY_BYTES - 1_000);
    let over = entry_of_size(MAX_ENTRY_BYTES - 1_000 + 1);
    let held = shown_page(&[first.clone(), fits], true, MAX_ENTRY_BYTES);
    assert_eq!((held.entries.len(), held.stopped), (2, false));
    let cut = shown_page(&[first, over], true, MAX_ENTRY_BYTES);
    assert_eq!((cut.entries.len(), cut.stopped), (1, true));
}

#[test]
fn withheld_members_are_bounded_only_when_values_are_withheld() {
    let entries = entries_of(MAX_WITHHELD_MEMBERS + 1);
    let withheld = shown_page(&entries, false, MAX_ENTRY_BYTES);
    assert_eq!(
        (withheld.entries.len(), withheld.stopped),
        (MAX_WITHHELD_MEMBERS, true)
    );
    assert_eq!(withheld.withheld.len(), MAX_WITHHELD_MEMBERS);
    let shown = shown_page(&entries, true, MAX_ENTRY_BYTES);
    assert_eq!(
        (shown.entries.len(), shown.stopped),
        (MAX_WITHHELD_MEMBERS + 1, false)
    );
    assert!(shown.withheld.is_empty());
}

#[test]
fn the_cursor_names_the_cut_and_the_last_entity() {
    let (timeline, entity) = (TimelineId::new(), pos_core::EntityId::new());
    let cursor = next_cursor(timeline, Seq::from_u64(9), entity);
    assert_eq!(cursor, format!("p1.{timeline}.9.{entity}"));
    let parsed = parse_cursor(&cursor, &timeline.to_string());
    assert_eq!(
        parsed.map(|named| (named.at_seq, named.after)),
        Some((9, entity))
    );
}

#[tokio::test]
async fn the_provenance_digest_covers_only_what_is_shown() {
    let directory = must(tempfile::tempdir());
    let served = seeing(&directory).await;
    let mode = must(
        served
            .gateway
            .projection_mode(std::time::Duration::from_secs(5))
            .await,
    );
    let page = pos_state::ProjectionPageV1 {
        entries: entries_of(1),
        more_remain: false,
        state_root: Hash::from_bytes([3; 32]),
        entity_root: Hash::from_bytes([4; 32]),
    };
    let timeline = TimelineId::new();
    let [shown, withheld] = [true, false].map(|values_shown| {
        let view = ProjectionV1 {
            timeline_id: timeline,
            at_seq: Seq::from_u64(1),
            generation: 0,
            page: page.clone(),
            values_shown,
            mode: mode.clone(),
        };
        projection_json(&view, MAX_ENTRY_BYTES)
    });
    let of_states = projection_provenance_digest_v1(
        timeline,
        Seq::from_u64(1),
        PROJECTION_OWNER,
        &page.state_root,
    );
    assert_eq!(shown["provenance"]["digest"], hash_hex(&of_states));
    let of_entities = projection_withheld_provenance_digest_v1(
        timeline,
        Seq::from_u64(1),
        PROJECTION_OWNER,
        &page.entity_root,
    );
    assert_eq!(withheld["provenance"]["digest"], hash_hex(&of_entities));
    assert_eq!(
        shown["entries"][0]["state_digest"],
        hash_hex(&page.entries[0].state_digest)
    );
    assert_eq!(digest_or_value(&withheld), 0);
    stop(&served).await;
    drop(served);
}

/// Two fresh stores of each kind, the `SQLite` ones under `directory`.
fn store_pairs(directory: &tempfile::TempDir) -> [[StoreConfig; 2]; 2] {
    let sqlite = |name: &str| StoreConfig::Sqlite {
        path: directory.path().join(name).to_string_lossy().into_owned(),
    };
    [
        [StoreConfig::Memory, StoreConfig::Memory],
        [sqlite("one.db"), sqlite("two.db")],
    ]
}

/// A harness Gateway over `config` whose root `timeline` holds one
/// observation of each of `bodies`, at `pos_x`.
async fn observing(
    config: StoreConfig,
    timeline: TimelineId,
    bodies: &[pos_core::EntityId],
    pos_x: f32,
) -> Gateway {
    let mut host = must(ErasureExecutionHostV1::open_verified_empty(
        config,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ));
    drop(test_bound_host(&mut host, GatewayModeProfileIdV1::Local));
    let gateway = must(Gateway::unprotected_for_harness(host));
    let drafts = (1..)
        .zip(bodies)
        .map(|(tick, body)| observation_at(*body, tick, pos_x))
        .collect();
    root_holding(&gateway, timeline, drafts).await;
    gateway
}

/// The head cut of `timeline`, at most `limit` entries after `after`.
async fn head_page(
    gateway: &Gateway,
    timeline: TimelineId,
    after: Option<pos_core::EntityId>,
    limit: usize,
) -> ProjectionV1 {
    let permit = must(
        gateway
            .authorize_operation(
                GatewayOperationV1::READ_PROJECTION,
                None,
                Some(timeline),
                None,
            )
            .await,
    );
    let request = ProjectionRequestV1 {
        timeline_id: timeline,
        at_seq: None,
        after,
        limit: must(ProjectionPageLimitV1::from_entry_count_v1(limit).ok_or("limit")),
    };
    must(gateway.read_projection(permit, request).await)
}

/// The resource of the whole head cut, with its values shown or withheld.
async fn whole_json(gateway: &Gateway, timeline: TimelineId, values_shown: bool) -> Value {
    let mut view = head_page(gateway, timeline, None, 100).await;
    view.values_shown = values_shown;
    projection_json(&view, MAX_ENTRY_BYTES)
}

#[tokio::test]
async fn a_hidden_value_never_changes_a_withheld_answer_on_either_store() {
    let directory = must(tempfile::tempdir());
    let (timeline, bodies) = (TimelineId::new(), bodies(3));
    for [one, two] in store_pairs(&directory) {
        let first = observing(one, timeline, &bodies, 1.0).await;
        let second = observing(two, timeline, &bodies, 2.0).await;
        let shown = [
            whole_json(&first, timeline, true).await,
            whole_json(&second, timeline, true).await,
        ];
        assert_ne!(
            shown[0]["entries"][0]["value"]["pos_x"],
            shown[1]["entries"][0]["value"]["pos_x"]
        );
        assert_ne!(shown[0]["provenance"], shown[1]["provenance"]);
        let withheld = whole_json(&first, timeline, false).await;
        assert_eq!(withheld, whole_json(&second, timeline, false).await);
        assert_eq!(entity_ids(&withheld), sorted_text(&bodies));
        assert_eq!(digest_or_value(&withheld), 0);
        must(first.shutdown().await);
        must(second.shutdown().await);
        drop((first, second));
    }
}

#[tokio::test]
async fn every_page_and_limit_agrees_with_the_whole_cut_on_either_store() {
    let directory = must(tempfile::tempdir());
    let (timeline, bodies) = (TimelineId::new(), bodies(3));
    for [config, _] in store_pairs(&directory) {
        let gateway = observing(config, timeline, &bodies, 1.0).await;
        for values_shown in [true, false] {
            let whole = whole_json(&gateway, timeline, values_shown).await;
            for limit in [1, 2] {
                let (mut after, mut entries) = (None, Vec::new());
                for _ in 0..bodies.len().div_ceil(limit) {
                    let mut view = head_page(&gateway, timeline, after, limit).await;
                    after = view.page.entries.last().map(|entry| entry.entity_id);
                    view.values_shown = values_shown;
                    let page = projection_json(&view, MAX_ENTRY_BYTES);
                    assert_eq!(page["provenance"], whole["provenance"]);
                    entries.extend(page["entries"].as_array().cloned().unwrap_or_default());
                }
                assert_eq!(whole["entries"], Value::Array(entries));
            }
        }
        must(gateway.shutdown().await);
        drop(gateway);
    }
}
