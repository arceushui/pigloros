//! The served `submitSimulatedAction` route: its request grammar, the
//! problem of every refusal, the receipt, the retry window and the
//! indeterminate commit, on the production composition with the release and
//! the seam World catalogues.

use std::{
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{
    body::Body,
    http::{header, HeaderMap, Request},
    Router,
};
use pos_core::ActionRejected;
use tokio::time::Instant;
use tower::ServiceExt;

use super::*;
use crate::{
    decision_preview::{
        route::{availability_json, withheld_last_action},
        tests::{restarted_on, send, served_on, served_with, Served, StoreClock},
    },
    executor::{
        decision_preview::tests::{entity, ACTOR},
        ActionCommandError,
    },
    operation::ACTOR_ENTITY_HEADER,
    receipt_maintenance::{run_pass, PassBudgetsV1},
    simulated_action::{
        factual_timeline_id,
        test_seam::SeamActionCatalogueV1,
        tests::{
            acting_must, count_attempts, factual_events, preview_must, revoke_consent, stop_served,
            take_all_slots, ACTING, BODY,
        },
        LastSimulatedActionV1, ReleaseActionCatalogueV1, MAX_FACTUAL_TIMELINES_PER_PRINCIPAL,
        MAX_SIMULATED_ACTIONS_IN_FLIGHT, MAX_SIMULATED_ACTIONS_PER_MINUTE,
    },
    telemetry::tests::{assert_commits, commits},
    GatewayOperationV1,
};

/// The value of `result`; a fixture failure ends the test with its Debug
/// text.
fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        use std::io::Write as _;
        drop(writeln!(
            std::io::stderr().lock(),
            "fixture failure: {error:?}"
        ));
        std::panic::resume_unwind(Box::new(format!("{error:?}")))
    })
}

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

/// A POST of `body` to the action route of `preview_id`.
fn request_of(
    preview_id: &str,
    (key, content_type): (Option<&str>, &str),
    body: String,
) -> Request<Body> {
    let mut request = Request::builder()
        .header("host", "localhost")
        .method("POST")
        .uri(format!("/v1/decision-previews/{preview_id}/actions"))
        .header(ACTOR_ENTITY_HEADER, ACTOR)
        .header(header::CONTENT_TYPE, content_type);
    if let Some(key) = key {
        request = request.header("idempotency-key", key);
    }
    ok(request.body(Body::from(body)))
}

/// The answer of `app` to `request`.
async fn answer_of(app: &Router, request: Request<Body>) -> Answer {
    let response = ok(app.clone().oneshot(request).await);
    let (status, headers) = (response.status(), response.headers().clone());
    let bytes = ok(axum::body::to_bytes(response.into_body(), 1 << 20).await);
    Answer {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

/// POST `body` to the action route of `preview_id` with the given headers.
async fn post(
    app: &Router,
    preview_id: &str,
    headers: (Option<&str>, &str),
    body: String,
) -> Answer {
    answer_of(app, request_of(preview_id, headers, body)).await
}

/// A JSON action request of the fixture actor.
async fn act(app: &Router, preview_id: EventId, key: &str, body: &Value) -> Answer {
    let headers = (Some(key), "application/json");
    post(app, &preview_id.to_string(), headers, body.to_string()).await
}

/// The request body of the fixture actor moving the fixture body at `tick`
/// under catalogue `version`, having observed `observed_seq`.
fn body_of(tick: u64, version: u32, observed_seq: u64) -> Value {
    json!({
        "entity_id": ACTOR,
        "event_type": "world.action.v1",
        "capability": "world.action.v1.submit",
        "payload": {
            "actor_entity_id": ACTOR,
            "body_entity_id": BODY,
            "action_kind": "impulse",
            "params": [0.5, 0.25],
            "action_scope": 0,
            "catalogue_version": version,
            "tick": tick,
        },
        "observed_seq": observed_seq,
    })
}

/// `body` with the member at `pointer` replaced by `value`.
fn with(body: &Value, pointer: &str, value: Value) -> Value {
    let mut changed = body.clone();
    if let Some(member) = changed.pointer_mut(pointer) {
        *member = value;
    }
    changed
}

fn assert_problem(answer: &Answer, status: u16, code: &str, case: &str) {
    assert_eq!(answer.status.as_u16(), status, "{case}");
    assert_eq!(answer.code(), code, "{case}");
    assert_eq!(answer.headers[header::CACHE_CONTROL], "no-store", "{case}");
}

/// The preview of the fixture actor, committed, on a Gateway that installs
/// the seam World catalogue.
async fn seam_served(directory: &tempfile::TempDir) -> (Served, EventId) {
    let served = acting_must(directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    (served, preview_id)
}

/// The `GET` of the preview `preview_id` on `served`.
async fn read_preview(served: &Served, preview_id: EventId) -> (StatusCode, Value) {
    let uri = format!("/v1/decision-previews/{preview_id}");
    ok(send(&served.app, "GET", &uri, None, None).await)
}

/// A temporary directory.
fn directory() -> tempfile::TempDir {
    ok(tempfile::tempdir())
}

#[tokio::test]
async fn a_committed_action_is_a_201_and_its_retry_a_200() {
    let directory = directory();
    let (served, preview) = seam_served(&directory).await;
    let body = body_of(1, 1, 0);
    let before = commits(&served.gateway);
    let first = act(&served.app, preview, "a-1", &body).await;
    assert_eq!(first.status, StatusCode::CREATED);
    assert_commits(
        &served.gateway,
        "/v1/decision-previews/{preview_id}/actions",
        before,
    );
    assert_eq!(first.headers[header::CACHE_CONTROL], "no-store");
    let timeline = factual_timeline_id(preview).to_string();
    assert_eq!(first.body["timeline_id"], timeline);
    assert_eq!(first.body["seq"], 1);
    assert_eq!(first.body["event_schema_id"], "world.action.v1");
    assert_eq!(first.body["schema_id"], COMMITTED_RECEIPT_SCHEMA_ID);
    let cursor = first.body["next_cursor"].as_str().unwrap_or_default();
    assert!(cursor.ends_with(&format!(".{timeline}.2")), "{cursor}");
    let retry = act(&served.app, preview, "a-1", &body).await;
    assert_eq!(retry.status, StatusCode::OK);
    assert_eq!(retry.body["event_id"], first.body["event_id"]);
    assert_eq!(retry.body["seq"], first.body["seq"]);
    stop_served(&served).await;
    drop(served);
}

/// The process stops before the client reads the committed answer; the
/// retry on the restarted Gateway returns the original receipt.
#[tokio::test]
async fn a_lost_answer_is_recovered_as_the_original_receipt_after_a_restart() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    let body = body_of(1, 1, 0);
    let lost = act(&served.app, preview_id, "a-1", &body).await;
    assert_eq!(lost.status, StatusCode::CREATED);
    stop_served(&served).await;
    drop(served);

    let bodies = [ok(entity(BODY))];
    let restarted = ok(restarted_on(&directory, (&SeamActionCatalogueV1, &bodies)).await);
    let recovered = act(&restarted.app, preview_id, "a-1", &body).await;
    assert_eq!(recovered.status, StatusCode::OK);
    for member in [
        "schema_id",
        "event_id",
        "event_schema_id",
        "timeline_id",
        "seq",
    ] {
        assert_eq!(recovered.body[member], lost.body[member], "{member}");
    }
    let committed = factual_events(&restarted.gateway, preview_id).await;
    assert_eq!(committed.len(), 1);
    stop_served(&restarted).await;
    drop(restarted);
}

#[tokio::test]
async fn a_retry_regenerates_its_cursor_under_the_current_inventory() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    let body = body_of(1, 1, 0);
    let first = act(&served.app, preview_id, "a-1", &body).await;
    ok(served.gateway.create_timeline("another-root", None).await);
    let retry = act(&served.app, preview_id, "a-1", &body).await;
    assert_eq!(retry.status, StatusCode::OK);
    assert_eq!(retry.body["event_id"], first.body["event_id"]);
    assert_ne!(retry.body["next_cursor"], first.body["next_cursor"]);
    let timeline = factual_timeline_id(preview_id).to_string();
    let cursor = retry.body["next_cursor"].as_str().unwrap_or_default();
    assert!(cursor.ends_with(&format!(".{timeline}.2")), "{cursor}");
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn the_preview_read_names_its_factual_timeline_and_last_action() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    let (_, before) = read_preview(&served, preview_id).await;
    assert_eq!(before["factual_timeline_id"], Value::Null);
    assert!(before.get("last_action").is_none());
    let first = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    let (_, after) = read_preview(&served, preview_id).await;
    assert_eq!(after["last_action"], first.body);
    let timeline = factual_timeline_id(preview_id).to_string();
    assert_eq!(after["factual_timeline_id"], timeline);
    assert_eq!(after["availability"]["state"], "available");
    stop_served(&served).await;
    drop(served);
}

#[test]
fn a_last_action_the_read_cannot_show_is_withheld() {
    let unavailable = withheld_last_action(&LastSimulatedActionV1::Unavailable);
    let deleted = withheld_last_action(&LastSimulatedActionV1::Deleted);
    let absent = withheld_last_action(&LastSimulatedActionV1::Absent);
    let withheld = |reason: &str| json!({"member": "/last_action", "reason": reason});
    assert_eq!(unavailable, Some(withheld("unavailable")));
    assert_eq!(deleted, Some(withheld("deleted")));
    assert_eq!(absent, None);
    let partial = availability_json(&[withheld("deleted")]);
    assert_eq!(partial["state"], "partial");
    assert_eq!(availability_json(&[])["state"], "available");
}

#[tokio::test]
async fn the_release_composition_refuses_a_well_formed_action() {
    let directory = directory();
    let served = ok(served_with(
        &directory,
        &ACTING,
        (&ReleaseActionCatalogueV1 { registers: false }, &[]),
    )
    .await);
    let answer = act(&served.app, EventId::new(), "a-1", &body_of(1, 1, 0)).await;
    assert_problem(&answer, 409, "incompatible-profile", "release");
    assert_eq!(answer.body["retryable"], false);
    let instance = "/v1/decision-previews/{preview_id}/actions";
    assert_eq!(answer.body["instance"], instance);
    stop_served(&served).await;
    drop(served);
}

/// The refusals the request grammar gives before any authority decision.
fn grammar_cases() -> Vec<(&'static str, Value, u16, &'static str)> {
    let base = body_of(1, 1, 0);
    let invalid = "invalid-request";
    let unsupported = "unsupported-version";
    let rejected = "admission-rejected";
    let version = |event_type: &str| with(&base, "/event_type", json!(event_type));
    let mut extra = base.clone();
    extra["option_key"] = json!("a");
    let ints = with(&base, "/payload/params", json!([1, 2]));
    let unsafe_seq = with(&base, "/observed_seq", json!(1_u64 << 53));
    let lower = with(&base, "/entity_id", json!(ACTOR.to_lowercase()));
    vec![
        ("v2", version("world.action.v2"), 400, unsupported),
        ("v0", version("world.action.v0"), 400, unsupported),
        ("v10", version("world.action.v10"), 400, unsupported),
        ("v01", version("world.action.v01"), 400, invalid),
        ("v2a", version("world.action.v2a"), 400, invalid),
        ("v", version("world.action.v"), 400, invalid),
        ("device", version("device.action"), 400, invalid),
        (
            "capability",
            with(&base, "/capability", json!("x.y")),
            400,
            invalid,
        ),
        ("extra member", extra, 400, invalid),
        (
            "negative seq",
            with(&base, "/observed_seq", json!(-1)),
            400,
            invalid,
        ),
        (
            "float seq",
            with(&base, "/observed_seq", json!(1.5)),
            400,
            invalid,
        ),
        ("unsafe seq", unsafe_seq, 400, invalid),
        ("lower case id", lower, 400, invalid),
        ("not an object", json!([1]), 400, invalid),
        (
            "null payload",
            with(&base, "/payload", Value::Null),
            400,
            invalid,
        ),
        (
            "array payload",
            with(&base, "/payload", json!([1])),
            400,
            invalid,
        ),
        (
            "number payload",
            with(&base, "/payload", json!(7)),
            400,
            invalid,
        ),
        (
            "actor mismatch",
            with(&base, "/payload/actor_entity_id", json!(BODY)),
            422,
            rejected,
        ),
        ("integer params", ints, 422, rejected),
        (
            "kind",
            with(&base, "/payload/action_kind", json!("fly")),
            422,
            rejected,
        ),
        ("payload", with(&base, "/payload", json!({})), 422, rejected),
    ]
}

/// A Gateway whose release composition refuses every authorized request.
async fn release_served(directory: &tempfile::TempDir) -> Served {
    ok(served_with(
        directory,
        &[],
        (&ReleaseActionCatalogueV1 { registers: false }, &[]),
    )
    .await)
}

#[tokio::test]
async fn the_request_grammar_is_refused_before_the_authority_decision() {
    let directory = directory();
    let served = release_served(&directory).await;
    let preview = EventId::new().to_string();
    for (case, body, status, code) in grammar_cases() {
        let sent = (Some("k-1"), "application/json");
        let answer = post(&served.app, &preview, sent, body.to_string()).await;
        assert_problem(&answer, status, code, case);
    }
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn the_envelope_is_refused_before_the_authority_decision() {
    let directory = directory();
    let served = release_served(&directory).await;
    let preview = EventId::new().to_string();
    let text = body_of(1, 1, 0).to_string();
    let json = "application/json";
    let large = "x".repeat((1 << 20) + 1);
    let cases = [
        ("no key", (None, json), text.clone(), 400, "invalid-request"),
        (
            "text",
            (Some("k"), "text/plain"),
            text.clone(),
            415,
            "invalid-request",
        ),
        (
            "syntax",
            (Some("k"), json),
            "{".to_owned(),
            400,
            "invalid-request",
        ),
        (
            "large",
            (Some("k"), json),
            large,
            413,
            "resource-limit-exceeded",
        ),
        (
            "preview id",
            (Some("k"), json),
            text,
            400,
            "invalid-request",
        ),
    ];
    for (case, headers, body, status, code) in cases {
        let target = if case == "preview id" {
            "not-a-ulid"
        } else {
            &preview
        };
        let answer = post(&served.app, target, headers, body).await;
        assert_problem(&answer, status, code, case);
    }
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn an_action_without_its_grant_is_unauthorized() {
    let directory = directory();
    let served = ok(served_with(&directory, &[], (&SeamActionCatalogueV1, &[])).await);
    let answer = act(&served.app, EventId::new(), "a-1", &body_of(1, 1, 0)).await;
    assert_problem(&answer, 403, "unauthorized", "no grant");
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn the_preview_gate_answers_a_non_enumerating_404() {
    let directory = directory();
    let (served, _) = seam_served(&directory).await;
    let answer = act(&served.app, EventId::new(), "a-1", &body_of(1, 1, 0)).await;
    assert_problem(&answer, 404, "not-found-or-unavailable", "unknown preview");
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn an_approver_denial_is_approval_rejected() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    let answer = act(&served.app, preview_id, "a-1", &body_of(1, 9, 0)).await;
    assert_problem(&answer, 422, "approval-rejected", "catalogue 9");
    let detail = "the action approver rejected the action";
    assert_eq!(answer.body["detail"], detail);
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_stale_observation_is_an_append_conflict() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    let absent = act(&served.app, preview_id, "a-0", &body_of(1, 1, 5)).await;
    assert_problem(&absent, 409, "append-conflict", "absent timeline");
    let first = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    assert_eq!(first.status, StatusCode::CREATED);
    let behind = act(&served.app, preview_id, "a-2", &body_of(2, 1, 0)).await;
    assert_problem(&behind, 409, "append-conflict", "moved head");
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_reused_key_is_an_idempotency_conflict() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    let reused = act(&served.app, preview_id, "a-1", &body_of(2, 1, 0)).await;
    assert_problem(&reused, 409, "idempotency-conflict", "reused key");
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_revoked_preview_consent_is_revoked_even_for_a_retry() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    let body = body_of(1, 1, 0);
    act(&served.app, preview_id, "a-1", &body).await;
    revoke_consent(&served).await;
    let retry = act(&served.app, preview_id, "a-1", &body).await;
    assert_problem(&retry, 403, "revoked", "retry after revocation");
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn the_in_flight_quota_is_a_retryable_429() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    let slots = take_all_slots(&served);
    let busy = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    assert_problem(&busy, 429, "resource-limit-exceeded", "in flight");
    assert_eq!(busy.body["retryable"], true);
    assert!(busy.headers.get(header::RETRY_AFTER).is_none());
    drop(slots);
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn the_per_minute_quota_is_a_retryable_429_with_retry_after() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    count_attempts(&served, MAX_SIMULATED_ACTIONS_PER_MINUTE);
    let used = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    assert_problem(&used, 429, "resource-limit-exceeded", "per minute");
    assert!(used.headers.get(header::RETRY_AFTER).is_some());
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_held_latch_answers_503_on_the_simulated_route() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    served.gateway.action_readiness.set_ready(false);
    let held = act(&served.app, preview_id, "a-2", &body_of(2, 1, 1)).await;
    assert_problem(&held, 503, "temporarily-unavailable", "latched");
    assert_eq!(held.body["retryable"], true);
    served.gateway.action_readiness.set_ready(true);
    let released = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    assert_eq!(released.status, StatusCode::OK);
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_held_latch_answers_503_on_the_served_action_route() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    served.gateway.action_readiness.set_ready(false);
    let timeline = factual_timeline_id(preview_id).to_string();
    let payload = body_of(2, 1, 1)["payload"].clone();
    let served_route = served
        .gateway
        .submit_identified_json_action(
            &timeline,
            ACTOR,
            "world.action.v1",
            &payload,
            "world.action.v1.submit",
            "s-1",
        )
        .await;
    assert!(matches!(
        served_route,
        Err(GatewayError::ActionAdmissionUnavailable)
    ));
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn reads_stay_served_while_the_latch_is_held() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    served.gateway.action_readiness.set_ready(false);
    let (status, preview) = read_preview(&served, preview_id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["state"], "committed");
    stop_served(&served).await;
    drop(served);
}

/// While no key can be given to the actor, an exact retry still gets its
/// retained answer and only an attempt that would write is refused.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn without_a_person_key_only_a_writing_action_is_a_503() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    let first = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    assert_eq!(first.status, StatusCode::CREATED);
    let keys = ok(crate::resident_service::refuse_person_keys(&served.gateway));
    let retried = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    assert_eq!(retried.status, StatusCode::OK);
    let fresh = act(&served.app, preview_id, "a-2", &body_of(2, 1, 1)).await;
    assert_problem(&fresh, 503, "temporarily-unavailable", "no person key");
    assert_eq!(fresh.body["retryable"], true);
    stop_served(&served).await;
    drop((served, keys));
}

/// A router over `gateway` whose store executor gives every command no time.
fn without_time(gateway: &Gateway) -> Router {
    let mut late = gateway.clone();
    late.store = gateway.store.with_command_deadline_for_test(Duration::ZERO);
    crate::router(crate::AppState {
        gateway: late,
        ledger_view: piglor_ledger::LedgerView::default(),
        ledger_write: crate::LedgerWriteMode::Disabled,
    })
}

#[tokio::test]
async fn an_exceeded_command_deadline_is_a_retryable_503() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    let router = without_time(&served.gateway);
    let timed_out = act(&router, preview_id, "a-1", &body_of(1, 1, 0)).await;
    drop(router);
    assert_problem(&timed_out, 503, "temporarily-unavailable", "deadline");
    assert_eq!(timed_out.body["retryable"], true);
    let retry = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    assert_eq!(retry.status, StatusCode::CREATED);
    stop_served(&served).await;
    drop(served);
}

#[test]
fn an_unreadable_committed_event_is_a_retryable_503() {
    let error = crate::action_command_error(ActionCommandError::unavailable(), 1);
    let answer = simulated_action_problem(SimulatedActionErrorV1::Gateway(error));
    let problem = answer.extensions().get::<ProblemV1>().map(ProblemV1::code);
    let retryable = answer
        .extensions()
        .get::<ProblemV1>()
        .map(|p| p.body("/")["retryable"].clone());
    assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(problem, Some(ProblemCodeV1::TemporarilyUnavailable));
    assert_eq!(retryable, Some(json!(true)));
}

/// A served Gateway whose store clock reads `micros`, which starts at the
/// present.
async fn clocked(directory: &tempfile::TempDir) -> (Served, EventId, Arc<AtomicU64>) {
    let now = ok(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH));
    let micros = Arc::new(AtomicU64::new(ok(u64::try_from(now.as_micros()))));
    let bodies = [ok(entity(BODY))];
    let clock = Some(StoreClock(Arc::clone(&micros)));
    let served = ok(served_on(directory, &ACTING, (&SeamActionCatalogueV1, &bodies), clock).await);
    let preview_id = preview_must(&served, "p-1").await;
    (served, preview_id, micros)
}

/// Seven days of store-clock microseconds.
const WINDOW_MICROS: u64 = 7 * 24 * 3_600 * 1_000_000;

#[tokio::test]
async fn a_receipt_is_retained_for_seven_days_and_not_a_moment_longer() {
    let directory = directory();
    let (served, preview_id, micros) = clocked(&directory).await;
    let body = body_of(1, 1, 0);
    let first = act(&served.app, preview_id, "a-1", &body).await;
    assert_eq!(first.status, StatusCode::CREATED);
    micros.fetch_add(WINDOW_MICROS - 1, Ordering::AcqRel);
    let inside = act(&served.app, preview_id, "a-1", &body).await;
    assert_eq!(inside.status, StatusCode::OK);
    micros.fetch_add(1, Ordering::AcqRel);
    let expired = act(&served.app, preview_id, "a-1", &body).await;
    assert_problem(&expired, 409, "append-conflict", "expired receipt");
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn an_expired_key_admits_a_fresh_action_at_the_observed_head() {
    let directory = directory();
    let (served, preview_id, micros) = clocked(&directory).await;
    act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    micros.fetch_add(WINDOW_MICROS, Ordering::AcqRel);
    let again = act(&served.app, preview_id, "a-1", &body_of(1, 1, 1)).await;
    assert_eq!(again.status, StatusCode::CREATED);
    assert_eq!(again.body["seq"], 2);
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn a_pass_deletes_exactly_the_expired_receipts() {
    let directory = directory();
    let (served, preview_id, micros) = clocked(&directory).await;
    act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    let before = run_pass(
        &served.gateway.store,
        Instant::now(),
        PassBudgetsV1::RELEASE,
    )
    .await;
    assert_eq!((before.failure, before.removed), (None, 0));
    micros.fetch_add(WINDOW_MICROS, Ordering::AcqRel);
    let after = run_pass(
        &served.gateway.store,
        Instant::now(),
        PassBudgetsV1::RELEASE,
    )
    .await;
    assert_eq!((after.failure, after.removed), (None, 1));
    let limit = NonZeroUsize::MIN;
    let rest = ok(served.gateway.purge_expired_action_receipts(limit).await);
    assert_eq!(rest.removed, 0);
    stop_served(&served).await;
    drop(served);
}

#[test]
fn every_rejection_origin_has_its_problem() {
    use crate::problem::ProblemCodeV1 as Code;
    let reasons = [
        ActionRejected::UnknownEventType,
        ActionRejected::CapabilityNotGranted,
        ActionRejected::InvalidActorEntityId,
        ActionRejected::DomainValidationFailed("x".to_owned()),
        ActionRejected::PayloadTooLarge { size: 2, max: 1 },
    ];
    let origins = [
        (ActionRejectionOriginV1::Approver, Code::ApprovalRejected),
        (
            ActionRejectionOriginV1::ApprovedOutput,
            Code::AdmissionRejected,
        ),
        (ActionRejectionOriginV1::Registry, Code::AdmissionRejected),
    ];
    for (origin, code) in origins {
        for reason in &reasons {
            let error = GatewayError::ActionRejectedBy {
                origin,
                reason: reason.clone(),
            };
            let answer = gateway_problem(error);
            let problem = answer.extensions().get::<ProblemV1>();
            assert_eq!(problem.map(ProblemV1::code), Some(code), "{origin:?}");
            assert_eq!(answer.status(), StatusCode::UNPROCESSABLE_ENTITY);
        }
    }
}

#[test]
fn every_refusal_has_its_fixed_problem() {
    use SimulatedRefusalV1 as Refusal;
    let cases = [
        (Refusal::IncompatibleProfile, 409, false),
        (Refusal::AdmissionUnready, 503, true),
        (Refusal::InFlightLimit, 429, true),
        (Refusal::FactualTimelineLimit, 429, false),
    ];
    for (refusal, status, retryable) in cases {
        let answer = simulated_action_problem(refusal.into());
        assert_eq!(answer.status().as_u16(), status, "{refusal:?}");
        let body = answer.extensions().get::<ProblemV1>().map(|p| p.body("/"));
        assert_eq!(
            body.map(|body| body["retryable"].clone()),
            Some(json!(retryable))
        );
    }
    let quota = simulated_action_problem(SimulatedActionErrorV1::QuotaExceeded {
        retry_after: Duration::from_millis(1_500),
    });
    assert_eq!(quota.headers()[header::RETRY_AFTER], "2");
}

#[test]
fn a_denial_record_bound_is_a_retryable_429_with_retry_after() {
    let bound = GatewayError::DenialRecordLimitReached {
        retry_after_seconds: 7,
    };
    let answer = simulated_action_problem(SimulatedActionErrorV1::Gateway(bound));
    let retryable = answer
        .extensions()
        .get::<ProblemV1>()
        .map(|p| p.body("/")["retryable"].clone());
    assert_eq!(answer.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(answer.headers()[header::RETRY_AFTER], "7");
    assert_eq!(retryable, Some(json!(true)));
}

#[tokio::test]
async fn an_unknown_world_body_is_approval_rejected() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    let body = with(&body_of(1, 1, 0), "/payload/body_entity_id", json!(ACTOR));
    let answer = act(&served.app, preview_id, "a-1", &body).await;
    assert_problem(&answer, 422, "approval-rejected", "unknown body");
    stop_served(&served).await;
    drop(served);
}

#[tokio::test]
async fn failed_requests_free_their_in_flight_slots() {
    let directory = directory();
    let (served, preview_id) = seam_served(&directory).await;
    for index in 0..=MAX_SIMULATED_ACTIONS_IN_FLIGHT {
        let key = format!("a-{index}");
        let answer = act(&served.app, preview_id, &key, &body_of(1, 1, 5)).await;
        assert_problem(&answer, 409, "append-conflict", &key);
    }
    stop_served(&served).await;
    drop(served);
}

/// A served Gateway that may also read Events, and a committed preview.
async fn reading_served(directory: &tempfile::TempDir) -> (Served, EventId) {
    let bodies = [ok(entity(BODY))];
    let grants = [
        GatewayOperationV1::SUBMIT_WORLD_ACTION,
        GatewayOperationV1::READ_EVENTS,
    ];
    let served = ok(served_with(directory, &grants, (&SeamActionCatalogueV1, &bodies)).await);
    let preview_id = preview_must(&served, "p-1").await;
    (served, preview_id)
}

/// The `listEvents` answer of the factual Timeline of `preview_id` from
/// `cursor`, which must be answered `200`.
async fn events_from(served: &Served, preview_id: EventId, cursor: &Value) -> Value {
    let timeline = factual_timeline_id(preview_id);
    let cursor = cursor.as_str().unwrap_or_default();
    let uri = format!("/v1/timelines/{timeline}/events?cursor={cursor}");
    let (status, page) = ok(send(&served.app, "GET", &uri, None, None).await);
    assert_eq!(status, StatusCode::OK, "{page}");
    page
}

/// The Event ID of a receipt or an Event list entry, which must be a string.
fn event_id_of(id: &Value) -> &str {
    ok(id.as_str().ok_or_else(|| format!("no Event ID in {id}")))
}

#[tokio::test]
async fn a_receipt_cursor_continues_the_event_list_after_the_event() {
    let directory = directory();
    let (served, preview_id) = reading_served(&directory).await;
    let first = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    let second = act(&served.app, preview_id, "a-2", &body_of(2, 1, 1)).await;
    assert_eq!(
        (first.status, second.status),
        (StatusCode::CREATED, StatusCode::CREATED)
    );
    let before = events_from(&served, preview_id, &first.body["next_cursor"]).await;
    ok(served.gateway.create_timeline("another-root", None).await);
    let retry = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await;
    assert_eq!(retry.status, StatusCode::OK);
    let after = events_from(&served, preview_id, &retry.body["next_cursor"]).await;
    let expected = event_id_of(&second.body["event_id"]);
    for page in [before, after] {
        assert_eq!(event_id_of(&page["events"][0]["id"]), expected, "{page}");
    }
    stop_served(&served).await;
    drop(served);
}

/// The committed and exact-retry examples' texts.
const COMMITTED_EXAMPLE: &str =
    include_str!("../../../../../contracts/gateway/v1/examples/simulated-action-committed.json");
const RETRY_EXAMPLE: &str =
    include_str!("../../../../../contracts/gateway/v1/examples/simulated-action-exact-retry.json");
/// The Gateway contract.
const OPENAPI: &str = include_str!("../../../../../contracts/gateway/v1/openapi.json");

/// The response body of the frozen example in `text`.
fn example_body(text: &str) -> Value {
    let example: Value = ok(serde_json::from_str(text));
    example["response"]["body"].clone()
}

#[test]
fn the_examples_name_the_derived_factual_timeline() {
    let preview = ok(canonical_ulid("01JC0GATEWAYW90PREV1EW0001").ok_or("preview id"));
    let timeline = factual_timeline_id(EventId::from_ulid(preview)).to_string();
    for text in [COMMITTED_EXAMPLE, RETRY_EXAMPLE] {
        let body = example_body(text);
        assert_eq!(body["timeline_id"], timeline);
        let cursor = body["next_cursor"].as_str().unwrap_or_default();
        assert!(cursor.contains(&format!(".{timeline}.")), "{cursor}");
    }
}

#[test]
fn the_contract_limits_are_the_gateway_constants() {
    let contract: Value = ok(serde_json::from_str(OPENAPI));
    let limit = |name: &str| contract["x-pigloros-limits"][name]["value"].clone();
    let concurrent = limit("simulated_action_concurrent_operations");
    assert_eq!(concurrent, MAX_SIMULATED_ACTIONS_IN_FLIGHT);
    assert_eq!(
        limit("simulated_actions_per_minute"),
        MAX_SIMULATED_ACTIONS_PER_MINUTE
    );
    assert_eq!(
        limit("factual_timelines_per_principal"),
        MAX_FACTUAL_TIMELINES_PER_PRINCIPAL
    );
    let window = pos_core::APPEND_IDENTITY_RETENTION_MICROS / 1_000_000;
    assert_eq!(limit("action_idempotency_window"), window);
}
