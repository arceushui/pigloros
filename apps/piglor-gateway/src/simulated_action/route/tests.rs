//! The served `submitSimulatedAction` route: its request grammar, the
//! problem of every refusal, the receipt, the retry window and the
//! indeterminate commit, on the production composition with the release and
//! the seam World catalogues.

use std::{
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
use tower::ServiceExt;

use super::*;
use crate::{
    decision_preview::tests::{send, served_on, served_with, Served, StoreClock},
    executor::{
        decision_preview::tests::{entity, ACTOR},
        ActionCommandError,
    },
    operation::ACTOR_ENTITY_HEADER,
    simulated_action::{
        factual_timeline_id,
        test_seam::SeamActionCatalogueV1,
        tests::{
            acting_must, count_attempts, preview_must, revoke_consent, stop_served, take_all_slots,
            ACTING, BODY,
        },
        NoInstalledActionCatalogueV1, MAX_SIMULATED_ACTIONS_PER_MINUTE,
    },
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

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

fn route_of(preview_id: &str) -> String {
    format!("/v1/decision-previews/{preview_id}/actions")
}

/// POST `body` to the action route of `preview_id` with the given headers.
async fn post(
    app: &Router,
    preview_id: &str,
    (key, content_type): (Option<&str>, &str),
    body: String,
) -> TestResult<Answer> {
    let mut request = Request::builder()
        .method("POST")
        .uri(route_of(preview_id))
        .header(ACTOR_ENTITY_HEADER, ACTOR)
        .header(header::CONTENT_TYPE, content_type);
    if let Some(key) = key {
        request = request.header("idempotency-key", key);
    }
    let response = app.clone().oneshot(request.body(Body::from(body))?).await?;
    let (status, headers) = (response.status(), response.headers().clone());
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await?;
    Ok(Answer {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    })
}

/// A JSON action request of the fixture actor.
async fn act(app: &Router, preview_id: EventId, key: &str, body: &Value) -> TestResult<Answer> {
    post(
        app,
        &preview_id.to_string(),
        (Some(key), "application/json"),
        body.to_string(),
    )
    .await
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

#[tokio::test]
async fn a_committed_action_is_a_201_and_its_retry_a_200() -> TestResult {
    let directory = tempfile::tempdir()?;
    let (served, preview_id) = seam_served(&directory).await;
    let body = body_of(1, 1, 0);
    let first = act(&served.app, preview_id, "a-1", &body).await?;
    assert_eq!(first.status, StatusCode::CREATED);
    assert_eq!(first.headers[header::CACHE_CONTROL], "no-store");
    let timeline = factual_timeline_id(preview_id).to_string();
    assert_eq!(first.body["timeline_id"], timeline);
    assert_eq!(first.body["seq"], 1);
    assert_eq!(first.body["event_schema_id"], "world.action.v1");
    assert_eq!(first.body["schema_id"], COMMITTED_RECEIPT_SCHEMA_ID);
    let cursor = first.body["next_cursor"].as_str().unwrap_or_default();
    assert!(cursor.ends_with(&format!(".{timeline}.2")), "{cursor}");
    let retry = act(&served.app, preview_id, "a-1", &body).await?;
    assert_eq!(retry.status, StatusCode::OK);
    assert_eq!(retry.body["event_id"], first.body["event_id"]);
    assert_eq!(retry.body["seq"], first.body["seq"]);
    stop_served(&served).await;
    drop(served);
    Ok(())
}

#[tokio::test]
async fn the_preview_read_names_its_factual_timeline_and_last_action() -> TestResult {
    let directory = tempfile::tempdir()?;
    let (served, preview_id) = seam_served(&directory).await;
    let uri = format!("/v1/decision-previews/{preview_id}");
    let (_, before) = send(&served.app, "GET", &uri, None, None).await?;
    assert_eq!(before["factual_timeline_id"], Value::Null);
    assert!(before.get("last_action").is_none());
    let first = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await?;
    let (_, after) = send(&served.app, "GET", &uri, None, None).await?;
    assert_eq!(after["last_action"], first.body);
    assert_eq!(
        after["factual_timeline_id"],
        factual_timeline_id(preview_id).to_string()
    );
    assert_eq!(after["availability"]["state"], "available");
    stop_served(&served).await;
    drop(served);
    Ok(())
}

#[tokio::test]
async fn the_release_composition_refuses_a_well_formed_action() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = served_with(&directory, &ACTING, (&NoInstalledActionCatalogueV1, &[])).await?;
    let unknown = EventId::new();
    let answer = act(&served.app, unknown, "a-1", &body_of(1, 1, 0)).await?;
    assert_problem(&answer, 409, "incompatible-profile", "release");
    assert_eq!(answer.body["retryable"], false);
    assert_eq!(
        answer.body["instance"],
        "/v1/decision-previews/{preview_id}/actions"
    );
    stop_served(&served).await;
    drop(served);
    Ok(())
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
    vec![
        ("v2", version("world.action.v2"), 400, unsupported),
        ("v0", version("world.action.v0"), 400, unsupported),
        ("v10", version("world.action.v10"), 400, unsupported),
        ("v01", version("world.action.v01"), 400, invalid),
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
        (
            "unsafe seq",
            with(&base, "/observed_seq", json!(1_u64 << 53)),
            400,
            invalid,
        ),
        (
            "lower case id",
            with(&base, "/entity_id", json!(ACTOR.to_lowercase())),
            400,
            invalid,
        ),
        ("not an object", json!([1]), 400, invalid),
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

#[tokio::test]
async fn the_request_grammar_is_refused_before_the_authority_decision() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = served_with(&directory, &[], (&NoInstalledActionCatalogueV1, &[])).await?;
    let preview = EventId::new().to_string();
    for (case, body, status, code) in grammar_cases() {
        let sent = (Some("k-1"), "application/json");
        let answer = post(&served.app, &preview, sent, body.to_string()).await?;
        assert_problem(&answer, status, code, case);
    }
    stop_served(&served).await;
    drop(served);
    Ok(())
}

#[tokio::test]
async fn the_envelope_is_refused_before_the_authority_decision() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = served_with(&directory, &[], (&NoInstalledActionCatalogueV1, &[])).await?;
    let preview = EventId::new().to_string();
    let text = body_of(1, 1, 0).to_string();
    let json = "application/json";
    let large = "x".repeat(1 << 20);
    let cases = [
        ("no key", (None, json), text.clone(), 400, "invalid-request"),
        (
            "text",
            (Some("k"), "text/plain"),
            text,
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
    ];
    for (case, headers, body, status, code) in cases {
        let answer = post(&served.app, &preview, headers, body).await?;
        assert_problem(&answer, status, code, case);
    }
    let sent = (Some("k"), json);
    let answer = post(
        &served.app,
        "not-a-ulid",
        sent,
        body_of(1, 1, 0).to_string(),
    )
    .await?;
    assert_problem(&answer, 400, "invalid-request", "preview id");
    stop_served(&served).await;
    drop(served);
    Ok(())
}

#[tokio::test]
async fn an_action_without_its_grant_is_unauthorized() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = served_with(&directory, &[], (&SeamActionCatalogueV1, &[])).await?;
    let answer = act(&served.app, EventId::new(), "a-1", &body_of(1, 1, 0)).await?;
    assert_problem(&answer, 403, "unauthorized", "no grant");
    stop_served(&served).await;
    drop(served);
    Ok(())
}

#[tokio::test]
async fn the_preview_gate_answers_a_non_enumerating_404() -> TestResult {
    let directory = tempfile::tempdir()?;
    let (served, _) = seam_served(&directory).await;
    let answer = act(&served.app, EventId::new(), "a-1", &body_of(1, 1, 0)).await?;
    assert_problem(&answer, 404, "not-found-or-unavailable", "unknown preview");
    stop_served(&served).await;
    drop(served);
    Ok(())
}

#[tokio::test]
async fn an_approver_denial_is_approval_rejected() -> TestResult {
    let directory = tempfile::tempdir()?;
    let (served, preview_id) = seam_served(&directory).await;
    let answer = act(&served.app, preview_id, "a-1", &body_of(1, 9, 0)).await?;
    assert_problem(&answer, 422, "approval-rejected", "catalogue 9");
    assert_eq!(
        answer.body["detail"],
        "the action approver rejected the action"
    );
    stop_served(&served).await;
    drop(served);
    Ok(())
}

#[tokio::test]
async fn a_stale_observation_and_a_reused_key_are_conflicts() -> TestResult {
    let directory = tempfile::tempdir()?;
    let (served, preview_id) = seam_served(&directory).await;
    let stale = act(&served.app, preview_id, "a-0", &body_of(1, 1, 5)).await?;
    assert_problem(&stale, 409, "append-conflict", "absent timeline");
    let first = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await?;
    assert_eq!(first.status, StatusCode::CREATED);
    let reused = act(&served.app, preview_id, "a-1", &body_of(2, 1, 0)).await?;
    assert_problem(&reused, 409, "idempotency-conflict", "reused key");
    let behind = act(&served.app, preview_id, "a-2", &body_of(2, 1, 0)).await?;
    assert_problem(&behind, 409, "append-conflict", "moved head");
    stop_served(&served).await;
    drop(served);
    Ok(())
}

#[tokio::test]
async fn a_revoked_preview_consent_is_revoked_even_for_a_retry() -> TestResult {
    let directory = tempfile::tempdir()?;
    let (served, preview_id) = seam_served(&directory).await;
    let body = body_of(1, 1, 0);
    act(&served.app, preview_id, "a-1", &body).await?;
    revoke_consent(&served).await;
    let retry = act(&served.app, preview_id, "a-1", &body).await?;
    assert_problem(&retry, 403, "revoked", "retry after revocation");
    stop_served(&served).await;
    drop(served);
    Ok(())
}

#[tokio::test]
async fn the_in_flight_and_per_minute_quotas_are_retryable_429s() -> TestResult {
    let directory = tempfile::tempdir()?;
    let (served, preview_id) = seam_served(&directory).await;
    let slots = take_all_slots(&served);
    let busy = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await?;
    assert_problem(&busy, 429, "resource-limit-exceeded", "in flight");
    assert_eq!(busy.body["retryable"], true);
    assert!(busy.headers.get(header::RETRY_AFTER).is_none());
    drop(slots);
    count_attempts(&served, MAX_SIMULATED_ACTIONS_PER_MINUTE);
    let used = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await?;
    assert_problem(&used, 429, "resource-limit-exceeded", "per minute");
    assert!(used.headers.get(header::RETRY_AFTER).is_some());
    stop_served(&served).await;
    drop(served);
    Ok(())
}

#[tokio::test]
async fn a_held_latch_answers_503_on_both_action_routes() -> TestResult {
    let directory = tempfile::tempdir()?;
    let (served, preview_id) = seam_served(&directory).await;
    let first = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await?;
    assert_eq!(first.status, StatusCode::CREATED);
    served.gateway.action_readiness.set_ready(false);
    let held = act(&served.app, preview_id, "a-2", &body_of(2, 1, 1)).await?;
    assert_problem(&held, 503, "temporarily-unavailable", "latched");
    assert_eq!(held.body["retryable"], true);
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
    served.gateway.action_readiness.set_ready(true);
    let read = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await?;
    assert_eq!(read.status, StatusCode::OK);
    stop_served(&served).await;
    drop(served);
    Ok(())
}

/// A Gateway whose store executor gives every command no time.
fn without_time(gateway: &Gateway) -> Gateway {
    let mut late = gateway.clone();
    late.store = gateway.store.with_command_deadline_for_test(Duration::ZERO);
    late
}

#[tokio::test]
async fn an_exceeded_command_deadline_is_a_retryable_503() -> TestResult {
    let directory = tempfile::tempdir()?;
    let (served, preview_id) = seam_served(&directory).await;
    let router = crate::router(crate::AppState {
        gateway: without_time(&served.gateway),
        ledger_view: piglor_ledger::LedgerView::default(),
        ledger_write: crate::LedgerWriteMode::Disabled,
    });
    let timed_out = act(&router, preview_id, "a-1", &body_of(1, 1, 0)).await?;
    drop(router);
    assert_problem(&timed_out, 503, "temporarily-unavailable", "deadline");
    assert_eq!(timed_out.body["retryable"], true);
    let retry = act(&served.app, preview_id, "a-1", &body_of(1, 1, 0)).await?;
    assert_eq!(retry.status, StatusCode::CREATED);
    stop_served(&served).await;
    drop(served);
    Ok(())
}

#[tokio::test]
async fn an_unreadable_committed_event_is_an_unavailable_action_path() {
    let error = crate::action_command_error(ActionCommandError::Unavailable, 1);
    let answer = simulated_action_problem(SimulatedActionErrorV1::Gateway(error));
    assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_receipt_is_retained_for_seven_days_and_not_a_moment_longer() -> TestResult {
    const WINDOW_MICROS: u64 = 7 * 24 * 3_600 * 1_000_000;
    let directory = tempfile::tempdir()?;
    let start = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_micros();
    let micros = Arc::new(AtomicU64::new(u64::try_from(start)?));
    let clock = StoreClock(Arc::clone(&micros));
    let bodies = [entity(BODY)?];
    let served = served_on(
        &directory,
        &ACTING,
        (&SeamActionCatalogueV1, &bodies),
        Some(clock),
    )
    .await?;
    let preview_id = preview_must(&served, "p-1").await;
    let body = body_of(1, 1, 0);
    let first = act(&served.app, preview_id, "a-1", &body).await?;
    assert_eq!(first.status, StatusCode::CREATED);
    micros.fetch_add(WINDOW_MICROS - 1, Ordering::AcqRel);
    let inside = act(&served.app, preview_id, "a-1", &body).await?;
    assert_eq!(inside.status, StatusCode::OK);
    micros.fetch_add(1, Ordering::AcqRel);
    let expired = act(&served.app, preview_id, "a-1", &body).await?;
    assert_problem(&expired, 409, "append-conflict", "expired receipt");
    let moved = with(&body, "/observed_seq", json!(1));
    let again = act(&served.app, preview_id, "a-1", &moved).await?;
    assert_eq!(again.status, StatusCode::CREATED);
    assert_eq!(again.body["seq"], 2);
    stop_served(&served).await;
    drop(served);
    Ok(())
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
