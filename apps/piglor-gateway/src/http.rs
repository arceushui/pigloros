//! Axum HTTP surface for [`crate::Gateway`] (WebSocket stream deferred — HTTP
//! poll is the current foundation; configured host authorization protects reads).

use crate::{
    decision_preview::route,
    operation::{
        AppendSignalOperation, CreateDecisionPreviewOperation, CreateOptionSpecOperation,
        CreatePredictionOperation, CreatePreferenceOperation, CreateScenarioRoomOperation,
        CreateTimelineOperation, DeriveScenarioRoomOperation, OperationAuthority,
        ReadDecisionPreviewOperation, ReadErasureOperation, ReadOptionSpecOperation,
        ReadPreferenceOperation, ReadScenarioRoomOperation, ReadSessionOperation,
        RequestErasureOperation, RevokeConsentOperation,
    },
    problem::{
        method_not_allowed, not_routed, problem_instance, ContractJson, ContractPath,
        ProblemCodeV1, ProblemV1,
    },
    ActionRequest, CreateTimelineRequest, EventView, EventsQuery, Gateway, GatewayAuthorityDenial,
    GatewayError, GenerationBoundEventPage, LedgerWriteMode, SignalRequest, MAX_EVENTS_PER_POLL,
    MAX_EVENTS_RESPONSE_BYTES, MAX_HTTP_BODY_BYTES,
};
use axum::{
    extract::{DefaultBodyLimit, FromRequestParts, MatchedPath, RawQuery, Request, State},
    http::{
        header::{self, CONTENT_SECURITY_POLICY},
        request::Parts,
        HeaderMap, HeaderValue, StatusCode,
    },
    middleware,
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use piglor_ledger::{render_html, LedgerView};
use pos_core::{
    clock::{Seq, WallTime},
    ActionRejected, CoreError, ErasureReferenceV1,
};
use pos_plugin_ledger::NewPrediction;
use pos_runtime::ErasureHostStatusV1;
use serde_json::json;
use std::net::SocketAddr;

/// Shared axum state.
#[derive(Clone)]
pub struct AppState {
    pub gateway: Gateway,
    pub ledger_view: LedgerView,
    pub ledger_write: LedgerWriteMode,
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod coverage_tests {
    trait TestValueExt<T> {
        fn test_ok(self) -> T;
    }

    impl<T, E: std::fmt::Debug> TestValueExt<T> for Result<T, E> {
        fn test_ok(self) -> T {
            match self {
                Ok(value) => value,
                Err(error) => {
                    std::panic::resume_unwind(Box::new(format!("unexpected test error: {error:?}")))
                }
            }
        }
    }

    impl<T> TestValueExt<T> for Option<T> {
        fn test_ok(self) -> T {
            self.unwrap_or_else(|| std::panic::resume_unwind(Box::new("expected test value")))
        }
    }

    use super::*;
    use pos_core::Kind;
    use pos_store::{open_store, StoreConfig};

    #[tokio::test]
    async fn bounded_response_rejects_geographic_event() {
        let gateway = Gateway::new(open_store(StoreConfig::Memory).test_ok());
        let timeline = gateway
            .create_timeline("coverage-geo", None)
            .await
            .test_ok();
        let mut event = gateway
            .append_action(
                &timeline.id().to_string(),
                &pos_core::EntityId::new().to_string(),
                crate::EVENT_TYPE_ACTION,
                &serde_json::json!({"value": 1}),
            )
            .await
            .test_ok();
        event.event_type = Kind::new(pos_core::GEOGRAPHIC_EVENT_TYPE);
        assert!(bounded_events_response(
            GenerationBoundEventPage {
                page: crate::EventPage {
                    events: vec![event],
                    next_from_seq: None,
                    next_cursor: None,
                },
                inventory_generation: None,
            },
            MAX_EVENTS_RESPONSE_BYTES,
            &timeline.id().to_string(),
        )
        .is_err());
        drop(gateway);
    }
}

/// Build the Gateway v1 loopback router (the route table of `contracts/gateway/v1/openapi.json`).
pub fn router(state: AppState) -> Router {
    build_router(state, MAX_HTTP_BODY_BYTES)
}

/// Build the loopback router with the explicit local `OwnTracks` route enabled.
fn router_with_owntracks(state: AppState) -> Router {
    let gateway = state.gateway.clone();
    finish(
        loopback_routes().route(
            "/v1/bridges/owntracks",
            post(move |headers, body| {
                crate::owntracks_http::post_owntracks(gateway, headers, body)
            }),
        ),
        state,
        MAX_HTTP_BODY_BYTES,
    )
}

/// Build the only route table that can activate the local `OwnTracks` bridge.
pub fn router_for_addr(addr: SocketAddr, state: AppState) -> Router {
    if !addr.ip().is_loopback() {
        spectator_router(state)
    } else if state.gateway.owntracks_enabled {
        router_with_owntracks(state)
    } else {
        router(state)
    }
}

/// Build the public spectator router for a non-loopback Gateway deployment.
///
/// Until #68 adds an authentication boundary, this exposes only the public
/// Prediction Ledger surfaces from ADR-017 and ADR-020. Timeline and Ledger
/// mutation routes remain available only on a loopback-bound Gateway.
pub fn spectator_router(state: AppState) -> Router {
    finish(spectator_routes(), state, MAX_HTTP_BODY_BYTES)
}

fn build_router(state: AppState, max_body_bytes: usize) -> Router {
    finish(loopback_routes(), state, max_body_bytes)
}

fn loopback_routes() -> Router<AppState> {
    spectator_routes()
        .route("/v1/ledger/predictions", post(post_ledger_prediction))
        .route("/v1/timelines", post(create_timeline))
        .route("/v1/timelines/{timeline_id}/events", get(list_events))
        .route("/v1/timelines/{timeline_id}/actions", post(post_action))
        .route("/v1/timelines/{timeline_id}/signals", post(post_signal))
        .route("/v1/session", get(get_session))
        .route("/v1/scenario-rooms", post(create_scenario_room))
        .route(
            "/v1/scenario-rooms/{room_id}/revisions",
            post(derive_scenario_room),
        )
        .route(
            "/v1/scenario-rooms/{room_id}/revisions/{revision}",
            get(get_scenario_room_revision),
        )
        .route("/v1/me/consent-revocations", post(post_consent_revocation))
        .route("/v1/me/erasures", post(post_erasure))
        .route("/v1/me/erasures/{erasure_id}", get(get_erasure))
        .route("/v1/preferences", post(post_preference))
        .route(
            "/v1/preferences/{preference_id}/revisions/{revision}",
            get(get_preference_revision),
        )
        .route("/v1/option-specs", post(post_option_spec))
        .route(
            "/v1/option-specs/{option_spec_id}/revisions/{revision}",
            get(get_option_spec_revision),
        )
        .route("/v1/decision-previews", post(post_decision_preview))
        .route(
            "/v1/decision-previews/{preview_id}",
            get(get_decision_preview),
        )
}

/// Every router answers unknown paths, unserved methods and every failure with a problem body
/// whose `instance` is the matched route template, and marks every answer `no-store`.
fn finish(routes: Router<AppState>, state: AppState, max_body_bytes: usize) -> Router {
    routes
        .fallback(not_routed)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            reject_unprovisioned,
        ))
        .layer(middleware::from_fn(problem_instance))
        .layer(middleware::map_response(no_store))
        .with_state(state)
}

/// The supported client-cache rule (ADR-136 follow-up F2, #1407): the outermost layer of every
/// router marks every answer, problems, redirects and the non-v1 routes included,
/// `Cache-Control: no-store`, so no answer a client or intermediary receives may be stored. A
/// managed representation can expose data a later erasure redacts, and RFC 9111 §5.2.2.5 leaves
/// privacy to the client: the contract's client rule carries that guarantee.
fn no_store(mut response: Response) -> std::future::Ready<Response> {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    std::future::ready(response)
}

/// The protected loopback routes, by method and route template.
const PROTECTED_ROUTES: &[(&str, &str)] = &[
    ("POST", "/v1/ledger/predictions"),
    ("POST", "/v1/timelines"),
    ("GET", "/v1/timelines/{timeline_id}/events"),
    ("POST", "/v1/timelines/{timeline_id}/actions"),
    ("POST", "/v1/timelines/{timeline_id}/signals"),
    ("GET", "/v1/session"),
    ("POST", "/v1/scenario-rooms"),
    ("POST", "/v1/scenario-rooms/{room_id}/revisions"),
    ("GET", "/v1/scenario-rooms/{room_id}/revisions/{revision}"),
    ("POST", "/v1/me/consent-revocations"),
    ("POST", "/v1/me/erasures"),
    ("GET", "/v1/me/erasures/{erasure_id}"),
    ("POST", "/v1/preferences"),
    (
        "GET",
        "/v1/preferences/{preference_id}/revisions/{revision}",
    ),
    ("POST", "/v1/option-specs"),
    (
        "GET",
        "/v1/option-specs/{option_spec_id}/revisions/{revision}",
    ),
    ("POST", "/v1/decision-previews"),
    ("GET", "/v1/decision-previews/{preview_id}"),
];

/// Answer every protected route of an unprovisioned host `401` before its
/// body is read (D1 on #302): no malformed or oversized body reaches a
/// handler the host could never authorize.
async fn reject_unprovisioned(
    State(state): State<AppState>,
    request: Request,
    next: middleware::Next,
) -> Response {
    let protected = request
        .extensions()
        .get::<MatchedPath>()
        .is_some_and(|path| PROTECTED_ROUTES.contains(&(request.method().as_str(), path.as_str())));
    if protected && state.gateway.is_unprovisioned() {
        return GatewayError::AuthorizationUnavailable.into_response();
    }
    next.run(request).await
}

fn spectator_routes() -> Router<AppState> {
    Router::new()
        .route("/", get(root_redirect))
        .route("/ledger", get(ledger_page))
        .route("/health", get(health))
        .route("/v1/ledger", get(get_ledger))
}

async fn root_redirect() -> impl IntoResponse {
    (StatusCode::FOUND, [(header::LOCATION, "/ledger")])
}

async fn ledger_page(State(state): State<AppState>) -> impl IntoResponse {
    let html = render_html(&state.ledger_view, None);
    let mut response = Html(html).into_response();
    response.headers_mut().insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(piglor_ledger::CONTENT_SECURITY_POLICY),
    );
    response
}

async fn health(State(state): State<AppState>) -> Response {
    let ready = matches!(
        (
            state.gateway.is_ready(),
            state.gateway.erasure_status().await,
        ),
        (true, Ok(ErasureHostStatusV1::Ready))
    );
    if ready {
        (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
    } else {
        ProblemV1::new(
            ProblemCodeV1::TemporarilyUnavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "store executor or erasure host not ready",
        )
        .retryable()
        .into_response()
    }
}

async fn get_ledger(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "domain": "piglor.com",
        "path": "/ledger",
        "ledger": state.ledger_view.entries,
    }))
}

async fn create_timeline(
    State(state): State<AppState>,
    authority: OperationAuthority<CreateTimelineOperation>,
    ContractJson(body): ContractJson<CreateTimelineRequest>,
) -> Result<impl IntoResponse, GatewayError> {
    let name = body.name;
    let tl = authority
        .run_as_actor(&state.gateway, None, move |gateway, owner| async move {
            gateway.create_timeline(&name, owner).await
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": tl.id().to_string(),
            "name": tl.meta.name,
            "head": tl.head.as_u64(),
        })),
    ))
}

async fn list_events(
    State(state): State<AppState>,
    ContractPath(id): ContractPath<String>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Result<impl IntoResponse, GatewayError> {
    let response =
        match list_events_response(&state.gateway, &id, raw_query.as_deref(), &headers).await {
            Ok(response) => response,
            Err(error) => return Err(error),
        };
    Ok(Json(response))
}

async fn list_events_response(
    gateway: &Gateway,
    timeline_id: &str,
    raw_query: Option<&str>,
    headers: &HeaderMap,
) -> Result<serde_json::Value, GatewayError> {
    let request = parse_event_page_request(raw_query, timeline_id)?;
    let page = read_events_page(gateway, timeline_id, &request, headers).await?;
    bounded_events_response(page, MAX_EVENTS_RESPONSE_BYTES, timeline_id)
}

struct EventPageRequest {
    query: EventsQuery,
    expected_generation: Option<ErasureReferenceV1>,
}

fn parse_event_page_request(
    raw_query: Option<&str>,
    timeline_id: &str,
) -> Result<EventPageRequest, GatewayError> {
    let mut query = parse_events_query(raw_query)?;
    let expected_generation = if let Some(cursor) = query.cursor.as_deref() {
        let (from_seq, generation) = parse_event_cursor(cursor, timeline_id)?;
        query.from_seq = from_seq;
        Some(generation)
    } else {
        None
    };
    Ok(EventPageRequest {
        query,
        expected_generation,
    })
}

async fn read_events_page(
    gateway: &Gateway,
    timeline_id: &str,
    request: &EventPageRequest,
    headers: &HeaderMap,
) -> Result<GenerationBoundEventPage, GatewayError> {
    if gateway.has_authorization() {
        read_authorized_events(gateway, timeline_id, request, headers).await
    } else {
        gateway
            .read_events_page_at_generation(
                timeline_id,
                request.query.from_seq,
                request.query.limit,
                request.expected_generation,
            )
            .await
    }
}

async fn read_authorized_events(
    gateway: &Gateway,
    timeline_id: &str,
    request: &EventPageRequest,
    headers: &HeaderMap,
) -> Result<GenerationBoundEventPage, GatewayError> {
    let Some(actor) = headers
        .get("x-piglor-actor-entity")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| crate::parse_entity_id(value).ok())
    else {
        return Err(GatewayError::AuthorizationUnavailable);
    };
    let target_timeline = match crate::parse_timeline_id(timeline_id) {
        Ok(timeline) => timeline,
        Err(error) => return Err(error),
    };
    gateway
        .read_events_page_authorized_at_generation(
            timeline_id,
            request.query.from_seq,
            request.query.limit,
            crate::GatewayAuthorizationRequest::read(
                actor,
                target_timeline,
                request.query.from_seq,
                request.query.limit,
                WallTime::now(),
            ),
            request.expected_generation,
        )
        .await
}

fn parse_events_query(raw_query: Option<&str>) -> Result<EventsQuery, GatewayError> {
    let Some(raw_query) = raw_query.filter(|query| !query.is_empty()) else {
        return Ok(EventsQuery::default());
    };
    let query = parse_events_query_fields(raw_query)?;
    if query.limit == 0 || query.limit > MAX_EVENTS_PER_POLL {
        return Err(GatewayError::InvalidPageLimit {
            maximum: MAX_EVENTS_PER_POLL,
        });
    }
    Ok(query)
}

fn parse_events_query_fields(raw_query: &str) -> Result<EventsQuery, GatewayError> {
    let mut query = EventsQuery::default();
    let mut saw_from_seq = false;
    let mut saw_limit = false;
    let mut saw_cursor = false;
    for field in raw_query.split('&') {
        let Some((name, value)) = field.split_once('=') else {
            return Err(GatewayError::InvalidEventsQuery(field.to_owned()));
        };
        match name {
            "from_seq" if !saw_from_seq => {
                query.from_seq = value
                    .parse()
                    .map_err(|_| GatewayError::InvalidEventsQuery(field.to_owned()))?;
                saw_from_seq = true;
            }
            "limit" if !saw_limit => {
                query.limit = value
                    .parse()
                    .map_err(|_| GatewayError::InvalidEventsQuery(field.to_owned()))?;
                saw_limit = true;
            }
            "cursor" if !saw_cursor => {
                query.cursor = Some(value.to_owned());
                saw_cursor = true;
            }
            _ => return Err(GatewayError::InvalidEventsQuery(field.to_owned())),
        }
    }
    if saw_from_seq && saw_cursor {
        return Err(GatewayError::InvalidEventsQuery("cursor".to_owned()));
    }
    Ok(query)
}

fn parse_event_cursor(
    cursor: &str,
    timeline_id: &str,
) -> Result<(u64, ErasureReferenceV1), GatewayError> {
    let invalid = || GatewayError::InvalidEventsQuery("cursor".to_owned());
    let mut parts = cursor.split('.');
    let (Some("v1"), Some(hex), Some(bound_timeline), Some(position), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(invalid());
    };
    if hex.len() != 64 || bound_timeline != timeline_id {
        return Err(invalid());
    }
    let mut digest = [0; 32];
    for (slot, pair) in digest.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        let high = hex_nibble(pair[0]).ok_or_else(invalid)?;
        let low = hex_nibble(pair[1]).ok_or_else(invalid)?;
        *slot = high * 16 + low;
    }
    let from_seq = position
        .parse::<u64>()
        .ok()
        .filter(|position| *position > 0)
        .ok_or_else(invalid)?;
    Ok((from_seq, ErasureReferenceV1::from_digest(digest)))
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn next_event_cursor(
    generation: Option<ErasureReferenceV1>,
    timeline_id: &str,
    next_from_seq: Option<Seq>,
) -> Option<String> {
    generation
        .zip(next_from_seq)
        .map(|(generation, seq)| crate::event_cursor(generation, timeline_id, seq.as_u64()))
}

fn bounded_events_response(
    bounded: GenerationBoundEventPage,
    maximum_bytes: usize,
    timeline_id: &str,
) -> Result<serde_json::Value, GatewayError> {
    let GenerationBoundEventPage {
        page,
        inventory_generation,
    } = bounded;
    let mut events = Vec::with_capacity(page.events.len());
    let mut source = page.events.into_iter().peekable();
    loop {
        let next_event = source.next();
        let Some(event) = next_event else {
            break;
        };
        let event_seq = event.seq.as_u64();
        let view = EventView::try_from(&event)?;
        events.push(crate::event_view_json(&view));
        let next_from_seq = source
            .peek()
            .map(|next| Seq::from_u64(next.seq.as_u64()))
            .or(page.next_from_seq);
        let candidate = json!({
            "events": events,
            "next_from_seq": next_from_seq,
            "next_cursor": next_event_cursor(inventory_generation, timeline_id, next_from_seq),
        });
        if serialized_len(&candidate) > maximum_bytes {
            events.pop();
            if events.is_empty() {
                return Err(GatewayError::EventResponseTooLarge {
                    maximum: maximum_bytes,
                });
            }
            return Ok(json!({
                "events": events,
                "next_from_seq": Seq::from_u64(event_seq),
                "next_cursor": next_event_cursor(
                    inventory_generation,
                    timeline_id,
                    Some(Seq::from_u64(event_seq)),
                ),
            }));
        }
    }
    Ok(json!({
        "events": events,
        "next_from_seq": page.next_from_seq,
        "next_cursor": next_event_cursor(
            inventory_generation,
            timeline_id,
            page.next_from_seq,
        ),
    }))
}

fn serialized_len(value: &serde_json::Value) -> usize {
    crate::serialized_json_len(value)
}

/// The header that carries the caller-generated idempotency key of a mutation.
const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// The longest idempotency key the contract admits.
const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;

/// The `Idempotency-Key` of a mutation: 1 to 128 visible ASCII characters.
fn idempotency_key(headers: &HeaderMap) -> Result<&str, ProblemV1> {
    headers
        .get(IDEMPOTENCY_KEY_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|key| {
            !key.is_empty()
                && key.len() <= MAX_IDEMPOTENCY_KEY_BYTES
                && key.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .ok_or_else(|| {
            ProblemV1::new(
                ProblemCodeV1::InvalidRequest,
                StatusCode::BAD_REQUEST,
                "an Idempotency-Key header of 1 to 128 visible ASCII characters is required",
            )
        })
}

/// The validated `Idempotency-Key` of a mutation, rejected as an `invalid-request` problem.
struct IdempotencyKey(String);

impl<S: Send + Sync> FromRequestParts<S> for IdempotencyKey {
    type Rejection = ProblemV1;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        idempotency_key(&parts.headers).map(|key| Self(key.to_owned()))
    }
}

async fn post_action(
    State(state): State<AppState>,
    ContractPath(id): ContractPath<String>,
    IdempotencyKey(key): IdempotencyKey,
    ContractJson(body): ContractJson<ActionRequest>,
) -> Result<Response, ProblemV1> {
    let result = match state
        .gateway
        .submit_identified_json_action(
            &id,
            &body.entity_id,
            &body.event_type,
            &body.payload,
            &body.capability,
            &key,
        )
        .await
    {
        Ok(result) => result,
        Err(error) => return Err(ProblemV1::from(error)),
    };
    let status = if result.duplicate() {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    EventView::try_from(result.event())
        .map(|view| (status, Json(view)).into_response())
        .map_err(ProblemV1::from)
}

async fn post_signal(
    State(state): State<AppState>,
    ContractPath(id): ContractPath<String>,
    authority: OperationAuthority<AppendSignalOperation>,
    ContractJson(body): ContractJson<SignalRequest>,
) -> Result<impl IntoResponse, GatewayError> {
    let entity_id = body.entity_id.clone();
    let signal = body.into_signal();
    // A malformed Timeline ID binds no target and is refused by the append.
    // The signal acts as its own entity, which must be the header actor.
    let target = crate::parse_timeline_id(&id).ok();
    let event = authority
        .acting_as(crate::parse_entity_id(&entity_id).ok())
        .run(&state.gateway, target, move |gateway| async move {
            gateway.append_signal(&id, &entity_id, &signal).await
        })
        .await?;
    EventView::try_from(&event).map(|view| (StatusCode::CREATED, Json(view)))
}

/// `GET /v1/session` (#1362): the acting Principal's own Session, derived
/// under the permit of its `session.read` decision.
async fn get_session(
    State(state): State<AppState>,
    authority: OperationAuthority<ReadSessionOperation>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    authority
        .authorize(&state.gateway, None)
        .await
        .and_then(|permit| state.gateway.session_v1(&permit))
        .map(Json)
}

/// `POST /v1/scenario-rooms` (#1398): revision 1 of a room, decided with
/// every `persona` participant covered by the Principal's grant.
async fn create_scenario_room(
    State(state): State<AppState>,
    authority: OperationAuthority<CreateScenarioRoomOperation>,
    IdempotencyKey(key): IdempotencyKey,
    ContractJson(body): ContractJson<serde_json::Value>,
) -> Result<Response, ProblemV1> {
    let request = crate::scenario_room::parse_create(&body)?;
    let personas = crate::scenario_room::personas(&request.input);
    let outcome = authority
        .run_covering(
            &state.gateway,
            personas,
            move |gateway, permit| async move {
                Ok(gateway.create_scenario_room(permit, &key, request).await)
            },
        )
        .await?;
    room_response(outcome)
}

/// `POST /v1/scenario-rooms/{room_id}/revisions` (#1398).
async fn derive_scenario_room(
    State(state): State<AppState>,
    ContractPath(room_id): ContractPath<String>,
    authority: OperationAuthority<DeriveScenarioRoomOperation>,
    IdempotencyKey(key): IdempotencyKey,
    ContractJson(body): ContractJson<serde_json::Value>,
) -> Result<Response, ProblemV1> {
    let room_id = crate::scenario_room::parse_room_id(&room_id)?;
    let request = crate::scenario_room::parse_derive(room_id, &body)?;
    let personas = crate::scenario_room::personas(&request.input);
    let outcome = authority
        .run_covering(
            &state.gateway,
            personas,
            move |gateway, permit| async move {
                Ok(gateway
                    .derive_scenario_room(permit, room_id, &key, request)
                    .await)
            },
        )
        .await?;
    room_response(outcome)
}

/// `GET /v1/scenario-rooms/{room_id}/revisions/{revision}` (#1398).
async fn get_scenario_room_revision(
    State(state): State<AppState>,
    ContractPath((room_id, revision)): ContractPath<(String, u64)>,
    authority: OperationAuthority<ReadScenarioRoomOperation>,
) -> Result<Response, ProblemV1> {
    let room_id = crate::scenario_room::parse_room_id(&room_id)?;
    let outcome = authority
        .run(&state.gateway, None, move |gateway| async move {
            Ok(gateway.read_scenario_room(room_id, revision).await)
        })
        .await?;
    room_response(outcome)
}

/// The response of one room outcome or its problem.
fn room_response(
    outcome: Result<
        crate::executor::scenario_room::RoomOutcomeV1,
        crate::scenario_room::RoomFailureV1,
    >,
) -> Result<Response, ProblemV1> {
    outcome.map_err(ProblemV1::from).map(|outcome| {
        let (status, body) = crate::scenario_room::revision_response(&outcome);
        (status, Json(body)).into_response()
    })
}

/// The body of `POST /v1/me/consent-revocations` (#309): the consent the
/// acting Principal revokes, named by its `consent.granted.v1` `EventId`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsentRevocationRequestV1 {
    consent_ref: ulid::Ulid,
}

/// `POST /v1/me/consent-revocations` (#309): revoke one of the acting
/// Principal's own consents under the permit of its `consent.revoke`
/// decision; `201` for a recorded revocation, `200` for the original one.
async fn post_consent_revocation(
    State(state): State<AppState>,
    IdempotencyKey(key): IdempotencyKey,
    authority: OperationAuthority<RevokeConsentOperation>,
    ContractJson(body): ContractJson<ConsentRevocationRequestV1>,
) -> Result<Response, GatewayError> {
    let outcome = state
        .gateway
        .revoke_consent_v1(
            authority.authorize(&state.gateway, None).await?,
            pos_core::EventId::from_ulid(body.consent_ref),
            &key,
        )
        .await?;
    Ok(match outcome {
        crate::authorization::revocation::ConsentRevocationOutcomeV1::Recorded(body) => {
            (StatusCode::CREATED, Json(body)).into_response()
        }
        crate::authorization::revocation::ConsentRevocationOutcomeV1::Original(body) => {
            (StatusCode::OK, Json(body)).into_response()
        }
    })
}

/// `POST /v1/me/erasures` (#1449): request the erasure of the acting
/// subject's own data under the permit of its `erasure.request` decision.
async fn post_erasure(
    State(state): State<AppState>,
    IdempotencyKey(key): IdempotencyKey,
    authority: OperationAuthority<RequestErasureOperation>,
    ContractJson(body): ContractJson<serde_json::Value>,
) -> Response {
    crate::erasure::request(&state.gateway, authority, &key, body).await
}

/// `GET /v1/me/erasures/{erasure_id}` (#1449): one of the acting subject's
/// own erasures under the permit of its `erasure.read` decision.
async fn get_erasure(
    State(state): State<AppState>,
    ContractPath(erasure_id): ContractPath<String>,
    authority: OperationAuthority<ReadErasureOperation>,
) -> Response {
    crate::erasure::read(&state.gateway, authority, &erasure_id).await
}

/// `POST /v1/preferences` (#304): create a Preference or its next revision.
async fn post_preference(
    State(state): State<AppState>,
    authority: OperationAuthority<CreatePreferenceOperation>,
    IdempotencyKey(key): IdempotencyKey,
    ContractJson(body): ContractJson<serde_json::Value>,
) -> Response {
    crate::revision::create::<crate::revision::PreferenceFamily, _>(
        &state.gateway,
        authority,
        &key,
        body,
    )
    .await
}

/// `GET /v1/preferences/{preference_id}/revisions/{revision}` (#304).
async fn get_preference_revision(
    State(state): State<AppState>,
    authority: OperationAuthority<ReadPreferenceOperation>,
    ContractPath((id, revision)): ContractPath<(String, u64)>,
) -> Response {
    crate::revision::read::<crate::revision::PreferenceFamily, _>(
        &state.gateway,
        authority,
        &id,
        revision,
    )
    .await
}

/// `POST /v1/option-specs` (#304): create an `OptionSpec` or its next
/// revision.
async fn post_option_spec(
    State(state): State<AppState>,
    authority: OperationAuthority<CreateOptionSpecOperation>,
    IdempotencyKey(key): IdempotencyKey,
    ContractJson(body): ContractJson<serde_json::Value>,
) -> Response {
    crate::revision::create::<crate::revision::OptionSpecFamily, _>(
        &state.gateway,
        authority,
        &key,
        body,
    )
    .await
}

/// `GET /v1/option-specs/{option_spec_id}/revisions/{revision}` (#304).
async fn get_option_spec_revision(
    State(state): State<AppState>,
    authority: OperationAuthority<ReadOptionSpecOperation>,
    ContractPath((id, revision)): ContractPath<(String, u64)>,
) -> Response {
    crate::revision::read::<crate::revision::OptionSpecFamily, _>(
        &state.gateway,
        authority,
        &id,
        revision,
    )
    .await
}

/// `POST /v1/decision-previews` (#305): admit one Decision Preview under the
/// permit of its `decision-preview.create` decision (ADR-140 section 6).
async fn post_decision_preview(
    State(state): State<AppState>,
    authority: OperationAuthority<CreateDecisionPreviewOperation>,
    IdempotencyKey(key): IdempotencyKey,
    ContractJson(body): ContractJson<serde_json::Value>,
) -> Response {
    route::create_decision_preview_route(&state.gateway, authority, key, &body).await
}

/// `GET /v1/decision-previews/{preview_id}` (#305): one of the acting entity's
/// own Decision Previews under the permit of its `decision-preview.read`
/// decision (ADR-140 section 7).
async fn get_decision_preview(
    State(state): State<AppState>,
    ContractPath(preview_id): ContractPath<String>,
    authority: OperationAuthority<ReadDecisionPreviewOperation>,
) -> Response {
    route::read_decision_preview_route(&state.gateway, authority, &preview_id).await
}

async fn post_ledger_prediction(
    State(state): State<AppState>,
    authority: OperationAuthority<CreatePredictionOperation>,
    ContractJson(body): ContractJson<NewPrediction>,
) -> Result<impl IntoResponse, GatewayError> {
    let ledger_write = state.ledger_write.clone();
    let prediction_id = authority
        .run(&state.gateway, None, move |_gateway| async move {
            register_prediction(&ledger_write, body).await
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "prediction_id": prediction_id })),
    ))
}

/// Register one validated prediction when Ledger writes are enabled.
async fn register_prediction(
    ledger_write: &LedgerWriteMode,
    body: NewPrediction,
) -> Result<String, GatewayError> {
    let ledger = match ledger_write {
        LedgerWriteMode::Disabled => return Err(GatewayError::LedgerWriteDisabled),
        LedgerWriteMode::Unconfigured => return Err(GatewayError::LedgerUnavailable),
        LedgerWriteMode::Ready(ledger) => ledger,
    };
    body.validate()?;
    ledger.register(body).await
}

impl IntoResponse for GatewayError {
    fn into_response(self) -> Response {
        let retry_after = retry_after_seconds(&self);
        let stale = matches!(self, Self::Store(CoreError::ModeBindingStale));
        mark_mode_binding_stale(
            with_retry_after(ProblemV1::from(self).into_response(), retry_after),
            stale,
        )
    }
}

/// Mark the response of a stale-binding refusal.
fn mark_mode_binding_stale(mut response: Response, stale: bool) -> Response {
    if stale {
        response
            .extensions_mut()
            .insert(crate::mode_profile::ModeBindingStaleResponseV1);
    }
    response
}

/// Add `Retry-After` to a response when the failure states one.
fn with_retry_after(mut response: Response, retry_after: Option<u64>) -> Response {
    if let Some(seconds) = retry_after {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    }
    response
}

/// The `Retry-After` seconds of a failure that states when a retry may succeed.
const fn retry_after_seconds(error: &GatewayError) -> Option<u64> {
    if let GatewayError::DenialRecordLimitReached {
        retry_after_seconds,
    } = error
    {
        Some(*retry_after_seconds)
    } else {
        None
    }
}

/// The problem family, status and retry hint of every Gateway failure (#1312).
impl From<GatewayError> for ProblemV1 {
    fn from(error: GatewayError) -> Self {
        let Some((code, status, retryable)) = gateway_problem(&error) else {
            return Self::internal(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let problem = Self::new(code, status, public_detail(&error));
        if retryable {
            problem.retryable()
        } else {
            problem
        }
    }
}

/// The `detail` of a Gateway failure. A missing Timeline may be a Fork ancestor the caller never
/// named, so its id never leaves the Gateway and every not-found reads alike.
fn public_detail(error: &GatewayError) -> String {
    match error {
        GatewayError::Store(CoreError::TimelineNotFound(_)) => {
            GatewayError::ResourceUnavailable.to_string()
        }
        other => other.to_string(),
    }
}

/// A public problem family, its HTTP status and whether an identical retry may succeed.
type ProblemShape = (ProblemCodeV1, StatusCode, bool);

/// The public shape of a Gateway failure; `None` is an internal fault whose description never
/// leaves the Gateway.
const fn gateway_problem(error: &GatewayError) -> Option<ProblemShape> {
    match error {
        GatewayError::Store(error) => store_problem(error),
        GatewayError::ActionRegistry(_) => None,
        GatewayError::Ledger(error) => ledger_problem(error),
        GatewayError::ActionRejected(reason) | GatewayError::ActionRejectedBy { reason, .. } => {
            Some(action_rejected_problem(reason))
        }
        other => Some(request_problem(other)),
    }
}

/// The store failures a client may see; every other store failure is internal.
const fn store_problem(error: &CoreError) -> Option<ProblemShape> {
    match error {
        CoreError::ErasureAccessFrozen => {
            Some((ProblemCodeV1::Deleted, StatusCode::FORBIDDEN, false))
        }
        CoreError::TimelineNotFound(_) => Some((
            ProblemCodeV1::NotFoundOrUnavailable,
            StatusCode::NOT_FOUND,
            false,
        )),
        CoreError::ErasureContainmentUnavailable | CoreError::ModeBindingStale => Some(UNAVAILABLE),
        _ => None,
    }
}

/// An invalid prediction is the caller's; every other ledger failure is internal.
const fn ledger_problem(error: &pos_plugin_ledger::LedgerError) -> Option<ProblemShape> {
    match error {
        pos_plugin_ledger::LedgerError::InvalidPrediction(_) => Some((
            ProblemCodeV1::InvalidRequest,
            StatusCode::UNPROCESSABLE_ENTITY,
            false,
        )),
        _ => None,
    }
}

/// A host dependency that cannot serve the request now; a retry may succeed.
const UNAVAILABLE: ProblemShape = (
    ProblemCodeV1::TemporarilyUnavailable,
    StatusCode::SERVICE_UNAVAILABLE,
    true,
);

/// The request, authority, bound and availability failures of the Gateway.
const fn request_problem(error: &GatewayError) -> ProblemShape {
    use ProblemCodeV1 as Code;
    match error {
        GatewayError::ConsentGrantSequenceMismatch
        | GatewayError::ConsentRevocationFenceMismatch => {
            (Code::ConsentInvalid, StatusCode::BAD_REQUEST, false)
        }
        GatewayError::Consent(_) => (Code::ConsentInvalid, StatusCode::FORBIDDEN, false),
        GatewayError::LedgerWriteDisabled | GatewayError::AuthorizationDenied(_) => {
            refusal_problem(error)
        }
        GatewayError::ActionAuthorizationUnavailable | GatewayError::AuthorizationUnavailable => {
            (Code::Unauthenticated, StatusCode::UNAUTHORIZED, false)
        }
        GatewayError::IngressConflict => (Code::IdempotencyConflict, StatusCode::CONFLICT, false),
        GatewayError::ActionObservationStale | GatewayError::StaleEventCursor => {
            (Code::AppendConflict, StatusCode::CONFLICT, false)
        }
        GatewayError::ResourceUnavailable => {
            (Code::NotFoundOrUnavailable, StatusCode::NOT_FOUND, false)
        }
        GatewayError::StoreExecutorClosed
        | GatewayError::StoreExecutorDeadlineExceeded
        | GatewayError::StoreExecutorUnhealthy
        | GatewayError::LedgerUnavailable
        | GatewayError::OwnTracksOwnerKeyUnavailable
        | GatewayError::ActionAdmissionUnavailable
        | GatewayError::AuthorizationEvidenceUnavailable => UNAVAILABLE,
        GatewayError::EventReadTimeExceeded { .. } => (
            Code::TemporarilyUnavailable,
            StatusCode::GATEWAY_TIMEOUT,
            true,
        ),
        other => bound_problem(other),
    }
}

/// The problem of a refused write or a recorded authority denial.
const fn refusal_problem(error: &GatewayError) -> ProblemShape {
    if let GatewayError::AuthorizationDenied(recorded) = error {
        denial_problem(recorded.denial())
    } else {
        (ProblemCodeV1::Unauthorized, StatusCode::FORBIDDEN, false)
    }
}

/// The public problem of one denied authority decision (#1359): expired
/// authentication evidence is `unauthenticated`, a revoked or expired grant
/// or consent is `revoked`, and a host that cannot vouch for its revocation
/// state is temporarily unavailable rather than a denial of the caller.
const fn denial_problem(denial: GatewayAuthorityDenial) -> ProblemShape {
    use ProblemCodeV1 as Code;
    match denial {
        GatewayAuthorityDenial::Unauthenticated => {
            (Code::Unauthenticated, StatusCode::UNAUTHORIZED, false)
        }
        GatewayAuthorityDenial::Unauthorized => (Code::Unauthorized, StatusCode::FORBIDDEN, false),
        GatewayAuthorityDenial::Revoked => (Code::Revoked, StatusCode::FORBIDDEN, false),
        GatewayAuthorityDenial::ConsentInvalid => {
            (Code::ConsentInvalid, StatusCode::FORBIDDEN, false)
        }
        GatewayAuthorityDenial::RevocationStateStale => UNAVAILABLE,
    }
}

/// The resource-bound and malformed-request failures of the Gateway.
const fn bound_problem(error: &GatewayError) -> ProblemShape {
    use ProblemCodeV1 as Code;
    match error {
        GatewayError::TimelineLimitReached { .. } | GatewayError::EventLimitReached { .. } => (
            Code::ResourceLimitExceeded,
            StatusCode::TOO_MANY_REQUESTS,
            false,
        ),
        GatewayError::StoreExecutorSaturated | GatewayError::DenialRecordLimitReached { .. } => (
            Code::ResourceLimitExceeded,
            StatusCode::TOO_MANY_REQUESTS,
            true,
        ),
        GatewayError::EventPayloadTooLarge { .. }
        | GatewayError::EventMetadataTooLarge { .. }
        | GatewayError::ForkDepthTooLarge { .. }
        | GatewayError::EventResponseTooLarge { .. } => (
            Code::ResourceLimitExceeded,
            StatusCode::PAYLOAD_TOO_LARGE,
            false,
        ),
        // 507: the Timeline's recorded dependency set is full for good, so
        // the failure is permanent for that Timeline and a retry cannot help.
        GatewayError::DependencySetExhausted => (
            Code::ResourceLimitExceeded,
            StatusCode::INSUFFICIENT_STORAGE,
            false,
        ),
        GatewayError::CompatibilityReadTruncated { .. } => {
            (Code::ResourceLimitExceeded, StatusCode::CONFLICT, false)
        }
        _ => (Code::InvalidRequest, StatusCode::BAD_REQUEST, false),
    }
}

/// Extracted from the `GatewayError` mapping to keep its complexity from regressing.
const fn action_rejected_problem(rejected: &ActionRejected) -> ProblemShape {
    match rejected {
        ActionRejected::UnknownEventType => (
            ProblemCodeV1::UnsupportedVersion,
            StatusCode::BAD_REQUEST,
            false,
        ),
        ActionRejected::CapabilityNotGranted => {
            (ProblemCodeV1::Unauthorized, StatusCode::FORBIDDEN, false)
        }
        ActionRejected::InvalidActorEntityId => (
            ProblemCodeV1::InvalidRequest,
            StatusCode::UNPROCESSABLE_ENTITY,
            false,
        ),
        ActionRejected::DomainValidationFailed(_) => (
            ProblemCodeV1::AdmissionRejected,
            StatusCode::UNPROCESSABLE_ENTITY,
            false,
        ),
        ActionRejected::PayloadTooLarge { .. } => (
            ProblemCodeV1::ResourceLimitExceeded,
            StatusCode::PAYLOAD_TOO_LARGE,
            false,
        ),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    trait TestValueExt<T> {
        fn test_ok(self) -> T;
    }

    impl<T, E: std::fmt::Debug> TestValueExt<T> for Result<T, E> {
        fn test_ok(self) -> T {
            match self {
                Ok(value) => value,
                Err(error) => {
                    std::panic::resume_unwind(Box::new(format!("unexpected test error: {error:?}")))
                }
            }
        }
    }

    impl<T> TestValueExt<T> for Option<T> {
        fn test_ok(self) -> T {
            self.unwrap_or_else(|| std::panic::resume_unwind(Box::new("expected test value")))
        }
    }

    use super::*;
    use crate::{LedgerConfig, LedgerGateway, EVENT_BUS_CAPACITY};
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use pos_core::{
        event::{CanonicalBytes, EventDraft, Kind},
        ids::{EntityId, TimelineId},
    };
    use pos_plugin_ledger::LedgerStore;
    use pos_runtime::ErasureExecutionHostV1;
    use pos_store::{open_store, StoreConfig};
    use std::path::PathBuf;
    use tower::ServiceExt;

    fn test_world_body() -> EntityId {
        EntityId::from_ulid(ulid::Ulid::from_string("01J38AE3E964B9281A2ADF6FDB").test_ok())
    }

    fn test_action_actor() -> EntityId {
        EntityId::from_ulid(ulid::Ulid::from_string("01J38AE3E965B9281A2ADF6FDB").test_ok())
    }

    fn test_app() -> Router {
        let gw = Gateway::new_with_world_bodies(
            open_store(StoreConfig::Memory).test_ok(),
            [test_world_body()],
        );
        router(AppState {
            gateway: gw,
            ledger_view: LedgerView::default(),
            ledger_write: LedgerWriteMode::Disabled,
        })
    }

    /// A host-owned Gateway whose only human action path is authenticated
    /// Principal authorization plus atomic host admission.
    fn action_test_app() -> Router {
        let host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok();
        let gateway = crate::gateway_with_erasure_host_and_authorization(
            host,
            [test_world_body()],
            crate::authorization::test_authorization_for(test_action_actor()),
        )
        .test_ok();
        router(AppState {
            gateway,
            ledger_view: LedgerView::default(),
            ledger_write: LedgerWriteMode::Disabled,
        })
    }

    async fn host_cursor_fixture(name: &str) -> (Gateway, Router, String, String) {
        let host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok();
        let gateway = Gateway::unprotected_for_harness(host).test_ok();
        let timeline = gateway.create_timeline(name, None).await.test_ok();
        let app = router(AppState {
            gateway: gateway.clone(),
            ledger_view: LedgerView::default(),
            ledger_write: LedgerWriteMode::Disabled,
        });
        (
            gateway,
            app,
            timeline.id().to_string(),
            EntityId::new().to_string(),
        )
    }

    fn test_app_with_body_limit(max_body_bytes: usize) -> Router {
        let gw = Gateway::new(open_store(StoreConfig::Memory).test_ok());
        build_router(
            AppState {
                gateway: gw,
                ledger_view: LedgerView::default(),
                ledger_write: LedgerWriteMode::Disabled,
            },
            max_body_bytes,
        )
    }

    /// A test-only recorded denial for problem-mapping cases.
    const fn recorded(denial: GatewayAuthorityDenial) -> crate::RecordedAuthorityDenial {
        crate::RecordedAuthorityDenial::recorded_for_test(denial)
    }

    /// A host-backed Gateway, so a denial's ADN1 record has an authority store.
    fn authority_test_app(actor: EntityId) -> Router {
        authority_app(crate::authorization::test_authorization_for(actor))
    }

    fn authority_app(authorization: crate::GatewayAuthorization) -> Router {
        let gateway = crate::gateway_with_erasure_host_and_authorization(
            ErasureExecutionHostV1::open_verified_empty(
                StoreConfig::Memory,
                pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
            )
            .test_ok(),
            [test_world_body()],
            authorization,
        )
        .test_ok();
        router(AppState {
            gateway,
            ledger_view: LedgerView::default(),
            ledger_write: LedgerWriteMode::Disabled,
        })
    }

    #[tokio::test]
    async fn every_protected_route_refuses_an_unprovisioned_host_before_its_body() {
        let gateway = Gateway::new_with_erasure_host(
            ErasureExecutionHostV1::open_verified_empty(
                StoreConfig::Memory,
                pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
            )
            .test_ok(),
            None,
        )
        .test_ok();
        let app = router(AppState {
            gateway: gateway.clone(),
            ledger_view: LedgerView::default(),
            ledger_write: LedgerWriteMode::Disabled,
        });
        let timeline = TimelineId::new().to_string();
        for &(method, route) in PROTECTED_ROUTES {
            // Each request is one its handler would refuse first with `400`:
            // a malformed body, or for the read a page limit of zero.
            let query = if method == "GET" { "?limit=0" } else { "" };
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(format!(
                            "{}{query}",
                            route
                                .replace("{timeline_id}", &timeline)
                                .replace("{preference_id}", &timeline)
                                .replace("{option_spec_id}", &timeline)
                                .replace("{room_id}", &timeline)
                                .replace("{erasure_id}", &timeline)
                                .replace("{preview_id}", &timeline)
                                .replace("{revision}", "1")
                        ))
                        .header("content-type", "application/json")
                        .header(
                            crate::operation::ACTOR_ENTITY_HEADER,
                            test_action_actor().to_string(),
                        )
                        .body(Body::from("{"))
                        .test_ok(),
                )
                .await
                .test_ok();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{route}");
            // #1407: the refusal is answered `no-store` like every answer.
            assert_eq!(
                response.headers()[header::CACHE_CONTROL],
                "no-store",
                "{route}"
            );
        }
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[test]
    fn the_protected_route_table_is_every_loopback_route() {
        let source = include_str!("http.rs");
        let body = source
            .split("fn loopback_routes() -> Router<AppState> {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .unwrap_or_default();
        // Whitespace is removed first, so a `.route(` call split across
        // lines is still found. Only routes registered in
        // `loopback_routes` itself are seen; a route added through another
        // helper would escape this check.
        let compact = body
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect::<String>();
        let mut served = compact
            .split(".route(\"")
            .skip(1)
            .filter_map(|rest| {
                let route = rest.split('"').next()?;
                let method = if rest.contains(",get(") {
                    "GET"
                } else {
                    "POST"
                };
                Some((method, route))
            })
            .collect::<Vec<_>>();
        served.sort_unstable();
        let mut table = PROTECTED_ROUTES.to_vec();
        table.sort_unstable();
        assert_eq!(served, table);
    }

    fn world_action_payload(actor: &str, body: &str, marker: u8) -> serde_json::Value {
        json!({
            "actor_entity_id": actor,
            "body_entity_id": body,
            "action_kind": "impulse",
            "params": [f64::from(marker), 0.0],
            "action_scope": 0,
            "catalogue_version": 1,
            "tick": u64::from(marker)
        })
    }

    #[tokio::test]
    async fn versioned_action_contract_validates_typed_payload_and_rejects_legacy() {
        let app = action_test_app();
        let (_, created) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            Some(json!({"name": "versioned-actions"})),
        )
        .await;
        let path = format!("/v1/timelines/{}/actions", created["id"].as_str().test_ok());
        let actor = test_action_actor().to_string();
        let body = test_world_body().to_string();
        let payload = world_action_payload(&actor, &body, 1);
        let request = json!({
            "entity_id": actor,
            "event_type": "world.action.v1",
            "capability": "world.action.v1.submit",
            "payload": payload,
        });
        let (status, event) = json_request(app.clone(), "POST", &path, Some(request.clone())).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(event["event_type"], "world.action.v1");
        assert_eq!(event["payload"][0], json!([87, 65, 67, 49]));
        assert_eq!(event["payload"][1], 1);
        assert_eq!(event["entity"], actor);
        assert_eq!(
            event["payload"][2],
            json!(test_action_actor().inner().to_bytes())
        );
        assert_eq!(
            event["payload"][3],
            json!(test_world_body().inner().to_bytes())
        );
        assert_eq!(event["payload"][4], "impulse");
        assert_eq!(event["payload"][5], json!([130, 249, 60, 0, 249, 0, 0]));
        assert_eq!(event["payload"][6], 0);
        assert_eq!(event["payload"][7], 1);
        assert_eq!(event["payload"][8], 1);

        let mut target_velocity = request.clone();
        target_velocity["payload"]["action_kind"] = json!("target_velocity");
        let (status, _) = json_request(app.clone(), "POST", &path, Some(target_velocity)).await;
        assert_eq!(status, StatusCode::CREATED);

        for (field, value, expected) in [
            ("event_type", json!("world.action"), StatusCode::BAD_REQUEST),
            (
                "capability",
                json!("world.action.submit"),
                StatusCode::FORBIDDEN,
            ),
        ] {
            let mut rejected = request.clone();
            rejected[field] = value;
            let (status, _) = json_request(app.clone(), "POST", &path, Some(rejected)).await;
            assert_eq!(status, expected);
        }
        for (field, value) in [
            ("actor_entity_id", json!(EntityId::new().to_string())),
            ("body_entity_id", json!(EntityId::new().to_string())),
            ("body_entity_id", json!("not-an-id")),
            ("action_kind", json!("unsupported")),
            ("action_scope", json!(1)),
            ("catalogue_version", json!(2)),
            ("params", json!([0xff])),
            ("params", json!([1, 2])),
            ("params", json!([0x18, 1])),
            ("params", json!([0xf9, 0x7e, 0])),
            ("params", json!([0xf9, 0x7c, 0])),
            ("params", json!([0x81, 0xf9, 0xfc, 0])),
            ("params", json!([0xa1, 0xf9, 0x7e, 0, 1])),
            ("params", json!([0xa1, 1, 0xf9, 0x7e, 0])),
            ("params", json!([0xc0, 0xf9, 0x7e, 0])),
            ("params", json!([0xa2, 2, 2, 1, 1])),
            ("params", json!([0xa2, 1, 1, 1, 2])),
            ("params", json!([1, 0.0])),
            ("params", json!([1.0, "0.0"])),
            ("params", json!([1.0])),
            ("params", json!([1.0, 0.0, 0.0])),
            ("params", json!([f64::MAX, 0.0])),
            ("params", json!([0.0, -f64::MAX])),
            ("tick", json!(-1)),
            ("unexpected", json!(true)),
        ] {
            let mut rejected = request.clone();
            rejected["payload"][field] = value;
            let (status, _) = json_request(app.clone(), "POST", &path, Some(rejected)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{field}");
        }
        for (params, encoded) in [
            (json!([1.0, 0.0]), json!([130, 249, 60, 0, 249, 0, 0])),
            (json!([1.0, -0.0]), json!([130, 249, 60, 0, 249, 128, 0])),
            (
                json!([0.333_333_333_333_333_3, -0.0]),
                json!([130, 250, 62, 170, 170, 171, 249, 128, 0]),
            ),
        ] {
            let mut accepted = request.clone();
            accepted["payload"]["params"] = params;
            let (status, event) = json_request(app.clone(), "POST", &path, Some(accepted)).await;
            assert_eq!(status, StatusCode::CREATED);
            assert_eq!(event["payload"][5], encoded);
        }
    }

    /// The contract's unknown-member rule: an open request object (`CreateTimelineRequest`,
    /// `ActionRequest`) ignores an unknown member, a closed one (`WorldActionV1`) rejects it.
    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn unknown_request_members_follow_each_schema_declaration() {
        let app = action_test_app();
        let (status, created) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            Some(json!({"name": "unknown-members", "client_label": "later client"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created["name"], "unknown-members");
        assert!(created.get("client_label").is_none());
        let path = format!("/v1/timelines/{}/actions", created["id"].as_str().test_ok());
        let actor = test_action_actor().to_string();
        let body = test_world_body().to_string();
        let request = json!({
            "entity_id": actor,
            "capability": "world.action.v1.submit",
            "payload": world_action_payload(&actor, &body, 1),
            "client_label": "later client",
        });
        let (status, event) = json_request(app.clone(), "POST", &path, Some(request.clone())).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(event["event_type"], "world.action.v1");
        let mut closed = request;
        closed["payload"] = world_action_payload(&actor, &body, 2);
        closed["payload"]["client_label"] = json!("later client");
        let (status, problem) = json_request(app, "POST", &path, Some(closed)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(problem["code"], "admission-rejected");
        assert_eq!(problem["instance"], "/v1/timelines/{timeline_id}/actions");
    }

    fn spectator_test_app() -> Router {
        let host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok();
        let gw = Gateway::unprotected_for_harness(host).test_ok();
        spectator_router(AppState {
            gateway: gw,
            ledger_view: LedgerView::default(),
            ledger_write: LedgerWriteMode::Disabled,
        })
    }

    /// #1407: the outermost layer of every router marks every answer
    /// `Cache-Control: no-store`: the non-v1 routes, the root redirect, a
    /// served v1 read, an unready `503`, an unrouted `404`, a `405`, the
    /// public listener's refusal of a loopback-only route and the `OwnTracks`
    /// route.
    #[tokio::test]
    async fn every_router_marks_every_answer_no_store() {
        let owntracks = || {
            router_for_addr(
                "127.0.0.1:0".parse().test_ok(),
                AppState {
                    gateway: Gateway::new_with_owntracks_ingress_for_test(
                        pos_store::memory::MemoryStore::new(),
                        [0; 32],
                    ),
                    ledger_view: LedgerView::default(),
                    ledger_write: LedgerWriteMode::Disabled,
                },
            )
        };
        for (app, method, uri, status) in [
            (spectator_test_app(), "GET", "/", StatusCode::FOUND),
            (spectator_test_app(), "GET", "/ledger", StatusCode::OK),
            (spectator_test_app(), "GET", "/health", StatusCode::OK),
            (spectator_test_app(), "GET", "/v1/ledger", StatusCode::OK),
            (
                spectator_test_app(),
                "POST",
                "/v1/timelines",
                StatusCode::NOT_FOUND,
            ),
            (
                test_app_with_ledger_view(LedgerView::default()),
                "GET",
                "/health",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (test_app(), "GET", "/v1/nowhere", StatusCode::NOT_FOUND),
            (
                test_app(),
                "DELETE",
                "/v1/timelines",
                StatusCode::METHOD_NOT_ALLOWED,
            ),
            (owntracks(), "POST", "/v1/bridges/owntracks", StatusCode::OK),
        ] {
            let response = app
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .body(Body::empty())
                        .test_ok(),
                )
                .await
                .test_ok();
            assert_eq!(response.status(), status, "{method} {uri}");
            assert_eq!(
                response.headers()[header::CACHE_CONTROL],
                "no-store",
                "{method} {uri}"
            );
        }
    }

    #[tokio::test]
    async fn owntracks_route_is_enabled_only_by_the_explicit_router() {
        let response = router_for_addr(
            "127.0.0.1:0".parse().test_ok(),
            AppState {
                gateway: Gateway::new_with_owntracks_ingress_for_test(
                    pos_store::memory::MemoryStore::new(),
                    [0; 32],
                ),
                ledger_view: LedgerView::default(),
                ledger_write: LedgerWriteMode::Disabled,
            },
        )
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/bridges/owntracks")
                .body(Body::empty())
                .test_ok(),
        )
        .await
        .test_ok();
        assert_eq!(response.status(), StatusCode::OK);
    }

    fn test_app_with_ledger_view(ledger_view: LedgerView) -> Router {
        router(AppState {
            gateway: Gateway::new(open_store(StoreConfig::Memory).test_ok()),
            ledger_view,
            ledger_write: LedgerWriteMode::Disabled,
        })
    }

    fn ledger_source_dir(label: &str, prediction: Option<&str>) -> PathBuf {
        let source = std::env::temp_dir().join(format!(
            "piglor-gw-ledger-lib-{label}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&source).test_ok();
        if let Some(prediction) = prediction {
            let predictions = source.join("predictions");
            std::fs::create_dir_all(&predictions).test_ok();
            std::fs::write(
                predictions.join("01J3B0Y5ZK2J6MGK8D7QW3N0P9.toml"),
                prediction,
            )
            .test_ok();
        }
        source
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn ledger_config_rejects_missing_source() {
        let source = std::env::temp_dir().join(format!(
            "piglor-gw-ledger-lib-missing-{}",
            std::process::id()
        ));
        drop(std::fs::remove_dir_all(&source));
        let Err(error) = LedgerConfig::new(Some(source), false).load("2026-07-29") else {
            std::panic::resume_unwind(Box::new("a configured missing Ledger source must fail"));
        };
        assert!(error.to_string().contains("No such file or directory"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn ledger_config_enables_writes_for_configured_source() {
        let source = ledger_source_dir("ready", None);
        let (_, write_mode) = LedgerConfig::new(Some(source.clone()), true)
            .load("2026-07-29")
            .test_ok();
        drop(std::fs::remove_dir_all(source));
        assert!(matches!(write_mode, LedgerWriteMode::Ready(_)));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn ledger_config_distinguishes_unset_source_write_mode() {
        let (view, disabled) = LedgerConfig::new(None, false).load("2026-07-29").test_ok();
        let (_, unconfigured) = LedgerConfig::new(None, true).load("2026-07-29").test_ok();
        assert!(view.entries.is_empty());
        assert!(matches!(disabled, LedgerWriteMode::Disabled));
        assert!(matches!(unconfigured, LedgerWriteMode::Unconfigured));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn ledger_config_rejects_invalid_source_data() {
        let source = ledger_source_dir("invalid", Some("not valid = ["));
        let Err(error) = LedgerConfig::new(Some(source.clone()), false).load("2026-07-29") else {
            std::panic::resume_unwind(Box::new("invalid configured Ledger data must fail"));
        };
        drop(std::fs::remove_dir_all(source));
        assert!(error.to_string().contains("TOML"));
    }

    /// A fresh idempotency key for every request a test sends.
    fn next_idempotency_key() -> String {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        format!(
            "test-{}",
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )
    }

    async fn json_request(
        app: Router,
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if method == "POST" {
            // An authorized Gateway admits a mutation only for a granted
            // actor (#1361); an unprotected one ignores the header.
            builder = builder
                .header(IDEMPOTENCY_KEY_HEADER, next_idempotency_key())
                .header(
                    crate::operation::ACTOR_ENTITY_HEADER,
                    test_action_actor().to_string(),
                );
        }
        let req = if let Some(b) = body {
            builder
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&b).test_ok()))
                .test_ok()
        } else {
            builder.body(Body::empty()).test_ok()
        };
        let response = app.oneshot(req).await.test_ok();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .test_ok();
        let json: serde_json::Value =
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn root_redirects_to_ledger_page() {
        let response = test_app()
            .oneshot(Request::builder().uri("/").body(Body::empty()).test_ok())
            .await
            .test_ok();
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(response.headers()["location"], "/ledger");
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn root_redirects_relatively_to_ledger() {
        let app = test_app();
        let response = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).test_ok())
            .await
            .test_ok();
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(response.headers()[axum::http::header::LOCATION], "/ledger");
        let target = app
            .oneshot(
                Request::builder()
                    .uri("/ledger")
                    .body(Body::empty())
                    .test_ok(),
            )
            .await
            .test_ok();
        assert_eq!(target.status(), StatusCode::OK);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn ledger_page_returns_html() {
        let response = test_app()
            .oneshot(
                Request::builder()
                    .uri("/ledger")
                    .body(Body::empty())
                    .test_ok(),
            )
            .await
            .test_ok();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get("content-security-policy")
                .and_then(|value| value.to_str().ok()),
            Some(piglor_ledger::CONTENT_SECURITY_POLICY)
        );
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .test_ok();
        let html = String::from_utf8_lossy(&body);
        assert!(
            html.contains("<!DOCTYPE html>"),
            "Ledger page should return HTML: {html}"
        );
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn spectator_router_keeps_only_public_ledger_routes() {
        let app = spectator_test_app();
        for uri in ["/ledger", "/health", "/v1/ledger"] {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).test_ok())
                .await
                .test_ok();
            assert_eq!(response.status(), StatusCode::OK, "{uri} must stay public");
        }

        let (status, _) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            Some(json!({"name": "private"})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _) = json_request(
            app.clone(),
            "GET",
            "/v1/timelines/01J38AE3E964B9281A2ADF6FDB/events",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines/01J38AE3E964B9281A2ADF6FDB/actions",
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines/01J38AE3E964B9281A2ADF6FDB/signals",
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _) =
            json_request(app, "POST", "/v1/ledger/predictions", Some(json!({}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn health_ok() {
        let host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok();
        let gateway = Gateway::unprotected_for_harness(host).test_ok();
        let (status, json) = json_request(
            router(AppState {
                gateway,
                ledger_view: LedgerView::default(),
                ledger_write: LedgerWriteMode::Disabled,
            }),
            "GET",
            "/health",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["ok"], true);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn health_reports_closed_erasure_host_unready() {
        let gateway = Gateway::new(open_store(StoreConfig::Memory).test_ok());
        let (status, json) = json_request(
            router(AppState {
                gateway,
                ledger_view: LedgerView::default(),
                ledger_write: LedgerWriteMode::Disabled,
            }),
            "GET",
            "/health",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["code"], "temporarily-unavailable");
        assert_eq!(json["retryable"], true);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn health_reports_executor_unready_after_shutdown() {
        let host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok();
        let gateway = Gateway::unprotected_for_harness(host).test_ok();
        gateway.shutdown().await.test_ok();
        let (status, json) = json_request(
            router(AppState {
                gateway: gateway.clone(),
                ledger_view: LedgerView::default(),
                ledger_write: LedgerWriteMode::Disabled,
            }),
            "GET",
            "/health",
            None,
        )
        .await;
        drop(gateway);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["code"], "temporarily-unavailable");
        assert_eq!(json["retryable"], true);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn configured_source_is_consistent_between_html_and_json() {
        const PREDICTION: &str = "prediction_id = \"01J3B0Y5ZK2J6MGK8D7QW3N0P9\"\n\
title = \"Configured source fixture\"\n\
statement = \"A test prediction\"\n\
predicted_outcome = \"Yes\"\n\
confidence = 0.7\n\
made_at = \"2026-07-25T12:00:00Z\"\n\
resolve_by = \"2026-08-01\"\n\
osf_link = \"https://osf.io/example\"\n";
        let dir = ledger_source_dir("http-configured", Some(PREDICTION));
        let (ledger_view, _) = LedgerConfig::new(Some(dir.clone()), false)
            .load("2026-07-29")
            .test_ok();
        let app = test_app_with_ledger_view(ledger_view);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ledger")
                    .body(Body::empty())
                    .test_ok(),
            )
            .await
            .test_ok();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .test_ok();
        let html = String::from_utf8_lossy(&body);
        assert!(html.contains("Configured source fixture"));

        let (status, json) = json_request(app, "GET", "/v1/ledger", None).await;
        drop(std::fs::remove_dir_all(dir));
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["domain"], "piglor.com");
        assert_eq!(json["path"], "/ledger");
        assert_eq!(json["ledger"][0]["id"], "01J3B0Y5ZK2J6MGK8D7QW3N0P9");
        assert_eq!(json["ledger"][0]["title"], "Configured source fixture");
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn get_ledger_ok() {
        let (status, json) = json_request(test_app(), "GET", "/v1/ledger", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["domain"], "piglor.com");
        assert_eq!(json["path"], "/ledger");
        assert!(json["ledger"].as_array().test_ok().is_empty());
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn http_action_poll_flow() {
        let app = action_test_app();
        let (status, created) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            Some(json!({"name": "live"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let id = created["id"].as_str().test_ok().to_owned();

        let entity = test_action_actor().to_string();
        let body = test_world_body().to_string();
        let (status, committed) = json_request(
            app.clone(),
            "POST",
            &format!("/v1/timelines/{id}/actions"),
            Some(json!({
                "entity_id": entity,
                "capability": "world.action.v1.submit",
                "payload": world_action_payload(&entity, &body, 1)
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        assert_eq!(committed["seq"], 1);
        let response = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/timelines/{id}/events?from_seq=0&limit=10"))
                    .header("x-piglor-actor-entity", entity.clone())
                    .body(Body::empty())
                    .test_ok(),
            )
            .await
            .test_ok();
        assert_eq!(response.status(), StatusCode::OK);
        let listed: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .test_ok(),
        )
        .test_ok();
        assert_eq!(listed["events"].as_array().test_ok().len(), 1);
        assert_eq!(listed["events"][0]["event_type"], "world.action.v1");
        assert_eq!(listed["events"][0]["payload"][4], "impulse");
        assert!(listed["next_from_seq"].is_null());
    }

    /// Send one request with explicit headers; answer the status, the content type and the
    /// parsed body (`Null` when it is not JSON).
    async fn raw_request(
        app: Router,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Option<Body>,
    ) -> (StatusCode, String, serde_json::Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let response = app
            .oneshot(builder.body(body.unwrap_or_else(Body::empty)).test_ok())
            .await
            .test_ok();
        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .test_ok();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, content_type, json)
    }

    async fn keyed_action(
        app: Router,
        timeline: &str,
        key: &str,
        body: &serde_json::Value,
    ) -> (StatusCode, String, serde_json::Value) {
        raw_request(
            app,
            "POST",
            &format!("/v1/timelines/{timeline}/actions"),
            &[
                ("content-type", "application/json"),
                (IDEMPOTENCY_KEY_HEADER, key),
            ],
            Some(Body::from(body.to_string())),
        )
        .await
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn identified_http_action_retries_are_idempotent_and_conflicts_are_visible() {
        let app = action_test_app();
        let (status, created) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            Some(json!({"name": "identified"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let id = created["id"].as_str().test_ok();
        let entity = test_action_actor().to_string();
        let body = test_world_body().to_string();
        let request = json!({
            "entity_id": entity,
            "capability": "world.action.v1.submit",
            "payload": world_action_payload(&entity, &body, 1)
        });
        let (status, _, first) = keyed_action(app.clone(), id, "device-1-42", &request).await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, _, retry) = keyed_action(app.clone(), id, "device-1-42", &request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(retry["id"], first["id"]);
        let changed = json!({
            "entity_id": entity,
            "capability": "world.action.v1.submit",
            "payload": world_action_payload(&entity, &body, 2)
        });
        let (status, content_type, problem) = keyed_action(app, id, "device-1-42", &changed).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(content_type, crate::problem::PROBLEM_MEDIA_TYPE);
        assert_eq!(problem["code"], "idempotency-conflict");
        assert_eq!(problem["instance"], "/v1/timelines/{timeline_id}/actions");
        assert!(problem["detail"].as_str().test_ok().contains("conflicts"));
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn an_action_without_a_valid_idempotency_key_is_an_invalid_request() {
        let app = action_test_app();
        let (_, created) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            Some(json!({"name": "unkeyed"})),
        )
        .await;
        let id = created["id"].as_str().test_ok();
        let entity = test_action_actor().to_string();
        let body = test_world_body().to_string();
        let request = json!({
            "entity_id": entity,
            "capability": "world.action.v1.submit",
            "payload": world_action_payload(&entity, &body, 1)
        });
        let uri = format!("/v1/timelines/{id}/actions");
        let long = "k".repeat(129);
        for headers in [
            vec![("content-type", "application/json")],
            vec![
                ("content-type", "application/json"),
                (IDEMPOTENCY_KEY_HEADER, ""),
            ],
            vec![
                ("content-type", "application/json"),
                (IDEMPOTENCY_KEY_HEADER, "has space"),
            ],
            vec![
                ("content-type", "application/json"),
                (IDEMPOTENCY_KEY_HEADER, long.as_str()),
            ],
        ] {
            let (status, content_type, problem) = raw_request(
                app.clone(),
                "POST",
                &uri,
                &headers,
                Some(Body::from(request.to_string())),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(content_type, crate::problem::PROBLEM_MEDIA_TYPE);
            assert_eq!(problem["code"], "invalid-request");
        }
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn rejections_unknown_routes_and_methods_answer_problems() {
        let app = test_app();
        let (status, content_type, problem) = raw_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            &[("content-type", "application/json")],
            Some(Body::from("{not json")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(content_type, crate::problem::PROBLEM_MEDIA_TYPE);
        assert_eq!(problem["code"], "invalid-request");
        assert_eq!(problem["instance"], "/v1/timelines");
        assert_eq!(problem["schema_id"], crate::problem::PROBLEM_SCHEMA_ID);
        let (status, _, problem) = raw_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            &[],
            Some(Body::from("{\"name\":\"x\"}")),
        )
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(problem["code"], "invalid-request");
        let (status, _, problem) =
            raw_request(app.clone(), "GET", "/v1/timelines/%FF/events", &[], None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(problem["code"], "invalid-request");
        let (status, _, problem) =
            raw_request(app.clone(), "GET", "/v1/no-such-route", &[], None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(problem["code"], "not-found-or-unavailable");
        assert_eq!(problem["instance"], "/v1/no-such-route");
        let (status, _, problem) =
            raw_request(app.clone(), "POST", "/v2/timelines", &[], None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(problem["code"], "unsupported-version");
        assert_eq!(problem["instance"], "/v2/timelines");
        let (status, _, problem) = raw_request(app, "DELETE", "/v1/timelines", &[], None).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(problem["code"], "invalid-request");
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn an_oversized_body_is_a_resource_limit_problem() {
        let app = test_app_with_body_limit(16);
        let (status, _, problem) = raw_request(
            app,
            "POST",
            "/v1/timelines",
            &[("content-type", "application/json")],
            Some(Body::from(format!("{{\"name\":\"{}\"}}", "n".repeat(64)))),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(problem["code"], "resource-limit-exceeded");
    }

    #[tokio::test]
    async fn flagged_json_routes_bound_bytes_and_nesting_before_conversion() {
        let actor = EntityId::new();
        let app = authority_test_app(actor);
        let actor = actor.to_string();
        let id = EntityId::new();
        for path in [
            "/v1/me/erasures".to_owned(),
            "/v1/decision-previews".to_owned(),
            "/v1/preferences".to_owned(),
            "/v1/option-specs".to_owned(),
            "/v1/scenario-rooms".to_owned(),
            format!("/v1/scenario-rooms/{id}/revisions"),
            format!("/v1/timelines/{id}/actions"),
        ] {
            for (body, expected) in [
                (
                    " ".repeat(MAX_HTTP_BODY_BYTES + 1),
                    StatusCode::PAYLOAD_TOO_LARGE,
                ),
                (
                    format!("{{\"payload\":{}null{}}}", "[".repeat(200), "]".repeat(200)),
                    StatusCode::BAD_REQUEST,
                ),
            ] {
                let (status, _, problem) = raw_request(
                    app.clone(),
                    "POST",
                    &path,
                    &[
                        ("content-type", "application/json"),
                        (crate::operation::ACTOR_ENTITY_HEADER, &actor),
                        ("idempotency-key", "bounded-request"),
                    ],
                    Some(Body::from(body)),
                )
                .await;
                assert_eq!(status, expected, "{path}: {problem}");
                assert_eq!(
                    problem["code"],
                    if expected == StatusCode::PAYLOAD_TOO_LARGE {
                        "resource-limit-exceeded"
                    } else {
                        "invalid-request"
                    },
                    "{path}: {problem}"
                );
            }
        }
    }

    /// ADR-134 §8: a stale-binding refusal answers `503`, then stops serving.
    #[tokio::test]
    async fn a_stale_binding_response_stops_the_serve_loop(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use tower::ServiceExt as _;
        let binding = crate::mode_profile::test_binding(
            crate::mode_profile::GatewayModeProfileIdV1::Local,
            [],
        );
        let signal = binding.stale_signal();
        let app = crate::startup::bound_router(
            Router::new()
                .route("/ok", axum::routing::get(|| async { "ok" }))
                .route(
                    "/stale",
                    axum::routing::get(|| async {
                        GatewayError::Store(CoreError::ModeBindingStale)
                    }),
                ),
            &binding,
        );
        let ok = app
            .clone()
            .oneshot(axum::http::Request::get("/ok").body(axum::body::Body::empty())?)
            .await?;
        assert_eq!(ok.status(), StatusCode::OK);
        assert!(!signal.fired());
        let stale = app
            .oneshot(axum::http::Request::get("/stale").body(axum::body::Body::empty())?)
            .await?;
        assert_eq!(stale.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(signal.fired());
        Ok(())
    }

    /// Gateway failures with their expected problem family and retry hint.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn problem_cases() -> [(GatewayError, &'static str, bool); 18] {
        [
            (
                GatewayError::DependencySetExhausted,
                "resource-limit-exceeded",
                false,
            ),
            (
                GatewayError::CompatibilityReadTruncated { maximum: 1 },
                "resource-limit-exceeded",
                false,
            ),
            (
                GatewayError::EventReadTimeExceeded { maximum_micros: 1 },
                "temporarily-unavailable",
                true,
            ),
            (
                GatewayError::EventPayloadTooLarge { maximum: 1 },
                "resource-limit-exceeded",
                false,
            ),
            (
                GatewayError::ConsentRevocationFenceMismatch,
                "consent-invalid",
                false,
            ),
            (GatewayError::LedgerWriteDisabled, "unauthorized", false),
            (
                GatewayError::InvalidId("x".into()),
                "invalid-request",
                false,
            ),
            (GatewayError::IngressConflict, "idempotency-conflict", false),
            (GatewayError::StaleEventCursor, "append-conflict", false),
            (
                GatewayError::ResourceUnavailable,
                "not-found-or-unavailable",
                false,
            ),
            (
                GatewayError::StoreExecutorSaturated,
                "resource-limit-exceeded",
                true,
            ),
            (
                GatewayError::StoreExecutorClosed,
                "temporarily-unavailable",
                true,
            ),
            (
                GatewayError::AuthorizationUnavailable,
                "unauthenticated",
                false,
            ),
            (
                GatewayError::ConsentGrantSequenceMismatch,
                "consent-invalid",
                false,
            ),
            (
                GatewayError::Store(CoreError::ErasureAccessFrozen),
                "deleted",
                false,
            ),
            (
                GatewayError::Store(CoreError::Storage("secret host path".into())),
                "internal-safe-failure",
                false,
            ),
            (
                GatewayError::ActionRejected(ActionRejected::UnknownEventType),
                "unsupported-version",
                false,
            ),
            (
                GatewayError::ActionRejected(ActionRejected::DomainValidationFailed("bad".into())),
                "admission-rejected",
                false,
            ),
        ]
    }

    /// Authority denials and the denial-evidence failures (#1359).
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn authority_problem_cases() -> [(GatewayError, &'static str, bool); 7] {
        [
            (
                GatewayError::AuthorizationDenied(recorded(GatewayAuthorityDenial::Unauthorized)),
                "unauthorized",
                false,
            ),
            (
                GatewayError::AuthorizationDenied(recorded(
                    GatewayAuthorityDenial::Unauthenticated,
                )),
                "unauthenticated",
                false,
            ),
            (
                GatewayError::AuthorizationDenied(recorded(GatewayAuthorityDenial::Revoked)),
                "revoked",
                false,
            ),
            (
                GatewayError::AuthorizationDenied(recorded(GatewayAuthorityDenial::ConsentInvalid)),
                "consent-invalid",
                false,
            ),
            (
                GatewayError::AuthorizationDenied(recorded(
                    GatewayAuthorityDenial::RevocationStateStale,
                )),
                "temporarily-unavailable",
                true,
            ),
            (
                GatewayError::AuthorizationEvidenceUnavailable,
                "temporarily-unavailable",
                true,
            ),
            (
                GatewayError::DenialRecordLimitReached {
                    retry_after_seconds: 1,
                },
                "resource-limit-exceeded",
                true,
            ),
        ]
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn gateway_failures_map_to_their_problem_families() {
        let cases = problem_cases().into_iter().chain(authority_problem_cases());
        let registry: serde_json::Value = serde_json::from_str(include_str!(
            "../../../contracts/gateway/v1/problem-types.json"
        ))
        .test_ok();
        for (error, code, retryable) in cases {
            let body = ProblemV1::from(error).body("/x");
            assert_eq!(body["code"], code);
            assert_eq!(body["retryable"], retryable);
            assert!(!body["detail"].as_str().test_ok().contains("secret"));
            let entry = registry["problem_types"]
                .as_array()
                .test_ok()
                .iter()
                .find(|entry| entry["code"] == code)
                .test_ok();
            assert!(
                entry["statuses"]
                    .as_array()
                    .test_ok()
                    .contains(&body["status"]),
                "{code} {}",
                body["status"]
            );
        }
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn poll_is_paginated_and_rejects_pages_larger_than_the_maximum() {
        let app = test_app();
        let (status, created) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            Some(json!({"name": "paged"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let id = created["id"].as_str().test_ok();
        let entity = test_action_actor().to_string();
        for value in [0.1, 0.2, 0.3] {
            let (status, _) = json_request(
                app.clone(),
                "POST",
                &format!("/v1/timelines/{id}/signals"),
                Some(json!({
                    "entity_id": entity,
                    "dimension": "trust",
                    "value": value
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED);
        }

        let (status, first) = json_request(
            app.clone(),
            "GET",
            &format!("/v1/timelines/{id}/events?from_seq=0&limit=2"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first["events"].as_array().test_ok().len(), 2);
        assert_eq!(first["events"][0]["seq"], 1);
        assert_eq!(first["events"][1]["seq"], 2);
        assert_eq!(first["next_from_seq"], 3);

        let (status, second) = json_request(
            app.clone(),
            "GET",
            &format!("/v1/timelines/{id}/events?from_seq=3&limit=2"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(second["events"].as_array().test_ok().len(), 1);
        assert_eq!(second["events"][0]["seq"], 3);
        assert!(second["next_from_seq"].is_null());

        let (status, _) = json_request(
            app,
            "GET",
            &format!(
                "/v1/timelines/{id}/events?from_seq=0&limit={}",
                crate::MAX_EVENTS_PER_POLL + 1
            ),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = json_request(
            test_app(),
            "GET",
            &format!("/v1/timelines/{id}/events?limit=0"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// A host Timeline with two Events and the live cursor after the first.
    async fn live_host_cursor(name: &str) -> (Gateway, Router, String, String) {
        let (gateway, app, id, actor) = host_cursor_fixture(name).await;
        for marker in 1..=2 {
            gateway
                .append_action(
                    &id,
                    &actor,
                    crate::EVENT_TYPE_ACTION,
                    &json!({"marker": marker}),
                )
                .await
                .test_ok();
        }
        let (status, first) = json_request(
            app.clone(),
            "GET",
            &format!("/v1/timelines/{id}/events?limit=1"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let cursor = first["next_cursor"].as_str().test_ok().to_owned();
        (gateway, app, id, cursor)
    }

    #[tokio::test]
    async fn malformed_renderings_of_a_live_cursor_query_are_invalid_requests() {
        let (gateway, app, id, cursor) = live_host_cursor("cursor-malformed").await;
        // The contract's cursor digest is 64 lowercase hex digits; an
        // uppercase rendering of a live cursor is malformed, not a synonym.
        let mut parts = cursor.split('.').map(str::to_owned).collect::<Vec<_>>();
        parts[1] = parts[1].to_ascii_uppercase();
        assert_ne!(parts[1], cursor.split('.').nth(1).test_ok());
        let uppercase = parts.join(".");
        for query in [
            format!("cursor={uppercase}&limit=1"),
            // A repeated cursor or page limit is malformed even when both
            // copies are valid.
            format!("cursor={cursor}&cursor={cursor}&limit=1"),
            format!("cursor={cursor}&limit=1&limit=1"),
        ] {
            let (status, problem) = json_request(
                app.clone(),
                "GET",
                &format!("/v1/timelines/{id}/events?{query}"),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
            assert_eq!(problem["code"], "invalid-request", "{query}");
        }
        drop(gateway);
    }

    #[tokio::test]
    async fn host_event_cursor_rejects_stale_generation_and_wrong_timeline() {
        let (gateway, app, id, cursor) = live_host_cursor("cursor-owner").await;
        let (status, second) = json_request(
            app.clone(),
            "GET",
            &format!("/v1/timelines/{id}/events?cursor={cursor}&limit=1"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(second["events"][0]["seq"], 2);

        let other = gateway
            .create_timeline("cursor-other", None)
            .await
            .test_ok();
        assert!(gateway
            .read_events_page(&TimelineId::new().to_string(), 0, 1)
            .await
            .is_err());
        drop(gateway);
        let (status, _) = json_request(
            app.clone(),
            "GET",
            &format!("/v1/timelines/{id}/events?cursor={cursor}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _) = json_request(
            app.clone(),
            "GET",
            &format!("/v1/timelines/{}/events?cursor={cursor}", other.id()),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        for invalid in [
            "bad".to_owned(),
            format!("v1.{}.{id}.2", "z".repeat(64)),
            format!("v1.{}z.{id}.2", "a".repeat(63)),
            format!("v1.{}.{id}.2", "a".repeat(63)),
            format!("v1.{}.{id}.0", "a".repeat(64)),
            format!("v2.{}.{id}.2", "a".repeat(64)),
        ] {
            let (status, _) = json_request(
                app.clone(),
                "GET",
                &format!("/v1/timelines/{id}/events?cursor={invalid}"),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        let (status, _) = json_request(
            app.clone(),
            "GET",
            &format!(
                "/v1/timelines/{id}/events?cursor=v1.{}.{id}.2",
                "A".repeat(64)
            ),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = json_request(
            app,
            "GET",
            &format!("/v1/timelines/{id}/events?cursor={cursor}&from_seq=2"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn public_gateway_cursor_rejects_stale_generation_and_wrong_timeline() {
        let (gateway, _, id, actor) = host_cursor_fixture("public-cursor-owner").await;
        for marker in 1..=2 {
            gateway
                .append_action(
                    &id,
                    &actor,
                    crate::EVENT_TYPE_ACTION,
                    &json!({"marker": marker}),
                )
                .await
                .test_ok();
        }
        let first = gateway.read_events_page(&id, 0, 1).await.test_ok();
        let cursor = first.next_cursor.test_ok();
        let second = gateway
            .read_events_page_after(&id, cursor, 1)
            .await
            .test_ok();
        assert_eq!(second.events[0].seq.as_u64(), 2);

        let other = gateway
            .create_timeline("public-cursor-other", None)
            .await
            .test_ok();
        assert!(matches!(
            gateway
                .read_events_page_after(&other.id().to_string(), cursor, 1)
                .await,
            Err(GatewayError::InvalidId(_))
        ));
        assert!(matches!(
            gateway.read_events_page_after(&id, cursor, 1).await,
            Err(GatewayError::StaleEventCursor)
        ));
    }

    #[tokio::test]
    async fn host_cursor_tracks_the_response_byte_limit() {
        let (gateway, app, id, actor) = host_cursor_fixture("cursor-byte-limit").await;
        let payload = "x".repeat(240 * 1024);
        for _ in 0..5 {
            gateway
                .append_action(
                    &id,
                    &actor,
                    crate::EVENT_TYPE_ACTION,
                    &json!({"data": &payload}),
                )
                .await
                .test_ok();
        }
        drop(gateway);
        let (status, first) =
            json_request(app, "GET", &format!("/v1/timelines/{id}/events"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first["events"].as_array().test_ok().len(), 1);
        assert!(first["next_cursor"].is_string());
        assert_eq!(first["next_from_seq"], 2);
    }

    #[tokio::test]
    async fn admitted_boundary_event_remains_pollable_with_host_cursor() {
        let (gateway, app, id, actor) = host_cursor_fixture("cursor-admission-boundary").await;
        let mut boundary = None;
        for length in (MAX_EVENTS_RESPONSE_BYTES / 8 - 128)..=(MAX_EVENTS_RESPONSE_BYTES / 8) {
            let payload = json!({"data": "\0".repeat(length)});
            let bytes = crate::json_to_cbor(&payload);
            let view = EventView {
                id: "0".repeat(26),
                entity: actor.clone(),
                event_type: crate::EVENT_TYPE_ACTION.to_owned(),
                seq: u64::MAX,
                payload: Some(payload.clone()),
                payload_hex: crate::hex_encode(bytes.as_slice()),
            };
            // Keep the wire-size oracle independent of the cursor formatter.
            let worst_page = json!({
                "events": [view],
                "next_from_seq": u64::MAX,
                "next_cursor": format!("v1.{}.{}.{}", "f".repeat(64), "0".repeat(26), u64::MAX),
            });
            if serde_json::to_vec(&worst_page).test_ok().len() <= MAX_EVENTS_RESPONSE_BYTES {
                boundary = Some(payload);
            } else {
                break;
            }
        }
        let payload = boundary.test_ok();
        gateway
            .append_action(&id, &actor, crate::EVENT_TYPE_ACTION, &payload)
            .await
            .test_ok();
        gateway
            .append_action(
                &id,
                &actor,
                crate::EVENT_TYPE_ACTION,
                &json!({"marker": "next"}),
            )
            .await
            .test_ok();
        drop(gateway);
        let (status, first) = json_request(
            app,
            "GET",
            &format!("/v1/timelines/{id}/events?limit=1"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first["events"].as_array().test_ok().len(), 1);
        assert_eq!(first["next_from_seq"], 2);
        assert!(first["next_cursor"].is_string());
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn malformed_event_queries_return_json_bad_request_envelopes() {
        let id = TimelineId::new();
        for query in [
            "from_seq=-1",
            "from_seq=18446744073709551616",
            "limit=-1",
            "limit=18446744073709551616",
            "limit=abc",
            "from_seq",
            "from_seq=0&from_seq=1",
            "unknown=1",
        ] {
            let (status, body) = json_request(
                test_app(),
                "GET",
                &format!("/v1/timelines/{id}/events?{query}"),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
            assert!(
                body["detail"]
                    .as_str()
                    .is_some_and(|message| message.contains("query")),
                "{query}: {body}"
            );
        }
    }

    fn app_with_preloaded_bytes(payloads: Vec<Vec<u8>>) -> (Router, String) {
        let mut store = open_store(StoreConfig::Memory).test_ok();
        Gateway::bind_test_erasure_gate(store.as_mut());
        let timeline = store.create_timeline("shared-writer").test_ok();
        let drafts: Vec<EventDraft> = payloads
            .into_iter()
            .map(|payload| {
                EventDraft::new(
                    EntityId::new(),
                    Kind::new("shared.event"),
                    CanonicalBytes::from_vec(payload),
                )
            })
            .collect();
        store.append(timeline.id(), &drafts).test_ok();
        let app = router(AppState {
            gateway: Gateway::new(store),
            ledger_view: LedgerView::default(),
            ledger_write: LedgerWriteMode::Disabled,
        });
        (app, timeline.id().to_string())
    }

    fn app_with_preloaded_payloads(payload_lengths: &[usize]) -> (Router, String) {
        app_with_preloaded_bytes(
            payload_lengths
                .iter()
                .map(|length| vec![0; *length])
                .collect(),
        )
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn response_byte_budget_paginates_events_from_shared_writers() {
        let (app, id) = app_with_preloaded_payloads(&[180 * 1024, 180 * 1024, 180 * 1024]);
        let (status, first) = json_request(
            app.clone(),
            "GET",
            &format!("/v1/timelines/{id}/events"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first["events"].as_array().test_ok().len(), 2);
        assert_eq!(first["next_from_seq"], 3);
        assert!(serialized_len(&first) <= MAX_EVENTS_RESPONSE_BYTES);

        let (status, exhausted) = json_request(
            app,
            "GET",
            &format!("/v1/timelines/{id}/events?from_seq=3"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(exhausted["events"].as_array().test_ok().len(), 1);
        assert!(exhausted["next_from_seq"].is_null());
        assert!(serialized_len(&exhausted) <= MAX_EVENTS_RESPONSE_BYTES);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn single_shared_event_over_response_budget_returns_json_413() {
        let (app, id) = app_with_preloaded_payloads(&[600 * 1024]);
        let (status, body) =
            json_request(app, "GET", &format!("/v1/timelines/{id}/events"), None).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(body["detail"]
            .as_str()
            .is_some_and(|message| message.contains("payload")));
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn high_expansion_shared_event_under_payload_cap_returns_json_413() {
        let mut payload = Vec::new();
        ciborium::into_writer(&"\0".repeat(160 * 1024), &mut payload).test_ok();
        assert!(payload.len() <= crate::MAX_EVENT_PAYLOAD_BYTES);
        let (app, id) = app_with_preloaded_bytes(vec![payload]);
        let (status, body) =
            json_request(app, "GET", &format!("/v1/timelines/{id}/events"), None).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(body["detail"]
            .as_str()
            .is_some_and(|message| message.contains("response")));
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn http_signal_and_bad_action_type() {
        let app = action_test_app();
        let (status, created) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            Some(json!({"name": "s"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let id = created["id"].as_str().test_ok().to_owned();
        let entity = test_action_actor().to_string();

        let (status, _) = json_request(
            app.clone(),
            "POST",
            &format!("/v1/timelines/{id}/signals"),
            Some(json!({
                "entity_id": entity,
                "dimension": "trust",
                "value": 0.4
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        let (status, err) = json_request(
            app,
            "POST",
            &format!("/v1/timelines/{id}/actions"),
            Some(json!({
                "entity_id": test_action_actor().to_string(),
                "event_type": "world.observation",
                "capability": "world.action.v1.submit",
                "payload": {}
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(err["detail"]
            .as_str()
            .test_ok()
            .contains("unknown event type"));
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn invalid_timeline_id_is_bad_request() {
        let (status, _) =
            json_request(test_app(), "GET", "/v1/timelines/not-ulid/events", None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn missing_timeline_is_not_found() {
        let id = TimelineId::new().to_string();
        let (status, _) = json_request(
            test_app(),
            "GET",
            &format!("/v1/timelines/{id}/events"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn missing_timeline_action_and_signal_not_found() {
        let id = TimelineId::new().to_string();
        let entity = test_action_actor().to_string();
        let (status, _) = json_request(
            action_test_app(),
            "POST",
            &format!("/v1/timelines/{id}/actions"),
            Some(json!({
                "entity_id": entity,
                "capability": "world.action.v1.submit",
                "payload": world_action_payload(&entity, &test_world_body().to_string(), 1)
            })),
        )
        .await;
        // An authorized caller learns only that the Timeline does not exist:
        // a refused erasure fence for an unclassified Timeline is not-found.
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _) = json_request(
            test_app(),
            "POST",
            &format!("/v1/timelines/{id}/signals"),
            Some(json!({
                "entity_id": EntityId::new().to_string(),
                "dimension": "trust",
                "value": 0.1
            })),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// The raw status and body bytes of one authorized Events read.
    async fn read_as(app: Router, timeline: &str, actor: EntityId) -> (StatusCode, Vec<u8>) {
        let request = Request::builder()
            .method("GET")
            .uri(format!("/v1/timelines/{timeline}/events?limit=1"))
            .header("x-piglor-actor-entity", actor.to_string())
            .body(Body::empty())
            .test_ok();
        let response = app.oneshot(request).await.test_ok();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .test_ok();
        (status, bytes.to_vec())
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn unknown_and_unauthorized_timelines_answer_identically_without_a_read_grant() {
        let actor = test_action_actor();
        let app = authority_app(crate::authorization::test_action_only_authorization_for(
            actor,
        ));
        let (_status, created) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            Some(json!({"name": "non-enumerating-read"})),
        )
        .await;
        let existing = created["id"].as_str().test_ok().to_owned();

        let (existing_status, existing_body) = read_as(app.clone(), &existing, actor).await;
        let (unknown_status, unknown_body) =
            read_as(app, &TimelineId::new().to_string(), actor).await;

        assert_eq!(existing_status, StatusCode::FORBIDDEN);
        assert_eq!(unknown_status, existing_status);
        assert_eq!(unknown_body, existing_body);
        let problem: serde_json::Value = serde_json::from_slice(&existing_body).test_ok();
        assert_eq!(problem["code"], "unauthorized");
        assert!(!String::from_utf8_lossy(&existing_body).contains(&existing));
    }

    #[tokio::test]
    async fn authority_bound_read_requires_actor_header_and_uses_stable_errors() {
        let actor = test_action_actor();
        let app = authority_test_app(actor);
        let (_status, created) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            Some(json!({"name": "authority-read"})),
        )
        .await;
        let id = created["id"].as_str().test_ok();

        let (status, missing) = json_request(
            app.clone(),
            "GET",
            &format!("/v1/timelines/{id}/events?limit=1"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(missing["detail"], "authorization unavailable");

        // An out-of-range page limit is malformed input, refused before any
        // actor is authenticated or denied.
        let wrong_actor = EntityId::new().to_string();
        for limit in [0, MAX_EVENTS_PER_POLL + 1] {
            let uri = format!("/v1/timelines/{id}/events?limit={limit}");
            let (status, problem) = json_request(app.clone(), "GET", &uri, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
            assert_eq!(problem["code"], "invalid-request", "{uri}");
            let request = Request::builder()
                .method("GET")
                .uri(&uri)
                .header("x-piglor-actor-entity", &wrong_actor)
                .body(Body::empty())
                .test_ok();
            let response = app.clone().oneshot(request).await.test_ok();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .test_ok();
            let problem: serde_json::Value = serde_json::from_slice(&body).test_ok();
            assert_eq!(problem["code"], "invalid-request", "{uri}");
        }

        let request = Request::builder()
            .method("GET")
            .uri("/v1/timelines/not-a-timeline/events?limit=1")
            .header("x-piglor-actor-entity", actor.to_string())
            .body(Body::empty())
            .test_ok();
        let response = app.clone().oneshot(request).await.test_ok();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let wrong = EntityId::new().to_string();
        let request = Request::builder()
            .method("GET")
            .uri(format!("/v1/timelines/{id}/events?limit=1"))
            .header("x-piglor-actor-entity", wrong)
            .body(Body::empty())
            .test_ok();
        let response = app.clone().oneshot(request).await.test_ok();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let request = Request::builder()
            .method("GET")
            .uri(format!("/v1/timelines/{id}/events?limit=1"))
            .header("x-piglor-actor-entity", actor.to_string())
            .body(Body::empty())
            .test_ok();
        let response = app.oneshot(request).await.test_ok();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn malformed_json_body_is_rejected() {
        let app = action_test_app();
        let (status, created) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            Some(json!({"name": "m"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let id = created["id"].as_str().test_ok();

        let req = Request::builder()
            .method("POST")
            .uri(format!("/v1/timelines/{id}/actions"))
            .header("content-type", "application/json")
            .body(Body::from("{not json"))
            .test_ok();
        let response = app.oneshot(req).await.test_ok();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn create_timeline_store_error_maps() {
        use pos_core::{
            clock::Seq,
            event::EventDraft,
            ids::TimelineId,
            store::{EventStore, SeqRange},
            timeline::{Timeline, TimelineMeta},
            CoreError,
        };
        use tokio::sync::broadcast;

        struct FailCreate;
        impl EventStore for FailCreate {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("nope".into()))
            }
            fn append(
                &mut self,
                _: TimelineId,
                _: &[EventDraft],
            ) -> Result<Vec<pos_core::event::Event>, CoreError> {
                Ok(vec![])
            }
            fn read(
                &self,
                _: TimelineId,
                _: SeqRange,
            ) -> Result<Vec<pos_core::event::Event>, CoreError> {
                Ok(vec![])
            }
            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Ok(Timeline::new(TimelineMeta::root("f")))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(vec![])
            }
            fn get_timeline(&self, _: TimelineId) -> Result<Option<Timeline>, CoreError> {
                Ok(None)
            }
        }

        let (status, _) = json_request(
            router(AppState {
                gateway: Gateway {
                    store: crate::executor::StoreExecutor::new(Box::new(FailCreate)),
                    bus: broadcast::channel(EVENT_BUS_CAPACITY).0,
                    limits: crate::GatewayLimits::LOCAL_DEFAULT,
                    owntracks_enabled: false,
                    consent_authority: pos_core::ConsentAuthority::new(),
                    consent_history_locks: crate::new_consent_history_locks(),
                    pending_consent_cleanup: crate::new_pending_consent_cleanup(),
                    action_registry: crate::gateway_action_registry(),
                    authorization: None,
                    authorization_required: false,
                    local_erasure_wake: std::sync::Arc::default(),
                    decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
                    simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
                    action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(
                    ),
                },
                ledger_view: LedgerView::default(),
                ledger_write: LedgerWriteMode::Disabled,
            }),
            "POST",
            "/v1/timelines",
            Some(json!({"name": "x"})),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn signal_invalid_entity_is_bad_request() {
        let app = test_app();
        let (status, created) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            Some(json!({"name": "s"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let id = created["id"].as_str().test_ok().to_owned();
        let (status, _) = json_request(
            app,
            "POST",
            &format!("/v1/timelines/{id}/signals"),
            Some(json!({
                "entity_id": "not-a-ulid",
                "dimension": "trust",
                "value": 0.4
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn oversized_body_returns_payload_too_large() {
        let app = test_app_with_body_limit(32);
        let req = Request::builder()
            .method("POST")
            .uri("/v1/timelines")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"name":"this name is way too long for the limit"}"#,
            ))
            .test_ok();
        let response = app.oneshot(req).await.test_ok();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn authority_failures_answer_their_status_and_retry_after() {
        let r = GatewayError::DenialRecordLimitReached {
            retry_after_seconds: 42,
        }
        .into_response();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r.headers()[header::RETRY_AFTER], "42");
        let r = GatewayError::AuthorizationDenied(recorded(GatewayAuthorityDenial::Revoked))
            .into_response();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(r.headers().get(header::RETRY_AFTER).is_none());
        let r =
            GatewayError::AuthorizationDenied(recorded(GatewayAuthorityDenial::Unauthenticated))
                .into_response();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let r = GatewayError::AuthorizationDenied(recorded(
            GatewayAuthorityDenial::RevocationStateStale,
        ))
        .into_response();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn into_response_status_mapping() {
        use axum::response::IntoResponse;
        let r = GatewayError::InvalidId("x".into()).into_response();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let r = GatewayError::InvalidPageLimit {
            maximum: crate::MAX_EVENTS_PER_POLL,
        }
        .into_response();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let r = GatewayError::InvalidEventsQuery("bad".into()).into_response();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let r = GatewayError::InvalidAuthorizationRequest.into_response();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let r = GatewayError::ConsentRevocationFenceMismatch.into_response();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let r = GatewayError::TimelineLimitReached { maximum: 1 }.into_response();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        let r = GatewayError::EventLimitReached { maximum: 1 }.into_response();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        let r = GatewayError::StoreExecutorSaturated.into_response();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        let r = GatewayError::EventPayloadTooLarge { maximum: 1 }.into_response();
        assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let r = GatewayError::EventMetadataTooLarge {
            field: "event_type",
            maximum: 1,
        }
        .into_response();
        assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let r = GatewayError::ForkDepthTooLarge { maximum: 1 }.into_response();
        assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let r = GatewayError::EventResponseTooLarge { maximum: 1 }.into_response();
        assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let r = GatewayError::EventReadTimeExceeded { maximum_micros: 1 }.into_response();
        assert_eq!(r.status(), StatusCode::GATEWAY_TIMEOUT);
        let r = GatewayError::CompatibilityReadTruncated { maximum: 1 }.into_response();
        assert_eq!(r.status(), StatusCode::CONFLICT);
        let r = GatewayError::ResourceUnavailable.into_response();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        let r = GatewayError::Store(CoreError::Storage("boom".into())).into_response();
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let r = GatewayError::Store(CoreError::ErasureContainmentUnavailable).into_response();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(r
            .extensions()
            .get::<crate::mode_profile::ModeBindingStaleResponseV1>()
            .is_none());
        let r = GatewayError::Store(CoreError::ModeBindingStale).into_response();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(r
            .extensions()
            .get::<crate::mode_profile::ModeBindingStaleResponseV1>()
            .is_some());
        let r = GatewayError::Store(CoreError::ErasureAccessFrozen).into_response();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let r = GatewayError::Store(CoreError::TimelineNotFound(TimelineId::new())).into_response();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        let ancestor = TimelineId::new();
        let missing = ProblemV1::from(GatewayError::Store(CoreError::TimelineNotFound(ancestor)));
        let body = missing.body("/v1/timelines/{timeline_id}/events");
        assert_eq!(body["detail"], "resource not found");
        assert!(!body.to_string().contains(&ancestor.to_string()));
        let r = GatewayError::StoreExecutorClosed.into_response();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        let r = GatewayError::LedgerWriteDisabled.into_response();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let r = GatewayError::ActionAuthorizationUnavailable.into_response();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let r = GatewayError::ActionAdmissionUnavailable.into_response();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        let r = GatewayError::DependencySetExhausted.into_response();
        assert_eq!(r.status(), StatusCode::INSUFFICIENT_STORAGE);
        let r = GatewayError::ActionRegistry(pos_runtime::RuntimeError::UnknownEventType(
            "world.unknown".into(),
        ))
        .into_response();
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let r = GatewayError::LedgerUnavailable.into_response();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        let r = GatewayError::Ledger(pos_plugin_ledger::LedgerError::InvalidPrediction(
            "bad".into(),
        ))
        .into_response();
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let r = GatewayError::Ledger(pos_plugin_ledger::LedgerError::InvalidResolution(
            "bad".into(),
        ))
        .into_response();
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let r = GatewayError::Ledger(pos_plugin_ledger::LedgerError::UnknownPrediction(
            "x".into(),
        ))
        .into_response();
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn bus_capacity_constant_exposed() {
        const {
            assert!(EVENT_BUS_CAPACITY >= 16);
        }
    }

    fn sample_prediction_body() -> serde_json::Value {
        json!({
            "title": "Test",
            "statement": "Something will happen",
            "predicted_outcome": "Yes",
            "confidence": 0.75,
            "made_at": "2026-07-26T12:00:00Z",
            "resolve_by": "2026-08-01",
            "osf_link": "https://osf.io/test"
        })
    }

    fn test_app_with_ledger(store: Box<dyn LedgerStore + Send>) -> Router {
        router(AppState {
            gateway: Gateway::new(open_store(StoreConfig::Memory).test_ok()),
            ledger_view: LedgerView::default(),
            ledger_write: LedgerWriteMode::Ready(LedgerGateway::new(store)),
        })
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn post_ledger_prediction_gate_off_returns_403() {
        let app = test_app();
        let (status, _json) = json_request(
            app,
            "POST",
            "/v1/ledger/predictions",
            Some(sample_prediction_body()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn post_ledger_prediction_gate_on_no_ledger_returns_503() {
        let app = router(AppState {
            gateway: Gateway::new(open_store(StoreConfig::Memory).test_ok()),
            ledger_view: LedgerView::default(),
            ledger_write: LedgerWriteMode::Unconfigured,
        });
        let (status, json) = json_request(
            app,
            "POST",
            "/v1/ledger/predictions",
            Some(sample_prediction_body()),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(json["detail"]
            .as_str()
            .test_ok()
            .contains("ledger store not available"));
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn post_ledger_prediction_validation_error_returns_422() {
        let dir = std::env::temp_dir().join(format!("piglor-gw-ledger-{}", std::process::id()));
        drop(std::fs::create_dir_all(&dir));
        let store: Box<dyn LedgerStore + Send> =
            Box::new(pos_plugin_ledger::TomlLedgerStore::new(dir.clone()));
        let app = test_app_with_ledger(store);
        let mut body = sample_prediction_body();
        body["title"] = json!("");
        let (status, _json) = json_request(app, "POST", "/v1/ledger/predictions", Some(body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        drop(std::fs::remove_dir_all(dir));
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn post_ledger_prediction_success_returns_201() {
        let dir = std::env::temp_dir().join(format!("piglor-gw-ledger-ok-{}", std::process::id()));
        drop(std::fs::create_dir_all(&dir));
        let store: Box<dyn LedgerStore + Send> =
            Box::new(pos_plugin_ledger::TomlLedgerStore::new(dir.clone()));
        let app = test_app_with_ledger(store);
        let (status, json) = json_request(
            app,
            "POST",
            "/v1/ledger/predictions",
            Some(sample_prediction_body()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let prediction_id = json["prediction_id"].as_str().test_ok();
        assert!(!prediction_id.is_empty());
        drop(std::fs::remove_dir_all(dir));
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn post_ledger_prediction_register_fails_returns_500() {
        struct FailRegister;
        impl LedgerStore for FailRegister {
            fn load(
                &self,
                _today: &str,
            ) -> Result<pos_plugin_ledger::Ledger, pos_plugin_ledger::LedgerError> {
                Ok(pos_plugin_ledger::Ledger::default())
            }
            fn register(
                &mut self,
                _prediction: NewPrediction,
            ) -> Result<String, pos_plugin_ledger::LedgerError> {
                Err(pos_plugin_ledger::LedgerError::Store(
                    "disk full".to_owned(),
                ))
            }
            fn find_resolve_status(
                &self,
                _prediction_id: &str,
            ) -> Result<pos_plugin_ledger::ResolveStatus, pos_plugin_ledger::LedgerError>
            {
                Ok(pos_plugin_ledger::ResolveStatus {
                    found_prediction: false,
                    already_resolved: false,
                })
            }
            fn persist_resolve(
                &mut self,
                _outcome: pos_plugin_ledger::LedgerOutcome,
            ) -> Result<(), pos_plugin_ledger::LedgerError> {
                Ok(())
            }
        }
        let app = test_app_with_ledger(Box::new(FailRegister));
        let (status, _json) = json_request(
            app,
            "POST",
            "/v1/ledger/predictions",
            Some(sample_prediction_body()),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn post_ledger_prediction_unknown_fields_ignored() {
        let dir = std::env::temp_dir().join(format!("piglor-gw-ledger-uf-{}", std::process::id()));
        drop(std::fs::create_dir_all(&dir));
        let store: Box<dyn LedgerStore + Send> =
            Box::new(pos_plugin_ledger::TomlLedgerStore::new(dir.clone()));
        let app = test_app_with_ledger(store);
        let mut body = sample_prediction_body();
        body["unknown_field"] = json!("ignored");
        let (status, _json) = json_request(app, "POST", "/v1/ledger/predictions", Some(body)).await;
        assert_eq!(status, StatusCode::CREATED);
        drop(std::fs::remove_dir_all(dir));
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn post_ledger_prediction_error_response_has_error_field() {
        let dir = std::env::temp_dir().join(format!("piglor-gw-ledger-err-{}", std::process::id()));
        drop(std::fs::create_dir_all(&dir));
        let store: Box<dyn LedgerStore + Send> =
            Box::new(pos_plugin_ledger::TomlLedgerStore::new(dir.clone()));
        let app = test_app_with_ledger(store);

        let mut unknown_body = sample_prediction_body();
        unknown_body["confidence"] = json!(2.0);

        let (_status, err_resp) =
            json_request(app, "POST", "/v1/ledger/predictions", Some(unknown_body)).await;

        assert!(
            err_resp["detail"].as_str().is_some(),
            "domain validation should produce an error field, got: {err_resp:?}"
        );
        drop(std::fs::remove_dir_all(dir));
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn post_action_rejects_missing_or_invalid_capability() {
        let app = action_test_app();
        let (_status, created) = json_request(
            app.clone(),
            "POST",
            "/v1/timelines",
            Some(json!({"name": "actions-test"})),
        )
        .await;
        let id = created["id"].as_str().test_ok();
        let entity = test_action_actor().to_string();

        let (status, err) = json_request(
            app.clone(),
            "POST",
            &format!("/v1/timelines/{id}/actions"),
            Some(json!({
                "entity_id": entity,
                "capability": "wrong.capability",
                "payload": {"value": 1}
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(err["detail"].as_str().test_ok().contains("capability"));

        let other_actor = EntityId::new().to_string();
        let (status, err) = json_request(
            app,
            "POST",
            &format!("/v1/timelines/{id}/actions"),
            Some(json!({
                "entity_id": other_actor,
                "capability": "world.action.v1.submit",
                "payload": world_action_payload(&other_actor, &test_world_body().to_string(), 7)
            })),
        )
        .await;
        // Another acting Entity is outside this Principal's authority; the
        // error is identical, so it does not enumerate which check failed.
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(err["detail"], "authorization denied");
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn action_rejected_into_response_status_mappings() {
        let cases = vec![
            (
                pos_core::ActionRejected::UnknownEventType,
                StatusCode::BAD_REQUEST,
            ),
            (
                pos_core::ActionRejected::CapabilityNotGranted,
                StatusCode::FORBIDDEN,
            ),
            (
                pos_core::ActionRejected::InvalidActorEntityId,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                pos_core::ActionRejected::DomainValidationFailed("err".into()),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                pos_core::ActionRejected::PayloadTooLarge {
                    size: 5000,
                    max: 4096,
                },
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
        ];

        for (rejected, expected_status) in cases {
            let resp = GatewayError::ActionRejected(rejected).into_response();
            assert_eq!(resp.status(), expected_status);
        }
    }

    /// The frozen served `submitAction` answer of every ADR-057 rejection.
    fn frozen_submit_action_rejections() -> [(ActionRejected, ProblemShape); 5] {
        [
            (
                ActionRejected::UnknownEventType,
                (
                    ProblemCodeV1::UnsupportedVersion,
                    StatusCode::BAD_REQUEST,
                    false,
                ),
            ),
            (
                ActionRejected::CapabilityNotGranted,
                (ProblemCodeV1::Unauthorized, StatusCode::FORBIDDEN, false),
            ),
            (
                ActionRejected::InvalidActorEntityId,
                (
                    ProblemCodeV1::InvalidRequest,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    false,
                ),
            ),
            (
                ActionRejected::DomainValidationFailed("origin".into()),
                (
                    ProblemCodeV1::AdmissionRejected,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    false,
                ),
            ),
            (
                ActionRejected::PayloadTooLarge { size: 9, max: 8 },
                (
                    ProblemCodeV1::ResourceLimitExceeded,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    false,
                ),
            ),
        ]
    }

    /// ADR-141 §2 and P4: a registry rejection of any origin, converted the
    /// way the served route converts it, keeps the frozen `submitAction` answer.
    #[test]
    fn every_origin_keeps_the_frozen_submit_action_answer() {
        let origins = [
            pos_runtime::ActionRejectionOriginV1::Registry,
            pos_runtime::ActionRejectionOriginV1::Approver,
            pos_runtime::ActionRejectionOriginV1::ApprovedOutput,
        ];
        for origin in origins {
            for (reason, expected) in frozen_submit_action_rejections() {
                let error = GatewayError::from(pos_runtime::ActionSubmissionError::Rejected {
                    origin,
                    reason,
                });
                assert_eq!(gateway_problem(&error), Some(expected));
                assert_eq!(error.into_response().status(), expected.1);
            }
        }
    }

    #[test]
    fn a_registry_rejection_carries_its_origin_and_reason() {
        let error = GatewayError::from(pos_runtime::ActionSubmissionError::Rejected {
            origin: pos_runtime::ActionRejectionOriginV1::ApprovedOutput,
            reason: ActionRejected::InvalidActorEntityId,
        });
        assert_eq!(error.to_string(), "invalid actor entity ID");
        assert!(matches!(
            error,
            GatewayError::ActionRejectedBy {
                origin: pos_runtime::ActionRejectionOriginV1::ApprovedOutput,
                reason: ActionRejected::InvalidActorEntityId,
            }
        ));
    }
}
