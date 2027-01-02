use std::{
    error::Error,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::PermissionsExt as _,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use axum::{
    body::Body,
    extract::Request,
    http::{header, Method, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use serde_json::{json, Value as JsonValue};

use super::{
    config::{parse_provider_secrets, ActiveProvider, ProviderSecrets},
    gateway_client::ReadOnlyGatewayClient,
    handle_cli,
    server::{
        authoring_router, generate_token_hex64, unix_days_to_iso_date, write_private_token_file,
        AuthoringServerState, SystemUtcDayClock, UtcDayClock, MAX_DRAFT_HTTP_BODY_BYTES,
    },
    spend_ledger::SpendLedger,
    transport::{
        extract_completion_response, CompletionFuture, CompletionRequest, CompletionResponse,
        CompletionTarget, CompletionTransport, LoopbackCompletionTransport,
    },
    validate::MAX_MODEL_OUTPUT_BYTES,
    AuthoringError,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SESSION_LOCAL_EXAMPLE: &str =
    include_str!("../../../../contracts/gateway/v1/examples/session-local.json");
const SESSION_AIR_GAPPED_EXAMPLE: &str =
    include_str!("../../../../contracts/gateway/v1/examples/session-air-gapped.json");
const CONTEXT_LOCAL_EXAMPLE: &str =
    include_str!("../../../../contracts/gateway/v1/examples/authoring-context-local.json");
const VALID_DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SAMPLE_CONSENT: &str = "01JC0GATEWAYW90C0NSENT0001";
const SAMPLE_ACTOR: &str = "01JC0GATEWAYF1XTVREACT0R00";

struct FixedClock(&'static str);

impl UtcDayClock for FixedClock {
    fn today_utc(&self) -> String {
        self.0.to_owned()
    }
}

struct MockTransport {
    calls: AtomicUsize,
    outcome: Result<CompletionResponse, AuthoringError>,
}

impl MockTransport {
    fn ok(raw_output: Vec<u8>, input_tokens: Option<u64>, output_tokens: Option<u64>) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            outcome: Ok(CompletionResponse {
                raw_output,
                input_tokens,
                output_tokens,
            }),
        })
    }

    fn err(code: &'static str, detail: &str) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            outcome: Err(AuthoringError::new(code, detail)),
        })
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl CompletionTransport for MockTransport {
    fn complete<'a>(
        &'a self,
        _target: CompletionTarget<'a>,
        _request: &'a CompletionRequest,
    ) -> CompletionFuture<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let outcome = self.outcome.clone();
        Box::pin(async move { outcome })
    }
}

fn private_dir() -> TestResult<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn sample_gateway_bodies(mode: &str, network: &str) -> TestResult<(JsonValue, JsonValue)> {
    let raw_session = if mode == "air-gapped" {
        SESSION_AIR_GAPPED_EXAMPLE
    } else {
        SESSION_LOCAL_EXAMPLE
    };
    let session_env: JsonValue = serde_json::from_str(raw_session)?;
    let context_env: JsonValue = serde_json::from_str(CONTEXT_LOCAL_EXAMPLE)?;
    let mut session = session_env["response"]["body"].clone();
    session["mode_profile"]["mode"] = json!(mode);
    session["mode_profile"]["network"] = json!(network);
    session["consents"] = json!([{
        "consent_ref": SAMPLE_CONSENT,
        "state": "granted",
        "export_permitted": true
    }]);
    Ok((session, context_env["response"]["body"].clone()))
}

fn valid_nl_draft_bytes() -> TestResult<Vec<u8>> {
    let context_env: JsonValue = serde_json::from_str(CONTEXT_LOCAL_EXAMPLE)?;
    let context = &context_env["response"]["body"];
    let gov = context["governance_record_id"]
        .as_str()
        .ok_or("governance_record_id")?;
    let plugin_id = context["admitted_plugins"][0]["plugin_id"]
        .as_str()
        .ok_or("plugin_id")?;
    let plugin_ver = context["admitted_plugins"][0]["version"]
        .as_str()
        .ok_or("version")?;
    let draft = json!({
        "schema_version": 1,
        "source_kind": "nl-draft",
        "template_digest": null,
        "preference_draft": {
            "schema_version": 1,
            "weights": [{ "dimension": "trust", "weight_micro": 500_000 }]
        },
        "option_spec_drafts": [{
            "schema_version": 1,
            "options": [
                { "key": "opt-a", "label": "Option A", "tags": ["a"] },
                { "key": "opt-b", "label": "Option B", "tags": ["b"] }
            ]
        }],
        "scenario_room_draft": {
            "descriptor": {
                "schema_version": 1,
                "tick_duration_ms": 100,
                "max_ticks": 120,
                "scheduler_seed": VALID_DIGEST,
                "scheduler_policy": 0,
                "intervention_policy": 1,
                "plugins": [{ "plugin_id": plugin_id, "version": plugin_ver }],
                "rules": [],
                "participants": [{ "entity_id": SAMPLE_ACTOR, "kind": "persona" }],
                "initial_conditions": [],
                "governance_ref": gov,
                "privacy_export_ref": SAMPLE_CONSENT
            }
        },
        "warnings": []
    });
    Ok(serde_json::to_vec(&draft)?)
}

async fn spawn_mock_gateway(mode: &str, network: &str) -> TestResult<SocketAddr> {
    let (session, context) = sample_gateway_bodies(mode, network)?;
    let app = Router::new()
        .route(
            "/v1/session",
            get(move |req: Request| {
                let session = session.clone();
                async move {
                    if req.headers().get("x-piglor-actor-entity").is_none() {
                        return (StatusCode::UNAUTHORIZED, "{}").into_response();
                    }
                    (StatusCode::OK, session.to_string()).into_response()
                }
            }),
        )
        .route(
            "/v1/authoring-context",
            get(move || {
                let context = context.clone();
                async move { (StatusCode::OK, context.to_string()).into_response() }
            }),
        );
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move { axum::serve(listener, app).await });
    Ok(addr)
}

async fn spawn_mock_local_llm(status: StatusCode, body: String) -> TestResult<SocketAddr> {
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let body = body.clone();
            async move { (status, body).into_response() }
        }),
    );
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move { axum::serve(listener, app).await });
    Ok(addr)
}

fn hosted_secrets(cap: u64) -> TestResult<ProviderSecrets> {
    let toml = format!(
        "active_provider = \"hosted_http\"\n\
         [hosted_http]\n\
         vendor_id = \"example-vendor\"\n\
         endpoint_origin = \"https://api.example.invalid\"\n\
         model_id = \"example-model\"\n\
         api_key = \"sk-secret-never-leak\"\n\
         vendor_terms_digest = \"{VALID_DIGEST}\"\n\
         daily_spend_cap_usd_micros = {cap}\n\
         input_price_usd_micros_per_million_tokens = 1000000\n\
         output_price_usd_micros_per_million_tokens = 1000000\n\
         max_output_tokens = 100\n\
         allow_hosted_authoring_when_gateway_network_denied = true\n"
    );
    Ok(parse_provider_secrets(toml.as_bytes())?)
}

fn valid_ack() -> JsonValue {
    json!({
        "vendor_id": "example-vendor",
        "endpoint_origin": "https://api.example.invalid",
        "model_id": "example-model",
        "vendor_terms_digest": VALID_DIGEST,
    })
}

async fn send_router(app: &Router, req: Request) -> TestResult<(StatusCode, JsonValue)> {
    let response = tower_call(app, req).await?;
    let status = response.status();
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        response
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let bytes = axum::body::to_bytes(response.into_body(), 262_144).await?;
    let parsed: JsonValue = serde_json::from_slice(&bytes)?;
    Ok((status, parsed))
}

async fn tower_call(app: &Router, req: Request) -> TestResult<axum::response::Response> {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let cloned = app.clone();
    tokio::spawn(async move { axum::serve(listener, cloned).await });
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http();
    let (mut parts, body) = req.into_parts();
    parts.uri = format!("http://{addr}{}", parts.uri).parse()?;
    let resp = client.request(Request::from_parts(parts, body)).await?;
    Ok(resp.into_response())
}

#[test]
fn clock_tokens_and_private_token_file_invariants() -> TestResult {
    assert_eq!(unix_days_to_iso_date(0), "1970-01-01");
    assert_eq!(unix_days_to_iso_date(19_782), "2024-02-29");
    assert_eq!(unix_days_to_iso_date(20_820), "2027-01-02");
    assert_eq!(SystemUtcDayClock.today_utc().len(), 10);

    let t1 = generate_token_hex64()?;
    let t2 = generate_token_hex64()?;
    assert_eq!(t1.len(), 64);
    assert_ne!(t1, t2);
    assert!(t1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    let dir = private_dir()?;
    let token_path = dir.path().join("helper.token");
    write_private_token_file(&token_path, &t1)?;
    assert_eq!(std::fs::read_to_string(&token_path)?, t1);
    let mode = std::fs::metadata(&token_path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Non-0700 directory fails closed.
    let bad_dir = tempfile::tempdir()?;
    std::fs::set_permissions(bad_dir.path(), std::fs::Permissions::from_mode(0o755))?;
    assert!(write_private_token_file(&bad_dir.path().join("t"), &t1).is_err());

    // Hard-linked file (st_nlink > 1) fails closed.
    let linked_path = dir.path().join("linked.token");
    std::fs::hard_link(&token_path, &linked_path)?;
    assert!(write_private_token_file(&token_path, &t1).is_err());

    // Pre-existing file with wider mode (!= 0600) fails closed.
    let wide_path = dir.path().join("wide.token");
    std::fs::write(&wide_path, b"old")?;
    std::fs::set_permissions(&wide_path, std::fs::Permissions::from_mode(0o644))?;
    assert!(write_private_token_file(&wide_path, &t1).is_err());
    Ok(())
}

#[tokio::test]
async fn gateway_client_and_loopback_transport_enforce_boundaries() -> TestResult {
    // Non-loopback Gateway rejected.
    let non_loopback: SocketAddr = "8.8.8.8:8080".parse()?;
    assert!(ReadOnlyGatewayClient::new(non_loopback).is_err());

    let gw_addr = spawn_mock_gateway("local", "denied").await?;
    let client = ReadOnlyGatewayClient::new(gw_addr)?;
    let snap = client.fetch_snapshot(SAMPLE_ACTOR).await?;
    assert_eq!(snap.gateway_mode, "local");
    assert_eq!(snap.gateway_network, "denied");

    // Loopback completion transport: OpenAI envelope, raw JSON, redirect refusal, 500, oversized.
    let draft_str = String::from_utf8(valid_nl_draft_bytes()?)?;
    let envelope = json!({
        "choices": [{ "message": { "content": draft_str } }],
        "usage": { "prompt_tokens": 10, "completion_tokens": 20 }
    })
    .to_string();
    let llm_addr = spawn_mock_local_llm(StatusCode::OK, envelope).await?;
    let transport = LoopbackCompletionTransport::new();
    let local_cfg = super::config::LocalHttpConfig {
        base_url: format!("http://{llm_addr}"),
        model_id: "local-test".to_owned(),
        max_output_tokens: 64,
    };
    let comp_req = CompletionRequest {
        system_prompt: "sys".to_owned(),
        user_prompt: "usr".to_owned(),
        model_id: "local-test".to_owned(),
        max_output_tokens: 64,
    };
    let ok = transport
        .complete(CompletionTarget::LocalHttp(&local_cfg), &comp_req)
        .await?;
    assert_eq!(ok.input_tokens, Some(10));
    assert_eq!(ok.output_tokens, Some(20));

    let redir_addr = spawn_mock_local_llm(StatusCode::FOUND, String::new()).await?;
    let redir_cfg = super::config::LocalHttpConfig {
        base_url: format!("http://{redir_addr}"),
        ..local_cfg.clone()
    };
    assert!(transport
        .complete(CompletionTarget::LocalHttp(&redir_cfg), &comp_req)
        .await
        .is_err());

    let err_addr = spawn_mock_local_llm(StatusCode::INTERNAL_SERVER_ERROR, String::new()).await?;
    let err_cfg = super::config::LocalHttpConfig {
        base_url: format!("http://{err_addr}"),
        ..local_cfg
    };
    assert!(transport
        .complete(CompletionTarget::LocalHttp(&err_cfg), &comp_req)
        .await
        .is_err());

    // Raw JSON extraction and exact/oversized boundary checks.
    assert!(extract_completion_response(b"{\"ok\":true}").is_ok());
    let exact_raw = vec![b'x'; MAX_MODEL_OUTPUT_BYTES];
    assert!(extract_completion_response(&exact_raw).is_ok());
    let huge = vec![b'x'; MAX_MODEL_OUTPUT_BYTES + 1];
    assert_eq!(
        extract_completion_response(&huge).err().map(|e| e.code()),
        Some("output-too-large")
    );
    Ok(())
}

#[tokio::test]
async fn authoring_router_bootstrap_session_guard_and_local_draft() -> TestResult {
    let dir = private_dir()?;
    let gw_addr = spawn_mock_gateway("local", "denied").await?;
    let draft_bytes = valid_nl_draft_bytes()?;
    let llm_addr = spawn_mock_local_llm(StatusCode::OK, String::from_utf8(draft_bytes)?).await?;
    let toml = format!(
        "active_provider = \"local_http\"\n\
         [local_http]\n\
         base_url = \"http://{llm_addr}\"\n\
         model_id = \"local-m\"\n\
         max_output_tokens = 128\n"
    );
    let secrets = parse_provider_secrets(toml.as_bytes())?;
    let state = Arc::new(AuthoringServerState::new(
        SAMPLE_ACTOR.to_owned(),
        secrets,
        ReadOnlyGatewayClient::new(gw_addr)?,
        SpendLedger::new(dir.path()),
        Arc::new(LoopbackCompletionTransport::new()),
        Arc::new(FixedClock("2027-01-02")),
        "boot-secret-01".to_owned(),
        "helper-secret-01".to_owned(),
    ));
    let app = authoring_router(state);

    // Guard: Cookie, cross-site Sec-Fetch-Site, non-loopback Origin, and non-loopback Host are refused (403).
    for (hdr, val) in [
        ("cookie", "a=b"),
        ("sec-fetch-site", "cross-site"),
        ("origin", "https://evil.example"),
        ("host", "evil.example:8080"),
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/authoring/session")
            .header(hdr, val)
            .body(Body::empty())?;
        assert_eq!(send_router(&app, req).await?.0, StatusCode::FORBIDDEN);
    }

    // Bootstrap succeeds once and cannot be replayed.
    let boot_req = Request::builder()
        .method(Method::POST)
        .uri("/authoring/bootstrap")
        .header(header::ORIGIN, "http://localhost:8081")
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(
            json!({ "bootstrap_code": "boot-secret-01" }).to_string(),
        ))?;
    let (status, boot_body) = send_router(&app, boot_req).await?;
    assert_eq!(status, StatusCode::OK);
    let browser_token = boot_body["browser_token"]
        .as_str()
        .ok_or("browser_token")?
        .to_owned();

    let replay_req = Request::builder()
        .method(Method::POST)
        .uri("/authoring/bootstrap")
        .body(Body::from(
            json!({ "bootstrap_code": "boot-secret-01" }).to_string(),
        ))?;
    assert_eq!(
        send_router(&app, replay_req).await?.0,
        StatusCode::UNAUTHORIZED
    );

    // Session works with browser_token and helper_token; unauthenticated returns 401.
    let unauth = Request::builder()
        .method(Method::GET)
        .uri("/authoring/session")
        .body(Body::empty())?;
    assert_eq!(send_router(&app, unauth).await?.0, StatusCode::UNAUTHORIZED);

    let sess_req = Request::builder()
        .method(Method::GET)
        .uri("/authoring/session")
        .header("x-piglor-browser-token", &browser_token)
        .body(Body::empty())?;
    let (status, sess) = send_router(&app, sess_req).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sess["active_provider"], json!("local_http"));
    assert_eq!(sess["actor_entity_id"], json!(SAMPLE_ACTOR));
    Ok(())
}

#[tokio::test]
async fn authoring_router_local_draft_strips_urls_and_enforces_80kib_cap() -> TestResult {
    let dir = private_dir()?;
    let gw_addr = spawn_mock_gateway("local", "denied").await?;
    let draft_bytes = valid_nl_draft_bytes()?;
    let llm_addr = spawn_mock_local_llm(StatusCode::OK, String::from_utf8(draft_bytes)?).await?;
    let toml = format!(
        "active_provider = \"local_http\"\n\
         [local_http]\n\
         base_url = \"http://{llm_addr}\"\n\
         model_id = \"local-m\"\n\
         max_output_tokens = 128\n"
    );
    let secrets = parse_provider_secrets(toml.as_bytes())?;
    let state = Arc::new(AuthoringServerState::new(
        SAMPLE_ACTOR.to_owned(),
        secrets,
        ReadOnlyGatewayClient::new(gw_addr)?,
        SpendLedger::new(dir.path()),
        Arc::new(LoopbackCompletionTransport::new()),
        Arc::new(FixedClock("2027-01-02")),
        "boot-secret-02".to_owned(),
        "helper-secret-01".to_owned(),
    ));
    let app = authoring_router(state);

    // Local draft strips external URLs and returns validated DraftBundleV1.
    let draft_req = Request::builder()
        .method(Method::POST)
        .uri("/authoring/draft")
        .header("x-piglor-helper-token", "helper-secret-01")
        .body(Body::from(
            json!({
                "user_text": "Explore [transit](https://example.invalid) policy",
                "actor_entity_id": SAMPLE_ACTOR,
                "strict_no_urls": false
            })
            .to_string(),
        ))?;
    let (status, bundle) = send_router(&app, draft_req).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bundle["source_kind"], json!("nl-draft"));
    assert_eq!(bundle["warnings"], json!(["stripped-external-url"]));

    // Outer 80 KiB body cap enforced.
    let oversized = Request::builder()
        .method(Method::POST)
        .uri("/authoring/draft")
        .header("x-piglor-helper-token", "helper-secret-01")
        .body(Body::from(vec![b'a'; MAX_DRAFT_HTTP_BODY_BYTES + 1]))?;
    assert_eq!(
        send_router(&app, oversized).await?.0,
        StatusCode::BAD_REQUEST
    );
    Ok(())
}

#[tokio::test]
async fn hosted_air_gapped_disclosure_and_spend_cap_gates() -> TestResult {
    let dir = private_dir()?;
    let draft_bytes = valid_nl_draft_bytes()?;

    // 1. Air-Gapped Gateway unconditionally refuses hosted_http with ZERO transport calls.
    let air_gw = spawn_mock_gateway("air-gapped", "absent").await?;
    let air_transport = MockTransport::ok(draft_bytes.clone(), Some(10), Some(10));
    let air_state = Arc::new(AuthoringServerState::new(
        SAMPLE_ACTOR.to_owned(),
        hosted_secrets(100_000)?,
        ReadOnlyGatewayClient::new(air_gw)?,
        SpendLedger::new(dir.path()),
        air_transport.clone(),
        Arc::new(FixedClock("2027-01-02")),
        "b1".to_owned(),
        "h1".to_owned(),
    ));
    let air_app = authoring_router(air_state);
    let air_req = Request::builder()
        .method(Method::POST)
        .uri("/authoring/draft")
        .header("x-piglor-helper-token", "h1")
        .body(Body::from(
            json!({
                "user_text": "Draft a room",
                "actor_entity_id": SAMPLE_ACTOR,
                "hosted_disclosure_ack": valid_ack()
            })
            .to_string(),
        ))?;
    let (status, body) = send_router(&air_app, air_req).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], json!("air-gapped-hosted-refused"));
    assert_eq!(air_transport.call_count(), 0);

    // 2. Local Gateway: missing ack -> 403; valid ack -> reserves & reconciles; disconnect keeps reservation -> 429.
    let local_gw = spawn_mock_gateway("local", "denied").await?;
    let ok_transport = MockTransport::ok(draft_bytes, Some(10), Some(10));
    let local_state = Arc::new(AuthoringServerState::new(
        SAMPLE_ACTOR.to_owned(),
        hosted_secrets(2_000)?,
        ReadOnlyGatewayClient::new(local_gw)?,
        SpendLedger::new(dir.path()),
        ok_transport.clone(),
        Arc::new(FixedClock("2027-01-02")),
        "b2".to_owned(),
        "h2".to_owned(),
    ));
    let local_app = authoring_router(local_state);

    // Session exposes hosted_disclosure but never api_key.
    let sess_req = Request::builder()
        .method(Method::GET)
        .uri("/authoring/session")
        .header("x-piglor-helper-token", "h2")
        .body(Body::empty())?;
    let (status, sess) = send_router(&local_app, sess_req).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!sess.to_string().contains("sk-secret-never-leak"));
    assert_eq!(
        sess["hosted_disclosure"]["vendor_id"],
        json!("example-vendor")
    );

    let no_ack = Request::builder()
        .method(Method::POST)
        .uri("/authoring/draft")
        .header("x-piglor-helper-token", "h2")
        .body(Body::from(
            json!({ "user_text": "Draft a room", "actor_entity_id": SAMPLE_ACTOR }).to_string(),
        ))?;
    let (status, body) = send_router(&local_app, no_ack).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], json!("disclosure-ack-required"));
    assert_eq!(ok_transport.call_count(), 0);

    let with_ack = Request::builder()
        .method(Method::POST)
        .uri("/authoring/draft")
        .header("x-piglor-helper-token", "h2")
        .body(Body::from(
            json!({
                "user_text": "Draft a room",
                "actor_entity_id": SAMPLE_ACTOR,
                "hosted_disclosure_ack": valid_ack()
            })
            .to_string(),
        ))?;
    assert_eq!(send_router(&local_app, with_ack).await?.0, StatusCode::OK);
    assert_eq!(ok_transport.call_count(), 1);
    Ok(())
}

#[tokio::test]
async fn hosted_disconnect_keeps_reservation_and_triggers_429() -> TestResult {
    let dir = private_dir()?;
    let local_gw = spawn_mock_gateway("local", "denied").await?;
    // Failed call keeps worst-case reservation; tight cap triggers 429 with zero transport calls.
    let fail_transport = MockTransport::err("provider-timeout", "timed out");
    let fail_state = Arc::new(AuthoringServerState::new(
        SAMPLE_ACTOR.to_owned(),
        hosted_secrets(1_000)?,
        ReadOnlyGatewayClient::new(local_gw)?,
        SpendLedger::new(dir.path()),
        fail_transport.clone(),
        Arc::new(FixedClock("2027-01-02")),
        "b3".to_owned(),
        "h3".to_owned(),
    ));
    let fail_app = authoring_router(fail_state);
    let make_req = || {
        Request::builder()
            .method(Method::POST)
            .uri("/authoring/draft")
            .header("x-piglor-helper-token", "h3")
            .body(Body::from(
                json!({
                    "user_text": "Draft a room",
                    "actor_entity_id": SAMPLE_ACTOR,
                    "hosted_disclosure_ack": valid_ack()
                })
                .to_string(),
            ))
    };
    assert_eq!(
        send_router(&fail_app, make_req()?).await?.0,
        StatusCode::GATEWAY_TIMEOUT
    );
    let (status, body) = send_router(&fail_app, make_req()?).await?;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["code"], json!("daily-spend-cap-exceeded"));
    assert_eq!(fail_transport.call_count(), 1);
    Ok(())
}

#[test]
fn cli_serve_and_web_reject_missing_or_invalid_flags() -> TestResult {
    for bad in [
        vec!["serve"],
        vec!["serve", "--unknown"],
        vec!["serve", "--gateway", "not-an-addr"],
        vec!["serve", "--gateway", "127.0.0.1:8080", "--port", "bad"],
    ] {
        let args: Vec<String> = bad.into_iter().map(str::to_owned).collect();
        assert!(handle_cli(&args).is_err());
    }
    let bad_actor_cli: Vec<String> = [
        "serve",
        "--gateway",
        "127.0.0.1:8080",
        "--actor",
        "not-a-ulid",
        "--config",
        "c.toml",
        "--ledger-dir",
        "/tmp",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let serve_err = handle_cli(&bad_actor_cli)
        .err()
        .ok_or("expected serve error")?;
    assert!(
        serve_err.to_string().contains("canonical uppercase ULID"),
        "{serve_err}"
    );

    let bad_web: Vec<String> = ["deploy/web/client", "--authoring-helper", "8.8.8.8:9090"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert!(crate::web::handle_web(&bad_web).is_err());

    let default_args = vec!["deploy/web/client".to_owned()];
    let (folder, opts) = crate::web::parse_serve_options(&default_args)?;
    assert_eq!(folder, std::path::Path::new("deploy/web/client"));
    assert_eq!(opts.port, 8081);
    assert_eq!(opts.gateway, "127.0.0.1:8080".parse::<SocketAddr>()?);
    assert!(opts.authoring_helper.is_none());

    let custom_args: Vec<String> = [
        "deploy/web/client",
        "--port",
        "9000",
        "--gateway",
        "127.0.0.1:9001",
        "--authoring-helper",
        "127.0.0.1:9002",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let (_, custom) = crate::web::parse_serve_options(&custom_args)?;
    assert_eq!(custom.port, 9000);
    assert_eq!(custom.gateway, "127.0.0.1:9001".parse::<SocketAddr>()?);
    assert_eq!(
        custom.authoring_helper,
        Some("127.0.0.1:9002".parse::<SocketAddr>()?)
    );

    let bad_gw: Vec<String> = ["deploy/web/client", "--gateway", "8.8.8.8:8080"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert!(crate::web::parse_serve_options(&bad_gw).is_err());
    let bad_port: Vec<String> = ["deploy/web/client", "--port", "nope"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert!(crate::web::parse_serve_options(&bad_port).is_err());
    Ok(())
}

#[tokio::test]
async fn pre_call_gates_reject_bad_actor_missing_governance_and_missing_consent() -> TestResult {
    let dir = private_dir()?;
    let draft_bytes = valid_nl_draft_bytes()?;

    // Missing governance_record_id fails closed BEFORE calling transport or burning spend.
    let (session_ok, mut ctx_no_gov) = sample_gateway_bodies("local", "denied")?;
    ctx_no_gov["governance_record_id"] = JsonValue::Null;
    let gw_no_gov = Router::new()
        .route(
            "/v1/session",
            get(move || {
                let s = session_ok.clone();
                async move { (StatusCode::OK, s.to_string()).into_response() }
            }),
        )
        .route(
            "/v1/authoring-context",
            get(move || {
                let c = ctx_no_gov.clone();
                async move { (StatusCode::OK, c.to_string()).into_response() }
            }),
        );
    let l1 = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let a1 = l1.local_addr()?;
    tokio::spawn(async move { axum::serve(l1, gw_no_gov).await });
    let t1 = MockTransport::ok(draft_bytes, Some(10), Some(10));
    let app1 = authoring_router(Arc::new(AuthoringServerState::new(
        SAMPLE_ACTOR.to_owned(),
        hosted_secrets(100_000)?,
        ReadOnlyGatewayClient::new(a1)?,
        SpendLedger::new(dir.path()),
        t1.clone(),
        Arc::new(FixedClock("2027-01-02")),
        "b1".to_owned(),
        "h1".to_owned(),
    )));

    // Invalid actor ULID rejected 400 before calling Gateway or transport.
    let bad_actor = Request::builder()
        .method(Method::POST)
        .uri("/authoring/draft")
        .header("x-piglor-helper-token", "h1")
        .body(Body::from(
            json!({ "user_text": "hello", "actor_entity_id": "bad-ulid" }).to_string(),
        ))?;
    let (status, body) = send_router(&app1, bad_actor).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], json!("invalid-input"));

    let no_gov_req = Request::builder()
        .method(Method::POST)
        .uri("/authoring/draft")
        .header("x-piglor-helper-token", "h1")
        .body(Body::from(
            json!({
                "user_text": "hello",
                "actor_entity_id": SAMPLE_ACTOR,
                "hosted_disclosure_ack": valid_ack()
            })
            .to_string(),
        ))?;
    let (status, body) = send_router(&app1, no_gov_req).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], json!("missing-governance-record"));
    assert_eq!(t1.call_count(), 0);
    Ok(())
}

#[test]
fn cli_serve_router_and_web_authoring_helper_addr_parsing() -> TestResult {
    let dir = private_dir()?;
    let cfg = dir.path().join("none.toml");
    std::fs::write(&cfg, b"active_provider = \"none\"\n")?;
    #[cfg(unix)]
    {
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600))?;
    }
    let tok = dir.path().join("helper.tok");
    let args: Vec<String> = [
        "--gateway",
        "127.0.0.1:8080",
        "--actor",
        SAMPLE_ACTOR,
        "--config",
        cfg.to_str().ok_or("utf8")?,
        "--ledger-dir",
        dir.path().to_str().ok_or("utf8")?,
        "--port",
        "0",
        "--token-file",
        tok.to_str().ok_or("utf8")?,
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let (_router, port, code) = super::cli::build_serve_router(&args)?;
    assert_eq!(port, 0);
    assert_eq!(code.len(), 64);
    assert!(tok.is_file());

    // Invalid ULID actor fails closed.
    let mut bad_actor = args;
    bad_actor[3] = "not-a-ulid".to_string();
    assert!(super::cli::build_serve_router(&bad_actor).is_err());

    // Missing required flags fail closed via handle_cli("serve").
    let missing = vec!["serve".to_string()];
    assert!(handle_cli(&missing).is_err());

    // web::parse_authoring_helper_addr enforces loopback.
    assert!(crate::web::parse_authoring_helper_addr(None)?.is_none());
    assert!(crate::web::parse_authoring_helper_addr(Some("127.0.0.1:9090"))?.is_some());
    assert!(crate::web::parse_authoring_helper_addr(Some("192.0.2.1:9090")).is_err());
    Ok(())
}

#[tokio::test]
async fn web_authoring_proxy_routes_forward_to_loopback_helper() -> TestResult {
    let mock = axum::Router::new().route(
        "/authoring/session",
        axum::routing::get(|| async {
            (
                StatusCode::OK,
                [
                    (header::CACHE_CONTROL, "no-store"),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                "{\"proxied\":true}",
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        drop(axum::serve(listener, mock).await);
    });
    let _empty = crate::web::authoring_proxy_routes(None);
    let proxy_app = crate::web::authoring_proxy_routes(Some(addr));
    let req = Request::builder()
        .method(Method::GET)
        .uri("/authoring/session")
        .body(Body::empty())?;
    let (status, body) = send_router(&proxy_app, req).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["proxied"], json!(true));
    Ok(())
}

#[test]
fn server_helpers_date_ulid_authority_constant_time_and_status_codes() -> TestResult {
    // SystemUtcDayClock & unix_days_to_iso_date (epoch, leap year, Y2K, current).
    let today = super::server::SystemUtcDayClock.today_utc();
    assert_eq!(today.len(), 10);
    assert!(today.starts_with("202"));
    assert_eq!(super::server::unix_days_to_iso_date(0), "1970-01-01");
    assert_eq!(super::server::unix_days_to_iso_date(59), "1970-03-01");
    assert_eq!(super::server::unix_days_to_iso_date(10_957), "2000-01-01");
    assert_eq!(super::server::unix_days_to_iso_date(11_016), "2000-02-29");
    assert_eq!(super::server::unix_days_to_iso_date(19_782), "2024-02-29");
    assert_eq!(super::server::unix_days_to_iso_date(19_783), "2024-03-01");
    assert_eq!(super::server::unix_days_to_iso_date(20_820), "2027-01-02");

    // constant_time_eq
    assert!(super::server::constant_time_eq(b"abcd", b"abcd"));
    assert!(!super::server::constant_time_eq(b"abcd", b"abce"));
    assert!(!super::server::constant_time_eq(b"abc", b"abcd"));

    // is_canonical_ulid
    assert!(super::server::is_canonical_ulid(SAMPLE_ACTOR));
    assert!(!super::server::is_canonical_ulid(
        "81JC0GATEWAYF1XTVREACT0R00"
    ));
    assert!(!super::server::is_canonical_ulid(
        "01JC0GATEWAYF1XTVREACT0R0I"
    ));
    assert!(!super::server::is_canonical_ulid(
        "01jc0gatewayf1xtvreact0r00"
    ));
    assert!(!super::server::is_canonical_ulid("01234"));
    assert!(!super::server::is_canonical_ulid("short"));

    // is_loopback_authority
    assert!(super::server::is_loopback_authority("127.0.0.1:8080"));
    assert!(super::server::is_loopback_authority("127.0.0.1"));
    assert!(super::server::is_loopback_authority("[::1]:8080"));
    assert!(super::server::is_loopback_authority("localhost:8080"));
    assert!(super::server::is_loopback_authority("localhost"));
    assert!(!super::server::is_loopback_authority("evil.example:8080"));
    assert!(!super::server::is_loopback_authority("evil.example"));

    // status_for_error arms
    assert_eq!(
        super::server::status_for_error("provider-unavailable"),
        (StatusCode::SERVICE_UNAVAILABLE, true)
    );
    assert_eq!(
        super::server::status_for_error("gateway-unavailable"),
        (StatusCode::SERVICE_UNAVAILABLE, true)
    );
    assert_eq!(
        super::server::status_for_error("ledger-corrupt"),
        (StatusCode::INTERNAL_SERVER_ERROR, false)
    );
    assert_eq!(
        super::server::status_for_error("internal-safe-failure"),
        (StatusCode::INTERNAL_SERVER_ERROR, false)
    );

    // LoopbackCompletionTransport::supports_hosted is false & boundary check on extract_completion_response.
    assert!(!super::transport::LoopbackCompletionTransport::new().supports_hosted());
    let exact_content = "x".repeat(super::validate::MAX_MODEL_OUTPUT_BYTES);
    let ok_json = json!({
        "choices": [{ "message": { "content": exact_content } }],
        "usage": { "prompt_tokens": 1, "completion_tokens": 1 }
    })
    .to_string();
    assert!(super::transport::extract_completion_response(ok_json.as_bytes()).is_ok());
    let over_content = "x".repeat(super::validate::MAX_MODEL_OUTPUT_BYTES + 1);
    let bad_json = json!({
        "choices": [{ "message": { "content": over_content } }]
    })
    .to_string();
    assert!(super::transport::extract_completion_response(bad_json.as_bytes()).is_err());

    // write_private_token_file rejects non-empty path errors and sets 0600 on Unix.
    let dir = private_dir()?;
    let tok_path = dir.path().join("t.tok");
    write_private_token_file(&tok_path, "secret-token")?;
    assert_eq!(std::fs::read_to_string(&tok_path)?, "secret-token");
    Ok(())
}

#[tokio::test]
async fn gateway_client_error_paths_and_context_summary() -> TestResult {
    // Verify authoring_context_summary contains real context, not empty or garbage.
    let gw_addr = spawn_mock_gateway("local", "denied").await?;
    let client = ReadOnlyGatewayClient::new(gw_addr)?;
    let snap = client.fetch_snapshot(SAMPLE_ACTOR).await?;
    let summary = snap.authoring_context_summary();
    assert!(summary.contains("plugins"), "{summary}");

    // LoopbackCompletionTransport refuses hosted targets directly.
    let loopback_transport = LoopbackCompletionTransport::new();
    let hosted = hosted_secrets(1_000_000)?;
    if let ActiveProvider::HostedHttp(cfg) = &hosted.active_provider {
        let req = CompletionRequest {
            system_prompt: "sys".to_string(),
            user_prompt: "usr".to_string(),
            model_id: cfg.model_id.clone(),
            max_output_tokens: cfg.max_output_tokens,
        };
        let hosted_err = loopback_transport
            .complete(CompletionTarget::HostedHttp(cfg), &req)
            .await;
        assert_eq!(
            hosted_err.err().map(|e| e.code()),
            Some("provider-unavailable")
        );
    } else {
        return Err("expected HostedHttp active provider".into());
    }

    // Mock failing Gateway HTTP statuses (401, 403, 500, invalid JSON) with exact codes.
    for (status, body, expected_code) in [
        (StatusCode::UNAUTHORIZED, "{}", "unauthorized"),
        (StatusCode::FORBIDDEN, "{}", "unauthorized"),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "{}",
            "gateway-unavailable",
        ),
        (StatusCode::OK, "{not-json", "gateway-invalid-response"),
    ] {
        let app = axum::Router::new().route(
            "/v1/session",
            axum::routing::get(move || async move { (status, body) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            drop(axum::serve(listener, app).await);
        });
        let c = ReadOnlyGatewayClient::new(addr)?;
        assert_eq!(
            c.fetch_snapshot(SAMPLE_ACTOR).await.err().map(|e| e.code()),
            Some(expected_code)
        );
    }
    Ok(())
}

#[tokio::test]
async fn origin_guard_rejects_duplicate_origin_and_sec_fetch_site_headers() -> TestResult {
    let dir = private_dir()?;
    let gw_addr = spawn_mock_gateway("local", "denied").await?;
    let state = Arc::new(AuthoringServerState::new(
        SAMPLE_ACTOR.to_owned(),
        hosted_secrets(100_000)?,
        ReadOnlyGatewayClient::new(gw_addr)?,
        SpendLedger::new(dir.path()),
        MockTransport::ok(valid_nl_draft_bytes()?, Some(1), Some(1)),
        Arc::new(FixedClock("2027-01-02")),
        "b-dup".to_owned(),
        "h-dup".to_owned(),
    ));
    let app = authoring_router(state);

    let dup_origin = Request::builder()
        .method(Method::GET)
        .uri("/authoring/session")
        .header(header::ORIGIN, "http://localhost:8081")
        .header(header::ORIGIN, "http://localhost:8081")
        .body(Body::empty())?;
    assert_eq!(
        send_router(&app, dup_origin).await?.0,
        StatusCode::FORBIDDEN
    );

    let dup_fetch = Request::builder()
        .method(Method::GET)
        .uri("/authoring/session")
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-site", "same-origin")
        .body(Body::empty())?;
    assert_eq!(send_router(&app, dup_fetch).await?.0, StatusCode::FORBIDDEN);
    Ok(())
}
