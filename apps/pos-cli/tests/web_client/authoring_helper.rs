//! Headless browser verification of the 2D Web Workbench natural-language and document
//! authoring UI: same-origin `/authoring/*` bootstrap/session/draft flow with zero cookies,
//! hosted disclosure acknowledgement gating, AST-only review rendering (zero raw LLM prose,
//! zero HTML execution), fail-closed error diagnostics, late-read cancellation, Air-Gapped
//! refusal, and explicit Gateway v1 form commits.

use std::{
    collections::VecDeque,
    ffi::OsStr,
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use serde_json::{json, Value};

use super::{
    answers::{
        author, opened, release, response, set_routes, set_session_routes, signed_in, Reply, Stub,
        ACTOR, ROOM,
    },
    cdp::Browser,
    committed_client, TestResult,
};

const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
const HOSTILE_LABEL: &str = "<img src=x onerror=\"window.injected = true\">";
const RAW_PROSE_SENTINEL: &str = "RAW_LLM_PROSE_MUST_NEVER_RENDER";
const BOOTSTRAP_CODE: &str = "boot-one-time-code-01";
const BROWSER_TOKEN: &str = "browser-token-256bit-fixture-0001";

#[derive(Clone)]
struct AuthoringSeen {
    route: String,
    token: String,
    had_cookie: bool,
    sec_fetch_site: String,
    body: String,
}

#[derive(Clone)]
struct MockReply {
    status: u16,
    body: Value,
}

struct MockAuthoringState {
    client_dir: PathBuf,
    gateway: SocketAddr,
    http: Client<hyper_util::client::legacy::connect::HttpConnector, Body>,
    session_reply: Mutex<MockReply>,
    draft_replies: Mutex<VecDeque<MockReply>>,
    seen: Mutex<Vec<AuthoringSeen>>,
}

impl MockAuthoringState {
    fn set_session(&self, status: u16, body: Value) {
        if let Ok(mut guard) = self.session_reply.lock() {
            *guard = MockReply { status, body };
        }
    }

    fn set_draft_replies(&self, replies: Vec<MockReply>) {
        if let Ok(mut guard) = self.draft_replies.lock() {
            *guard = replies.into();
        }
    }

    fn seen(&self, route: &str) -> Vec<AuthoringSeen> {
        self.seen
            .lock()
            .map(|guard| {
                guard
                    .iter()
                    .filter(|entry| entry.route == route)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn all_seen(&self) -> Vec<AuthoringSeen> {
        self.seen
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

struct MockWorkbench {
    port: u16,
    state: Arc<MockAuthoringState>,
    _runtime: tokio::runtime::Runtime,
}

impl MockWorkbench {
    fn start(gateway: SocketAddr, initial_session: MockReply) -> TestResult<Self> {
        let runtime = tokio::runtime::Runtime::new()?;
        let listener = runtime.block_on(tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))?;
        let port = listener.local_addr()?.port();
        let http = Client::builder(TokioExecutor::new()).build_http();
        let state = Arc::new(MockAuthoringState {
            client_dir: committed_client(),
            gateway,
            http,
            session_reply: Mutex::new(initial_session),
            draft_replies: Mutex::new(VecDeque::new()),
            seen: Mutex::new(Vec::new()),
        });
        let app = Router::new()
            .fallback(handle_request)
            .with_state(Arc::clone(&state));
        runtime.spawn(async move { axum::serve(listener, app).await });
        Ok(Self {
            port,
            state,
            _runtime: runtime,
        })
    }

    fn url(&self) -> String {
        format!("http://localhost:{}/", self.port)
    }
}

fn content_type_for(path: &str) -> &'static str {
    let ext = Path::new(path).extension().and_then(OsStr::to_str);
    if ext.is_some_and(|e| e.eq_ignore_ascii_case("html")) {
        "text/html; charset=utf-8"
    } else if ext.is_some_and(|e| e.eq_ignore_ascii_case("js")) {
        "application/javascript; charset=utf-8"
    } else if ext.is_some_and(|e| e.eq_ignore_ascii_case("css")) {
        "text/css; charset=utf-8"
    } else if ext.is_some_and(|e| e.eq_ignore_ascii_case("json")) {
        "application/json; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

fn json_response(status: u16, body: &Value) -> Response {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let kind = if status < 400 {
        "application/json"
    } else {
        "application/problem+json"
    };
    (
        code,
        [
            (header::CONTENT_TYPE, kind),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body.to_string(),
    )
        .into_response()
}

async fn handle_request(
    State(state): State<Arc<MockAuthoringState>>,
    request: Request,
) -> Response {
    let path = request.uri().path().to_owned();
    if path.starts_with("/v1/") {
        return forward_gateway(&state, request).await;
    }
    if path.starts_with("/authoring/") {
        return handle_authoring(&state, request).await;
    }
    serve_static(&state.client_dir, &path)
}

fn serve_static(client_dir: &Path, path: &str) -> Response {
    let relative = if path == "/" {
        "index.html"
    } else {
        path.trim_start_matches('/')
    };
    if relative.contains("..") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let full = client_dir.join(relative);
    let Ok(bytes) = fs::read(&full) else {
        return (StatusCode::NOT_FOUND, "Not found.\n").into_response();
    };
    (
        [
            (header::CONTENT_TYPE, content_type_for(relative)),
            (header::CONTENT_SECURITY_POLICY, CSP),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        bytes,
    )
        .into_response()
}

async fn forward_gateway(state: &MockAuthoringState, mut request: Request) -> Response {
    let path_and_query = request
        .uri()
        .path_and_query()
        .map_or("/", axum::http::uri::PathAndQuery::as_str);
    let Ok(uri) = format!("http://{}{path_and_query}", state.gateway).parse() else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    *request.uri_mut() = uri;
    request.headers_mut().remove(header::HOST);
    state.http.request(request).await.map_or_else(
        |_| StatusCode::BAD_GATEWAY.into_response(),
        IntoResponse::into_response,
    )
}

async fn handle_authoring(state: &MockAuthoringState, request: Request) -> Response {
    let method = request.method().to_string();
    let path = request.uri().path().to_owned();
    let route = format!("{method} {path}");
    let token = request
        .headers()
        .get("x-piglor-browser-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let had_cookie = request.headers().contains_key(header::COOKIE);
    let sec_fetch_site = request
        .headers()
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let body_bytes = to_bytes(request.into_body(), 131_072)
        .await
        .unwrap_or_default();
    let body = String::from_utf8_lossy(&body_bytes).into_owned();
    if let Ok(mut guard) = state.seen.lock() {
        guard.push(AuthoringSeen {
            route: route.clone(),
            token: token.clone(),
            had_cookie,
            sec_fetch_site: sec_fetch_site.clone(),
            body: body.clone(),
        });
    }
    if sec_fetch_site != "same-origin" {
        return json_response(
            403,
            &json!({ "code": "origin-refused", "detail": "not same-origin" }),
        );
    }
    match route.as_str() {
        "POST /authoring/bootstrap" => {
            let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            if parsed["bootstrap_code"].as_str() == Some(BOOTSTRAP_CODE) {
                json_response(200, &json!({ "browser_token": BROWSER_TOKEN }))
            } else {
                json_response(
                    401,
                    &json!({ "code": "unauthenticated", "detail": "invalid bootstrap code" }),
                )
            }
        }
        "GET /authoring/session" => {
            if token != BROWSER_TOKEN {
                return json_response(
                    401,
                    &json!({ "code": "unauthenticated", "detail": "missing or invalid token" }),
                );
            }
            let reply = state.session_reply.lock().map_or_else(
                |_| MockReply {
                    status: 500,
                    body: json!({ "code": "internal-safe-failure" }),
                },
                |guard| guard.clone(),
            );
            json_response(reply.status, &reply.body)
        }
        "POST /authoring/draft" => {
            if token != BROWSER_TOKEN {
                return json_response(
                    401,
                    &json!({ "code": "unauthenticated", "detail": "missing or invalid token" }),
                );
            }
            let reply = state
                .draft_replies
                .lock()
                .ok()
                .and_then(|mut queue| {
                    if queue.len() > 1 {
                        queue.pop_front()
                    } else {
                        queue.front().cloned()
                    }
                })
                .unwrap_or_else(|| MockReply {
                    status: 500,
                    body: json!({ "code": "provider-unavailable" }),
                });
            json_response(reply.status, &reply.body)
        }
        _ => json_response(404, &json!({ "code": "not-found-or-unavailable" })),
    }
}

fn sample_draft_bundle(max_ticks: u64) -> Value {
    json!({
        "schema_version": 1,
        "source_kind": "nl-draft",
        "template_digest": null,
        "preference_draft": {
            "schema_version": 1,
            "weights": [
                { "dimension": "affordability", "weight_micro": 700_000 },
                { "dimension": "trust", "weight_micro": 300_000 }
            ]
        },
        "option_spec_drafts": [
            {
                "schema_version": 1,
                "options": [
                    {
                        "key": "opt-a",
                        "label": HOSTILE_LABEL,
                        "tags": ["housing"],
                        "lean_hint_micro": 250_000,
                        "coordinates": { "x_micro": 1_200_000, "z_micro": 400_000 }
                    },
                    {
                        "key": "opt-b",
                        "label": "Keep status quo",
                        "tags": ["baseline"]
                    }
                ]
            },
            {
                "schema_version": 1,
                "options": [
                    {
                        "key": "transit-first",
                        "label": "Invest in rail transit",
                        "tags": ["transit", "urban"],
                        "lean_hint_micro": 500_000,
                        "coordinates": { "x_micro": 800_000, "z_micro": -200_000 }
                    },
                    {
                        "key": "bus-rapid",
                        "label": "Expand rapid bus lanes",
                        "tags": ["transit"]
                    }
                ]
            }
        ],
        "scenario_room_draft": {
            "descriptor": {
                "schema_version": 1,
                "tick_duration_ms": 100,
                "max_ticks": max_ticks,
                "scheduler_seed": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "scheduler_policy": 0,
                "intervention_policy": 1,
                "plugins": [
                    { "plugin_id": "gateway-world-actions", "version": "0.1.0" }
                ],
                "rules": [
                    { "rule_id": "gateway-world-actions.nudge.scale", "value_micro": 250_000 }
                ],
                "participants": [
                    { "entity_id": ACTOR, "kind": "persona" }
                ],
                "initial_conditions": [
                    { "entity_id": ACTOR, "dimension": "trust", "value_micro": 600_000 }
                ],
                "governance_ref": "01JC0GATEWAYW90G0VERNANCE1",
                "privacy_export_ref": "01JC0GATEWAYW90C0NSENT0002"
            }
        },
        "warnings": ["stripped-external-url"]
    })
}

#[test]
fn authoring_js_prechecks_and_ast_validator_fail_closed() -> TestResult {
    let stub = Stub::start()?;
    let mut page = opened(&stub)?;
    let browser = &mut page.browser;

    let valid_bundle = serde_json::to_string(&sample_draft_bundle(420))?;
    browser.holds(&format!(
        r"(async () => {{
            const {{
                MAX_USER_TEXT_BYTES,
                validateUserText,
                decodeUploadedDocument,
                validHostedDisclosure,
                validateDraftBundle,
            }} = await import('/authoring.js');
            if (MAX_USER_TEXT_BYTES !== 65536) return false;
            if (validateUserText('   ').ok) return false;
            if (validateUserText('a\0b').ok) return false;
            if (!validateUserText('a'.repeat(65536)).ok) return false;
            if (validateUserText('a'.repeat(65537)).ok) return false;

            const enc = (s) => new TextEncoder().encode(s).buffer;
            if (!decodeUploadedDocument('brief.md', enc('# Policy brief')).ok) return false;
            if (!decodeUploadedDocument('notes.txt', enc('Plain notes')).ok) return false;
            if (decodeUploadedDocument('brief.pdf', enc('%PDF-1.7')).ok) return false;
            if (decodeUploadedDocument('empty.txt', new ArrayBuffer(0)).ok) return false;
            if (decodeUploadedDocument('huge.txt', new Uint8Array(65537).buffer).ok) return false;
            if (decodeUploadedDocument('nul.txt', new Uint8Array([65, 0, 66]).buffer).ok) return false;
            if (decodeUploadedDocument('bad.txt', new Uint8Array([0xff, 0xfe]).buffer).ok) return false;

            if (validHostedDisclosure(null) !== null) return false;
            if (validHostedDisclosure({{ vendor_id: 'v', endpoint_origin: '', model_id: 'm', vendor_terms_digest: 'd' }}) !== null) return false;
            const disc = validHostedDisclosure({{ vendor_id: 'v', endpoint_origin: 'example', model_id: 'm', vendor_terms_digest: 'd', extra: 1 }});
            if (!disc || Object.keys(disc).length !== 4) return false;

            const base = {valid_bundle};
            if (!validateDraftBundle(base).ok) return false;
            const badExtra = structuredClone(base); badExtra.llm_prose = 'extra prose';
            if (validateDraftBundle(badExtra).ok) return false;
            const badCoord = structuredClone(base); badCoord.option_spec_drafts[0].options[0].coordinates = {{ x_micro: 'bad', z_micro: 0 }};
            if (validateDraftBundle(badCoord).ok) return false;
            const badVer = structuredClone(base); badVer.schema_version = 2;
            if (validateDraftBundle(badVer).ok) return false;
            const badSrc = structuredClone(base); badSrc.source_kind = 'starter-template';
            if (validateDraftBundle(badSrc).ok) return false;
            const badDig = structuredClone(base); badDig.template_digest = 'abc';
            if (validateDraftBundle(badDig).ok) return false;
            const badPol = structuredClone(base); badPol.scenario_room_draft.descriptor.intervention_policy = 2;
            if (validateDraftBundle(badPol).ok) return false;
            const badOpt = structuredClone(base); badOpt.option_spec_drafts = [{{ schema_version: 1, options: [badOpt.option_spec_drafts[0].options[0]] }}];
            if (validateDraftBundle(badOpt).ok) return false;
            const badWarn = structuredClone(base); badWarn.warnings = new Array(17).fill('w');
            if (validateDraftBundle(badWarn).ok) return false;
            const badWarnLen = structuredClone(base); badWarnLen.warnings = ['w'.repeat(257)];
            if (validateDraftBundle(badWarnLen).ok) return false;
            return true;
        }})()"
    ))?;

    browser.assert_clean(&page.url);
    Ok(())
}

fn assert_saved_v1_payloads(stub: &Stub) -> TestResult {
    let room_req: Value = serde_json::from_str(&stub.seen("POST /v1/scenario-rooms")[0].body)?;
    assert_eq!(room_req["descriptor"]["max_ticks"], json!(420));
    let pref_req: Value = serde_json::from_str(&stub.seen("POST /v1/preferences")[0].body)?;
    assert_eq!(pref_req["weights"][0]["dimension"], json!("affordability"));
    let opt_req: Value = serde_json::from_str(&stub.seen("POST /v1/option-specs")[0].body)?;
    assert_eq!(opt_req["options"][0]["key"], json!("transit-first"));
    assert_eq!(
        opt_req["options"][0]["coordinates"],
        json!({ "x_micro": 800_000, "z_micro": -200_000 })
    );
    Ok(())
}

fn assert_authoring_request_invariants(workbench: &MockWorkbench) {
    for seen in workbench.state.all_seen() {
        assert!(
            !seen.had_cookie,
            "unexpected Cookie header on {}",
            seen.route
        );
        assert_eq!(seen.sec_fetch_site, "same-origin");
        if seen.route == "POST /authoring/bootstrap" {
            assert!(seen.token.is_empty());
        } else {
            assert_eq!(seen.token, BROWSER_TOKEN);
        }
    }
}

#[test]
fn authoring_helper_local_bootstrap_ast_review_and_gateway_v1_commit() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let workbench = MockWorkbench::start(
        stub.address,
        MockReply {
            status: 200,
            body: json!({
                "actor_entity_id": ACTOR,
                "active_provider": "local_http",
                "local_http": { "model_id": "local-qwen" }
            }),
        },
    )?;
    let mut prose_bundle = sample_draft_bundle(420);
    prose_bundle["llm_prose"] = json!(RAW_PROSE_SENTINEL);
    workbench.state.set_draft_replies(vec![
        MockReply {
            status: 200,
            body: prose_bundle,
        },
        MockReply {
            status: 200,
            body: sample_draft_bundle(420),
        },
    ]);

    let directory = tempfile::tempdir()?;
    let mut browser = Browser::start(directory.path())?;
    let url = workbench.url();
    browser.open(&url)?;
    browser.run(&[
        &format!("t.fill('Your id', '{ACTOR}')"),
        "t.click('Sign in')",
        "t.sees('Natural-language and document authoring')",
        &format!("t.fill('Bootstrap code', '{BOOTSTRAP_CODE}')"),
        "t.click('Connect helper')",
        "t.sees('Local loopback authoring server active.')",
    ])?;

    // Browser token lives in exact-origin sessionStorage only; zero cookies anywhere.
    browser.holds(&format!(
        "sessionStorage.getItem('piglor.authoring.token') === '{BROWSER_TOKEN}' && document.cookie === ''"
    ))?;

    // Reloading the page recovers `/authoring/session` automatically using sessionStorage.
    browser.reload_by("location.reload()")?;
    browser.run(&["t.sees('Local loopback authoring server active.')"])?;
    assert!(workbench.state.seen("GET /authoring/session").len() >= 2);

    // First response includes uncontracted `llm_prose` -> rejected closed-schema, never rendered.
    // Second response is valid -> rendered strictly from AST, hostile HTML stays text.
    browser.run(&[
        "t.fill('Plain-language prompt or document text', 'Compare transit vs status quo over 420 ticks.')",
        "t.click('Generate draft')",
        "t.sees('invalid or non-closed draft bundle')",
        "t.click('Generate draft')",
        "t.sees('Structured draft review')",
        "t.sees('stripped-external-url')",
        "t.sees('1 (simulated interventions only')",
        "t.sees('<img src=x')",
    ])?;
    // Raw model prose is never shown, and hostile HTML never executes.
    browser.holds(&format!(
        "!t.text().includes('{RAW_PROSE_SENTINEL}') && document.querySelector('img') === null && window.injected === undefined"
    ))?;

    // Zero Gateway writes occur during drafting or loading into forms.
    assert!(stub.seen("POST /v1/scenario-rooms").is_empty());
    assert!(stub.seen("POST /v1/preferences").is_empty());
    assert!(stub.seen("POST /v1/option-specs").is_empty());

    // Select OptionSpec draft 2, load into forms, then save in recommended 3-step order:
    // 1. Preference -> 2. OptionSpec -> 3. Scenario Room.
    browser.run(&[
        "t.pick('OptionSpec draft to load', 'OptionSpec draft 2')",
        "t.sees('Invest in rail transit')",
        "t.click('Load draft into forms')",
        "t.sees('Nothing has been saved yet')",
    ])?;
    assert!(stub.seen("POST /v1/scenario-rooms").is_empty());

    browser.run(&[
        "t.click('Save Preference', 'Preference')",
        "t.sees('Saved as revision 1', 'Preference')",
        "t.click('Save OptionSpec', 'OptionSpec')",
        "t.sees('Saved as revision 1', 'OptionSpec')",
        "t.click('Save Scenario Room', 'Scenario Room')",
        "t.sees('Saved as revision 1', 'Scenario Room')",
    ])?;

    assert_saved_v1_payloads(&stub)?;

    // Loading OptionSpec draft 1 alone does not overwrite edits in Scenario Room.
    browser.run(&[
        "t.fill('Number of Ticks', '777', 'Scenario Room')",
        "t.pick('OptionSpec draft to load', 'OptionSpec draft 1')",
        "t.click('Load selected OptionSpec only')",
        "t.sees('Loaded OptionSpec draft 1 into the OptionSpec form')",
    ])?;
    browser.holds(
        "document.querySelector('form[aria-label=\"Scenario Room\"]')\
         .querySelectorAll('input[type=text]')[1].value === '777'",
    )?;

    assert_authoring_request_invariants(&workbench);

    // Signing out clears the browser authoring token from sessionStorage.
    // Signing out loads the page again, so wait for the new document before reading it.
    browser.reload_by("t.click('Sign out')")?;
    browser.run(&["t.sees('Sign in')"])?;
    browser.holds("sessionStorage.getItem('piglor.authoring.token') === null")?;

    browser.assert_clean(&url);
    Ok(())
}

#[test]
fn authoring_helper_hosted_disclosure_errors_and_late_read_cancellation() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let (status, mut old_room) = response("scenario-room-get")?;
    old_room["descriptor"]["max_ticks"] = json!(999);
    let room_route = format!("GET /v1/scenario-rooms/{ROOM}/revisions/1");
    stub.on(&room_route, [Reply::Held(status, old_room)]);

    let disclosure = json!({
        "vendor_id": "example-vendor",
        "endpoint_origin": "https://api.example.invalid",
        "model_id": "example-model-2026-01",
        "vendor_terms_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    });
    let workbench = MockWorkbench::start(
        stub.address,
        MockReply {
            status: 200,
            body: json!({
                "actor_entity_id": ACTOR,
                "active_provider": "hosted_http",
                "hosted_disclosure": disclosure
            }),
        },
    )?;
    workbench.state.set_draft_replies(vec![
        MockReply {
            status: 400,
            body: json!({ "code": "url-disallowed", "detail": "external link found" }),
        },
        MockReply {
            status: 429,
            body: json!({ "code": "daily-spend-cap-exceeded", "detail": "cap reached" }),
        },
        MockReply {
            status: 200,
            body: sample_draft_bundle(420),
        },
    ]);

    let directory = tempfile::tempdir()?;
    let mut browser = Browser::start(directory.path())?;
    let url = workbench.url();
    browser.open(&url)?;
    browser.run(&[
        &format!("t.fill('Your id', '{ACTOR}')"),
        "t.click('Sign in')",
        &format!("t.fill('Bootstrap code', '{BOOTSTRAP_CODE}')"),
        "t.click('Connect helper')",
        "t.sees('External hosted authoring provider active')",
        "t.sees('example-vendor')",
        "t.sees('example-model-2026-01')",
        "t.sees('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')",
    ])?;

    // Without ticking disclosure acknowledgement, drafting fails closed client-side with zero calls.
    browser.run(&[
        "t.fill('Plain-language prompt or document text', 'Draft a housing scenario.')",
        "t.click('Generate draft')",
        "t.sees('Tick the hosted provider disclosure acknowledgement')",
    ])?;
    assert!(workbench.state.seen("POST /authoring/draft").is_empty());

    // Tick acknowledgement + strict_no_urls and verify exact hosted_disclosure_ack + error diagnostics.
    browser.run(&[
        "document.querySelector('.disclosure input[type=checkbox]').click()",
        "document.querySelectorAll('.authoring-helper input[type=checkbox]')[1].click()",
        "t.click('Generate draft')",
        "t.sees('(code: url-disallowed)')",
        "t.click('Generate draft')",
        "t.sees('(code: daily-spend-cap-exceeded)')",
    ])?;
    let sent_drafts = workbench.state.seen("POST /authoring/draft");
    assert_eq!(sent_drafts.len(), 2);
    let first_body: Value = serde_json::from_str(&sent_drafts[0].body)?;
    assert_eq!(first_body["strict_no_urls"], json!(true));
    assert_eq!(first_body["hosted_disclosure_ack"], disclosure);
    assert_eq!(first_body["actor_entity_id"], json!(ACTOR));

    // Late-read cancellation: start a held revision read (999), then load generated draft (420).
    author(&mut browser)?;
    browser.run(&[
        "t.click('Generate draft')",
        "t.sees('Structured draft review')",
        "t.fill('Number of Ticks', '555', 'Scenario Room')",
        "t.pick('Start from', 'revision 1', 'Scenario Room')",
    ])?;
    stub.wait_for(&room_route, 1)?;
    browser.run(&[
        "t.click('Load draft into forms')",
        "t.sees('Nothing has been saved yet')",
    ])?;
    release(&stub, &mut browser)?;
    browser.holds(
        "document.querySelector('form[aria-label=\"Scenario Room\"]')\
         .querySelectorAll('input[type=text]')[1].value === '420'",
    )?;

    browser.assert_clean(&url);
    Ok(())
}

#[test]
fn authoring_helper_unavailable_and_air_gapped_mode_fail_closed() -> TestResult {
    // 1. Against real `pos web` (where `/authoring/*` is not mounted and returns 404).
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let mut page = signed_in(&stub)?;
    page.browser.run(&[
        "t.sees('Natural-language and document authoring')",
        &format!("t.fill('Bootstrap code', '{BOOTSTRAP_CODE}')"),
        "t.click('Connect helper')",
        "t.sees('The local authoring helper is not running on this host.')",
    ])?;
    page.browser.assert_clean(&page.url);

    // 2. Air-Gapped mode: `active_provider: "none"` shows clean Air-Gapped unavailable notice,
    //    and `active_provider: "hosted_http"` is refused client-side with zero draft calls.
    let air_stub = Stub::start()?;
    set_session_routes(&air_stub, "air-gapped")?;
    let workbench = MockWorkbench::start(
        air_stub.address,
        MockReply {
            status: 200,
            body: json!({
                "actor_entity_id": ACTOR,
                "active_provider": "none"
            }),
        },
    )?;
    let directory = tempfile::tempdir()?;
    let mut browser = Browser::start(directory.path())?;
    let url = workbench.url();
    browser.open(&url)?;
    browser.run(&[
        &format!("t.fill('Your id', '{ACTOR}')"),
        "t.click('Sign in')",
        "t.sees('Air-Gapped mode')",
        &format!("t.fill('Bootstrap code', '{BOOTSTRAP_CODE}')"),
        "t.click('Connect helper')",
        "t.sees('Unavailable (Air-Gapped — no local authoring server)')",
    ])?;

    workbench.state.set_session(
        200,
        json!({
            "actor_entity_id": ACTOR,
            "active_provider": "hosted_http",
            "hosted_disclosure": {
                "vendor_id": "v",
                "endpoint_origin": "https://api.example.invalid",
                "model_id": "m",
                "vendor_terms_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }
        }),
    );
    browser.reload_by("location.reload()")?;
    browser.run(&["t.sees('Hosted authoring is prohibited in Air-Gapped mode.')"])?;
    assert!(workbench.state.seen("POST /authoring/draft").is_empty());

    // Missing or mismatched actor_entity_id fails closed; 401 clears sessionStorage token.
    workbench.state.set_session(
        200,
        json!({
            "active_provider": "local_http"
        }),
    );
    browser.reload_by("location.reload()")?;
    browser.run(&["t.sees('Authoring helper session actor (missing) does not match')"])?;

    workbench.state.set_session(
        401,
        json!({ "code": "unauthenticated", "detail": "token expired" }),
    );
    browser.reload_by("location.reload()")?;
    browser.run(&[
        "t.sees('(code: unauthenticated)')",
        "t.sees('Connect helper')",
    ])?;
    browser.holds("sessionStorage.getItem('piglor.authoring.token') === null")?;

    browser.assert_clean(&url);
    Ok(())
}
