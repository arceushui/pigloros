//! No request content reaches a log line or a metric, on the production
//! composition with its workers and both sinks.

use std::{
    fmt::Write as _,
    fs,
    time::{Duration, Instant},
};

use axum::{body::Body, http::Request, http::StatusCode, Router};
use piglor_ledger::LedgerView;
use pos_core::{EntityId, PrincipalRefV1, TimelineId};
use pos_runtime::ErasureCoordinatorCompositionV1;
use pos_store::{sqlite::SqliteStore, StoreConfig};
use serde_json::{json, Value};
use tower::ServiceExt;
use ulid::Ulid;

use super::{
    sinks::{spawn_thread, start},
    tests::{capture, fixed, series, setup, SharedBuf},
};
use crate::{
    decision_preview::tests::on_host,
    local_erasure_composition::{LocalErasureDriverTaskV1, LocalErasureStartV1},
    local_principal::{local_gateway, provision_local_principal, LocalPrincipalProvisionV1},
    mode_profile::{bind_test_store, test_attach_host, test_binding, GatewayModeProfileIdV1},
    operation::ACTOR_ENTITY_HEADER,
    receipt_maintenance::{hold_action_admission, spawn_receipt_maintenance},
    router,
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    AppState, Gateway, GatewayOperationV1, LedgerWriteMode,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const PRINCIPAL: &str = "01JC0GATEWAYW90PR1NC1PA1A1";
const ACTOR: &str = "01JC0GATEWAYF1XTVREACT0R00";
/// A root Timeline whose identifier is the same in every run.
const TIMELINE: &str = "01JC0GATEWAYW90T1ME11NE001";

fn id(text: &str) -> TestResult<Ulid> {
    Ok(Ulid::from_string(text)?)
}

/// A served Gateway of `mode` over a fresh store in `directory`.
fn served(directory: &tempfile::TempDir, mode: GatewayModeProfileIdV1) -> TestResult<Gateway> {
    let path = directory.path().join("gateway.db").display().to_string();
    bind_test_store(&mut SqliteStore::open(&path)?, mode)?;
    let principal = PrincipalRefV1::try_new(id(PRINCIPAL)?.to_bytes(), "local")?;
    let provision = LocalPrincipalProvisionV1::try_new(
        &principal,
        [EntityId::from_ulid(id(ACTOR)?)],
        [
            GatewayOperationV1::CREATE_TIMELINE,
            GatewayOperationV1::APPEND_SIGNAL,
            GatewayOperationV1::READ_EVENTS,
            GatewayOperationV1::CREATE_PREFERENCE,
            GatewayOperationV1::READ_PREFERENCE,
            GatewayOperationV1::CREATE_OPTION_SPEC,
            GatewayOperationV1::READ_OPTION_SPEC,
        ],
    )?;
    provision_local_principal(&mut SqliteStore::open(&path)?, &provision)?;
    let binding = test_binding(mode, []);
    let host = open_recovered_erasure_host(
        StoreConfig::Sqlite { path },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )?;
    Ok(local_gateway(
        test_attach_host(host, &binding),
        None,
        &binding,
    )?)
}

fn app_of(gateway: &Gateway) -> Router {
    router(AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    })
}

/// The answer to a request with the fixture actor's headers and `headers`.
async fn send(
    app: &Router,
    (method, uri): (&str, &str),
    headers: &[(&str, &str)],
    body: String,
) -> TestResult<(StatusCode, String)> {
    let mut builder = Request::builder()
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header(ACTOR_ENTITY_HEADER, ACTOR)
        .method(method)
        .uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let response = app.clone().oneshot(builder.body(Body::from(body))?).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await?;
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

/// The answer to a POST of `body` to `uri` under the idempotency key `key`.
async fn post(
    app: &Router,
    uri: &str,
    key: &str,
    body: &Value,
) -> TestResult<(StatusCode, String)> {
    let headers = [("idempotency-key", key)];
    send(app, ("POST", uri), &headers, body.to_string()).await
}

fn signal(subject: &str) -> Value {
    json!({"entity_id": ACTOR, "dimension": "trust", "value": 0.5, "subject": subject})
}

fn preference(dimension: &str) -> Value {
    let mut body = json!({"schema_version": 1});
    body["weights"] = json!([{"dimension": dimension, "weight_micro": 1}]);
    body
}

fn option_spec(first: &str, second: &str, label: &str, tag: &str) -> Value {
    let option = |key: &str| json!({"key": key, "label": label, "tags": [tag]});
    let mut body = json!({"schema_version": 1});
    body["options"] = json!([option(first), option(second)]);
    body
}

/// The unpadded standard Base64 of `bytes`.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut word = [0; 4];
        word[1..=chunk.len()].copy_from_slice(chunk);
        let value = u32::from_be_bytes(word);
        for place in 0..=chunk.len() {
            let sextet = (value >> (18 - 6 * place)) & 63;
            text.push(char::from(ALPHABET[sextet as usize]));
        }
    }
    text
}

/// Check that `output` holds `secret` in none of its forms.
fn assert_absent(output: &str, secret: &[u8]) {
    let hex = secret.iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").ok();
        hex
    });
    let lower = output.to_ascii_lowercase();
    let clear = String::from_utf8_lossy(secret).to_ascii_lowercase();
    assert!(!lower.contains(&clear), "{clear} in {output}");
    assert!(!lower.contains(&hex), "{hex} in {output}");
    assert!(!output.contains(&base64(secret)), "{clear} in {output}");
}

/// The `id` member of a resource answer.
fn created_id(answer: &str) -> TestResult<String> {
    let body: Value = serde_json::from_str(answer)?;
    Ok(body["id"].as_str().ok_or("a created id")?.to_owned())
}

#[test]
fn the_base64_of_the_check_matches_the_standard_alphabet() {
    assert_eq!(base64(b"any carnal pleasure"), "YW55IGNhcm5hbCBwbGVhc3VyZQ");
}

/// Wait until `log` holds `text`.
async fn await_text(log: &SharedBuf, text: &str) -> bool {
    let waiting = Instant::now();
    while !log.text().contains(text) && waiting.elapsed() < Duration::from_secs(30) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    log.text().contains(text)
}

const CANARIES: [&str; 12] = [
    "canary-timeline-name",
    "canary-signal-subject",
    "canary_preference_dimension",
    "canary-option-label",
    "canary-option-tag",
    "canary-idempotency-key",
    "canary-password",
    "canary-header",
    "canary-query",
    "canary-path",
    "canary-broken-json",
    "canary-prediction-title",
];

/// Write one canary of each stored content kind and read it back; returns
/// the signals route of the new Timeline and the created identifiers.
async fn stored_canaries(app: &Router) -> TestResult<(String, [String; 3])> {
    let [name, subject, dimension, label, tag, key, ..] = CANARIES;
    let (status, timeline) = post(app, "/v1/timelines", key, &json!({"name": name})).await?;
    assert_eq!(status, StatusCode::CREATED, "{timeline}");
    assert!(timeline.contains(name));
    let timeline = created_id(&timeline)?;
    let events = format!("/v1/timelines/{timeline}/events");
    let signals = format!("/v1/timelines/{timeline}/signals");
    let (status, answer) = post(app, &signals, key, &signal(subject)).await?;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let (status, stored) = send(app, ("GET", &events), &[], String::new()).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(stored.contains(subject), "{stored}");
    let (status, weights) = post(app, "/v1/preferences", key, &preference(dimension)).await?;
    assert_eq!(status, StatusCode::CREATED, "{weights}");
    assert!(weights.contains(dimension));
    let options = option_spec("coast", "city", label, tag);
    let (status, spec) = post(app, "/v1/option-specs", label, &options).await?;
    assert_eq!(status, StatusCode::CREATED, "{spec}");
    assert!(spec.contains(label) && spec.contains(tag));
    let ids = [timeline, created_id(&weights)?, created_id(&spec)?];
    Ok((signals, ids))
}

/// Requests the Gateway refuses, each carrying canaries.
async fn refused_canaries(app: &Router) -> TestResult {
    let [.., label, tag, _, password, header, query, path, broken, title] = CANARIES;
    let duplicate = option_spec("coast", "coast", label, tag);
    let (status, _) = post(app, "/v1/option-specs", path, &duplicate).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let prediction = json!({"title": title, "statement": title});
    let (status, _) = post(app, "/v1/ledger/predictions", title, &prediction).await?;
    assert!(status.is_client_error());
    let truncated = format!("{{\"name\":\"{broken}");
    let (status, _) = send(app, ("POST", "/v1/timelines"), &[], truncated).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let secrets = [
        ("authorization", password),
        ("cookie", header),
        ("x-canary", header),
    ];
    let uri = format!("/v1/timelines/{path}/events?password={query}");
    let (status, _) = send(app, ("GET", &uri), &secrets, String::new()).await?;
    assert!(status.is_client_error());
    let uri = format!("/v1/{path}?password={query}");
    let (status, _) = send(app, ("POST", &uri), &secrets, String::new()).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn no_content_reaches_a_line_or_a_metric() -> TestResult {
    let directory = tempfile::tempdir()?;
    let gateway = served(&directory, GatewayModeProfileIdV1::Local)?;
    let log = SharedBuf::default();
    let file = directory.path().join("metrics");
    let sinks = start(
        &gateway.telemetry,
        setup(Ok(Box::new(log.clone())), &file, (1_024, spawn_thread)),
    );
    let held = hold_action_admission(&gateway);
    let maintenance = spawn_receipt_maintenance(&gateway, held);
    let driver = LocalErasureDriverTaskV1::spawn(&gateway, LocalErasureStartV1::default());
    #[cfg(target_os = "linux")]
    let worker =
        crate::counterfactual_service::start(&gateway, false, std::sync::Arc::default()).await?;
    let app = app_of(&gateway);
    let (signals, created) = stored_canaries(&app).await?;
    refused_canaries(&app).await?;

    // A store failure, after the workers ran and stopped.
    assert!(await_text(&log, "receipt maintenance: state=ready").await);
    #[cfg(target_os = "linux")]
    worker.stop().await;
    driver.stop().await;
    maintenance.stop().await;
    gateway.shutdown().await?;
    let [_, subject, ..] = CANARIES;
    let (status, _) = post(&app, &signals, subject, &signal(subject)).await?;
    assert!(status.is_client_error() || status.is_server_error());
    sinks.stop();

    let lines = log.text();
    let metrics = fs::read_to_string(&file)?;
    assert!(lines.contains("event=request") && lines.contains("event=task"));
    assert!(
        metrics.contains("piglor_commit_seconds_count 4\n"),
        "{metrics}"
    );
    let fixed_ids = [PRINCIPAL.to_owned(), ACTOR.to_owned()];
    for output in [&lines, &metrics] {
        for canary in CANARIES {
            assert_absent(output, canary.as_bytes());
        }
        for used in fixed_ids.iter().chain(&created) {
            assert_absent(output, used.as_bytes());
        }
        assert_absent(output, &gateway.telemetry.0.key);
    }
    drop(app);
    drop(gateway);
    Ok(())
}

/// The lines and series of one run of `mode` whose every content is
/// `secret`, with the clock, the identifiers in paths and the digest key
/// fixed.
async fn paired_run(
    mode: GatewayModeProfileIdV1,
    secret: &str,
) -> TestResult<(Vec<String>, String)> {
    let directory = tempfile::tempdir()?;
    let mut gateway = served(&directory, mode)?;
    let telemetry = fixed(|_| Duration::ZERO);
    let mut lines = capture(&telemetry);
    gateway.telemetry = telemetry.clone();
    let timeline = TimelineId::from_ulid(id(TIMELINE)?);
    let owner = EntityId::from_ulid(id(ACTOR)?);
    let name = secret.to_owned();
    on_host(&gateway, move |host| {
        host.command_sender()
            .and_then(|mut commands| commands.create_owned_root_with_id(timeline, &name, owner))
            .map(drop)
            .map_err(|error| format!("{error:?}"))
    })
    .await?;
    let app = app_of(&gateway);
    let signals = format!("/v1/timelines/{TIMELINE}/signals");
    post(&app, "/v1/timelines", secret, &json!({"name": secret})).await?;
    post(&app, &signals, secret, &signal(secret)).await?;
    post(&app, "/v1/preferences", secret, &preference(secret)).await?;
    let truncated = format!("{{\"name\":\"{secret}");
    send(&app, ("POST", "/v1/timelines"), &[], truncated).await?;
    let secrets = [("authorization", secret)];
    let uri = format!("/v1/timelines/{secret}/events?password={secret}");
    send(&app, ("GET", &uri), &secrets, String::new()).await?;
    let uri = format!("/v1/{secret}");
    send(&app, ("GET", &uri), &secrets, String::new()).await?;
    gateway.shutdown().await?;
    post(&app, &signals, secret, &signal(secret)).await?;
    drop(app);
    drop(gateway);
    Ok((lines.take(), series(&telemetry)))
}

#[tokio::test]
async fn different_secrets_leave_the_same_lines_and_series() -> TestResult {
    for mode in [
        GatewayModeProfileIdV1::Local,
        GatewayModeProfileIdV1::AirGapped,
    ] {
        let short = paired_run(mode, "s").await?;
        let long = paired_run(mode, "a_much_longer_secret_of_other_text").await?;
        assert!(short.0.len() >= 6, "{:?}", short.0);
        assert_eq!(short, long);
    }
    Ok(())
}
