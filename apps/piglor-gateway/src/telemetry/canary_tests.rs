//! No request content reaches a log line or a metric, on the production
//! composition with both sinks.

#[cfg(target_os = "linux")]
mod routes;

use std::{
    fmt::Write as _,
    sync::{Mutex, PoisonError},
    time::Duration,
};

use axum::{body::Body, http::Request, http::StatusCode, Router};
use piglor_ledger::LedgerView;
use pos_core::{EntityId, PrincipalRefV1, TimelineId};
use pos_runtime::ErasureCoordinatorCompositionV1;
use pos_store::{sqlite::SqliteStore, StoreConfig};
use serde_json::{json, Value};
use tower::ServiceExt;
use ulid::Ulid;

use super::tests::{capture, fixed, series};
use crate::{
    decision_preview::tests::on_host,
    local_principal::{local_gateway, provision_local_principal, LocalPrincipalProvisionV1},
    mode_profile::{bind_test_store, test_attach_host, test_binding, GatewayModeProfileIdV1},
    operation::ACTOR_ENTITY_HEADER,
    router,
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    AppState, Gateway, GatewayOperationV1, LedgerWriteMode,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const PRINCIPAL: &str = "01JC0GATEWAYW90PR1NC1PA1A1";
const ACTOR: &str = "01JC0GATEWAYF1XTVREACT0R00";
/// A root Timeline whose identifier is the same in every run.
const TIMELINE: &str = "01JC0GATEWAYW90T1ME11NE001";
/// Every URI and body sent and every answer received, which between them name
/// each identifier a request used.
static TRANSCRIPT: Mutex<String> = Mutex::new(String::new());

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
    let mut host = open_recovered_erasure_host(
        StoreConfig::Sqlite { path },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )?;
    // A Preference is encrypted under its actor's person key.
    host.assign_test_person_key(EntityId::from_ulid(id(ACTOR)?))?;
    let mut gateway = local_gateway(
        test_attach_host(host, &binding),
        None,
        &binding,
        crate::PositiveRegistrationV1::Refused,
    )?;
    gateway.store.lift_deadlines_for_test();
    Ok(gateway)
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
    let sent = format!("{uri} {body} ");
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
    let answer = String::from_utf8_lossy(&bytes).into_owned();
    let mut transcript = TRANSCRIPT.lock().unwrap_or_else(PoisonError::into_inner);
    writeln!(transcript, "{sent}{answer}")?;
    drop(transcript);
    Ok((status, answer))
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
    let (status, _) = post(&app, "/v1/preferences", secret, &preference(secret)).await?;
    assert_eq!(status, StatusCode::CREATED);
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
