//! End-to-end Gateway v1 authoring verification for all curated starter worlds
//! in Local mode plus offline binding parity against the Air-Gapped contract
//! snapshots.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

/// Fixture consent seeding helper shared with Gateway conformance tests.
#[path = "../../pos-gateway-conformance-adapter/src/subject/grant_fixture.rs"]
pub mod grant_fixture;

use std::{
    collections::BTreeSet,
    error::Error,
    fs,
    net::{Ipv4Addr, SocketAddr},
    process::Command,
    sync::{Arc, Mutex},
};

use axum::{
    body::{to_bytes, Body},
    extract::Request,
    http::{header, Method, StatusCode},
    middleware::map_request,
    Router,
};
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::TokioExecutor,
};
use piglor_gateway::{
    local_principal::{
        local_gateway, provision_on_host, LocalConsentDraftV1, LocalConsentGrantDraftV1,
        LocalPrincipalProvisionV1,
    },
    mode_profile::{
        bind_gateway_mode_v1, GatewayModeBindingV1, GatewayModeProfileIdV1,
        GatewayServeCompositionV1,
    },
    router_for_addr,
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    AppState, LedgerWriteMode, PositiveRegistrationV1,
};
use piglor_ledger::LedgerView;
use pos_core::EntityId;
use pos_runtime::{ErasureCoordinatorCompositionV1, ErasureExecutionHostV1};
use pos_store::StoreConfig;
use serde_json::Value;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const ACTOR: &str = "01JC0GATEWAYF1XTVREACT0R00";
const GOVERNANCE: &str = "01JC0GATEWAYW90G0VERNANCE1";
const PRINCIPAL_ID: &str = "01JC0GATEWAYW90PR1NC1PA1A1";
const AIR_GAPPED_SESSION_EXAMPLE: &str =
    include_str!("../../../contracts/gateway/v1/examples/session-air-gapped.json");
const AIR_GAPPED_CONTEXT_EXAMPLE: &str =
    include_str!("../../../contracts/gateway/v1/examples/authoring-context-air-gapped.json");

fn setup_document() -> String {
    format!(
        r#"principal_id = "{PRINCIPAL_ID}"
trust_domain = "local"
governance_record_id = "{GOVERNANCE}"
actor_entity_ids = ["{ACTOR}"]
operations = [
  "session.read",
  "scenario-room.create",
  "scenario-room.read",
  "preference.create",
  "preference.read",
  "option-spec.create",
  "option-spec.read",
]

[consent]
subject_entity_id = "{ACTOR}"
grantee_entity_id = "{ACTOR}"

[[consent.grants]]
purpose = "operation"
data_categories = ["scenario-room", "scenario-room.revision", "preference", "option-spec"]
export_permitted = true
fork_permitted = true
"#
    )
}

fn open_host(store: &str) -> TestResult<ErasureExecutionHostV1> {
    let mut host = open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: store.to_owned(),
        },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )?;
    host.assign_test_person_key(EntityId::from_ulid(ACTOR.parse()?))?;
    Ok(host)
}

fn bind_mode(
    host: &mut ErasureExecutionHostV1,
    mode: GatewayModeProfileIdV1,
) -> TestResult<GatewayModeBindingV1> {
    Ok(bind_gateway_mode_v1(
        mode,
        GatewayServeCompositionV1 {
            tcp_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            owntracks_owner_key: None,
            fork_admission_socket: None,
            ledger_source: None,
            network_grants: BTreeSet::new(),
            listed_hosts: BTreeSet::new(),
        },
        host,
    )?)
}

fn provision(store: &str, mode: GatewayModeProfileIdV1) -> TestResult {
    let document = setup_document();
    bind_mode(&mut open_host(store)?, mode)?;
    let parsed = LocalPrincipalProvisionV1::from_toml(&document)?;
    provision_on_host(&mut open_host(store)?, &parsed)?;
    let actor = EntityId::from_ulid(ACTOR.parse()?);
    let draft = LocalConsentDraftV1 {
        subject: actor,
        grantee: actor,
        grants: vec![LocalConsentGrantDraftV1 {
            purpose: "operation".to_owned(),
            data_categories: vec![
                "scenario-room".to_owned(),
                "scenario-room.revision".to_owned(),
                "preference".to_owned(),
                "option-spec".to_owned(),
            ],
            export_permitted: true,
            fork_permitted: true,
        }],
    };
    grant_fixture::record_consent_grants(store, &draft).ok_or("consents were not recorded")?;
    provision_on_host(&mut open_host(store)?, &parsed)?;
    Ok(())
}

struct RunningGateway {
    address: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    runtime: tokio::runtime::Runtime,
}

impl RunningGateway {
    fn start(store: &str, mode: GatewayModeProfileIdV1) -> TestResult<Self> {
        let mut host = open_host(store)?;
        let binding = bind_mode(&mut host, mode)?;
        let runtime = tokio::runtime::Runtime::new()?;
        let listener = runtime.block_on(tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))?;
        let address = listener.local_addr()?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let app: Router = {
            let _guard = runtime.enter();
            let routes = router_for_addr(
                address,
                AppState {
                    gateway: local_gateway(host, None, &binding, PositiveRegistrationV1::Refused)?,
                    ledger_view: LedgerView::default(),
                    ledger_write: LedgerWriteMode::Disabled,
                },
                &BTreeSet::new(),
            );
            let seen_clone = Arc::clone(&seen);
            routes.layer(map_request(move |request: Request| {
                if let Ok(mut log) = seen_clone.lock() {
                    log.push(format!("{} {}", request.method(), request.uri().path()));
                }
                std::future::ready(request)
            }))
        };
        runtime.spawn(async move { axum::serve(listener, app).await });
        Ok(Self {
            address,
            seen,
            runtime,
        })
    }

    fn take_seen(&self) -> Vec<String> {
        self.seen
            .lock()
            .map(|mut log| std::mem::take(&mut *log))
            .unwrap_or_default()
    }

    fn call(
        &self,
        method: Method,
        path: &str,
        idempotency_key: Option<&str>,
        body: Option<&Value>,
    ) -> TestResult<(StatusCode, Value)> {
        let client: Client<HttpConnector, Body> =
            Client::builder(TokioExecutor::new()).build(HttpConnector::new());
        let uri = format!("http://{}{path}", self.address);
        let mut builder = axum::http::Request::builder()
            .method(method)
            .uri(&uri)
            .header(header::HOST, self.address.to_string())
            .header("x-piglor-actor-entity", ACTOR);
        if let Some(key) = idempotency_key {
            builder = builder.header("idempotency-key", key);
        }
        let payload = match body {
            Some(json_body) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(json_body)?)
            }
            None => Body::empty(),
        };
        let request = builder.body(payload)?;
        self.runtime.block_on(async move {
            let response = client.request(request).await?;
            let status = response.status();
            let bytes = to_bytes(Body::new(response.into_body()), 1_048_576).await?;
            let json: Value = serde_json::from_slice(&bytes)?;
            Ok((status, json))
        })
    }
}

fn verify_all_starter_worlds_against_gateway(mode: GatewayModeProfileIdV1) -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = dir.path().join("store.sqlite");
    let store_str = store.to_str().ok_or("UTF-8 store path")?;
    provision(store_str, mode)?;
    let gateway = RunningGateway::start(store_str, mode)?;

    // Read live Session and AuthoringContext over public read-only Gateway v1 routes.
    let (status, session) = gateway.call(Method::GET, "/v1/session", None, None)?;
    assert_eq!(status, StatusCode::OK, "session: {session}");
    let (status, context) = gateway.call(Method::GET, "/v1/authoring-context", None, None)?;
    assert_eq!(status, StatusCode::OK, "context: {context}");
    let expected_mode = match mode {
        GatewayModeProfileIdV1::Local => "local",
        GatewayModeProfileIdV1::AirGapped => "air-gapped",
    };
    assert_eq!(session["mode_profile"]["mode"], expected_mode);
    assert_eq!(context["mode_profile"]["mode"], expected_mode);

    let session_file = dir.path().join("session.json");
    let context_file = dir.path().join("context.json");
    fs::write(&session_file, serde_json::to_vec(&session)?)?;
    fs::write(&context_file, serde_json::to_vec(&context)?)?;
    let session_arg = session_file.to_str().ok_or("UTF-8 session path")?;
    let context_arg = context_file.to_str().ok_or("UTF-8 context path")?;

    let list_out = Command::new(env!("CARGO_BIN_EXE_pos"))
        .args(["starter-worlds", "list", "--json"])
        .output()?;
    assert!(list_out.status.success());
    let gallery: Value = serde_json::from_slice(&list_out.stdout)?;
    let templates = gallery.as_array().ok_or("gallery array")?;
    assert_eq!(templates.len(), 4);

    // Clear seen log before binding to prove `pos starter-worlds bind` performs zero Gateway calls.
    gateway.take_seen();

    for (idx, item) in templates.iter().enumerate() {
        let template_id = item["template_id"].as_str().ok_or("template_id")?;
        let digest = item["template_digest"].as_str().ok_or("template_digest")?;

        let bind_out = Command::new(env!("CARGO_BIN_EXE_pos"))
            .args([
                "starter-worlds",
                "bind",
                template_id,
                "--session",
                session_arg,
                "--context",
                context_arg,
            ])
            .output()?;
        assert!(
            bind_out.status.success(),
            "bind {template_id} failed: {}",
            String::from_utf8_lossy(&bind_out.stderr)
        );
        assert!(
            gateway.take_seen().is_empty(),
            "bind must not contact the Gateway"
        );

        let bundle: Value = serde_json::from_slice(&bind_out.stdout)?;
        assert_eq!(bundle["source_kind"], "starter-template");
        assert_eq!(bundle["template_digest"], digest);

        // Explicit commit strictly through standard public Gateway v1 POST routes with fresh Idempotency-Keys.
        let pref_key = format!("starter-{idx}-pref");
        let (status, pref) = gateway.call(
            Method::POST,
            "/v1/preferences",
            Some(&pref_key),
            Some(&bundle["preference_draft"]),
        )?;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{template_id} preference: {pref}"
        );

        let option_specs = bundle["option_spec_drafts"]
            .as_array()
            .ok_or("option_spec_drafts")?;
        for (opt_idx, opt_draft) in option_specs.iter().enumerate() {
            let opt_key = format!("starter-{idx}-opt-{opt_idx}");
            let (status, opt) = gateway.call(
                Method::POST,
                "/v1/option-specs",
                Some(&opt_key),
                Some(opt_draft),
            )?;
            assert_eq!(
                status,
                StatusCode::CREATED,
                "{template_id} option_spec: {opt}"
            );
        }

        let room_key = format!("starter-{idx}-room");
        let (status, room) = gateway.call(
            Method::POST,
            "/v1/scenario-rooms",
            Some(&room_key),
            Some(&bundle["scenario_room_draft"]),
        )?;
        assert_eq!(status, StatusCode::CREATED, "{template_id} room: {room}");
        assert_eq!(room["provenance"]["origin"], "principal-authored");
        assert_eq!(
            room["descriptor"]["plugins"].as_array().map(Vec::len),
            Some(4)
        );

        // Verify read-back of the committed room revision.
        let room_id = room["id"].as_str().ok_or("room id")?;
        let (status, fetched) = gateway.call(
            Method::GET,
            &format!("/v1/scenario-rooms/{room_id}/revisions/1"),
            None,
            None,
        )?;
        assert_eq!(status, StatusCode::OK, "{template_id} read room: {fetched}");
        assert_eq!(fetched["id"], room["id"]);
        gateway.take_seen();
    }
    Ok(())
}

#[test]
fn all_curated_starter_worlds_commit_via_gateway_v1_in_local_mode() -> TestResult {
    verify_all_starter_worlds_against_gateway(GatewayModeProfileIdV1::Local)
}

#[test]
fn all_curated_starter_worlds_bind_offline_against_air_gapped_contract_examples() -> TestResult {
    let dir = tempfile::tempdir()?;
    let session_example: Value = serde_json::from_str(AIR_GAPPED_SESSION_EXAMPLE)?;
    let context_example: Value = serde_json::from_str(AIR_GAPPED_CONTEXT_EXAMPLE)?;
    let mut session_body = session_example["response"]["body"].clone();
    let context_body = &context_example["response"]["body"];
    assert_eq!(session_body["mode_profile"]["mode"], "air-gapped");
    assert_eq!(context_body["mode_profile"]["mode"], "air-gapped");

    let session_file = dir.path().join("air-gapped-session.json");
    let context_file = dir.path().join("air-gapped-context.json");
    fs::write(&session_file, serde_json::to_vec(&session_body)?)?;
    fs::write(&context_file, serde_json::to_vec(context_body)?)?;
    let session_arg = session_file.to_str().ok_or("UTF-8 session path")?;
    let context_arg = context_file.to_str().ok_or("UTF-8 context path")?;

    // Unconsented Air-Gapped session fails closed with missing-consent.
    let refused = Command::new(env!("CARGO_BIN_EXE_pos"))
        .args([
            "starter-worlds",
            "bind",
            "housing-zoning-reform",
            "--session",
            session_arg,
            "--context",
            context_arg,
        ])
        .output()?;
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("missing-consent"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );

    // With an active granted consent in the Air-Gapped session, all 4 starter worlds bind offline.
    session_body["consents"] = serde_json::json!([
        {
            "consent_ref": "01JC0GATEWAYW90C0NSENT0001",
            "state": "granted",
            "export_permitted": true
        }
    ]);
    fs::write(&session_file, serde_json::to_vec(&session_body)?)?;

    let list_out = Command::new(env!("CARGO_BIN_EXE_pos"))
        .args(["starter-worlds", "list", "--json"])
        .output()?;
    assert!(list_out.status.success());
    let gallery: Value = serde_json::from_slice(&list_out.stdout)?;
    let templates = gallery.as_array().ok_or("gallery array")?;
    assert_eq!(templates.len(), 4);

    for item in templates {
        let template_id = item["template_id"].as_str().ok_or("template_id")?;
        let digest = item["template_digest"].as_str().ok_or("template_digest")?;
        let bind_out = Command::new(env!("CARGO_BIN_EXE_pos"))
            .args([
                "starter-worlds",
                "bind",
                template_id,
                "--session",
                session_arg,
                "--context",
                context_arg,
            ])
            .output()?;
        assert!(
            bind_out.status.success(),
            "air-gapped bind {template_id} failed: {}",
            String::from_utf8_lossy(&bind_out.stderr)
        );
        let bundle: Value = serde_json::from_slice(&bind_out.stdout)?;
        assert_eq!(bundle["source_kind"], "starter-template");
        assert_eq!(bundle["template_digest"], digest);
        assert_eq!(
            bundle["scenario_room_draft"]["descriptor"]["governance_ref"],
            context_body["governance_record_id"]
        );
    }
    Ok(())
}
