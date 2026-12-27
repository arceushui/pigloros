//! Canaries sent to every `POST` route on production compositions that share
//! one telemetry and its sinks.
//!
//! Every canary starts with `canary`, so checking that one word in clear, hex
//! and Base64 covers each of them.

use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{http::StatusCode, Router};
use piglor_ledger::LedgerView;
use pos_core::{
    ConsentGrantPolicyV1, EntityId, ErasureRecoveryLimitsV1, EventStore,
    GeoLocationAdmissionFenceV1, OwnTracksEnrollmentRequestV1, OwnTracksEnrollmentStore,
    PrincipalRefV1,
};
use pos_plugin_ledger::TomlLedgerStore;
use pos_runtime::ErasureExecutionHostV1;
use pos_store::{memory::MemoryStore, StoreConfig};
use serde_json::{json, Value};

use super::{app_of, id, post, preference, send, signal, TestResult, ACTOR, PRINCIPAL};
use crate::{
    authorization::test_authorization_for,
    counterfactual_routes::tests::Installed,
    decision_preview::{
        route::tests::body_of,
        tests::{on_host, seam, seed, served_granting, Served},
    },
    executor::counterfactual::{
        admission::tests::{installed_for, record_factual},
        records::RoomRevisionRefV1,
    },
    gateway_with_erasure_host_and_authorization,
    local_erasure_composition::{
        tests::{erasure_world_provisioned, World},
        LocalErasureDriverTaskV1, LocalErasureServeV1,
    },
    local_erasure_signing_fixture::SIGNER_SEED,
    local_principal::{
        local_gateway, LocalConsentDraftV1, LocalConsentGrantDraftV1, LocalPrincipalProvisionV1,
    },
    mode_profile::{test_attach_host, test_binding, GatewayModeProfileIdV1},
    receipt_maintenance::{hold_action_admission, spawn_receipt_maintenance},
    router, router_for_addr,
    simulated_action::test_seam::SeamActionCatalogueV1,
    telemetry::{
        sinks::{spawn_thread, start},
        tests::{assert_commits, commits, series, setup, SharedBuf, COMMITS_PER_POST},
        TelemetryV1,
    },
    AppState, Gateway, GatewayOperationV1, LedgerGateway, LedgerWriteMode,
};

const GOVERNANCE: &str = "01JC0GATEWAYW90G0VERN00001";
/// The World body of the preview actions.
const PREVIEW_BODY: &str = "01JC0GATEWAYW90B0DY0000001";
/// The World body of the Timeline actions.
const WORLD_BODY: &str = "01J38AE3E964B9281A2ADF6FDB";
const PREVIEW_ACTIONS: &str = "/v1/decision-previews/{preview_id}/actions";
const PREVIEW_FORKS: &str = "/v1/decision-previews/{preview_id}/forks";
const PREVIEW_ENSEMBLES: &str = "/v1/decision-previews/{preview_id}/ensembles";
const OWNTRACKS_HANDLE: [u8; 32] = [0; 32];
const OWNTRACKS_SECRET: [u8; 32] = [0xC7; 32];
const OWNTRACKS_OWNER_KEY: [u8; 32] = [0x5B; 32];
/// The location an `OwnTracks` report carries.
const LOCATION: [&str; 2] = ["48.8583701", "2.2944813"];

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

#[test]
fn the_base64_of_the_check_matches_the_standard_alphabet() {
    assert_eq!(base64(b"any carnal pleasure"), "YW55IGNhcm5hbCBwbGVhc3VyZQ");
}

/// The member `name` of an answer.
fn member(answer: &str, name: &str) -> TestResult<String> {
    let body: Value = serde_json::from_str(answer)?;
    Ok(body[name].as_str().ok_or("a named member")?.to_owned())
}

/// POST `body` to `uri` under `key`, require `status` and the committing
/// writes of `route`, and give the answer.
async fn accepted(
    (gateway, app): (&Gateway, &Router),
    (uri, route): (&str, &str),
    key: &str,
    body: &Value,
    status: StatusCode,
) -> TestResult<String> {
    let before = commits(gateway);
    let (answered, answer) = post(app, uri, key, body).await?;
    assert_eq!(answered, status, "{route}: {answer}");
    assert_commits(gateway, route, before);
    Ok(answer)
}

/// GET `uri` and require the answer to hold `canary`, which was stored.
async fn assert_stored(app: &Router, uri: &str, canary: &str) -> TestResult {
    let (status, answer) = send(app, ("GET", uri), &[], String::new()).await?;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(answer.contains(canary), "{answer}");
    Ok(())
}

/// A Gateway composed with the Local erasure authority, as `serve` composes
/// it; the world holds its store.
struct Home {
    world: World,
    gateway: Gateway,
    driver: LocalErasureDriverTaskV1,
}

fn home_provision() -> TestResult<LocalPrincipalProvisionV1> {
    let actor = EntityId::from_ulid(id(ACTOR)?);
    let consent = LocalConsentDraftV1 {
        subject: actor,
        grantee: actor,
        grants: vec![LocalConsentGrantDraftV1 {
            purpose: "operation".to_owned(),
            data_categories: vec!["export".to_owned()],
            export_permitted: true,
            fork_permitted: false,
        }],
    };
    Ok(LocalPrincipalProvisionV1::try_new_provisioned(
        &PrincipalRefV1::try_new(id(PRINCIPAL)?.to_bytes(), "local")?,
        [actor],
        [
            GatewayOperationV1::CREATE_TIMELINE,
            GatewayOperationV1::APPEND_SIGNAL,
            GatewayOperationV1::READ_EVENTS,
            GatewayOperationV1::CREATE_PREFERENCE,
            GatewayOperationV1::READ_PREFERENCE,
            GatewayOperationV1::CREATE_OPTION_SPEC,
            GatewayOperationV1::READ_OPTION_SPEC,
            GatewayOperationV1::CREATE_PREDICTION,
            GatewayOperationV1::CREATE_SCENARIO_ROOM,
            GatewayOperationV1::DERIVE_SCENARIO_ROOM,
            GatewayOperationV1::READ_SCENARIO_ROOM,
            GatewayOperationV1::CREATE_EXPORT,
            GatewayOperationV1::READ_EXPORT,
            GatewayOperationV1::REQUEST_ERASURE,
            GatewayOperationV1::READ_ERASURE,
            GatewayOperationV1::READ_SESSION,
            GatewayOperationV1::REVOKE_CONSENT,
        ],
        Some(&consent),
        Some(EntityId::from_ulid(id(GOVERNANCE)?)),
    )?)
}

/// The home Gateway, logging to `telemetry`.
fn home(telemetry: &TelemetryV1) -> TestResult<Home> {
    let world = erasure_world_provisioned(&home_provision()?, GatewayModeProfileIdV1::Local)?;
    let credentials = world.credentials("credentials", &SIGNER_SEED, &[])?;
    let erasure = LocalErasureServeV1::for_serve(Some(world.inputs(&credentials)))?;
    let binding = test_binding(GatewayModeProfileIdV1::Local, []);
    let opened = ErasureExecutionHostV1::open_with_authority(
        StoreConfig::Sqlite {
            path: world.fixture.path.clone(),
        },
        erasure.composition(),
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    let mut host = test_attach_host(opened, &binding);
    let started = erasure.start(&mut host);
    let mut gateway = local_gateway(host, None, &binding)?;
    gateway.telemetry = telemetry.clone();
    let driver = LocalErasureDriverTaskV1::spawn(&gateway, started);
    Ok(Home {
        world,
        gateway,
        driver,
    })
}

/// The router of `gateway` with a Prediction Ledger writing to `ledger`.
fn app_with_ledger(gateway: &Gateway, ledger: &Path) -> Router {
    let store = TomlLedgerStore::new(ledger.to_path_buf());
    router(AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Ready(LedgerGateway::new(Box::new(store))),
    })
}

/// One canary of a Timeline, a Signal, a Preference and an `OptionSpec`, read
/// back; returns the signals route and the created identifiers.
async fn stored_canaries(served: (&Gateway, &Router)) -> TestResult<(String, Vec<String>)> {
    let (_, app) = served;
    let timeline = accepted(
        served,
        ("/v1/timelines", "/v1/timelines"),
        "canary-idempotency-key",
        &json!({"name": "canary-timeline-name"}),
        StatusCode::CREATED,
    )
    .await?;
    let timeline = member(&timeline, "id")?;
    let signals = format!("/v1/timelines/{timeline}/signals");
    accepted(
        served,
        (&signals, "/v1/timelines/{timeline_id}/signals"),
        "canary-signal-key",
        &signal("canary-signal-subject"),
        StatusCode::CREATED,
    )
    .await?;
    let events = format!("/v1/timelines/{timeline}/events");
    assert_stored(app, &events, "canary-signal-subject").await?;
    let weights = accepted(
        served,
        ("/v1/preferences", "/v1/preferences"),
        "canary-preference-key",
        &preference("canary_preference_dimension"),
        StatusCode::CREATED,
    )
    .await?;
    assert!(weights.contains("canary_preference_dimension"));
    let spec = accepted(
        served,
        ("/v1/option-specs", "/v1/option-specs"),
        "canary-option-key",
        &option_spec("coast", "city"),
        StatusCode::CREATED,
    )
    .await?;
    assert!(spec.contains("canary-option-label") && spec.contains("canary-option-tag"));
    let ids = vec![timeline, member(&weights, "id")?, member(&spec, "id")?];
    Ok((signals, ids))
}

fn option_spec(first: &str, second: &str) -> Value {
    let option = |key: &str| json!({"key": key, "label": "canary-option-label", "tags": ["canary-option-tag"]});
    let mut body = json!({"schema_version": 1});
    body["options"] = json!([option(first), option(second)]);
    body
}

/// A Prediction Ledger entry, which the ledger at `ledger` stores.
async fn prediction_canaries(served: (&Gateway, &Router), ledger: &Path) -> TestResult {
    let prediction = json!({
        "title": "canary-prediction-title",
        "statement": "canary-prediction-statement",
        "predicted_outcome": "canary-prediction-outcome",
        "confidence": 0.75,
        "made_at": "2026-07-26T12:00:00Z",
        "resolve_by": "2026-08-01",
        "osf_link": "https://osf.io/canary-osf",
    });
    let route = "/v1/ledger/predictions";
    accepted(
        served,
        (route, route),
        "canary-prediction-key",
        &prediction,
        StatusCode::CREATED,
    )
    .await?;
    let mut stored = String::new();
    for entry in fs::read_dir(ledger.join("predictions"))? {
        stored.push_str(&fs::read_to_string(entry?.path())?);
    }
    assert!(stored.contains("canary-prediction-title"), "{stored}");
    Ok(())
}

/// A Scenario Room and its next revision under `consent`; returns its
/// identifier.
async fn room_canaries(served: (&Gateway, &Router), consent: &str) -> TestResult<String> {
    let example: Value = serde_json::from_str(include_str!(
        "../../../../../contracts/gateway/v1/compatibility/examples/scenario-room-create.json"
    ))?;
    let mut create = example["request"]["body"].clone();
    create["descriptor"]["privacy_export_ref"] = json!(consent);
    create["descriptor"]["initial_conditions"][0]["dimension"] = json!("canary_room_dimension");
    let mut descriptor = create["descriptor"].clone();
    let created = accepted(
        served,
        ("/v1/scenario-rooms", "/v1/scenario-rooms"),
        "canary-room-key",
        &create,
        StatusCode::CREATED,
    )
    .await?;
    let room = member(&created, "id")?;
    descriptor["initial_conditions"][0]["dimension"] = json!("canary_derived_dimension");
    let revisions = format!("/v1/scenario-rooms/{room}/revisions");
    accepted(
        served,
        (&revisions, "/v1/scenario-rooms/{room_id}/revisions"),
        "canary-derive-key",
        &json!({"parent_revision": 1, "descriptor": descriptor}),
        StatusCode::CREATED,
    )
    .await?;
    let derived = format!("{revisions}/2");
    assert_stored(served.1, &derived, "canary_derived_dimension").await?;
    Ok(room)
}

/// An export, the revocation of `consent` and, last, an erasure; returns
/// their identifiers.
async fn subject_canaries(served: (&Gateway, &Router), consent: &str) -> TestResult<[String; 2]> {
    let export = json!({
        "schema_version": 1,
        "include": ["events"],
        "external_copy_acknowledged": true,
    });
    let exported = accepted(
        served,
        ("/v1/me/exports", "/v1/me/exports"),
        "canary-export-key",
        &export,
        StatusCode::ACCEPTED,
    )
    .await?;
    let route = "/v1/me/consent-revocations";
    accepted(
        served,
        (route, route),
        "canary-revocation-key",
        &json!({"consent_ref": consent}),
        StatusCode::CREATED,
    )
    .await?;
    let erased = accepted(
        served,
        ("/v1/me/erasures", "/v1/me/erasures"),
        "canary-erasure-key",
        &json!({"scope": "private-subject-data", "impact_acknowledged": true}),
        StatusCode::ACCEPTED,
    )
    .await?;
    Ok([
        member(&exported, "request_id")?,
        member(&erased, "request_id")?,
    ])
}

/// Requests the Gateway refuses, each carrying canaries.
async fn refused_canaries(app: &Router) -> TestResult {
    let duplicate = option_spec("coast", "coast");
    let (status, _) = post(app, "/v1/option-specs", "canary-path", &duplicate).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let truncated = "{\"name\":\"canary-broken-json".to_owned();
    let (status, _) = send(app, ("POST", "/v1/timelines"), &[], truncated).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let secrets = [
        ("authorization", "canary-password"),
        ("cookie", "canary-cookie"),
        ("x-canary", "canary-header"),
    ];
    let uri = "/v1/timelines/canary-path/events?password=canary-query";
    let (status, _) = send(app, ("GET", uri), &secrets, String::new()).await?;
    assert!(status.is_client_error());
    let uri = "/v1/canary-path?password=canary-query";
    let (status, _) = send(app, ("POST", uri), &secrets, String::new()).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}

/// A Timeline action, accepted and refused; returns the new Timeline.
async fn world_canaries(telemetry: &TelemetryV1) -> TestResult<String> {
    let host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    let mut gateway = gateway_with_erasure_host_and_authorization(
        host,
        [EntityId::from_ulid(id(WORLD_BODY)?)],
        test_authorization_for(EntityId::from_ulid(id(ACTOR)?)),
    )?;
    gateway.telemetry = telemetry.clone();
    let app = app_of(&gateway);
    let served = (&gateway, &app);
    let created = accepted(
        served,
        ("/v1/timelines", "/v1/timelines"),
        "canary-world-key",
        &json!({"name": "canary-world-timeline"}),
        StatusCode::CREATED,
    )
    .await?;
    let timeline = member(&created, "id")?;
    let actions = format!("/v1/timelines/{timeline}/actions");
    let route = "/v1/timelines/{timeline_id}/actions";
    let mut action = json!({
        "entity_id": ACTOR,
        "event_type": "world.action.v1",
        "capability": "world.action.v1.submit",
        "payload": {
            "actor_entity_id": ACTOR,
            "body_entity_id": WORLD_BODY,
            "action_kind": "impulse",
            "params": [1.0, 0.0],
            "action_scope": 0,
            "catalogue_version": 1,
            "tick": 1,
        },
    });
    accepted(
        served,
        (&actions, route),
        "canary-action-key",
        &action,
        StatusCode::CREATED,
    )
    .await?;
    action["payload"]["action_kind"] = json!("canary-action-kind");
    let (status, _) = post(&app, &actions, "canary-refused-key", &action).await?;
    assert!(status.is_client_error());
    drop(app);
    drop(gateway);
    Ok(timeline)
}

/// The preview routes' Gateway, logging to `telemetry`.
async fn previewing(directory: &tempfile::TempDir, telemetry: &TelemetryV1) -> TestResult<Served> {
    let grant = LocalConsentGrantDraftV1 {
        purpose: "operation".to_owned(),
        data_categories: ["timeline", "fork", "ensemble"].map(str::to_owned).to_vec(),
        export_permitted: true,
        fork_permitted: true,
    };
    let extra = [
        GatewayOperationV1::SUBMIT_WORLD_ACTION,
        GatewayOperationV1::READ_EVENTS,
        GatewayOperationV1::CREATE_FORK,
        GatewayOperationV1::READ_FORK,
        GatewayOperationV1::CREATE_ENSEMBLE,
        GatewayOperationV1::READ_ENSEMBLE,
        GatewayOperationV1::READ_ENSEMBLE_RESULT,
    ];
    let bodies = [EntityId::from_ulid(id(PREVIEW_BODY)?)];
    let catalogue = (
        &SeamActionCatalogueV1 as &dyn crate::simulated_action::InstalledActionCatalogueV1,
        bodies.as_slice(),
    );
    let mut served = served_granting(directory, &extra, catalogue, None, grant).await?;
    served.gateway.telemetry = telemetry.clone();
    Ok(served)
}

/// An action on the preview `preview_id`.
async fn preview_action(served: (&Gateway, &Router), preview_id: &str) -> TestResult {
    let actions = format!("/v1/decision-previews/{preview_id}/actions");
    let action = json!({
        "entity_id": ACTOR,
        "event_type": "world.action.v1",
        "capability": "world.action.v1.submit",
        "payload": {
            "actor_entity_id": ACTOR,
            "body_entity_id": PREVIEW_BODY,
            "action_kind": "impulse",
            "params": [0.5, 0.25],
            "action_scope": 0,
            "catalogue_version": 1,
            "tick": 1,
        },
        "observed_seq": 0,
    });
    accepted(
        served,
        (&actions, PREVIEW_ACTIONS),
        "canary-preview-action-key",
        &action,
        StatusCode::CREATED,
    )
    .await
    .map(drop)
}

/// A Decision Preview, an action on it, and a Fork and an Ensemble of another
/// one; returns the created identifiers.
async fn preview_canaries(telemetry: &TelemetryV1) -> TestResult<Vec<String>> {
    let directory = tempfile::tempdir()?;
    let served = previewing(&directory, telemetry).await?;
    let request = seed(&served).await?;
    let seamed = seam(&served.gateway);
    let app = app_of(&seamed);
    let route = "/v1/decision-previews";
    let mut previews = Vec::new();
    for key in ["canary-preview-key", "canary-second-preview-key"] {
        let answer = accepted(
            (&seamed, &app),
            (route, route),
            key,
            &body_of(&request),
            StatusCode::ACCEPTED,
        )
        .await?;
        previews.push(member(&answer, "request_id")?);
    }
    let [forked, acted] = previews.as_slice() else {
        return Err("two previews".into());
    };
    let plain = app_of(&served.gateway);
    preview_action((&served.gateway, &plain), acted).await?;
    let claims = fork_canaries(&served, &request, forked).await?;
    let ids = [previews.clone(), claims, vec![served.consent.to_string()]].concat();
    drop((app, plain));
    drop(seamed);
    drop(served);
    Ok(ids)
}

/// A Fork and an Ensemble of the preview `preview_id` of `request`; returns
/// their claims.
async fn fork_canaries(
    served: &Served,
    request: &pos_runtime::PreviewRequestV1,
    preview_id: &str,
) -> TestResult<Vec<String>> {
    let preview = id(preview_id)?;
    let room = RoomRevisionRefV1 {
        room_id: request.scenario_room.id,
        revision: request.scenario_room.revision.get(),
        provenance_digest: request.scenario_room.digest,
    };
    let (parent, installed) = on_host(&served.gateway, move |host| {
        let parent = record_factual(host, preview);
        Ok((parent, installed_for(host, &room)))
    })
    .await?;
    let gateway = served
        .gateway
        .clone()
        .with_admission_inputs_for_test(Arc::new(Installed(installed)), true);
    let app = app_of(&gateway);
    let item = |value_micro: i64| {
        json!({
            "ordinal": 0,
            "effective_tick": 5,
            "target_entity_id": ACTOR,
            "field": "price",
            "operation": "set",
            "value_micro": value_micro,
            "rationale": "canary-rationale",
        })
    };
    let body = json!({
        "parent_cut": {"timeline_id": parent.to_string(), "seq": 2},
        "horizon_ticks": 10,
        "profile_id": "deterministic-local-v1",
    });
    let mut fork = body.clone();
    fork["label"] = json!("canary-fork-label");
    fork["interventions"] = json!([item(1)]);
    let forks = format!("/v1/decision-previews/{preview_id}/forks");
    let forked = accepted(
        (&gateway, &app),
        (&forks, PREVIEW_FORKS),
        "canary-fork-key",
        &fork,
        StatusCode::ACCEPTED,
    )
    .await?;
    let condition = |name: &str, value| json!({"label": "canary-member-label", "condition": name, "interventions": [item(value)]});
    let mut ensemble = body;
    ensemble["conditions"] = json!([condition("ordinary", 1), condition("adversarial", 2)]);
    ensemble["measures"] = json!([]);
    let ensembles = format!("/v1/decision-previews/{preview_id}/ensembles");
    let grouped = accepted(
        (&gateway, &app),
        (&ensembles, PREVIEW_ENSEMBLES),
        "canary-ensemble-key",
        &ensemble,
        StatusCode::ACCEPTED,
    )
    .await?;
    let claims = vec![
        member(&forked, "request_id")?,
        member(&grouped, "request_id")?,
    ];
    let read = format!("/v1/forks/{}", claims[0]);
    assert_stored(&app, &read, "canary-fork-label").await?;
    drop(app);
    drop(gateway);
    Ok(claims)
}

/// The `Authorization` header of the paired `OwnTracks` device.
fn owntracks_credential() -> String {
    let hex = |bytes: [u8; 32]| {
        bytes.iter().fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").ok();
            hex
        })
    };
    let credential = format!("{}:{}", hex(OWNTRACKS_HANDLE), hex(OWNTRACKS_SECRET));
    format!("Basic {}", base64(credential.as_bytes()))
}

/// A location report, accepted and refused; returns the paired identifiers.
async fn owntracks_canaries(telemetry: &TelemetryV1) -> TestResult<Vec<String>> {
    let mut material = b"pigloros/owntracks/verifier/v1\0".to_vec();
    material.extend_from_slice(&OWNTRACKS_HANDLE);
    material.extend_from_slice(&OWNTRACKS_SECRET);
    let mut store = MemoryStore::new();
    let timeline = store.create_timeline("canary-owntracks-timeline")?.id();
    let entity = EntityId::new();
    store.pair_owntracks_enrollment(OwnTracksEnrollmentRequestV1::new(
        timeline,
        entity,
        GeoLocationAdmissionFenceV1::new(1, ([1; 32], 2, [2; 32]), (1, false, 3)),
        *blake3::keyed_hash(&OWNTRACKS_OWNER_KEY, &material).as_bytes(),
    ))?;
    let mut gateway = Gateway::new_with_owntracks_ingress_for_test(store, OWNTRACKS_OWNER_KEY);
    gateway.telemetry = telemetry.clone();
    let _token = gateway.record_grant_for_test(
        timeline,
        &ConsentGrantPolicyV1 {
            subject_id: entity,
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: pos_core::MODALITY_LOCATION,
            min_geo_resolution: 1,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 0,
            expiry_secs: 0,
            grant_seq: 1,
        },
    );
    let app = router_for_addr(
        "127.0.0.1:0".parse()?,
        AppState {
            gateway: gateway.clone(),
            ledger_view: LedgerView::default(),
            ledger_write: LedgerWriteMode::Disabled,
        },
        &BTreeSet::new(),
    );
    let route = "/v1/bridges/owntracks";
    let credential = owntracks_credential();
    let headers = [("authorization", credential.as_str())];
    let [latitude, longitude] = LOCATION;
    let report = format!(r#"{{"_type":"location","lat":{latitude},"lon":{longitude},"tst":1}}"#);
    let before = commits(&gateway);
    let (status, answer) = send(&app, ("POST", route), &headers, report).await?;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_commits(&gateway, route, before);
    let truncated = format!("{{\"_type\":\"canary-location\",\"lat\":{latitude}");
    let (status, _) = send(&app, ("POST", route), &headers, truncated).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    drop(app);
    drop(gateway);
    Ok(vec![timeline.to_string(), entity.to_string()])
}

/// Wait until the series of `telemetry` hold `text`.
async fn await_series(telemetry: &TelemetryV1, text: &str) -> bool {
    let waiting = Instant::now();
    while !series(telemetry).contains(text) && waiting.elapsed() < Duration::from_secs(30) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    series(telemetry).contains(text)
}

/// The session's one `consent_ref`.
async fn consent_of(app: &Router) -> TestResult<String> {
    let (_, session) = send(app, ("GET", "/v1/session"), &[], String::new()).await?;
    let session: Value = serde_json::from_str(&session)?;
    let consent = session["consents"][0]["consent_ref"].as_str();
    Ok(consent.ok_or("a disclosed consent")?.to_owned())
}

/// Check that both sinks saw every `POST` route and no canary, identifier or
/// key.
fn assert_outputs(outputs: [&str; 2], identifiers: &[String], telemetry: &TelemetryV1) {
    let [lines, metrics] = outputs;
    assert!(lines.contains("event=request") && lines.contains("event=task"));
    for (route, _) in COMMITS_PER_POST {
        let logged = format!("method=POST route={route} status=");
        assert!(lines.contains(&logged), "{route} in {lines}");
    }
    assert!(
        metrics.contains("piglor_receipt_maintenance_ready 1\n"),
        "{metrics}"
    );
    let credential = owntracks_credential();
    let keys: [&[u8]; 4] = [
        &telemetry.0.key,
        &SIGNER_SEED,
        &OWNTRACKS_SECRET,
        &OWNTRACKS_OWNER_KEY,
    ];
    for output in outputs {
        for text in ["canary", "osf.io", &credential].iter().chain(&LOCATION) {
            assert_absent(output, text.as_bytes());
        }
        for used in identifiers {
            assert_absent(output, used.as_bytes());
        }
        for key in keys {
            assert_absent(output, key);
        }
    }
}

#[tokio::test]
async fn no_content_reaches_a_line_or_a_metric() -> TestResult {
    let directory = tempfile::tempdir()?;
    let log = SharedBuf::default();
    let file = directory.path().join("metrics");
    let ledger = directory.path().join("ledger");
    fs::create_dir(&ledger)?;
    let telemetry = TelemetryV1::default();
    let sinks = start(
        &telemetry,
        setup(Ok(Box::new(log.clone())), &file, (1_024, spawn_thread)),
    );
    let Home {
        world,
        gateway,
        driver,
    } = home(&telemetry)?;
    let held = hold_action_admission(&gateway);
    let maintenance = spawn_receipt_maintenance(&gateway, held);
    let worker = crate::counterfactual_service::start(&gateway, false, Arc::default()).await?;
    assert!(await_series(&telemetry, "piglor_receipt_maintenance_ready 1\n").await);
    let app = app_with_ledger(&gateway, &ledger);
    let served = (&gateway, &app);
    let consent = consent_of(&app).await?;
    let (signals, mut identifiers) = stored_canaries(served).await?;
    prediction_canaries(served, &ledger).await?;
    identifiers.push(room_canaries(served, &consent).await?);
    identifiers.extend(subject_canaries(served, &consent).await?);
    refused_canaries(&app).await?;
    identifiers.push(world_canaries(&telemetry).await?);
    identifiers.extend(preview_canaries(&telemetry).await?);
    identifiers.extend(owntracks_canaries(&telemetry).await?);
    identifiers.extend([PRINCIPAL, ACTOR, GOVERNANCE, &consent].map(str::to_owned));
    // The metrics as they are while the maintenance releases admission.
    let ready = series(&telemetry);

    // A store failure, after the workers ran and stopped.
    worker.stop().await;
    driver.stop().await;
    maintenance.stop().await;
    gateway.shutdown().await?;
    let failed = signal("canary-failed-subject");
    let (status, _) = post(&app, &signals, "canary-failed-key", &failed).await?;
    assert!(status.is_client_error() || status.is_server_error());
    drop(sinks);

    let written = fs::read_to_string(&file)?;
    assert_outputs([&log.text(), &ready], &identifiers, &telemetry);
    assert_outputs([&log.text(), &written], &identifiers, &telemetry);
    drop(app);
    drop(gateway);
    drop(world);
    Ok(())
}
