//! The five routes of the Gateway router, and the problem of every failure.

use std::{sync::Arc, time::Duration};

use axum::{http::header, Router};
use pos_core::{ErasureRecoveryLimitsV1, PrincipalRefV1};
use pos_runtime::ErasureExecutionHostV1;
use pos_store::StoreConfig;
use serde_json::json;

use super::*;
use crate::{
    counterfactual_routes::{
        render::{ensemble_json, fork_json},
        tests::{forking, permit_of, Forking},
        NoAdmissionInputsV1,
    },
    counterfactual_service::{start, CounterfactualWorkerTaskV1},
    decision_preview::{
        tests::{on_host, send, served, served_granting, OTHER_ACTOR},
        DecisionPreviewErrorV1,
    },
    executor::{
        counterfactual::{host::scan_requests, records::FailureV1},
        decision_preview::tests::{actor, ACTOR, PRINCIPAL},
    },
    host_timelines::actor_results_root,
    local_principal::{
        local_gateway, provision_on_host, LocalConsentGrantDraftV1, LocalPrincipalProvisionV1,
    },
    mode_profile::{
        test_bind_vouched, test_binding, GatewayModeProfileIdV1, GatewayServeCompositionV1,
    },
    operation::ACTOR_ENTITY_HEADER,
    router,
    simulated_action::ReleaseActionCatalogueV1,
    telemetry::tests::{assert_commits, commits},
    AppState, GatewayOperationV1, LedgerWriteMode,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const LOCAL_MODE_DIGEST: &str = "26d6c7e75b11df673a1ef2d3210733b4ca431648eab0b9ae93bf4a6f6e69da3f";

/// The production router of `gateway`.
fn app(gateway: Gateway) -> Router {
    router(AppState {
        gateway,
        ledger_view: piglor_ledger::LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    })
}

fn hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn hex_of(digest: [u8; 32]) -> String {
    blake3::Hash::from_bytes(digest).to_hex().to_string()
}

fn item(value_micro: i64) -> Result<Value, String> {
    Ok(json!({
        "ordinal": 0,
        "effective_tick": 5,
        "target_entity_id": actor()?.to_string(),
        "field": "price",
        "operation": "set",
        "value_micro": value_micro,
    }))
}

fn body(forking: &Forking) -> Value {
    json!({
        "parent_cut": {"timeline_id": forking.parent.to_string(), "seq": 2},
        "horizon_ticks": 10,
        "profile_id": "deterministic-local-v1",
    })
}

fn fork_body(forking: &Forking) -> Result<Value, String> {
    let mut body = body(forking);
    body["label"] = json!("first");
    body["interventions"] = json!([item(1)?]);
    Ok(body)
}

fn ensemble_body(forking: &Forking) -> Result<Value, String> {
    let condition = |name: &str, value| {
        item(value)
            .map(|item| json!({"label": "member", "condition": name, "interventions": [item]}))
    };
    let mut body = body(forking);
    body["conditions"] = json!([condition("ordinary", 1)?, condition("adversarial", 2)?]);
    body["measures"] = json!([]);
    Ok(body)
}

/// The members a Fork and an Ensemble of the fixture share.
fn resource(forking: &Forking, kind: &str, id: &str, provenance: [u8; 32]) -> Value {
    json!({
        "schema_id": format!("urn:pigloros:gateway:v1:schema:{kind}"),
        "id": id,
        "generation": 1,
        "provenance": {"digest": hex_of(provenance), "origin": "host-derived"},
        "mode_profile": {
            "profile_kind": "gateway-mode-v1",
            "mode_profile_id": "gateway-mode-local-v1",
            "mode": "local",
            "mode_profile_digest": LOCAL_MODE_DIGEST,
            "binding_epoch": 1,
        },
        "execution_profile": {
            "profile_kind": "epf1",
            "state": "installed",
            "profile_id": "deterministic-local-v1",
            "profile_digest": hex(0x44),
        },
        "availability": {"state": "available", "withheld": []},
        "preview_id": forking.preview_id.to_string(),
        "parent_cut": {"timeline_id": forking.parent.to_string(), "seq": 2},
        "horizon_ticks": 10,
        "replay_claim": "exact",
        "tier": "strict",
        "people_after_cut": "absent",
    })
}

fn member() -> Value {
    json!({
        "state": "admitted",
        "timeline_id": null,
        "fork_generation": null,
        "recomputed_through_tick": null,
        "failure": null,
        "counterfactual_claim": "profile-recomputation",
    })
}

fn joined(mut base: Value, added: Value) -> Value {
    if let (Value::Object(base), Value::Object(added)) = (&mut base, added) {
        base.extend(added);
    }
    base
}

/// The claim ID of an admission and its whole receipt.
fn receipt(
    forking: &Forking,
    answer: &Value,
    collection: &str,
    request: [u8; 32],
) -> (String, Value) {
    let id = answer["request_id"].as_str().unwrap_or_default().to_owned();
    let expected = json!({
        "schema_id": "urn:pigloros:gateway:v1:schema:admission-receipt",
        "request_id": id,
        "operation_id": id,
        "state": "admitted",
        "operation_url": format!("/v1/{collection}/{id}"),
        "idempotency_key_digest": blake3::hash(b"k").to_hex().to_string(),
        "bound_inputs": {
            "preview": hex_of(forking.preview_digest),
            "request": hex_of(request),
            "execution_profile": hex(0x44),
        },
    });
    (id, expected)
}

fn summary(answer: (StatusCode, Value)) -> (StatusCode, Value, Value) {
    let (status, body) = answer;
    (status, body["code"].clone(), body["retryable"].clone())
}

fn refused(status: StatusCode, code: &str) -> (StatusCode, Value, Value) {
    (status, json!(code), json!(false))
}

#[tokio::test]
async fn a_fork_is_admitted_and_read_over_the_routes() -> TestResult {
    let directory = tempfile::tempdir()?;
    let forking = forking(&directory).await?;
    let app = app(forking.gateway.clone());
    let create = format!("/v1/decision-previews/{}/forks", forking.preview_id);
    let request = fork_body(&forking)?;
    let before = commits(&forking.gateway);
    let (status, answer) = send(&app, "POST", &create, Some("k"), Some(&request)).await?;
    assert_eq!(status, StatusCode::ACCEPTED);
    let route = "/v1/decision-previews/{preview_id}/forks";
    assert_commits(&forking.gateway, route, before);
    let digest = forking
        .request()
        .request_digest()
        .map_err(|error| format!("{error:?}"))?;
    let (id, expected) = receipt(&forking, &answer, "forks", digest);
    assert_eq!(answer, expected);
    let retried = send(&app, "POST", &create, Some("k"), Some(&request)).await?;
    assert_eq!(retried, (StatusCode::ACCEPTED, expected));

    let claim = ulid::Ulid::from_string(&id)?;
    let mut fork = forking
        .gateway
        .read_counterfactual_fork(
            permit_of(&forking.gateway, GatewayOperationV1::READ_FORK).await?,
            claim,
        )
        .await
        .map_err(|error| format!("{error:?}"))?;
    let correlation = format!("{:032x}", u128::from_be_bytes(fork.correlation_id));
    let own = json!({"correlation_id": correlation, "label": "first"});
    let shared = resource(&forking, "fork", &id, fork.resource.provenance_digest);
    let expected = joined(joined(shared, member()), own);
    let read = format!("/v1/forks/{id}");
    let answered = send(&app, "GET", &read, None, None).await?;
    assert_eq!(answered, (StatusCode::OK, expected));

    // A failed member.
    fork.member.failure = Some(FailureV1 {
        code: "counterfactual-incomplete".to_owned(),
        retryable: false,
    });
    let rendered = fork_json(&fork);
    assert_eq!(
        rendered["failure"],
        json!({"code": "counterfactual-incomplete", "retryable": false})
    );

    let not_found = refused(StatusCode::NOT_FOUND, "not-found-or-unavailable");
    for path in [
        format!("/v1/ensembles/{id}"),
        format!("/v1/ensembles/{id}/result"),
    ] {
        let answered = send(&app, "GET", &path, None, None).await?;
        assert_eq!(summary(answered), not_found, "{path}");
    }
    let malformed = refused(StatusCode::BAD_REQUEST, "invalid-request");
    for path in [
        "/v1/forks/no",
        "/v1/ensembles/no",
        "/v1/ensembles/no/result",
    ] {
        let answered = send(&app, "GET", path, None, None).await?;
        assert_eq!(summary(answered), malformed, "{path}");
    }
    let bad = send(&app, "POST", &create, Some("k"), Some(&json!({}))).await?;
    assert_eq!(summary(bad), malformed);
    let mut other = request;
    other["label"] = json!("second");
    let conflict = send(&app, "POST", &create, Some("k"), Some(&other)).await?;
    assert_eq!(
        summary(conflict),
        refused(StatusCode::CONFLICT, "idempotency-conflict")
    );
    forking.served.gateway.shutdown().await?;
    drop((forking, app));
    Ok(())
}

/// While no key can be given to the actor, an exact retry still gets its
/// claim and only a request that would append is refused.
#[tokio::test]
async fn without_a_person_key_only_an_appending_request_is_a_503() -> TestResult {
    let directory = tempfile::tempdir()?;
    let forking = forking(&directory).await?;
    let app = app(forking.gateway.clone());
    let create = format!("/v1/decision-previews/{}/forks", forking.preview_id);
    let request = fork_body(&forking)?;
    let admitted = send(&app, "POST", &create, Some("k"), Some(&request)).await?;
    assert_eq!(admitted.0, StatusCode::ACCEPTED);
    let keys = crate::resident_service::refuse_person_keys(&forking.gateway)?;
    let retried = send(&app, "POST", &create, Some("k"), Some(&request)).await?;
    assert_eq!(retried, admitted);
    let fresh = send(&app, "POST", &create, Some("k2"), Some(&request)).await?;
    assert_eq!(
        summary(fresh),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!("temporarily-unavailable"),
            json!(true)
        )
    );
    forking.served.gateway.shutdown().await?;
    drop((forking, app, keys));
    Ok(())
}

#[tokio::test]
async fn an_ensemble_is_admitted_and_read_over_the_routes() -> TestResult {
    let directory = tempfile::tempdir()?;
    let forking = forking(&directory).await?;
    let app = app(forking.gateway.clone());
    let create = format!("/v1/decision-previews/{}/ensembles", forking.preview_id);
    let request = ensemble_body(&forking)?;
    let before = commits(&forking.gateway);
    let (status, answer) = send(&app, "POST", &create, Some("k"), Some(&request)).await?;
    assert_eq!(status, StatusCode::ACCEPTED);
    let route = "/v1/decision-previews/{preview_id}/ensembles";
    assert_commits(&forking.gateway, route, before);
    let stored = crate::counterfactual_routes::body::ensemble_request(
        &forking.preview_id.to_string(),
        &request,
    )
    .map_err(|problem| format!("{problem:?}"))?;
    let digest = stored
        .request_digest()
        .map_err(|error| format!("{error:?}"))?;
    let (id, expected) = receipt(&forking, &answer, "ensembles", digest);
    assert_eq!(answer, expected);

    let claim = ulid::Ulid::from_string(&id)?;
    let ensemble = forking
        .gateway
        .read_counterfactual_ensemble(
            permit_of(&forking.gateway, GatewayOperationV1::READ_ENSEMBLE).await?,
            claim,
        )
        .await
        .map_err(|error| format!("{error:?}"))?;
    let provenance = ensemble.resource.provenance_digest;
    let fork = |ordinal: u8, condition: &str| {
        joined(
            member(),
            json!({
                "label": "member",
                "ordinal": ordinal,
                "condition": condition,
                "condition_index": ordinal,
                "replicate_index": 0,
                "control_check": false,
            }),
        )
    };
    let own = json!({
        "state": "admitted",
        "counterfactual_claim": "profile-recomputation",
        "forks": [fork(0, "ordinary"), fork(1, "adversarial")],
    });
    let expected = joined(resource(&forking, "ensemble", &id, provenance), own);
    assert_eq!(ensemble_json(&ensemble), expected);
    // One condition is refused by admission, after the claim of its key.
    let mut alone = request.clone();
    alone["conditions"] = json!([request["conditions"][1].clone()]);
    let conflict = send(&app, "POST", &create, Some("k"), Some(&alone)).await?;
    assert_eq!(
        summary(conflict),
        refused(StatusCode::CONFLICT, "idempotency-conflict")
    );
    let (status, problem) = send(&app, "POST", &create, Some("one"), Some(&alone)).await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(problem["code"], json!("admission-rejected"));
    assert_eq!(problem["detail"], json!("an ensemble needs two conditions"));
    let read = format!("/v1/ensembles/{id}");
    let answered = send(&app, "GET", &read, None, None).await?;
    assert_eq!(answered, (StatusCode::OK, expected));
    // The claim has not run, so it has no result yet.
    let result = send(&app, "GET", &format!("{read}/result"), None, None).await?;
    let not_found = refused(StatusCode::NOT_FOUND, "not-found-or-unavailable");
    assert_eq!(summary(result), not_found);
    forking.served.gateway.shutdown().await?;
    drop((forking, app));
    Ok(())
}

/// Send as `actor`, answering the status.
async fn status_as(app: &Router, actor: &str, path: &str) -> TestResult<StatusCode> {
    use tower::ServiceExt as _;
    let request = axum::http::Request::builder()
        .header("host", "localhost")
        .header(ACTOR_ENTITY_HEADER, actor)
        .uri(path)
        .body(axum::body::Body::empty())?;
    Ok(app.clone().oneshot(request).await?.status())
}

#[tokio::test]
async fn the_authority_decision_refuses_before_the_claim_is_read() -> TestResult {
    let directory = tempfile::tempdir()?;
    let forking = forking(&directory).await?;
    let app = app(forking.gateway.clone());
    let path = format!("/v1/forks/{}", ulid::Ulid::nil());
    assert_eq!(status_as(&app, ACTOR, &path).await?, StatusCode::NOT_FOUND);
    assert_eq!(
        status_as(&app, "01JC0GATEWAYQ0CA1ACT0R9999", &path).await?,
        StatusCode::FORBIDDEN
    );
    // The consent of `fork.create` names the fixture actor alone.
    let create = format!("/v1/decision-previews/{}/forks", forking.preview_id);
    let request = axum::http::Request::builder()
        .method("POST")
        .header("host", "localhost")
        .header(ACTOR_ENTITY_HEADER, OTHER_ACTOR)
        .header("content-type", "application/json")
        .header("idempotency-key", "k")
        .uri(&create)
        .body(axum::body::Body::from(fork_body(&forking)?.to_string()))?;
    let response = tower::ServiceExt::oneshot(app.clone(), request).await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    // Without a composition a fresh request is unavailable.
    let closed_app = self::app(
        forking
            .gateway
            .clone()
            .with_admission_inputs_for_test(Arc::new(NoAdmissionInputsV1), false),
    );
    let request = fork_body(&forking)?;
    let answered = send(&closed_app, "POST", &create, Some("k"), Some(&request)).await?;
    assert_eq!(
        summary(answered),
        refused(StatusCode::SERVICE_UNAVAILABLE, "temporarily-unavailable")
    );
    forking.served.gateway.shutdown().await?;
    drop((forking, app, closed_app));
    Ok(())
}

/// The five operations of the routes, sorted by path.
const OPERATIONS: [GatewayOperationV1; 5] = [
    GatewayOperationV1::CREATE_FORK,
    GatewayOperationV1::READ_FORK,
    GatewayOperationV1::CREATE_ENSEMBLE,
    GatewayOperationV1::READ_ENSEMBLE,
    GatewayOperationV1::READ_ENSEMBLE_RESULT,
];

/// The two creates and their bodies, naming no committed preview or cut.
fn creates() -> Result<[(String, Value); 2], String> {
    let preview = ulid::Ulid::nil();
    let cut = json!({"timeline_id": preview.to_string(), "seq": 2});
    let mut fork = json!({
        "parent_cut": cut,
        "horizon_ticks": 10,
        "profile_id": "deterministic-local-v1",
    });
    let mut ensemble = fork.clone();
    fork["label"] = json!("first");
    fork["interventions"] = json!([item(1)?]);
    ensemble["conditions"] = json!([
        {"label": "member", "condition": "ordinary", "interventions": [item(1)?]},
        {"label": "member", "condition": "adversarial", "interventions": [item(2)?]},
    ]);
    ensemble["measures"] = json!([]);
    Ok([
        (format!("/v1/decision-previews/{preview}/forks"), fork),
        (
            format!("/v1/decision-previews/{preview}/ensembles"),
            ensemble,
        ),
    ])
}

/// The three reads of a claim no store holds.
fn reads() -> [String; 3] {
    let id = ulid::Ulid::nil();
    [
        format!("/v1/forks/{id}"),
        format!("/v1/ensembles/{id}"),
        format!("/v1/ensembles/{id}/result"),
    ]
}

/// A `SQLite` store served with the five operations granted and a consent that
/// permits them.
async fn sqlite_gateway(directory: &tempfile::TempDir) -> TestResult<Gateway> {
    let grant = LocalConsentGrantDraftV1 {
        purpose: "operation".to_owned(),
        data_categories: vec!["fork".to_owned(), "ensemble".to_owned()],
        export_permitted: true,
        fork_permitted: true,
    };
    let catalogue = (
        &ReleaseActionCatalogueV1 { registers: false }
            as &dyn crate::simulated_action::InstalledActionCatalogueV1,
        &[] as &[pos_core::EntityId],
    );
    let served = served_granting(directory, &OPERATIONS, catalogue, None, grant).await?;
    Ok(served.gateway)
}

/// The deterministic, live and replay profiles a Local client may name.
const LOCAL_PROFILES: [&str; 3] = ["deterministic-local-v1", "live-local-v1", "replay-v1"];

/// The deterministic, live and replay profiles an Air-Gapped client may name.
const AIR_GAPPED_PROFILES: [&str; 3] = [
    "deterministic-air-gapped-v1",
    "live-air-gapped-v1",
    "replay-v1",
];

/// A Memory store bound to `mode` and served with the five operations
/// granted. The host predicates of the mode are vouched for.
fn memory_gateway(mode: GatewayModeProfileIdV1) -> TestResult<Gateway> {
    let mut host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    let mode = test_bind_vouched(
        mode,
        GatewayServeCompositionV1 {
            tcp_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            owntracks_owner_key: None,
            fork_admission_socket: None,
            ledger_source: None,
            network_grants: std::collections::BTreeSet::new(),
            listed_hosts: std::collections::BTreeSet::new(),
            bundle: None,
        },
        &mut host,
    )?;
    let provision = LocalPrincipalProvisionV1::try_new_provisioned(
        &PrincipalRefV1::try_new(PRINCIPAL, "local")?,
        [actor()?],
        OPERATIONS,
        None,
        None,
    )?;
    provision_on_host(&mut host, &provision)?;
    let mut gateway = local_gateway(host, None, &mode, crate::PositiveRegistrationV1::Refused)?;
    gateway.store.lift_deadlines_for_test();
    Ok(gateway)
}

/// Start `gateway` as `serve` does, with or without a Local erasure
/// composition and with no installed profile.
async fn serve(gateway: &Gateway, local: bool) -> TestResult<CounterfactualWorkerTaskV1> {
    let stale = test_binding(GatewayModeProfileIdV1::Local, []).stale_signal();
    start(gateway, local, stale)
        .await
        .map_err(|error| format!("{error:?}").into())
}

/// Post the two creates under each of `profiles` to the released routes,
/// expecting `expected`, read the three unknown claims, and check that
/// nothing was stored for the actor.
async fn released_routes_answer(
    gateway: Gateway,
    local: bool,
    profiles: &[&str],
    expected: (StatusCode, &str),
) -> TestResult {
    let worker = serve(&gateway, local).await?;
    let app = app(gateway.clone());
    for (path, mut body) in creates()? {
        for &profile in profiles {
            body["profile_id"] = json!(profile);
            let answered = send(&app, "POST", &path, Some("k"), Some(&body)).await?;
            let refusal = refused(expected.0, expected.1);
            assert_eq!(summary(answered), refusal, "{path} {profile}");
        }
    }
    let not_found = refused(StatusCode::NOT_FOUND, "not-found-or-unavailable");
    for path in reads() {
        let answered = send(&app, "GET", &path, None, None).await?;
        assert_eq!(summary(answered), not_found, "{path}");
    }
    let claims = on_host(&gateway, |host| {
        scan_requests(host)
            .map(|scan| scan.events.len())
            .map_err(|error| format!("{error:?}"))
    })
    .await?;
    assert_eq!(claims, 0);
    let root = actor_results_root(actor()?.inner(), 1);
    let recorded = on_host(&gateway, move |host| {
        host.command_sender()
            .and_then(|mut commands| commands.records_timeline(root))
            .map_err(|error| format!("{error:?}"))
    })
    .await?;
    assert!(!recorded);
    worker.stop().await;
    gateway.shutdown().await?;
    drop((gateway, app));
    Ok(())
}

/// The release composition installs no profile, so no create is admitted.
#[tokio::test]
async fn the_release_composition_refuses_every_create() -> TestResult {
    use GatewayModeProfileIdV1::{AirGapped, Local};
    let incompatible = (StatusCode::CONFLICT, "incompatible-profile");
    let directory = tempfile::tempdir()?;
    released_routes_answer(
        sqlite_gateway(&directory).await?,
        true,
        &LOCAL_PROFILES,
        incompatible,
    )
    .await?;
    released_routes_answer(memory_gateway(Local)?, true, &LOCAL_PROFILES, incompatible).await?;
    released_routes_answer(
        memory_gateway(AirGapped)?,
        true,
        &AIR_GAPPED_PROFILES,
        incompatible,
    )
    .await?;
    Ok(())
}

/// Without a Local erasure composition the creates are unavailable.
#[tokio::test]
async fn a_closed_composition_has_no_creates() -> TestResult {
    let unavailable = (StatusCode::SERVICE_UNAVAILABLE, "temporarily-unavailable");
    let directory = tempfile::tempdir()?;
    released_routes_answer(
        sqlite_gateway(&directory).await?,
        false,
        &LOCAL_PROFILES,
        unavailable,
    )
    .await?;
    released_routes_answer(
        memory_gateway(GatewayModeProfileIdV1::Local)?,
        false,
        &LOCAL_PROFILES,
        unavailable,
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn a_store_without_the_grants_is_refused_on_every_route() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = served(&directory).await?;
    let unauthorized = refused(StatusCode::FORBIDDEN, "unauthorized");
    for (path, body) in creates()? {
        let answered = send(&served.app, "POST", &path, Some("k"), Some(&body)).await?;
        assert_eq!(summary(answered), unauthorized, "{path}");
    }
    for path in reads() {
        let answered = send(&served.app, "GET", &path, None, None).await?;
        assert_eq!(summary(answered), unauthorized, "{path}");
    }
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

/// The status, code, retry hint and `Retry-After` a handler answered with.
fn problem_of(response: &Response) -> TestResult<(u16, Value, Value, Option<String>)> {
    let status = response.status().as_u16();
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let problem = response.extensions().get::<ProblemV1>();
    let body = problem.ok_or("no problem")?.body("/v1/forks/{fork_id}");
    Ok((
        status,
        body["code"].clone(),
        body["retryable"].clone(),
        retry_after,
    ))
}

#[test]
fn every_failure_has_its_problem() -> TestResult {
    use CounterfactualErrorV1 as Error;
    let quota = |refusal| Error::Quota(refusal);
    let minute = QuotaRefusalV1::PerMinute {
        retry_after: Duration::from_secs(7),
    };
    let limit = "resource-limit-exceeded";
    let unavailable = "temporarily-unavailable";
    let cases = [
        (
            Error::Gateway(GatewayError::ResourceUnavailable),
            404,
            "not-found-or-unavailable",
            false,
        ),
        (Error::NotFound, 404, "not-found-or-unavailable", false),
        (Error::NotComposed, 503, unavailable, false),
        (Error::Unavailable, 503, unavailable, true),
        (Error::Deleted, 410, "deleted", false),
        (Error::Revoked, 403, "revoked", false),
        (
            Error::IdempotencyConflict,
            409,
            "idempotency-conflict",
            false,
        ),
        (
            Error::IncompatibleProfile,
            409,
            "incompatible-profile",
            false,
        ),
        (
            Error::Rejected("why".to_owned()),
            422,
            "admission-rejected",
            false,
        ),
        (
            Error::Preview(DecisionPreviewErrorV1::Internal),
            500,
            "internal-safe-failure",
            false,
        ),
        (Error::Internal, 500, "internal-safe-failure", false),
        (quota(QuotaRefusalV1::InFlight), 429, limit, true),
        (quota(QuotaRefusalV1::Running), 429, limit, true),
        (quota(QuotaRefusalV1::HostCeiling), 429, limit, false),
        (quota(QuotaRefusalV1::RootTimelines), 429, limit, false),
        (quota(QuotaRefusalV1::ActorRoot), 429, limit, false),
    ];
    for (error, status, code, retryable) in cases {
        let given = format!("{error:?}");
        let answered = problem_of(&counterfactual_problem(error))?;
        assert_eq!(
            answered,
            (status, json!(code), json!(retryable), None),
            "{given}"
        );
    }
    let answered = problem_of(&counterfactual_problem(quota(minute)))?;
    let retry = Some("7".to_owned());
    assert_eq!(answered, (429, json!(limit), json!(true), retry));
    Ok(())
}
