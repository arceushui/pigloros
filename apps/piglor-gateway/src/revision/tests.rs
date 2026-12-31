//! Public-seam tests of the Preference and `OptionSpec` resources (#304).

use super::*;
use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use piglor_ledger::LedgerView;
use pos_core::{
    GatewayModeProfileRefV1, GatewayRevisionBlindV1, GatewayRevisionErasureHostV1,
    GatewayRevisionTombstoneV1, PrincipalRefV1,
};
use pos_runtime::{ErasureCoordinatorCompositionV1, ErasureExecutionHostV1};
use pos_store::{sqlite::SqliteStore, StoreConfig};
use tower::ServiceExt;

use crate::{
    local_principal::{local_gateway, provision_local_principal, LocalPrincipalProvisionV1},
    mode_profile::{bind_test_store, test_attach_host, test_binding},
    operation::ACTOR_ENTITY_HEADER,
    router,
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    telemetry::tests::{assert_commits, commits},
    AppState, GatewayOperationV1, LedgerWriteMode,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const PRINCIPAL: &str = "01JC0GATEWAYW90PR1NC1PA1A1";
/// The subject of the golden examples.
const SUBJECT: &str = "01JC0GATEWAYF1XTVREACT0R00";
/// Another entity the same Principal may act as.
const OTHER: &str = "01JC0GATEWAYQ0CA1ACT0R0000";
const LOCAL_MODE_DIGEST: &str = "26d6c7e75b11df673a1ef2d3210733b4ca431648eab0b9ae93bf4a6f6e69da3f";

const PREFERENCES: &str = "/v1/preferences";
const OPTION_SPECS: &str = "/v1/option-specs";

const EXAMPLE_PREFERENCE_CREATE: &str =
    include_str!("../../../../contracts/gateway/v1/examples/preference-create.json");
const EXAMPLE_OPTION_SPEC_CREATE: &str =
    include_str!("../../../../contracts/gateway/v1/examples/option-spec-create.json");

const ALL_REVISION_OPERATIONS: [GatewayOperationV1; 4] = [
    GatewayOperationV1::CREATE_PREFERENCE,
    GatewayOperationV1::READ_PREFERENCE,
    GatewayOperationV1::CREATE_OPTION_SPEC,
    GatewayOperationV1::READ_OPTION_SPEC,
];

fn entity(text: &str) -> TestResult<EntityId> {
    Ok(EntityId::from_ulid(Ulid::from_string(text)?))
}

fn example(text: &str) -> TestResult<Value> {
    Ok(serde_json::from_str(text)?)
}

/// A `SQLite` store bound to the Local mode, provisioned with one Local
/// Principal that acts as [`SUBJECT`] and [`OTHER`], and served by the
/// production composition.
struct Served {
    directory: tempfile::TempDir,
    gateway: Gateway,
    app: Router,
}

fn store_path(directory: &tempfile::TempDir) -> TestResult<String> {
    Ok(directory
        .path()
        .join("gateway.db")
        .to_str()
        .ok_or("temporary path is not UTF-8")?
        .to_owned())
}

/// The production composition of the store at `path`, with a person key of a
/// test key file for each of `keyed`.
fn compose_with(path: &str, keyed: &[&str]) -> TestResult<Gateway> {
    let binding = test_binding(GatewayModeProfileIdV1::Local, []);
    let host = open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: path.to_owned(),
        },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )?;
    let mut host = test_attach_host(host, &binding);
    for subject in keyed {
        host.assign_test_person_key(entity(subject)?)?;
    }
    let mut gateway = local_gateway(host, None, &binding, crate::PositiveRegistrationV1::Refused)?;
    gateway.store.lift_deadlines_for_test();
    Ok(gateway)
}

fn compose(path: &str) -> TestResult<Gateway> {
    compose_with(path, &[SUBJECT, OTHER])
}

fn app_of(gateway: &Gateway) -> Router {
    router(AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    })
}

fn served(operations: impl IntoIterator<Item = GatewayOperationV1>) -> TestResult<Served> {
    served_with(operations, &[SUBJECT, OTHER])
}

/// [`served`] with a person key for each of `keyed` only.
fn served_with(
    operations: impl IntoIterator<Item = GatewayOperationV1>,
    keyed: &[&str],
) -> TestResult<Served> {
    let directory = tempfile::tempdir()?;
    let path = store_path(&directory)?;
    bind_test_store(
        &mut SqliteStore::open(&path)?,
        GatewayModeProfileIdV1::Local,
    )?;
    let principal = PrincipalRefV1::try_new(Ulid::from_string(PRINCIPAL)?.to_bytes(), "local")?;
    let provision = LocalPrincipalProvisionV1::try_new(
        &principal,
        [entity(SUBJECT)?, entity(OTHER)?],
        operations,
    )?;
    provision_local_principal(&mut SqliteStore::open(&path)?, &provision)?;
    let gateway = compose_with(&path, keyed)?;
    Ok(Served {
        app: app_of(&gateway),
        directory,
        gateway,
    })
}

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    actor: Option<&str>,
    key: Option<&str>,
    body: Option<&Value>,
) -> TestResult<(StatusCode, Value)> {
    let mut builder = Request::builder()
        .header("host", "localhost")
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(actor) = actor {
        builder = builder.header(ACTOR_ENTITY_HEADER, actor);
    }
    if let Some(key) = key {
        builder = builder.header("idempotency-key", key);
    }
    let request =
        builder.body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))?;
    let response = app.clone().oneshot(request).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await?;
    Ok((
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    ))
}

async fn post(
    served: &Served,
    collection: &str,
    actor: &str,
    key: &str,
    body: &Value,
) -> TestResult<(StatusCode, Value)> {
    send(
        &served.app,
        "POST",
        collection,
        Some(actor),
        Some(key),
        Some(body),
    )
    .await
}

async fn get(served: &Served, uri: &str, actor: &str) -> TestResult<(StatusCode, Value)> {
    send(&served.app, "GET", uri, Some(actor), None, None).await
}

fn revision_uri(collection: &str, body: &Value) -> String {
    format!(
        "{collection}/{}/revisions/{}",
        body["id"].as_str().unwrap_or_default(),
        body["revision"]
    )
}

fn preference(weights: Value) -> Value {
    let mut body = json!({"schema_version": 1});
    body["weights"] = weights;
    body
}

fn option(key: &str) -> Value {
    json!({"key": key, "label": "An option", "tags": []})
}

fn option_spec(options: Value) -> Value {
    let mut body = json!({"schema_version": 1});
    body["options"] = options;
    body
}

fn two_options() -> Value {
    option_spec(json!([option("coast"), option("city")]))
}

fn with_parent(mut body: Value, parent: &Value) -> Value {
    body["parent"] = json!({"id": parent["id"], "revision": parent["revision"]});
    body
}

fn code(problem: &Value) -> &str {
    problem["code"].as_str().unwrap_or_default()
}

async fn finish(served: Served) -> TestResult {
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

/// The blind a served revision shows.
fn blind_of(revision: &Value) -> TestResult<GatewayRevisionBlindV1> {
    let text = revision["blind"].as_str().ok_or("a blind")?;
    Ok(GatewayRevisionBlindV1::new(
        *blake3::Hash::from_hex(text)?.as_bytes(),
    ))
}

/// The served body of `example`'s request equals its golden response once
/// the server-chosen `id` and `blind` and the digests bound to them are
/// replaced, and the golden digests are the documented recomputation of the
/// golden content.
async fn assert_golden_create<F: GatewayRevisionFamilyV1>(
    served: &Served,
    collection: &str,
    golden: &Value,
) -> TestResult {
    let (status, body) = post(
        served,
        collection,
        SUBJECT,
        "golden-create",
        &golden["request"]["body"],
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    let expected_body = &golden["response"]["body"];
    assert_ne!(blind_of(&body)?, blind_of(expected_body)?);
    let mut normalized = body;
    normalized["id"] = expected_body["id"].clone();
    normalized["blind"] = expected_body["blind"].clone();
    normalized["digest"] = expected_body["digest"].clone();
    normalized["provenance"]["digest"] = expected_body["provenance"]["digest"].clone();
    assert_eq!(&normalized, expected_body);
    // The golden digests recompute from the golden content.
    let id = Ulid::from_string(expected_body["id"].as_str().ok_or("golden id")?)?;
    let request: F::Request = serde_json::from_value(golden["request"]["body"].clone())?;
    let (entries, _) = F::admit(request).map_err(|problem| format!("{problem:?}"))?;
    let content = content_bytes::<F>(
        id,
        NonZeroU64::MIN,
        None,
        entity(SUBJECT)?,
        &entries,
        blind_of(expected_body)?,
    );
    let digest = domain_digest(F::DIGEST_DOMAIN, &content);
    assert_eq!(json!(hex(digest)), expected_body["digest"]);
    let record = GatewayRevisionRecordV1::new(
        GatewayRevisionTombstoneV1::new(
            GatewayRevisionKeyV1::new(F::KIND, id.to_bytes(), NonZeroU64::MIN),
            entity(SUBJECT)?,
            digest,
        ),
        Ulid::from_string(PRINCIPAL)?.to_bytes(),
        local_mode(1)?,
        content,
    );
    assert_eq!(
        json!(hex(provenance_digest(&record))),
        expected_body["provenance"]["digest"]
    );
    assert_eq!(
        render::<F>(&record).map_err(|problem| format!("{problem:?}"))?,
        *expected_body
    );
    Ok(())
}

fn local_mode(epoch: u64) -> TestResult<GatewayModeBindingRecordV1> {
    let digest = blake3::Hash::from_hex(LOCAL_MODE_DIGEST)?;
    Ok(GatewayModeBindingRecordV1::new(
        GatewayModeProfileRefV1::try_new("gateway-mode-local-v1", *digest.as_bytes())?,
        NonZeroU64::new(epoch).ok_or("a positive epoch")?,
    ))
}

#[tokio::test]
async fn golden_creates_are_served_exactly() -> TestResult {
    let served = served(ALL_REVISION_OPERATIONS)?;
    assert_golden_create::<PreferenceFamily>(
        &served,
        PREFERENCES,
        &example(EXAMPLE_PREFERENCE_CREATE)?,
    )
    .await?;
    assert_golden_create::<OptionSpecFamily>(
        &served,
        OPTION_SPECS,
        &example(EXAMPLE_OPTION_SPEC_CREATE)?,
    )
    .await?;
    finish(served).await
}

#[tokio::test]
async fn a_revision_is_immutable_and_answered_only_to_its_subject() -> TestResult {
    let served = served(ALL_REVISION_OPERATIONS)?;
    for (collection, body) in [
        (
            PREFERENCES,
            preference(json!([{"dimension": "nature", "weight_micro": 5}])),
        ),
        (OPTION_SPECS, two_options()),
    ] {
        let (status, created) = post(&served, collection, SUBJECT, "create-1", &body).await?;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created["revision"], 1);
        assert_eq!(created["parent_revision"], Value::Null);
        assert_eq!(created["subject_entity_id"], SUBJECT);
        assert_eq!(created["schema_version"], 1);
        let uri = revision_uri(collection, &created);
        assert_eq!(
            get(&served, &uri, SUBJECT).await?,
            (StatusCode::OK, created.clone())
        );
        // An exact retry answers the original revision; another request
        // under the same key conflicts.
        assert_eq!(
            post(&served, collection, SUBJECT, "create-1", &body).await?,
            (StatusCode::OK, created.clone())
        );
        let other = if collection == PREFERENCES {
            preference(json!([{"dimension": "nature", "weight_micro": 6}]))
        } else {
            option_spec(json!([option("coast"), option("hills")]))
        };
        let (status, problem) = post(&served, collection, SUBJECT, "create-1", &other).await?;
        assert_eq!(
            (status, code(&problem)),
            (StatusCode::CONFLICT, "idempotency-conflict")
        );
        // Another entity of the same Principal sees the same answer as for
        // an unknown revision, which never enumerates.
        let (status, problem) = get(&served, &uri, OTHER).await?;
        assert_eq!(
            (status, code(&problem)),
            (StatusCode::NOT_FOUND, "not-found-or-unavailable")
        );
        let unknown = format!("{collection}/{}/revisions/1", EntityId::new().inner());
        assert_eq!(
            get(&served, &unknown, SUBJECT).await?.0,
            StatusCode::NOT_FOUND
        );
        let next = format!(
            "{collection}/{}/revisions/2",
            created["id"].as_str().unwrap_or_default()
        );
        assert_eq!(get(&served, &next, SUBJECT).await?.0, StatusCode::NOT_FOUND);
        // Identical content is never deduplicated: a fresh key is a new
        // resource.
        let (status, again) = post(&served, collection, SUBJECT, "create-2", &body).await?;
        assert_eq!(status, StatusCode::CREATED);
        assert_ne!(again["id"], created["id"]);
        assert_ne!(again["digest"], created["digest"]);
    }
    finish(served).await
}

#[tokio::test]
async fn a_revision_names_the_head_of_its_own_subject_as_parent() -> TestResult {
    let served = served(ALL_REVISION_OPERATIONS)?;
    for (collection, body) in [
        (
            PREFERENCES,
            preference(json!([{"dimension": "nature", "weight_micro": 5}])),
        ),
        (OPTION_SPECS, two_options()),
    ] {
        let (_, first) = post(&served, collection, SUBJECT, "head-1", &body).await?;
        let (status, second) = post(
            &served,
            collection,
            SUBJECT,
            "head-2",
            &with_parent(body.clone(), &first),
        )
        .await?;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(second["id"], first["id"]);
        assert_eq!(second["revision"], 2);
        assert_eq!(second["parent_revision"], 1);
        // Revision 1 is unchanged.
        assert_eq!(
            get(&served, &revision_uri(collection, &first), SUBJECT).await?,
            (StatusCode::OK, first.clone())
        );
        // The head moved: naming revision 1 again is an append conflict.
        let (status, problem) = post(
            &served,
            collection,
            SUBJECT,
            "head-3",
            &with_parent(body.clone(), &first),
        )
        .await?;
        assert_eq!(
            (status, code(&problem)),
            (StatusCode::CONFLICT, "append-conflict")
        );
        // A parent of another subject, or an unknown one, is unavailable.
        let (status, problem) = post(
            &served,
            collection,
            OTHER,
            "head-4",
            &with_parent(body.clone(), &second),
        )
        .await?;
        assert_eq!(
            (status, code(&problem)),
            (StatusCode::NOT_FOUND, "not-found-or-unavailable")
        );
        let unknown = json!({"id": EntityId::new().inner().to_string(), "revision": 1});
        let (status, _) = post(
            &served,
            collection,
            SUBJECT,
            "head-5",
            &with_parent(body, &unknown),
        )
        .await?;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    finish(served).await
}

#[tokio::test]
async fn erasure_leaves_a_tombstone_answered_deleted_only_to_its_subject() -> TestResult {
    let served = served(ALL_REVISION_OPERATIONS)?;
    let body = preference(json!([{"dimension": "nature", "weight_micro": 5}]));
    let (_, created) = post(&served, PREFERENCES, SUBJECT, "erase-1", &body).await?;
    let id = Ulid::from_string(created["id"].as_str().ok_or("created id")?)?;
    let key = GatewayRevisionKeyV1::new(PreferenceFamily::KIND, id.to_bytes(), NonZeroU64::MIN);
    let erase = |key: GatewayRevisionKeyV1| {
        let gateway = served.gateway.clone();
        async move {
            gateway
                .store
                .gateway_revision(move |port| {
                    port.erase_gateway_revision(
                        GatewayRevisionErasureHostV1::new().authorize_erasure(key),
                    )
                })
                .await
                .map_err(|error| format!("{error:?}"))
        }
    };
    let tombstone = erase(key).await?.map_err(|error| error.to_string())?;
    assert_eq!(
        tombstone.map(|tombstone| tombstone.subject()),
        Some(entity(SUBJECT)?)
    );
    // Erasing again returns the same tombstone; an unknown revision has none.
    assert_eq!(
        erase(key).await?.map_err(|error| error.to_string())?,
        tombstone
    );
    let unknown = GatewayRevisionKeyV1::new(PreferenceFamily::KIND, [0; 16], NonZeroU64::MIN);
    assert_eq!(
        erase(unknown).await?.map_err(|error| error.to_string())?,
        None
    );
    let uri = revision_uri(PREFERENCES, &created);
    let (status, problem) = get(&served, &uri, SUBJECT).await?;
    assert_eq!((status, code(&problem)), (StatusCode::GONE, "deleted"));
    assert_eq!(get(&served, &uri, OTHER).await?.0, StatusCode::NOT_FOUND);
    // A retry of the erased request is deleted too, and the erased revision
    // can no longer be a parent.
    assert_eq!(
        code(
            &post(&served, PREFERENCES, SUBJECT, "erase-1", &body)
                .await?
                .1
        ),
        "deleted"
    );
    // Erasure kept no digest of the erased request, so any request under
    // that key answers the same tombstone.
    let other = preference(json!([{"dimension": "cost", "weight_micro": 9}]));
    let (status, problem) = post(&served, PREFERENCES, SUBJECT, "erase-1", &other).await?;
    assert_eq!((status, code(&problem)), (StatusCode::GONE, "deleted"));
    // Another entity of the same Principal retrying that key never learns
    // of the erasure: it gets the conflict, without content.
    let (status, problem) = post(&served, PREFERENCES, OTHER, "erase-1", &body).await?;
    assert_eq!(
        (status, code(&problem)),
        (StatusCode::CONFLICT, "idempotency-conflict")
    );
    assert!(problem.get("weights").is_none());
    let (status, _) = post(
        &served,
        PREFERENCES,
        SUBJECT,
        "erase-2",
        &with_parent(body, &created),
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    finish(served).await
}

#[tokio::test]
async fn a_revision_survives_a_restart_of_its_store() -> TestResult {
    let served = served(ALL_REVISION_OPERATIONS)?;
    let (_, created) = post(&served, OPTION_SPECS, SUBJECT, "restart", &two_options()).await?;
    let path = store_path(&served.directory)?;
    served.gateway.shutdown().await?;
    let gateway = compose(&path)?;
    let app = app_of(&gateway);
    let read = send(
        &app,
        "GET",
        &revision_uri(OPTION_SPECS, &created),
        Some(SUBJECT),
        None,
        None,
    )
    .await?;
    assert_eq!(read, (StatusCode::OK, created));
    gateway.shutdown().await?;
    drop(app);
    drop(gateway);
    drop(served);
    Ok(())
}

#[tokio::test]
async fn an_unsupported_schema_version_or_a_malformed_preference_fails_before_commit() -> TestResult
{
    let served = served(ALL_REVISION_OPERATIONS)?;
    let weight = |dimension: &str, weight_micro: i64| json!({"dimension": dimension, "weight_micro": weight_micro});
    let too_many = (0..65)
        .map(|index| weight(&format!("d{index}"), 1))
        .collect::<Vec<_>>();
    for (body, expected) in [
        (
            json!({"schema_version": 2, "weights": [weight("nature", 1)]}),
            "unsupported-version",
        ),
        (json!({"weights": [weight("nature", 1)]}), "invalid-request"),
        (
            json!({"schema_version": 1, "weights": [weight("nature", 1)], "extra": true}),
            "invalid-request",
        ),
        (preference(json!([])), "invalid-request"),
        (preference(json!(too_many)), "invalid-request"),
        (preference(json!([weight("Nature", 1)])), "invalid-request"),
        (preference(json!([weight("", 1)])), "invalid-request"),
        (preference(json!([weight("0a", 1)])), "invalid-request"),
        (preference(json!([weight("_a", 1)])), "invalid-request"),
        (preference(json!([weight("a b", 1)])), "invalid-request"),
        (
            preference(json!([weight(&"a".repeat(129), 1)])),
            "invalid-request",
        ),
        (
            preference(json!([weight("nature", 1_000_001)])),
            "invalid-request",
        ),
        (
            preference(json!([weight("nature", -1_000_001)])),
            "invalid-request",
        ),
        (
            preference(json!([weight("nature", 1), weight("nature", 2)])),
            "invalid-request",
        ),
        (
            json!({"schema_version": 1, "weights": [weight("nature", 1)],
                   "parent": {"id": "not-a-ulid", "revision": 1}}),
            "invalid-request",
        ),
        (
            json!({"schema_version": 1, "weights": [weight("nature", 1)],
                   "parent": {"id": EntityId::new().inner().to_string().to_lowercase(), "revision": 1}}),
            "invalid-request",
        ),
        (
            json!({"schema_version": 1, "weights": [weight("nature", 1)],
                   "parent": {"id": EntityId::new().inner().to_string(), "revision": 0}}),
            "invalid-request",
        ),
        (
            json!({"schema_version": 1, "weights": [weight("nature", 1)],
                   "parent": {"id": EntityId::new().inner().to_string(), "revision": 9_007_199_254_740_992_u64}}),
            "invalid-request",
        ),
    ] {
        let (status, problem) = post(&served, PREFERENCES, SUBJECT, "malformed", &body).await?;
        assert_eq!(
            (status, code(&problem)),
            (StatusCode::BAD_REQUEST, expected),
            "{body}"
        );
        assert_eq!(problem["instance"], PREFERENCES);
    }
    // Nothing above committed: the malformed key was never recorded.
    let body = preference(json!([weight("nature", 1)]));
    let before = commits(&served.gateway);
    let (status, _) = post(&served, PREFERENCES, SUBJECT, "malformed", &body).await?;
    assert_eq!(status, StatusCode::CREATED);
    assert_commits(&served.gateway, PREFERENCES, before);
    finish(served).await
}

#[tokio::test]
async fn a_malformed_option_spec_fails_before_commit() -> TestResult {
    let served = served(ALL_REVISION_OPERATIONS)?;
    let labelled = |label: &str| json!({"key": "coast", "label": label, "tags": []});
    let tagged = |tags: Value| json!({"key": "coast", "label": "Coast", "tags": tags});
    let leaning =
        |lean: i64| json!({"key": "coast", "label": "Coast", "tags": [], "lean_hint_micro": lean});
    let placed = |x_micro: i64, z_micro: i64| {
        json!({"key": "coast", "label": "Coast", "tags": [],
               "coordinates": {"x_micro": x_micro, "z_micro": z_micro}})
    };
    let too_many_tags = (0..17).map(|index| format!("t{index}")).collect::<Vec<_>>();
    let too_many_options = (0..17)
        .map(|index| option(&format!("o{index}")))
        .collect::<Vec<_>>();
    for (body, expected) in [
        (
            json!({"schema_version": 7, "options": [option("coast"), option("city")]}),
            "unsupported-version",
        ),
        (option_spec(json!([option("coast")])), "invalid-request"),
        (option_spec(json!(too_many_options)), "invalid-request"),
        (
            option_spec(json!([option("Coast"), option("city")])),
            "invalid-request",
        ),
        (
            option_spec(json!([labelled(""), option("city")])),
            "invalid-request",
        ),
        (
            option_spec(json!([labelled(&"é".repeat(65)), option("city")])),
            "invalid-request",
        ),
        (
            option_spec(json!([labelled("tab\there"), option("city")])),
            "invalid-request",
        ),
        (
            option_spec(json!([labelled("del\u{7f}"), option("city")])),
            "invalid-request",
        ),
        (
            option_spec(json!([tagged(json!(too_many_tags)), option("city")])),
            "invalid-request",
        ),
        (
            option_spec(json!([tagged(json!(["Bad"])), option("city")])),
            "invalid-request",
        ),
        (
            option_spec(json!([tagged(json!(["a", "a"])), option("city")])),
            "invalid-request",
        ),
        (
            option_spec(json!([leaning(1_000_001), option("city")])),
            "invalid-request",
        ),
        (
            option_spec(json!([placed(9_007_199_254_740_992, 0), option("city")])),
            "invalid-request",
        ),
        (
            option_spec(json!([placed(0, -9_007_199_254_740_992), option("city")])),
            "invalid-request",
        ),
        (
            option_spec(json!([option("coast"), option("coast")])),
            "invalid-request",
        ),
    ] {
        let (status, problem) = post(&served, OPTION_SPECS, SUBJECT, "malformed", &body).await?;
        assert_eq!(
            (status, code(&problem)),
            (StatusCode::BAD_REQUEST, expected),
            "{body}"
        );
    }
    let before = commits(&served.gateway);
    let (status, _) = post(&served, OPTION_SPECS, SUBJECT, "malformed", &two_options()).await?;
    assert_eq!(status, StatusCode::CREATED);
    assert_commits(&served.gateway, OPTION_SPECS, before);
    finish(served).await
}

#[tokio::test]
async fn extreme_values_pass_and_a_missing_key_or_a_bad_path_fails() -> TestResult {
    let served = served(ALL_REVISION_OPERATIONS)?;
    // The extreme values are accepted and answered unchanged; tags are a
    // set, answered in byte order.
    let (status, created) = post(
        &served,
        OPTION_SPECS,
        SUBJECT,
        "extremes",
        &option_spec(json!([
            {"key": "coast", "label": "é".repeat(64), "tags": ["quiet", "nature"],
             "lean_hint_micro": -1_000_000,
             "coordinates": {"x_micro": -9_007_199_254_740_991_i64, "z_micro": 9_007_199_254_740_991_i64}},
            option("city"),
        ])),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["options"][0]["tags"], json!(["nature", "quiet"]));
    assert_eq!(created["options"][0]["lean_hint_micro"], -1_000_000);
    assert_eq!(
        created["options"][0]["coordinates"]["z_micro"],
        9_007_199_254_740_991_i64
    );
    // After a lower-case first letter, a digit alone or `_`, `.` and `-`
    // alone keep a key canonical.
    let (status, created) = post(
        &served,
        PREFERENCES,
        SUBJECT,
        "canonical-keys",
        &preference(json!([
            {"dimension": "season2", "weight_micro": 1},
            {"dimension": "a_b.c-d", "weight_micro": -1},
        ])),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        created["weights"],
        json!([
            {"dimension": "a_b.c-d", "weight_micro": -1},
            {"dimension": "season2", "weight_micro": 1},
        ])
    );
    // A missing Idempotency-Key and a non-canonical path are invalid.
    let (status, problem) = send(
        &served.app,
        "POST",
        PREFERENCES,
        Some(SUBJECT),
        None,
        Some(&preference(
            json!([{"dimension": "nature", "weight_micro": 1}]),
        )),
    )
    .await?;
    assert_eq!(
        (status, code(&problem)),
        (StatusCode::BAD_REQUEST, "invalid-request")
    );
    for uri in [
        format!("{PREFERENCES}/not-a-ulid/revisions/1"),
        format!("{OPTION_SPECS}/{}/revisions/0", EntityId::new().inner()),
    ] {
        let (status, problem) = get(&served, &uri, SUBJECT).await?;
        assert_eq!(
            (status, code(&problem)),
            (StatusCode::BAD_REQUEST, "invalid-request")
        );
    }
    finish(served).await
}

#[tokio::test]
async fn every_operation_needs_its_own_grant() -> TestResult {
    let served = served([GatewayOperationV1::READ_SESSION])?;
    let body = preference(json!([{"dimension": "nature", "weight_micro": 1}]));
    for (method, uri, payload) in [
        ("POST", PREFERENCES.to_owned(), Some(body)),
        ("POST", OPTION_SPECS.to_owned(), Some(two_options())),
        (
            "GET",
            format!("{PREFERENCES}/{}/revisions/1", EntityId::new().inner()),
            None,
        ),
        (
            "GET",
            format!("{OPTION_SPECS}/{}/revisions/1", EntityId::new().inner()),
            None,
        ),
    ] {
        let (status, problem) = send(
            &served.app,
            method,
            &uri,
            Some(SUBJECT),
            Some("grant"),
            payload.as_ref(),
        )
        .await?;
        assert_eq!(
            (status, code(&problem)),
            (StatusCode::FORBIDDEN, "unauthorized"),
            "{uri}"
        );
        // A request without an actor is unauthenticated.
        let (status, _) = send(
            &served.app,
            method,
            &uri,
            None,
            Some("grant"),
            payload.as_ref(),
        )
        .await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
    }
    finish(served).await
}

#[tokio::test]
async fn a_composition_without_a_principal_or_a_store_fails_closed() -> TestResult {
    // A harness Gateway that protects nothing has no Principal to scope a
    // revision to.
    let host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    let open = Gateway::unprotected_for_harness(host)?;
    let app = app_of(&open);
    let body = preference(json!([{"dimension": "nature", "weight_micro": 1}]));
    for (method, uri, payload) in [
        ("POST", PREFERENCES.to_owned(), Some(&body)),
        (
            "GET",
            format!("{PREFERENCES}/{}/revisions/1", EntityId::new().inner()),
            None,
        ),
    ] {
        let (status, problem) =
            send(&app, method, &uri, Some(SUBJECT), Some("open"), payload).await?;
        assert_eq!(
            (status, code(&problem)),
            (StatusCode::UNAUTHORIZED, "unauthenticated")
        );
    }
    open.shutdown().await?;
    drop(app);
    drop(open);
    // A store without the revision port answers unavailable.
    let generic = Gateway::new(pos_store::open_store(StoreConfig::Memory)?);
    let key = GatewayRevisionKeyV1::new(PreferenceFamily::KIND, [1; 16], NonZeroU64::MIN);
    assert_eq!(
        generic
            .store
            .gateway_revision(move |port| port.load_gateway_revision(key))
            .await
            .map_err(|error| format!("{error:?}"))?,
        Err(GatewayRevisionErrorV1::Unavailable)
    );
    generic.shutdown().await?;
    drop(generic);
    Ok(())
}

/// Run `sql` on the served store through a separate connection, as a
/// faulty or foreign writer would.
fn corrupt(served: &Served, sql: &str) -> TestResult {
    let connection = rusqlite::Connection::open(store_path(&served.directory)?)?;
    connection.execute_batch(sql)?;
    Ok(())
}

#[tokio::test]
async fn a_stored_revision_this_gateway_cannot_trust_fails_closed() -> TestResult {
    let served = served(ALL_REVISION_OPERATIONS)?;
    let body = |weight_micro: i64| {
        preference(json!([{"dimension": "nature", "weight_micro": weight_micro}]))
    };
    let mut uris = Vec::new();
    for (index, sql) in [
        // Content that is not a person row.
        "UPDATE gateway_revisions SET content = x'ff' WHERE revision = 1 AND resource_id = ?",
        // A canonical mode profile this Gateway does not know.
        "UPDATE gateway_revisions SET mode_profile_id = 'gateway-mode-other-v1' \
         WHERE resource_id = ?",
        // A mode profile reference that is not canonical.
        "UPDATE gateway_revisions SET mode_profile_id = 'Not Canonical' WHERE resource_id = ?",
    ]
    .into_iter()
    .enumerate()
    {
        let key = format!("untrusted-{index}");
        let weight = i64::try_from(index)? + 1;
        let (status, created) = post(&served, PREFERENCES, SUBJECT, &key, &body(weight)).await?;
        assert_eq!(status, StatusCode::CREATED);
        let id = Ulid::from_string(created["id"].as_str().ok_or("created id")?)?;
        let connection = rusqlite::Connection::open(store_path(&served.directory)?)?;
        assert_eq!(connection.execute(sql, [id.to_bytes()])?, 1, "{sql}");
        uris.push(revision_uri(PREFERENCES, &created));
    }
    for uri in &uris {
        let (status, problem) = get(&served, uri, SUBJECT).await?;
        assert_eq!(
            (status, code(&problem)),
            (StatusCode::INTERNAL_SERVER_ERROR, "internal-safe-failure"),
            "{uri}"
        );
    }
    // A store that lost its tombstones is temporarily unavailable.
    corrupt(&served, "DROP TABLE gateway_revision_tombstones")?;
    let unknown = format!("{PREFERENCES}/{}/revisions/1", EntityId::new().inner());
    let (status, problem) = get(&served, &unknown, SUBJECT).await?;
    assert_eq!(
        (status, code(&problem), problem["retryable"].clone()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily-unavailable",
            json!(true)
        )
    );
    finish(served).await
}

/// The stored content of the revision of the resource `id`.
fn content_of(served: &Served, id: [u8; 16]) -> TestResult<Vec<u8>> {
    let connection = rusqlite::Connection::open(store_path(&served.directory)?)?;
    Ok(connection.query_row(
        "SELECT content FROM gateway_revisions WHERE resource_id = ?",
        [id],
        |row| row.get(0),
    )?)
}

/// Overwrite the stored content of the revision of the resource `id`.
fn put_content(served: &Served, id: [u8; 16], content: &[u8]) -> TestResult {
    let connection = rusqlite::Connection::open(store_path(&served.directory)?)?;
    let changed = connection.execute(
        "UPDATE gateway_revisions SET content = ?1 WHERE resource_id = ?2",
        rusqlite::params![content, id],
    )?;
    assert_eq!(changed, 1);
    Ok(())
}

/// The resource id and read path of a new Preference of [`SUBJECT`] under
/// `key` that weighs `dimension`.
async fn created_row(
    served: &Served,
    key: &str,
    dimension: &str,
) -> TestResult<([u8; 16], String)> {
    let body = preference(json!([{"dimension": dimension, "weight_micro": 5}]));
    let (status, created) = post(served, PREFERENCES, SUBJECT, key, &body).await?;
    assert_eq!(status, StatusCode::CREATED);
    let id = Ulid::from_string(created["id"].as_str().ok_or("created id")?)?;
    Ok((id.to_bytes(), revision_uri(PREFERENCES, &created)))
}

/// A row's content opens only as the row it was written as: two rows with
/// their contents swapped, and one with a byte changed, are `500` with none of
/// the text.
#[tokio::test]
async fn swapped_or_altered_row_content_is_never_served() -> TestResult {
    let served = served(ALL_REVISION_OPERATIONS)?;
    let dimensions = ["quokka_habitat", "numbat_range", "bilby_burrow"];
    let (first, first_uri) = created_row(&served, "one", dimensions[0]).await?;
    let (second, second_uri) = created_row(&served, "two", dimensions[1]).await?;
    let (third, third_uri) = created_row(&served, "three", dimensions[2]).await?;
    let first_content = content_of(&served, first)?;
    put_content(&served, first, &content_of(&served, second)?)?;
    put_content(&served, second, &first_content)?;
    let mut altered = content_of(&served, third)?;
    *altered.last_mut().ok_or("empty content")? ^= 1;
    put_content(&served, third, &altered)?;
    for uri in [first_uri, second_uri, third_uri] {
        let (status, problem) = get(&served, &uri, SUBJECT).await?;
        assert_eq!(
            (status, code(&problem)),
            (StatusCode::INTERNAL_SERVER_ERROR, "internal-safe-failure"),
            "{uri}"
        );
        let shown = problem.to_string();
        for dimension in dimensions {
            assert!(!shown.contains(dimension), "{shown}");
        }
    }
    finish(served).await
}

/// The statuses of reading `uri` as its subject and as another actor.
async fn statuses(app: &Router, uri: &str) -> TestResult<(StatusCode, StatusCode)> {
    let (own, _) = send(app, "GET", uri, Some(SUBJECT), None, None).await?;
    let (other, _) = send(app, "GET", uri, Some(OTHER), None, None).await?;
    Ok((own, other))
}

/// Another actor gets `404` for a revision that its subject can't open: a
/// damaged one, and any one when the Gateway has no key file.
#[tokio::test]
async fn another_actor_reads_no_revision_that_cannot_be_opened() -> TestResult {
    let served = served(ALL_REVISION_OPERATIONS)?;
    let (_, sound) = created_row(&served, "sound", "nature").await?;
    let (id, damaged) = created_row(&served, "damaged", "nature").await?;
    put_content(&served, id, &[0xff])?;
    assert_eq!(
        statuses(&served.app, &damaged).await?,
        (StatusCode::INTERNAL_SERVER_ERROR, StatusCode::NOT_FOUND)
    );

    // The same store, served without a key file.
    served.gateway.shutdown().await?;
    let gateway = compose_with(&store_path(&served.directory)?, &[])?;
    let app = app_of(&gateway);
    assert_eq!(
        statuses(&app, &sound).await?,
        (StatusCode::SERVICE_UNAVAILABLE, StatusCode::NOT_FOUND)
    );
    assert_eq!(
        statuses(&app, &damaged).await?,
        (StatusCode::INTERNAL_SERVER_ERROR, StatusCode::NOT_FOUND)
    );
    gateway.shutdown().await?;
    drop(app);
    drop(gateway);
    drop(served);
    Ok(())
}

/// Copy the first stored revision to 4,094 more resources of its subject.
const FILL_SUBJECT_REVISIONS: &str = "
    WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 4094)
    INSERT INTO gateway_revisions
        (kind, resource_id, revision, subject, digest, principal_id, mode_profile_id,
         mode_profile_digest, binding_epoch, content)
    SELECT r.kind, randomblob(16), 1, r.subject, r.digest, r.principal_id, r.mode_profile_id,
           r.mode_profile_digest, r.binding_epoch, r.content
    FROM n, (SELECT * FROM gateway_revisions LIMIT 1) AS r";

/// Fill [`SUBJECT`] to one revision below its limit, then commit the last
/// one it may.
async fn fill_to_the_limit(served: &Served, body: &Value) -> TestResult<Value> {
    let (status, _) = post(served, PREFERENCES, SUBJECT, "limit-0", body).await?;
    assert_eq!(status, StatusCode::CREATED);
    corrupt(served, FILL_SUBJECT_REVISIONS)?;
    let (status, last) = post(served, PREFERENCES, SUBJECT, "limit-1", body).await?;
    assert_eq!(status, StatusCode::CREATED);
    Ok(last)
}

/// An exact retry of an admitted request still answers it, and another
/// subject of the Principal is unaffected.
async fn assert_limit_spares_retries_and_others(
    served: &Served,
    body: &Value,
    last: Value,
) -> TestResult {
    assert_eq!(
        post(served, PREFERENCES, SUBJECT, "limit-1", body).await?,
        (StatusCode::OK, last)
    );
    let (status, _) = post(served, PREFERENCES, OTHER, "limit-4", body).await?;
    assert_eq!(status, StatusCode::CREATED);
    Ok(())
}

#[tokio::test]
async fn a_subject_at_its_revision_limit_is_refused_permanently() -> TestResult {
    let served = served(ALL_REVISION_OPERATIONS)?;
    let body = preference(json!([{"dimension": "nature", "weight_micro": 1}]));
    let last = fill_to_the_limit(&served, &body).await?;
    let (status, problem) = post(&served, PREFERENCES, SUBJECT, "limit-2", &body).await?;
    assert_eq!(
        (status, code(&problem), problem["retryable"].clone()),
        (
            StatusCode::TOO_MANY_REQUESTS,
            "resource-limit-exceeded",
            json!(false)
        )
    );
    let (status, problem) = post(&served, OPTION_SPECS, SUBJECT, "limit-3", &two_options()).await?;
    assert_eq!(
        (status, code(&problem)),
        (StatusCode::TOO_MANY_REQUESTS, "resource-limit-exceeded")
    );
    assert_limit_spares_retries_and_others(&served, &body, last).await?;
    finish(served).await
}

#[tokio::test]
async fn a_writer_whose_binding_moved_commits_nothing_and_stops() -> TestResult {
    let served = served(ALL_REVISION_OPERATIONS)?;
    // Another process migrated the store: its persisted epoch moved on.
    corrupt(
        &served,
        "UPDATE gateway_mode_binding SET binding_epoch = 2;
         INSERT INTO gateway_mode_binding_history (binding_epoch, profile_id, profile_digest, kind)
         SELECT 2, profile_id, profile_digest, 3 FROM gateway_mode_binding_history
         WHERE binding_epoch = 1;",
    )?;
    let body = preference(json!([{"dimension": "nature", "weight_micro": 1}]));
    let response = served
        .app
        .clone()
        .oneshot(
            Request::builder()
                .header("host", "localhost")
                .method("POST")
                .uri(PREFERENCES)
                .header("content-type", "application/json")
                .header(ACTOR_ENTITY_HEADER, SUBJECT)
                .header("idempotency-key", "stale")
                .body(Body::from(body.to_string()))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response
        .extensions()
        .get::<crate::mode_profile::ModeBindingStaleResponseV1>()
        .is_some());
    let connection = rusqlite::Connection::open(store_path(&served.directory)?)?;
    let rows: i64 = connection.query_row("SELECT COUNT(*) FROM gateway_revisions", [], |row| {
        row.get(0)
    })?;
    assert_eq!(rows, 0);
    drop(connection);
    drop(response);
    finish(served).await
}

#[tokio::test]
async fn each_operation_records_the_denial_of_an_uncovered_actor() -> TestResult {
    use pos_core::AuthorityPersistencePortV1 as _;
    let served = served(ALL_REVISION_OPERATIONS)?;
    let path = store_path(&served.directory)?;
    let recorded = || -> TestResult<usize> {
        Ok(SqliteStore::open(&path)?
            .load_authorization_denials(0, 64)
            .map_err(|error| format!("{error:?}"))?
            .len())
    };
    assert_eq!(recorded()?, 0);
    let stranger = EntityId::new().to_string();
    let body = preference(json!([{"dimension": "nature", "weight_micro": 1}]));
    let unknown = EntityId::new().inner();
    for (index, (method, uri, payload)) in [
        ("POST", PREFERENCES.to_owned(), Some(body)),
        ("GET", format!("{PREFERENCES}/{unknown}/revisions/1"), None),
        ("POST", OPTION_SPECS.to_owned(), Some(two_options())),
        ("GET", format!("{OPTION_SPECS}/{unknown}/revisions/1"), None),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, problem) = send(
            &served.app,
            method,
            &uri,
            Some(stranger.as_str()),
            Some("stranger"),
            payload.as_ref(),
        )
        .await?;
        assert_eq!(
            (status, code(&problem)),
            (StatusCode::FORBIDDEN, "unauthorized"),
            "{uri}"
        );
        // The denial was durably recorded before it was answered.
        assert_eq!(recorded()?, index + 1, "{uri}");
    }
    finish(served).await
}

#[test]
fn a_store_command_that_never_ran_answers_as_every_gateway_operation() {
    // Not reachable over HTTP: a closed store fails the authority read that
    // precedes every revision command.
    for (error, status) in [
        (StoreExecutorError::Saturated, StatusCode::TOO_MANY_REQUESTS),
        (StoreExecutorError::Closed, StatusCode::SERVICE_UNAVAILABLE),
        (
            StoreExecutorError::Unhealthy,
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        assert_eq!(
            RevisionFailureV1::from(error).into_response().status(),
            status
        );
    }
    assert_eq!(
        settled::<()>(Err(StoreExecutorError::DeadlineExceeded))
            .map_err(|failure| failure.into_response().status()),
        Err(StatusCode::SERVICE_UNAVAILABLE)
    );
}

#[test]
fn a_frozen_subject_is_refused_as_deleted_and_not_retryable() -> TestResult {
    let response = store_failure(GatewayRevisionErrorV1::SubjectFrozen);
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let problem = response
        .extensions()
        .get::<crate::problem::ProblemV1>()
        .map(|problem| problem.body("/"))
        .ok_or("no problem")?;
    assert_eq!(
        (code(&problem), problem["retryable"].clone()),
        ("deleted", json!(false))
    );
    Ok(())
}

/// Every byte of the store's files.
fn stored_bytes(served: &Served) -> TestResult<Vec<u8>> {
    let mut bytes = Vec::new();
    for entry in std::fs::read_dir(served.directory.path())? {
        bytes.extend(std::fs::read(entry?.path())?);
    }
    Ok(bytes)
}

fn holds(bytes: &[u8], wanted: &[u8]) -> bool {
    bytes.windows(wanted.len()).any(|window| window == wanted)
}

#[tokio::test]
async fn the_store_keeps_no_revision_content_or_blind_in_the_clear() -> TestResult {
    let served = served(ALL_REVISION_OPERATIONS)?;
    let body = preference(json!([{"dimension": "quokka_habitat", "weight_micro": 5}]));
    let options = option_spec(json!([
        {"key": "coast", "label": "Visit the numbats", "tags": ["quokka_habitat"]},
        option("city"),
    ]));
    for (collection, body) in [(PREFERENCES, body), (OPTION_SPECS, options)] {
        let (status, first) = post(&served, collection, SUBJECT, "clear-1", &body).await?;
        assert_eq!(status, StatusCode::CREATED);
        let (status, second) = post(&served, collection, SUBJECT, "clear-2", &body).await?;
        assert_eq!(status, StatusCode::CREATED);
        // Equal contents have their own blinds, so their digests differ.
        assert_ne!(blind_of(&first)?, blind_of(&second)?);
        assert_ne!(first["digest"], second["digest"]);
        let stored = stored_bytes(&served)?;
        for revision in [&first, &second] {
            let blind = blind_of(revision)?.into_array();
            assert!(!holds(&stored, &blind));
        }
        for text in ["quokka_habitat", "numbats"] {
            assert!(!holds(&stored, text.as_bytes()), "{text}");
        }
    }
    // A request digest covers its blind too, so no stored one matches a guess.
    let connection = rusqlite::Connection::open(store_path(&served.directory)?)?;
    let distinct: i64 = connection.query_row(
        "SELECT COUNT(DISTINCT request_digest) FROM gateway_revision_requests",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(distinct, 4);
    drop(connection);
    finish(served).await
}

/// Without a key file nothing is stored and the rest works.
#[tokio::test]
async fn a_create_without_a_key_file_is_refused_and_stores_nothing() -> TestResult {
    let served = served_with(ALL_REVISION_OPERATIONS, &[])?;
    for (collection, body) in [
        (
            PREFERENCES,
            preference(json!([{"dimension": "nature", "weight_micro": 1}])),
        ),
        (OPTION_SPECS, two_options()),
    ] {
        // The same key is refused again: the first refusal recorded nothing.
        for _ in 0..2 {
            let (status, problem) = post(&served, collection, SUBJECT, "keyless", &body).await?;
            assert_eq!(
                (status, code(&problem), problem["retryable"].clone()),
                (StatusCode::CONFLICT, "incompatible-profile", json!(false))
            );
        }
    }
    let unknown = format!("{PREFERENCES}/{}/revisions/1", EntityId::new().inner());
    let (status, problem) = get(&served, &unknown, SUBJECT).await?;
    assert_eq!(
        (status, code(&problem)),
        (StatusCode::NOT_FOUND, "not-found-or-unavailable")
    );
    let connection = rusqlite::Connection::open(store_path(&served.directory)?)?;
    let rows: i64 = connection.query_row("SELECT COUNT(*) FROM gateway_revisions", [], |row| {
        row.get(0)
    })?;
    assert_eq!(rows, 0);
    drop(connection);
    finish(served).await
}
