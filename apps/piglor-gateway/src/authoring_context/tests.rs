//! Public-interface and golden-example tests for `GET /v1/authoring-context`.

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    response::IntoResponse,
};
use piglor_ledger::LedgerView;
use pos_core::{EntityId, PrincipalRefV1};
use pos_runtime::{ErasureCoordinatorCompositionV1, ErasureExecutionHostV1};
use pos_store::{sqlite::SqliteStore, StoreConfig};
use serde_json::Value;
use tower::ServiceExt;
use ulid::Ulid;

use super::*;
use crate::{
    local_principal::{local_gateway, provision_on_host, LocalPrincipalProvisionV1},
    mode_profile::{
        bind_test_store, migrate_gateway_mode_v1, test_attach_host, test_binding,
        GatewayModeProfileIdV1, ModeBindingStaleResponseV1,
    },
    operation::ACTOR_ENTITY_HEADER,
    router, spectator_router,
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    world_bodies::provision_world_bodies_on_host,
    AppState, GatewayOperationV1, LedgerWriteMode,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const PRINCIPAL: &str = "01JC0GATEWAYW90PR1NC1PA1A1";
const ACTOR: &str = "01JC0GATEWAYF1XTVREACT0R00";
const GOVERNANCE: &str = "01JC0GATEWAYW90G0VERNANCE1";
const BODY_ONE: &str = "01JC0GATEWAYF1XTVREB0DY000";
const BODY_TWO: &str = "01JC0GATEWAYF1XTVREB0DY001";

fn entity(text: &str) -> TestResult<EntityId> {
    Ok(EntityId::from_ulid(Ulid::from_string(text)?))
}

fn principal(text: &str) -> TestResult<PrincipalRefV1> {
    Ok(PrincipalRefV1::try_new(
        Ulid::from_string(text)?.to_bytes(),
        "local",
    )?)
}

#[test]
fn golden_examples_match_host_serialization() -> TestResult {
    let catalogue = crate::scenario_room::room_catalogue();
    let admitted = catalogue_plugins(&catalogue);

    let local_example: Value = serde_json::from_str(include_str!(
        "../../../../contracts/gateway/v1/examples/authoring-context-local.json"
    ))?;
    let local_context = GatewayAuthoringContextV1::build(AuthoringContextInputV1 {
        principal: principal(PRINCIPAL)?,
        session_generation: 1,
        redaction_generation: 0,
        world_bodies_head: 1,
        catalogue_generation: ADMITTED_PLUGINS_CATALOGUE_GENERATION,
        mode: test_binding(GatewayModeProfileIdV1::Local, []).session_mode(),
        governance_record_id: Some(entity(GOVERNANCE)?),
        admitted_plugins: admitted.clone(),
        world_bodies: vec![entity(BODY_ONE)?],
    })?;
    assert_eq!(local_context.to_json(), local_example["response"]["body"]);

    let air_gapped_example: Value = serde_json::from_str(include_str!(
        "../../../../contracts/gateway/v1/examples/authoring-context-air-gapped.json"
    ))?;
    let air_gapped_context = GatewayAuthoringContextV1::build(AuthoringContextInputV1 {
        principal: principal(PRINCIPAL)?,
        session_generation: 1,
        redaction_generation: 0,
        world_bodies_head: 0,
        catalogue_generation: ADMITTED_PLUGINS_CATALOGUE_GENERATION,
        mode: test_binding(GatewayModeProfileIdV1::AirGapped, []).session_mode(),
        governance_record_id: None,
        admitted_plugins: admitted,
        world_bodies: Vec::new(),
    })?;
    assert_eq!(
        air_gapped_context.to_json(),
        air_gapped_example["response"]["body"]
    );
    Ok(())
}

#[test]
fn compiled_catalogue_matches_catalogue_generation() -> TestResult {
    let catalogue = crate::scenario_room::room_catalogue();
    let admitted = canonical_admitted_plugins(&catalogue_plugins(&catalogue))?;
    let entries = admitted
        .iter()
        .map(|plugin| {
            (
                plugin.plugin_id.as_str(),
                plugin.version.as_str(),
                plugin.release_digest.as_str(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(ADMITTED_PLUGINS_CATALOGUE_GENERATION, 2);
    assert_eq!(
        entries,
        [
            (
                "agent",
                "9529bf5e0dad3b2cc2631138f057896065e5cd887e1db5ac9575371bccaf2070",
            ),
            (
                "gateway-world-actions",
                "988699bb5d887cb637e7c64990b000b08d285236b106681756225da87394e403",
            ),
            (
                "society-area-a",
                "261860904bc2752794182987a8154c8a78d6915bea1b93fb79938a16c05511af",
            ),
            (
                "society-area-b",
                "327302d54c526b9a7ad2c28e6a60ac2ff1860142f17b0ef04c72bd52a5ab0bc1",
            ),
            (
                "society-area-c",
                "986b3b6c4979cd5ed2cb1f369b96f3ce9fd8754e033d21aeccf514ac049ef8b8",
            ),
        ]
        .map(|(plugin_id, digest)| (plugin_id, "0.1.0", digest))
    );
    Ok(())
}

fn plugin_entry(plugin_id: &str, version: &str, release_digest: [u8; 32]) -> AdmittedPluginEntryV1 {
    AdmittedPluginEntryV1 {
        plugin_id: plugin_id.to_owned(),
        version: version.to_owned(),
        release_digest,
    }
}

#[test]
fn strict_semver_core_rejects_leading_zeros_and_invalid_parts() {
    let semver = |major, minor, patch| {
        Some(SemVerCoreV1 {
            major,
            minor,
            patch,
        })
    };
    assert_eq!(parse_strict_semver_core("0.0.0"), semver(0, 0, 0));
    assert_eq!(parse_strict_semver_core("0.1.0"), semver(0, 1, 0));
    assert_eq!(parse_strict_semver_core("1.10.2"), semver(1, 10, 2));
    assert_eq!(
        parse_strict_semver_core("999999999.0.1"),
        semver(999_999_999, 0, 1)
    );
    for invalid in [
        "",
        "01.0.0",
        "1.02.0",
        "1.0.03",
        "1.2",
        "1.2.3.4",
        "1000000000.0.0",
        "1.a.0",
        "1.2.3-rc.1",
        "1",
        "1..0",
    ] {
        assert_eq!(parse_strict_semver_core(invalid), None, "{invalid}");
    }
}

#[test]
fn admitted_plugins_sort_numerically_and_fail_closed_on_bounds() -> TestResult {
    let digest_a = [0x11; 32];
    let digest_b = [0x22; 32];
    let sorted = canonical_admitted_plugins(&[
        plugin_entry("beta_0.1-z", "0.1.0", digest_a),
        plugin_entry("alpha", "1.10.0", digest_b),
        plugin_entry("alpha", "1.2.0", digest_a),
    ])?;
    let keys = sorted
        .iter()
        .map(|entry| (entry.plugin_id.as_str(), entry.version.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        keys,
        vec![
            ("alpha", "1.2.0"),
            ("alpha", "1.10.0"),
            ("beta_0.1-z", "0.1.0"),
        ]
    );

    let exact_len_id = "a".repeat(MAX_PLUGIN_ID_BYTES);
    assert!(
        canonical_admitted_plugins(&[plugin_entry(exact_len_id.as_str(), "0.1.0", digest_a)])
            .is_ok()
    );
    let long_id = "a".repeat(MAX_PLUGIN_ID_BYTES + 1);
    for bad_id in ["", long_id.as_str(), "Alpha", "1alpha", "bad/id", "badA"] {
        assert!(
            canonical_admitted_plugins(&[plugin_entry(bad_id, "0.1.0", digest_a)]).is_err(),
            "{bad_id}"
        );
    }
    assert!(canonical_admitted_plugins(&[plugin_entry("alpha", "01.0.0", digest_a)]).is_err());
    assert!(canonical_admitted_plugins(&[
        plugin_entry("alpha", "0.1.0", digest_a),
        plugin_entry("alpha", "0.1.0", digest_b),
    ])
    .is_err());

    let exact_max_plugins = (0..MAX_REQUIRED_PLUGINS_V1)
        .map(|index| plugin_entry(&format!("plugin-{index:02}"), "0.1.0", digest_a))
        .collect::<Vec<_>>();
    assert_eq!(
        canonical_admitted_plugins(&exact_max_plugins)?.len(),
        MAX_REQUIRED_PLUGINS_V1
    );
    let too_many = (0..=MAX_REQUIRED_PLUGINS_V1)
        .map(|index| plugin_entry(&format!("plugin-{index:02}"), "0.1.0", digest_a))
        .collect::<Vec<_>>();
    assert!(canonical_admitted_plugins(&too_many).is_err());
    Ok(())
}

#[test]
fn world_bodies_and_generation_enforce_bounds() -> TestResult {
    let first = entity(BODY_ONE)?;
    let second = entity(BODY_TWO)?;
    assert_eq!(
        canonical_world_bodies(&[second, first])?,
        vec![BODY_ONE.to_owned(), BODY_TWO.to_owned()]
    );
    assert!(canonical_world_bodies(&[first, first]).is_err());

    let exact_max_bodies = (0..MAX_WORLD_BODIES)
        .map(|index| EntityId::from_ulid(Ulid::from_parts(1_700_000_000_000, index as u128)))
        .collect::<Vec<_>>();
    assert_eq!(
        canonical_world_bodies(&exact_max_bodies)?.len(),
        MAX_WORLD_BODIES
    );
    let too_many = (0..=MAX_WORLD_BODIES)
        .map(|index| EntityId::from_ulid(Ulid::from_parts(1_700_000_000_000, index as u128)))
        .collect::<Vec<_>>();
    assert!(canonical_world_bodies(&too_many).is_err());

    assert_eq!(checked_generation(1, 0, 1, 1), Some(3));
    assert_eq!(
        checked_generation(MAX_SAFE_JSON_INTEGER, 0, 0, 0),
        Some(MAX_SAFE_JSON_INTEGER)
    );
    assert_eq!(checked_generation(1, MAX_SAFE_JSON_INTEGER + 1, 0, 0), None);
    assert_eq!(checked_generation(MAX_SAFE_JSON_INTEGER, 1, 0, 0), None);
    assert_eq!(checked_generation(MAX_SAFE_JSON_INTEGER, 0, 1, 0), None);
    assert_eq!(checked_generation(MAX_SAFE_JSON_INTEGER, 0, 0, 1), None);
    assert_eq!(checked_generation(u64::MAX, 1, 0, 0), None);

    let overflow = GatewayAuthoringContextV1::build(AuthoringContextInputV1 {
        principal: principal(PRINCIPAL)?,
        session_generation: MAX_SAFE_JSON_INTEGER,
        redaction_generation: 1,
        world_bodies_head: 0,
        catalogue_generation: 0,
        mode: test_binding(GatewayModeProfileIdV1::Local, []).session_mode(),
        governance_record_id: None,
        admitted_plugins: Vec::new(),
        world_bodies: Vec::new(),
    });
    assert!(overflow.is_err());
    Ok(())
}

fn store_path(directory: &tempfile::TempDir) -> TestResult<String> {
    Ok(directory
        .path()
        .join("gateway.db")
        .to_str()
        .ok_or("temporary path is not UTF-8")?
        .to_owned())
}

async fn send_get(
    app: &axum::Router,
    path: &str,
    actor: Option<&str>,
    origin: Option<&str>,
) -> TestResult<(StatusCode, Option<String>, Value)> {
    let mut builder = Request::builder()
        .method("GET")
        .uri(path)
        .header(header::HOST, "localhost");
    if let Some(actor) = actor {
        builder = builder.header(ACTOR_ENTITY_HEADER, actor);
    }
    if let Some(origin) = origin {
        builder = builder.header(header::ORIGIN, origin);
    }
    let response = app.clone().oneshot(builder.body(Body::empty())?).await?;
    let status = response.status();
    let cache = response
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned);
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await?;
    let body = serde_json::from_slice(&bytes)?;
    Ok((status, cache, body))
}

fn open_sqlite_host(path: &str) -> TestResult<ErasureExecutionHostV1> {
    Ok(open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: path.to_owned(),
        },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )?)
}

fn provisioned_gateway(
    path: &str,
    profile: GatewayModeProfileIdV1,
    grant: GatewayOperationV1,
    governance: Option<EntityId>,
    bodies_doc: Option<&str>,
) -> TestResult<(Gateway, axum::Router)> {
    bind_test_store(&mut SqliteStore::open(path)?, profile)?;
    let provision = LocalPrincipalProvisionV1::try_new_provisioned(
        &principal(PRINCIPAL)?,
        [entity(ACTOR)?],
        [grant],
        None,
        governance,
    )?;
    provision_on_host(&mut open_sqlite_host(path)?, &provision)?;
    if let Some(doc) = bodies_doc {
        provision_world_bodies_on_host(&mut open_sqlite_host(path)?, doc)?;
    }
    let binding = test_binding(profile, []);
    let mut gateway = local_gateway(
        test_attach_host(open_sqlite_host(path)?, &binding),
        None,
        &binding,
        crate::PositiveRegistrationV1::Refused,
    )?;
    gateway.store.lift_deadlines_for_test();
    let app = router(AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    });
    Ok((gateway, app))
}

#[tokio::test]
async fn served_route_discloses_context_tracks_generations_and_enforces_auth() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = store_path(&directory)?;
    let body_doc_one = format!("schema_version = 1\nbodies = [\"{BODY_ONE}\"]\n");
    let (gateway, app) = provisioned_gateway(
        &path,
        GatewayModeProfileIdV1::Local,
        GatewayOperationV1::READ_SESSION,
        Some(entity(GOVERNANCE)?),
        Some(&body_doc_one),
    )?;

    let (status, cache, body) = send_get(&app, "/v1/authoring-context", Some(ACTOR), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cache.as_deref(), Some("no-store"));
    let expected_local: Value = serde_json::from_str(include_str!(
        "../../../../contracts/gateway/v1/examples/authoring-context-local.json"
    ))?;
    assert_eq!(body, expected_local["response"]["body"]);

    let (unauth_status, _, unauth_body) =
        send_get(&app, "/v1/authoring-context", None, None).await?;
    assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);
    assert_eq!(unauth_body["code"], "unauthenticated");
    assert_eq!(unauth_body["instance"], "/v1/authoring-context");

    let (origin_status, _, origin_body) = send_get(
        &app,
        "/v1/authoring-context",
        Some(ACTOR),
        Some("http://evil.example"),
    )
    .await?;
    assert_eq!(origin_status, StatusCode::FORBIDDEN);
    assert_eq!(origin_body["code"], "origin-refused");

    let spectator = spectator_router(AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    });
    let (spec_status, _, spec_body) =
        send_get(&spectator, "/v1/authoring-context", Some(ACTOR), None).await?;
    assert_eq!(spec_status, StatusCode::NOT_FOUND);
    assert_eq!(spec_body["code"], "not-found-or-unavailable");

    drop(app);
    drop(spectator);
    gateway.shutdown().await?;
    drop(gateway);

    // Re-provisioning world bodies advances the world-bodies Logical Head,
    // and raising store redaction_generation advances both redaction_generation
    // and generation.
    let body_doc_two = format!("schema_version = 1\nbodies = [\"{BODY_TWO}\", \"{BODY_ONE}\"]\n");
    provision_world_bodies_on_host(&mut open_sqlite_host(&path)?, &body_doc_two)?;
    {
        let connection = rusqlite::Connection::open(&path)?;
        connection.execute(
            "INSERT INTO erasure_redaction_generation (singleton, generation) VALUES (1, 3) \
             ON CONFLICT(singleton) DO UPDATE SET generation = 3",
            [],
        )?;
    }

    let binding = test_binding(GatewayModeProfileIdV1::Local, []);
    let gateway_two = local_gateway(
        test_attach_host(open_sqlite_host(&path)?, &binding),
        None,
        &binding,
        crate::PositiveRegistrationV1::Refused,
    )?;
    let app_two = router(AppState {
        gateway: gateway_two.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    });
    let (status_two, _, body_two) =
        send_get(&app_two, "/v1/authoring-context", Some(ACTOR), None).await?;
    assert_eq!(status_two, StatusCode::OK);
    assert_eq!(body_two["redaction_generation"], 3);
    assert_eq!(body_two["generation"], 7);
    assert_eq!(body_two["world_bodies"], json!([BODY_ONE, BODY_TWO]));
    assert_ne!(
        body_two["provenance"]["digest"],
        body["provenance"]["digest"]
    );
    drop(app_two);
    gateway_two.shutdown().await?;
    drop(gateway_two);
    Ok(())
}

#[tokio::test]
async fn air_gapped_route_matches_golden_example() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = store_path(&directory)?;
    let (gateway, app) = provisioned_gateway(
        &path,
        GatewayModeProfileIdV1::AirGapped,
        GatewayOperationV1::READ_SESSION,
        None,
        None,
    )?;

    let (status, cache, body) = send_get(&app, "/v1/authoring-context", Some(ACTOR), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cache.as_deref(), Some("no-store"));
    let expected: Value = serde_json::from_str(include_str!(
        "../../../../contracts/gateway/v1/examples/authoring-context-air-gapped.json"
    ))?;
    assert_eq!(body, expected["response"]["body"]);
    drop(app);
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn missing_session_read_grant_is_forbidden() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = store_path(&directory)?;
    let (gateway, app) = provisioned_gateway(
        &path,
        GatewayModeProfileIdV1::Local,
        GatewayOperationV1::CREATE_TIMELINE,
        None,
        None,
    )?;

    let (status, _, body) = send_get(&app, "/v1/authoring-context", Some(ACTOR), None).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "unauthorized");
    assert_eq!(body["instance"], "/v1/authoring-context");
    drop(app);
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn generic_store_snapshot_fails_closed() -> TestResult {
    let gateway = Gateway::new_with_world_bodies(
        Box::new(pos_store::memory::MemoryStore::new()),
        std::iter::empty(),
    );
    let result = gateway
        .store
        .authoring_context_snapshot()
        .await
        .map_err(GatewayError::from);
    assert!(matches!(
        result,
        Err(GatewayError::Store(
            CoreError::ErasureContainmentUnavailable
        ))
    ));
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

fn context_input() -> TestResult<AuthoringContextInputV1> {
    Ok(AuthoringContextInputV1 {
        principal: principal(PRINCIPAL)?,
        session_generation: 1,
        redaction_generation: 0,
        world_bodies_head: 0,
        catalogue_generation: 0,
        mode: test_binding(GatewayModeProfileIdV1::Local, []).session_mode(),
        governance_record_id: None,
        admitted_plugins: Vec::new(),
        world_bodies: Vec::new(),
    })
}

#[test]
fn build_refuses_out_of_bound_bodies_and_plugins() -> TestResult {
    assert!(GatewayAuthoringContextV1::build(context_input()?).is_ok());

    let mut too_many_bodies = context_input()?;
    too_many_bodies.world_bodies = (0..=MAX_WORLD_BODIES)
        .map(|index| EntityId::from_ulid(Ulid::from_parts(1_700_000_000_000, index as u128)))
        .collect();
    assert!(GatewayAuthoringContextV1::build(too_many_bodies).is_err());

    let mut unnamed_plugin = context_input()?;
    unnamed_plugin.admitted_plugins = vec![plugin_entry("", "0.1.0", [0; 32])];
    assert!(GatewayAuthoringContextV1::build(unnamed_plugin).is_err());
    Ok(())
}

#[tokio::test]
async fn a_gateway_protecting_nothing_has_no_authoring_context() -> TestResult {
    let gateway = Gateway::new_with_world_bodies(
        Box::new(pos_store::memory::MemoryStore::new()),
        std::iter::empty(),
    );
    let permit = gateway
        .authorize_operation(GatewayOperationV1::READ_SESSION, None, None, None)
        .await?;
    assert!(matches!(
        gateway.authoring_context_v1(&permit).await,
        Err(GatewayError::AuthorizationUnavailable)
    ));
    drop(permit);
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn corrupt_world_bodies_fails_closed_over_http() -> TestResult {
    use crate::world_bodies::WORLD_BODIES_EVENT_TYPE_V1;
    use pos_core::{world_bodies_timeline, CanonicalBytes, EventDraft, Kind};

    let directory = tempfile::tempdir()?;
    let path = store_path(&directory)?;
    let body_doc = format!("schema_version = 1\nbodies = [\"{BODY_ONE}\"]\n");
    let (gateway, app) = provisioned_gateway(
        &path,
        GatewayModeProfileIdV1::Local,
        GatewayOperationV1::READ_SESSION,
        None,
        Some(&body_doc),
    )?;

    // Append a corrupt WBD1 record on the live host's own connection so
    // authorization still succeeds and GET /v1/authoring-context exercises the
    // post-authorization record error path over HTTP.
    let timeline = world_bodies_timeline();
    let corrupt_draft = EventDraft::new(
        EntityId::from_ulid(timeline.inner()),
        Kind::new(WORLD_BODIES_EVENT_TYPE_V1),
        CanonicalBytes::from_vec(vec![0xff]),
    );
    let appended = gateway
        .store
        .run_on_host(move |host| {
            host.command_sender()?
                .append_bounded(timeline, &[corrupt_draft], u64::MAX)
                .map(drop)
        })
        .await
        .map_err(GatewayError::from)?
        .ok_or("expected host store")?;
    appended?;

    let (corrupt_status, corrupt_cache, corrupt_body) =
        send_get(&app, "/v1/authoring-context", Some(ACTOR), None).await?;
    assert_eq!(corrupt_status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(corrupt_cache.as_deref(), Some("no-store"));
    assert_eq!(corrupt_body["code"], "internal-safe-failure");
    drop(app);
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn stale_mode_binding_fails_closed_with_stale_response() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = store_path(&directory)?;
    let body_doc = format!("schema_version = 1\nbodies = [\"{BODY_ONE}\"]\n");
    let (gateway, app) = provisioned_gateway(
        &path,
        GatewayModeProfileIdV1::Local,
        GatewayOperationV1::READ_SESSION,
        None,
        Some(&body_doc),
    )?;
    drop(app);

    // Migrating the store's mode binding makes the live host's fenced snapshot
    // read fail closed with ModeBindingStale (503 + ModeBindingStaleResponseV1).
    let permit = gateway
        .authorize_operation(
            GatewayOperationV1::READ_SESSION,
            Some(entity(ACTOR)?),
            None,
            None,
        )
        .await?;
    migrate_gateway_mode_v1(
        &path,
        GatewayModeProfileIdV1::Local,
        GatewayModeProfileIdV1::AirGapped,
    )?;
    let stale_err = gateway
        .authoring_context_v1(&permit)
        .await
        .err()
        .ok_or("stale mode binding must fail closed")?;
    assert!(matches!(
        stale_err,
        GatewayError::Store(CoreError::ModeBindingStale)
    ));
    let stale_response = stale_err.into_response();
    assert_eq!(stale_response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(stale_response
        .extensions()
        .get::<ModeBindingStaleResponseV1>()
        .is_some());
    drop(permit);
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn an_unreadable_store_snapshot_refuses_the_context() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = store_path(&directory)?;
    let (gateway, app) = provisioned_gateway(
        &path,
        GatewayModeProfileIdV1::Local,
        GatewayOperationV1::READ_SESSION,
        None,
        None,
    )?;
    let permit = gateway
        .authorize_operation(
            GatewayOperationV1::READ_SESSION,
            Some(entity(ACTOR)?),
            None,
            None,
        )
        .await?;
    gateway.store.shutdown().await.map_err(GatewayError::from)?;
    assert!(gateway.authoring_context_v1(&permit).await.is_err());
    drop(permit);
    drop(gateway);

    let (status, cache, body) = send_get(&app, "/v1/authoring-context", Some(ACTOR), None).await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(cache.as_deref(), Some("no-store"));
    assert_eq!(body["code"], "temporarily-unavailable");
    drop(app);
    Ok(())
}

#[test]
fn the_bundled_plugin_list_is_the_compiled_catalogue() -> TestResult {
    let listed: Value =
        serde_json::from_str(include_str!("../../../../deploy/gateway/plugins.json"))?;
    let catalogue = crate::scenario_room::room_catalogue();
    let compiled = canonical_admitted_plugins(&catalogue_plugins(&catalogue))?
        .into_iter()
        .map(|plugin| {
            serde_json::json!({
                "plugin_id": plugin.plugin_id,
                "release_digest": plugin.release_digest,
                "version": plugin.version,
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(listed, Value::from(compiled));
    Ok(())
}
