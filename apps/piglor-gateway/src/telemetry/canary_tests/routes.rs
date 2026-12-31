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
    sync::{Arc, PoisonError},
    time::{Duration, Instant},
};

use axum::{http::StatusCode, Router};
use piglor_ledger::LedgerView;
use pos_core::{
    local_principal_consent_timeline, CanonicalBytes, ConsentGrantPolicyV1, EntityId,
    ErasureContainmentGateV1, ErasureRecoveryLimitsV1, EventDraft, EventId, EventStore,
    GeoLocationAdmissionFenceV1, Kind, OwnTracksEnrollmentRequestV1, OwnTracksEnrollmentStore,
    PersonEventHeaderV1, PrincipalRefV1, SchemaVersion, Seq, SeqRange, TimelineId, TimelineMeta,
    EVENT_TYPE_CONSENT_GRANTED_V1,
};
use pos_crypto::consent_grant::{
    consent_purpose_plaintext, ConsentGrantPayloadV1, ConsentPurposeCiphertextV1,
};
use pos_plugin_geo::{
    CompactLocationMetadata, CompactLocationObservation, SourceTimeBucket, V1SpatialCloaker,
    Wgs84Point,
};
use pos_plugin_ledger::TomlLedgerStore;
use pos_runtime::ErasureExecutionHostV1;
use pos_store::{
    person_seal::{PersonKeyAtV1, PersonSealerV1},
    person_seal_test_support::TestPersonKeyServiceV1,
    sqlite::SqliteStore,
    StoreConfig,
};
use serde_json::{json, Value};
use ulid::Ulid;

use super::{app_of, id, post, preference, send, signal, TestResult, ACTOR, PRINCIPAL, TRANSCRIPT};
use crate::{
    authorization::test_authorization_for,
    counterfactual_routes::tests::serving_forks,
    decision_preview::{
        route::tests::body_of,
        tests::{on_host, seam, seed, served_granting, store_path, Served, OTHER_ACTOR},
    },
    executor::{
        counterfactual::{
            admission::tests::{installed_for, record_factual},
            records::RoomRevisionRefV1,
        },
        decision_preview::tests::PRINCIPAL as PREVIEW_PRINCIPAL,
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
/// A secret the paired `OwnTracks` device does not hold.
const WRONG_SECRET: [u8; 32] = [0xD9; 32];
/// The location the accepted `OwnTracks` report carries.
const LOCATION: [&str; 2] = ["48.8583701", "2.2944813"];
/// The location the refused reports carry.
const REFUSED_LOCATION: [&str; 2] = ["51.5007292", "-0.1246254"];
/// The request lines of the refusals past validation.
const REFUSALS: [&str; 6] = [
    "route=/v1/scenario-rooms status=409 code=idempotency-conflict",
    "route=/v1/scenario-rooms/{room_id}/revisions status=409 code=append-conflict",
    "route=/v1/bridges/owntracks status=401 code=unauthenticated",
    "route=/v1/bridges/owntracks status=403 code=unauthorized",
    "route=/v1/bridges/owntracks status=503 code=temporarily-unavailable",
    "route=/v1/timelines/{timeline_id}/signals status=503 code=temporarily-unavailable",
];

/// What the routes send as a person's content, besides the location.
const CONTENT: [&str; 14] = [
    "canary-timeline-name",
    "canary-signal-subject",
    "canary_preference_dimension",
    "canary-option-label",
    "canary-option-tag",
    "canary_room_dimension",
    "canary_derived_dimension",
    "canary_reused_key_dimension",
    "canary_stale_dimension",
    "canary-world-timeline",
    "canary-action-kind",
    "canary-rationale",
    "canary-fork-label",
    "canary-member-label",
];

/// The purpose of the consents these Gateways are provisioned with, as it is
/// encrypted into each grant. A route takes no purpose, and the words a
/// consent may govern with stand in clear in the authority grants, so the
/// seeded consents carry their own word.
fn purpose() -> TestResult<Vec<u8>> {
    Ok(consent_purpose_plaintext("demo")?)
}

/// The two coordinates of the reported location's cell, as they are stored.
fn cell_values() -> TestResult<[[u8; 8]; 2]> {
    let [latitude, longitude] = LOCATION;
    let cell = |degrees: &str| -> TestResult<[u8; 8]> {
        Ok(((degrees.parse::<f64>()? / 0.1).round() * 0.1).to_be_bytes())
    };
    Ok([cell(latitude)?, cell(longitude)?])
}

/// Every content value as bytes, the location among them as it is stored and
/// as its cell alone.
fn content() -> TestResult<Vec<Vec<u8>>> {
    let mut values: Vec<Vec<u8>> = CONTENT.map(|value| value.as_bytes().to_vec()).to_vec();
    // The cells come first: each is a part of the stored location.
    values.extend(cell_values()?.map(|cell| cell.to_vec()));
    values.push(location_cell()?);
    values.push(purpose()?);
    Ok(values)
}

/// The database at `path` with its logs.
fn database_files(path: &str) -> TestResult<Vec<u8>> {
    let mut files = fs::read(path)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        files.extend(fs::read(format!("{path}{suffix}")).unwrap_or_default());
    }
    Ok(files)
}

/// Whether `files` holds `value` in clear, hex or Base64.
fn holds(files: &[u8], value: &[u8]) -> bool {
    let found = |files: &[u8], form: &[u8]| files.windows(form.len()).any(|at| at == form);
    let hex = value.iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").ok();
        hex
    });
    found(files, value)
        || found(&files.to_ascii_lowercase(), hex.as_bytes())
        || found(files, base64(value).as_bytes())
}

/// The tables that hold nothing of a person, by the start of their name.
const UNUSED_TABLES: [&str; 12] = [
    "adapter_recording_",
    "artifact_registration",
    "fork_publication_",
    "geographic_cell_admission_",
    "imported_fork_",
    "local_cut_",
    "recipient_",
    "subject_data_append_receipts",
    "subject_key_deletion_receipts",
    "subject_key_staging",
    "world_dependency_branches",
    "world_key_evidence",
];

/// Check that no unused table of the database at `path` has a row.
fn assert_unused_tables_empty(path: &str) -> TestResult {
    let connection = rusqlite::Connection::open(path)?;
    let tables = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for table in tables {
        if UNUSED_TABLES.iter().any(|start| table.starts_with(start)) {
            let rows: i64 =
                connection.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })?;
            assert_eq!(rows, 0, "{table}");
        }
    }
    Ok(())
}

/// The plain digests of every payload that the database at `path` stores
/// sealed, which somebody who guesses a payload can compute.
fn guesses(path: &str) -> TestResult<Vec<[u8; 32]>> {
    let connection = rusqlite::Connection::open(path)?;
    let stored = connection
        .prepare("SELECT payload FROM events")?
        .query_map([], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
    let mut store = SqliteStore::open(path)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let mut guesses = Vec::new();
    for timeline in store.list_timelines()? {
        for event in store.read(timeline.id(), SeqRange::all())? {
            let payload = event.payload.as_slice();
            if !stored.contains(payload) {
                guesses.push(*blake3::hash(payload).as_bytes());
            }
        }
    }
    Ok(guesses)
}

/// Check that the database at `path` holds no content value and no plain
/// digest of one, in any form, and that no unused table has a row.
fn assert_sealed(path: &str) -> TestResult {
    let files = database_files(path)?;
    for value in content()? {
        let clear = String::from_utf8_lossy(&value);
        assert!(!holds(&files, &value), "{clear} is stored in {path}");
        let digest = blake3::hash(&value);
        assert!(
            !holds(&files, digest.as_bytes()),
            "a digest of {clear} is stored in {path}"
        );
    }
    for digest in guesses(path)? {
        assert!(
            !holds(&files, &digest),
            "a payload digest is stored in {path}"
        );
    }
    assert_unused_tables_empty(path)
}

/// Check that the consent grants of the database at `path` hold their purpose
/// under a person key.
fn assert_purpose_under_a_person_key(path: &str) -> TestResult {
    let mut store = SqliteStore::open(path)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let consents = store.read(local_principal_consent_timeline(), SeqRange::all())?;
    let grants: Vec<_> = consents
        .into_iter()
        .filter(|event| event.event_type.as_str() == EVENT_TYPE_CONSENT_GRANTED_V1)
        .collect();
    assert!(!grants.is_empty());
    for grant in grants {
        let grant = ConsentGrantPayloadV1::from_bytes(grant.payload.as_slice())?;
        assert!(matches!(
            grant.encrypted_purpose(),
            ConsentPurposeCiphertextV1::Person(_)
        ));
    }
    Ok(())
}

/// The check finds each content value where nothing seals it: on a Timeline
/// that nobody owns.
#[test]
fn the_database_check_finds_a_value_that_is_stored_in_clear() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = store_path(&directory)?;
    let mut store = SqliteStore::open(&path)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let timeline = store.create_timeline("unowned")?;
    for value in content()? {
        assert!(!holds(&database_files(&path)?, &value));
        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new("canary.event"),
            CanonicalBytes::from_vec(value.clone()),
        );
        store.append(timeline.id(), &[draft])?;
        assert!(holds(&database_files(&path)?, &value));
    }
    for cell in cell_values()? {
        assert!(holds(&location_cell()?, &cell));
    }
    assert!(holds(b"63616E617279", b"canary"));
    assert!(holds(base64(b"canary").as_bytes(), b"canary"));
    Ok(())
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

/// Check that the store at `path` holds one Timeline named `canary`.
fn assert_named(path: &str, canary: &str) -> TestResult {
    let connection = rusqlite::Connection::open(path)?;
    let named: i64 = connection.query_row(
        "SELECT COUNT(*) FROM timelines WHERE name = ?1",
        [canary],
        |row| row.get(0),
    )?;
    assert_eq!(named, 1, "{canary}");
    Ok(())
}

/// Check that an Event of the store at `path` holds `canary`.
fn assert_recorded(path: &str, canary: &str) -> TestResult {
    // The Events of an owned Timeline are sealed, so they are read through a
    // store, which opens them.
    let mut store = SqliteStore::open(path)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let mut recorded = false;
    for timeline in store.list_timelines()? {
        recorded |= store
            .read(timeline.id(), SeqRange::all())?
            .iter()
            .any(|event| {
                event
                    .payload
                    .as_slice()
                    .windows(canary.len())
                    .any(|window| window == canary.as_bytes())
            });
    }
    assert!(recorded, "{canary}");
    Ok(())
}

/// The payload of the location Event on `timeline`, which `owner` owns. No
/// generic read shows a geographic Event, so the stored row is opened under the
/// owner's key.
fn stored_location(path: &str, timeline: TimelineId, owner: EntityId) -> TestResult<Vec<u8>> {
    let connection = rusqlite::Connection::open(path)?;
    let (event, seq, stored): (String, i64, Vec<u8>) = connection.query_row(
        "SELECT event_id, seq, payload FROM events WHERE event_type = 'geo.location'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_ne!(stored, location_cell()?);
    let kind = Kind::new("geo.location");
    let header = PersonEventHeaderV1 {
        timeline,
        seq: Seq::from_u64(u64::try_from(seq)?),
        event: EventId::from_ulid(Ulid::from_string(&event)?),
        entity: owner,
        event_type: &kind,
        schema_version: SchemaVersion::V1,
    };
    let owner_key = PersonKeyAtV1 {
        person: owner,
        epoch: 1,
    };
    let opened = PersonSealerV1::new(Some(Arc::new(TestPersonKeyServiceV1)))
        .sqlite_row_key(&connection, Some(owner_key))?
        .open_event(&header, &stored)?;
    Ok(opened.to_vec())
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
    // The revision canaries are encrypted under the actor's person key.
    host.assign_test_person_key(EntityId::from_ulid(id(ACTOR)?))?;
    let mut gateway = local_gateway(host, None, &binding, crate::PositiveRegistrationV1::Refused)?;
    gateway.store.lift_deadlines_for_test();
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
    let weights = member(&weights, "id")?;
    let read = format!("/v1/preferences/{weights}/revisions/1");
    assert_stored(app, &read, "canary_preference_dimension").await?;
    let spec = accepted(
        served,
        ("/v1/option-specs", "/v1/option-specs"),
        "canary-option-key",
        &option_spec(
            ["coast", "city"],
            "canary-option-label",
            "canary-option-tag",
        ),
        StatusCode::CREATED,
    )
    .await?;
    let spec = member(&spec, "id")?;
    let read = format!("/v1/option-specs/{spec}/revisions/1");
    assert_stored(app, &read, "canary-option-label").await?;
    assert_stored(app, &read, "canary-option-tag").await?;
    Ok((signals, vec![timeline, weights, spec]))
}

fn option_spec(keys: [&str; 2], label: &str, tag: &str) -> Value {
    let option = |key: &str| json!({"key": key, "label": label, "tags": [tag]});
    let mut body = json!({"schema_version": 1});
    body["options"] = json!(keys.map(option));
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

/// POST `body` to `uri` under `key` and require the `409` problem `code`.
async fn conflicting(app: &Router, uri: &str, key: &str, body: &Value, code: &str) -> TestResult {
    let (status, answer) = post(app, uri, key, body).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(member(&answer, "code")?, code, "{answer}");
    Ok(())
}

/// A Scenario Room and its next revision under `consent`, and a conflicting
/// request of each; returns the room's identifier.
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
    let mut reused = create.clone();
    reused["descriptor"]["initial_conditions"][0]["dimension"] =
        json!("canary_reused_key_dimension");
    let uri = "/v1/scenario-rooms";
    conflicting(
        served.1,
        uri,
        "canary-room-key",
        &reused,
        "idempotency-conflict",
    )
    .await?;
    descriptor["initial_conditions"][0]["dimension"] = json!("canary_stale_dimension");
    let stale = json!({"parent_revision": 1, "descriptor": descriptor});
    conflicting(
        served.1,
        &revisions,
        "canary-stale-key",
        &stale,
        "append-conflict",
    )
    .await?;
    let first = format!("{revisions}/1");
    assert_stored(served.1, &first, "canary_room_dimension").await?;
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

/// Requests the Gateway refuses, each carrying its own canaries.
async fn refused_canaries(app: &Router) -> TestResult {
    let duplicate = option_spec(
        ["coast", "coast"],
        "canary-duplicate-label",
        "canary-duplicate-tag",
    );
    let (status, _) = post(app, "/v1/option-specs", "canary-duplicate-key", &duplicate).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let replay = json!({"canary-replay-member": "canary-replay-value"});
    let (status, _) = post(app, "/v1/replays", "canary-replay-key", &replay).await?;
    assert!(status.is_client_error());
    let truncated = "{\"name\":\"canary-broken-json".to_owned();
    let (status, _) = send(app, ("POST", "/v1/timelines"), &[], truncated).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let secrets = [
        ("authorization", "canary-events-password"),
        ("cookie", "canary-events-cookie"),
        ("x-canary", "canary-events-header"),
    ];
    let uri = "/v1/timelines/canary-events-path/events?password=canary-events-query";
    let (status, _) = send(app, ("GET", uri), &secrets, String::new()).await?;
    assert!(status.is_client_error());
    let secrets = [
        ("authorization", "canary-unknown-password"),
        ("cookie", "canary-unknown-cookie"),
        ("x-canary", "canary-unknown-header"),
    ];
    let uri = "/v1/canary-unknown-path?password=canary-unknown-query";
    let (status, _) = send(app, ("POST", uri), &secrets, String::new()).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}

/// A Timeline action, accepted and refused; returns the new Timeline.
async fn world_canaries(telemetry: &TelemetryV1) -> TestResult<String> {
    let directory = tempfile::tempdir()?;
    let path = store_path(&directory)?;
    let host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path: path.clone() },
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
    // The answer carries the client's name; the store keeps a fixed one.
    assert_eq!(member(&created, "name")?, "canary-world-timeline");
    assert_named(&path, "client")?;
    drop(app);
    drop(gateway);
    assert_sealed(&path)?;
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
        GatewayOperationV1::READ_PREVIEW_EVIDENCE,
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
    assert_recorded(&store_path(&directory)?, "canary-rationale")?;
    let ids = [previews.clone(), claims, vec![served.consent.to_string()]].concat();
    drop((app, plain));
    drop(seamed);
    drop(served);
    assert_sealed(&store_path(&directory)?)?;
    assert_purpose_under_a_person_key(&store_path(&directory)?)?;
    Ok(ids)
}

/// GET `uri` until its claim has ended, which the worker does without a
/// composition, and require the answer to hold `canary`.
async fn assert_ended(app: &Router, uri: &str, canary: &str) -> TestResult {
    let waiting = Instant::now();
    loop {
        let (status, answer) = send(app, ("GET", uri), &[], String::new()).await?;
        assert_eq!(status, StatusCode::OK, "{answer}");
        if member(&answer, "state")? == "failed" {
            assert!(answer.contains(canary), "{answer}");
            return Ok(());
        }
        assert!(waiting.elapsed() < Duration::from_secs(30), "{answer}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The evidence of the preview `preview_id`, alone and with the ensemble
/// `ensemble_id`, none of whose Forks completed.
async fn read_evidence(app: &Router, preview_id: &str, ensemble_id: &str) -> TestResult {
    let alone = format!("/v1/decision-previews/{preview_id}/evidence");
    let grouped = format!("{alone}?ensemble_id={ensemble_id}");
    for (uri, expected) in [(alone, StatusCode::OK), (grouped, StatusCode::CONFLICT)] {
        let (status, answer) = send(app, ("GET", &uri), &[], String::new()).await?;
        assert_eq!(status, expected, "{answer}");
    }
    Ok(())
}

/// A Fork and an Ensemble of the preview `preview_id` of `request`, which the
/// counterfactual worker ends; returns their claims and the parent Timeline.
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
    let gateway = serving_forks(&served.gateway, installed)?;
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
    let forked = member(&forked, "request_id")?;
    let grouped = member(&grouped, "request_id")?;
    let worker = crate::counterfactual_service::start(&gateway, false, Arc::default()).await?;
    let read = format!("/v1/forks/{forked}");
    assert_ended(&app, &read, "canary-fork-label").await?;
    let read = format!("/v1/ensembles/{grouped}");
    assert_ended(&app, &read, "canary-member-label").await?;
    read_evidence(&app, preview_id, &grouped).await?;
    worker.stop().await;
    drop(app);
    drop(gateway);
    Ok(vec![forked, grouped, parent.to_string()])
}

/// The bytes `bytes` as lower-case hex.
fn hex(bytes: [u8; 32]) -> String {
    bytes.iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").ok();
        hex
    })
}

/// The `user:password` pair of the `OwnTracks` device holding `secret`.
fn owntracks_pair(secret: [u8; 32]) -> String {
    format!("{}:{}", hex(OWNTRACKS_HANDLE), hex(secret))
}

/// The location report for `location`.
fn report([latitude, longitude]: [&str; 2]) -> String {
    format!(r#"{{"_type":"location","lat":{latitude},"lon":{longitude},"tst":1}}"#)
}

/// The stored form of the accepted location.
fn location_cell() -> TestResult<Vec<u8>> {
    let point = Wgs84Point::new(48.858_370_1, 2.294_481_3)?;
    let observation = CompactLocationObservation::new(
        V1SpatialCloaker::new().cloak(point),
        CompactLocationMetadata::v1(SourceTimeBucket::new(0)),
    );
    Ok(observation.canonical_bytes()?.as_slice().to_vec())
}

/// POST `report` under `secret` and require `status`.
async fn reported(
    app: &Router,
    secret: [u8; 32],
    report: String,
    status: StatusCode,
) -> TestResult {
    let token = format!("Basic {}", base64(owntracks_pair(secret).as_bytes()));
    let headers = [("authorization", token.as_str())];
    let route = "/v1/bridges/owntracks";
    let (answered, answer) = send(app, ("POST", route), &headers, report).await?;
    assert_eq!(answered, status, "{answer}");
    Ok(())
}

/// A location report, refused without a consent, accepted, then refused as
/// broken, under a wrong secret and by a closed store; returns the paired
/// identifiers.
async fn owntracks_canaries(telemetry: &TelemetryV1) -> TestResult<Vec<String>> {
    let mut material = b"pigloros/owntracks/verifier/v1\0".to_vec();
    material.extend_from_slice(&OWNTRACKS_HANDLE);
    material.extend_from_slice(&OWNTRACKS_SECRET);
    let directory = tempfile::tempdir()?;
    let path = store_path(&directory)?;
    let mut store = SqliteStore::open(&path)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let entity = EntityId::new();
    let meta = TimelineMeta::root_owned("canary-owntracks-timeline", entity);
    let timeline = store.create_timeline_with_meta(meta)?.id();
    store.pair_owntracks_enrollment(OwnTracksEnrollmentRequestV1::new(
        timeline,
        entity,
        GeoLocationAdmissionFenceV1::new(1, ([1; 32], 2, [2; 32]), (1, false, 3)),
        *blake3::keyed_hash(&OWNTRACKS_OWNER_KEY, &material).as_bytes(),
    ))?;
    drop(store);
    assert_named(&path, "canary-owntracks-timeline")?;
    let store = SqliteStore::open(&path)?;
    let mut gateway = Gateway::new_with_owntracks_ingress_for_test(store, OWNTRACKS_OWNER_KEY);
    gateway.telemetry = telemetry.clone();
    let app = router_for_addr(
        "127.0.0.1:0".parse()?,
        AppState {
            gateway: gateway.clone(),
            ledger_view: LedgerView::default(),
            ledger_write: LedgerWriteMode::Disabled,
        },
        &BTreeSet::new(),
    );
    let unconsented = report(REFUSED_LOCATION);
    reported(&app, OWNTRACKS_SECRET, unconsented, StatusCode::FORBIDDEN).await?;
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
    let before = commits(&gateway);
    reported(&app, OWNTRACKS_SECRET, report(LOCATION), StatusCode::OK).await?;
    assert_commits(&gateway, "/v1/bridges/owntracks", before);
    assert_eq!(stored_location(&path, timeline, entity)?, location_cell()?);
    let [latitude, _] = LOCATION;
    let truncated = format!("{{\"_type\":\"canary-broken-location\",\"lat\":{latitude}");
    reported(&app, OWNTRACKS_SECRET, truncated, StatusCode::BAD_REQUEST).await?;
    let refused = report(REFUSED_LOCATION);
    reported(&app, WRONG_SECRET, refused, StatusCode::UNAUTHORIZED).await?;
    gateway.shutdown().await?;
    let closed = report(LOCATION);
    reported(
        &app,
        OWNTRACKS_SECRET,
        closed,
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await?;
    drop(app);
    drop(gateway);
    assert_sealed(&path)?;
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

/// Every ULID a request or an answer named.
fn named_ulids() -> BTreeSet<String> {
    let transcript = TRANSCRIPT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    transcript
        .split(|letter: char| !letter.is_ascii_alphanumeric())
        .filter(|word| word.len() == 26 && Ulid::from_string(word).is_ok())
        .map(str::to_owned)
        .collect()
}

/// Check that both sinks saw every `POST` route and refusal and no canary,
/// identifier or key.
fn assert_outputs(outputs: [&str; 2], identifiers: &BTreeSet<String>, telemetry: &TelemetryV1) {
    let [lines, metrics] = outputs;
    assert!(lines.contains("event=request") && lines.contains("event=task"));
    for (route, _) in COMMITS_PER_POST {
        let logged = format!("method=POST route={route} status=");
        assert!(lines.contains(&logged), "{route} in {lines}");
    }
    for refusal in REFUSALS {
        assert!(lines.contains(refusal), "{refusal} in {lines}");
    }
    for counted in [
        "piglor_receipt_maintenance_ready 1\n",
        "piglor_fork_claims_total{state=\"failed\"} 2\n",
    ] {
        assert!(metrics.contains(counted), "{metrics}");
    }
    let pairs = [OWNTRACKS_SECRET, WRONG_SECRET].map(owntracks_pair);
    let tokens = pairs.each_ref().map(|pair| base64(pair.as_bytes()));
    let keys: [&[u8]; 5] = [
        &telemetry.0.key,
        &SIGNER_SEED,
        &OWNTRACKS_SECRET,
        &WRONG_SECRET,
        &OWNTRACKS_OWNER_KEY,
    ];
    let canaries = ["canary", "osf.io"]
        .into_iter()
        .chain(LOCATION)
        .chain(REFUSED_LOCATION)
        .chain(pairs.iter().chain(&tokens).map(String::as_str));
    for output in outputs {
        for text in canaries.clone() {
            assert_absent(output, text.as_bytes());
        }
        for used in identifiers {
            assert_absent(output, used.as_bytes());
            if let Ok(ulid) = Ulid::from_string(used) {
                assert_absent(output, &ulid.to_bytes());
            }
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
    assert!(await_series(&telemetry, "piglor_receipt_maintenance_ready 1\n").await);
    let app = app_with_ledger(&gateway, &ledger);
    let served = (&gateway, &app);
    let consent = consent_of(&app).await?;
    let (signals, mut identifiers) = stored_canaries(served).await?;
    prediction_canaries(served, &ledger).await?;
    identifiers.push(room_canaries(served, &consent).await?);
    identifiers.extend(subject_canaries(served, &consent).await?);
    refused_canaries(&app).await?;
    // The store keeps a fixed name for a client's Timeline.
    assert_named(&world.fixture.path, "client")?;
    identifiers.push(world_canaries(&telemetry).await?);
    identifiers.extend(preview_canaries(&telemetry).await?);
    identifiers.extend(owntracks_canaries(&telemetry).await?);
    let mut identifiers: BTreeSet<String> = identifiers.into_iter().collect();
    let fixed = [
        PRINCIPAL,
        ACTOR,
        OTHER_ACTOR,
        GOVERNANCE,
        PREVIEW_BODY,
        WORLD_BODY,
        &consent,
    ];
    identifiers.extend(fixed.map(str::to_owned));
    identifiers.insert(Ulid::from_bytes(PREVIEW_PRINCIPAL).to_string());
    let named = named_ulids();
    assert!(named.contains(PREVIEW_BODY) && named.contains(WORLD_BODY));
    identifiers.extend(named);
    // The metrics as they are while the maintenance releases admission.
    let ready = series(&telemetry);

    // A store failure, after the workers stopped.
    driver.stop().await;
    maintenance.stop().await;
    gateway.shutdown().await?;
    let failed = signal("canary-failed-subject");
    let (status, _) = post(&app, &signals, "canary-failed-key", &failed).await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    drop(sinks);

    let written = fs::read_to_string(&file)?;
    assert_outputs([&log.text(), &ready], &identifiers, &telemetry);
    assert_outputs([&log.text(), &written], &identifiers, &telemetry);
    for output in [&log.text(), &ready, &written] {
        assert_absent(output, &purpose()?);
    }
    drop(app);
    drop(gateway);
    assert_sealed(&world.fixture.path)?;
    assert_purpose_under_a_person_key(&world.fixture.path)?;
    drop(world);
    Ok(())
}
