//! The resident key store's rows and notes, and the key files beside the
//! store, show in no answer of the served Gateway, no error and no export of
//! a Timeline.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use axum::{body::Body, http::Request, Router};
use piglor_gateway::local_principal::{
    local_gateway, provision_on_host, LocalPrincipalProvisionV1,
};
use piglor_gateway::mode_profile::{
    bind_gateway_mode_v1, GatewayModeBindingV1, GatewayModeProfileIdV1, GatewayServeCompositionV1,
};
use piglor_gateway::operation::ACTOR_ENTITY_HEADER;
use piglor_gateway::startup::{open_recovered_erasure_host, GatewayHostStoreV1};
use piglor_gateway::{router, AppState, GatewayOperationV1, LedgerWriteMode};
use pos_core::{
    EntityId, ErasureReferenceV1, EventId, Hash, PrincipalRefV1, ResidentFileNoteV1,
    ResidentGrantRefV1, ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyStorePortV1,
    ResidentLoggedErasureV1, ResidentNotedFileV1, ResidentWithdrawnV1, TimelineId, WallTime,
};
use pos_runtime::{ErasureCoordinatorCompositionV1, ErasureExecutionHostV1};
use pos_store::{sqlite::SqliteStore, StoreConfig};
use tower::ServiceExt;
use ulid::Ulid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The bytes that mark the values of the rows, notes and files.
const MARKS: [u8; 6] = [0x5A, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5];
const MARKED_NUMBER: u64 = 0x7E7E_7E7E;

const fn entity(byte: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([byte; 16]))
}

/// Whether `output` holds `needle`.
fn holds(output: &[u8], needle: &[u8]) -> bool {
    output.windows(needle.len()).any(|window| window == needle)
}

/// `output` holds no marked value as bytes, as a CBOR or JSON list of
/// numbers, as hex or as a ULID.
fn assert_shows_no_mark(output: &[u8]) {
    let text = String::from_utf8_lossy(output);
    for byte in MARKS {
        let forms = [
            vec![byte; 16],
            [0x18, byte].repeat(16),
            vec![byte.to_string(); 16].join(",").into_bytes(),
            format!("{byte:02x}").repeat(16).into_bytes(),
            Ulid::from_bytes([byte; 16]).to_string().into_bytes(),
        ];
        for form in forms {
            assert!(!holds(output, &form), "{byte:#x} in {text}");
        }
    }
    assert!(
        !holds(output, MARKED_NUMBER.to_string().as_bytes()),
        "{text}"
    );
}

/// Write marked rows and notes to the store, and marked files beside it, and
/// return the errors that the port answers along the way.
fn write_resident_records(directory: &std::path::Path, path: &str) -> TestResult<Vec<String>> {
    for name in ["resident-keys.v1", "resident-keys.v1.copy"] {
        std::fs::write(directory.join(name), [0x5A; 64])?;
    }
    let mut store = SqliteStore::open(path)?;
    let room = entity(0xB2);
    let person = entity(0xC3);
    let assignment = ResidentKeyAssignmentV1::PersonSpeech { room, person };
    store.assign_resident_key([0xA1; 16], assignment, false)?;
    store.note_resident_key_file(
        ResidentHolderV1::Gateway,
        &ResidentFileNoteV1 {
            file: ResidentNotedFileV1 {
                file_id: [0xD4; 16],
                number: std::num::NonZeroU64::new(MARKED_NUMBER),
            },
            logged_erasures: vec![ResidentLoggedErasureV1 {
                request: ErasureReferenceV1::from_digest([0xE5; 32]),
                person,
                time: WallTime::from_micros(MARKED_NUMBER),
            }],
            logged_grants: Vec::new(),
        },
    )?;
    store.note_resident_withdrawal(&ResidentWithdrawnV1 {
        room,
        person,
        grant: ResidentGrantRefV1 {
            timeline: TimelineId::from_ulid(Ulid::from_bytes([0xD4; 16])),
            event: EventId::from_ulid(Ulid::from_bytes([0xA1; 16])),
        },
        grant_digest: Hash::from_bytes([0xE5; 32]),
        time: WallTime::from_micros(MARKED_NUMBER),
    })?;
    let refusals = [
        store
            .assign_resident_key([0xA1; 16], assignment, true)
            .err(),
        store.erase_resident_key([0xA1; 16]).err(),
    ];
    let mut errors = Vec::new();
    for refusal in refusals {
        let error = refusal.ok_or("the port accepted a refused change")?;
        errors.push(format!("{error} {error:?}"));
    }
    Ok(errors)
}

fn host(path: &str) -> TestResult<(ErasureExecutionHostV1, GatewayModeBindingV1)> {
    let mut host = open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: path.to_owned(),
        },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )?;
    let mode = bind_gateway_mode_v1(
        GatewayModeProfileIdV1::Local,
        GatewayServeCompositionV1 {
            tcp_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            owntracks_owner_key: None,
            fork_admission_socket: None,
            ledger_source: None,
            network_grants: BTreeSet::new(),
        },
        &mut host,
    )?;
    Ok((host, mode))
}

/// The status, headers and body of one answer to the acting entity.
async fn answer(app: &Router, method: &str, uri: &str, body: &str) -> TestResult<Vec<u8>> {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("idempotency-key", "resident")
        .header(ACTOR_ENTITY_HEADER, entity(0x32).to_string())
        .body(Body::from(body.to_owned()))?;
    let response = app.clone().oneshot(request).await?;
    let (parts, body) = response.into_parts();
    let mut answer = format!("{} {:?} ", parts.status, parts.headers).into_bytes();
    answer.extend_from_slice(&axum::body::to_bytes(body, 1 << 22).await?);
    Ok(answer)
}

#[tokio::test]
async fn no_answer_or_error_shows_a_resident_record() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory
        .path()
        .join("gateway.db")
        .to_str()
        .ok_or("temporary path is not UTF-8")?
        .to_owned();
    let (mut first, _) = host(&path)?;
    provision_on_host(
        &mut first,
        &LocalPrincipalProvisionV1::try_new(
            &PrincipalRefV1::try_new([0x31; 16], "local")?,
            [entity(0x32)],
            [
                GatewayOperationV1::CREATE_EXPORT,
                GatewayOperationV1::READ_EXPORT,
                GatewayOperationV1::READ_EXPORT_MEMBER,
                GatewayOperationV1::READ_SESSION,
            ],
        )?,
    )?;
    drop(first);
    let errors = write_resident_records(directory.path(), &path)?;
    for error in &errors {
        assert_shows_no_mark(error.as_bytes());
    }

    let (second, mode) = host(&path)?;
    let gateway = local_gateway(second, None, &mode)?;
    let app = router(AppState {
        gateway: gateway.clone(),
        ledger_view: piglor_ledger::LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    });
    let export = r#"{"schema_version":1,"include":["events","revisions"],"external_copy_acknowledged":true}"#;
    let unknown = "01JC0GATEWAYW90PREV1EW0099";
    let requests = [
        ("GET", "/v1/session".to_owned(), ""),
        ("POST", "/v1/me/exports".to_owned(), export),
        ("GET", format!("/v1/me/exports/{unknown}"), ""),
        ("GET", format!("/v1/me/exports/{unknown}/members/0"), ""),
        ("GET", format!("/v1/timelines/{unknown}/events"), ""),
    ];
    for (method, uri, body) in requests {
        assert_shows_no_mark(&answer(&app, method, &uri, body).await?);
    }
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}
