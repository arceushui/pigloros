//! The resident key store's rows and notes, and the key files beside the
//! store, show in no answer of the Local Gateway, no port error and no line
//! that the built Gateway prints. Its Principal has no consent here, so no
//! export is delivered; an export with members is checked in the crate.

use std::collections::BTreeSet;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::{
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::TcpStream,
    process::{Child, ChildStderr, Command, ExitStatus, Stdio},
};

use axum::{body::Body, http::Request, http::StatusCode, Router};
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
#[cfg(target_os = "linux")]
use rustix::process::{kill_process, Pid, Signal};
use tower::ServiceExt;
use ulid::Ulid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The bytes that mark the values of the rows, notes and files.
const MARKS: [u8; 6] = [0x5A, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5];
const MARKED_NUMBER: u64 = 0x7E7E_7E7E;

const EXPORT: &str =
    r#"{"schema_version":1,"include":["events","revisions"],"external_copy_acknowledged":true}"#;
const UNKNOWN: &str = "01JC0GATEWAYW90PREV1EW0099";

/// One request and the status that answers it.
type Exchange = (&'static str, String, &'static str, StatusCode);

fn exchanges() -> [Exchange; 5] {
    let get = |uri: String, status| ("GET", uri, "", status);
    [
        get("/v1/session".to_owned(), StatusCode::OK),
        (
            "POST",
            "/v1/me/exports".to_owned(),
            EXPORT,
            StatusCode::FORBIDDEN,
        ),
        get(format!("/v1/me/exports/{UNKNOWN}"), StatusCode::NOT_FOUND),
        get(
            format!("/v1/me/exports/{UNKNOWN}/members/0"),
            StatusCode::NOT_FOUND,
        ),
        get(
            format!("/v1/timelines/{UNKNOWN}/events"),
            StatusCode::FORBIDDEN,
        ),
    ]
}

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

/// Write marked rows to the store, and marked files beside it, and return the
/// errors that the port answers along the way.
fn write_resident_records(directory: &std::path::Path, path: &str) -> TestResult<Vec<String>> {
    for name in ["resident-keys.v1", "resident-keys.v1.copy"] {
        std::fs::write(directory.join(name), [0x5A; 64])?;
    }
    let mut store = SqliteStore::open(path)?;
    let room = entity(0xB2);
    let person = entity(0xC3);
    let assignment = ResidentKeyAssignmentV1::PersonSpeech { room, person };
    let read = store.resident_highest_time()?;
    store.assign_resident_key([0xA1; 16], assignment, false, read)?;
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
            .assign_resident_key([0xA1; 16], assignment, true, read)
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

/// Note a marked key file in the store. A host with a noted key file is served
/// only with Local erasure.
fn note_marked_file(path: &str) -> TestResult {
    SqliteStore::open(path)?.note_resident_key_file(
        ResidentHolderV1::Gateway,
        &ResidentFileNoteV1 {
            file: ResidentNotedFileV1 {
                file_id: [0xD4; 16],
                number: std::num::NonZeroU64::new(MARKED_NUMBER),
            },
            logged_erasures: vec![ResidentLoggedErasureV1 {
                request: ErasureReferenceV1::from_digest([0xE5; 32]),
                person: entity(0xC3),
                time: WallTime::from_micros(MARKED_NUMBER),
            }],
            logged_grants: Vec::new(),
        },
    )?;
    Ok(())
}

/// [`host`] of a store that has noted a marked key file.
fn noted_host(path: &str) -> TestResult<(ErasureExecutionHostV1, GatewayModeBindingV1)> {
    note_marked_file(path)?;
    host(path)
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
            listed_hosts: BTreeSet::new(),
            bundle: None,
        },
        &mut host,
    )?;
    Ok((host, mode))
}

/// The status of one answer to the acting entity, and its headers and body.
async fn answer(
    app: &Router,
    method: &str,
    uri: &str,
    body: &str,
) -> TestResult<(StatusCode, Vec<u8>)> {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("idempotency-key", "resident")
        .header(ACTOR_ENTITY_HEADER, entity(0x32).to_string())
        .body(Body::from(body.to_owned()))?;
    let response = app.clone().oneshot(request).await?;
    let (parts, body) = response.into_parts();
    let mut answer = format!("{:?} ", parts.headers).into_bytes();
    answer.extend_from_slice(&axum::body::to_bytes(body, 1 << 22).await?);
    Ok((parts.status, answer))
}

/// Provision the Local Principal of a new store in `directory`, write the
/// marked records to it and return its path.
fn marked_store(directory: &std::path::Path) -> TestResult<String> {
    let path = directory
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
    for error in &write_resident_records(directory, &path)? {
        assert_shows_no_mark(error.as_bytes());
    }
    Ok(path)
}

#[tokio::test]
async fn no_answer_or_error_shows_a_resident_record() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = marked_store(directory.path())?;
    let (second, mode) = noted_host(&path)?;
    let gateway = local_gateway(
        second,
        None,
        &mode,
        piglor_gateway::PositiveRegistrationV1::Refused,
    )?;
    let app = router(AppState {
        gateway: gateway.clone(),
        ledger_view: piglor_ledger::LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    });
    for (method, uri, body, expected) in exchanges() {
        let (status, shown) = answer(&app, method, &uri, body).await?;
        assert_eq!(status, expected, "{method} {uri}");
        assert_shows_no_mark(&shown);
    }
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

/// The built Gateway, killed if a failing test leaves it running.
#[cfg(target_os = "linux")]
struct Serving(Child);

#[cfg(target_os = "linux")]
impl Drop for Serving {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

/// The whole answer of the served Gateway at `address` to one request.
#[cfg(target_os = "linux")]
fn exchange(address: &str, method: &str, uri: &str, body: &str) -> TestResult<Vec<u8>> {
    let mut stream = TcpStream::connect(address)?;
    write!(
        stream,
        "{method} {uri} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\
         Content-Type: application/json\r\nIdempotency-Key: resident\r\n\
         {ACTOR_ENTITY_HEADER}: {}\r\nContent-Length: {}\r\n\r\n{body}",
        entity(0x32),
        body.len()
    )?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer)?;
    Ok(answer)
}

/// The built Gateway serving `path`, and the standard error it prints.
#[cfg(target_os = "linux")]
fn serve_binary(path: &str) -> TestResult<(Serving, BufReader<ChildStderr>)> {
    let mut serving = Serving(
        Command::new(env!("CARGO_BIN_EXE_piglor-gateway"))
            .args(["serve", "--profile", "gateway-mode-local-v1", "127.0.0.1:0"])
            .arg(path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let stderr = BufReader::new(serving.0.stderr.take().ok_or("no standard error")?);
    Ok((serving, stderr))
}

/// Read what is left of the Gateway's output into `printed`, wait for it to
/// end and check that no line it printed shows a marked value.
#[cfg(target_os = "linux")]
fn ended(
    serving: &mut Serving,
    stderr: &mut BufReader<ChildStderr>,
    printed: &mut String,
) -> TestResult<ExitStatus> {
    stderr.read_to_string(printed)?;
    let mut stdout = Vec::new();
    serving
        .0
        .stdout
        .take()
        .ok_or("no standard output")?
        .read_to_end(&mut stdout)?;
    let status = serving.0.wait()?;
    assert_shows_no_mark(printed.as_bytes());
    assert_shows_no_mark(&stdout);
    Ok(status)
}

/// With a noted key file the Gateway refuses to serve without Local erasure,
/// which it prints too.
#[cfg(target_os = "linux")]
fn refused_once_noted(path: &str) -> TestResult {
    note_marked_file(path)?;
    let (mut serving, mut stderr) = serve_binary(path)?;
    let mut refusal = String::new();
    while !refusal.contains("listening on") && stderr.read_line(&mut refusal)? != 0 {}
    assert!(
        refusal.contains("serves only with --require-local-erasure"),
        "{refusal}"
    );
    let status = ended(&mut serving, &mut stderr, &mut refusal)?;
    assert!(!status.success(), "{status}: {refusal}");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn no_printed_line_of_the_served_gateway_shows_a_resident_record() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = marked_store(directory.path())?;
    let (mut serving, mut stderr) = serve_binary(&path)?;
    let mut printed = String::new();
    let address = loop {
        let from = printed.len();
        if stderr.read_line(&mut printed)? == 0 {
            return Err(format!("the Gateway never listened: {printed}").into());
        }
        if let Some((_, address)) = printed[from..].split_once("listening on http://") {
            break address.trim().to_owned();
        }
    };
    for (method, uri, body, expected) in exchanges() {
        let shown = exchange(&address, method, &uri, body)?;
        let status_line = format!("HTTP/1.1 {expected}");
        assert!(
            shown.starts_with(status_line.as_bytes()),
            "{method} {uri}: {}",
            String::from_utf8_lossy(&shown)
        );
        assert_shows_no_mark(&shown);
    }
    kill_process(Pid::from_child(&serving.0), Signal::TERM)?;
    let status = ended(&mut serving, &mut stderr, &mut printed)?;
    assert!(status.success(), "{status}: {printed}");
    refused_once_noted(&path)
}
