//! A headless browser against `pos web` and an in-process Gateway, in Local and in Air-Gapped
//! mode: a stand-in page creates a room and reads it back, a page from a foreign address
//! reaches neither the client nor the Gateway, and the committed client is driven through its
//! views. The clean-room command-line client runs against the same Gateway.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

/// The fixture consent grants of the setup document, as the Gateway adapter records them.
#[path = "../../pos-gateway-conformance-adapter/src/subject/grant_fixture.rs"]
pub mod grant_fixture;
/// The keys, trust state and credential directories of a host with person keys.
#[path = "../../../crates/pos-local-erasure-loader/tests/support/signing.rs"]
pub mod signing;

#[path = "web_client/answers.rs"]
pub mod answers;
#[path = "web_client/authoring_helper.rs"]
mod authoring_helper;
#[path = "web_client/cdp.rs"]
pub mod cdp;
#[path = "web_client/clean_room.rs"]
pub mod clean_room;
#[path = "web_client/comparison.rs"]
pub mod comparison;
#[path = "web_client/failures.rs"]
pub mod failures;
#[path = "web_client/journey.rs"]
pub mod journey;
#[path = "web_client/keyed_client.rs"]
mod keyed_client;
#[path = "web_client/late.rs"]
mod late;
#[path = "web_client/launch_path.rs"]
pub mod launch_path;
#[path = "web_client/replay.rs"]
pub mod replay;
#[path = "web_client/rules.rs"]
pub mod rules;
#[path = "web_client/saved_export.rs"]
mod saved_export;
#[path = "web_client/series_export.rs"]
mod series_export;
#[path = "web_client/shareable_report.rs"]
mod shareable_report;
#[path = "web_client/sources.rs"]
mod sources;
#[path = "web_client/starter_worlds.rs"]
mod starter_worlds;
#[path = "web_client/transcript_proxy.rs"]
pub mod transcript_proxy;

use std::{
    collections::BTreeSet,
    error::Error,
    ffi::OsString,
    fs,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
};

use axum::{extract::Request, middleware::map_request, Router};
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
    world_bodies::provision_world_bodies_on_host,
    AppState, Gateway, LedgerWriteMode,
};
use piglor_ledger::LedgerView;
use pos_core::EntityId;
use pos_runtime::{ErasureCoordinatorCompositionV1, ErasureExecutionHostV1};
use pos_store::StoreConfig;
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const INSIDE: &str = "PIGLOROS_AIR_GAPPED_TEST_NAMESPACE";
/// The line the server shows a page asked for under another name.
const REFUSED_PAGE: &str = "Open PiglorOS from its icon, or type the address.";

#[test]
fn the_page_creates_and_reads_a_room_in_local_mode() -> TestResult {
    let host = Host::start(GatewayModeProfileIdV1::Local, &stand_in_client())?;
    let web = Web::start(&stand_in_client(), host.gateway.address)?;

    let expected = "room read back: true, mode: local</output>";
    for name in ["localhost", "127.0.0.1"] {
        let page = browse(&format!("http://{name}:{}/{}", web.port, host.fragment()))?;
        assert!(page.contains(expected), "{name}: {page}");
    }
    assert!(host
        .gateway
        .take()
        .contains(&"POST /v1/scenario-rooms".to_owned()));
    assert_foreign_pages_reach_nothing(&host, web.port)?;

    // A changed client with a new correct manifest is served by the same `pos`.
    let changed = changed_client(host.directory.path())?;
    let web = Web::start(&changed, host.gateway.address)?;
    let page = browse(&format!(
        "http://localhost:{}/{}",
        web.port,
        host.fragment()
    ))?;
    assert!(page.contains("A changed client"), "{page}");
    assert!(page.contains(expected), "{page}");
    Ok(())
}

#[test]
fn the_page_creates_and_reads_a_room_in_air_gapped_mode() -> TestResult {
    in_air_gapped_namespace(
        "the_page_creates_and_reads_a_room_in_air_gapped_mode",
        || {
            let host = Host::start(GatewayModeProfileIdV1::AirGapped, &stand_in_client())?;
            let web = Web::start(&stand_in_client(), host.gateway.address)?;
            let page = browse(&format!(
                "http://localhost:{}/{}",
                web.port,
                host.fragment()
            ))?;
            assert!(
                page.contains("room read back: true, mode: air-gapped</output>"),
                "{page}"
            );
            host.gateway.take();
            assert_foreign_pages_reach_nothing(&host, web.port)
        },
    )
}

/// The program that gives a command the Air-Gapped test shape.
fn air_gapped_runner() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/air-gapped-namespace.sh")
}

/// This test binary, to run `test` alone in the Air-Gapped test shape.
fn again_in_the_namespace(test: &str) -> TestResult<Command> {
    let mut command = Command::new(air_gapped_runner());
    command
        .arg(std::env::current_exe()?)
        .args(["--exact", test, "--nocapture"])
        .env(INSIDE, "1");
    Ok(command)
}

/// Run `body` in the Air-Gapped test shape by running this test again inside it.
fn in_air_gapped_namespace(test: &str, body: impl FnOnce() -> TestResult) -> TestResult {
    if std::env::var_os(INSIDE).is_some() {
        return body();
    }
    let status = again_in_the_namespace(test)?.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{test} failed in the Air-Gapped namespace: {status}").into())
    }
}

/// A page on another port, and the server's own page under a re-pointed name.
fn assert_foreign_pages_reach_nothing(host: &Host, port: u16) -> TestResult {
    let web = format!("http://localhost:{port}");
    let attack = format!(
        r#"<!DOCTYPE html><output id="result">not run</output><script>
(async () => {{
  const results = [];
  try {{
    await fetch("{web}/v1/session", {{ headers: {{ "x-piglor-actor-entity": "{actor}" }} }});
    results.push("read allowed");
  }} catch {{
    results.push("read blocked");
  }}
  await fetch("{web}/v1/scenario-rooms", {{ method: "POST", mode: "no-cors", body: "x" }})
    .catch(() => {{}});
  await fetch("{web}/v1/session", {{ mode: "no-cors" }}).catch(() => {{}});
  const frame = document.createElement("iframe");
  const loaded = new Promise((done) => {{ frame.onload = done; }});
  frame.src = "{web}/{fragment}";
  document.body.append(frame);
  await loaded;
  await new Promise((done) => setTimeout(done, 3000));
  results.push("frame tried");
  document.getElementById("result").textContent = results.join(", ");
}})();
</script>"#,
        actor = host.person,
        fragment = host.fragment(),
    );
    let other = serve_page(&attack)?;
    let page = browse(&format!("http://localhost:{other}/"))?;
    assert!(
        page.contains("read blocked, frame tried</output>"),
        "{page}"
    );

    let rebound = browse(&format!(
        "http://rebound.example:{port}/{}",
        host.fragment()
    ))?;
    assert!(rebound.contains(REFUSED_PAGE), "{rebound}");
    assert!(!rebound.contains("room read back"), "{rebound}");
    assert_eq!(host.gateway.take(), Vec::<String>::new());
    Ok(())
}

/// Answer every request on a new loopback port with `html`.
fn serve_page(html: &str) -> TestResult<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{html}",
        html.len()
    );
    thread::spawn(move || {
        for mut stream in listener.incoming().map_while(Result::ok) {
            let answer = answer.clone();
            thread::spawn(move || {
                let mut request = [0; 4096];
                if stream.read(&mut request).is_ok() {
                    drop(stream.write_all(answer.as_bytes()));
                }
            });
        }
    });
    Ok(port)
}

/// The Chrome to drive: the pinned one `CHROME_PATH` names, which CI must give, or else the
/// installed one.
fn chrome() -> TestResult<OsString> {
    match std::env::var_os("CHROME_PATH") {
        Some(path) if path.is_empty() => Err("CHROME_PATH is empty".into()),
        Some(path) => Ok(path),
        None if std::env::var_os("CI").is_some() => {
            Err("CI must name its pinned Chrome in CHROME_PATH".into())
        }
        None => Ok("google-chrome".into()),
    }
}

/// The document a headless browser holds once `url` has loaded and its calls have ended.
fn browse(url: &str) -> TestResult<String> {
    let profile = tempfile::tempdir()?;
    let output = Command::new("timeout")
        .arg("180")
        .arg(chrome()?)
        .args([
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--no-first-run",
            // Chrome for Testing runs Chromium's experiments. One restores the last session,
            // which opens the address without `--dump-dom`, and the browser never exits.
            "--disable-field-trial-config",
            "--disable-background-networking",
            "--disable-component-update",
            "--host-resolver-rules=MAP rebound.example 127.0.0.1",
            "--virtual-time-budget=20000",
            "--dump-dom",
        ])
        .arg(format!("--user-data-dir={}", profile.path().display()))
        .arg(url)
        .env("HOME", profile.path())
        .output()?;
    if output.status.success() {
        Ok(String::from_utf8(output.stdout)?)
    } else {
        Err(format!(
            "the browser failed: {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
        .into())
    }
}

fn committed_client() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/web/client")
}

/// The one-page client that only signs in and creates a room.
fn stand_in_client() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/web_client/stand_in")
}

/// A copy of the stand-in client with another page text and the manifest that fits it.
fn changed_client(directory: &Path) -> TestResult<PathBuf> {
    let folder = directory.join("changed");
    fs::create_dir(&folder)?;
    let committed = stand_in_client();
    let mut manifest: Value = serde_json::from_slice(&fs::read(committed.join("manifest.json"))?)?;
    fs::copy(committed.join("app.js"), folder.join("app.js"))?;
    let index = fs::read_to_string(committed.join("index.html"))?
        .replace("<h1>PiglorOS test page</h1>", "<h1>A changed client</h1>");
    fs::write(folder.join("index.html"), &index)?;
    manifest["files"][0] = json!({
        "path": "index.html",
        "size": index.len(),
        "blake3": blake3::hash(index.as_bytes()).to_hex().to_string(),
    });
    fs::write(folder.join("manifest.json"), serde_json::to_vec(&manifest)?)?;
    Ok(folder)
}

/// A running `pos web`, stopped when dropped.
struct Web {
    child: Child,
    port: u16,
}

impl Web {
    fn start(client: &Path, gateway: SocketAddr) -> TestResult<Self> {
        let child = Command::new(env!("CARGO_BIN_EXE_pos"))
            .arg("web")
            .arg(client)
            .args(["--port", "0", "--gateway", &gateway.to_string()])
            .stdout(Stdio::piped())
            .spawn()?;
        let mut web = Self { child, port: 0 };
        let stdout = web.child.stdout.take().ok_or("piped stdout")?;
        web.port = BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            .find_map(|line| {
                let rest = line.strip_prefix("listening on http://localhost:")?;
                rest.split('/').next()?.parse().ok()
            })
            .ok_or("pos web did not announce its port")?;
        Ok(web)
    }
}

impl Drop for Web {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

/// An in-process Gateway on loopback that remembers each request it was sent.
struct RunningGateway {
    address: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    _runtime: tokio::runtime::Runtime,
}

impl RunningGateway {
    /// The requests since the last call.
    fn take(&self) -> Vec<String> {
        self.seen
            .lock()
            .map(|mut seen| std::mem::take(&mut *seen))
            .unwrap_or_default()
    }
}

/// A host set up by `pos web setup-files`, with its Gateway running.
struct Host {
    directory: tempfile::TempDir,
    person: String,
    governance: String,
    gateway: RunningGateway,
}

impl Host {
    fn start(mode: GatewayModeProfileIdV1, client: &Path) -> TestResult<Self> {
        let files = SetupFiles::write(client)?;
        let store = &files.store;
        provision(store, mode, &files.document, &files.person)?;
        files.provision_world_bodies()?;
        Ok(Self {
            gateway: serve_gateway(store, mode)?,
            directory: files.directory,
            person: files.person,
            governance: files.governance,
        })
    }

    /// The part of the page address that tells the stand-in page its two ids.
    fn fragment(&self) -> String {
        format!("#actor={}&governance={}", self.person, self.governance)
    }
}

/// What `pos web setup-files` writes for a new host, and where the host's store goes.
struct SetupFiles {
    directory: tempfile::TempDir,
    person: String,
    governance: String,
    /// The setup document.
    document: String,
    store: String,
}

impl SetupFiles {
    fn write(client: &Path) -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        let out = directory.path();
        pos(&["web", "setup-files"], client, "--out", out)?;
        let setup = out.join("local-principal.toml");
        pos(&["web", "check"], client, "--setup", &setup)?;
        Self::read(directory)
    }

    /// The host set up in `directory`, whose store goes there too.
    fn read(directory: tempfile::TempDir) -> TestResult<Self> {
        let out = directory.path();
        let setup = out.join("local-principal.toml");
        let person = fs::read_to_string(out.join("person-id.txt"))?
            .trim()
            .to_owned();
        let document = fs::read_to_string(&setup)?;
        let governance = toml::from_str::<toml::Value>(&document)?
            .get("governance_record_id")
            .and_then(toml::Value::as_str)
            .ok_or("a governance record id")?
            .to_owned();
        let store = out.join("store.sqlite");
        let store = store.to_str().ok_or("UTF-8 store path")?.to_owned();
        Ok(Self {
            directory,
            person,
            governance,
            document,
            store,
        })
    }

    fn provision_world_bodies(&self) -> TestResult {
        let bodies = fs::read_to_string(self.directory.path().join("world-bodies.toml"))?;
        provision_world_bodies_on_host(&mut open_host(&self.store)?, &bodies)?;
        Ok(())
    }
}

/// Run `pos <command> <client> <flag> <value>` and require it to succeed.
fn pos(command: &[&str], client: &Path, flag: &str, value: &Path) -> TestResult {
    let output = Command::new(env!("CARGO_BIN_EXE_pos"))
        .args(command)
        .arg(client)
        .arg(flag)
        .arg(value)
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!("pos failed: {}", String::from_utf8_lossy(&output.stderr)).into())
    }
}

fn open_host(store: &str) -> TestResult<ErasureExecutionHostV1> {
    Ok(open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: store.to_owned(),
        },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )?)
}

fn bind(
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
            bundle: (mode == GatewayModeProfileIdV1::AirGapped).then(|| {
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../piglor-gateway/tests/data/air_gapped_closure")
            }),
        },
        host,
    )?)
}

/// Bind a new store to `mode`, admit the setup document and record the consents it names, which
/// a real host does with a second provisioning once resident keys are on.
fn provision(
    store: &str,
    mode: GatewayModeProfileIdV1,
    document: &str,
    person: &str,
) -> TestResult {
    let parsed: toml::Value = toml::from_str(document)?;
    bind(&mut open_host(store)?, mode)?;
    let provision = LocalPrincipalProvisionV1::from_toml(document)?;
    provision_on_host(&mut open_host(store)?, &provision)?;
    let person = EntityId::from_ulid(person.parse()?);
    let grants: Vec<LocalConsentGrantDraftV1> = parsed
        .get("consent")
        .and_then(|consent| consent.get("grants"))
        .ok_or("the consents of the client")?
        .clone()
        .try_into()?;
    let draft = LocalConsentDraftV1 {
        subject: person,
        grantee: person,
        grants,
    };
    grant_fixture::record_consent_grants(store, &draft).ok_or("the consents were not recorded")?;
    provision_on_host(&mut open_host(store)?, &provision)?;
    Ok(())
}

fn serve_gateway(store: &str, mode: GatewayModeProfileIdV1) -> TestResult<RunningGateway> {
    let mut host = open_host(store)?;
    let binding = bind(&mut host, mode)?;
    listen(host, &binding, |_| ())
}

/// Serve `host` on a new loopback port, after `started` has had its Gateway.
fn listen(
    host: ErasureExecutionHostV1,
    binding: &GatewayModeBindingV1,
    started: impl FnOnce(&Gateway),
) -> TestResult<RunningGateway> {
    let runtime = tokio::runtime::Runtime::new()?;
    let listener = runtime.block_on(tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))?;
    let address = listener.local_addr()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    // The Gateway schedules its maintenance on the runtime it is built in.
    let app = {
        let _context = runtime.enter();
        let refused = piglor_gateway::PositiveRegistrationV1::Refused;
        let gateway = local_gateway(host, None, binding, refused)?;
        started(&gateway);
        gateway_app(address, gateway, Arc::clone(&seen))
    };
    runtime.spawn(async move { axum::serve(listener, app).await });
    Ok(RunningGateway {
        address,
        seen,
        _runtime: runtime,
    })
}

/// The routes of `gateway`, remembering each request in `seen`.
fn gateway_app(address: SocketAddr, gateway: Gateway, seen: Arc<Mutex<Vec<String>>>) -> Router {
    let routes = router_for_addr(
        address,
        AppState {
            gateway,
            ledger_view: LedgerView::default(),
            ledger_write: LedgerWriteMode::Disabled,
        },
        &BTreeSet::new(),
    );
    routes.layer(map_request(move |request: Request| {
        if let Ok(mut seen) = seen.lock() {
            seen.push(format!("{} {}", request.method(), request.uri().path()));
        }
        std::future::ready(request)
    }))
}
