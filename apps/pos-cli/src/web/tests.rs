use std::{
    error::Error,
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    thread,
    time::{Duration, Instant},
};

use axum::{
    body::{to_bytes, Body, Bytes, HttpBody},
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    Router,
};
use http_body::Frame;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

#[cfg(unix)]
use super::setup::owner_only;
use super::{
    client_folder::{open_below, read_plain_file, ClientFolder, Manifest, MANIFEST_NAME},
    handle_web, proxy,
    server::{self, CONTENT_SECURITY_POLICY, REFUSED_PAGE},
    setup::{write_setup_files, SetupDocument},
    USAGE,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const DEADLINE: Duration = Duration::from_secs(30);
const INDEX: &[u8] = b"<!DOCTYPE html><title>client</title>";
const SCRIPT: &[u8] = b"let a = 1;";
const STYLE: &[u8] = b"body {}";
const FILES: [(&str, &[u8]); 3] = [
    ("index.html", INDEX),
    ("app.js", SCRIPT),
    ("assets/site.css", STYLE),
];

fn digest(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn manifest_of(files: &[(&str, &[u8])]) -> Value {
    let listed = files
        .iter()
        .map(|(path, bytes)| json!({"path": path, "size": bytes.len(), "blake3": digest(bytes)}))
        .collect::<Vec<_>>();
    json!({
        "format_version": 1,
        "client_version": "0.0.1",
        "gateway_release": "r1",
        "operations": ["session.read", "scenario-room.create"],
        "consents": [{"purpose": "operation", "data_categories": ["scenario-room"]}],
        "files": listed,
    })
}

fn write_manifest(folder: &Path, manifest: &Value) -> TestResult {
    fs::write(folder.join(MANIFEST_NAME), serde_json::to_vec(manifest)?)?;
    Ok(())
}

/// A client folder holding `FILES` and their manifest, inside its own temporary directory.
fn client_folder() -> TestResult<(TempDir, std::path::PathBuf)> {
    let directory = tempfile::tempdir()?;
    let folder = directory.path().join("client");
    fs::create_dir_all(folder.join("assets"))?;
    for (path, bytes) in FILES {
        fs::write(folder.join(path), bytes)?;
    }
    write_manifest(&folder, &manifest_of(&FILES))?;
    Ok((directory, folder))
}

fn refusal(folder: &Path) -> String {
    ClientFolder::load(folder)
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default()
}

/// Leave the file at `path` to its owner only, as a setup document has to be.
fn keep_private(path: &Path) -> std::io::Result<()> {
    set_mode(path, 0o600)
}

fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

fn text(path: &Path) -> TestResult<&str> {
    Ok(path.to_str().ok_or("UTF-8 path")?)
}

fn run(args: &[&str]) -> Result<(), String> {
    let args = args.iter().map(ToString::to_string).collect::<Vec<_>>();
    handle_web(&args).map_err(|error| error.to_string())
}

#[test]
fn a_listed_folder_is_loaded_and_only_its_files_are_known() -> TestResult {
    let (_directory, folder) = client_folder()?;
    let client = ClientFolder::load(&folder)?;
    assert_eq!(
        client.digest,
        digest(&fs::read(folder.join(MANIFEST_NAME))?)
    );
    assert_eq!(client.manifest.client_version, "0.0.1");
    for path in ["/", "/index.html"] {
        assert_eq!(client.file(path).ok_or("index")?.bytes, INDEX, "{path}");
    }
    assert_eq!(client.file("/assets/site.css").ok_or("style")?.bytes, STYLE);
    for path in ["/manifest.json", "/assets", "/nothing", "app.js", ""] {
        assert!(client.file(path).is_none(), "{path}");
    }
    Ok(())
}

#[test]
fn each_file_is_served_with_the_type_of_its_extension() -> TestResult {
    let types = [
        ("index.html", "text/html; charset=utf-8"),
        ("a.js", "text/javascript; charset=utf-8"),
        ("a.mjs", "text/javascript; charset=utf-8"),
        ("a.css", "text/css; charset=utf-8"),
        ("a.json", "application/json"),
        ("a.wasm", "application/wasm"),
        ("a.svg", "image/svg+xml"),
        ("a.png", "image/png"),
        ("a.ico", "image/x-icon"),
        ("a.woff2", "font/woff2"),
        ("a.txt", "text/plain; charset=utf-8"),
        ("a.bin", "application/octet-stream"),
        ("LICENCE", "application/octet-stream"),
    ];
    let directory = tempfile::tempdir()?;
    let files = types.map(|(path, _)| (path, b"x".as_slice()));
    for (path, bytes) in files {
        fs::write(directory.path().join(path), bytes)?;
    }
    write_manifest(directory.path(), &manifest_of(&files))?;
    let client = ClientFolder::load(directory.path())?;
    for (path, content_type) in types {
        let file = client.file(&format!("/{path}")).ok_or("listed")?;
        assert_eq!(file.content_type, content_type, "{path}");
    }
    Ok(())
}

#[test]
fn a_missing_extra_or_changed_file_stops_the_load() -> TestResult {
    type Change = fn(&Path) -> std::io::Result<()>;
    let cases: [(Change, &str); 6] = [
        (
            |folder| fs::write(folder.join("assets/extra.css"), b"x"),
            "\"assets/extra.css\" is not listed",
        ),
        (|folder| fs::remove_file(folder.join("app.js")), "app.js: "),
        (
            |folder| fs::write(folder.join("extra.txt"), b"x"),
            "\"extra.txt\" is not listed",
        ),
        (
            |folder| fs::create_dir(folder.join("empty")),
            "\"empty\" holds no listed file",
        ),
        (
            |folder| fs::write(folder.join("app.js"), b"let a = 2;"),
            "\"app.js\" does not match",
        ),
        (
            |folder| fs::write(folder.join("app.js"), b"let a = 1; more"),
            "is larger than 10 bytes",
        ),
    ];
    for (change, expected) in cases {
        let (_directory, folder) = client_folder()?;
        change(&folder)?;
        let error = refusal(&folder);
        assert!(error.contains(expected), "{expected}: {error}");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn what_cannot_be_read_stops_the_load() -> TestResult {
    // The last folder can be opened but not listed.
    for (name, mode, restored) in [
        ("app.js", 0o000, 0o644),
        ("assets", 0o000, 0o755),
        ("assets", 0o400, 0o755),
    ] {
        let (_directory, folder) = client_folder()?;
        set_mode(&folder.join(name), mode)?;
        let error = refusal(&folder);
        set_mode(&folder.join(name), restored)?;
        assert!(error.contains(name), "{name}: {error}");
        assert!(error.contains("denied"), "{name}: {error}");
    }
    Ok(())
}

#[test]
fn a_size_other_than_the_listed_one_stops_the_load() -> TestResult {
    let (_directory, folder) = client_folder()?;
    let mut manifest = manifest_of(&FILES);
    manifest["files"][1]["size"] = json!(SCRIPT.len() + 1);
    write_manifest(&folder, &manifest)?;
    assert!(refusal(&folder).contains("\"app.js\" does not match"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_link_stops_the_load() -> TestResult {
    use std::os::unix::fs::symlink;

    let (directory, folder) = client_folder()?;
    let outside = directory.path().join("app.js");
    fs::write(&outside, SCRIPT)?;
    fs::remove_file(folder.join("app.js"))?;
    symlink(&outside, folder.join("app.js"))?;
    assert!(refusal(&folder).contains("\"app.js\" is a link or a special file"));

    let (directory, folder) = client_folder()?;
    let assets = directory.path().join("assets");
    fs::rename(folder.join("assets"), &assets)?;
    symlink(&assets, folder.join("assets"))?;
    assert!(refusal(&folder).contains("\"assets\" is not listed"));

    let (directory, folder) = client_folder()?;
    fs::hard_link(folder.join("app.js"), directory.path().join("second"))?;
    assert!(refusal(&folder).contains("app.js is a hard link"));

    let (directory, folder) = client_folder()?;
    let manifest = directory.path().join(MANIFEST_NAME);
    fs::rename(folder.join(MANIFEST_NAME), &manifest)?;
    symlink(&manifest, folder.join(MANIFEST_NAME))?;
    assert!(refusal(&folder).contains("manifest.json: Too many levels of symbolic links"));

    let (directory, folder) = client_folder()?;
    let link = directory.path().join("link");
    symlink(&folder, &link)?;
    assert!(refusal(&link).contains("link is not a directory"));
    // With a slash at its end the system would follow the link.
    assert!(refusal(&link.join("")).contains("is not a directory"));
    assert!(ClientFolder::load(&folder.join("")).is_ok());
    Ok(())
}

#[cfg(unix)]
#[test]
fn only_a_plain_file_is_read_and_no_link_is_followed() -> TestResult {
    use std::os::unix::fs::symlink;

    let (directory, folder) = client_folder()?;
    let refused = |path: &Path| {
        read_plain_file(path, 100)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default()
    };
    let (bytes, _) = read_plain_file(&folder.join("assets/site.css"), 100)?;
    assert_eq!(bytes, STYLE);
    symlink(folder.join("app.js"), directory.path().join("file-link"))?;
    assert!(refused(&directory.path().join("file-link")).contains("symbolic links"));
    assert!(refused(&folder.join("assets")).ends_with("is not a plain file"));
    // Opening a FIFO that nothing writes to would wait for ever.
    let fifo = folder.join("fifo");
    assert!(std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()?
        .success());
    assert!(refused(&fifo).ends_with("is not a plain file"));
    // A folder swapped for a link after it was listed.
    symlink(folder.join("assets"), folder.join("swapped"))?;
    let root = fs::File::open(&folder)?;
    assert!(open_below(&root, "assets/site.css").is_ok());
    assert!(open_below(&root, "swapped/site.css").is_err());
    Ok(())
}

#[test]
fn a_root_that_is_no_directory_stops_the_load() -> TestResult {
    let (directory, folder) = client_folder()?;
    for root in [folder.join("app.js"), directory.path().join("absent")] {
        assert!(refusal(&root).contains("is not a directory"));
    }
    Ok(())
}

#[test]
fn a_manifest_that_is_not_valid_stops_the_load() -> TestResult {
    type Change = fn(&mut Value);
    let cases: [(Change, &str); 5] = [
        (|manifest| manifest["extra"] = json!(1), "is not valid"),
        (
            |manifest| manifest["format_version"] = json!(2),
            "unknown format_version",
        ),
        (
            |manifest| manifest["consents"][0]["data_categories"] = json!([]),
            "names no data category",
        ),
        (
            |manifest| manifest["files"][0]["path"] = json!("start.html"),
            "lists no index.html",
        ),
        (
            |manifest| manifest["files"][2] = manifest["files"][1].clone(),
            "lists \"app.js\" twice",
        ),
    ];
    for (change, expected) in cases {
        let (_directory, folder) = client_folder()?;
        let mut manifest = manifest_of(&FILES);
        change(&mut manifest);
        write_manifest(&folder, &manifest)?;
        let error = refusal(&folder);
        assert!(error.contains(expected), "{expected}: {error}");
    }
    Ok(())
}

#[test]
fn a_reserved_or_unclear_path_cannot_be_listed() -> TestResult {
    let (_directory, folder) = client_folder()?;
    for path in [
        "v1/session",
        "V1",
        "health",
        "Authoring/unlock",
        "manifest.json",
        "../app.js",
        "a//b",
        "/app.js",
        "a/./b",
        "a/",
        "a b",
        "%2e",
        "a\\b",
        "",
    ] {
        let mut manifest = manifest_of(&FILES);
        manifest["files"][1]["path"] = json!(path);
        write_manifest(&folder, &manifest)?;
        let error = refusal(&folder);
        assert!(error.contains("may not list"), "{path}: {error}");
    }
    for path in ["v1.js", "a/health", "a/manifest.json", ".hidden", "A-b_c~d"] {
        let mut manifest = manifest_of(&FILES);
        manifest["files"][1]["path"] = json!(path);
        write_manifest(&folder, &manifest)?;
        let error = refusal(&folder);
        assert!(!error.contains("may not list"), "{path}: {error}");
    }
    Ok(())
}

#[test]
fn the_file_count_and_size_limits_are_exact() -> TestResult {
    let (_directory, folder) = client_folder()?;
    let mut manifest = manifest_of(&FILES[..1]);
    let entry = manifest["files"][0].clone();
    let mut listed = vec![entry.clone()];
    for number in 1..256 {
        let mut entry = entry.clone();
        entry["path"] = json!(format!("file-{number}"));
        listed.push(entry);
    }
    manifest["files"] = json!(listed);
    write_manifest(&folder, &manifest)?;
    assert!(!refusal(&folder).contains("more than 256 files"));

    let mut last = entry;
    last["path"] = json!("one-more");
    listed.push(last);
    manifest["files"] = json!(listed);
    write_manifest(&folder, &manifest)?;
    assert!(refusal(&folder).contains("more than 256 files"));

    let (_directory, folder) = client_folder()?;
    let mut manifest = manifest_of(&FILES);
    let rest = SCRIPT.len() + STYLE.len();
    manifest["files"][0]["size"] = json!(33_554_432 - rest);
    write_manifest(&folder, &manifest)?;
    assert!(refusal(&folder).contains("\"index.html\" does not match"));
    manifest["files"][0]["size"] = json!(33_554_433 - rest);
    write_manifest(&folder, &manifest)?;
    assert!(refusal(&folder).contains("larger than 33554432 bytes"));
    Ok(())
}

#[test]
fn the_manifest_itself_is_bounded() -> TestResult {
    let (_directory, folder) = client_folder()?;
    let mut text = serde_json::to_vec(&manifest_of(&FILES))?;
    text.resize(262_144, b' ');
    fs::write(folder.join(MANIFEST_NAME), &text)?;
    ClientFolder::load(&folder)?;
    text.push(b' ');
    fs::write(folder.join(MANIFEST_NAME), &text)?;
    assert!(refusal(&folder).contains("larger than 262144 bytes"));
    Ok(())
}

const SETUP: &str = r#"
principal_id = "01JC0GATEWAYQ0CA1PR1NC1PA1"
operations = ["session.read", "scenario-room.create"]

[consent]
subject_entity_id = "01JC0GATEWAYQ0CA1ACT0R0000"

[[consent.grants]]
purpose = "operation"
data_categories = ["scenario-room", "timeline"]
export_permitted = false

[[consent.grants]]
purpose = "read"
data_categories = ["export"]
export_permitted = true
fork_permitted = true
"#;

fn missing(setup: &str, operations: &[&str], consents: Value) -> TestResult<Vec<String>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("setup.toml");
    fs::write(&path, setup)?;
    keep_private(&path)?;
    let mut manifest = manifest_of(&FILES);
    manifest["operations"] = json!(operations);
    manifest["consents"] = consents;
    let manifest: Manifest = serde_json::from_value(manifest)?;
    Ok(SetupDocument::read(&path)?.missing(&manifest))
}

#[test]
fn only_what_the_setup_document_does_not_grant_is_missing() -> TestResult {
    let granted = json!([
        {"purpose": "operation", "data_categories": ["timeline", "scenario-room"]},
        {"purpose": "read", "data_categories": ["export"]},
        {"purpose": "read", "data_categories": ["export"],
         "export_permitted": true, "fork_permitted": true},
    ]);
    assert!(missing(SETUP, &["session.read"], granted)?.is_empty());

    let needs = json!([
        {"purpose": "operation", "data_categories": ["scenario-room", "export"]},
        {"purpose": "action", "data_categories": ["timeline"]},
        {"purpose": "operation", "data_categories": ["timeline"], "export_permitted": true},
        {"purpose": "operation", "data_categories": ["timeline"], "fork_permitted": true},
    ]);
    assert_eq!(
        missing(SETUP, &["session.read", "export.create"], needs)?,
        [
            "permission export.create",
            "consent operation export",
            "consent action timeline",
            "consent operation timeline with export",
            "consent operation timeline with Forks",
        ]
    );

    let without_consents = "operations = []";
    let need = json!([{"purpose": "operation", "data_categories": ["timeline"]}]);
    assert_eq!(
        missing(without_consents, &[], need)?,
        ["consent operation timeline"]
    );
    Ok(())
}

#[test]
fn a_setup_document_that_cannot_be_read_is_refused_without_quoting_it() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("setup.toml");
    let read = |path: &Path| {
        SetupDocument::read(path)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default()
    };
    assert!(read(&path).contains("setup.toml: "));
    assert!(read(&directory.path().join("absent/setup.toml")).contains("setup.toml: "));
    fs::write(&path, "actor_entity_ids = [\"secret\"")?;
    keep_private(&path)?;
    assert_eq!(read(&path), "the setup document is not valid");
    fs::write(&path, [0xff])?;
    assert!(read(&path).contains("utf-8"));
    let mut text = b"operations = []\n#".to_vec();
    text.resize(16_384, b'x');
    fs::write(&path, &text)?;
    SetupDocument::read(&path)?;
    text.push(b'x');
    fs::write(&path, &text)?;
    assert!(read(&path).contains("larger than 16384 bytes"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_setup_document_others_can_use_is_refused() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("setup.toml");
    fs::write(&path, "operations = []")?;
    for mode in [0o644, 0o640, 0o604, 0o620, 0o601] {
        set_mode(&path, mode)?;
        let error = SetupDocument::read(&path)
            .err()
            .ok_or("an open document was read")?;
        assert!(error
            .to_string()
            .ends_with("must be yours or root's, with no permission for anyone else"));
    }
    for mode in [0o600, 0o400] {
        set_mode(&path, mode)?;
        SetupDocument::read(&path)?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_setup_document_belongs_to_its_reader_or_root() {
    for (mode, owner, user, expected) in [
        (0o100_600, 1000, 1000, true),
        (0o100_600, 0, 1000, true),
        (0o100_600, 1001, 1000, false),
        (0o100_644, 1000, 1000, false),
        (0o100_644, 0, 0, false),
    ] {
        assert_eq!(
            owner_only(mode, owner, user),
            expected,
            "{mode:o} {owner} {user}"
        );
    }
}

#[test]
fn setup_files_are_new_private_and_grant_what_the_manifest_needs() -> TestResult {
    let out = tempfile::tempdir()?;
    let manifest: Manifest = serde_json::from_value(manifest_of(&FILES))?;
    write_setup_files(&manifest, out.path())?;

    let person = fs::read_to_string(out.path().join("person-id.txt"))?;
    let person = person.strip_suffix('\n').ok_or("one line")?;
    person.parse::<ulid::Ulid>()?;
    let document_path = out.path().join("local-principal.toml");
    let document: toml::Value = toml::from_str(&fs::read_to_string(&document_path)?)?;
    assert_eq!(document["trust_domain"].as_str(), Some("local"));
    assert_eq!(document["actor_entity_ids"][0].as_str(), Some(person));
    for member in ["subject_entity_id", "grantee_entity_id"] {
        assert_eq!(document["consent"][member].as_str(), Some(person));
    }
    for member in ["principal_id", "governance_record_id"] {
        let id = document[member].as_str().ok_or("an id")?;
        id.parse::<ulid::Ulid>()?;
        assert_ne!(id, person, "{member}");
    }
    assert!(SetupDocument::read(&document_path)?
        .missing(&manifest)
        .is_empty());
    let bodies: toml::Value =
        toml::from_str(&fs::read_to_string(out.path().join("world-bodies.toml"))?)?;
    assert_eq!(bodies["schema_version"].as_integer(), Some(1));
    assert_eq!(bodies["bodies"].as_array().map(Vec::len), Some(1));
    #[cfg(unix)]
    for name in ["person-id.txt", "local-principal.toml", "world-bodies.toml"] {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(out.path().join(name))?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }

    let again = write_setup_files(&manifest, out.path())
        .err()
        .ok_or("a setup file was replaced")?;
    assert!(again.to_string().contains("local-principal.toml: "));
    assert_eq!(
        fs::read_to_string(out.path().join("person-id.txt"))?,
        format!("{person}\n")
    );
    Ok(())
}

#[test]
fn a_manifest_without_consents_writes_no_consent_table() -> TestResult {
    let out = tempfile::tempdir()?;
    let mut manifest = manifest_of(&FILES);
    manifest["consents"] = json!([]);
    write_setup_files(&serde_json::from_value(manifest)?, out.path())?;
    let document = fs::read_to_string(out.path().join("local-principal.toml"))?;
    assert!(!document.contains("consent"), "{document}");
    Ok(())
}

#[test]
fn a_command_that_is_not_complete_prints_the_usage() -> TestResult {
    let (_directory, folder) = client_folder()?;
    let folder = text(&folder)?;
    for args in [
        &[][..],
        &["check"],
        &["setup-files"],
        &["check", folder],
        &["setup-files", folder],
        &[folder, "--port"],
        &[folder, "--setup", "x", "--port", "x"],
        &[folder, "--port", "1", "--port", "2"],
        &["check", folder, "--out", "x"],
    ] {
        assert_eq!(run(args), Err(USAGE.to_owned()), "{args:?}");
    }
    Ok(())
}

#[test]
fn each_command_needs_usable_flags_and_a_checked_folder() -> TestResult {
    let (directory, folder) = client_folder()?;
    let folder = text(&folder)?;
    let absent = directory.path().join("absent");
    for (args, expected) in [
        (&[folder, "--port", "x"][..], "invalid digit"),
        (&[folder, "--gateway", "localhost:8080"], "socket address"),
        (
            &[folder, "--gateway", "192.0.2.1:8080"],
            "takes a loopback address",
        ),
        (&[text(&absent)?], "is not a directory"),
        (
            &["check", text(&absent)?, "--setup", "x"],
            "is not a directory",
        ),
        (
            &["setup-files", text(&absent)?, "--out", "x"],
            "is not a directory",
        ),
        (&["check", folder, "--setup", text(&absent)?], "absent: "),
    ] {
        let error = run(args).err().ok_or("it served")?;
        assert!(error.contains(expected), "{args:?}: {error}");
    }
    Ok(())
}

#[test]
fn check_fails_when_the_setup_document_grants_too_little() -> TestResult {
    let (directory, folder) = client_folder()?;
    let folder = text(&folder)?;
    let out = directory.path().join("out");
    fs::create_dir(&out)?;
    assert_eq!(run(&["setup-files", folder, "--out", text(&out)?]), Ok(()));
    let document = out.join("local-principal.toml");
    assert_eq!(run(&["check", folder, "--setup", text(&document)?]), Ok(()));
    fs::write(&document, "operations = []")?;
    assert_eq!(
        run(&["check", folder, "--setup", text(&document)?]),
        Err("the setup document does not grant what this client needs".to_owned())
    );
    set_mode(&document, 0o644)?;
    let error = run(&["check", folder, "--setup", text(&document)?])
        .err()
        .ok_or("an open document was accepted")?;
    assert!(error.contains("no permission for anyone else"), "{error}");
    Ok(())
}

/// What the stand-in Gateway does with each request it reads.
#[derive(Clone, Copy)]
enum Behaviour {
    Reply(&'static str),
    /// Answer and keep the connection; drop it unanswered when a second call comes on it.
    CloseOnReuse,
    HoldOpen,
    Close,
}

const KEPT: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

fn record(seen: &Mutex<Vec<String>>, request: String) {
    if let Ok(mut seen) = seen.lock() {
        seen.push(request);
    }
}

fn behave(stream: &mut TcpStream, behaviour: Behaviour, seen: &Mutex<Vec<String>>) {
    record(seen, read_request(stream));
    match behaviour {
        Behaviour::Reply(answer) => drop(stream.write_all(answer.as_bytes())),
        Behaviour::CloseOnReuse => {
            drop(stream.write_all(KEPT.as_bytes()));
            let second = read_request(stream);
            if !second.is_empty() {
                record(seen, second);
            }
        }
        // Returns once the web server gives up and closes the connection.
        Behaviour::HoldOpen => drop(stream.read(&mut [0; 1])),
        Behaviour::Close => {}
    }
}

struct MockGateway {
    address: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
}

impl MockGateway {
    fn start(behaviour: Behaviour) -> TestResult<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?;
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        thread::spawn(move || {
            for mut stream in listener.incoming().map_while(Result::ok) {
                let seen = Arc::clone(&seen);
                thread::spawn(move || behave(&mut stream, behaviour, &seen));
            }
        });
        Ok(Self { address, requests })
    }

    fn requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .map(|requests| requests.clone())
            .unwrap_or_default()
    }
}

/// A request up to the end of the body its `content-length` announces.
fn read_request(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    while !complete(&String::from_utf8_lossy(&bytes)) {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => bytes.extend_from_slice(&chunk[..read]),
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn complete(request: &str) -> bool {
    request.split_once("\r\n\r\n").is_some_and(|(head, body)| {
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .and_then(|length| length.parse::<usize>().ok());
        body.len() >= length.unwrap_or(0)
    })
}

const HEALTHY: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

struct Site {
    port: u16,
    _runtime: tokio::runtime::Runtime,
    _directory: TempDir,
}

fn site(gateway: SocketAddr, answer_timeout: Duration) -> TestResult<Site> {
    let (directory, folder) = client_folder()?;
    let client = ClientFolder::load(&folder)?;
    let runtime = tokio::runtime::Runtime::new()?;
    let listeners = runtime.block_on(server::Listeners::bind(0))?;
    let port = listeners.port();
    let gateway = proxy::Gateway::new(gateway, answer_timeout);
    let app = server::site_router(Router::new(), port, client, gateway);
    runtime.spawn(listeners.serve(app));
    Ok(Site {
        port,
        _runtime: runtime,
        _directory: directory,
    })
}

struct Answer {
    status: u16,
    head: String,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.head
            .lines()
            .filter_map(|line| line.split_once(": "))
            .find_map(|(own, value)| own.eq_ignore_ascii_case(name).then_some(value))
    }
}

fn connect(port: u16) -> TestResult<TcpStream> {
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    stream.set_read_timeout(Some(DEADLINE))?;
    Ok(stream)
}

fn exchange_on(mut stream: TcpStream, request: &str) -> TestResult<Answer> {
    stream.write_all(request.as_bytes())?;
    let mut bytes = Vec::new();
    // A refusal that leaves a body unread may end in a reset after the answer.
    let read = stream.read_to_end(&mut bytes);
    parse_answer(&bytes).map_err(|error| format!("{error}: {read:?}").into())
}

fn parse_answer(bytes: &[u8]) -> TestResult<Answer> {
    let answer = String::from_utf8_lossy(bytes);
    let (head, body) = answer.split_once("\r\n\r\n").ok_or("no answer")?;
    let status = head.split(' ').nth(1).ok_or("no status")?.parse()?;
    Ok(Answer {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
    })
}

/// Send `method target` with the header lines `headers` and nothing else but
/// `Connection: close`.
fn send(port: u16, method: &str, target: &str, headers: &[String]) -> TestResult<Answer> {
    let lines = headers
        .iter()
        .flat_map(|line| [line.as_str(), "\r\n"])
        .collect::<String>();
    let request = format!("{method} {target} HTTP/1.1\r\n{lines}Connection: close\r\n\r\n");
    exchange_on(connect(port)?, &request)
}

fn host(port: u16) -> String {
    format!("Host: localhost:{port}")
}

fn assert_secured(answer: &Answer) {
    assert_eq!(answer.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(answer.header("referrer-policy"), Some("same-origin"));
}

#[test]
fn only_the_listed_files_are_served_with_the_security_headers() -> TestResult {
    let mock = MockGateway::start(Behaviour::Reply(HEALTHY))?;
    let site = site(mock.address, DEADLINE)?;
    let own = [host(site.port)];

    let script = send(site.port, "GET", "/app.js?v=1", &own)?;
    assert_eq!(script.status, 200);
    assert_eq!(script.body.as_bytes(), SCRIPT);
    assert_eq!(
        script.header("content-type"),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(script.header("cache-control"), Some("no-store"));
    assert_eq!(
        script.header("content-security-policy"),
        Some(CONTENT_SECURITY_POLICY)
    );
    assert_secured(&script);

    let head = send(site.port, "HEAD", "/", &own)?;
    assert_eq!((head.status, head.body.as_str()), (200, ""));

    let posted = send(site.port, "POST", "/", &own)?;
    assert_eq!(posted.status, 405);
    assert_eq!(posted.header("allow"), Some("GET, HEAD"));
    assert_secured(&posted);

    for (method, path) in [
        ("GET", "/manifest.json"),
        ("DELETE", "/nothing"),
        ("GET", "/v1"),
    ] {
        let absent = send(site.port, method, path, &own)?;
        assert_eq!(absent.status, 404, "{method} {path}");
        assert_eq!(absent.header("content-security-policy"), None);
        assert_secured(&absent);
    }
    assert!(mock.requests().is_empty());

    let passed = send(site.port, "GET", "/health", &own)?;
    assert_eq!((passed.status, passed.body.as_str()), (200, "ok"));
    assert_eq!(passed.header("content-security-policy"), None);
    assert_secured(&passed);
    Ok(())
}

#[test]
fn the_server_answers_on_both_loopback_addresses() -> TestResult {
    let mock = MockGateway::start(Behaviour::Reply(HEALTHY))?;
    let site = site(mock.address, DEADLINE)?;
    let stream = TcpStream::connect((Ipv6Addr::LOCALHOST, site.port))?;
    stream.set_read_timeout(Some(DEADLINE))?;
    let request = format!(
        "GET /health HTTP/1.1\r\nHost: [::1]:{}\r\nConnection: close\r\n\r\n",
        site.port
    );
    assert_eq!(exchange_on(stream, &request)?.status, 200);
    Ok(())
}

#[test]
fn only_the_servers_own_names_and_pages_are_answered() -> TestResult {
    let mock = MockGateway::start(Behaviour::Reply(HEALTHY))?;
    let site = site(mock.address, DEADLINE)?;
    let port = site.port;
    let other = port.wrapping_add(1);
    let own = host(port);
    let with = |line: &str| vec![own.clone(), line.to_owned()];
    let named = |name: String| vec![format!("Host: {name}")];
    let origin = |origin: String| with(&format!("Origin: {origin}"));
    let fetched = |site: &str| with(&format!("Sec-Fetch-Site: {site}"));

    let cases = [
        ("/", vec![], 403),
        ("/", named("localhost".to_owned()), 403),
        ("/", named(format!("localhost:{other}")), 403),
        ("/", named(format!("LOCALHOST:{port}")), 403),
        ("/", named(format!("rebound.example:{port}")), 403),
        ("/", named(format!("127.0.0.1:{port}")), 307),
        ("/", named(format!("[::1]:{port}")), 307),
        ("/health", named(format!("127.0.0.1:{port}")), 200),
        ("/v1/x", named(format!("[::1]:{port}")), 200),
        ("/", origin(format!("http://localhost:{port}")), 200),
        ("/v1/x", origin(format!("http://127.0.0.1:{port}")), 200),
        ("/v1/x", origin(format!("http://[::1]:{port}")), 200),
        ("/v1/x", origin(format!("http://localhost:{other}")), 403),
        ("/v1/x", origin(format!("https://localhost:{port}")), 403),
        ("/", origin("null".to_owned()), 403),
        ("/", fetched("none"), 200),
        ("/", fetched("same-origin"), 200),
        ("/", fetched("same-site"), 403),
        ("/", fetched("cross-site"), 403),
        ("/health", fetched("none"), 200),
        ("/v1/x", fetched("none"), 403),
        ("/v1/x", fetched("same-origin"), 200),
        ("/v1/x", fetched("same-site"), 403),
        ("/authoring/x", fetched("none"), 403),
        ("/authoring/x", fetched("same-origin"), 404),
    ];
    for (path, headers, status) in cases {
        let answer = send(port, "GET", path, &headers)?;
        assert_eq!(answer.status, status, "{path} {headers:?}");
        assert_secured(&answer);
    }
    Ok(())
}

#[test]
fn a_refusal_and_a_redirect_say_what_to_do() -> TestResult {
    let mock = MockGateway::start(Behaviour::Reply(HEALTHY))?;
    let site = site(mock.address, DEADLINE)?;
    let port = site.port;
    let foreign = [format!("Host: rebound.example:{port}")];

    let page = send(port, "GET", "/app.js", &foreign)?;
    assert_eq!((page.status, page.body.as_str()), (403, REFUSED_PAGE));
    for path in ["/v1/session", "/health", "/authoring/x"] {
        let refused = send(port, "GET", path, &foreign)?;
        assert_eq!(
            refused.header("content-type"),
            Some("application/problem+json")
        );
        let problem: Value = serde_json::from_str(&refused.body)?;
        assert_eq!(
            problem["type"],
            "urn:pigloros:gateway:v1:problem:origin-refused"
        );
        assert_eq!(problem["code"], "origin-refused");
        assert_eq!(problem["status"], 403);
        assert_eq!(problem["retryable"], false);
    }

    let literal = [format!("Host: 127.0.0.1:{port}")];
    let sent_on = send(port, "GET", "/app.js?v=1", &literal)?;
    assert_eq!(
        sent_on.header("location"),
        Some(format!("http://localhost:{port}/app.js?v=1").as_str())
    );
    assert!(mock.requests().is_empty());
    Ok(())
}

#[test]
fn a_request_two_readers_could_understand_differently_is_refused() -> TestResult {
    let mock = MockGateway::start(Behaviour::Reply(HEALTHY))?;
    let site = site(mock.address, DEADLINE)?;
    let port = site.port;
    let own = host(port);
    let with = |lines: &[&str]| {
        let mut headers = vec![own.clone()];
        headers.extend(lines.iter().map(ToString::to_string));
        headers
    };
    let absolute = format!("http://localhost:{port}/v1/x");
    let cases = [
        ("GET", "/v1/x", with(&["X-A: 1", "X-A: 2"])),
        ("GET", "/v1/x", with(&[own.as_str()])),
        ("GET", "/v1/x", with(&["X-Forwarded-For: 127.0.0.1"])),
        ("GET", "/v1/x", with(&["Forwarded: for=127.0.0.1"])),
        ("GET", "/v1/x", with(&["Via: 1.1 other"])),
        ("GET", "/v1/x", with(&["X-Real-IP: 127.0.0.1"])),
        ("POST", "/v1/x", with(&["Transfer-Encoding: chunked"])),
        (
            "POST",
            "/v1/x",
            with(&["Content-Length: 4", "Transfer-Encoding: chunked"]),
        ),
        ("GET", absolute.as_str(), with(&[])),
        ("OPTIONS", "*", with(&[])),
        ("GET", "/v1/../health", with(&[])),
        ("GET", "/v1/%2e%2e/x", with(&[])),
        ("GET", "/v1//x", with(&[])),
        ("GET", "/v1/x/", with(&[])),
        ("GET", "/a%2fb", with(&[])),
        ("GET", "/./", with(&[])),
    ];
    for (method, target, headers) in cases {
        let answer = send(port, method, target, &headers)?;
        assert_eq!(answer.status, 400, "{method} {target} {headers:?}");
        let problem: Value = serde_json::from_str(&answer.body)?;
        assert_eq!(problem["code"], "invalid-request", "{method} {target}");
        assert_secured(&answer);
    }
    let large = send(port, "POST", "/v1/x", &with(&["Content-Length: 1048577"]))?;
    assert_eq!(large.status, 413);
    assert!(mock.requests().is_empty());

    let largest = format!(
        "POST /v1/x HTTP/1.1\r\n{own}\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n{}",
        "x".repeat(1_048_576)
    );
    assert_eq!(exchange_on(connect(port)?, &largest)?.status, 200);
    Ok(())
}

#[test]
fn a_connection_header_that_names_a_header_is_refused() -> TestResult {
    let mock = MockGateway::start(Behaviour::Reply(HEALTHY))?;
    let site = site(mock.address, DEADLINE)?;
    let port = site.port;
    let asked = |options: &str| {
        let request = format!(
            "GET /v1/x HTTP/1.1\r\n{}\r\nOrigin: http://localhost:{port}\r\n\
             Connection: {options}\r\n\r\n",
            host(port)
        );
        exchange_on(connect(port)?, &request)
    };
    for options in [
        "close, host",
        "close, Origin",
        "close, sec-fetch-site",
        "close, x-piglor-actor-entity",
        "close, idempotency-key",
        "close, upgrade",
        "close,",
    ] {
        let answer = asked(options)?;
        assert_eq!(answer.status, 400, "{options}");
        assert!(
            answer
                .body
                .contains("the Connection header may only say close or keep-alive"),
            "{options}: {}",
            answer.body
        );
    }
    assert!(mock.requests().is_empty());
    assert_eq!(asked("Keep-Alive, CLOSE")?.status, 200);
    Ok(())
}

#[test]
fn a_call_and_its_answer_pass_unchanged_but_for_connection_headers() -> TestResult {
    let mock = MockGateway::start(Behaviour::Reply(
        "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7\r\nCache-Control: no-store\r\n\
         Connection: close, x-answer-hop\r\nX-Answer-Hop: 1\r\nKeep-Alive: timeout=5\r\n\
         Content-Length: 2\r\n\r\n{}",
    ))?;
    let site = site(mock.address, DEADLINE)?;
    let port = site.port;
    let request = format!(
        "POST /v1/scenario-rooms?a=1%20b HTTP/1.1\r\nHost: localhost:{port}\r\n\
         Origin: http://localhost:{port}\r\nX-Piglor-Actor-Entity: actor\r\n\
         Idempotency-Key: k1\r\nKeep-Alive: 5\r\nTE: trailers\r\n\
         Content-Length: 7\r\nConnection: keep-alive, close\r\n\r\n{{\"a\":1}}"
    );
    let answer = exchange_on(connect(port)?, &request)?;
    assert_eq!((answer.status, answer.body.as_str()), (429, "{}"));
    assert_eq!(answer.header("retry-after"), Some("7"));
    assert_eq!(answer.header("cache-control"), Some("no-store"));
    assert_eq!(answer.header("keep-alive"), None);
    assert_eq!(answer.header("x-answer-hop"), None);
    assert_secured(&answer);

    let requests = mock.requests();
    let [passed] = requests.as_slice() else {
        return Err(format!("not one call: {requests:?}").into());
    };
    let (head, body) = passed.split_once("\r\n\r\n").ok_or("no body")?;
    let mut lines = head.lines();
    assert_eq!(
        lines.next(),
        Some("POST /v1/scenario-rooms?a=1%20b HTTP/1.1")
    );
    let mut headers = lines.collect::<Vec<_>>();
    headers.sort_unstable();
    assert_eq!(
        headers,
        [
            "content-length: 7".to_owned(),
            format!("host: localhost:{port}"),
            "idempotency-key: k1".to_owned(),
            format!("origin: http://localhost:{port}"),
            "x-piglor-actor-entity: actor".to_owned(),
        ]
    );
    assert_eq!(body, "{\"a\":1}");
    Ok(())
}

#[test]
fn every_connection_header_is_removed() {
    let mut headers = HeaderMap::new();
    for name in [
        "connection",
        "expect",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.insert(name, HeaderValue::from_static("x"));
    }
    headers.append(header::CONNECTION, HeaderValue::from_static(" a , b"));
    headers.insert("a", HeaderValue::from_static("1"));
    headers.insert("b", HeaderValue::from_static("2"));
    headers.insert("c", HeaderValue::from_static("3"));
    proxy::remove_connection_headers(&mut headers);
    assert_eq!(headers.keys().collect::<Vec<_>>(), ["c"]);
}

#[test]
fn an_answer_is_streamed() -> TestResult {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let (seen, first_half_seen) = std::sync::mpsc::channel::<()>();
    let gateway = thread::spawn(move || -> std::io::Result<bool> {
        let (mut stream, _) = listener.accept()?;
        read_request(&mut stream);
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfirst")?;
        let seen = first_half_seen.recv_timeout(DEADLINE).is_ok();
        stream.write_all(b"later")?;
        Ok(seen)
    });
    let site = site(address, DEADLINE)?;
    let mut stream = connect(site.port)?;
    let request = format!(
        "GET /v1/x HTTP/1.1\r\n{}\r\nConnection: close\r\n\r\n",
        host(site.port)
    );
    stream.write_all(request.as_bytes())?;
    let mut bytes = Vec::new();
    let mut chunk = [0; 1024];
    while !bytes.ends_with(b"first") {
        let read = stream.read(&mut chunk)?;
        assert_ne!(read, 0, "the answer ended early");
        bytes.extend_from_slice(&chunk[..read]);
    }
    seen.send(())?;
    stream.read_to_end(&mut bytes)?;
    assert!(bytes.ends_with(b"firstlater"));
    let streamed = gateway.join().map_err(|_| "the stand-in failed")??;
    assert!(streamed, "the first half was held back");
    Ok(())
}

fn assert_own_problem(answer: &Answer, status: u16, code: &str) -> TestResult {
    assert_eq!(answer.status, status);
    assert_eq!(
        answer.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(answer.header("cache-control"), Some("no-store"));
    let problem: Value = serde_json::from_str(&answer.body)?;
    assert_eq!(
        problem["type"],
        format!("urn:pigloros:web:v1:problem:{code}")
    );
    assert_eq!(problem["code"], code);
    assert_eq!(problem["status"], status);
    assert_eq!(problem["retryable"], true);
    Ok(())
}

#[test]
fn an_unreachable_gateway_is_502() -> TestResult {
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
    let site = site(closed, DEADLINE)?;
    let answer = send(site.port, "GET", "/health", &[host(site.port)])?;
    assert_own_problem(&answer, 502, "gateway-not-reached")
}

/// Send `GET /v1/x` to a site in front of `gateway`, served on this test's runtime so that the
/// test can move its clock. The site waits `DEADLINE` for the Gateway.
async fn call_on_this_runtime(gateway: SocketAddr) -> TestResult<(tokio::net::TcpStream, TempDir)> {
    let (directory, folder) = client_folder()?;
    let client = ClientFolder::load(&folder)?;
    let listeners = server::Listeners::bind(0).await?;
    let port = listeners.port();
    let gateway = proxy::Gateway::new(gateway, DEADLINE);
    let app = server::site_router(Router::new(), port, client, gateway);
    tokio::spawn(listeners.serve(app));
    let mut browser = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
    let host = host(port);
    let request = format!("GET /v1/x HTTP/1.1\r\n{host}\r\nConnection: close\r\n\r\n");
    browser.write_all(request.as_bytes()).await?;
    Ok((browser, directory))
}

/// Let `DEADLINE` pass at once, then read the answer to its end in real time.
async fn answer_after_the_deadline(
    mut browser: tokio::net::TcpStream,
    mut bytes: Vec<u8>,
) -> TestResult<Answer> {
    tokio::time::pause();
    tokio::time::advance(DEADLINE + Duration::from_secs(1)).await;
    tokio::time::resume();
    // A reset says the same as the end.
    let _read = tokio::time::timeout(DEADLINE / 2, browser.read_to_end(&mut bytes)).await?;
    parse_answer(&bytes)
}

#[tokio::test]
async fn a_call_without_an_answer_is_504_and_is_sent_once() -> TestResult {
    let mock = MockGateway::start(Behaviour::HoldOpen)?;
    let (browser, _directory) = call_on_this_runtime(mock.address).await?;
    // The clock moves only once the Gateway holds the call.
    let started = Instant::now();
    while mock.requests().is_empty() {
        assert!(started.elapsed() < DEADLINE, "the call never arrived");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let answer = answer_after_the_deadline(browser, Vec::new()).await?;
    assert_own_problem(&answer, 504, "gateway-outcome-unknown")?;
    assert_eq!(mock.requests().len(), 1);
    Ok(())
}

#[test]
fn a_call_that_the_gateway_closes_is_504_and_is_sent_once() -> TestResult {
    let mock = MockGateway::start(Behaviour::Close)?;
    let site = site(mock.address, DEADLINE)?;
    let answer = send(site.port, "GET", "/v1/x", &[host(site.port)])?;
    assert_own_problem(&answer, 504, "gateway-outcome-unknown")?;
    assert_eq!(mock.requests().len(), 1);
    Ok(())
}

#[test]
fn a_second_call_opens_a_new_connection_and_is_sent_once() -> TestResult {
    let mock = MockGateway::start(Behaviour::CloseOnReuse)?;
    let site = site(mock.address, DEADLINE)?;
    for _ in 0..2 {
        let answer = send(site.port, "GET", "/v1/x", &[host(site.port)])?;
        assert_eq!((answer.status, answer.body.as_str()), (200, "ok"));
        // Long enough for a kept connection to be ready for the next call.
        thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(mock.requests().len(), 2);
    Ok(())
}

/// A Gateway that sends the start of a chunked answer at once, and then waits until the
/// connection is closed.
fn stalling_gateway() -> TestResult<(SocketAddr, thread::JoinHandle<std::io::Result<()>>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let gateway = thread::spawn(move || -> std::io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        read_request(&mut stream);
        stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n")?;
        stream.set_read_timeout(Some(DEADLINE))?;
        // A reset says the same as the end: the web server has gone.
        match stream.read(&mut [0; 1]) {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Err(error),
            _ => Ok(()),
        }
    });
    Ok((address, gateway))
}

#[tokio::test]
async fn a_stalled_answer_reaches_the_browser_cut_off() -> TestResult {
    let (address, gateway) = stalling_gateway()?;
    let (mut browser, _directory) = call_on_this_runtime(address).await?;
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"first\r\n") {
        let read = tokio::time::timeout(DEADLINE, browser.read_buf(&mut bytes)).await??;
        assert_ne!(read, 0, "the answer ended early");
    }
    let answer = answer_after_the_deadline(browser, bytes).await?;
    // No last chunk: the browser can tell that the answer is cut off.
    assert_eq!(
        (answer.status, answer.body.as_str()),
        (200, "5\r\nfirst\r\n")
    );
    // The connection to the Gateway is dropped with it, which needs this runtime to go on.
    tokio::task::spawn_blocking(move || gateway.join())
        .await?
        .map_err(|_| "the stand-in failed")??;
    Ok(())
}

/// A body of what its channel is sent, ending when the sender is dropped.
struct Scripted(tokio::sync::mpsc::Receiver<&'static str>);

impl HttpBody for Scripted {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        self.0
            .poll_recv(context)
            .map(|piece| piece.map(|piece| Ok(Frame::data(Bytes::from_static(piece.as_bytes())))))
    }
}

const SCRIPTED_LIMIT: Duration = Duration::from_secs(2);
const SCRIPTED_PAUSE: Duration = Duration::from_millis(1500);

/// The answer wrapper over a body that yields `pieces`, `SCRIPTED_PAUSE` apart, and then ends
/// or, with `stalls`, waits until it is dropped.
fn wrapped(pieces: &'static [&'static str], stalls: bool) -> proxy::EndWhenStalled {
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        for piece in pieces {
            tokio::time::sleep(SCRIPTED_PAUSE).await;
            if sender.send(*piece).await.is_err() {
                return;
            }
        }
        if stalls {
            sender.closed().await;
        }
    });
    proxy::EndWhenStalled::new(Body::new(Scripted(receiver)), SCRIPTED_LIMIT)
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_keeps_coming_outlasts_the_answer_timeout() -> TestResult {
    let pieces = &["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
    let body = Body::new(wrapped(pieces, false));
    let bytes = tokio::time::timeout(DEADLINE, to_bytes(body, 1024)).await??;
    assert_eq!(&bytes[..], b"abcdefghij");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_stalled_answer_ends_as_an_error() -> TestResult {
    let mut body = wrapped(&["first"], true);
    let started = tokio::time::Instant::now();
    let mut frames = Vec::new();
    for _ in 0..2 {
        let next = std::future::poll_fn(|context| Pin::new(&mut body).poll_frame(context));
        let frame = tokio::time::timeout(DEADLINE, next).await?;
        frames.push(frame.ok_or("the answer ended")?);
    }
    let elapsed = started.elapsed();
    let mut frames = frames.into_iter();
    let first = frames.next().ok_or("no frame")??;
    assert_eq!(first.into_data().ok().as_deref(), Some(b"first".as_slice()));
    let error = frames.next().ok_or("no frame")?.err().ok_or("more data")?;
    let error = error.into_inner();
    let kind = error
        .downcast_ref::<std::io::Error>()
        .map(std::io::Error::kind);
    assert_eq!(kind, Some(std::io::ErrorKind::TimedOut));
    // The limit starts again with each piece.
    let due = SCRIPTED_PAUSE + SCRIPTED_LIMIT;
    assert!(
        elapsed >= due && elapsed < due + SCRIPTED_PAUSE,
        "{elapsed:?}"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_body_that_never_arrives_is_not_passed_on() -> TestResult {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let gateway = proxy::Gateway::new(listener.local_addr()?, DEADLINE);
    let (_sender, receiver) = tokio::sync::mpsc::channel(1);
    let request = Request::post("/v1/x").body(Body::new(Scripted(receiver)))?;
    let response = gateway.forward(request).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(response.into_body(), 4096).await?;
    assert!(String::from_utf8_lossy(&body).contains("the request body did not arrive"));
    // Nothing was connected to the Gateway.
    let accepted = listener.accept().err().map(|error| error.kind());
    assert_eq!(accepted, Some(std::io::ErrorKind::WouldBlock));
    Ok(())
}

/// A port that was free a moment ago on both loopback addresses.
fn free_port() -> TestResult<u16> {
    Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port())
}

#[test]
fn the_command_serves_its_folder_and_passes_calls_on() -> TestResult {
    let mock = MockGateway::start(Behaviour::Reply(HEALTHY))?;
    let (_directory, folder) = client_folder()?;
    let port = free_port()?;
    let args = [
        text(&folder)?.to_owned(),
        "--port".to_owned(),
        port.to_string(),
        "--gateway".to_owned(),
        mock.address.to_string(),
    ];
    let serving = thread::spawn(move || handle_web(&args).map_err(|error| error.to_string()));
    let started = Instant::now();
    while connect(port).is_err() {
        assert!(!serving.is_finished(), "{:?}", serving.join());
        assert!(started.elapsed() < DEADLINE, "the command never listened");
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        send(port, "GET", "/", &[host(port)])?.body.as_bytes(),
        INDEX
    );
    assert_eq!(send(port, "GET", "/health", &[host(port)])?.body, "ok");
    Ok(())
}

#[test]
fn a_port_that_cannot_be_bound_on_both_addresses_stops_the_command() -> TestResult {
    let (_directory, folder) = client_folder()?;
    let folder = text(&folder)?;
    let ipv4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let ipv6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0))?;
    for taken in [ipv4.local_addr()?, ipv6.local_addr()?] {
        let port = taken.port().to_string();
        let error = run(&[folder, "--port", &port]).err().ok_or("it served")?;
        assert!(error.contains("in use"), "{error}");
    }
    Ok(())
}
