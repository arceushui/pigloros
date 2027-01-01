//! The clean-room command-line client against the in-process Gateway.
//!
//! It runs unchanged as its own process, in Local and in Air-Gapped mode.
//!
//! The client is code this project did not write. The Gateway runs in a child of the test,
//! in a network namespace that holds only loopback. Each client command joins that
//! namespace, where the Gateway is all it can reach, under `confine.py`: its own mount and
//! PID namespaces, a root that holds only Python, the client, a read-only folder of the
//! test's input files and one folder it can write, the caller's user with no supplementary
//! group and no capability, and the Air-Gapped test shape's socket filter. It needs
//! `sudo -n`. What the client wrote is read only if it is no link.
//!
//! This host has no resident keys, so it stores no `Preference` and no `OptionSpec`. The
//! walkthrough therefore stops at step 4, and nothing that needs a committed Decision
//! Preview can be served: the preview itself, the simulated actions, the Forks, their
//! comparison and the walkthrough's own export and erasure. The export, Replay, revocation
//! and erasure commands run on their own instead; a Replay is refused for the same reason.
//! The commands behind a committed preview run against a keyed host in `keyed_client`.

use std::{
    fs,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
};

use piglor_gateway::mode_profile::GatewayModeProfileIdV1;
use serde_json::{json, Value};

use super::{again_in_the_namespace, committed_client, stand_in_client, Host, TestResult, INSIDE};

/// An id that names nothing on the host.
const UNKNOWN: &str = "01JC0GATEWAYW90PREV1EW0099";
/// Starts the line on which the child test says where its Gateway is.
const SERVING: &str = "clean-room gateway: ";

#[test]
fn the_clean_room_client_works_against_the_gateway_in_local_mode() -> TestResult {
    works_against(
        GatewayModeProfileIdV1::Local,
        "clean_room::the_clean_room_client_works_against_the_gateway_in_local_mode",
    )
}

#[test]
fn the_clean_room_client_works_against_the_gateway_in_air_gapped_mode() -> TestResult {
    works_against(
        GatewayModeProfileIdV1::AirGapped,
        "clean_room::the_clean_room_client_works_against_the_gateway_in_air_gapped_mode",
    )
}

/// Drive the client against a Gateway that `test`, run again in its namespace, serves.
fn works_against(mode: GatewayModeProfileIdV1, test: &str) -> TestResult {
    if std::env::var_os(INSIDE).is_some() {
        return serve(mode);
    }
    let served = Served::start(test)?;
    drive(mode, &served.host)?;
    served.stop()
}

/// Serve a new host until the parent closes the standard input.
fn serve(mode: GatewayModeProfileIdV1) -> TestResult {
    let setup = tempfile::tempdir()?;
    // No Fork or evidence operation, and `timeline.create`, so that the actor owns a Timeline
    // and its export has a data member beside the manifest.
    let withheld = ["ensemble.create", "ensemble.read", "preview-evidence.read"];
    let client = client_granting(setup.path(), &withheld, &["timeline.create"])?;
    let host = Host::start(mode, &client)?;
    let serving = json!({
        "process": std::process::id(),
        "address": host.gateway.address.to_string(),
        "person": host.person,
        "governance": host.governance,
    });
    let mut output = std::io::stdout();
    writeln!(output, "\n{SERVING}{serving}")?;
    output.flush()?;
    std::io::stdin().read_to_end(&mut Vec::new())?;
    Ok(())
}

/// The child test that serves the Gateway. It ends when its standard input closes, so a
/// failed assertion leaves nothing behind.
struct Served {
    child: Child,
    output: BufReader<ChildStdout>,
    host: ServedHost,
}

/// What the client and the test need to know of the served host.
pub struct ServedHost {
    pub(super) process: u64,
    pub(super) address: String,
    pub(super) person: String,
    pub(super) governance: String,
}

impl ServedHost {
    /// The host that the line `serving` of the child that runs it describes.
    pub(super) fn announced(serving: &Value) -> TestResult<Self> {
        Ok(Self {
            process: serving["process"].as_u64().ok_or("a process id")?,
            address: text(&serving["address"])?,
            person: text(&serving["person"])?,
            governance: text(&serving["governance"])?,
        })
    }
}

impl Served {
    fn start(test: &str) -> TestResult<Self> {
        let mut child = again_in_the_namespace(test)?
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut output = BufReader::new(child.stdout.take().ok_or("a piped output")?);
        let mut line = String::new();
        let serving: Value = loop {
            line.clear();
            if output.read_line(&mut line)? == 0 {
                return Err(format!("{test} served nothing: {}", child.wait()?).into());
            }
            if let Some((_, serving)) = line.split_once(SERVING) {
                break serde_json::from_str(serving)?;
            }
        };
        let host = ServedHost::announced(&serving)?;
        Ok(Self {
            child,
            output,
            host,
        })
    }

    fn stop(mut self) -> TestResult {
        drop(self.child.stdin.take());
        self.output.read_to_end(&mut Vec::new())?;
        let status = self.child.wait()?;
        assert!(status.success(), "the served Gateway: {status}");
        Ok(())
    }
}

fn drive(mode: GatewayModeProfileIdV1, host: &ServedHost) -> TestResult {
    let cli = Cli::new(host)?;
    cli.assert_confined()?;
    walkthrough(&cli)?;
    let consent = export_consent(&cli, mode)?;
    authoring(&cli, host, &consent)?;
    let profile = match mode {
        GatewayModeProfileIdV1::Local => "deterministic-local-v1",
        GatewayModeProfileIdV1::AirGapped => "deterministic-air-gapped-v1",
    };
    without_a_preview(&cli, profile)?;
    let timeline = timelines_and_ledger(&cli)?;
    export_and_erasure(&cli, &consent, &timeline)
}

/// A client folder whose setup grants what the committed client's does, without the operations
/// `withheld` and with the operations `added`.
pub(super) fn client_granting(
    directory: &Path,
    withheld: &[&str],
    added: &[&str],
) -> TestResult<PathBuf> {
    let read = |folder: PathBuf| -> TestResult<Value> {
        Ok(serde_json::from_slice(&fs::read(
            folder.join("manifest.json"),
        )?)?)
    };
    let stand_in = stand_in_client();
    let mut manifest = read(stand_in.clone())?;
    let mut committed = read(committed_client())?;
    let operations = committed["operations"]
        .as_array_mut()
        .ok_or("the operations of the client")?;
    operations.retain(|each| !withheld.iter().any(|name| each == name));
    operations.extend(added.iter().map(|name| json!(name)));
    for member in ["operations", "consents"] {
        manifest[member] = committed[member].take();
    }
    for file in ["index.html", "app.js"] {
        fs::copy(stand_in.join(file), directory.join(file))?;
    }
    fs::write(
        directory.join("manifest.json"),
        serde_json::to_vec(&manifest)?,
    )?;
    Ok(directory.to_path_buf())
}

/// The client as a user of this host runs it.
pub struct Cli {
    /// Input files the test writes; the client can only read them.
    inputs: tempfile::TempDir,
    /// The only folder the client can write.
    directory: tempfile::TempDir,
    /// The process whose network namespace holds the Gateway.
    served_by: u64,
    gateway: String,
    actor: String,
}

/// One run of the client.
pub struct Ran {
    pub(super) code: Option<i32>,
    lines: usize,
    pub(super) documents: Vec<Value>,
    pub(super) report: String,
}

impl Cli {
    pub(super) fn new(host: &ServedHost) -> TestResult<Self> {
        Ok(Self {
            inputs: tempfile::tempdir()?,
            directory: tempfile::tempdir()?,
            served_by: host.process,
            gateway: format!("http://{}", host.address),
            actor: host.person.clone(),
        })
    }

    pub(super) fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    pub(super) fn file(&self, name: &str, body: &Value) -> TestResult<String> {
        let path = self.inputs.path().join(name);
        fs::write(&path, serde_json::to_vec(body)?)?;
        Ok(path.to_str().ok_or("a UTF-8 path")?.to_owned())
    }

    /// `python3 arguments`, confined, in the Gateway's network namespace.
    fn python(&self, arguments: &[&str]) -> TestResult<Command> {
        let here = Path::new(env!("CARGO_MANIFEST_DIR"));
        let owner = fs::metadata(self.directory.path())?;
        let mut command = Command::new("/usr/bin/sudo");
        // A client that hangs ends the test.
        command
            .env_clear()
            .args(["-n", "/usr/bin/time", "-f", "MAXRSS_KB %M"])
            .args(["/usr/bin/timeout", "--kill-after=5", "900"])
            .arg("/usr/bin/nsenter")
            .arg(format!("--net=/proc/{}/ns/net", self.served_by))
            .args([
                "/usr/bin/unshare",
                "--mount",
                "--pid",
                "--fork",
                "--kill-child",
            ])
            .args(["/usr/bin/python3", "-I", "-B"])
            .arg(here.join("tests/web_client/confine.py"))
            .args([owner.uid().to_string(), owner.gid().to_string()])
            .arg(here.join("../../clients/clean-room-cli"))
            .arg(self.inputs.path())
            .arg(self.directory.path())
            .args(arguments);
        Ok(command)
    }

    /// What a program in the client's place sees: nothing of the host but Python.
    fn assert_confined(&self) -> TestResult {
        let inputs = self.inputs.path().to_str().ok_or("a UTF-8 path")?;
        let output = self
            .python(&["-c", include_str!("probe.py"), inputs])?
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut seen: Value = serde_json::from_slice(&output.stdout)?;
        let programs = seen["programs"].take();
        let programs = programs.as_array().ok_or("the programs")?;
        assert_eq!(programs.len(), 1, "{programs:?}");
        assert!(text(&programs[0])?.starts_with("python3"), "{programs:?}");
        // No `/run`, `/var`, `/home`, `/etc` or `/dev`: no socket, checkout or runner file.
        let top = self
            .directory
            .path()
            .components()
            .nth(1)
            .ok_or("an absolute temporary folder")?;
        let mut root = ["client", "proc", "usr"].map(str::to_owned).to_vec();
        root.push(top.as_os_str().to_string_lossy().into_owned());
        root.sort();
        let none = "0000000000000000";
        assert_eq!(
            seen,
            json!({
                "root": root,
                "programs": null,
                "processes": ["1"],
                "user": fs::metadata(self.directory.path())?.uid(),
                "groups": [],
                "capabilities": [none, none],
                "no_new_privs": "1",
                "seccomp": "2",
                "vsock": "EAFNOSUPPORT",
                "environment": [],
                "routes": 0,
                "writable": [self.directory.path()],
            })
        );
        Ok(())
    }

    pub(super) fn run(&self, arguments: &[&str]) -> TestResult<Ran> {
        let log = self.path("requests.log");
        let output = self
            .python(&["/client/pigloros.py"])?
            .args(["--url", &self.gateway, "--actor", &self.actor])
            .arg("--state-dir")
            .arg(self.path("state"))
            .arg("--log")
            .arg(&log)
            .args(arguments)
            .output()?;
        let stdout = String::from_utf8(output.stdout)?;
        // The command's processes have ended, so the entry cannot change under this read.
        let logged = match fs::symlink_metadata(&log) {
            Ok(entry) => {
                assert!(entry.is_file(), "the client's log is no ordinary file");
                fs::read_to_string(&log)?
            }
            Err(_) => String::new(),
        };
        let report = format!(
            "{arguments:?} -> {:?}\n{stdout}{}{}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr),
            logged,
        );
        fs::remove_file(log).ok();
        let documents = serde_json::Deserializer::from_str(&stdout)
            .into_iter()
            .collect::<Result<_, _>>()?;
        for line in report.lines().filter(|line| line.contains("MAXRSS_KB")) {
            std::eprintln!("M|cli|note|{arguments:?} {line}");
        }
        Ok(Ran {
            code: output.status.code(),
            lines: stdout.lines().count(),
            documents,
            report,
        })
    }

    /// Run a command that must end with `code`.
    pub(super) fn expect(&self, code: i32, arguments: &[&str]) -> TestResult<Ran> {
        let ran = self.run(arguments)?;
        assert_eq!(ran.code, Some(code), "{}", ran.report);
        Ok(ran)
    }

    /// Run a command the Gateway must refuse with the problem `problem`.
    pub(super) fn refused(&self, code: i32, problem: &str, arguments: &[&str]) -> TestResult {
        let ran = self.expect(code, arguments)?;
        let last = ran.documents.last().ok_or("a problem document")?;
        assert_eq!(last["problem"]["code"], problem, "{}", ran.report);
        Ok(())
    }

    /// The data of a command that must succeed.
    pub(super) fn data(&self, arguments: &[&str]) -> TestResult<Value> {
        let mut ran = self.expect(0, arguments)?;
        let mut last = ran.documents.pop().ok_or("a result document")?;
        Ok(last["data"].take())
    }
}

fn text(value: &Value) -> TestResult<String> {
    Ok(value.as_str().ok_or("a string in the answer")?.to_owned())
}

/// The member `name` of each of `values`.
fn each<'a>(values: &'a [Value], name: &str) -> Vec<&'a Value> {
    values.iter().map(|value| &value[name]).collect()
}

/// Steps 1 to 3 succeed; step 4 is refused on this host, so nothing later runs and
/// nothing is revoked or erased.
fn walkthrough(cli: &Cli) -> TestResult {
    let ran = cli.expect(
        3,
        &[
            "golden-path",
            "--run-id",
            "ci-run",
            "--acknowledge-erasure",
            "--acknowledge-external-copies",
        ],
    )?;
    // One line for each step, the refused one included, then the summary.
    assert_eq!(ran.lines, ran.documents.len(), "{}", ran.report);
    assert_eq!(
        each(&ran.documents, "operation"),
        [
            "getSession",
            "getAuthoringContext",
            "createScenarioRoom",
            "createPreference",
            "goldenPath",
        ],
        "{}",
        ran.report
    );
    let refused = &ran.documents[3];
    assert_eq!(refused["step"], "preference", "{}", ran.report);
    assert_eq!(refused["ok"], false, "{}", ran.report);
    assert_eq!(
        refused["problem"]["code"], "incompatible-profile",
        "{}",
        ran.report
    );
    let summary = &ran.documents[4]["data"];
    assert_eq!(summary["outcome"], "failed", "{}", ran.report);
    let steps = summary["steps"].as_array().ok_or("the steps")?;
    assert_eq!(
        each(steps, "step"),
        ["session", "authoring-context", "room", "preference"],
        "{}",
        ran.report
    );
    assert_eq!(
        each(steps, "status"),
        ["done", "done", "done", "refused"],
        "{}",
        ran.report
    );
    Ok(())
}

/// The one consent that permits an export, as the Session lists it.
///
/// # Errors
/// The client could not be run or printed no such consent.
///
/// # Panics
/// The host's health or mode is not the expected one.
pub fn export_consent(cli: &Cli, mode: GatewayModeProfileIdV1) -> TestResult<String> {
    assert_eq!(cli.data(&["host", "health"])?["ok"], true);
    let session = cli.data(&["session", "show"])?;
    let name = match mode {
        GatewayModeProfileIdV1::Local => "local",
        GatewayModeProfileIdV1::AirGapped => "air-gapped",
    };
    assert_eq!(session["mode_profile"]["mode"], name);
    let consent = session["consents"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|consent| consent["export_permitted"] == true)
        .ok_or("a consent that permits an export")?;
    text(&consent["consent_ref"])
}

fn authoring(cli: &Cli, host: &ServedHost, consent: &str) -> TestResult {
    let context = cli.data(&["session", "context"])?;
    let plugins: Vec<Value> = context["admitted_plugins"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|plugin| json!({"plugin_id": plugin["plugin_id"], "version": plugin["version"]}))
        .collect();
    let descriptor = json!({
        "schema_version": 1, "tick_duration_ms": 100, "max_ticks": 600,
        "scheduler_seed": "04".repeat(32), "scheduler_policy": 0, "intervention_policy": 1,
        "plugins": plugins, "rules": [],
        "participants": [{"entity_id": host.person, "kind": "persona"}],
        "initial_conditions": [], "governance_ref": host.governance,
        "privacy_export_ref": consent,
    });
    let room = cli.file("room.json", &descriptor)?;
    let made = cli.data(&["room", "create", "--file", &room])?;
    let id = text(&made["id"])?;
    assert_eq!(cli.data(&["room", "get", &id, "1"])?, made);
    let derived = cli.data(&[
        "room",
        "derive",
        &id,
        "--parent-revision",
        "1",
        "--file",
        &room,
    ])?;
    assert_eq!(derived["revision"], 2);
    revisions_need_resident_keys(cli)
}

/// `Preference` and `OptionSpec` revisions are stored only under a resident key.
fn revisions_need_resident_keys(cli: &Cli) -> TestResult {
    cli.refused(
        3,
        "incompatible-profile",
        &["preference", "create", "--weight", "nature=800000"],
    )?;
    let options = cli.file(
        "options.json",
        &json!({"schema_version": 1, "options": [
            {"key": "coast", "label": "Move to the coast", "tags": ["nature"]},
            {"key": "city", "label": "Stay in the city", "tags": ["cost"]},
        ]}),
    )?;
    cli.refused(
        3,
        "incompatible-profile",
        &["option-spec", "create", "--file", &options],
    )?;
    let missing = "not-found-or-unavailable";
    cli.refused(3, missing, &["preference", "get", UNKNOWN, "1"])?;
    cli.refused(3, missing, &["option-spec", "get", UNKNOWN, "1"])
}

/// The commands that need a Decision Preview, which this host cannot commit.
fn without_a_preview(cli: &Cli, profile: &str) -> TestResult {
    let reference = format!("{UNKNOWN}:1:{}", "06".repeat(32));
    cli.refused(
        3,
        "incompatible-profile",
        &[
            "preview",
            "create",
            "--room",
            &reference,
            "--preference",
            &reference,
            "--option-spec",
            &reference,
            "--profile",
            profile,
        ],
    )?;
    cli.refused(3, "not-found-or-unavailable", &["preview", "get", UNKNOWN])?;
    cli.refused(
        3,
        "incompatible-profile",
        &[
            "action",
            "simulate",
            "--preview",
            UNKNOWN,
            "--body-entity",
            UNKNOWN,
            "--kind",
            "impulse",
            "--params",
            "0.5",
            "0.25",
            "--observed-seq",
            "0",
        ],
    )?;
    without_fork_grants(cli, profile)
}

/// The setup document grants no evidence, Fork or ensemble operation.
fn without_fork_grants(cli: &Cli, profile: &str) -> TestResult {
    let fork = [
        "fork",
        "create",
        "--preview",
        UNKNOWN,
        "--timeline",
        UNKNOWN,
        "--seq",
        "1",
        "--horizon",
        "3",
        "--profile",
        profile,
        "--label",
        "Ordinary",
        "--target",
        UNKNOWN,
        "--set",
        "signal_a=250000@2",
    ];
    let compare = [
        "compare",
        "forks",
        "--ordinary",
        UNKNOWN,
        "--adversarial",
        UNKNOWN,
    ];
    for arguments in [
        ["preview", "evidence", UNKNOWN].as_slice(),
        &fork,
        &["fork", "get", UNKNOWN],
        &["ensemble", "get", UNKNOWN],
        &["ensemble", "result", UNKNOWN],
        &compare,
    ] {
        cli.refused(3, "unauthorized", arguments)?;
    }
    Ok(())
}

/// Answers the id of the Timeline the actor now owns.
fn timelines_and_ledger(cli: &Cli) -> TestResult<String> {
    assert_eq!(cli.data(&["ledger", "show"])?["ledger"], json!([]));
    let missing = "not-found-or-unavailable";
    cli.refused(3, missing, &["timeline", "events", UNKNOWN])?;
    cli.refused(3, missing, &["timeline", "projection", UNKNOWN])?;
    let own = cli.data(&["timeline", "create", "--name", "mine"])?;
    let own = text(&own["id"])?;
    cli.data(&["timeline", "events", &own])?;
    cli.refused(
        3,
        "unauthorized",
        &[
            "timeline",
            "signal",
            UNKNOWN,
            "--dimension",
            "trust",
            "--value",
            "0.5",
        ],
    )?;
    Ok(own)
}

fn export_and_erasure(cli: &Cli, consent: &str, timeline: &str) -> TestResult {
    let create = ["export", "create", "--acknowledge-external-copies"];
    let receipt = cli.data(&create)?;
    let id = text(&receipt["request_id"])?;
    assert_eq!(cli.data(&["export", "get", &id])?["state"], "exported");
    cli.data(&["export", "get", &id, "--all"])?;
    cli.data(&["export", "member", &id, "0"])?;
    let saved = cli.path("saved");
    let directory = saved.to_str().ok_or("a UTF-8 path")?;
    // The client checks every member against its digest before it writes any.
    let report = cli.data(&["export", "save", &id, "--dir", directory])?;
    let members = ["members/0.cbor", "members/1.cbor"];
    assert_eq!(report["files"], json!(members));
    // This host holds no export key, so there is no signature file.
    assert_eq!(report["signature"], "unsigned");
    assert_eq!(report["missing"], json!([]));
    // The client wrote these, so a link out of its folder does not count.
    assert!(fs::symlink_metadata(&saved)?.is_dir());
    assert!(fs::symlink_metadata(saved.join("members"))?.is_dir());
    for name in members {
        assert!(fs::symlink_metadata(saved.join(name))?.is_file());
    }
    assert!(!saved.join("signature.json").exists());
    replays_need_resident_keys(cli, &id, timeline)?;
    let revoked = cli.data(&["consent", "revoke", consent])?;
    assert_eq!(revoked["state"], "revoked");
    cli.refused(3, "revoked", &create)?;
    erasure(cli)
}

/// A Replay of the caller's own export is stored only under a resident key.
fn replays_need_resident_keys(cli: &Cli, export: &str, timeline: &str) -> TestResult {
    let manifest = cli.data(&["export", "get", export])?["repro_manifest"].take();
    let digest = text(&manifest["digest"])?;
    cli.refused(
        3,
        "incompatible-profile",
        &[
            "replay",
            "create",
            "--export",
            export,
            "--timeline",
            timeline,
            "--manifest-digest",
            &digest,
        ],
    )?;
    let missing = "not-found-or-unavailable";
    cli.refused(3, missing, &["replay", "get", UNKNOWN])
}

/// This host has no erasure composition, so the outcome of a request stays unknown.
fn erasure(cli: &Cli) -> TestResult {
    let unavailable = "temporarily-unavailable";
    cli.refused(
        5,
        unavailable,
        &[
            "erasure",
            "request",
            "--scope",
            "private-subject-data",
            "--impact-acknowledged",
        ],
    )?;
    let pending = cli.data(&["pending", "list"])?;
    let key = text(&pending[0]["key"])?;
    cli.refused(5, unavailable, &["pending", "retry", &key])?;
    cli.data(&["pending", "drop", &key])?;
    assert_eq!(cli.data(&["pending", "list"])?, json!([]));
    cli.refused(
        3,
        "not-found-or-unavailable",
        &["erasure", "status", UNKNOWN],
    )
}
