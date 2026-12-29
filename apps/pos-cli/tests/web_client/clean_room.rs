//! The clean-room command-line client, run unchanged as its own process against the
//! in-process Gateway in Local and in Air-Gapped mode.
//!
//! The client is code this project did not write, so both runs are in a network namespace
//! that holds only loopback: the Gateway of the test is all it can reach.
//!
//! This host has no resident keys, so it stores no `Preference` and no `OptionSpec`. The
//! walkthrough therefore stops at step 4, and nothing that needs a committed Decision
//! Preview can be served: the preview itself, the simulated actions, the Forks, their
//! comparison and the walkthrough's own export and erasure. The export, revocation and
//! erasure commands run on their own instead.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use piglor_gateway::mode_profile::GatewayModeProfileIdV1;
use serde_json::{json, Value};

use super::{committed_client, in_air_gapped_namespace, stand_in_client, Host, TestResult};

/// An id that names nothing on the host.
const UNKNOWN: &str = "01JC0GATEWAYW90PREV1EW0099";

#[test]
fn the_clean_room_client_works_against_the_gateway_in_local_mode() -> TestResult {
    in_air_gapped_namespace(
        "clean_room::the_clean_room_client_works_against_the_gateway_in_local_mode",
        || drive(GatewayModeProfileIdV1::Local),
    )
}

#[test]
fn the_clean_room_client_works_against_the_gateway_in_air_gapped_mode() -> TestResult {
    in_air_gapped_namespace(
        "clean_room::the_clean_room_client_works_against_the_gateway_in_air_gapped_mode",
        || drive(GatewayModeProfileIdV1::AirGapped),
    )
}

fn drive(mode: GatewayModeProfileIdV1) -> TestResult {
    // The header line alone: no route leads out of the namespace.
    let routes = fs::read_to_string("/proc/net/route")?;
    assert_eq!(routes.lines().count(), 1, "{routes}");
    let setup = tempfile::tempdir()?;
    let host = Host::start(mode, &client_that_owns_timelines(setup.path())?)?;
    let cli = Cli::new(&host)?;
    walkthrough(&cli)?;
    let consent = export_consent(&cli, mode)?;
    authoring(&cli, &host, &consent)?;
    let profile = match mode {
        GatewayModeProfileIdV1::Local => "deterministic-local-v1",
        GatewayModeProfileIdV1::AirGapped => "deterministic-air-gapped-v1",
    };
    without_a_preview(&cli, profile)?;
    timelines_and_ledger(&cli)?;
    export_and_erasure(&cli, &consent)
}

/// A client folder whose setup grants what the committed client's does and
/// `timeline.create`, so that the actor owns a Timeline and its export has a data member
/// beside the manifest.
fn client_that_owns_timelines(directory: &Path) -> TestResult<PathBuf> {
    let read = |folder: PathBuf| -> TestResult<Value> {
        Ok(serde_json::from_slice(&fs::read(
            folder.join("manifest.json"),
        )?)?)
    };
    let stand_in = stand_in_client();
    let mut manifest = read(stand_in.clone())?;
    let mut committed = read(committed_client())?;
    committed["operations"]
        .as_array_mut()
        .ok_or("the operations of the client")?
        .push(json!("timeline.create"));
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
struct Cli {
    directory: tempfile::TempDir,
    gateway: String,
    actor: String,
}

/// One run of the client.
struct Ran {
    code: Option<i32>,
    lines: usize,
    documents: Vec<Value>,
    report: String,
}

impl Cli {
    fn new(host: &Host) -> TestResult<Self> {
        Ok(Self {
            directory: tempfile::tempdir()?,
            gateway: format!("http://{}", host.gateway.address),
            actor: host.person.clone(),
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    fn file(&self, name: &str, body: &Value) -> TestResult<String> {
        let path = self.path(name);
        fs::write(&path, serde_json::to_vec(body)?)?;
        Ok(path.to_str().ok_or("a UTF-8 path")?.to_owned())
    }

    fn run(&self, arguments: &[&str]) -> TestResult<Ran> {
        let client =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/clean-room-cli/pigloros.py");
        let log = self.path("requests.log");
        // The client gets no environment, and one that hangs ends the test.
        let output = Command::new("/usr/bin/timeout")
            .env_clear()
            .current_dir(self.directory.path())
            .args(["--kill-after=5", "60", "/usr/bin/python3", "-I", "-B"])
            .arg(client)
            .args(["--url", &self.gateway, "--actor", &self.actor])
            .arg("--state-dir")
            .arg(self.path("state"))
            .arg("--log")
            .arg(&log)
            .args(arguments)
            .output()?;
        let stdout = String::from_utf8(output.stdout)?;
        let report = format!(
            "{arguments:?} -> {:?}\n{stdout}{}{}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr),
            fs::read_to_string(&log).unwrap_or_default(),
        );
        fs::remove_file(log).ok();
        let documents = serde_json::Deserializer::from_str(&stdout)
            .into_iter()
            .collect::<Result<_, _>>()?;
        Ok(Ran {
            code: output.status.code(),
            lines: stdout.lines().count(),
            documents,
            report,
        })
    }

    /// Run a command that must end with `code`.
    fn expect(&self, code: i32, arguments: &[&str]) -> TestResult<Ran> {
        let ran = self.run(arguments)?;
        assert_eq!(ran.code, Some(code), "{}", ran.report);
        Ok(ran)
    }

    /// Run a command the Gateway must refuse with the problem `problem`.
    fn refused(&self, code: i32, problem: &str, arguments: &[&str]) -> TestResult {
        let ran = self.expect(code, arguments)?;
        let last = ran.documents.last().ok_or("a problem document")?;
        assert_eq!(last["problem"]["code"], problem, "{}", ran.report);
        Ok(())
    }

    /// The data of a command that must succeed.
    fn data(&self, arguments: &[&str]) -> TestResult<Value> {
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
fn export_consent(cli: &Cli, mode: GatewayModeProfileIdV1) -> TestResult<String> {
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

fn authoring(cli: &Cli, host: &Host, consent: &str) -> TestResult {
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
    without_fork_grants(cli, profile)?;
    for arguments in [["replay", "create"].as_slice(), &["replay", "get", UNKNOWN]] {
        let ran = cli.expect(0, arguments)?;
        let last = ran.documents.last().ok_or("a result document")?;
        assert_eq!(last["served"], false, "{}", ran.report);
    }
    Ok(())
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

fn timelines_and_ledger(cli: &Cli) -> TestResult {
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
    )
}

fn export_and_erasure(cli: &Cli, consent: &str) -> TestResult {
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
    assert_eq!(report["files"], json!(["0.cbor", "1.cbor"]));
    assert_eq!(report["missing"], json!([]));
    assert!(saved.join("0.cbor").is_file());
    assert!(saved.join("1.cbor").is_file());
    let revoked = cli.data(&["consent", "revoke", consent])?;
    assert_eq!(revoked["state"], "revoked");
    cli.refused(3, "revoked", &create)?;
    erasure(cli)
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
