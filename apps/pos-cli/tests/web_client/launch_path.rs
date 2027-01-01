//! Both launch clients against one kind of host, through the recording proxy.
//!
//! The host has person keys, and runs in Local and in Air-Gapped mode. The offline checker judges
//! each transcript, and the two canonical outcomes must be equal.
//!
//! A host keeps its trust state and its key file under fixed paths. So each client's host runs
//! in a child of the test, with mounts of its own over `/var/lib` and `/run`. It needs
//! `sudo -n`.
//!
//! The host installs fixture execution profiles and signs its exports, so the path goes through
//! a committed Decision Preview, one simulated action, an ensemble of an ordinary and an
//! adversarial Fork, and a Replay of the person's export that reproduces it exactly. Both hosts
//! are set up from the same files, so their person and World body are the same.

use std::{
    fs,
    io::{BufRead, BufReader, Read as _, Write as _},
    net::Ipv4Addr,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex},
};

use piglor_gateway::{
    counterfactual_service::{rebuild_counterfactual_state, RebuiltCounterfactualV1},
    export_signer::{serve_export_signer, ExportSignerV1},
    local_erasure_composition::{
        LocalErasureDriverTaskV1, LocalErasureServeInputsV1, LocalErasureServeV1,
        LocalErasureStartV1,
    },
    local_erasure_provision::{
        provision_local_erasure, LocalErasureProvisionRequestV1,
        LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME,
    },
    local_principal::{
        provision_local_principal_from_credentials, ProvisionOutcomeV1,
        LOCAL_PRINCIPAL_CREDENTIAL_NAME,
    },
    mode_profile::{GatewayModeBindingV1, GatewayModeProfileIdV1},
    resident_keys::{
        status_file::{RESIDENT_BINDING_NOTE, RESIDENT_STATUS_FILE},
        ResidentHostV1, ResidentStoppedCommandV1, RESIDENT_STATE_DIRECTORY,
    },
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    test_composition::{
        local_gateway_with_test_profiles,
        profiles::{provision_test_profiles, TestProfiles},
        verified_closure_for_test,
    },
    Gateway,
};
use pos_conformance::DeploymentScopeV1;
use pos_core::WallTime;
use pos_local_erasure_loader::{
    deployment_trust::{DEPLOYMENT_TRUST_STATE_PATH, RELEASE_TRUST_CREDENTIAL_NAME},
    GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME, LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME,
    LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME, RESIDENT_KEYS_CREDENTIAL_NAME,
};
use pos_reference::client_transcript::{
    check_client_transcript_v1, client_outcome_bytes_v1, ClientFixtureRulesV1, GatewayContractV1,
};
use pos_runtime::{ErasureExecutionHostV1, LocalErasureSignerRotationV1};
use pos_store::StoreConfig;
use serde_json::{json, Value};

use super::{
    bind,
    cdp::Browser,
    clean_room::{export_consent, Cli, ServedHost},
    committed_client, gateway_app, keyed_client, open_host,
    replay::ask_to_replay,
    signing::{
        bundle_root, credential_directory, signed, signer, Deployment, BUNDLE_ROOT, SIGNER_OWNER,
        SIGNER_SEED,
    },
    transcript_proxy::{keep_for_report, Peer, Proxy},
    Host, RunningGateway, SetupFiles, TestResult, Web, INSIDE,
};

/// Which client's host a child of the test runs.
const ROLE: &str = "PIGLOROS_LAUNCH_PATH_ROLE";
const COMMAND_LINE: &str = "command-line";
const WEB: &str = "web";
/// The folder of the setup files that both hosts are set up from.
const SETUP: &str = "PIGLOROS_LAUNCH_PATH_SETUP";
/// The files `pos web setup-files` writes that a host is set up from.
const SETUP_FILES: [&str; 3] = ["local-principal.toml", "world-bodies.toml", "person-id.txt"];
/// The scheduler seed of the Scenario Room, in both clients.
const SEED: &str = "0404040404040404040404040404040404040404040404040404040404040404";
/// The society of the command-line client's Scenario Room.
pub(super) const SOCIETY: &str = "01JC0GATEWAYW90S0C1ETY0001";
/// Starts the line on which a child says where its Gateway is.
pub(super) const SERVING: &str = "launch path gateway: ";
/// Starts the line on which a child gives its transcript.
pub(super) const TRANSCRIPT: &str = "launch path transcript: ";
/// The seed of the key that signs the consent grants.
const GRANT_SIGNER_SEED: [u8; 32] = [0x66; 32];
/// The key under which the resident key file is written.
const FILE_KEY: [u8; 32] = [0x77; 32];
/// The provisioning clock: before the fixture trust snapshot expires.
const PROVISIONED_AT: u64 = 1_800_000_000;
/// Gives the program after the user and group ids its own `/var/lib` and `/run`, with the
/// Gateway's two directories for that user.
const PRIVATE_STATE: &str = r#"set -e
mount -t tmpfs -o mode=755 tmpfs /var/lib
mount -t tmpfs -o mode=755 tmpfs /run
install -d -m 0700 -o "$1" -g "$2" /var/lib/pigloros /run/pigloros
user=$1 group=$2
shift 2
exec /usr/bin/setpriv --reuid="$user" --regid="$group" --init-groups "$@""#;
const CONTRACT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/gateway/v1/openapi.json"
);
/// How the two clients' transcripts are judged and what their outcomes keep of the requests.
const RULES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/client-conformance/main-path/rules.json"
));

#[test]
fn both_clients_reach_one_outcome_in_local_mode() -> TestResult {
    launch_path(
        GatewayModeProfileIdV1::Local,
        "launch_path::both_clients_reach_one_outcome_in_local_mode",
    )
}

#[test]
fn both_clients_reach_one_outcome_in_air_gapped_mode() -> TestResult {
    launch_path(
        GatewayModeProfileIdV1::AirGapped,
        "launch_path::both_clients_reach_one_outcome_in_air_gapped_mode",
    )
}

/// The test itself, or in a child of it the host of one client.
fn launch_path(mode: GatewayModeProfileIdV1, test: &str) -> TestResult {
    match std::env::var(ROLE).ok().as_deref() {
        Some(COMMAND_LINE) => serve_the_command_line(mode),
        Some(WEB) => run_the_web_client(mode),
        _ => compare(mode, test),
    }
}

fn compare(mode: GatewayModeProfileIdV1, test: &str) -> TestResult {
    let setup = SetupFiles::write(&committed_client())?;
    let shared = setup.directory.path();
    let command_line = command_line_transcript(mode, test, shared)?;
    let web = web_transcript(mode, test, shared)?;
    // The state-changing requests of the path, the refused one included.
    let changes_of_the_path = json!([
        ["POST", "/v1/scenario-rooms", 201],
        ["POST", "/v1/preferences", 201],
        ["POST", "/v1/option-specs", 201],
        ["POST", "/v1/decision-previews", 202],
        ["POST", "/v1/decision-previews/{id}/actions", 201],
        ["POST", "/v1/decision-previews/{id}/ensembles", 202],
        ["POST", "/v1/me/exports", 202],
        ["POST", "/v1/replays", 202],
        ["POST", "/v1/me/consent-revocations", 201],
        ["POST", "/v1/me/exports", 403],
    ]);
    assert_eq!(changes(&command_line), changes_of_the_path);
    assert_eq!(changes(&web), changes_of_the_path);
    let expected = client_outcome_bytes_v1(&expected_outcome(mode, shared)?);
    let name = match mode {
        GatewayModeProfileIdV1::Local => "local",
        GatewayModeProfileIdV1::AirGapped => "air-gapped",
    };
    keep_for_report(&format!("{name}.main-path.expected.cbor"), &expected)?;
    for (client, transcript) in [("command-line", &command_line), ("web", &web)] {
        let file = format!("{client}.{name}.main-path.transcript.json");
        keep_for_report(&file, &serde_json::to_vec(transcript)?)?;
    }
    assert_eq!(judge(&command_line)?, expected, "the command-line client");
    assert_eq!(judge(&web)?, expected, "the web client");
    Ok(())
}

/// The outcome both clients must reach, written from what they are asked to do and from the
/// ids of the setup files, never from a run.
///
/// The ids a run draws are `label:N` in the order they first appear: the governance record,
/// the society, the person and the consent.
fn expected_outcome(mode: GatewayModeProfileIdV1, setup: &Path) -> TestResult<Value> {
    Ok(json!({
        "format": "pigloros.client-outcome.v1",
        "operations": expected_operations(profile(mode)),
        "events": expected_events(setup)?,
        "claims": [
            {"operation": "getDecisionPreview", "of": 3, "state": "committed"},
            {"operation": "getEnsemble", "of": 5, "state": "complete", "replay_claim": "exact"},
            {"operation": "getExport", "of": 6, "state": "exported", "replay_claim": "exact"},
            {"operation": "getReplay", "of": 7, "state": "complete", "replay_claim": "exact"},
        ],
        "refused_reads": [],
    }))
}

/// The Scenario Room both clients save.
fn expected_room() -> Value {
    let plugins: Vec<Value> = [
        "gateway-world-actions",
        "society-area-a",
        "society-area-b",
        "society-area-c",
    ]
    .into_iter()
    .map(|plugin| json!({"plugin_id": plugin, "version": "0.1.0"}))
    .collect();
    json!({
        "schema_version": 1, "tick_duration_ms": 100, "max_ticks": 600,
        "scheduler_seed": SEED, "scheduler_policy": 0, "intervention_policy": 1,
        "plugins": plugins,
        "rules": [{"rule_id": "gateway-world-actions.nudge.scale", "value_micro": 250_000}],
        "participants": [
            {"entity_id": "label:3", "kind": "persona"},
            {"entity_id": "label:2", "kind": "society"},
        ],
        "initial_conditions": [
            {"entity_id": "label:2", "dimension": "trust", "value_micro": 600_000},
        ],
        "governance_ref": "label:1",
        "privacy_export_ref": "label:4",
    })
}

/// The ten state-changing requests of the path with the request fields the rules keep.
fn expected_operations(profile: &str) -> Value {
    let condition = |label: &str, name: &str, value_micro: i64| {
        json!({"label": label, "condition": name, "interventions": [{
            "ordinal": 0, "effective_tick": 2, "target_entity_id": "label:2",
            "field": "signal_a", "operation": "set", "value_micro": value_micro,
        }]})
    };
    let export = json!({"/include": ["events", "revisions", "ensemble"]});
    json!([
        {"operation": "createScenarioRoom", "status": 201,
         "fields": {"/descriptor": expected_room()}},
        {"operation": "createPreference", "status": 201, "fields": {"/weights": [
            {"dimension": "nature", "weight_micro": 800_000},
            {"dimension": "cost", "weight_micro": -400_000},
        ]}},
        {"operation": "createOptionSpec", "status": 201, "fields": {"/options": [
            {"key": "coast", "label": "Move to the coast", "tags": ["nature", "quiet"]},
            {"key": "city", "label": "Stay in the city", "tags": ["cost", "culture"]},
        ]}},
        {"operation": "createDecisionPreview", "status": 202,
         "fields": {"/profile_id": profile}},
        {"operation": "submitSimulatedAction", "status": 201, "fields": {
            "/observed_seq": 0,
            "/payload/action_kind": "impulse",
            "/payload/params": [0.5, 0.25],
            "/payload/catalogue_version": 1,
            "/payload/tick": 1,
        }},
        {"operation": "createEnsemble", "status": 202, "fields": {
            "/conditions": [
                condition("Ordinary", "ordinary", 250_000),
                condition("Adversarial", "adversarial", -750_000),
            ],
            "/horizon_ticks": 3,
            "/measures": [],
            "/profile_id": profile,
        }},
        {"operation": "createExport", "status": 202, "fields": export},
        {"operation": "createReplay", "status": 202, "fields": {
            "/reproducibility_class": "recorded-replay",
            "/profile_id": "replay-v1",
            "/minimum_replay_claim": "exact",
        }},
        {"operation": "revokeConsent", "status": 201},
        {"operation": "createExport", "status": 403, "code": "revoked", "fields": export},
    ])
}

/// The factual action, then the society Events of both Forks by sequence, the ordinary Fork
/// first where the two differ.
///
/// Area A keeps the assigned value, area B is half of A's and area C three quarters of B's,
/// each of the Tick before. Sequence 8 is a checkpoint Event that no client sees.
fn expected_events(setup: &Path) -> TestResult<Vec<Value>> {
    let mut events = vec![expected_action(setup)?];
    let ordinary = [
        [0.25, 0.0, 0.0],
        [0.25, 0.125, 0.0],
        [0.25, 0.125, 0.093_75],
    ];
    let adversarial = [
        [-0.75, 0.0, 0.0],
        [-0.75, -0.375, 0.0],
        [-0.75, -0.375, -0.281_25],
    ];
    let areas = [
        ("area_a", "trust"),
        ("area_b", "opinion"),
        ("area_c", "economy"),
    ];
    for (first, second) in ordinary.into_iter().zip(adversarial) {
        for (area, (name, dimension)) in areas.into_iter().enumerate() {
            events.extend([first[area], second[area]].map(|value| {
                json!({
                    "event_type": format!("society.signal.{name}"),
                    "payload": {
                        "dimension": dimension, "value": value,
                        "subject": null, "object": null,
                    },
                })
            }));
        }
    }
    Ok(events)
}

/// The `world.action.v1` Event: the CBOR array of the `WAC1` magic, version 1, the actor and
/// body ids, the action kind, the CBOR pair of actuator values, scope 0, catalogue version 1
/// and Tick 1, whose JSON view shows each byte string as an array of numbers.
fn expected_action(setup: &Path) -> TestResult<Value> {
    let bytes = |id: &str| -> TestResult<[u8; 16]> {
        Ok(u128::from(ulid::Ulid::from_string(id.trim())?).to_be_bytes())
    };
    let person = fs::read_to_string(setup.join("person-id.txt"))?;
    let listed = fs::read_to_string(setup.join("world-bodies.toml"))?;
    let bodies = toml::from_str::<toml::Value>(&listed)?;
    let body = bodies
        .get("bodies")
        .and_then(|bodies| bodies.get(0))
        .and_then(toml::Value::as_str)
        .ok_or("a world body")?;
    // The half-precision floats 0.5 and 0.25.
    let params = [0x82_u8, 0xf9, 0x38, 0x00, 0xf9, 0x34, 0x00];
    Ok(json!({
        "event_type": "world.action.v1",
        "payload": [b"WAC1", 1, bytes(&person)?, bytes(body)?, "impulse", params, 0, 1, 1],
    }))
}

/// The canonical outcome of a transcript that passes the offline checker.
fn judge(transcript: &Value) -> TestResult<Vec<u8>> {
    let contract =
        GatewayContractV1::parse(&fs::read(CONTRACT)?).map_err(|error| error.code().to_owned())?;
    let rules =
        ClientFixtureRulesV1::parse(RULES.as_bytes()).map_err(|error| error.code().to_owned())?;
    let bytes = serde_json::to_vec(transcript)?;
    check_client_transcript_v1(&contract, &rules, &bytes).map_err(|rejection| {
        let seen = exchanges(transcript, |_| true);
        format!("{}: {rejection:?} in {seen}", rejection.code()).into()
    })
}

/// The method, target and status of each exchange of `transcript` that `keep` keeps.
fn exchanges(transcript: &Value, keep: impl Fn(&Value) -> bool) -> Value {
    transcript["exchanges"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|exchange| keep(exchange))
        .map(|exchange| {
            json!([
                exchange["method"],
                exchange["target"],
                exchange["answer"]["status"],
            ])
        })
        .collect()
}

/// The exchanges that are no reads, with each id in a target written as `{id}`.
fn changes(transcript: &Value) -> Value {
    exchanges(transcript, |exchange| exchange["method"] != "GET")
        .as_array()
        .into_iter()
        .flatten()
        .map(|change| {
            let target = change[1]
                .as_str()
                .unwrap_or_default()
                .split('/')
                .map(|segment| if segment.len() < 26 { segment } else { "{id}" })
                .collect::<Vec<_>>()
                .join("/");
            json!([change[0], target, change[2]])
        })
        .collect()
}

/// This test binary, to run `test` alone as the host of `role`, with its own Gateway
/// directories, and in the Air-Gapped test shape when `isolated`.
pub(super) fn in_private_state(
    test: &str,
    role: &str,
    isolated: bool,
    setup: &Path,
) -> TestResult<Command> {
    let owner = fs::metadata(tempfile::tempdir()?.path())?;
    let mut command = Command::new("/usr/bin/sudo");
    command
        .args(["-n", "-E", "/usr/bin/unshare", "--mount"])
        .args(["/bin/sh", "-c", PRIVATE_STATE, "sh"])
        .args([owner.uid().to_string(), owner.gid().to_string()]);
    if isolated {
        command.arg(super::air_gapped_runner());
    }
    command
        .arg(std::env::current_exe()?)
        .args(["--exact", test, "--nocapture"])
        .env(ROLE, role)
        .env(SETUP, setup)
        .env(INSIDE, "1");
    Ok(command)
}

/// The value on the next line of `output` that `marker` starts.
pub(super) fn announced(output: &mut impl BufRead, marker: &str) -> TestResult<Value> {
    // What a child that fails says on its standard output ends up in the error.
    let mut read = String::new();
    loop {
        let start = read.len();
        if output.read_line(&mut read)? == 0 {
            return Err(format!("the child ended without its {marker:?} line:\n{read}").into());
        }
        if let Some((_, value)) = read[start..].split_once(marker) {
            return Ok(serde_json::from_str(value)?);
        }
    }
}

pub(super) fn announce(marker: &str, value: &Value) -> TestResult {
    let mut output = std::io::stdout();
    writeln!(output, "\n{marker}{value}")?;
    output.flush()?;
    Ok(())
}

/// A child of the test that runs the host of one client, and what it says.
pub(super) struct Running {
    child: Child,
    pub(super) output: BufReader<ChildStdout>,
}

impl Running {
    pub(super) fn start(command: &mut Command) -> TestResult<Self> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let output = BufReader::new(child.stdout.take().ok_or("a piped output")?);
        Ok(Self { child, output })
    }

    /// Close the child's standard input, then give the transcript it ends with.
    pub(super) fn transcript(mut self) -> TestResult<Value> {
        drop(self.child.stdin.take());
        let transcript = announced(&mut self.output, TRANSCRIPT)?;
        self.output.read_to_end(&mut Vec::new())?;
        let status = self.child.wait()?;
        assert!(status.success(), "the child of the test: {status}");
        Ok(transcript)
    }
}

/// Drive the command-line client against a host that a child of `test` serves. The child's
/// network namespace holds the Gateway and the proxy, and each client command joins it.
fn command_line_transcript(
    mode: GatewayModeProfileIdV1,
    test: &str,
    setup: &Path,
) -> TestResult<Value> {
    let mut command = in_private_state(test, COMMAND_LINE, true, setup)?;
    let mut running = Running::start(&mut command)?;
    let serving = announced(&mut running.output, SERVING)?;
    drive_the_command_line(mode, &ServedHost::announced(&serving)?)?;
    running.transcript()
}

/// Serve a new host behind the proxy until the parent closes the standard input.
fn serve_the_command_line(mode: GatewayModeProfileIdV1) -> TestResult {
    let host = keyed_host(mode, true)?;
    let proxy = Proxy::start(host.gateway.address, Peer::RealGateway)?;
    announce(
        SERVING,
        &json!({
            "process": std::process::id(),
            "address": proxy.address.to_string(),
            "person": host.person,
            "governance": host.governance,
        }),
    )?;
    std::io::stdin().read_to_end(&mut Vec::new())?;
    announce(TRANSCRIPT, &proxy.transcript())
}

fn text(value: &Value) -> TestResult<&str> {
    Ok(value.as_str().ok_or("a string in the answer")?)
}

/// `ID:REVISION:DIGEST` of a revision the client just made.
pub(super) fn reference(made: &Value, digest: &Value) -> TestResult<String> {
    let id = text(&made["id"])?;
    Ok(format!("{id}:{}:{}", made["revision"], text(digest)?))
}

/// The path through the client's own commands: authoring, a preview, one simulated action and
/// an ensemble, then the export and its Replay, the consent and the refused export.
fn drive_the_command_line(mode: GatewayModeProfileIdV1, host: &ServedHost) -> TestResult {
    let cli = Cli::new(host)?;
    let consent = export_consent(&cli, mode)?;
    let preview = ask_the_command_line_for_a_preview(&cli, mode, host)?;
    let forked = act_and_fork(&cli, mode, &preview)?;
    let export = keyed_client::export(&cli)?;
    keyed_client::replay(&cli, &export, &forked.timeline)?;
    cli.data(&["consent", "revoke", &consent])?;
    cli.refused(
        3,
        "revoked",
        &["export", "create", "--acknowledge-external-copies"],
    )
}

/// The profile both clients ask for.
pub(super) const fn profile(mode: GatewayModeProfileIdV1) -> &'static str {
    match mode {
        GatewayModeProfileIdV1::Local => "deterministic-local-v1",
        GatewayModeProfileIdV1::AirGapped => "deterministic-air-gapped-v1",
    }
}

/// The web client's Scenario Room, `Preference` and `OptionSpec`, and a committed preview.
pub(super) fn ask_the_command_line_for_a_preview(
    cli: &Cli,
    mode: GatewayModeProfileIdV1,
    host: &ServedHost,
) -> TestResult<String> {
    let session = cli.data(&["session", "show"])?;
    // The web client's room names the consent that permits no export.
    let consent = session["consents"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|consent| consent["export_permitted"] == false)
        .ok_or("a consent that permits no export")?;
    let context = cli.data(&["session", "context"])?;
    let plugins: Vec<Value> = context["admitted_plugins"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|plugin| json!({"plugin_id": plugin["plugin_id"], "version": plugin["version"]}))
        .collect();
    let descriptor = json!({
        "schema_version": 1, "tick_duration_ms": 100, "max_ticks": 600,
        "scheduler_seed": SEED, "scheduler_policy": 0, "intervention_policy": 1,
        "plugins": plugins,
        "rules": [{"rule_id": "gateway-world-actions.nudge.scale", "value_micro": 250_000}],
        "participants": [
            {"entity_id": host.person, "kind": "persona"},
            {"entity_id": SOCIETY, "kind": "society"},
        ],
        "initial_conditions": [
            {"entity_id": SOCIETY, "dimension": "trust", "value_micro": 600_000},
        ],
        "governance_ref": host.governance,
        "privacy_export_ref": consent["consent_ref"],
    });
    let room = cli.file("room.json", &descriptor)?;
    let room = cli.data(&["room", "create", "--file", &room])?;
    let preference = cli.data(&[
        "preference",
        "create",
        "--weight",
        "nature=800000",
        "--weight",
        "cost=-400000",
    ])?;
    let options = cli.file(
        "options.json",
        &json!({"schema_version": 1, "options": [
            {"key": "coast", "label": "Move to the coast", "tags": ["nature", "quiet"]},
            {"key": "city", "label": "Stay in the city", "tags": ["cost", "culture"]},
        ]}),
    )?;
    let options = cli.data(&["option-spec", "create", "--file", &options])?;
    let receipt = cli.data(&[
        "preview",
        "create",
        "--room",
        &reference(&room, &room["provenance"]["digest"])?,
        "--preference",
        &reference(&preference, &preference["digest"])?,
        "--option-spec",
        &reference(&options, &options["digest"])?,
        "--profile",
        profile(mode),
    ])?;
    let id = text(&receipt["request_id"])?.to_owned();
    let preview = cli.data(&["preview", "get", &id, "--wait"])?;
    assert_eq!(preview["state"], "committed", "{preview}");
    Ok(id)
}

/// What one simulated action and the ensemble after it made.
pub(super) struct Forked {
    /// The preview's factual Timeline.
    pub(super) timeline: String,
    /// The sequence of the simulated action on it, where the Forks cut it.
    pub(super) seq: Value,
    pub(super) ensemble: String,
}

/// One simulated action on `preview`, then an ordinary and an adversarial Fork of three Ticks,
/// with every Event the web client reads.
pub(super) fn act_and_fork(
    cli: &Cli,
    mode: GatewayModeProfileIdV1,
    preview: &str,
) -> TestResult<Forked> {
    let context = cli.data(&["session", "context"])?;
    let body = text(&context["world_bodies"][0])?;
    let committed = cli.data(&[
        "action",
        "simulate",
        "--preview",
        preview,
        "--body-entity",
        body,
        "--kind",
        "impulse",
        "--params",
        "0.5",
        "0.25",
        "--observed-seq",
        "0",
    ])?;
    let timeline = text(&committed["timeline_id"])?;
    cli.data(&["timeline", "events", timeline, "--all"])?;
    let condition = |label: &str, condition: &str, value_micro: i64| {
        json!({"label": label, "condition": condition, "interventions": [{
            "ordinal": 0, "effective_tick": 2, "target_entity_id": SOCIETY,
            "field": "signal_a", "operation": "set", "value_micro": value_micro,
        }]})
    };
    let request = cli.file(
        "ensemble.json",
        &json!({
            "parent_cut": {"timeline_id": timeline, "seq": committed["seq"]},
            "horizon_ticks": 3,
            "profile_id": profile(mode),
            "conditions": [
                condition("Ordinary", "ordinary", 250_000),
                condition("Adversarial", "adversarial", -750_000),
            ],
            "measures": [],
        }),
    )?;
    let receipt = cli.data(&[
        "ensemble",
        "create",
        "--preview",
        preview,
        "--file",
        &request,
    ])?;
    let id = text(&receipt["request_id"])?;
    let ensemble = cli.data(&["ensemble", "get", id, "--wait"])?;
    assert_eq!(ensemble["state"], "complete", "{ensemble}");
    for fork in ensemble["forks"].as_array().ok_or("the Forks")? {
        let timeline = text(&fork["timeline_id"])?;
        cli.data(&["timeline", "events", timeline, "--from-seq", "2", "--all"])?;
    }
    Ok(Forked {
        timeline: timeline.to_owned(),
        seq: committed["seq"].clone(),
        ensemble: id.to_owned(),
    })
}

/// Run the web client's child and give what it recorded.
fn web_transcript(mode: GatewayModeProfileIdV1, test: &str, setup: &Path) -> TestResult<Value> {
    let isolated = mode == GatewayModeProfileIdV1::AirGapped;
    Running::start(&mut in_private_state(test, WEB, isolated, setup)?)?.transcript()
}

/// The same path in the committed web client, served by `pos web` in front of the proxy.
fn run_the_web_client(mode: GatewayModeProfileIdV1) -> TestResult {
    let host = keyed_host(mode, true)?;
    let proxy = Proxy::start(host.gateway.address, Peer::RealGateway)?;
    let web = Web::start(&committed_client(), proxy.address)?;
    let url = format!("http://localhost:{}/", web.port);
    let directory = tempfile::tempdir()?;
    let mut browser = Browser::start(directory.path())?;
    browser.open(&url)?;

    let badge = match mode {
        GatewayModeProfileIdV1::Local => "Local mode",
        GatewayModeProfileIdV1::AirGapped => "Air-Gapped mode",
    };
    browser.run(&[
        &format!("t.fill('Your id', '{}')", host.person),
        "t.click('Sign in')",
        &format!("t.sees('{badge}')"),
        "t.sees('Your things')",
    ])?;
    author(&mut browser)?;
    ask_for_a_preview(&mut browser)?;
    let timeline = act(&mut browser)?;
    compare_forks(&mut browser)?;
    make_the_export(&mut browser)?;
    replay_the_export(&mut browser, &timeline)?;
    take_back_consent(&mut browser)?;
    browser.run(&["t.until(() => t.idle(), 'the last answer')"])?;
    browser.assert_clean(&url);
    browser.close()?;
    announce(TRANSCRIPT, &proxy.transcript())
}

/// A Scenario Room with one society, and the command-line client's `Preference` and
/// `OptionSpec`.
fn author(browser: &mut Browser) -> TestResult {
    browser.run(&[
        &format!("t.fill('Scheduler seed', '{SEED}', 'Scenario Room')"),
        "t.click('Add a society with a trust value', 'Scenario Room')",
        "t.click('Save Scenario Room', 'Scenario Room')",
        "t.sees('Saved as revision 1', 'Scenario Room')",
        "t.row('Preference', 'weight', 0, 'dimension', 'nature')",
        "t.row('Preference', 'weight', 0, 'weight', '0.8')",
        "t.row('Preference', 'weight', 1, 'dimension', 'cost')",
        "t.row('Preference', 'weight', 1, 'weight', '-0.4')",
        "t.click('Save Preference', 'Preference')",
        "t.sees('Saved as revision 1', 'Preference')",
        "t.row('OptionSpec', 'option', 0, 'key', 'coast')",
        "t.row('OptionSpec', 'option', 0, 'label', 'Move to the coast')",
        "t.row('OptionSpec', 'option', 0, 'tags', 'nature, quiet')",
        "t.row('OptionSpec', 'option', 1, 'key', 'city')",
        "t.row('OptionSpec', 'option', 1, 'label', 'Stay in the city')",
        "t.row('OptionSpec', 'option', 1, 'tags', 'cost, culture')",
        "t.click('Save OptionSpec', 'OptionSpec')",
        "t.sees('Saved as revision 1', 'OptionSpec')",
    ])
}

fn ask_for_a_preview(browser: &mut Browser) -> TestResult {
    browser.run(&[
        "t.click('Stage')",
        "t.pick('Scenario Room', 'revision 1', 'Ask for a Decision Preview')",
        "t.pick('Preference', 'revision 1', 'Ask for a Decision Preview')",
        "t.pick('OptionSpec', 'revision 1', 'Ask for a Decision Preview')",
        "t.click('Ask for a preview', 'Ask for a Decision Preview')",
        "t.sees('was accepted.', 'Ask for a Decision Preview')",
        &read_until("Read again", ".preview .state-line", "place in a Timeline"),
    ])
}

/// Press `button` until the element `line` selects holds `words`.
fn read_until(button: &str, line: &str, words: &str) -> String {
    format!(
        "t.until(() => {{\
           if (!t.idle()) return false;\
           if ((document.querySelector('{line}')?.innerText ?? '').includes('{words}')) return true;\
           [...document.querySelectorAll('button')]\
             .find((each) => each.textContent === '{button}').click();\
           return false;\
         }}, '{words}')"
    )
}

/// One simulated action on the preview; answers the id of its factual Timeline.
fn act(browser: &mut Browser) -> TestResult<String> {
    browser.run(&[
        "t.fill('X, in metres per second', '0.5', 'Propose a simulated action')",
        "t.fill('Z, in metres per second', '0.25', 'Propose a simulated action')",
        "t.fill('Catalogue version', '1', 'Propose a simulated action')",
        "t.fill('World Tick', '1', 'Propose a simulated action')",
        "t.click('Submit simulated action', 'Propose a simulated action')",
        "t.sees('Simulated action is Event', 'Propose a simulated action')",
        "t.until(() => t.idle(), 'the factual Timeline')",
    ])?;
    // The page names the Timeline in the words that report the action.
    let named = browser.eval("t.text().match(/ of Timeline ([0-9A-Z]{26})\\./)?.[1]")?;
    Ok(text(&named)?.to_owned())
}

/// The comparison of two Forks of the preview.
fn compare_forks(browser: &mut Browser) -> TestResult {
    browser.run(&[
        "t.click('Compare')",
        "t.pick('Decision Preview', '', 'Compare two Forks')",
        "t.click('Compare the Forks', 'Compare two Forks')",
        "t.sees('was accepted.', 'Compare two Forks')",
        &read_until(
            "Read comparison again",
            ".compared .state-line",
            "Finished.",
        ),
    ])
}

/// Acknowledge the copies outside this host, whose box is the fourth input of the form.
const ACKNOWLEDGE_COPIES: &str = "{\
    const box = document.querySelectorAll('form[aria-label=\"Export your data\"] input')[3];\
    if (!box.checked) box.click();\
 }";

fn make_the_export(browser: &mut Browser) -> TestResult {
    browser.run(&[
        "t.click('Finish')",
        ACKNOWLEDGE_COPIES,
        "t.click('Make the export', 'Export your data')",
        "t.sees('was accepted.', 'Export your data')",
        "t.sees('Replay claim:')",
    ])
}

/// Replay the factual Timeline `timeline` of the one export of the page, to its end.
fn replay_the_export(browser: &mut Browser, timeline: &str) -> TestResult {
    let listed = browser.eval(
        "[...document.querySelectorAll('#replay-export-ids option')]\
         .map((each) => each.value).join()",
    )?;
    ask_to_replay(browser, text(&listed)?, timeline)?;
    browser.run(&[
        "t.sees('was accepted.', 'Replay a Timeline')",
        &read_until("Check Replay status", ".replay .state-line", "Finished."),
        "t.sees('Verification: reproduced exactly.')",
        "t.sees('Replay claim: exact')",
    ])
}

fn take_back_consent(browser: &mut Browser) -> TestResult {
    browser.run(&[
        "[...document.querySelectorAll('.consents li')]\
         .find((each) => each.textContent.includes(', allows export'))\
         .querySelector('button').click()",
        "document.querySelector('form[aria-label=\"Take back this consent\"] input').click()",
        "t.click('Take it back', 'Take back this consent')",
        "t.sees('was taken back.')",
        ACKNOWLEDGE_COPIES,
        "t.click('Make the export', 'Export your data')",
        "t.sees('(code: revoked)', 'Export your data')",
    ])
}

/// The shared setup files, copied to a folder of this host's own.
fn shared_setup() -> TestResult<SetupFiles> {
    let from = PathBuf::from(std::env::var(SETUP)?);
    let directory = tempfile::tempdir()?;
    for name in SETUP_FILES {
        fs::copy(from.join(name), directory.path().join(name))?;
    }
    SetupFiles::read(directory)
}

/// A new host with person keys, set up in the operator's order: the Principal, then Local
/// erasure, then resident keys, then the Principal again, which records its consents. It
/// signs its exports when `signs_exports`.
pub(super) fn keyed_host(mode: GatewayModeProfileIdV1, signs_exports: bool) -> TestResult<Host> {
    let files = shared_setup()?;
    bind(&mut open_host(&files.store)?, mode)?;
    let keys = provision_with_person_keys(&files)?;
    Ok(Host {
        gateway: serve_with_person_keys(&files, mode, &keys, signs_exports)?,
        directory: files.directory,
        person: files.person,
        governance: files.governance,
    })
}

/// What a serving host loads for Local erasure.
struct ErasureKeys {
    deployment: Deployment,
    bundle: Vec<u8>,
    signature: Vec<u8>,
}

fn provision_with_person_keys(files: &SetupFiles) -> TestResult<ErasureKeys> {
    let out = files.directory.path();
    let principal = (LOCAL_PRINCIPAL_CREDENTIAL_NAME, files.document.as_bytes());
    let first = credential_directory(&out.join("principal"), &[principal])?;
    let outcome = provision_local_principal_from_credentials(&files.store, &first, None)?;
    assert_eq!(outcome, ProvisionOutcomeV1::ConsentsWaiting);
    files.provision_world_bodies()?;

    let keys = provision_erasure(files)?;
    let file_key = (RESIDENT_KEYS_CREDENTIAL_NAME, FILE_KEY.as_slice());
    switch_on(
        &files.store,
        &credential_directory(&out.join("switch-on"), &[file_key])?,
    )?;
    let second = credential_directory(
        &out.join("consents"),
        &[
            principal,
            (LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, &keys.bundle),
            (
                LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
                &keys.signature,
            ),
            (
                RELEASE_TRUST_CREDENTIAL_NAME,
                keys.deployment.release.as_bytes(),
            ),
            (
                GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME,
                &GRANT_SIGNER_SEED,
            ),
            file_key,
        ],
    )?;
    let outcome = provision_local_principal_from_credentials(&files.store, &second, None)?;
    assert_eq!(outcome, ProvisionOutcomeV1::Done);
    Ok(keys)
}

/// Install the trust state where the Gateway keeps it, and give the store its erasure bundle.
fn provision_erasure(files: &SetupFiles) -> TestResult<ErasureKeys> {
    let deployment = Deployment::new(&[])?;
    for entry in fs::read_dir(deployment.state.parent().ok_or("a folder")?)? {
        let entry = entry?;
        fs::copy(
            entry.path(),
            Path::new(RESIDENT_STATE_DIRECTORY).join(entry.file_name()),
        )?;
    }
    let bundle = provision_local_erasure(
        &LocalErasureProvisionRequestV1 {
            sqlite_path: files.store.clone(),
            out: files.directory.path().join("bundle.elb1"),
            issued_by: BUNDLE_ROOT.to_owned(),
            expiry: 0,
            signer_owner: SIGNER_OWNER.to_owned(),
            signer_epoch: 1,
            rotation: LocalErasureSignerRotationV1::Routine,
        },
        &signer(SIGNER_SEED),
        &deployment.trust()?,
        PROVISIONED_AT,
    )?;
    let signature = signed(&bundle, &bundle_root())?;
    Ok(ErasureKeys {
        deployment,
        bundle,
        signature,
    })
}

/// `resident-keys switch-on` under the file key of `credentials`.
fn switch_on(store: &str, credentials: &Path) -> TestResult {
    let arguments = ["switch-on".to_owned(), store.to_owned()];
    let outcome = ResidentStoppedCommandV1::parse(&arguments)?.execute(
        &ResidentHostV1 {
            credential_directory: credentials,
            state_directory: Path::new(RESIDENT_STATE_DIRECTORY),
            status_file: Path::new(RESIDENT_STATUS_FILE),
            binding_note: Path::new(RESIDENT_BINDING_NOTE),
        },
        WallTime::now(),
    )?;
    assert_eq!(outcome.exit_code, 0, "{}", outcome.report);
    Ok(())
}

/// The Gateway as `serve --require-local-erasure` composes it on a host with resident keys.
fn serve_with_person_keys(
    files: &SetupFiles,
    mode: GatewayModeProfileIdV1,
    keys: &ErasureKeys,
    signs_exports: bool,
) -> TestResult<RunningGateway> {
    let credentials = credential_directory(
        &files.directory.path().join("serve"),
        &[
            (LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, &keys.bundle),
            (
                LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
                &keys.signature,
            ),
            (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, &SIGNER_SEED),
            (
                RELEASE_TRUST_CREDENTIAL_NAME,
                keys.deployment.release.as_bytes(),
            ),
            (RESIDENT_KEYS_CREDENTIAL_NAME, &FILE_KEY),
        ],
    )?;
    let serve = LocalErasureServeV1::for_serve(Some(LocalErasureServeInputsV1 {
        sqlite_path: &files.store,
        credential_directory: &credentials,
        trust_state: Path::new(DEPLOYMENT_TRUST_STATE_PATH),
        with_fork_authority: false,
    }))?;
    let mut host = open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: files.store.clone(),
        },
        GatewayHostStoreV1::Standard,
        serve.composition(),
    )?;
    let binding = bind(&mut host, mode)?;
    let started = serve.hold_resident_keys(&mut host)?.start(&mut host);
    // With no credential directory the key is made in memory and registered, or there is none.
    let signer = serve_export_signer(&mut host, signs_exports, None)?;
    let scope = match mode {
        GatewayModeProfileIdV1::Local => DeploymentScopeV1::Local,
        GatewayModeProfileIdV1::AirGapped => DeploymentScopeV1::AirGapped,
    };
    let closure = verified_closure_for_test(&binding);
    let profiles = provision_test_profiles(files.directory.path(), scope, closure.as_ref())
        .ok_or("the fixture profiles")?;
    listen_with_profiles(host, &binding, profiles, (started, signer))
}

/// Start the Local erasure driver of `started` and the Fork worker of `rebuilt`.
///
/// The driver gives the Gateway its resident keys, and both run as long as the runtime.
fn start_workers(
    gateway: &Gateway,
    rebuilt: RebuiltCounterfactualV1,
    started: LocalErasureStartV1,
) {
    let driver = LocalErasureDriverTaskV1::spawn(gateway, started);
    drop(rebuilt.spawn(&driver));
    drop(driver);
}

/// Serve `host` on a new loopback port over `profiles`, with the Local erasure driver of
/// `started` and the Fork worker.
fn listen_with_profiles(
    host: ErasureExecutionHostV1,
    binding: &GatewayModeBindingV1,
    profiles: TestProfiles,
    (started, signer): (LocalErasureStartV1, Option<ExportSignerV1>),
) -> TestResult<RunningGateway> {
    // The host table is one thread's own, and the worker builds each Fork's registry on the
    // runtime's threads.
    profiles.install_live();
    let profiles = Arc::new(profiles);
    let on_threads = Arc::clone(&profiles);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .on_thread_start(move || on_threads.install_live())
        .build()?;
    let listener = runtime.block_on(tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))?;
    let address = listener.local_addr()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    // The Gateway schedules its maintenance on the runtime it is built in.
    let gateway = {
        let _context = runtime.enter();
        let installed = (profiles.table.as_slice(), profiles.trust_state.as_path());
        local_gateway_with_test_profiles(host, binding, installed)?.with_export_signer(signer)
    };
    let app = {
        let _context = runtime.enter();
        start_workers(
            &gateway,
            runtime.block_on(rebuild_counterfactual_state(&gateway, &started, binding))?,
            started,
        );
        gateway_app(address, gateway, Arc::clone(&seen))
    };
    runtime.spawn(async move { axum::serve(listener, app).await });
    Ok(RunningGateway {
        address,
        seen,
        _runtime: runtime,
    })
}
