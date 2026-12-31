//! The failures each client can meet, behind the recording proxy.
//!
//! `cases.json` names each case's peer, clients and modes, and the runner checks itself
//! against it. A case runs on a real Gateway unless it says why a stand-in answers it. The
//! offline checker judges each transcript against the case's rules and expected outcome.

use std::{fs, io::Read as _, net::SocketAddr, path::Path};

use piglor_gateway::mode_profile::GatewayModeProfileIdV1;
use pos_reference::client_transcript::{
    check_client_transcript_v1, ClientFixtureRulesV1, GatewayContractV1,
};
use serde_json::{json, Value};

use super::{
    again_in_the_namespace,
    answers::{
        author, example, preview, response, set_routes, set_session_routes, signed_in_at, Page,
        Reply, Stub, ACTOR, PREFERENCE, PREVIEW, TIMELINE,
    },
    cdp::Browser,
    clean_room::{client_granting, export_consent, Cli, ServedHost},
    committed_client,
    comparison::{self, ADVERSARIAL, ENSEMBLE, ORDINARY},
    launch_path::{announce, announced, profile, reference, Running, SERVING, TRANSCRIPT},
    replay::ask_to_replay,
    rules::EXPORT,
    transcript_proxy::{keep_for_report, Peer, Proxy},
    Host, TestResult,
};

const CASE_FILES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/client-conformance"
);
const EXAMPLES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/gateway/v1/examples"
);
const CONTRACT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/gateway/v1/openapi.json"
);
/// Tells the child of a test which part of a real-Gateway case it plays.
const ROLE: &str = "PIGLOROS_CASE_ROLE";
const COMMAND_LINE: &str = "command-line";
const WEB: &str = "web";
/// The command-line client's `Preference`, the same as the web client's.
const SAVE_PREFERENCE: [&str; 6] = [
    "preference",
    "create",
    "--weight",
    "nature=800000",
    "--weight",
    "cost=-400000",
];
const MAKE_EXPORT: [&str; 3] = ["export", "create", "--acknowledge-external-copies"];

/// A Gateway mode: its name in the case file, and as the web client shows it.
struct Mode {
    name: &'static str,
    badge: &'static str,
    id: GatewayModeProfileIdV1,
}

const MODES: [Mode; 2] = [
    Mode {
        name: "local",
        badge: "Local mode",
        id: GatewayModeProfileIdV1::Local,
    },
    Mode {
        name: "air-gapped",
        badge: "Air-Gapped mode",
        id: GatewayModeProfileIdV1::AirGapped,
    },
];

type StandIn = fn(&Stub, &str) -> TestResult;
type CommandLine = fn(&Cli, &Mode) -> TestResult;
type Web = fn(&mut Browser) -> TestResult;

/// One failure case: who answers it and what each client does about it.
struct Case {
    id: &'static str,
    /// The routes of the stand-in; `None` runs the case on a real Gateway.
    stand_in: Option<StandIn>,
    /// The operations whose grant the real host's setup leaves out.
    withheld: &'static [&'static str],
    /// The request whose first answer the recorder drops.
    dropped: Option<&'static str>,
    command_line: Option<CommandLine>,
    web: Option<Web>,
}

const CASES: [Case; 8] = [
    Case {
        id: "denied",
        stand_in: None,
        // Not `export.create`: the export consent governs that alone, and a consent that
        // governs no granted operation cannot be provisioned.
        withheld: &["preference.create"],
        dropped: None,
        command_line: Some(|cli, _| cli.refused(3, "unauthorized", &SAVE_PREFERENCE)),
        web: Some(|browser| {
            save_preference(browser)?;
            browser.run(&["t.sees('(code: unauthorized)', 'Preference')"])
        }),
    },
    Case {
        id: "revoked",
        stand_in: None,
        withheld: &[],
        dropped: None,
        command_line: Some(|cli, mode| {
            let consent = export_consent(cli, mode.id)?;
            cli.data(&["consent", "revoke", &consent])?;
            cli.refused(3, "revoked", &MAKE_EXPORT)
        }),
        web: Some(export_after_taking_back_consent),
    },
    Case {
        id: "lost-answer",
        stand_in: None,
        withheld: &[],
        dropped: Some("/v1/me/exports"),
        // The client retries by itself, under the same key.
        command_line: Some(|cli, _| cli.data(&MAKE_EXPORT).map(drop)),
        web: Some(|browser| {
            make_export(browser)?;
            browser.run(&[
                "t.sees('Outcome unknown', 'Export your data')",
                "t.click('Retry: Make an export')",
                "t.sees('Make an export: the Gateway answered.')",
            ])
        }),
    },
    Case {
        id: "unsupported-version",
        stand_in: Some(|stub, mode| refuse(stub, mode, "me/exports", "export-unsupported-version")),
        withheld: &[],
        dropped: None,
        command_line: Some(|cli, _| cli.refused(7, "unsupported-version", &MAKE_EXPORT)),
        web: Some(|browser| {
            make_export(browser)?;
            browser.run(&["t.sees('(code: unsupported-version)', 'Export your data')"])
        }),
    },
    Case {
        id: "erased",
        stand_in: Some(erased_preference),
        withheld: &[],
        dropped: None,
        command_line: Some(|cli, _| {
            cli.data(&SAVE_PREFERENCE)?;
            cli.refused(3, "deleted", &["preference", "get", PREFERENCE, "1"])
        }),
        web: Some(|browser| {
            save_preference(browser)?;
            browser.run(&[
                "t.sees('Saved as revision 1', 'Preference')",
                &format!("t.click('Check Preference {PREFERENCE} revision 1')"),
                "t.sees('(code: deleted)')",
            ])
        }),
    },
    Case {
        id: "incomplete-fork",
        stand_in: Some(incomplete_fork),
        withheld: &[],
        dropped: None,
        command_line: Some(|cli, mode| {
            compare_forks(cli, mode)?;
            for timeline in [ORDINARY, ADVERSARIAL] {
                cli.data(&["timeline", "events", timeline])?;
            }
            Ok(())
        }),
        web: Some(|browser| {
            ask_to_compare(browser)?;
            browser.run(&["t.sees('The Forks have not finished, or none finished.')"])
        }),
    },
    Case {
        id: "missing-artifact",
        stand_in: Some(missing_artifact),
        withheld: &[],
        dropped: None,
        command_line: Some(compare_forks),
        web: Some(|browser| {
            ask_to_compare(browser)?;
            browser.run(&["t.sees('A needed file is missing.')"])
        }),
    },
    Case {
        id: "missing-artifact-replay",
        stand_in: Some(replay_without_its_artifact),
        withheld: &[],
        dropped: None,
        command_line: Some(|cli, _| {
            let export = cli.data(&["export", "get", EXPORT])?;
            let digest = export["repro_manifest"]["digest"]
                .as_str()
                .ok_or("a manifest digest")?;
            let replay = [
                "replay",
                "create",
                "--export",
                EXPORT,
                "--timeline",
                TIMELINE,
                "--manifest-digest",
                digest,
            ];
            cli.refused(3, "artifact-missing", &replay)
        }),
        web: Some(|browser| {
            ask_to_replay(browser, EXPORT, TIMELINE)?;
            browser.run(&["t.sees('(code: artifact-missing)', 'Replay a Timeline')"])
        }),
    },
];

#[test]
fn every_case_in_the_case_file_has_a_runner() -> TestResult {
    let declared: Vec<Value> = entries()?.iter().map(|entry| entry["id"].clone()).collect();
    let run: Vec<&str> = std::iter::once("main-path")
        .chain(CASES.iter().map(|case| case.id))
        .collect();
    assert_eq!(json!(declared), json!(run));
    // The launch path runs the main path: both clients, both modes, a real Gateway.
    let main_path = entry("main-path")?;
    assert_eq!(main_path["peer"], "real-gateway");
    assert_eq!(main_path["clients"], json!([COMMAND_LINE, WEB]));
    assert_eq!(main_path["modes"], json!(MODES.map(|mode| mode.name)));
    Ok(())
}

#[test]
fn a_denied_change_is_recorded_alike_by_both_clients() -> TestResult {
    run(
        "denied",
        "failures::a_denied_change_is_recorded_alike_by_both_clients",
    )
}

#[test]
fn a_revoked_export_is_recorded_alike_by_both_clients() -> TestResult {
    run(
        "revoked",
        "failures::a_revoked_export_is_recorded_alike_by_both_clients",
    )
}

#[test]
fn a_lost_answer_is_settled_alike_by_both_clients() -> TestResult {
    run(
        "lost-answer",
        "failures::a_lost_answer_is_settled_alike_by_both_clients",
    )
}

#[test]
fn an_unsupported_version_is_not_resent_by_either_client() -> TestResult {
    run(
        "unsupported-version",
        "failures::an_unsupported_version_is_not_resent_by_either_client",
    )
}

#[test]
fn an_erased_revision_is_recorded_alike_by_both_clients() -> TestResult {
    run(
        "erased",
        "failures::an_erased_revision_is_recorded_alike_by_both_clients",
    )
}

#[test]
fn an_incomplete_fork_is_recorded_alike_by_both_clients() -> TestResult {
    run(
        "incomplete-fork",
        "failures::an_incomplete_fork_is_recorded_alike_by_both_clients",
    )
}

#[test]
fn a_fork_without_its_artifact_is_recorded_alike_by_both_clients() -> TestResult {
    run(
        "missing-artifact",
        "failures::a_fork_without_its_artifact_is_recorded_alike_by_both_clients",
    )
}

#[test]
fn a_replay_without_its_artifact_is_recorded_alike_by_both_clients() -> TestResult {
    run(
        "missing-artifact-replay",
        "failures::a_replay_without_its_artifact_is_recorded_alike_by_both_clients",
    )
}

/// The entries of the case file.
fn entries() -> TestResult<Vec<Value>> {
    let text = fs::read(Path::new(CASE_FILES).join("cases.json"))?;
    let mut file: Value = serde_json::from_slice(&text)?;
    Ok(serde_json::from_value(file["cases"].take())?)
}

fn entry(id: &str) -> TestResult<Value> {
    let found = entries()?.into_iter().find(|entry| entry["id"] == id);
    Ok(found.ok_or_else(|| format!("no case {id} in the case file"))?)
}

/// The case file names the peer, the clients and the modes that `case` runs.
fn agrees_with_the_case_file(case: &Case) -> TestResult {
    let declared = entry(case.id)?;
    let peer = if case.stand_in.is_some() {
        "stand-in"
    } else {
        "real-gateway"
    };
    let clients: Vec<&str> = [
        case.command_line.map(|_| COMMAND_LINE),
        case.web.map(|_| WEB),
    ]
    .into_iter()
    .flatten()
    .collect();
    assert_eq!(declared["peer"], peer, "{}", case.id);
    assert_eq!(declared["clients"], json!(clients), "{}", case.id);
    let modes = json!(MODES.map(|mode| mode.name));
    assert_eq!(declared["modes"], modes, "{}", case.id);
    Ok(())
}

/// Run the case `id` with each of its clients in each mode, and judge every transcript.
///
/// `test` is the calling test, which a real-Gateway case runs again as its children.
fn run(id: &str, test: &str) -> TestResult {
    let case = CASES.iter().find(|case| case.id == id).ok_or("a case")?;
    if let Ok(role) = std::env::var(ROLE) {
        return play(case, &role);
    }
    agrees_with_the_case_file(case)?;
    for mode in &MODES {
        match case.stand_in {
            Some(stand_in) => against_a_stand_in(case, mode, stand_in)?,
            None => against_a_real_gateway(case, mode, test)?,
        }
    }
    Ok(())
}

fn against_a_stand_in(case: &Case, mode: &Mode, stand_in: StandIn) -> TestResult {
    let stub = Stub::start()?;
    stand_in(&stub, mode.name)?;
    if let Some(command_line) = case.command_line {
        let proxy = recording(case, stub.address, Peer::StandIn)?;
        let host = ServedHost {
            process: u64::from(std::process::id()),
            address: proxy.address.to_string(),
            person: ACTOR.to_owned(),
            governance: String::new(),
        };
        command_line(&Cli::new(&host)?, mode)?;
        judge(case, COMMAND_LINE, mode, &proxy.transcript())?;
    }
    if let Some(web) = case.web {
        let proxy = recording(case, stub.address, Peer::StandIn)?;
        let mut page = signed_in_at(proxy.address, ACTOR, mode.badge)?;
        drive(&mut page, web)?;
        judge(case, WEB, mode, &proxy.transcript())?;
    }
    Ok(())
}

/// Each client gets a new host, which a child of `test` serves in its own network namespace.
fn against_a_real_gateway(case: &Case, mode: &Mode, test: &str) -> TestResult {
    let child = |client: &str| -> TestResult<Running> {
        let mut command = again_in_the_namespace(test)?;
        command.env(ROLE, format!("{client} {}", mode.name));
        Running::start(&mut command)
    };
    if let Some(command_line) = case.command_line {
        let mut running = child(COMMAND_LINE)?;
        let serving = announced(&mut running.output, SERVING)?;
        command_line(&Cli::new(&ServedHost::announced(&serving)?)?, mode)?;
        judge(case, COMMAND_LINE, mode, &running.transcript()?)?;
    }
    if case.web.is_some() {
        judge(case, WEB, mode, &child(WEB)?.transcript()?)?;
    }
    Ok(())
}

/// One child of a real-Gateway case: a new host behind the recorder, for the web client, which
/// runs here, or for the command-line client, which the parent runs.
fn play(case: &Case, role: &str) -> TestResult {
    let (client, name) = role.split_once(' ').ok_or("a client and a mode")?;
    let mode = MODES
        .iter()
        .find(|mode| mode.name == name)
        .ok_or("a mode")?;
    let setup = tempfile::tempdir()?;
    let manifest = if case.withheld.is_empty() {
        committed_client()
    } else {
        client_granting(setup.path(), case.withheld, &[])?
    };
    let host = Host::start(mode.id, &manifest)?;
    let proxy = recording(case, host.gateway.address, Peer::RealGateway)?;
    if client == WEB {
        let web = case.web.ok_or("a case of the web client")?;
        let mut page = signed_in_at(proxy.address, &host.person, mode.badge)?;
        drive(&mut page, web)?;
    } else {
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
    }
    announce(TRANSCRIPT, &proxy.transcript())
}

/// Run the web client's part of a case in `page`, to its last answer.
fn drive(page: &mut Page, web: Web) -> TestResult {
    web(&mut page.browser)?;
    page.browser
        .run(&["t.until(() => t.idle(), 'the last answer')"])?;
    page.browser.assert_clean(&page.url);
    Ok(())
}

/// A new recorder in front of `gateway` for one client's run of `case`.
fn recording(case: &Case, gateway: SocketAddr, peer: Peer) -> TestResult<Proxy> {
    let proxy = Proxy::start(gateway, peer)?;
    if let Some(target) = case.dropped {
        proxy.drop_answer("POST", target);
    }
    Ok(proxy)
}

/// `transcript` passes the case's rules, gives its expected outcome and lost what the case
/// says.
fn judge(case: &Case, client: &str, mode: &Mode, transcript: &Value) -> TestResult {
    let bytes = serde_json::to_vec(transcript)?;
    let name = format!("{client}.{}.{}.transcript.json", mode.name, case.id);
    keep_for_report(&name, &bytes)?;
    let folder = Path::new(CASE_FILES).join(case.id);
    let contract =
        GatewayContractV1::parse(&fs::read(CONTRACT)?).map_err(|error| error.code().to_owned())?;
    let rules = ClientFixtureRulesV1::parse(&fs::read(folder.join("rules.json"))?)
        .map_err(|error| error.code().to_owned())?;
    let outcome = check_client_transcript_v1(&contract, &rules, &bytes)
        .map_err(|rejection| format!("{}: {rejection:?} in {transcript}", rejection.code()))?;
    assert_eq!(
        outcome,
        fs::read(folder.join("outcome.cbor"))?,
        "{client} {}: {transcript}",
        mode.name
    );
    let dropped = transcript["exchanges"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|exchange| exchange["dropped"] == json!(true))
        .count();
    assert_eq!(dropped, usize::from(case.dropped.is_some()), "{transcript}");
    Ok(())
}

/// The request body of the contract's example `name`.
pub(super) fn request(name: &str) -> TestResult<Value> {
    let text = fs::read(format!("{EXAMPLES}/{name}.json"))?;
    let mut example: Value = serde_json::from_slice(&text)?;
    Ok(example["request"]["body"].take())
}

fn save_preference(browser: &mut Browser) -> TestResult {
    browser.run(&[
        "t.row('Preference', 'weight', 0, 'dimension', 'nature')",
        "t.row('Preference', 'weight', 0, 'weight', '0.8')",
        "t.row('Preference', 'weight', 1, 'dimension', 'cost')",
        "t.row('Preference', 'weight', 1, 'weight', '-0.4')",
        "t.click('Save Preference', 'Preference')",
    ])
}

fn make_export(browser: &mut Browser) -> TestResult {
    browser.run(&[
        "t.click('Finish')",
        "document.querySelectorAll('form[aria-label=\"Export your data\"] input')[3].click()",
        "t.click('Make the export', 'Export your data')",
    ])
}

fn export_after_taking_back_consent(browser: &mut Browser) -> TestResult {
    browser.run(&[
        "t.click('Finish')",
        "[...document.querySelectorAll('.consents li')]\
         .find((each) => each.textContent.includes(', allows export'))\
         .querySelector('button').click()",
        "document.querySelector('form[aria-label=\"Take back this consent\"] input').click()",
        "t.click('Take it back', 'Take back this consent')",
        "t.sees('was taken back.')",
    ])?;
    make_export(browser)?;
    browser.run(&["t.sees('(code: revoked)', 'Export your data')"])
}

/// A host in `mode` that answers `POST /v1/{path}` with the contract's example `refusal`.
fn refuse(stub: &Stub, mode: &str, path: &str, refusal: &str) -> TestResult {
    set_routes(stub)?;
    set_session_routes(stub, mode)?;
    stub.on(&format!("POST /v1/{path}"), [example(refusal)?]);
    Ok(())
}

/// A host in `mode` with one export, which refuses to replay it for a missing artifact.
fn replay_without_its_artifact(stub: &Stub, mode: &str) -> TestResult {
    refuse(stub, mode, "replays", "replay-artifact-missing")?;
    let (status, mut export) = response("export-signed")?;
    under_the_mode_of(&mut export, mode)?;
    stub.on(
        &format!("GET /v1/me/exports/{EXPORT}"),
        [Reply::Answer(status, export)],
    );
    Ok(())
}

/// Give `resource` the mode identity of a host in `mode`.
fn under_the_mode_of(resource: &mut Value, mode: &str) -> TestResult {
    let (_, session) = response(&format!("session-{mode}"))?;
    for member in ["mode_profile_id", "mode", "mode_profile_digest"] {
        resource["mode_profile"][member] = session["mode_profile"][member].clone();
    }
    Ok(())
}

/// A host in `mode` that saves the `Preference`, under its own mode identity, and has erased it
/// by the time it is read.
fn erased_preference(stub: &Stub, mode: &str) -> TestResult {
    set_routes(stub)?;
    set_session_routes(stub, mode)?;
    let (status, mut revision) = response("preference-create")?;
    under_the_mode_of(&mut revision, mode)?;
    stub.on("POST /v1/preferences", [Reply::Answer(status, revision)]);
    stub.on(
        &format!("GET /v1/preferences/{PREFERENCE}/revisions/1"),
        [example("preference-deleted")?],
    );
    Ok(())
}

/// A host in `mode` that admits a comparison of two Forks and then answers it with `ensemble`.
fn compared(stub: &Stub, mode: &str, (status, ensemble): (u16, Value)) -> TestResult {
    set_routes(stub)?;
    set_session_routes(stub, mode)?;
    stub.on(
        &format!("POST /v1/decision-previews/{PREVIEW}/ensembles"),
        [example("ensemble-admitted")?],
    );
    stub.on(
        &format!("GET /v1/ensembles/{ENSEMBLE}"),
        [Reply::Answer(status, ensemble)],
    );
    Ok(())
}

/// The contract's incomplete ensemble, with the Events of its two Forks.
fn incomplete_fork(stub: &Stub, mode: &str) -> TestResult {
    compared(stub, mode, comparison::ensemble("ensemble-incomplete")?)?;
    for timeline in [ORDINARY, ADVERSARIAL] {
        stub.on(
            &format!("GET /v1/timelines/{timeline}/events"),
            [example("events-counterfactual-fork")?],
        );
    }
    Ok(())
}

/// The contract's failed ensemble, its Forks and its claim changed to a missing artifact.
fn missing_artifact(stub: &Stub, mode: &str) -> TestResult {
    let (status, mut failed) = comparison::ensemble("ensemble-failed")?;
    failed["replay_claim"] = json!("unverifiable-artifacts-missing");
    for fork in failed["forks"].as_array_mut().ok_or("the Forks")? {
        fork["failure"]["code"] = json!("artifact-missing");
    }
    compared(stub, mode, (status, failed))
}

/// The command-line client's steps to a comparison of two Forks that did not finish: the same
/// requests as the web client's.
fn compare_forks(cli: &Cli, mode: &Mode) -> TestResult {
    let room = cli.file("room.json", &request("scenario-room-create")?)?;
    let room = cli.data(&["room", "create", "--file", &room])?;
    let preference = cli.data(&["preference", "create", "--weight", "nature=800000"])?;
    let options = cli.file("options.json", &request("option-spec-create")?)?;
    let options = cli.data(&["option-spec", "create", "--file", &options])?;
    cli.data(&[
        "preview",
        "create",
        "--room",
        &reference(&room, &room["provenance"]["digest"])?,
        "--preference",
        &reference(&preference, &preference["digest"])?,
        "--option-spec",
        &reference(&options, &options["digest"])?,
        "--profile",
        profile(mode.id),
    ])?;
    cli.data(&["preview", "get", PREVIEW])?;
    cli.data(&["timeline", "events", TIMELINE])?;
    let mut body = comparison::expected_request();
    body["profile_id"] = json!(profile(mode.id));
    let body = cli.file("ensemble.json", &body)?;
    cli.data(&["ensemble", "create", "--preview", PREVIEW, "--file", &body])?;
    // A comparison that did not finish ends the client with its own exit code.
    cli.expect(9, &["ensemble", "get", ENSEMBLE])?;
    Ok(())
}

fn ask_to_compare(browser: &mut Browser) -> TestResult {
    author(browser)?;
    preview(browser)?;
    comparison::open_compare(browser)?;
    browser.run(&["t.click('Compare the Forks')"])
}
