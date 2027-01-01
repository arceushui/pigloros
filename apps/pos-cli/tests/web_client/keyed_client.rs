//! The clean-room command-line client against a host with person keys, in both modes.
//!
//! Past a committed Decision Preview it reads the evidence, compares two Forks, reads the
//! ensemble result, replays its own export and erases its data, after which what it reads
//! claims less. The host signs its exports, without which a Replay verifies nothing.

use std::{
    fs,
    io::Read as _,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use piglor_gateway::mode_profile::GatewayModeProfileIdV1;
use serde_json::{json, Value};

use super::{
    clean_room::{client_granting, export_consent, Cli, ServedHost},
    launch_path::{
        act_and_fork, announce, announced, ask_the_command_line_for_a_preview, in_private_state,
        keyed_host, profile, Forked, Running, SERVING, SOCIETY, TRANSCRIPT,
    },
    SetupFiles, TestResult, INSIDE,
};

/// The operations the commands need beyond those of the committed client.
const ADDED: [&str; 3] = ["fork.create", "fork.read", "ensemble.result.read"];
const WEAKENED: &str = "unverifiable-artifacts-missing";

#[test]
fn the_clean_room_client_works_past_a_preview_in_local_mode() -> TestResult {
    past_a_preview(
        GatewayModeProfileIdV1::Local,
        "keyed_client::the_clean_room_client_works_past_a_preview_in_local_mode",
    )
}

#[test]
fn the_clean_room_client_works_past_a_preview_in_air_gapped_mode() -> TestResult {
    past_a_preview(
        GatewayModeProfileIdV1::AirGapped,
        "keyed_client::the_clean_room_client_works_past_a_preview_in_air_gapped_mode",
    )
}

/// Drive the client against a host that `test`, run again as that host, serves.
fn past_a_preview(mode: GatewayModeProfileIdV1, test: &str) -> TestResult {
    if std::env::var_os(INSIDE).is_some() {
        return serve(mode);
    }
    let client = tempfile::tempdir()?;
    let folder = client_granting(client.path(), &[], &ADDED)?;
    grant_forks(&folder)?;
    let setup = SetupFiles::write(&folder)?;
    let shared: &Path = setup.directory.path();
    let mut running = Running::start(&mut in_private_state(test, "client", true, shared)?)?;
    let serving = announced(&mut running.output, SERVING)?;
    drive(mode, &ServedHost::announced(&serving)?)?;
    assert_eq!(running.transcript()?, Value::Null);
    Ok(())
}

/// Add the data category of `fork.create` to the consent that permits Forks, which the
/// committed client does not need: its only Forks are those of an ensemble.
fn grant_forks(client: &Path) -> TestResult {
    let path = client.join("manifest.json");
    let mut manifest: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let categories = manifest["consents"]
        .as_array_mut()
        .into_iter()
        .flatten()
        .find(|consent| consent["fork_permitted"] == true)
        .and_then(|consent| consent["data_categories"].as_array_mut())
        .ok_or("a consent that permits Forks")?;
    categories.push(json!("fork"));
    fs::write(&path, serde_json::to_vec(&manifest)?)?;
    Ok(())
}

/// Serve a new keyed host until the parent closes the standard input.
fn serve(mode: GatewayModeProfileIdV1) -> TestResult {
    let host = keyed_host(mode, true)?;
    announce(
        SERVING,
        &json!({
            "process": std::process::id(),
            "address": host.gateway.address.to_string(),
            "person": host.person,
            "governance": host.governance,
        }),
    )?;
    std::io::stdin().read_to_end(&mut Vec::new())?;
    // No proxy records this host, so there is no transcript.
    announce(TRANSCRIPT, &Value::Null)
}

fn text(value: &Value) -> TestResult<&str> {
    Ok(value.as_str().ok_or("a string in the answer")?)
}

fn drive(mode: GatewayModeProfileIdV1, host: &ServedHost) -> TestResult {
    let cli = Cli::new(host)?;
    export_consent(&cli, mode)?;
    let preview = ask_the_command_line_for_a_preview(&cli, mode, host)?;
    let forked = act_and_fork(&cli, mode, &preview)?;
    evidence(&cli, &preview, &forked.ensemble)?;
    ensemble_result(&cli, &forked.ensemble)?;
    compare(&cli, mode, &preview, &forked)?;
    let export = export(&cli)?;
    let replay = replay(&cli, &export, &forked.timeline)?;
    erase(&cli)?;
    weakened(&cli, &preview, &forked.ensemble, &export, &replay)
}

/// The evidence of the preview alone, then with its ensemble.
fn evidence(cli: &Cli, preview: &str, ensemble: &str) -> TestResult {
    let alone = cli.data(&["preview", "evidence", preview, "--all"])?;
    assert_eq!(alone["claims"]["replay_claim"], "exact", "{alone}");
    let both = cli.data(&[
        "preview",
        "evidence",
        preview,
        "--ensemble",
        ensemble,
        "--all",
    ])?;
    assert_eq!(both["claims"]["replay_claim"], "exact", "{both}");
    assert_eq!(
        both["claims"]["counterfactual_claim"], "profile-recomputation",
        "{both}"
    );
    assert_eq!(both["calibration"]["status"], "unavailable", "{both}");
    // Three areas in each of three Ticks of two Forks.
    let reactions = both["reactions"].as_array().ok_or("the reactions")?;
    assert_eq!(reactions.len(), 18, "{both}");
    Ok(())
}

fn ensemble_result(cli: &Cli, ensemble: &str) -> TestResult {
    let result = cli.data(&["ensemble", "result", ensemble])?;
    assert_eq!(
        result["measures_outcome"],
        json!({"state": "complete"}),
        "{result}"
    );
    let members = result["members"].as_array().ok_or("the members")?;
    assert_eq!(members.len(), 2, "{result}");
    for member in members {
        assert_eq!(member["state"], "complete", "{result}");
        assert_eq!(
            member["counterfactual_claim"], "profile-recomputation",
            "{result}"
        );
    }
    let conditions = result["conditions"].as_array().ok_or("the conditions")?;
    let kinds: Vec<_> = conditions.iter().map(|each| &each["condition"]).collect();
    assert_eq!(kinds, ["ordinary", "adversarial"], "{result}");
    Ok(())
}

/// Two Forks of the client's own, compared Tick by Tick.
fn compare(cli: &Cli, mode: GatewayModeProfileIdV1, preview: &str, forked: &Forked) -> TestResult {
    let seq = forked.seq.to_string();
    let fork = |label: &str, set: &str| -> TestResult<String> {
        let receipt = cli.data(&[
            "fork",
            "create",
            "--preview",
            preview,
            "--timeline",
            &forked.timeline,
            "--seq",
            &seq,
            "--horizon",
            "3",
            "--profile",
            profile(mode),
            "--label",
            label,
            "--target",
            SOCIETY,
            "--set",
            set,
        ])?;
        let id = text(&receipt["request_id"])?.to_owned();
        let done = cli.data(&["fork", "get", &id, "--wait"])?;
        assert_eq!(done["state"], "complete", "{done}");
        Ok(id)
    };
    let ordinary = fork("Ordinary", "signal_a=250000@2")?;
    let adversarial = fork("Adversarial", "signal_a=-750000@2")?;
    let compared = cli.data(&[
        "compare",
        "forks",
        "--ordinary",
        &ordinary,
        "--adversarial",
        &adversarial,
    ])?;
    let tick = |tick: u64, ordinary: [f64; 3], adversarial: [f64; 3]| {
        let areas = |[a, b, c]: [f64; 3]| json!({"a": a, "b": b, "c": c});
        let difference = std::array::from_fn(|area| adversarial[area] - ordinary[area]);
        json!({
            "tick": tick,
            "ordinary": areas(ordinary),
            "adversarial": areas(adversarial),
            "difference": areas(difference),
        })
    };
    assert_eq!(
        compared["ticks"],
        json!([
            tick(2, [0.25, 0.0, 0.0], [-0.75, 0.0, 0.0]),
            tick(3, [0.25, 0.125, 0.0], [-0.75, -0.375, 0.0]),
            tick(4, [0.25, 0.125, 0.093_75], [-0.75, -0.375, -0.281_25]),
        ]),
        "{compared}"
    );
    assert_eq!(compared["calibration"]["status"], "unavailable");
    Ok(())
}

/// What the test needs of an export to replay it and read it again.
pub(super) struct Exported {
    id: String,
    manifest_digest: String,
}

/// Export the person's data from a host that signs its exports.
pub(super) fn export(cli: &Cli) -> TestResult<Exported> {
    let receipt = cli.data(&["export", "create", "--acknowledge-external-copies"])?;
    let id = text(&receipt["request_id"])?.to_owned();
    let export = cli.data(&["export", "get", &id])?;
    assert_eq!(export["state"], "exported", "{export}");
    assert_eq!(export["replay_claim"], "exact", "{export}");
    assert_eq!(export["repro_manifest"]["signature"], "signed", "{export}");
    let manifest_digest = text(&export["repro_manifest"]["digest"])?.to_owned();
    Ok(Exported {
        id,
        manifest_digest,
    })
}

/// Replay the factual Timeline of the export to an exact verification; answers the Replay's
/// id.
pub(super) fn replay(cli: &Cli, export: &Exported, timeline: &str) -> TestResult<String> {
    let receipt = cli.data(&[
        "replay",
        "create",
        "--export",
        &export.id,
        "--timeline",
        timeline,
        "--manifest-digest",
        &export.manifest_digest,
    ])?;
    let url = text(&receipt["operation_url"])?;
    let id = url
        .strip_prefix("/v1/replays/")
        .ok_or("the URL of a Replay")?
        .to_owned();
    let done = cli.data(&["replay", "get", &id, "--wait"])?;
    assert_eq!(done["state"], "complete", "{done}");
    assert_eq!(done["verification_outcome"], "verified-exact", "{done}");
    assert_eq!(done["replay_claim"], "exact", "{done}");
    Ok(id)
}

/// Whether the client's last answer carries the note `note`.
fn noted(documents: &[Value], note: &str) -> bool {
    documents
        .last()
        .and_then(|document| document["notes"].as_array())
        .is_some_and(|notes| notes.iter().any(|each| each == note))
}

/// Erase the person's data and wait for the erasure to end.
fn erase(cli: &Cli) -> TestResult {
    let receipt = cli.data(&[
        "erasure",
        "request",
        "--scope",
        "private-subject-data",
        "--impact-acknowledged",
    ])?;
    let id = text(&receipt["request_id"])?;
    let deadline = Instant::now() + Duration::from_mins(1);
    loop {
        let ran = cli.run(&["erasure", "status", id])?;
        let last = ran.documents.last().ok_or("an erasure")?;
        let problem = &last["problem"];
        // A retryable 503 says the host cannot answer yet, so the state is read again.
        let not_yet =
            ran.code == Some(4) && problem["status"] == 503 && problem["retryable"] == true;
        if !not_yet {
            assert_eq!(ran.code, Some(0), "{}", ran.report);
            let erasure = &last["data"];
            let state = text(&erasure["state"])?;
            if matches!(state, "complete" | "partial-failure") {
                // Local erasure keeps records on the host's own Timelines, so it cannot
                // prove them gone.
                assert_eq!(state, "partial-failure", "{}", ran.report);
                assert_eq!(erasure["replay_claim"], WEAKENED, "{}", ran.report);
                assert!(
                    noted(&ran.documents, &format!("Replay claim: {WEAKENED}")),
                    "{}",
                    ran.report
                );
                return Ok(());
            }
        }
        assert!(Instant::now() < deadline, "{}", ran.report);
        thread::sleep(Duration::from_millis(200));
    }
}

/// After the erasure, what is still served claims less and the rest is refused as erased.
fn weakened(
    cli: &Cli,
    preview: &str,
    ensemble: &str,
    export: &Exported,
    replay: &str,
) -> TestResult {
    let ran = cli.expect(0, &["preview", "evidence", preview])?;
    let evidence = &ran.documents.last().ok_or("the evidence")?["data"];
    assert_eq!(
        evidence["claims"]["replay_claim"], WEAKENED,
        "{}",
        ran.report
    );
    assert!(
        noted(&ran.documents, &format!("Replay claim: {WEAKENED}")),
        "{}",
        ran.report
    );
    let after = cli.data(&["export", "get", &export.id])?;
    assert_eq!(after["state"], "degraded", "{after}");
    assert_eq!(after["replay_claim"], WEAKENED, "{after}");
    cli.refused(3, "deleted", &["ensemble", "result", ensemble])?;
    cli.refused(3, "deleted", &["replay", "get", replay])
}
