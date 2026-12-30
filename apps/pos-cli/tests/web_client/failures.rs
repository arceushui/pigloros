//! The failures each client can meet, against a stand-in Gateway behind the recording proxy.
//!
//! Each case's rules and expected outcome are fixture data. Both clients run the case in Local
//! and in Air-Gapped mode, and the offline checker judges each transcript.

use std::{fs, path::Path};

use pos_reference::client_transcript::{
    check_client_transcript_v1, ClientFixtureRulesV1, GatewayContractV1,
};
use serde_json::{json, Value};

use super::{
    answers::{
        example, response, set_routes, set_session_routes, signed_in_at, Reply, Stub, ACTOR,
        PREFERENCE,
    },
    cdp::Browser,
    clean_room::{Cli, ServedHost},
    transcript_proxy::{Peer, Proxy},
    TestResult,
};

const CASES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/client-conformance"
);
const CONTRACT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/gateway/v1/openapi.json"
);
/// Each mode's name in the contract's examples, and as the web client shows it.
const MODES: [(&str, &str); 2] = [("local", "Local mode"), ("air-gapped", "Air-Gapped mode")];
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

/// One failure case: what its stand-in answers and what each client does about it.
struct Case {
    id: &'static str,
    routes: fn(&Stub, &str) -> TestResult,
    /// The request whose first answer the recorder drops.
    dropped: Option<&'static str>,
    command_line: fn(&Cli) -> TestResult,
    web: fn(&mut Browser) -> TestResult,
}

#[test]
fn a_denied_change_is_recorded_alike_by_both_clients() -> TestResult {
    run(&Case {
        id: "denied",
        routes: |stub, mode| refuse(stub, mode, "preferences", "denied-unauthorized-action"),
        dropped: None,
        command_line: |cli| cli.refused(3, "unauthorized", &SAVE_PREFERENCE),
        web: |browser| {
            save_preference(browser)?;
            browser.run(&["t.sees('(code: unauthorized)', 'Preference')"])
        },
    })
}

#[test]
fn a_revoked_export_is_recorded_alike_by_both_clients() -> TestResult {
    run(&Case {
        id: "revoked",
        routes: |stub, mode| refuse(stub, mode, "me/exports", "export-revoked"),
        dropped: None,
        command_line: |cli| cli.refused(3, "revoked", &MAKE_EXPORT),
        web: |browser| {
            make_export(browser)?;
            browser.run(&["t.sees('(code: revoked)', 'Export your data')"])
        },
    })
}

#[test]
fn a_lost_answer_is_settled_alike_by_both_clients() -> TestResult {
    run(&Case {
        id: "lost-answer",
        routes: saved_preference,
        dropped: Some("/v1/preferences"),
        // The client retries by itself, under the same key.
        command_line: |cli| cli.data(&SAVE_PREFERENCE).map(drop),
        web: |browser| {
            save_preference(browser)?;
            browser.run(&[
                "t.sees('Outcome unknown', 'Preference')",
                "t.click('Retry: Save a Preference')",
                "t.sees('Save a Preference: the Gateway answered.')",
            ])
        },
    })
}

#[test]
fn an_unsupported_version_is_not_resent_by_either_client() -> TestResult {
    run(&Case {
        id: "unsupported-version",
        routes: |stub, mode| refuse(stub, mode, "me/exports", "export-unsupported-version"),
        dropped: None,
        command_line: |cli| cli.refused(7, "unsupported-version", &MAKE_EXPORT),
        web: |browser| {
            make_export(browser)?;
            browser.run(&[
                "t.sees('(code: unsupported-version)', 'Export your data')",
            ])
        },
    })
}

#[test]
fn an_erased_revision_is_recorded_alike_by_both_clients() -> TestResult {
    run(&Case {
        id: "erased",
        routes: |stub, mode| {
            saved_preference(stub, mode)?;
            stub.on(
                &format!("GET /v1/preferences/{PREFERENCE}/revisions/1"),
                [example("preference-deleted")?],
            );
            Ok(())
        },
        dropped: None,
        command_line: |cli| {
            cli.data(&SAVE_PREFERENCE)?;
            cli.refused(3, "deleted", &["preference", "get", PREFERENCE, "1"])
        },
        web: |browser| {
            save_preference(browser)?;
            browser.run(&[
                "t.sees('Saved as revision 1', 'Preference')",
                &format!("t.click('Check Preference {PREFERENCE} revision 1')"),
                "t.sees('(code: deleted)')",
            ])
        },
    })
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

/// A host in `mode` that answers `POST /v1/{path}` with the contract's example `refusal`.
fn refuse(stub: &Stub, mode: &str, path: &str, refusal: &str) -> TestResult {
    set_routes(stub)?;
    set_session_routes(stub, mode)?;
    stub.on(&format!("POST /v1/{path}"), [example(refusal)?]);
    Ok(())
}

/// A host in `mode` that saves the `Preference`, under its own mode identity.
fn saved_preference(stub: &Stub, mode: &str) -> TestResult {
    set_routes(stub)?;
    set_session_routes(stub, mode)?;
    let (status, mut made) = response("preference-create")?;
    let (_, session) = response(&format!("session-{mode}"))?;
    for member in ["mode_profile_id", "mode", "mode_profile_digest"] {
        made["mode_profile"][member] = session["mode_profile"][member].clone();
    }
    stub.on("POST /v1/preferences", [Reply::Answer(status, made)]);
    Ok(())
}

/// Run `case` with each client in each mode, and judge every transcript.
fn run(case: &Case) -> TestResult {
    for (mode, badge) in MODES {
        let stub = Stub::start()?;
        (case.routes)(&stub, mode)?;

        let proxy = recording(case, &stub)?;
        let host = ServedHost {
            process: u64::from(std::process::id()),
            address: proxy.address.to_string(),
            person: ACTOR.to_owned(),
            governance: String::new(),
        };
        (case.command_line)(&Cli::new(&host)?)?;
        judge(case, &proxy.transcript())?;

        let proxy = recording(case, &stub)?;
        let mut page = signed_in_at(proxy.address, badge)?;
        let browser = &mut page.browser;
        (case.web)(browser)?;
        browser.run(&["t.until(() => t.idle(), 'the last answer')"])?;
        browser.assert_clean(&page.url);
        judge(case, &proxy.transcript())?;
    }
    Ok(())
}

/// A new recorder in front of `stub` for one client's run of `case`.
fn recording(case: &Case, stub: &Stub) -> TestResult<Proxy> {
    let proxy = Proxy::start(stub.address, Peer::StandIn)?;
    if let Some(target) = case.dropped {
        proxy.drop_answer("POST", target);
    }
    Ok(proxy)
}

/// `transcript` passes the case's rules, gives its expected outcome and lost what the case
/// says.
fn judge(case: &Case, transcript: &Value) -> TestResult {
    let folder = Path::new(CASES).join(case.id);
    let contract =
        GatewayContractV1::parse(&fs::read(CONTRACT)?).map_err(|error| error.code().to_owned())?;
    let rules = ClientFixtureRulesV1::parse(&fs::read(folder.join("rules.json"))?)
        .map_err(|error| error.code().to_owned())?;
    let outcome = check_client_transcript_v1(&contract, &rules, &serde_json::to_vec(transcript)?)
        .map_err(|rejection| format!("{}: {rejection:?} in {transcript}", rejection.code()))?;
    assert_eq!(
        outcome,
        fs::read(folder.join("outcome.cbor"))?,
        "{transcript}"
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
