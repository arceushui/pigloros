//! The Replay part of the Finish view, against the stand-in Gateway.

use serde_json::{json, Value};

use super::{
    answers::{example, release, response, set_routes, signed_in, Reply, Stub, TIMELINE},
    cdp::Browser,
    failures::request,
    rules::EXPORT,
    TestResult,
};

const REPLAY: &str = "01JC0GATEWAYW90REP1AY00001";
const FORM: &str = "Replay a Timeline";

/// Ask under Finish for a Replay of `timeline` of the export `export`.
pub(super) fn ask_to_replay(browser: &mut Browser, export: &str, timeline: &str) -> TestResult {
    browser.run(&[
        "t.click('Finish')",
        &format!("t.fill('Export', '{export}', '{FORM}')"),
        &format!("t.fill('Timeline', '{timeline}', '{FORM}')"),
        &format!("t.click('Start the Replay', '{FORM}')"),
    ])
}

/// Wait for `words` in the form.
fn sees(words: &str) -> String {
    format!("t.sees('{words}', '{FORM}')")
}

/// The contract's example `name`, with `state` in place of its own when one is given.
fn replay_read(name: &str, state: Option<&str>) -> TestResult<Reply> {
    let (status, mut replay) = response(name)?;
    if let Some(state) = state {
        replay["state"] = json!(state);
        replay["verification_outcome"] = Value::Null;
        replay["result_digest"] = Value::Null;
    }
    Ok(Reply::Answer(status, replay))
}

#[test]
fn a_replay_is_asked_for_and_followed_to_its_end() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let read = format!("GET /v1/replays/{REPLAY}");
    stub.on(
        &format!("GET /v1/me/exports/{EXPORT}"),
        [example("export-signed")?],
    );
    stub.on("POST /v1/replays", [example("replay-admitted")?]);
    stub.on(&read, [replay_read("replay-complete", Some("admitted"))?]);
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    // An id may be typed in either case.
    ask_to_replay(browser, &EXPORT.to_lowercase(), TIMELINE)?;
    browser.run(&[
        &sees(&format!("Replay {REPLAY} was accepted.")),
        "t.sees('Admitted')",
        "t.sees('Replays')",
    ])?;

    let mut expected = request("replay-admitted")?;
    let (_, export) = response("export-signed")?;
    expected["expected_manifest_digest"] = export["repro_manifest"]["digest"].clone();
    expected["timeline_id"] = json!(TIMELINE);
    let asked = stub.seen("POST /v1/replays");
    assert_eq!(asked.len(), 1);
    assert_eq!(serde_json::from_str::<Value>(&asked[0].body)?, expected);

    stub.on(&read, [replay_read("replay-complete", None)?]);
    browser.run(&[
        "t.click('Check Replay status')",
        "t.sees('Verification: reproduced exactly.')",
        "t.sees('Replay claim: exact')",
        "t.sees('Result digest:')",
    ])?;
    stub.on(&read, [replay_read("replay-degraded", None)?]);
    browser.run(&[
        "t.click('Check Replay status')",
        "t.sees('Degraded')",
        "t.sees('Replay claim: exact, with some views redacted')",
    ])?;
    stub.on(&read, [replay_read("replay-failed", None)?]);
    browser.run(&[
        "t.click('Check Replay status')",
        "t.sees('Something it was made from has changed.')",
        &format!("t.click('Check Replay {REPLAY}')"),
        "t.until(() => t.idle(), 'every answer')",
    ])?;
    let (status, refusal) = response("not-found-or-unavailable")?;
    stub.on(&read, [Reply::Answer(status, refusal)]);
    browser.run(&[
        "t.click('Check Replay status')",
        "t.sees('(code: not-found-or-unavailable)')",
    ])?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_replay_is_not_asked_for_without_an_export_to_name() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let export = format!("GET /v1/me/exports/{EXPORT}");
    let (status, mut ended) = response("export-signed")?;
    ended["repro_manifest"] = Value::Null;
    stub.on(
        &export,
        [
            example("not-found-or-unavailable")?,
            Reply::Answer(status, ended),
        ],
    );
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    ask_to_replay(browser, "nope", TIMELINE)?;
    browser.run(&[&sees("Export must be a full id.")])?;
    ask_to_replay(browser, EXPORT, "")?;
    browser.run(&[&sees("Timeline must be a full id.")])?;
    assert_eq!(stub.seen(&export).len(), 0);
    ask_to_replay(browser, EXPORT, TIMELINE)?;
    browser.run(&[&sees("(code: not-found-or-unavailable)")])?;
    browser.run(&[
        &format!("t.click('Start the Replay', '{FORM}')"),
        &sees("it cannot be replayed"),
    ])?;
    assert_eq!(stub.seen("POST /v1/replays").len(), 0);
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_replay_is_not_asked_for_once_the_view_was_left() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let export = format!("GET /v1/me/exports/{EXPORT}");
    let (status, signed) = response("export-signed")?;
    stub.on(&export, [Reply::Held(status, signed)]);
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    ask_to_replay(browser, EXPORT, TIMELINE)?;
    stub.wait_for(&export, 1)?;
    browser.run(&["t.click('Author')"])?;
    release(&stub, browser)?;
    assert_eq!(stub.seen("POST /v1/replays").len(), 0);
    browser.holds("!t.text().includes('Unsettled requests')")?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_replay_without_a_settled_answer_is_retried_with_its_key() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    stub.on(
        &format!("GET /v1/me/exports/{EXPORT}"),
        [example("export-signed")?],
    );
    stub.on(
        "POST /v1/replays",
        [
            Reply::Lost,
            example("export-build-timeout")?,
            example("replay-admitted")?,
        ],
    );
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    ask_to_replay(browser, EXPORT, TIMELINE)?;
    browser.run(&[
        &sees("Outcome unknown"),
        "t.click('Retry: Start a Replay')",
        "t.sees('(code: temporarily-unavailable)')",
        "t.click('Retry: Start a Replay')",
        "t.sees('Start a Replay: the Gateway answered.')",
        "t.sees('Replays')",
    ])?;
    let asked = stub.seen("POST /v1/replays");
    assert_eq!(asked.len(), 3);
    assert!(!asked[0].key.is_empty());
    for retry in &asked[1..] {
        assert_eq!((&retry.key, &retry.body), (&asked[0].key, &asked[0].body));
    }
    browser.assert_clean(&page.url);
    Ok(())
}
