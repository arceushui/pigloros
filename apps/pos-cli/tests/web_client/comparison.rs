//! The Compare and Inspect views against the stand-in Gateway: two Forks asked for and read
//! side by side, and the evidence of a Decision Preview.

use serde_json::{json, Value};

use super::{
    answers::{
        author, example, preview, response, set_routes, signed_in, Page, Reply, Stub, PREVIEW, ROOM,
        TIMELINE,
    },
    cdp::Browser,
    TestResult,
};

const ENSEMBLE: &str = "01JC0GATEWAYW90ENSEMB1E001";
const SOCIETY: &str = "01JC0GATEWAYW90S0C1ETY0001";
const ORDINARY: &str = "01JC0GATEWAYW9F0RK00000001";
const ADVERSARIAL: &str = "01JC0GATEWAYW9F0RK00000002";
const ASK: &str = "t.click('Compare the Forks')";

/// The example ensemble `name`, forked after the one action of the stand-in's Timeline.
fn ensemble(name: &str) -> TestResult<(u16, Value)> {
    let (status, mut ensemble) = response(name)?;
    ensemble["parent_cut"] = json!({ "timeline_id": TIMELINE, "seq": 1 });
    ensemble["horizon_ticks"] = json!(3);
    Ok((status, ensemble))
}

/// The Events of the contract's example Fork, with every area value times `sign`.
fn fork_events(sign: f64) -> TestResult<Reply> {
    let (status, mut events) = response("events-counterfactual-fork")?;
    for event in events["events"].as_array_mut().ok_or("the Events")? {
        let value = event["payload"]["value"].as_f64().ok_or("an area value")?;
        if value != 0.0 {
            event["payload"]["value"] = json!(value * sign);
        }
    }
    Ok(Reply::Answer(status, events))
}

/// A signed-in page that holds one Decision Preview and stands on Compare.
fn comparing(stub: &Stub) -> TestResult<Page> {
    set_routes(stub)?;
    let mut page = signed_in(stub)?;
    author(&mut page.browser)?;
    preview(&mut page.browser)?;
    open_compare(&mut page.browser)?;
    Ok(page)
}

fn open_compare(browser: &mut Browser) -> TestResult {
    browser.run(&[
        "t.click('Compare')",
        &format!("t.pick('Decision Preview', '{PREVIEW}', 'Compare two Forks')"),
    ])
}

/// Routes on which the two Forks run, and then are complete.
fn set_fork_routes(stub: &Stub) -> TestResult {
    stub.on(
        &format!("POST /v1/decision-previews/{PREVIEW}/ensembles"),
        [example("ensemble-admitted")?],
    );
    let (status, forking) = ensemble("ensemble-forking")?;
    let (complete_status, complete) = ensemble("ensemble-complete")?;
    stub.on(
        &format!("GET /v1/ensembles/{ENSEMBLE}"),
        [
            Reply::Answer(status, forking),
            Reply::Answer(complete_status, complete),
        ],
    );
    stub.on(
        &format!("GET /v1/timelines/{ORDINARY}/events"),
        [fork_events(1.0)?],
    );
    stub.on(
        &format!("GET /v1/timelines/{ADVERSARIAL}/events"),
        [fork_events(-1.0)?],
    );
    Ok(())
}

/// The request the page sends for two Forks of three Ticks after one action.
fn expected_request() -> Value {
    let set = |value_micro: i64| {
        json!([{
            "ordinal": 0, "effective_tick": 2, "target_entity_id": SOCIETY,
            "field": "signal_a", "operation": "set", "value_micro": value_micro,
        }])
    };
    json!({
        "parent_cut": { "timeline_id": TIMELINE, "seq": 1 },
        "horizon_ticks": 3,
        "profile_id": "deterministic-local-v1",
        "conditions": [
            { "label": "Ordinary", "condition": "ordinary", "interventions": set(250_000) },
            { "label": "Adversarial", "condition": "adversarial", "interventions": set(-750_000) },
        ],
        "measures": [],
    })
}

#[test]
fn two_forks_are_asked_for_and_compared_tick_by_tick() -> TestResult {
    let stub = Stub::start()?;
    set_fork_routes(&stub)?;
    let mut page = comparing(&stub)?;
    let browser = &mut page.browser;
    browser.run(&[
        ASK,
        &format!("t.sees('Comparison {ENSEMBLE} was accepted.', 'Compare two Forks')"),
        "t.sees('Area values by Tick (simulated)')",
        "t.sees('The factual Timeline has no area values.')",
        "t.sees('Tick 1: simulated action, Event 1')",
        "t.sees('Fork comparisons')",
    ])?;
    let sent = stub.seen(&format!("POST /v1/decision-previews/{PREVIEW}/ensembles"));
    assert_eq!(
        serde_json::from_str::<Value>(&sent[0].body)?,
        expected_request()
    );
    let read = stub.seen(&format!("GET /v1/timelines/{ORDINARY}/events"));
    assert!(read[0].path.contains("from_seq=2&"), "{}", read[0].path);
    browser.holds("document.querySelector('.compared .state-line [data-state=forking]') !== null")?;
    values_are_drawn(browser)?;
    browser.run(&[
        "t.click('Read comparison again')",
        "t.until(() => document.querySelector('.compared .state-line [data-state=complete]'), \
         'the end')",
        "t.sees('Area values by Tick (simulated)')",
        "void (window.worlds = [...document.querySelectorAll('.world')])",
        "t.click('Author')",
    ])?;
    browser.holds(
        "window.worlds.length === 2 && \
         window.worlds.every((each) => each.childElementCount === 0)",
    )?;
    browser.assert_clean(&page.url);
    Ok(())
}

/// The table, the two stages and what a chosen area says.
fn values_are_drawn(browser: &mut Browser) -> TestResult {
    let rows = "[...document.querySelectorAll('.compared table tr')].slice(1)\
                .map((row) => [...row.children].map((cell) => cell.textContent).join(' '))\
                .join('|')";
    browser.holds(&format!(
        "{rows} === '2 0.25 0 0 -0.25 0 0|3 0.25 0.125 0 -0.25 -0.125 0|\
         4 0.25 0.125 0.09375 -0.25 -0.125 -0.09375'"
    ))?;
    browser.run(&["t.fill('Tick of the Forks', '2')"])?;
    let area = |condition: &str, area: &str| {
        format!("document.querySelector('.world[data-condition={condition}] [data-area={area}]')")
    };
    for (condition, id, label) in [
        ("ordinary", "area_b", "Area B, +0.13, simulated"),
        ("adversarial", "area_a", "Area A, -0.25, simulated"),
    ] {
        browser.holds(&format!(
            "{}.getAttribute('aria-label') === '{label}'",
            area(condition, id)
        ))?;
    }
    browser.holds("t.text().includes('Simulated world at Tick 3 of 4.')")?;
    // Nothing is proposed from a Fork.
    browser.holds("document.querySelector('.world button') === null")?;
    browser.run(&[
        &format!(
            "void {}.dispatchEvent(new MouseEvent('click'))",
            area("adversarial", "area_b")
        ),
        "t.sees('Adversarial Fork, Area B: -0.125 (simulated).')",
    ])
}

#[test]
fn what_stops_a_comparison_is_said() -> TestResult {
    let stub = Stub::start()?;
    let mut page = comparing(&stub)?;
    let browser = &mut page.browser;
    let previews = format!("GET /v1/decision-previews/{PREVIEW}");
    let asked = format!("POST /v1/decision-previews/{PREVIEW}/ensembles");
    let (status, committed) = response("decision-preview-committed")?;
    stub.on(&previews, [Reply::Answer(status, committed.clone())]);
    browser.run(&[ASK, "t.sees('Submit a simulated action on Stage first.')"])?;
    let mut with_timeline = committed;
    with_timeline["factual_timeline_id"] = json!(TIMELINE);
    stub.on(&previews, [Reply::Answer(status, with_timeline)]);

    let room = format!("GET /v1/scenario-rooms/{ROOM}/revisions/2");
    let (status, mut alone) = response("scenario-room-get")?;
    alone["descriptor"]["participants"] = json!([]);
    stub.on(
        &room,
        [Reply::Answer(status, alone), example("scenario-room-get")?],
    );
    browser.run(&[ASK, "t.sees('needs exactly one society participant.')"])?;
    browser.run(&[
        "t.fill('Ordinary: Area A value', '', 'Compare two Forks')",
        ASK,
        "t.sees('Set at least one area value of the Ordinary Fork.')",
        "t.fill('Ordinary: Area C value', '0.5', 'Compare two Forks')",
    ])?;
    assert!(stub.seen(&asked).is_empty());

    stub.on(&asked, [example("fork-incompatible-profile")?]);
    browser.run(&[
        ASK,
        "t.sees('(code: incompatible-profile)', 'Compare two Forks')",
    ])?;
    let sent = stub.seen(&asked);
    assert!(
        sent[0].body.contains(r#""field":"signal_c""#),
        "{}",
        sent[0].body
    );

    // One Fork failed before it had a Timeline, and the other's Timeline cannot be read.
    stub.on(&asked, [example("ensemble-admitted")?]);
    let (status, mut stopped) = ensemble("ensemble-incomplete")?;
    stopped["forks"][1]["timeline_id"] = Value::Null;
    stopped["forks"][1]["state"] = json!("failed");
    stub.on(
        &format!("GET /v1/ensembles/{ENSEMBLE}"),
        [Reply::Answer(status, stopped)],
    );
    browser.run(&[
        ASK,
        "t.sees('The Ordinary Fork could not be read.')",
        "t.sees('The Adversarial Fork has no Timeline, so it has no values.')",
        "t.sees('It failed.')",
    ])?;
    browser.holds("document.querySelector('.compared table') === null")?;
    browser.assert_clean(&page.url);
    Ok(())
}

/// Evidence with two more pages, a reaction of the factual Timeline and unlisted inputs.
fn paged_evidence() -> TestResult<Reply> {
    let (status, mut evidence) = response("evidence-partial-forks")?;
    evidence["next_cursor"] = json!("c1");
    evidence["knowledge_next_cursor"] = json!("k1");
    let reactions = evidence["reactions"].as_array_mut().ok_or("reactions")?;
    let mut factual = reactions[0].clone();
    factual["fork_ordinal"] = Value::Null;
    factual["tick"] = Value::Null;
    factual["inputs"] = Value::Null;
    factual["inputs_total"] = Value::Null;
    reactions[1]["inputs_total"] = json!(3);
    reactions[1]["inputs"] = json!([{ "kind": "other", "class": "fixed-policy" }]);
    reactions.push(factual);
    Ok(Reply::Answer(status, evidence))
}

#[test]
fn the_evidence_of_a_preview_and_of_its_forks_is_shown() -> TestResult {
    let stub = Stub::start()?;
    set_fork_routes(&stub)?;
    let route = format!("GET /v1/decision-previews/{PREVIEW}/evidence");
    stub.on(
        &route,
        [
            example("evidence-preview-not-ready")?,
            example("evidence-preview-only")?,
            paged_evidence()?,
        ],
    );
    let mut page = comparing(&stub)?;
    let browser = &mut page.browser;
    browser.run(&[
        ASK,
        "t.sees('Area values by Tick (simulated)')",
        "t.click('Inspect')",
        &format!("t.pick('Decision Preview', '{PREVIEW}')"),
        "t.sees('(code: preview-not-ready)')",
        "t.click('Read evidence')",
        "t.sees('Replay claim: exact')",
        "t.sees('society-area-a')",
    ])?;
    browser.holds("!t.text().includes('Forks (simulated)')")?;
    browser.run(&[
        &format!("t.pick('Forks of', '{ENSEMBLE}')"),
        "t.sees('a change you made: signal_a set to 0.25 from Tick 1 (reason: what if)')",
        "t.sees('Read another input (fixed-policy)')",
        "t.sees('2 more inputs are not listed.')",
        "t.sees('Factual Timeline: society.signal.area_a')",
        "t.sees('What it read is not recorded.')",
        "t.sees('writes society.signal.area_b; reads society.signal.area_a; \
         was given Events 4 to 4')",
        "t.sees('Forks (simulated)')",
        "t.click('Next reactions')",
        "t.sees('Next knowledge')",
        "t.click('Next knowledge')",
        "t.sees('What each area knew')",
    ])?;
    browser.holds("document.activeElement.dataset.list === 'knowledge'")?;
    let read = stub.seen(&route);
    let paths: Vec<&str> = read
        .iter()
        .filter_map(|each| each.path.split_once("/evidence"))
        .map(|(_, query)| query)
        .collect();
    let forks = format!("?ensemble_id={ENSEMBLE}");
    assert_eq!(
        paths,
        [
            String::new(),
            String::new(),
            forks.clone(),
            format!("{forks}&cursor=c1"),
            format!("{forks}&cursor=c1&knowledge_cursor=k1"),
        ]
    );
    browser.assert_clean(&page.url);
    Ok(())
}
