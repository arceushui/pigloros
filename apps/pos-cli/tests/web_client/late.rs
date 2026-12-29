//! An answer that arrives after a later one, or after its view was left, changes nothing.

use super::{
    answers::{
        author, example, preview, release, response, set_routes, signed_in, Reply, Stub,
        ERASURE, PREFERENCE, PREVIEW, TIMELINE,
    },
    rules::{erasure_read, ERASE, EXPORT},
    TestResult,
};
use serde_json::json;

#[test]
fn a_late_preview_does_not_replace_a_later_read() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    author(browser)?;
    preview(browser)?;
    let route = format!("GET /v1/decision-previews/{PREVIEW}");
    let (status, mut degraded) = response("decision-preview-degraded")?;
    degraded["factual_timeline_id"] = json!(TIMELINE);
    stub.on(
        &route,
        [
            Reply::Held(status, degraded),
            example("decision-preview-failed")?,
        ],
    );
    let asked = stub.seen(&route).len();
    browser.run(&["t.click('Read again')"])?;
    stub.wait_for(&route, asked + 1)?;
    browser.run(&["t.click('Read again')", "t.sees('It failed.')"])?;
    release(&stub, browser)?;
    browser.holds(
        "t.text().includes('It failed.') && !t.text().includes('The Recommendation: erased')",
    )?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_refusal_that_arrives_after_the_stage_was_left_marks_nothing() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    author(browser)?;
    preview(browser)?;
    let route = format!("GET /v1/decision-previews/{PREVIEW}");
    let (status, refusal) = response("not-found-or-unavailable")?;
    stub.on(&route, [Reply::Held(status, refusal)]);
    let asked = stub.seen(&route).len();
    browser.run(&["t.click('Read again')"])?;
    stub.wait_for(&route, asked + 1)?;
    browser.run(&["t.click('Author')"])?;
    release(&stub, browser)?;
    browser.holds("!t.text().includes('(not available)')")?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_late_revision_does_not_fill_the_form() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    author(browser)?;
    let route = format!("GET /v1/preferences/{PREFERENCE}/revisions/1");
    let (status, earlier) = response("preference-get")?;
    stub.on(&route, [Reply::Held(status, earlier)]);
    browser.run(&["t.pick('Start from', 'revision 1', 'Preference')"])?;
    stub.wait_for(&route, 1)?;
    // Another choice is made, and the person writes on.
    browser.run(&[
        "{ const source = document.querySelector('form[aria-label=\"Preference\"] select'); \
         source.value = ''; source.dispatchEvent(new Event('change')); }",
        "t.row('Preference', 'weight', 0, 'dimension', 'mine')",
    ])?;
    release(&stub, browser)?;
    browser.holds(
        "document.querySelector('form[aria-label=\"Preference\"] \
         [data-key=dimension]').value === 'mine'",
    )?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_late_export_page_does_not_replace_a_later_one() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let route = format!("GET /v1/me/exports/{EXPORT}");
    stub.on("POST /v1/me/exports", [example("export-admitted")?]);
    stub.on(&route, [example("export-ensemble")?]);
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    browser.run(&[
        "t.click('Finish')",
        "document.querySelector('form[aria-label=\"Export your data\"] \
         label:last-of-type input').click()",
        "t.click('Make the export', 'Export your data')",
        "t.sees('Requests and results of Forks')",
    ])?;
    let (status, earlier) = response("export-page-with-cursor")?;
    stub.on(
        &route,
        [Reply::Held(status, earlier), example("export-ensemble")?],
    );
    let asked = stub.seen(&route).len();
    browser.run(&["t.click('Read export again')"])?;
    stub.wait_for(&route, asked + 1)?;
    browser.run(&[
        "t.click('Read export again')",
        "t.sees('Requests and results of Forks')",
    ])?;
    release(&stub, browser)?;
    browser.holds(
        "t.text().includes('Requests and results of Forks') && !t.text().includes('3 members')",
    )?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_late_erasure_status_does_not_replace_a_later_one() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let route = format!("GET /v1/me/erasures/{ERASURE}");
    stub.on("POST /v1/me/erasures", [example("erasure-admitted")?]);
    stub.on(&route, [erasure_read(0, 0)?]);
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    browser.run(&ERASE)?;
    browser.run(&["t.sees('Holders that confirmed: 0 of 1.')"])?;
    let (status, mut earlier) = response("erasure-submitted")?;
    earlier["state"] = json!("partial-failure");
    stub.on(
        &route,
        [Reply::Held(status, earlier), erasure_read(0, 0)?],
    );
    let asked = stub.seen(&route).len();
    browser.run(&["t.click('Check erasure status')"])?;
    stub.wait_for(&route, asked + 1)?;
    browser.run(&[
        "t.click('Check erasure status')",
        "t.sees('Holders that confirmed: 0 of 1.')",
    ])?;
    release(&stub, browser)?;
    browser.holds(
        "document.querySelector('.erasure').textContent.includes('Submitted') && \
         !t.text().includes('Partial failure')",
    )?;
    browser.assert_clean(&page.url);
    Ok(())
}
