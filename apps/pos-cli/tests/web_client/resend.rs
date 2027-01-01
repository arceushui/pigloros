//! What the client sends again and what it never does, and the erasure an export shows,
//! against the stand-in Gateway.

use serde_json::json;

use super::{
    answers::{author, example, opened, response, set_routes, signed_in, Reply, Stub, OPTION_SPEC},
    cdp::Browser,
    rules::EXPORT,
    TestResult,
};

const UNSUPPORTED: &str = "This browser will not send that same request again.";
const NOT_SENT: &str = "Not sent: the Gateway already refused this same request";
const PREFERENCES: &str = "POST /v1/preferences";
const UNSETTLED: &str = "document.querySelectorAll('#unsettled li').length";
const SAVE_PREFERENCE: &str = "t.click('Save Preference', 'Preference')";
const MAKE_EXPORT: &str = "t.click('Make the export', 'Export your data')";
const TICK_COPIES: &str =
    "document.querySelectorAll('form[aria-label=\"Export your data\"] input')[3].click()";
const ERASED: &str = "Data was erased. The copies shown here were dropped and read again.";

/// Wait for `words` in the form named `form`.
fn sees(words: &str, form: &str) -> String {
    format!("t.sees('{words}', '{form}')")
}

/// Fill the `Preference` form with one weight.
fn weigh(browser: &mut Browser, weight: &str) -> TestResult {
    browser.run(&[
        "t.row('Preference', 'weight', 0, 'dimension', 'nature')",
        &format!("t.row('Preference', 'weight', 0, 'weight', '{weight}')"),
    ])
}

#[test]
fn a_request_refused_as_an_unsupported_version_is_not_sent_again() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let made = "POST /v1/me/exports";
    stub.on(made, [example("export-unsupported-version")?]);
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;

    // A read is a request too.
    author(browser)?;
    let option_spec = format!("GET /v1/option-specs/{OPTION_SPEC}/revisions/1");
    stub.on(&option_spec, [example("export-unsupported-version")?]);
    let check = format!("t.click('Check OptionSpec {OPTION_SPEC} revision 1')");
    browser.run(&[
        &check,
        &format!("t.sees('{UNSUPPORTED}')"),
        &check,
        &format!("t.sees('{NOT_SENT}')"),
    ])?;
    assert_eq!(stub.seen(&option_spec).len(), 1);

    browser.run(&[
        "t.click('Finish')",
        TICK_COPIES,
        MAKE_EXPORT,
        &sees(UNSUPPORTED, "Export your data"),
        MAKE_EXPORT,
        &sees(NOT_SENT, "Export your data"),
    ])?;
    // A page loaded again still knows what was refused.
    browser.reload_by("location.reload()")?;
    browser.run(&[
        "t.sees('Local mode')",
        "t.click('Finish')",
        TICK_COPIES,
        MAKE_EXPORT,
        &sees(NOT_SENT, "Export your data"),
    ])?;
    assert_eq!(stub.seen(made).len(), 1);
    browser.holds(&format!("{UNSETTLED} === 0"))?;
    // Without the Events the body differs, so this is another request.
    browser.run(&[
        "document.querySelector('form[aria-label=\"Export your data\"] input').click()",
        MAKE_EXPORT,
        &sees(UNSUPPORTED, "Export your data"),
    ])?;
    assert_eq!(stub.seen(made).len(), 2);
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn an_unsettled_request_refused_as_an_unsupported_version_has_no_retry() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    stub.on(
        PREFERENCES,
        [Reply::Lost, example("export-unsupported-version")?],
    );
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    weigh(browser, "0.8")?;
    browser.run(&[
        SAVE_PREFERENCE,
        &sees("Outcome unknown", "Preference"),
        "t.click('Retry: Save a Preference')",
        "t.sees('There is nothing to retry. It is kept here until you discard it.')",
    ])?;
    browser.holds("document.querySelector('#unsettled [data-focus^=\"retry:\"]') === null")?;
    browser.run(&[SAVE_PREFERENCE, &sees(NOT_SENT, "Preference")])?;
    browser.holds(&format!("{UNSETTLED} === 1"))?;
    assert_eq!(stub.seen(PREFERENCES).len(), 2);
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_request_refused_for_now_keeps_its_key_against_another() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    stub.on(
        PREFERENCES,
        [example("export-build-busy")?, example("preference-create")?],
    );
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    weigh(browser, "0.8")?;
    browser.run(&[
        SAVE_PREFERENCE,
        &sees("(code: resource-limit-exceeded)", "Preference"),
    ])?;
    weigh(browser, "0.5")?;
    browser.run(&[
        SAVE_PREFERENCE,
        &sees("Waiting for an earlier request", "Preference"),
        &sees("This one was not sent.", "Preference"),
    ])?;
    assert_eq!(stub.seen(PREFERENCES).len(), 1);
    weigh(browser, "0.8")?;
    browser.run(&[SAVE_PREFERENCE, &sees("Saved as revision 1", "Preference")])?;
    let sent = stub.seen(PREFERENCES);
    assert_eq!(sent.len(), 2);
    assert_eq!((&sent[1].key, &sent[1].body), (&sent[0].key, &sent[0].body));
    browser.holds(&format!("{UNSETTLED} === 0"))?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn only_a_settled_or_unsent_request_is_replaced() -> TestResult {
    let stub = Stub::start()?;
    let mut page = opened(&stub)?;
    let browser = &mut page.browser;
    browser.holds(
        r"(async () => {
            const { createRequests } = await import('/requests.js');
            const { createStore } = await import('/things.js');
            const store = createStore('piglor.person.replaced');
            const spec = (body) => ({ op: 'createPreference', method: 'POST', path: '/v1/preferences', body });
            const refusal = (status, code, retryable) => ({ ok: false, status, problem: { code, retryable } });
            const later = refusal(429, 'resource-limit-exceeded', true);
            const unsent = refusal(502, 'gateway-not-reached', true);
            const never = refusal(400, 'invalid-request', false);
            const answers = [later, unsent, never, never, unsent, never];
            const send = async () => answers.shift();
            const requests = createRequests({ store, send, settled: () => {}, changed: () => {} });
            const retry = () => requests.retry(requests.all()[0].key);
            // Refused for now, and then a retry that does not reach the Gateway.
            await requests.submit(spec('a'), 'a');
            await retry();
            const blocked = await requests.submit(spec('b'), 'b');
            // A retry refused for good settles it.
            await retry();
            const replaced = await requests.submit(spec('b'), 'b');
            // A first try that never reached the Gateway may be replaced too.
            await requests.submit(spec('c'), 'c');
            const past = await requests.submit(spec('d'), 'd');
            const left = requests.all().length;
            store.forget();
            return blocked.state === 'blocked' && replaced.state === 'refused' &&
                past.state === 'refused' && left === 0 && answers.length === 0;
        })()",
    )?;
    browser.assert_clean(&page.url);
    Ok(())
}

/// The contract's signed export, read at the redaction generation `generation`.
fn export_at(generation: u64) -> TestResult<Reply> {
    let (status, mut export) = response("export-signed")?;
    export["generation"] = json!(generation);
    Ok(Reply::Answer(status, export))
}

#[test]
fn an_export_that_names_a_higher_redaction_generation_drops_every_copy() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let read = format!("GET /v1/me/exports/{EXPORT}");
    stub.on("POST /v1/me/exports", [example("export-admitted")?]);
    stub.on(&read, [export_at(0)?]);
    stub.on(PREFERENCES, [Reply::Lost]);
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    weigh(browser, "0.8")?;
    browser.run(&[
        SAVE_PREFERENCE,
        &sees("Outcome unknown", "Preference"),
        "t.click('Finish')",
        TICK_COPIES,
        MAKE_EXPORT,
        "t.sees('The export manifest is signed.')",
    ])?;
    browser.holds(&format!("{UNSETTLED} === 1"))?;
    let contexts = stub.seen("GET /v1/authoring-context").len();

    // The list of things sees it.
    stub.on(&read, [export_at(1)?]);
    browser.run(&[
        &format!("t.click('Check export {EXPORT}')"),
        &format!("t.sees('{ERASED}')"),
    ])?;
    browser.holds(&format!("{UNSETTLED} === 0"))?;
    assert_eq!(stub.seen("GET /v1/authoring-context").len(), contexts + 1);

    // So does a view.
    stub.on(&read, [export_at(2)?]);
    browser.run(&[&format!("t.pick('Show export', '{EXPORT}')")])?;
    stub.wait_for("GET /v1/authoring-context", contexts + 2)?;
    browser.assert_clean(&page.url);
    Ok(())
}
