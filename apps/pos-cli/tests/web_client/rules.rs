//! What the client must do about erasure, lost answers, stored bodies, later pages and the
//! keyboard, against the stand-in Gateway.

use serde_json::{json, Value};

use super::{
    answers::{
        author, example, fill_action, opened, preview, release, response, set_routes, signed_in,
        Reply, Stub, ACTOR, ERASURE, OPTION_SPEC, PREVIEW, ROOM, TIMELINE,
    },
    cdp::Browser,
    TestResult,
};

pub(super) const EXPORT: &str = "01JC0GATEWAYW90EXP0RT00001";
const UNSETTLED: &str = "document.querySelectorAll('#unsettled li').length";

/// Ask for an erasure under Finish.
pub(super) const ERASE: [&str; 4] = [
    "t.click('Finish')",
    "t.sees('Anything still waiting to be sent again is thrown away.')",
    "document.querySelector('form[aria-label=\"Erase your data\"] input').click()",
    "t.click('Request erasure', 'Erase your data')",
];

/// Save an `OptionSpec` under Author, on a host that does not answer it.
const LOSE_OPTION_SPEC: [&str; 5] = [
    "t.click('Author')",
    "t.row('OptionSpec', 'option', 0, 'key', 'sea')",
    "t.row('OptionSpec', 'option', 0, 'label', 'Sail')",
    "t.click('Save OptionSpec', 'OptionSpec')",
    "t.sees('Outcome unknown', 'OptionSpec')",
];

/// An erasure at `generation` with `positive` client caches told.
pub(super) fn erasure_read(generation: u64, positive: u64) -> TestResult<Reply> {
    let (status, mut erasure) = response("erasure-submitted")?;
    erasure["redaction_generation"] = json!(generation);
    erasure["acknowledgements"] = json!({
        "required": 1,
        "positive": positive,
        "classes": [{ "class": "client-cache-signal", "required": 1, "positive": positive }],
    });
    Ok(Reply::Answer(status, erasure))
}

/// The answer of a host put back to an older copy.
fn refused() -> Reply {
    Reply::Answer(
        503,
        json!({
            "type": "urn:pigloros:gateway:v1:problem:erasure-repeat-required",
            "status": 503,
            "code": "erasure-repeat-required",
            "retryable": false,
        }),
    )
}

/// The host's settings at the redaction generation `generation`.
fn context_at(generation: u64) -> TestResult<Reply> {
    let (status, mut context) = response("authoring-context-local")?;
    context["redaction_generation"] = json!(generation);
    Ok(Reply::Answer(status, context))
}

/// Require the element that has the focus to read `words`.
fn focus_is_on(browser: &mut Browser, words: &str) -> TestResult {
    browser.holds(&format!(
        "document.activeElement.textContent === {}",
        Value::from(words)
    ))
}

#[test]
fn a_host_put_back_offers_only_the_erasure() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let (status, mut session) = response("session-local")?;
    session["grants"] = json!([]);
    let not_reached = Reply::Answer(
        502,
        json!({ "status": 502, "code": "gateway-not-reached", "retryable": true }),
    );
    stub.on(
        "GET /v1/session",
        [
            refused(),
            refused(),
            not_reached,
            Reply::Answer(status, session),
        ],
    );
    stub.on("POST /v1/me/erasures", [example("erasure-admitted")?]);
    stub.on(
        &format!("GET /v1/me/erasures/{ERASURE}"),
        [erasure_read(0, 0)?],
    );
    let mut page = opened(&stub)?;
    let browser = &mut page.browser;
    browser.run(&[
        &format!("t.fill('Your id', '{ACTOR}')"),
        "t.click('Sign in')",
        "t.sees('An erasure has to be requested again')",
    ])?;
    browser.holds("document.querySelector('#views').offsetParent === null")?;
    // The Gateway has not checked the id, so it is not kept.
    browser.holds(
        "sessionStorage.getItem('piglor.id') === null && \
         localStorage.getItem('piglor.remembered') === null",
    )?;
    browser.run(&[
        "document.querySelector('form[aria-label=\"Erase your data\"] input').click()",
        "t.click('Request erasure', 'Erase your data')",
        "t.sees('Holders that confirmed: 0 of 1.')",
        "t.click('Sign in again')",
        "t.sees('The host still asks for the erasure.')",
        "t.click('Sign in again')",
        "t.sees('The Gateway was not reached.')",
    ])?;
    // A sign-in that failed says why, and nothing overwrites that.
    browser.holds("!t.text().includes('The host still asks')")?;
    browser.run(&["t.click('Sign in again')", "t.sees('Local mode')"])?;
    browser.holds("document.querySelector('#views').offsetParent !== null")?;
    assert_eq!(stub.seen("POST /v1/me/erasures").len(), 1);
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn an_erasure_drops_every_copy_and_reads_again() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let status = format!("GET /v1/me/erasures/{ERASURE}");
    stub.on("POST /v1/me/erasures", [example("erasure-admitted")?]);
    stub.on(&status, [erasure_read(0, 0)?]);
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    author(browser)?;
    let check = format!("t.click('Check OptionSpec {OPTION_SPEC} revision 1')");
    let shown = "document.body.textContent.includes('<img src=x')";
    browser.run(&ERASE)?;
    browser.run(&[
        "t.sees('was accepted.', 'Erase your data')",
        &check,
        "t.sees('<img src=x')",
    ])?;
    stub.on("POST /v1/option-specs", [Reply::Lost]);
    browser.run(&LOSE_OPTION_SPEC)?;
    browser.holds(&format!("{UNSETTLED} === 1"))?;

    // The redaction generation rose: a `Check` in the list of things is enough to see it.
    let contexts = stub.seen("GET /v1/authoring-context").len();
    let sessions = stub.seen("GET /v1/session").len();
    stub.on(&status, [erasure_read(1, 0)?]);
    browser.run(&[
        &format!("t.click('Check erasure request {ERASURE}')"),
        "t.sees('Data was erased. The copies shown here were dropped and read again.')",
    ])?;
    browser.holds(&format!("!{shown}"))?;
    browser.holds(&format!("{UNSETTLED} === 0"))?;
    assert_eq!(stub.seen("GET /v1/authoring-context").len(), contexts + 1);
    assert_eq!(stub.seen("GET /v1/session").len(), sessions + 1);

    // The client cache signal alone, while the Gateway is slow to answer what is read again:
    // nothing that was held is shown meanwhile.
    browser.run(&[&check, "t.sees('<img src=x')"])?;
    browser.run(&LOSE_OPTION_SPEC)?;
    browser.holds(&format!("{UNSETTLED} === 1"))?;
    stub.on(&status, [erasure_read(1, 1)?]);
    stub.on("GET /v1/session", [Reply::Silent]);
    browser.run(&[
        "t.click('Finish')",
        &format!("t.pick('Show erasure', '{ERASURE}')"),
        "t.sees('Data was erased. Reading again…')",
    ])?;
    browser.holds(&format!("!{shown}"))?;
    browser.holds(&format!("{UNSETTLED} === 0"))?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_retried_erasure_drops_every_other_body_first() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    stub.on(
        "POST /v1/me/erasures",
        [example("erasure-unserved")?, Reply::Silent],
    );
    stub.on("POST /v1/preferences", [Reply::Lost]);
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    browser.run(&ERASE)?;
    browser.run(&[
        "t.sees('(code: temporarily-unavailable)', 'Erase your data')",
        "t.click('Author')",
        "t.row('Preference', 'weight', 0, 'dimension', 'nature')",
        "t.row('Preference', 'weight', 0, 'weight', '0.8')",
        "t.click('Save Preference', 'Preference')",
        "t.sees('Outcome unknown', 'Preference')",
    ])?;
    browser.holds(&format!("{UNSETTLED} === 2"))?;
    // The erasure is still on its way, and the other body is gone already.
    browser.run(&[
        "t.click('Retry: Request an erasure')",
        &format!("t.until(() => {UNSETTLED} === 1, 'one request')"),
    ])?;
    browser.holds("!Object.values(localStorage).join().includes('/v1/preferences')")?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn unread_host_settings_are_said_and_can_be_read_again() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    stub.on(
        "GET /v1/authoring-context",
        [
            Reply::Lost,
            Reply::Lost,
            Reply::Silent,
            example("authoring-context-local")?,
        ],
    );
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    let unread = "The settings of this host could not be read";
    let again = "Read the host's settings again";
    browser.run(&[
        &format!("t.sees('{unread}')"),
        "t.sees('The governance record of this host is not known yet.')",
    ])?;
    browser.holds("!t.text().includes('named no governance record')")?;
    browser.run(&[
        "t.click('Stage')",
        &format!("t.sees('{unread}', 'Propose a simulated action')"),
    ])?;
    browser.holds("!t.text().includes('names no world body')")?;
    // A second failure leaves the focus on the new button that reads again.
    browser.run(&[
        "void (window.old = document.querySelector('.context-failure button'))",
        &format!("t.press(\"{again}\")"),
        "t.until(() => !window.old.isConnected, 'the view drawn again')",
    ])?;
    focus_is_on(browser, again)?;
    // Pressed twice: the first answer arrives last, and does not undo what the second brought.
    browser.run(&[&format!("t.press(\"{again}\")")])?;
    stub.wait_for("GET /v1/authoring-context", 3)?;
    browser.run(&[
        &format!("t.press(\"{again}\")"),
        &format!("t.until(() => !t.text().includes('{unread}'), 'the settings')"),
    ])?;
    release(&stub, browser)?;
    browser.holds(&format!("!t.text().includes('{unread}')"))?;
    focus_is_on(browser, "Stage")?;
    browser.run(&[
        "t.click('Author')",
        "t.sees('Governance record of this host:')",
    ])?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_room_is_not_saved_without_a_governance_record() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let (status, mut context) = response("authoring-context-local")?;
    context["governance_record_id"] = Value::Null;
    stub.on(
        "GET /v1/authoring-context",
        [Reply::Answer(status, context)],
    );
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    browser.run(&[
        "t.sees('This host named no governance record, so a room cannot be saved.')",
        "t.click('Save Scenario Room', 'Scenario Room')",
        "t.sees('cannot be saved without the governance record', 'Scenario Room')",
    ])?;
    assert_eq!(stub.seen("POST /v1/scenario-rooms").len(), 0);
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn the_keyboard_keeps_its_place() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    stub.on("POST /v1/preferences", [Reply::Lost]);
    stub.on("POST /v1/option-specs", [Reply::Lost]);
    stub.on(
        "POST /v1/me/consent-revocations",
        [example("consent-revocation-recorded")?],
    );
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    browser.run(&["t.press('Remove participant')"])?;
    focus_is_on(browser, "Add participant")?;
    // The button that removes nothing takes the focus.
    browser.run(&["t.press('Forget me')"])?;
    focus_is_on(browser, "Keep my list")?;
    browser.run(&["t.press('Keep my list')"])?;
    focus_is_on(browser, "Forget me")?;

    browser.run(&[
        "t.row('Preference', 'weight', 0, 'dimension', 'nature')",
        "t.row('Preference', 'weight', 0, 'weight', '0.8')",
        "t.press('Save Preference', 'Preference')",
        "t.sees('Outcome unknown', 'Preference')",
    ])?;
    focus_is_on(browser, "Save Preference")?;
    browser.run(&[
        "t.row('OptionSpec', 'option', 0, 'key', 'sea')",
        "t.row('OptionSpec', 'option', 0, 'label', 'Sail')",
        "t.click('Save OptionSpec', 'OptionSpec')",
        "t.sees('Outcome unknown', 'OptionSpec')",
        "t.press('Retry: Save a Preference')",
        "t.until(() => document.querySelector('#announce .state-line') !== null && \
         !t.text().includes('Submitted'), 'the answer')",
    ])?;
    focus_is_on(browser, "Retry: Save a Preference")?;
    browser.run(&["t.press('Discard: Save a Preference')"])?;
    focus_is_on(browser, "Unsettled requests")?;
    browser.run(&["t.press('Discard: Save an OptionSpec')"])?;
    focus_is_on(browser, "Your things")?;

    browser.run(&[
        "t.click('Finish')",
        "t.press('Take back consent 01JC0GATEWAYW90C0NSENT0001')",
    ])?;
    browser.holds(
        "document.activeElement === \
         document.querySelector('form[aria-label=\"Take back this consent\"] input')",
    )?;
    browser.run(&[
        "document.activeElement.click()",
        "t.press('Take it back', 'Take back this consent')",
        "t.sees('was taken back.')",
    ])?;
    browser.holds("document.activeElement.textContent.includes('was taken back.')")?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn later_pages_of_events_and_of_an_export_are_read() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let events = format!("GET /v1/timelines/{TIMELINE}/events");
    let (status, mut first) = response("pagination-first-page")?;
    let mut second = first.clone();
    second["next_cursor"] = Value::Null;
    second["next_from_seq"] = Value::Null;
    second["events"][0]["seq"] = json!(2);
    first["next_from_seq"] = json!(2);
    stub.on(
        &events,
        [Reply::Answer(status, first), Reply::Answer(status, second)],
    );
    let export = format!("GET /v1/me/exports/{EXPORT}");
    // The second page starts at member 3, so its places are not the members' numbers.
    let (status, mut later) = response("export-ensemble")?;
    later["members"][0]["index"] = json!(3);
    later["members"][1]["index"] = json!(4);
    later["availability"] = json!({
        "state": "partial",
        "withheld": [{ "member": "/members/1/digest", "reason": "deleted" }],
    });
    stub.on("POST /v1/me/exports", [example("export-admitted")?]);
    stub.on(
        &export,
        [
            example("export-page-with-cursor")?,
            Reply::Answer(status, later),
        ],
    );
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    author(browser)?;
    preview(browser)?;
    browser.run(&["t.sees('2 Events')"])?;
    let read = stub.seen(&events);
    assert!(read.iter().any(|each| each.path.contains("from_seq=2&")));

    browser.run(&[
        "t.click('Finish')",
        "document.querySelector('form[aria-label=\"Export your data\"] \
         label:last-of-type input').click()",
        "t.click('Make the export', 'Export your data')",
        "t.sees('nothing removed')",
        "t.press('Next members')",
        "t.sees('Requests and results of Forks')",
        "t.sees('some views redacted')",
        "t.sees('Export member 4: erased')",
    ])?;
    browser.holds("document.activeElement.tagName === 'TABLE'")?;
    let read = stub.seen(&export);
    assert!(read.iter().any(|each| each.path.contains("cursor=e1.")));
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_degraded_or_failed_preview_and_an_erased_timeline_say_so() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let (status, mut degraded) = response("decision-preview-degraded")?;
    degraded["factual_timeline_id"] = json!(TIMELINE);
    stub.on(
        &format!("GET /v1/decision-previews/{PREVIEW}"),
        [
            Reply::Answer(status, degraded),
            example("decision-preview-failed")?,
        ],
    );
    stub.on("POST /v1/me/erasures", [example("erasure-admitted")?]);
    stub.on(
        &format!("GET /v1/me/erasures/{ERASURE}"),
        [example("erasure-partial-failure")?],
    );
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    author(browser)?;
    browser.run(&[
        "t.click('Stage')",
        "t.pick('Scenario Room', 'revision', 'Ask for a Decision Preview')",
        "t.pick('Preference', 'revision', 'Ask for a Decision Preview')",
        "t.pick('OptionSpec', 'revision', 'Ask for a Decision Preview')",
        "t.click('Ask for a preview')",
        "t.sees('The Recommendation: erased')",
        "t.sees('Calibration Report: not available: no prediction has been resolved yet.')",
        // The Timeline is listed only once the preview's read goes on to it, and reading the
        // preview again before that would leave it out.
        &format!("t.sees('Factual Timeline {TIMELINE}')"),
    ])?;
    browser.holds("document.querySelector('.preview .badge[data-state=degraded]') !== null")?;
    browser.run(&[
        "t.click('Read again')",
        "t.sees('It failed. Something it was made from was erased.')",
    ])?;

    // The Timeline is marked, and its id stays in the list.
    stub.on(
        &format!("GET /v1/timelines/{TIMELINE}/events"),
        [example("client-cache-frozen-timeline-deleted")?],
    );
    browser.run(&[
        &format!("t.click('Check Timeline {TIMELINE}')"),
        &format!("t.sees('{TIMELINE} (deleted)')"),
    ])?;
    browser.run(&ERASE)?;
    browser.run(&[
        "t.sees('Copies held by apps like this one: 1 of 1')",
        "t.sees('Event contents: 0 of 1')",
        "t.sees('Always kept: public records')",
        &format!("t.sees('{TIMELINE} (deleted)')"),
    ])?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn an_old_body_is_removed_before_anyone_signs_in() -> TestResult {
    let stub = Stub::start()?;
    let mut page = opened(&stub)?;
    let browser = &mut page.browser;
    let key = format!("piglor.person.{}", "0".repeat(64));
    browser.run(&[&format!(
        "localStorage.setItem('{key}', JSON.stringify({{ things: [], unsettled: [\
         {{ key: 'old', madeAt: Date.now() - 24 * 60 * 60 * 1000, body: 'private' }},\
         {{ key: 'new', madeAt: Date.now() - 23 * 60 * 60 * 1000, body: 'recent' }}] }}))"
    )])?;
    browser.reload_by("location.reload()")?;
    browser.run(&["t.sees('Sign in')"])?;
    browser.holds(&format!(
        "JSON.parse(localStorage.getItem('{key}')).unsettled.map((each) => each.key).join() \
         === 'new'"
    ))?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn another_tab_cannot_replace_a_request_that_is_on_its_way() -> TestResult {
    let stub = Stub::start()?;
    let mut page = opened(&stub)?;
    let browser = &mut page.browser;
    // Two instances over one store are two tabs: each knows only its own requests in flight.
    browser.holds(
        r"(async () => {
            const { createRequests } = await import('/requests.js');
            const { createStore } = await import('/things.js');
            const store = createStore('piglor.person.tabs');
            const spec = (body) => ({ op: 'createPreference', method: 'POST', path: '/v1/preferences', body });
            const tab = (send) => createRequests({ store, send, settled: () => {}, changed: () => {} });
            const never = () => new Promise(() => {});
            const later = async () => ({ ok: false, status: 429, problem: { code: 'resource-limit-exceeded', retryable: true } });
            const other = tab(later);
            // A first try on its way.
            tab(never).submit(spec('a'), 'a');
            const first = await other.submit(spec('b'), 'b');
            const [kept] = other.all();
            store.forget();
            // A retry on its way, of a request that was refused for now.
            await other.submit(spec('c'), 'c');
            tab(never).retry(other.all()[0].key);
            const second = await other.submit(spec('d'), 'd');
            const held = other.all()[0].body;
            store.forget();
            return first.state === 'blocked' && kept.body === 'a' && second.state === 'blocked' && held === 'c';
        })()",
    )?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn leaving_the_stage_unmounts_it() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    browser.run(&[
        "t.click('Stage')",
        "t.sees('World stage (simulated)')",
        "t.sees('Ask whoever runs this host for this number.')",
        "void (window.world = document.querySelector('.world'))",
    ])?;
    browser.holds("window.world.childElementCount > 0")?;
    browser.run(&["t.click('Author')"])?;
    browser.holds("window.world.childElementCount === 0")?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_host_put_back_shows_nothing_but_the_erasure() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let (status, session) = response("session-local")?;
    stub.on(
        "GET /v1/session",
        [refused(), Reply::Answer(status, session)],
    );
    stub.on(
        "POST /v1/me/erasures",
        [Reply::Lost, example("erasure-admitted")?],
    );
    stub.on(
        &format!("GET /v1/me/erasures/{ERASURE}"),
        [erasure_read(0, 1)?],
    );
    let mut page = opened(&stub)?;
    let browser = &mut page.browser;
    // A thing and a request from before the host was put back.
    browser.run(&[&format!(
        "import('/things.js').then(async ({{ storageKey }}) => localStorage.setItem(\
         await storageKey('{ACTOR}'), JSON.stringify({{ \
         things: [{{ kind: 'room', id: 'r', revision: 1, madeAt: Date.now(), mark: null }}], \
         unsettled: [{{ key: 'k', op: 'createPreference', method: 'POST', path: '/v1/preferences', \
         body: '{{}}', label: 'Save a Preference', madeAt: Date.now(), tries: 1 }}] }})))"
    )])?;
    browser.run(&[
        &format!("t.fill('Your id', '{ACTOR}')"),
        "t.click('Sign in')",
        "t.sees('An erasure has to be requested again')",
    ])?;
    let listed = "document.querySelector('#things').childElementCount";
    browser.holds(&format!("{listed} === 0 && {UNSETTLED} === 0"))?;
    // The erasure request whose answer was lost is offered, and may be discarded.
    browser.run(&[
        "document.querySelector('form[aria-label=\"Erase your data\"] input').click()",
        "t.click('Request erasure', 'Erase your data')",
        "t.sees('Outcome unknown', 'Erase your data')",
        "t.press('Discard: Request an erasure')",
    ])?;
    focus_is_on(browser, "An erasure has to be requested again")?;
    // The erasure has run: nothing else is read until the person signs in again.
    browser.run(&[
        "t.click('Request erasure', 'Erase your data')",
        "t.sees('Data was erased. The copies shown here were dropped and read again.')",
        "t.sees('Holders that confirmed: 1 of 1.')",
    ])?;
    browser.holds(&format!(
        "{listed} === 0 && document.querySelector('#mode').textContent.includes('not known')"
    ))?;
    assert_eq!(stub.seen("GET /v1/session").len(), 1);
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_second_rise_while_reading_again_is_read_too() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    stub.on(
        "GET /v1/authoring-context",
        [context_at(0)?, context_at(2)?],
    );
    stub.on("POST /v1/me/erasures", [example("erasure-admitted")?]);
    let status = format!("GET /v1/me/erasures/{ERASURE}");
    stub.on(&status, [erasure_read(0, 0)?]);
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    browser.run(&ERASE)?;
    browser.run(&["t.sees('Holders that confirmed: 0 of 1.')"])?;
    let contexts = stub.seen("GET /v1/authoring-context").len();
    stub.on(&status, [erasure_read(1, 0)?]);
    browser.run(&[
        &format!("t.click('Check erasure request {ERASURE}')"),
        "t.sees('Data was erased. The copies shown here were dropped and read again.')",
        "t.click('Author')",
        "t.sees('Governance record of this host:')",
    ])?;
    assert_eq!(stub.seen("GET /v1/authoring-context").len(), contexts + 2);
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn what_a_person_types_and_a_failed_read_are_handled() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    stub.on(
        &format!("GET /v1/scenario-rooms/{ROOM}/revisions/2"),
        [example("not-found-or-unavailable")?],
    );
    // Every page of the Timeline names a next one.
    let (status, mut events) = response("pagination-first-page")?;
    events["next_from_seq"] = json!(2);
    stub.on(
        &format!("GET /v1/timelines/{TIMELINE}/events"),
        [Reply::Answer(status, events)],
    );
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    for label in [
        "Tick length in milliseconds",
        "Number of Ticks",
        "Scheduler policy",
        "Intervention policy",
    ] {
        browser.run(&[&format!("t.fill('{label}', ' 7 ', 'Scenario Room')")])?;
    }
    author(browser)?;
    let sent = stub.seen("POST /v1/scenario-rooms");
    for member in [
        "tick_duration_ms",
        "max_ticks",
        "scheduler_policy",
        "intervention_policy",
    ] {
        let expected = format!("\"{member}\":7");
        assert!(sent[0].body.contains(&expected), "{}", sent[0].body);
    }
    preview(browser)?;
    browser.run(&[
        "t.sees('could not be read, so the stage has no Ticks.')",
        "t.sees('(code: not-found-or-unavailable)')",
        "t.sees('Only the first Events are shown.')",
    ])?;
    fill_action(browser, "1")?;
    browser.run(&["t.sees('The Timeline is too long to read.', 'Propose a simulated action')"])?;
    browser.holds(
        "document.querySelector('form[aria-label=\"Propose a simulated action\"] \
         .problem[role=alert]').textContent === 'The Timeline is too long to read.'",
    )?;
    browser.assert_clean(&page.url);
    Ok(())
}
