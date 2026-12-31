//! The committed client against a stand-in Gateway that answers from the contract's examples.
//!
//! `pos web` serves the client, so that a test sees what a real host cannot give yet: a lost
//! answer, a computed Decision Preview, and the refusals a retry can meet.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
    },
    thread,
    time::Duration,
};

use serde_json::{json, Value};

use super::{cdp::Browser, committed_client, TestResult, Web};

const EXAMPLES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/gateway/v1/examples"
);
const PROBLEMS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/gateway/v1/problem-types.json"
);
pub(super) const ACTOR: &str = "01JC0GATEWAYF1XTVREACT0R00";
pub(super) const ROOM: &str = "01JC0GATEWAYW9R00M00000001";
pub(super) const PREFERENCE: &str = "01JC0GATEWAYW9PREF0000001A";
pub(super) const OPTION_SPEC: &str = "01JC0GATEWAYW9QPT10N00001A";
pub(super) const PREVIEW: &str = "01JC0GATEWAYW90PREV1EW0001";
pub(super) const ERASURE: &str = "01JC0GATEWAYW90ERASVRE0001";
pub(super) const TIMELINE: &str = "6FFDPG8WFNNFDV2SX5Z8HQK76P";
/// A label that would run if any part of the client read server text as HTML.
const HOSTILE: &str = "<img src=x onerror=\"window.injected = true\">";

#[derive(Clone)]
pub(super) enum Reply {
    Answer(u16, Value),
    /// The connection closes with no answer.
    Lost,
    /// Nothing is answered until the test releases the stand-in; then comes this answer.
    Held(u16, Value),
    /// Nothing is answered until the stand-in is released; then the connection closes.
    Silent,
}

#[derive(Clone)]
pub(super) struct Received {
    route: String,
    /// The path with its query.
    pub(super) path: String,
    pub(super) key: String,
    pub(super) body: String,
}

/// The stand-in Gateway: the replies of each route, and what it was asked.
#[derive(Default)]
struct State {
    routes: Mutex<BTreeMap<String, VecDeque<Reply>>>,
    seen: Mutex<Vec<Received>>,
    released: Mutex<bool>,
    release: Condvar,
    closed: AtomicBool,
}

pub(super) struct Stub {
    pub(super) address: SocketAddr,
    state: Arc<State>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Stub {
    pub(super) fn start() -> TestResult<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?;
        let state = Arc::new(State::default());
        let serving = Arc::clone(&state);
        thread::spawn(move || {
            for stream in listener.incoming().map_while(Result::ok) {
                if serving.closed.load(Ordering::SeqCst) {
                    break;
                }
                let state = Arc::clone(&serving);
                // A failed connection is seen by the test as a call that got no answer.
                thread::spawn(move || drop(serve(&stream, &state)));
            }
        });
        Ok(Self { address, state })
    }

    /// Answer `route` with `replies` in turn, then with the last of them for good.
    pub(super) fn on<const N: usize>(&self, route: &str, replies: [Reply; N]) {
        locked(&self.state.routes).insert(route.to_owned(), replies.into());
    }

    pub(super) fn seen(&self, route: &str) -> Vec<Received> {
        let seen = locked(&self.state.seen);
        seen.iter()
            .filter(|each| each.route == route)
            .cloned()
            .collect()
    }

    /// Wait until `route` was asked `count` times.
    pub(super) fn wait_for(&self, route: &str, count: usize) -> TestResult {
        for _ in 0..1200 {
            if self.seen(route).len() >= count {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(50));
        }
        Err(format!("{route} was not asked {count} times").into())
    }

    /// Answer what is held and close what is silent, from now on without a wait.
    pub(super) fn release(&self) {
        *locked(&self.state.released) = true;
        self.state.release.notify_all();
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.release();
        self.state.closed.store(true, Ordering::SeqCst);
        // Wakes the thread that accepts, so that it sees the stand-in is closed.
        drop(TcpStream::connect(self.address));
    }
}

/// Release what `stub` holds, and wait until the page has read every answer it asked for.
pub(super) fn release(stub: &Stub, browser: &mut Browser) -> TestResult {
    stub.release();
    browser.run(&["t.until(() => t.idle(), 'every answer')"])
}

/// Read the one request of `stream` and answer it.
fn serve(stream: &TcpStream, state: &State) -> TestResult {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut words = line.split(' ');
    let method = words.next().ok_or("a method")?;
    let path = words.next().ok_or("a path")?.to_owned();
    let route = format!("{method} {}", path.split('?').next().unwrap_or_default());
    let mut key = String::new();
    let mut length = 0_usize;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header)?;
        let Some((name, value)) = header.trim_end().split_once(':') else {
            break;
        };
        if name.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse()?;
        } else if name.eq_ignore_ascii_case("idempotency-key") {
            value.trim().clone_into(&mut key);
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let body = String::from_utf8(body)?;
    let reply = next_reply(state, &route)?;
    locked(&state.seen).push(Received {
        route,
        path,
        key,
        body,
    });
    if matches!(reply, Reply::Held(..) | Reply::Silent) {
        let released = locked(&state.released);
        drop(state.release.wait_while(released, |released| !*released));
    }
    if let Reply::Answer(status, answer) | Reply::Held(status, answer) = reply {
        let text = answer.to_string();
        let kind = if status < 400 {
            "application/json"
        } else {
            "application/problem+json"
        };
        let mut writer = stream;
        write!(
            writer,
            "HTTP/1.1 {status} Answer\r\nContent-Type: {kind}\r\nCache-Control: no-store\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )?;
    }
    Ok(())
}

fn next_reply(state: &State, route: &str) -> TestResult<Reply> {
    let mut routes = locked(&state.routes);
    let reply = routes.get_mut(route).and_then(|queue| {
        if queue.len() > 1 {
            queue.pop_front()
        } else {
            queue.front().cloned()
        }
    });
    drop(routes);
    reply.map_or_else(|| example("not-found-or-unavailable"), Ok)
}

/// The response of the contract's example `name`.
pub(super) fn example(name: &str) -> TestResult<Reply> {
    let (status, body) = response(name)?;
    Ok(Reply::Answer(status, body))
}

pub(super) fn response(name: &str) -> TestResult<(u16, Value)> {
    let text = fs::read(format!("{EXAMPLES}/{name}.json"))?;
    let mut example: Value = serde_json::from_slice(&text)?;
    let status = example["response"]["status"]
        .as_u64()
        .ok_or("an example status")?;
    Ok((u16::try_from(status)?, example["response"]["body"].take()))
}

/// The operations the committed client's manifest lists.
fn operations() -> TestResult<Value> {
    let text = fs::read(committed_client().join("manifest.json"))?;
    let mut manifest: Value = serde_json::from_slice(&text)?;
    Ok(manifest["operations"].take())
}

/// Answer the Session, with the client's grants and two consents, and the authoring context
/// as a host in `mode` does: `local` or `air-gapped`.
pub(super) fn set_session_routes(stub: &Stub, mode: &str) -> TestResult {
    let (status, mut session) = response(&format!("session-{mode}"))?;
    session["grants"] = operations()?;
    session["consents"] = json!([
        { "consent_ref": "01JC0GATEWAYW90C0NSENT0001", "state": "granted", "export_permitted": false },
        { "consent_ref": "01JC0GATEWAYW90C0NSENT0002", "state": "granted", "export_permitted": true },
    ]);
    stub.on("GET /v1/session", [Reply::Answer(status, session)]);
    let (status, mut context) = response(&format!("authoring-context-{mode}"))?;
    // The Air-Gapped example names no record, and a room without one is not a valid request.
    context["governance_record_id"] = json!("01JC0GATEWAYW90G0VERNANCE1");
    stub.on(
        "GET /v1/authoring-context",
        [Reply::Answer(status, context)],
    );
    Ok(())
}

/// The routes of a host on which everything part of the client does succeeds.
pub(super) fn set_routes(stub: &Stub) -> TestResult {
    set_session_routes(stub, "local")?;
    stub.on(
        "POST /v1/scenario-rooms",
        [example("scenario-room-create")?],
    );
    // The example preview names revision 2 of the room.
    for revision in [1, 2] {
        stub.on(
            &format!("GET /v1/scenario-rooms/{ROOM}/revisions/{revision}"),
            [example("scenario-room-get")?],
        );
    }
    stub.on("POST /v1/preferences", [example("preference-create")?]);
    stub.on(
        &format!("GET /v1/preferences/{PREFERENCE}/revisions/1"),
        [example("preference-get")?],
    );
    stub.on("POST /v1/option-specs", [example("option-spec-create")?]);
    let (status, mut options) = response("option-spec-get")?;
    options["options"][0]["label"] = json!(HOSTILE);
    stub.on(
        &format!("GET /v1/option-specs/{OPTION_SPEC}/revisions/1"),
        [Reply::Answer(status, options)],
    );
    set_preview_routes(stub)
}

fn set_preview_routes(stub: &Stub) -> TestResult {
    stub.on(
        "POST /v1/decision-previews",
        [example("decision-preview-admitted")?],
    );
    let (status, mut preview) = response("decision-preview-committed")?;
    preview["factual_timeline_id"] = json!(TIMELINE);
    stub.on(
        &format!("GET /v1/decision-previews/{PREVIEW}"),
        [Reply::Answer(status, preview)],
    );
    let (status, mut events) = response("pagination-first-page")?;
    events["next_from_seq"] = Value::Null;
    events["next_cursor"] = Value::Null;
    stub.on(
        &format!("GET /v1/timelines/{TIMELINE}/events"),
        [Reply::Answer(status, events)],
    );
    stub.on(
        &format!("GET /v1/timelines/{TIMELINE}/projection"),
        [example("projection-empty")?],
    );
    Ok(())
}

/// A browser signed in to the client over `stub`, with the address of the client.
pub(super) struct Page {
    pub(super) browser: Browser,
    pub(super) url: String,
    _web: Web,
    directory: tempfile::TempDir,
}

impl Page {
    /// The folder the browser saves downloads into.
    pub(super) fn downloads(&self) -> &Path {
        self.directory.path()
    }
}

pub(super) fn signed_in(stub: &Stub) -> TestResult<Page> {
    signed_in_at(stub.address, ACTOR, "Local mode")
}

/// A browser on the client over the Gateway at `address`, signed in as `person`, which shows
/// `badge`.
pub(super) fn signed_in_at(address: SocketAddr, person: &str, badge: &str) -> TestResult<Page> {
    let mut page = opened_at(address)?;
    page.browser.run(&[
        &format!("t.fill('Your id', '{person}')"),
        "t.click('Sign in')",
        &format!("t.sees('{badge}')"),
    ])?;
    Ok(page)
}

/// A browser on the client over `stub`, where nobody has signed in.
pub(super) fn opened(stub: &Stub) -> TestResult<Page> {
    opened_at(stub.address)
}

fn opened_at(address: SocketAddr) -> TestResult<Page> {
    let web = Web::start(&committed_client(), address)?;
    let url = format!("http://localhost:{}/", web.port);
    let directory = tempfile::tempdir()?;
    let mut browser = Browser::start(directory.path())?;
    browser.open(&url)?;
    Ok(Page {
        browser,
        url,
        _web: web,
        directory,
    })
}

/// Save one Scenario Room, Preference and `OptionSpec`.
pub(super) fn author(browser: &mut Browser) -> TestResult {
    browser.run(&[
        "t.click('Save Scenario Room', 'Scenario Room')",
        "t.sees('Saved as revision 1', 'Scenario Room')",
        "t.row('Preference', 'weight', 0, 'dimension', 'nature')",
        "t.row('Preference', 'weight', 0, 'weight', '0.8')",
        "t.click('Save Preference', 'Preference')",
        "t.sees('Saved as revision 1', 'Preference')",
        "t.row('OptionSpec', 'option', 0, 'key', 'coast')",
        "t.row('OptionSpec', 'option', 0, 'label', 'Move to the coast')",
        "t.row('OptionSpec', 'option', 1, 'key', 'city')",
        "t.row('OptionSpec', 'option', 1, 'label', 'Stay in the city')",
        "t.click('Save OptionSpec', 'OptionSpec')",
        "t.sees('Saved as revision 1', 'OptionSpec')",
    ])
}

/// Ask for a preview and see it, with its factual Timeline.
pub(super) fn preview(browser: &mut Browser) -> TestResult {
    browser.run(&[
        "t.click('Stage')",
        "t.pick('Scenario Room', 'revision', 'Ask for a Decision Preview')",
        "t.pick('Preference', 'revision', 'Ask for a Decision Preview')",
        "t.pick('OptionSpec', 'revision', 'Ask for a Decision Preview')",
        "t.click('Ask for a preview')",
        "t.sees('was accepted.', 'Ask for a Decision Preview')",
        "t.sees('Recommended option: coast')",
        "t.sees('Projected up to Event')",
    ])?;
    for state in ["admitted", "committed", "projected"] {
        browser.holds(&format!(
            "document.querySelector('.badge[data-state={state}]') !== null"
        ))?;
    }
    Ok(())
}

pub(super) fn fill_action(browser: &mut Browser, x: &str) -> TestResult {
    browser.run(&[
        &format!("t.fill('X, in metres per second', '{x}')"),
        "t.fill('Z, in metres per second', '0.25')",
        "t.fill('Catalogue version', '1')",
        "t.fill('World Tick', '3')",
        "t.click('Submit simulated action')",
    ])
}

#[test]
fn a_lost_answer_is_retried_with_the_same_key_and_commits_once() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let actions = format!("POST /v1/decision-previews/{PREVIEW}/actions");
    stub.on(
        &actions,
        [Reply::Lost, example("simulated-action-committed")?],
    );
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    author(browser)?;
    preview(browser)?;

    fill_action(browser, "1")?;
    browser.run(&[
        "t.sees('Outcome unknown', 'Propose a simulated action')",
        "t.sees('Unsettled requests')",
    ])?;
    // Another action may not overtake the one whose outcome is unknown.
    fill_action(browser, "2")?;
    browser.run(&["t.sees('Waiting for an earlier request', 'Propose a simulated action')"])?;
    assert_eq!(stub.seen(&actions).len(), 1);

    // The key and the body outlive the page.
    browser.reload_by("location.reload()")?;
    browser.run(&[
        "t.sees('Unsettled requests')",
        "t.click('Retry: Submit a simulated action')",
        "t.sees('Submit a simulated action: the Gateway answered.')",
    ])?;
    browser.holds("!t.text().includes('Unsettled requests')")?;
    let sent = stub.seen(&actions);
    assert_eq!(sent.len(), 2);
    assert!(!sent[0].key.is_empty());
    assert_eq!(sent[0].key, sent[1].key);
    assert_eq!(sent[0].body, sent[1].body);
    // The parameters are numbers with a fraction, as the Gateway's contract has them.
    assert!(
        sent[0].body.contains(r#""params":[1.0,0.25]"#),
        "{}",
        sent[0].body
    );
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn refusals_keep_or_drop_a_stored_request_by_what_they_prove() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    // A first try that can never succeed, then one that may work later.
    stub.on(
        "POST /v1/preferences",
        [
            example("preference-weight-out-of-range")?,
            example("erasure-unserved")?,
        ],
    );
    // A lost answer, then a refusal of the retry.
    stub.on(
        "POST /v1/option-specs",
        [Reply::Lost, example("preference-incompatible-profile")?],
    );
    stub.on("POST /v1/me/erasures", [example("erasure-admitted")?]);
    let (status, mut erasure) = response("erasure-submitted")?;
    erasure["acknowledgements"] = json!({
        "required": 1,
        "positive": 1,
        "classes": [{ "class": "client-cache-signal", "required": 1, "positive": 1 }],
    });
    stub.on(
        &format!("GET /v1/me/erasures/{ERASURE}"),
        [Reply::Answer(status, erasure)],
    );
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    let unsettled = "document.querySelectorAll('#unsettled li').length";

    browser.run(&[
        "t.row('Preference', 'weight', 0, 'dimension', 'nature')",
        "t.row('Preference', 'weight', 0, 'weight', '0.8')",
        "t.click('Save Preference', 'Preference')",
        "t.sees('(code: invalid-request)', 'Preference')",
    ])?;
    browser.holds(&format!("{unsettled} === 0"))?;
    browser.run(&[
        "t.click('Save Preference', 'Preference')",
        "t.sees('(code: temporarily-unavailable)', 'Preference')",
    ])?;
    browser.holds(&format!("{unsettled} === 1"))?;

    browser.run(&[
        "t.row('OptionSpec', 'option', 0, 'key', 'coast')",
        "t.row('OptionSpec', 'option', 0, 'label', 'Move to the coast')",
        "t.click('Save OptionSpec', 'OptionSpec')",
        "t.sees('Outcome unknown', 'OptionSpec')",
        "t.click('Retry: Save an OptionSpec')",
        "t.sees('(code: incompatible-profile)')",
        "t.sees('That answer is about the retry. It says nothing about the first try.')",
    ])?;
    browser.holds("!t.text().includes('Nothing was changed')")?;
    // The refused retry says nothing about the lost first try.
    browser.holds(&format!("{unsettled} === 2"))?;
    browser.run(&["t.click('Discard: Save an OptionSpec')"])?;
    browser.holds(&format!("{unsettled} === 1"))?;

    // Asking for an erasure drops every other stored body; the signal that a copy is stale
    // makes the client read everything again.
    browser.run(&[
        "t.click('Finish')",
        "document.querySelector('form[aria-label=\"Erase your data\"] input').click()",
        "t.click('Request erasure', 'Erase your data')",
        "t.sees('Data was erased.')",
        "t.sees('Holders that confirmed: 1 of 1.')",
    ])?;
    browser.holds(&format!("{unsettled} === 0"))?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn server_text_stays_text_and_every_state_and_code_has_words() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    author(browser)?;
    browser.run(&[
        &format!("t.click('Check OptionSpec {OPTION_SPEC} revision 1')"),
        "t.sees('<img src=x')",
    ])?;
    browser.holds("document.querySelector('img') === null && window.injected === undefined")?;

    let registry: Value = serde_json::from_slice(&fs::read(PROBLEMS)?)?;
    let mut codes: BTreeSet<&str> = registry["problem_types"]
        .as_array()
        .ok_or("the problem registry")?
        .iter()
        .filter_map(|entry| entry["code"].as_str())
        .collect();
    // The two the web server answers by itself.
    codes.extend(["gateway-not-reached", "gateway-outcome-unknown"]);
    let codes = serde_json::to_string(&codes)?;
    browser.holds(&format!(
        "import('/states.js').then(({{ PROBLEMS }}) => {codes}.every((code) => Object.hasOwn(PROBLEMS, code)))"
    ))?;
    // A permission the manifest lists and no feature names would be missed in silence.
    let listed = operations()?;
    browser.holds(&format!(
        "import('/states.js').then(({{ FEATURES }}) => \
         JSON.stringify(FEATURES.flatMap((each) => each[1]).sort()) === JSON.stringify({listed}.sort()))"
    ))?;
    browser.holds(
        "import('/states.js').then(({ STATES }) => \
         new Set(['submitted','admitted','committed','projected','complete','degraded']\
         .map((state) => STATES[state][1])).size === 6)",
    )?;
    stage_draws_numbers(browser)?;
    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_consent_that_was_taken_back_shows_it_at_once() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let (status, mut session) = response("session-local")?;
    session["consents"] = json!([
        { "consent_ref": "01JC0GATEWAYW90C0NSENT0001", "state": "granted", "export_permitted": false },
    ]);
    // The Session cannot be read again, so only the receipt tells the new state.
    stub.on(
        "GET /v1/session",
        [Reply::Answer(status, session), example("erasure-unserved")?],
    );
    stub.on(
        "POST /v1/me/consent-revocations",
        [example("consent-revocation-recorded")?],
    );
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;
    browser.run(&[
        "t.click('Finish')",
        "t.click('Take back consent 01JC0GATEWAYW90C0NSENT0001')",
        "t.click('Take it back', 'Take back this consent')",
        "t.sees('Tick the box first.', 'Take back this consent')",
        "document.querySelector('form[aria-label=\"Take back this consent\"] input').click()",
        "t.click('Take it back', 'Take back this consent')",
        "t.sees('Consent 01JC0GATEWAYW90C0NSENT0001 was taken back.')",
        "t.sees('Consent 01JC0GATEWAYW90C0NSENT0001: taken back, does not allow export.')",
    ])?;
    browser
        .holds("document.querySelector('form[aria-label=\"Take back this consent\"]') === null")?;
    browser.assert_clean(&page.url);
    Ok(())
}

/// The world stage, given values that no published contract gives yet.
fn stage_draws_numbers(browser: &mut Browser) -> TestResult {
    browser.run(&["(async () => { \
            const { mount } = await import('/viewport/world-viewport.js'); \
            const place = document.body.appendChild(document.createElement('div')); \
            window.picked = []; \
            const stage = mount(place, { \
                onSelectEntity: (id) => window.picked.push(id), \
                onProposeAction: () => window.picked.push('action'), \
            }); \
            stage.show({ tick: 2, maxTick: 4, links: [['a', 'b']], areas: [ \
                { id: 'a', label: 'Area A', value: 0.5 }, \
                { id: 'b', label: 'Area B', value: -0.25 }, \
            ] }); \
            window.stage = place; \
            const area = place.querySelector('[data-area=a]'); \
            area.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); \
            place.querySelector('button').click(); \
        })()"])?;
    browser.holds(
        "window.stage.querySelector('[data-area=a]').getAttribute('aria-label') \
         === 'Area A, +0.50, simulated'",
    )?;
    browser.holds(
        "window.stage.querySelector('[data-area=b]').getAttribute('aria-label') \
         === 'Area B, -0.25, simulated'",
    )?;
    // Half of the scale up is 30 of the bar's 60, and a quarter down is 15.
    browser.holds(
        "window.stage.querySelector('[data-area=a] .bar').getAttribute('height') === '30'",
    )?;
    browser.holds(
        "window.stage.querySelector('[data-area=b] .bar').getAttribute('height') === '15'",
    )?;
    browser.holds("window.picked.join() === 'a,action'")?;
    // An area keeps the focus whatever its id holds.
    browser.run(&["(async () => { \
            const { mount } = await import('/viewport/world-viewport.js'); \
            const place = document.body.appendChild(document.createElement('div')); \
            const stage = mount(place, { onSelectEntity() {}, onProposeAction() {} }); \
            const frame = { tick: 0, maxTick: 0, links: [], \
                areas: [{ id: 'a\"b', label: 'Odd', value: null }] }; \
            stage.show(frame); \
            place.querySelector('[data-area]').focus(); \
            stage.show(frame); \
        })()"])?;
    browser.holds("document.activeElement.dataset.area === 'a\"b'")
}
