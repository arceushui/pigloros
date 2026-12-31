//! The committed client, served by `pos web` against the in-process Gateway in Local and in
//! Air-Gapped mode: sign-in, authoring, export, taking back consent, an erasure request and
//! what the browser keeps.

use std::{
    fs,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use piglor_gateway::mode_profile::GatewayModeProfileIdV1;
use serde_json::{json, Value};

use super::{cdp::Browser, committed_client, in_air_gapped_namespace, Host, TestResult, Web};

const CONTRACT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/gateway/v1");

#[test]
fn the_workbench_works_against_the_gateway_in_local_mode() -> TestResult {
    journey(GatewayModeProfileIdV1::Local, "Local mode")
}

#[test]
fn the_workbench_works_against_the_gateway_in_air_gapped_mode() -> TestResult {
    in_air_gapped_namespace(
        "journey::the_workbench_works_against_the_gateway_in_air_gapped_mode",
        || journey(GatewayModeProfileIdV1::AirGapped, "Air-Gapped mode"),
    )
}

fn journey(mode: GatewayModeProfileIdV1, badge: &str) -> TestResult {
    let client = committed_client();
    let host = Host::start(mode, &client)?;
    let web = Web::start(&client, host.gateway.address)?;
    let url = format!("http://localhost:{}/", web.port);
    let directory = tempfile::tempdir()?;

    let mut browser = Browser::start(directory.path())?;
    browser.open(&url)?;
    sign_in(&mut browser, &host.person, badge)?;
    author(&mut browser)?;
    export(&mut browser, directory.path())?;
    take_back_the_export_consent(&mut browser)?;
    request_erasure(&mut browser)?;
    browser.assert_clean(&url);
    browser.close()?;

    // A remembered person is signed in again, with the same list, until they are forgotten.
    let mut browser = Browser::start(directory.path())?;
    browser.open(&url)?;
    browser.run(&[
        "t.sees('Scenario Rooms')",
        "t.sees('Unsettled requests')",
        "t.click('Forget me')",
        "t.sees('The list cannot be rebuilt')",
    ])?;
    browser.reload_by("t.click('Yes, forget me')")?;
    browser.run(&["t.sees('Sign in')"])?;
    browser.holds("localStorage.length === 0 && sessionStorage.length === 0")?;
    browser.assert_clean(&url);

    assert_only_served_operations(&host.gateway.take())
}

fn sign_in(browser: &mut Browser, person: &str, badge: &str) -> TestResult {
    let typed = format!("t.fill('Your id', '{}')", person.to_lowercase());
    browser.run(&[
        "t.sees('Mode: not known until you sign in')",
        "t.fill('Your id', 'nope')",
        "t.click('Sign in')",
        "t.sees(\"That doesn't look like a full id.\")",
        "t.fill('Your id', '01JC0GATEWAYF1XTVREACT0R00')",
        "t.click('Sign in')",
        "t.sees(\"That isn't the id set up here.\")",
        &typed,
        "document.querySelector('input[type=checkbox]').click()",
        "t.click('Sign in')",
        &format!("t.sees('{badge}')"),
        "t.sees('Everything here is simulated.')",
        "t.sees('Your things')",
    ])?;
    // The setup document this client wrote grants everything its manifest lists.
    browser.holds("!t.text().includes(\"Some features won't work\")")?;
    // The id is kept only where the person asked for it, and never in the address.
    browser.holds(&format!(
        "localStorage.getItem('piglor.remembered') === '{person}' && !location.href.includes('{person}')"
    ))
}

fn author(browser: &mut Browser) -> TestResult {
    let ticks = "document.querySelector('form[aria-label=\"Scenario Room\"]')\
                 .querySelectorAll('input[type=text]')[1].value";
    // The earlier revision is read into the form before the form is changed again.
    let filled = format!("t.until(() => {ticks} === '600', 'the earlier revision')");
    browser.run(&[
        "t.click('Save Scenario Room', 'Scenario Room')",
        "t.sees('Saved as revision 1', 'Scenario Room')",
        "t.sees('Committed', 'Scenario Room')",
        "t.fill('Number of Ticks', '999', 'Scenario Room')",
        "t.pick('Start from', 'revision 1', 'Scenario Room')",
        &filled,
        "t.fill('Number of Ticks', '700', 'Scenario Room')",
        "t.click('Save Scenario Room', 'Scenario Room')",
        "t.sees('Saved as revision 2', 'Scenario Room')",
        // This host has no resident keys, so it stores no Preference and no OptionSpec.
        "t.row('Preference', 'weight', 0, 'dimension', 'nature')",
        "t.row('Preference', 'weight', 0, 'weight', '0.8')",
        "t.click('Save Preference', 'Preference')",
        "t.sees('(code: incompatible-profile)', 'Preference')",
        "t.row('OptionSpec', 'option', 0, 'key', 'coast')",
        "t.row('OptionSpec', 'option', 0, 'label', 'Move to the coast')",
        "t.row('OptionSpec', 'option', 1, 'key', 'city')",
        "t.row('OptionSpec', 'option', 1, 'label', 'Stay in the city')",
        "t.click('Save OptionSpec', 'OptionSpec')",
        "t.sees('(code: incompatible-profile)', 'OptionSpec')",
    ])?;
    // A refusal that cannot succeed leaves no stored body.
    browser.holds("!t.text().includes('Unsettled requests')")
}

fn export(browser: &mut Browser, downloads: &Path) -> TestResult {
    browser.run(&[
        "t.click('Finish')",
        "t.click('Make the export', 'Export your data')",
        "t.sees('Tick the box about copies first.', 'Export your data')",
        "document.querySelectorAll('form[aria-label=\"Export your data\"] input')[3].click()",
        "t.click('Make the export', 'Export your data')",
        "t.sees('was accepted.', 'Export your data')",
        "t.sees('Replay claim:')",
        "t.click('Save export')",
        "t.sees('was saved to your downloads.')",
    ])?;
    wait_for_download(downloads).map(drop)
}

/// Wait until the browser has written the whole of a saved export.
pub(super) fn wait_for_download(directory: &Path) -> TestResult<PathBuf> {
    for _ in 0..600 {
        let done = fs::read_dir(directory)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "zip")
            });
        if let Some(path) = done {
            return Ok(path);
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err("no export was downloaded".into())
}

fn take_back_the_export_consent(browser: &mut Browser) -> TestResult {
    browser.run(&[
        "[...document.querySelectorAll('.consents li')]\
         .find((each) => each.textContent.includes(', allows export'))\
         .querySelector('button').click()",
        "document.querySelector('form[aria-label=\"Take back this consent\"] input').click()",
        "t.click('Take it back', 'Take back this consent')",
        "t.sees('was taken back.')",
        "t.sees('taken back, allows export.')",
        "t.until(() => !document.querySelector('form[aria-label=\"Take back this consent\"]'), 'a closed form')",
        "t.click('Make the export', 'Export your data')",
        "t.sees('(code: revoked)', 'Export your data')",
    ])
}

fn request_erasure(browser: &mut Browser) -> TestResult {
    // This host has no erasure composition. Its answer settles nothing, so the request stays.
    browser.run(&[
        "document.querySelector('form[aria-label=\"Erase your data\"] input').click()",
        "t.click('Request erasure', 'Erase your data')",
        "t.sees('(code: temporarily-unavailable)', 'Erase your data')",
        "t.sees('Outcome unknown', 'Erase your data')",
        "t.sees('Unsettled requests')",
    ])?;
    browser.holds("document.querySelectorAll('#unsettled li').length === 1")
}

/// Require each request the Gateway saw to be an operation its published contract serves.
fn assert_only_served_operations(seen: &[String]) -> TestResult {
    assert!(!seen.is_empty());
    for request in seen {
        assert!(
            is_served(request)?,
            "{request} is not served by the contract"
        );
    }
    Ok(())
}

/// Whether the contract has `request` as an operation the Gateway serves. A draft one is not.
fn is_served(request: &str) -> TestResult<bool> {
    let document: Value = serde_json::from_slice(&fs::read(format!("{CONTRACT}/openapi.json"))?)?;
    serves(&document, request)
}

/// Whether the contract document `document` marks `request` as served.
fn serves(document: &Value, request: &str) -> TestResult<bool> {
    let paths = document["paths"]
        .as_object()
        .ok_or("the contract's paths")?;
    let (method, path) = request.split_once(' ').ok_or("a method and a path")?;
    Ok(paths.iter().any(|(template, operations)| {
        fits(template, path)
            && operations
                .get(method.to_lowercase())
                .is_some_and(|operation| operation["x-pigloros-status"] == "served")
    }))
}

#[test]
fn only_a_served_operation_of_the_contract_counts_as_served() -> TestResult {
    assert!(is_served("GET /v1/session")?);
    assert!(!is_served("DELETE /v1/session")?);
    assert!(!is_served("GET /v1/not-in-the-contract")?);
    // The contract has no draft operation now, so one is made up here.
    let document = json!({"paths": {"/v1/things/{id}": {
        "get": {"x-pigloros-status": "draft"},
    }}});
    assert!(!serves(&document, "GET /v1/things/any")?);
    Ok(())
}

/// Whether `path` is one the path `template` of the contract names.
fn fits(template: &str, path: &str) -> bool {
    template.split('/').count() == path.split('/').count()
        && template
            .split('/')
            .zip(path.split('/'))
            .all(|(part, found)| {
                if part.starts_with('{') {
                    !found.is_empty()
                } else {
                    part == found
                }
            })
}
