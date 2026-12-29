//! Headless browser verification of the 2D Web Workbench curated starter-world gallery,
//! cross-language RFC 8949 section 4.2.1 CBOR + BLAKE3 parity, provenance and calibration
//! disclosure, fail-closed binding, and Air-Gapped Gateway v1 commit.

use piglor_gateway::mode_profile::GatewayModeProfileIdV1;
use serde_json::{json, Value};

use super::{
    answers::{example, opened, response, set_routes, signed_in, Reply, Stub},
    cdp::Browser,
    committed_client, in_air_gapped_namespace, Host, TestResult, Web,
};

const EXPECTED_GALLERY: [(&str, &str); 4] = [
    (
        "housing-zoning-reform",
        "f6a2881281d0862b6bedd9e0129a6c26acbeb6dc012d76a1fb88ff8106fef365",
    ),
    (
        "town-resource-price-shock",
        "3297b5685ac1f6e19e5c5f7f8e5e7fc3d5ac26c78bb3aea16e1d968572afd91a",
    ),
    (
        "civic-trust-misinformation",
        "453320a565beb880a59367b98b93cb478d80a1fd09d7e7af4be4eb1ca31bd5c3",
    ),
    (
        "community-rule-change",
        "92b75fa39793683ecee987dc2dc76063ef52592fe7ac10222c183cc60ab08366",
    ),
];

fn rust_blake3_vectors() -> Vec<(usize, String)> {
    [0_usize, 3, 64, 1024, 1025, 3000]
        .into_iter()
        .map(|len| {
            let input: Vec<u8> = (0..len)
                .map(|idx| u8::try_from(idx % 251).unwrap_or(0))
                .collect();
            (len, blake3::hash(&input).to_hex().to_string())
        })
        .collect()
}

#[test]
fn starter_world_js_cbor_blake3_and_strict_parser_match_rust_oracles() -> TestResult {
    let stub = Stub::start()?;
    let mut page = opened(&stub)?;
    let browser = &mut page.browser;

    let vectors = serde_json::to_string(&rust_blake3_vectors())?;
    browser.holds(&format!(
        r"(async () => {{
            const {{ blake3Hex }} = await import('/starter-worlds/blake3.js');
            for (const [len, expected] of {vectors}) {{
                const bytes = new Uint8Array(len);
                for (let i = 0; i < len; i += 1) bytes[i] = i % 251;
                if (blake3Hex(bytes) !== expected) return false;
            }}
            return true;
        }})()"
    ))?;

    let expected_gallery = serde_json::to_string(&EXPECTED_GALLERY)?;
    browser.holds(&format!(
        r#"(async () => {{
            const {{ encodeCanonicalCbor, parseStrictJson, templateBodyDigest }} =
                await import('/starter-worlds/cbor.js');
            const {{ listGallery, parseAndVerifyTemplate, MAX_TEMPLATE_BYTES }} =
                await import('/starter-worlds/templates.js');
            const raw = '{{"aa":1,"z":-1,"b":[0,24,256,65536,9007199254740991,-9007199254740991,true,false,null]}}';
            const parsed = parseStrictJson(raw);
            const hex = [...encodeCanonicalCbor(parsed)].map((b) => b.toString(16).padStart(2, '0')).join('');
            if (hex !== 'a36162890018181901001a000100001b001fffffffffffff3b001ffffffffffffef5f4f6617a2062616101') return false;
            if (templateBodyDigest(parsed) !== '8dd98d13563f3fbecca2c223d4f12ce4c2bc2550c6c02f1112d61461195612ea') return false;
            const badCases = ['1.5', '1.0', '1e2', '-0', '-0.0', '9007199254740992', '-9007199254740992', '{{"a":1,"a":2}}', '['.repeat(17) + ']'.repeat(17)];
            for (const bad of badCases) {{
                let rejected = false;
                try {{ parseStrictJson(bad); }} catch {{ rejected = true; }}
                if (!rejected) return false;
            }}
            parseStrictJson('['.repeat(16) + ']'.repeat(16));
            const gallery = listGallery();
            const expected = {expected_gallery};
            if (gallery.length !== expected.length) return false;
            for (let i = 0; i < expected.length; i += 1) {{
                if (gallery[i].template_id !== expected[i][0] || gallery[i].template_digest !== expected[i][1]) return false;
            }}
            const exact = gallery[0].rawJson + ' '.repeat(MAX_TEMPLATE_BYTES - new TextEncoder().encode(gallery[0].rawJson).length);
            parseAndVerifyTemplate(exact);
            let overRejected = false;
            try {{ parseAndVerifyTemplate(exact + ' '); }} catch (e) {{ overRejected = e.code === 'template-too-large'; }}
            let tamperRejected = false;
            try {{ parseAndVerifyTemplate(gallery[0].rawJson.replace(expected[0][1], '0'.repeat(64))); }} catch (e) {{ tamperRejected = e.code === 'template-digest-mismatch'; }}
            return overRejected && tamperRejected;
        }})()"#
    ))?;

    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn starter_world_gallery_prefills_forms_and_commits_via_gateway_v1() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;

    browser.run(&[
        "t.sees('Curated starter worlds')",
        "t.sees('starter-template')",
        "t.sees('Starter templates never author calibration claims.')",
        "t.sees('f6a2881281d0862b6bedd9e0129a6c26acbeb6dc012d76a1fb88ff8106fef365')",
        "t.pick('Starter world', 'Local Housing and Transit Zoning Reform')",
        "t.click('Load starter world')",
        "t.sees('Nothing has been saved yet')",
    ])?;

    // Loading a starter world pre-fills forms only and sends zero Gateway writes.
    assert!(stub.seen("POST /v1/scenario-rooms").is_empty());
    assert!(stub.seen("POST /v1/preferences").is_empty());
    assert!(stub.seen("POST /v1/option-specs").is_empty());

    // Saving each pre-filled form commits strictly via Gateway v1 routes.
    browser.run(&[
        "t.click('Save Scenario Room', 'Scenario Room')",
        "t.sees('Saved as revision 1', 'Scenario Room')",
        "t.click('Save Preference', 'Preference')",
        "t.sees('Saved as revision 1', 'Preference')",
        "t.click('Save OptionSpec', 'OptionSpec')",
        "t.sees('Saved as revision 1', 'OptionSpec')",
    ])?;

    let room_req: Value = serde_json::from_str(&stub.seen("POST /v1/scenario-rooms")[0].body)?;
    assert_eq!(
        room_req["descriptor"]["plugins"].as_array().map(Vec::len),
        Some(4)
    );
    assert_eq!(
        room_req["descriptor"]["privacy_export_ref"],
        json!("01JC0GATEWAYW90C0NSENT0002")
    );
    let pref_req: Value = serde_json::from_str(&stub.seen("POST /v1/preferences")[0].body)?;
    assert_eq!(pref_req["weights"].as_array().map(Vec::len), Some(3));
    let opt_req: Value = serde_json::from_str(&stub.seen("POST /v1/option-specs")[0].body)?;
    assert_eq!(opt_req["options"].as_array().map(Vec::len), Some(3));

    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn starter_world_gallery_fails_closed_when_host_context_is_incomplete() -> TestResult {
    let stub = Stub::start()?;
    set_routes(&stub)?;
    stub.on(
        "GET /v1/authoring-context",
        [example("authoring-context-air-gapped")?],
    );
    let mut page = signed_in(&stub)?;
    let browser = &mut page.browser;

    browser.run(&[
        "t.click('Load starter world')",
        "t.sees('missing-governance-record')",
    ])?;
    assert!(stub.seen("POST /v1/scenario-rooms").is_empty());

    let (status, mut session) = response("session-local")?;
    session["consents"] = json!([]);
    stub.on("GET /v1/session", [Reply::Answer(status, session)]);
    stub.on(
        "GET /v1/authoring-context",
        [example("authoring-context-local")?],
    );
    browser.reload_by("location.reload()")?;
    browser.run(&[
        "t.sees('Curated starter worlds')",
        "t.click('Load starter world')",
        "t.sees('missing-consent')",
    ])?;
    assert!(stub.seen("POST /v1/scenario-rooms").is_empty());

    browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn starter_world_gallery_commits_scenario_room_in_air_gapped_mode() -> TestResult {
    in_air_gapped_namespace(
        "starter_worlds::starter_world_gallery_commits_scenario_room_in_air_gapped_mode",
        || {
            let client = committed_client();
            let host = Host::start(GatewayModeProfileIdV1::AirGapped, &client)?;
            let web = Web::start(&client, host.gateway.address)?;
            let url = format!("http://localhost:{}/", web.port);
            let directory = tempfile::tempdir()?;

            let mut browser = Browser::start(directory.path())?;
            browser.open(&url)?;
            browser.run(&[
                &format!("t.fill('Your id', '{}')", host.person),
                "t.click('Sign in')",
                "t.sees('Air-Gapped mode')",
                "t.pick('Starter world', 'Town Energy and Resource Price Shock')",
                "t.sees('3297b5685ac1f6e19e5c5f7f8e5e7fc3d5ac26c78bb3aea16e1d968572afd91a')",
                "t.click('Load starter world')",
                "t.sees('Nothing has been saved yet')",
                "t.click('Save Scenario Room', 'Scenario Room')",
                "t.sees('Saved as revision 1', 'Scenario Room')",
                "t.sees('Committed', 'Scenario Room')",
            ])?;
            browser.assert_clean(&url);
            assert!(host
                .gateway
                .take()
                .contains(&"POST /v1/scenario-rooms".to_owned()));
            Ok(())
        },
    )
}
