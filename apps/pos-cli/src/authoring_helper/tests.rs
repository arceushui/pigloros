use std::error::Error;

#[cfg(unix)]
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt as _},
    path::Path,
};

use serde_json::{json, Value as JsonValue};

use crate::starter_worlds::bind::GatewayBindingContext;

#[cfg(unix)]
use super::{
    config::load_provider_secrets,
    spend_ledger::{SpendLedger, SpendReservation, MAX_LEDGER_BYTES},
};
use super::{
    config::{
        check_hosted_policy, parse_provider_secrets, ActiveProvider, HostedDisclosureAck,
        MAX_OUTPUT_TOKENS, MAX_PROVIDER_SECRETS_BYTES,
    },
    handle_cli,
    sanitize::{sanitize_user_bytes, MAX_USER_TEXT_BYTES},
    validate::{parse_and_validate_nl_draft, MAX_MODEL_OUTPUT_BYTES},
    AuthoringError,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SESSION_LOCAL_EXAMPLE: &str =
    include_str!("../../../../contracts/gateway/v1/examples/session-local.json");
const CONTEXT_LOCAL_EXAMPLE: &str =
    include_str!("../../../../contracts/gateway/v1/examples/authoring-context-local.json");
const VALID_DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SAMPLE_CONSENT: &str = "01JC0GATEWAYW90C0NSENT0001";

fn assert_code<T>(result: Result<T, AuthoringError>, expected: &'static str) {
    assert!(result.is_err(), "expected error code {expected}, got Ok");
    if let Err(error) = result {
        assert_eq!(error.code(), expected, "unexpected error: {error}");
        assert!(error.to_string().starts_with(expected));
    }
}

fn sample_gateway_bodies() -> TestResult<(JsonValue, JsonValue)> {
    let session_env: JsonValue = serde_json::from_str(SESSION_LOCAL_EXAMPLE)?;
    let context_env: JsonValue = serde_json::from_str(CONTEXT_LOCAL_EXAMPLE)?;
    let mut session = session_env["response"]["body"].clone();
    session["consents"] = json!([{
        "consent_ref": SAMPLE_CONSENT,
        "state": "granted",
        "export_permitted": true
    }]);
    let context = context_env["response"]["body"].clone();
    Ok((session, context))
}

#[cfg(unix)]
fn private_dir() -> TestResult<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

#[cfg(unix)]
fn write_mode(path: &Path, bytes: &[u8], mode: u32) -> TestResult {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[test]
fn sanitizer_enforces_size_binary_utf8_unicode_and_html_bounds() -> TestResult {
    let exact = vec![b'a'; MAX_USER_TEXT_BYTES];
    let ok = sanitize_user_bytes(&exact, false)?;
    assert_eq!(ok.text.len(), MAX_USER_TEXT_BYTES);
    assert!(ok.warnings.is_empty());

    let over = vec![b'a'; MAX_USER_TEXT_BYTES + 1];
    assert_code(sanitize_user_bytes(&over, false), "input-too-large");
    assert_code(sanitize_user_bytes(b"   \n\t ", false), "empty-input");
    assert_code(sanitize_user_bytes(&[0xff, 0xfe], false), "invalid-utf8");

    for binary in [
        b"abc\0def".as_slice(),
        b"%PDF-1.7\n",
        b"PK\x03\x04rest",
        b"\x1f\x8b\x08",
        b"\x7fELF\x02",
        b"\x89PNG\r\n\x1a\n",
    ] {
        assert_code(sanitize_user_bytes(binary, false), "binary-input-rejected");
    }

    for carrier in [
        "ok \u{202A} bidi",
        "ok \u{202E} rlo",
        "ok \u{2066} lri",
        "ok \u{2069} pdi",
        "ok \u{E0000} tag",
        "ok \u{E007F} tag-end",
    ] {
        assert_code(
            sanitize_user_bytes(carrier.as_bytes(), false),
            "disallowed-unicode",
        );
    }

    for html in [
        "hello <script>alert(1)</script>",
        "hello <svg onload=x></svg>",
        "hello </p>",
        "hello <!-- comment -->",
        "hello <?xml version='1.0'?>",
        "<<https://evil.example>svg onload=alert(1)>",
        "<[svg](https://evil.example) onload=alert(1)>",
    ] {
        assert_code(
            sanitize_user_bytes(html.as_bytes(), false),
            "html-disallowed",
        );
    }

    // Plain comparison operators, trailing `<`, and unclosed brackets are preserved.
    let math = sanitize_user_bytes(b"if x < 5 and y > 2 [draft note <", false)?;
    assert_eq!(math.text, "if x < 5 and y > 2 [draft note <");
    assert!(math.warnings.is_empty());
    Ok(())
}

#[test]
fn sanitizer_neutralizes_all_url_forms_and_supports_strict_mode() -> TestResult {
    let cases = [
        (
            "See [policy brief](https://evil.example/p)",
            "See policy brief",
        ),
        (
            "Chart ![trust chart](https://evil.example/c.png)",
            "Chart trust chart",
        ),
        (
            "Read [local study][ref1]\n[ref1]: https://evil.example/r",
            "Read local study",
        ),
        ("Visit <https://evil.example/a> now", "Visit  now"),
        ("Click <javascript:alert(1)> here", "Click  here"),
        (
            "Bare HTTP://evil.example/x and data:text/html,hi ok",
            "Bare  and  ok",
        ),
    ];
    for (input, expected) in cases {
        let stripped = sanitize_user_bytes(input.as_bytes(), false)?;
        assert_eq!(stripped.text.trim(), expected.trim(), "input: {input}");
        assert_eq!(stripped.warnings, vec!["stripped-external-url"]);
        assert_code(
            sanitize_user_bytes(input.as_bytes(), true),
            "url-disallowed",
        );
    }
    assert_code(
        sanitize_user_bytes(b"https://evil.example/only", false),
        "empty-input",
    );
    // Unclosed link dest, multiline label, unclosed autolink, and non-link brackets.
    let edge = sanitize_user_bytes(
        b"Compare [a](unclosed and [x\ny](z) and <https://evil.example/no-end ok",
        false,
    )?;
    assert_eq!(edge.warnings, vec!["stripped-external-url"]);
    let non_link = sanitize_user_bytes(b"[note] Compare [option A] vs [option B]\n(notes)", false)?;
    assert_eq!(
        non_link.text,
        "[note] Compare [option A] vs [option B]\n(notes)"
    );
    assert!(non_link.warnings.is_empty());
    Ok(())
}

fn hosted_toml(allow_denied: bool) -> String {
    format!(
        r#"active_provider = "hosted_http"

[hosted_http]
vendor_id = "example-vendor"
endpoint_origin = "https://api.example.test:443"
model_id = "model-2026-12"
api_key = "sk-super-secret-value"
vendor_terms_digest = "{VALID_DIGEST}"
daily_spend_cap_usd_micros = 5000000
input_price_usd_micros_per_million_tokens = 2500000
output_price_usd_micros_per_million_tokens = 10000000
max_output_tokens = {MAX_OUTPUT_TOKENS}
allow_hosted_authoring_when_gateway_network_denied = {allow_denied}
"#
    )
}

#[test]
fn provider_secrets_parser_validates_all_provider_modes_and_bounds() -> TestResult {
    let default_cfg = parse_provider_secrets(b"")?;
    assert_eq!(default_cfg.active_provider, ActiveProvider::None);

    for base in [
        "http://127.0.0.1:11434/v1",
        "http://127.0.0.1",
        "http://localhost:8000",
        "http://localhost",
        "http://[::1]:8000/v1",
        "http://[::1]",
    ] {
        let raw = format!(
            "active_provider = \"local_http\"\n[local_http]\nbase_url = \"{base}\"\nmodel_id = \"local-7b\"\nmax_output_tokens = 4096\n"
        );
        let parsed = parse_provider_secrets(raw.as_bytes())?;
        assert!(matches!(
            parsed.active_provider,
            ActiveProvider::LocalHttp(_)
        ));
    }

    let hosted = parse_provider_secrets(hosted_toml(false).as_bytes())?;
    let ActiveProvider::HostedHttp(cfg) = hosted.active_provider else {
        return Err("expected HostedHttp".into());
    };
    assert_eq!(cfg.api_key(), "sk-super-secret-value");
    let debug_text = format!("{cfg:?}");
    assert!(debug_text.contains("[REDACTED]"));
    assert!(!debug_text.contains("sk-super-secret-value"));

    let mut exact_bytes = b"active_provider = \"none\"\n".to_vec();
    exact_bytes.resize(MAX_PROVIDER_SECRETS_BYTES, b' ');
    assert!(parse_provider_secrets(&exact_bytes).is_ok());
    exact_bytes.push(b' ');
    assert_code(
        parse_provider_secrets(&exact_bytes),
        "invalid-provider-config",
    );

    for bad in [
        b"\xff\xfe".as_slice(),
        b"not = [valid",
        b"unknown_key = 1",
        b"active_provider = \"other\"",
        b"active_provider = \"local_http\"",
        b"active_provider = \"hosted_http\"",
        b"active_provider = \"local_http\"\n[local_http]\nbase_url = \"https://127.0.0.1\"\nmodel_id = \"m\"\nmax_output_tokens = 1\n",
        b"active_provider = \"local_http\"\n[local_http]\nbase_url = \"http://example.com\"\nmodel_id = \"m\"\nmax_output_tokens = 1\n",
        b"active_provider = \"local_http\"\n[local_http]\nbase_url = \"http://localhost.evil.com\"\nmodel_id = \"m\"\nmax_output_tokens = 1\n",
        b"active_provider = \"local_http\"\n[local_http]\nbase_url = \"http://localhost:evil.com\"\nmodel_id = \"m\"\nmax_output_tokens = 1\n",
        b"active_provider = \"local_http\"\n[local_http]\nbase_url = \"http://localhost:\"\nmodel_id = \"m\"\nmax_output_tokens = 1\n",
        b"active_provider = \"local_http\"\n[local_http]\nbase_url = \"http://localhost:0\"\nmodel_id = \"m\"\nmax_output_tokens = 1\n",
        b"active_provider = \"local_http\"\n[local_http]\nbase_url = \"http://localhost:99999\"\nmodel_id = \"m\"\nmax_output_tokens = 1\n",
        b"active_provider = \"local_http\"\n[local_http]\nbase_url = \"http://[::1]:bad\"\nmodel_id = \"m\"\nmax_output_tokens = 1\n",
        b"active_provider = \"local_http\"\n[local_http]\nbase_url = \"http://user@127.0.0.1\"\nmodel_id = \"m\"\nmax_output_tokens = 1\n",
        b"active_provider = \"local_http\"\n[local_http]\nbase_url = \"http://127.0.0.1:8000 /v1\"\nmodel_id = \"m\"\nmax_output_tokens = 1\n",
        b"active_provider = \"local_http\"\n[local_http]\nbase_url = \"http://127.0.0.1\"\nmodel_id = \" \"\nmax_output_tokens = 1\n",
        b"active_provider = \"local_http\"\n[local_http]\nbase_url = \"http://127.0.0.1\"\nmodel_id = \"m\"\nmax_output_tokens = 0\n",
        b"active_provider = \"local_http\"\n[local_http]\nbase_url = \"http://127.0.0.1\"\nmodel_id = \"m\"\nmax_output_tokens = 32769\n",
    ] {
        assert_code(parse_provider_secrets(bad), "invalid-provider-config");
    }
    Ok(())
}

#[test]
fn provider_secrets_rejects_invalid_hosted_fields() {
    let base = hosted_toml(false);
    let portless = base.replace("https://api.example.test:443", "https://api.example.test");
    assert!(parse_provider_secrets(portless.as_bytes()).is_ok());

    for (from, to) in [
        ("example-vendor", " "),
        ("model-2026-12", " "),
        ("sk-super-secret-value", " "),
        ("https://api.example.test:443", "http://api.example.test"),
        (
            "https://api.example.test:443",
            "https://api.example.test/v1",
        ),
        (
            "https://api.example.test:443",
            "https://api.example.test?a=1",
        ),
        ("https://api.example.test:443", "https://api.example.test#f"),
        (
            "https://api.example.test:443",
            "https://user@api.example.test",
        ),
        (
            "https://api.example.test:443",
            "https://api.example.test\\x",
        ),
        ("https://api.example.test:443", "https://api.example.test "),
        ("https://api.example.test:443", "https://foo!bar"),
        ("https://api.example.test:443", "https://:443"),
        (
            "https://api.example.test:443",
            "https://api.example.test:bad",
        ),
        ("https://api.example.test:443", "https://api.example.test:0"),
        (
            "https://api.example.test:443",
            "https://api.example.test:00443",
        ),
        ("https://api.example.test:443", "https://a:1:2"),
        ("https://api.example.test:443", "https://"),
        (VALID_DIGEST, "not-hex"),
        (
            "daily_spend_cap_usd_micros = 5000000",
            "daily_spend_cap_usd_micros = 0",
        ),
        ("max_output_tokens = 32768", "max_output_tokens = 0"),
        ("max_output_tokens = 32768", "max_output_tokens = 32769"),
    ] {
        let mutated = base.replace(from, to);
        assert_code(
            parse_provider_secrets(mutated.as_bytes()),
            "invalid-provider-config",
        );
    }
}

#[test]
fn hosted_policy_enforces_closed_mode_network_and_ack() -> TestResult {
    let ActiveProvider::HostedHttp(strict_cfg) =
        parse_provider_secrets(hosted_toml(false).as_bytes())?.active_provider
    else {
        return Err("expected HostedHttp".into());
    };
    let ActiveProvider::HostedHttp(opt_in_cfg) =
        parse_provider_secrets(hosted_toml(true).as_bytes())?.active_provider
    else {
        return Err("expected HostedHttp".into());
    };
    let valid_ack = strict_cfg.disclosure();

    assert_code(
        check_hosted_policy(&opt_in_cfg, "air-gapped", "absent", Some(&valid_ack)),
        "air-gapped-hosted-refused",
    );
    assert_code(
        check_hosted_policy(
            &opt_in_cfg,
            "unknown-mode",
            "capability-granted",
            Some(&valid_ack),
        ),
        "unsupported-gateway-mode",
    );
    assert_code(
        check_hosted_policy(&strict_cfg, "local", "denied", Some(&valid_ack)),
        "gateway-network-denied",
    );
    assert_code(
        check_hosted_policy(&opt_in_cfg, "local", "absent", Some(&valid_ack)),
        "gateway-network-denied",
    );
    assert_code(
        check_hosted_policy(&opt_in_cfg, "local", "allowed", Some(&valid_ack)),
        "gateway-network-denied",
    );
    assert!(check_hosted_policy(&opt_in_cfg, "local", "denied", Some(&valid_ack)).is_ok());
    assert!(
        check_hosted_policy(&strict_cfg, "local-quickstart", "denied", Some(&valid_ack)).is_ok()
    );
    assert!(
        check_hosted_policy(&strict_cfg, "local", "capability-granted", Some(&valid_ack)).is_ok()
    );

    assert_code(
        check_hosted_policy(&strict_cfg, "local", "capability-granted", None),
        "disclosure-ack-required",
    );
    let bad_ack = HostedDisclosureAck {
        model_id: "other-model".to_owned(),
        ..valid_ack
    };
    assert_code(
        check_hosted_policy(&strict_cfg, "local", "capability-granted", Some(&bad_ack)),
        "disclosure-ack-required",
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn load_provider_secrets_enforces_unix_permissions_links_and_bounds() -> TestResult {
    let dir = private_dir()?;
    let secrets_path = dir.path().join("provider-secrets.toml");
    let mut exact = b"active_provider = \"none\"\n".to_vec();
    exact.resize(MAX_PROVIDER_SECRETS_BYTES, b' ');
    write_mode(&secrets_path, &exact, 0o600)?;
    assert_eq!(
        load_provider_secrets(&secrets_path)?.active_provider,
        ActiveProvider::None
    );

    exact.push(b' ');
    write_mode(&secrets_path, &exact, 0o600)?;
    assert_code(
        load_provider_secrets(&secrets_path),
        "invalid-provider-config",
    );

    write_mode(&secrets_path, b"active_provider = \"none\"\n", 0o644)?;
    assert_code(
        load_provider_secrets(&secrets_path),
        "invalid-provider-config",
    );

    write_mode(&secrets_path, b"active_provider = \"none\"\n", 0o600)?;
    let hardlink = dir.path().join("hardlink.toml");
    fs::hard_link(&secrets_path, &hardlink)?;
    assert_code(
        load_provider_secrets(&secrets_path),
        "invalid-provider-config",
    );
    fs::remove_file(&hardlink)?;

    let link = dir.path().join("link.toml");
    symlink(&secrets_path, &link)?;
    assert_code(load_provider_secrets(&link), "invalid-provider-config");

    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755))?;
    assert_code(
        load_provider_secrets(&secrets_path),
        "invalid-provider-config",
    );

    assert_code(
        load_provider_secrets(Path::new("provider-secrets.toml")),
        "invalid-provider-config",
    );
    assert_code(
        load_provider_secrets(Path::new("/")),
        "invalid-provider-config",
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn spend_ledger_reserves_reconciles_rolls_over_and_survives_disconnect() -> TestResult {
    assert_eq!(SpendLedger::worst_case_cost_usd_micros(0, 0, 100, 200)?, 0);
    assert_eq!(SpendLedger::worst_case_cost_usd_micros(1, 0, 1, 0)?, 1);
    assert_eq!(
        SpendLedger::worst_case_cost_usd_micros(1_000_000, 1_000, 2_500_000, 10_000_000)?,
        2_510_000
    );
    assert_code(
        SpendLedger::worst_case_cost_usd_micros(usize::MAX, 0, u64::MAX, 0),
        "spend-overflow",
    );
    assert_code(
        SpendLedger::worst_case_cost_usd_micros(1_000_000, 1_000_000, u64::MAX, 1),
        "spend-overflow",
    );

    let dir = private_dir()?;
    let ledger = SpendLedger::new(dir.path());
    assert!(ledger.read_state()?.is_none());

    // Year divisible by 400 is a leap year; 2000-02-29 is valid.
    let _y2k = ledger.reserve("2000-02-29", 1, 1_000)?;
    let r1 = ledger.reserve("2027-12-31", 600, 1_000)?;
    let reopened = SpendLedger::new(dir.path());
    let state = reopened.read_state()?.ok_or("missing persisted state")?;
    assert_eq!(state.reserved_usd_micros, 600);
    assert_eq!(state.spent_usd_micros, 0);

    assert_code(
        reopened.reserve("2027-12-31", 401, 1_000),
        "daily-spend-cap-exceeded",
    );
    assert_code(
        reopened.reserve("2027-12-31", u64::MAX, u64::MAX),
        "daily-spend-cap-exceeded",
    );
    let r2 = reopened.reserve("2027-12-31", 400, 1_000)?;

    let after = reopened.reconcile(&r1, 250)?;
    assert_eq!(after.spent_usd_micros, 250);
    assert_eq!(after.reserved_usd_micros, 400);
    // Double reconciliation underflows reserved spend and fails closed.
    assert_code(reopened.reconcile(&r1, 10), "ledger-corrupt");
    // Spent overflow fails closed.
    assert_code(reopened.reconcile(&r2, u64::MAX), "ledger-corrupt");
    let _r3 = reopened.reserve("2027-12-31", 350, 1_000)?;

    // Backwards UTC clock jump fails closed without resetting spend.
    assert_code(
        reopened.reserve("2027-12-30", 10, 1_000),
        "ledger-clock-regression",
    );
    assert_eq!(
        reopened
            .read_state()?
            .ok_or("missing state")?
            .spent_usd_micros,
        250
    );

    // Leap day rolls over cleanly; reconciling old-day reservation fails closed.
    let _leap = reopened.reserve("2028-02-29", 100, 1_000)?;
    assert_code(reopened.reconcile(&r2, 50), "ledger-clock-regression");
    Ok(())
}

#[cfg(unix)]
#[test]
fn spend_ledger_fails_closed_on_corruption_bad_days_and_bad_permissions() -> TestResult {
    let dir = private_dir()?;
    let ledger = SpendLedger::new(dir.path());

    for bad_day in [
        "1969-12-31",
        "2027-00-01",
        "2027-13-01",
        "2027-01-00",
        "2027-01-32",
        "2027-02-29",
        "2100-02-29",
        "2027-04-31",
        "2027-1-1",
        "abcd-01-01",
    ] {
        assert_code(ledger.reserve(bad_day, 10, 100), "invalid-utc-day");
    }
    let missing_res = SpendReservation {
        utc_day: "2027-01-02".to_owned(),
        reserved_usd_micros: 10,
    };
    assert_code(ledger.reconcile(&missing_res, 5), "ledger-corrupt");

    let ledger_path = dir.path().join("authoring-spend-ledger.json");
    write_mode(&ledger_path, b"{not json", 0o600)?;
    assert_code(ledger.read_state(), "ledger-corrupt");

    write_mode(
        &ledger_path,
        br#"{"schema_version":2,"utc_day":"2027-01-02","spent_usd_micros":0,"reserved_usd_micros":0}"#,
        0o600,
    )?;
    assert_code(ledger.read_state(), "ledger-corrupt");

    let valid_state = br#"{"schema_version":1,"utc_day":"2027-01-02","spent_usd_micros":1,"reserved_usd_micros":0}"#;
    let mut exact = valid_state.to_vec();
    exact.resize(MAX_LEDGER_BYTES, b' ');
    write_mode(&ledger_path, &exact, 0o600)?;
    assert_eq!(ledger.read_state()?.ok_or("missing")?.spent_usd_micros, 1);

    // Pre-existing 0644 temp file fails closed before rename.
    let tmp_path = dir.path().join("authoring-spend-ledger.json.tmp");
    write_mode(&tmp_path, b"{}", 0o644)?;
    assert_code(ledger.reserve("2027-01-02", 1, 100), "ledger-corrupt");
    fs::remove_file(&tmp_path)?;

    // Hardlinked ledger file fails closed.
    let ledger_hl = dir.path().join("ledger-hardlink.json");
    fs::hard_link(&ledger_path, &ledger_hl)?;
    assert_code(ledger.read_state(), "ledger-corrupt");
    fs::remove_file(&ledger_hl)?;

    exact.push(b' ');
    write_mode(&ledger_path, &exact, 0o600)?;
    assert_code(ledger.read_state(), "ledger-corrupt");

    write_mode(&ledger_path, b"{}", 0o644)?;
    assert_code(ledger.read_state(), "ledger-corrupt");

    fs::remove_file(&ledger_path)?;
    symlink("/etc/hosts", &ledger_path)?;
    assert_code(ledger.read_state(), "ledger-corrupt");
    fs::remove_file(&ledger_path)?;

    let lock_path = dir.path().join("authoring-spend-ledger.lock");
    write_mode(&lock_path, b"", 0o600)?;
    let lock_hl = dir.path().join("lock-hardlink");
    fs::hard_link(&lock_path, &lock_hl)?;
    assert_code(ledger.read_state(), "ledger-corrupt");
    fs::remove_file(&lock_hl)?;

    write_mode(&lock_path, b"", 0o644)?;
    assert_code(ledger.read_state(), "ledger-corrupt");
    fs::remove_file(&lock_path)?;

    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755))?;
    assert_code(ledger.read_state(), "ledger-corrupt");
    Ok(())
}

fn valid_nl_draft_value() -> TestResult<JsonValue> {
    let (session, context) = sample_gateway_bodies()?;
    let actor = session["principal"]["entity_ids"][0]
        .as_str()
        .ok_or("missing actor")?;
    let consent = session["consents"][0]["consent_ref"]
        .as_str()
        .ok_or("missing granted consent")?;
    let gov = context["governance_record_id"]
        .as_str()
        .ok_or("missing governance_record_id")?;
    let plugin_id = context["admitted_plugins"][0]["plugin_id"]
        .as_str()
        .ok_or("missing plugin_id")?;
    let plugin_ver = context["admitted_plugins"][0]["version"]
        .as_str()
        .ok_or("missing plugin version")?;
    Ok(json!({
        "schema_version": 1,
        "source_kind": "nl-draft",
        "template_digest": null,
        "preference_draft": {
            "schema_version": 1,
            "weights": [{ "dimension": "trust", "weight_micro": 1_000_000 }]
        },
        "option_spec_drafts": [{
            "schema_version": 1,
            "options": [
                { "key": "opt-a", "label": "Option A", "tags": ["trust"] },
                { "key": "opt-b", "label": "Option B", "tags": ["trust"] }
            ]
        }],
        "scenario_room_draft": {
            "descriptor": {
                "schema_version": 1,
                "tick_duration_ms": 100,
                "max_ticks": 100,
                "scheduler_seed": VALID_DIGEST,
                "scheduler_policy": 0,
                "intervention_policy": 1,
                "governance_ref": gov,
                "privacy_export_ref": consent,
                "plugins": [{ "plugin_id": plugin_id, "version": plugin_ver }],
                "rules": [{ "rule_id": format!("{plugin_id}.base"), "value_micro": 500_000 }],
                "participants": [{ "entity_id": actor, "kind": "persona" }],
                "initial_conditions": [{ "entity_id": actor, "dimension": "trust", "value_micro": 500_000 }]
            }
        },
        "warnings": ["untrusted model prose that must never survive"]
    }))
}

#[test]
fn nl_draft_validator_enforces_strict_json_bounds_provenance_and_sanitized_warnings() -> TestResult
{
    let (session, context) = sample_gateway_bodies()?;
    let ctx = GatewayBindingContext::from_gateway_json(
        &serde_json::to_vec(&session)?,
        &serde_json::to_vec(&context)?,
    )?;
    let valid = valid_nl_draft_value()?;
    let mut exact = serde_json::to_vec(&valid)?;
    exact.resize(MAX_MODEL_OUTPUT_BYTES, b' ');
    let validated =
        parse_and_validate_nl_draft(&exact, &ctx, &["stripped-external-url".to_owned()])?;
    assert_eq!(validated["warnings"], json!(["stripped-external-url"]));

    exact.push(b' ');
    assert_code(
        parse_and_validate_nl_draft(&exact, &ctx, &[]),
        "model-output-too-large",
    );
    assert_code(
        parse_and_validate_nl_draft(b"{\"schema_version\": 1.0}", &ctx, &[]),
        "invalid-json",
    );
    assert_code(
        parse_and_validate_nl_draft(b"[1, 2, 3]", &ctx, &[]),
        "schema-validation-failed",
    );

    let mut wrong_kind = valid.clone();
    wrong_kind["source_kind"] = json!("starter-template");
    assert_code(
        parse_and_validate_nl_draft(&serde_json::to_vec(&wrong_kind)?, &ctx, &[]),
        "schema-validation-failed",
    );

    let mut non_null_digest = valid.clone();
    non_null_digest["template_digest"] = json!(VALID_DIGEST);
    assert_code(
        parse_and_validate_nl_draft(&serde_json::to_vec(&non_null_digest)?, &ctx, &[]),
        "schema-validation-failed",
    );

    let mut non_array_warnings = valid.clone();
    non_array_warnings["warnings"] = json!(123);
    assert_code(
        parse_and_validate_nl_draft(&serde_json::to_vec(&non_array_warnings)?, &ctx, &[]),
        "schema-validation-failed",
    );

    let mut c1_label = valid.clone();
    c1_label["option_spec_drafts"][0]["options"][0]["label"] = json!("Bad\u{0085}Label");
    assert_code(
        parse_and_validate_nl_draft(&serde_json::to_vec(&c1_label)?, &ctx, &[]),
        "schema-validation-failed",
    );

    let mut extra_field = valid;
    extra_field["evil_capability"] = json!(true);
    assert_code(
        parse_and_validate_nl_draft(&serde_json::to_vec(&extra_field)?, &ctx, &[]),
        "schema-validation-failed",
    );
    Ok(())
}

fn str_args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

#[cfg(unix)]
#[test]
fn cli_handles_sanitize_and_check_config() -> TestResult {
    let dir = private_dir()?;
    let prompt_path = dir.path().join("prompt.md");
    let huge_prompt = dir.path().join("huge.md");
    let cfg_none = dir.path().join("none.toml");
    let cfg_local = dir.path().join("local.toml");
    let cfg_hosted = dir.path().join("hosted.toml");

    fs::write(&prompt_path, b"Compare [opt](https://example.test) options")?;
    fs::write(&huge_prompt, vec![b'a'; MAX_USER_TEXT_BYTES + 1])?;
    write_mode(&cfg_none, b"active_provider = \"none\"\n", 0o600)?;
    write_mode(
        &cfg_local,
        b"active_provider = \"local_http\"\n[local_http]\nbase_url = \"http://127.0.0.1:8000\"\nmodel_id = \"m\"\nmax_output_tokens = 128\n",
        0o600,
    )?;
    write_mode(&cfg_hosted, hosted_toml(true).as_bytes(), 0o600)?;

    let p = prompt_path.to_str().ok_or("utf8")?;
    let huge = huge_prompt.to_str().ok_or("utf8")?;
    let none_s = cfg_none.to_str().ok_or("utf8")?;
    let local_s = cfg_local.to_str().ok_or("utf8")?;
    let hosted_s = cfg_hosted.to_str().ok_or("utf8")?;
    let dir_s = dir.path().to_str().ok_or("utf8")?;

    handle_cli(&str_args(&["sanitize", p]))?;
    assert!(handle_cli(&str_args(&["sanitize", p, "--strict-no-urls"])).is_err());
    assert!(handle_cli(&str_args(&["sanitize", huge])).is_err());
    assert!(handle_cli(&str_args(&["sanitize", "/nonexistent/prompt.md"])).is_err());

    handle_cli(&str_args(&["check-config", none_s]))?;
    handle_cli(&str_args(&["check-config", local_s, "--ledger-dir", dir_s]))?;
    // Seed a ledger entry so check-config exercises the Some(state) branch too.
    let _res = SpendLedger::new(dir.path()).reserve("2027-01-02", 1, 100)?;
    handle_cli(&str_args(&[
        "check-config",
        hosted_s,
        "--gateway-mode",
        "local",
        "--gateway-network",
        "denied",
        "--ack-vendor",
        "example-vendor",
        "--ack-origin",
        "https://api.example.test:443",
        "--ack-model",
        "model-2026-12",
        "--ack-terms",
        VALID_DIGEST,
        "--ledger-dir",
        dir_s,
    ]))?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn cli_handles_validate_draft_and_spend_check() -> TestResult {
    let dir = private_dir()?;
    let (session, context) = sample_gateway_bodies()?;
    let draft_path = dir.path().join("draft.json");
    let session_path = dir.path().join("session.json");
    let context_path = dir.path().join("context.json");
    fs::write(&draft_path, serde_json::to_vec(&valid_nl_draft_value()?)?)?;
    fs::write(&session_path, serde_json::to_vec(&session)?)?;
    fs::write(&context_path, serde_json::to_vec(&context)?)?;

    let draft_s = draft_path.to_str().ok_or("utf8")?;
    let sess_s = session_path.to_str().ok_or("utf8")?;
    let ctx_s = context_path.to_str().ok_or("utf8")?;
    let dir_s = dir.path().to_str().ok_or("utf8")?;

    handle_cli(&str_args(&[
        "validate-draft",
        draft_s,
        "--session",
        sess_s,
        "--context",
        ctx_s,
        "--warning",
        "stripped-external-url",
    ]))?;

    handle_cli(&str_args(&[
        "spend-check",
        "--dir",
        dir_s,
        "--day",
        "2027-01-02",
        "--prompt-bytes",
        "1000",
        "--max-output-tokens",
        "100",
        "--input-price",
        "1000000",
        "--output-price",
        "1000000",
        "--daily-cap",
        "5000",
    ]))?;
    handle_cli(&str_args(&[
        "spend-check",
        "--dir",
        dir_s,
        "--day",
        "2027-01-02",
        "--prompt-bytes",
        "1000",
        "--max-output-tokens",
        "100",
        "--input-price",
        "1000000",
        "--output-price",
        "1000000",
        "--daily-cap",
        "5000",
        "--actual-micros",
        "400",
    ]))?;
    Ok(())
}

#[test]
fn cli_rejects_malformed_usage_and_partial_flags() {
    for bad in [
        vec![],
        str_args(&["unknown"]),
        str_args(&["sanitize"]),
        str_args(&["sanitize", "a", "--bad"]),
        str_args(&["check-config"]),
        str_args(&["check-config", "a", "--unknown"]),
        str_args(&["check-config", "a", "--gateway-mode"]),
        str_args(&["check-config", "a", "--ack-vendor", "v"]),
        str_args(&["validate-draft"]),
        str_args(&["validate-draft", "a", "--unknown"]),
        str_args(&["validate-draft", "a", "--session", "s"]),
        str_args(&["spend-check", "--unknown"]),
        str_args(&["spend-check", "--dir", "/tmp"]),
    ] {
        assert!(handle_cli(&bad).is_err(), "expected err for {bad:?}");
    }
}

#[test]
fn mutation_and_boundary_invariants_for_sanitize_and_config() -> TestResult {
    // StarterWorldError::detail preserves diagnostic text (non-empty, non-placeholder).
    let Err(sw_err) = GatewayBindingContext::from_gateway_json(b"{}", b"{}") else {
        return Err("expected StarterWorldError".into());
    };
    assert!(!sw_err.detail().is_empty());
    assert_ne!(sw_err.detail(), "xyzzy");

    // sanitize: reference def requires both non-empty label and non-empty dest.
    let empty_def = sanitize_user_bytes(b"[id]:   \nplain", false)?;
    assert!(empty_def.warnings.is_empty());
    let empty_label_def = sanitize_user_bytes(b"[]: plain\nmore", false)?;
    assert!(empty_label_def.warnings.is_empty());
    // sanitize: def-only and ref-only each trigger stripped-external-url independently.
    let def_only = sanitize_user_bytes(b"[id]: https://example.invalid\nPlain text", false)?;
    assert_eq!(def_only.warnings, vec!["stripped-external-url"]);
    let ref_only = sanitize_user_bytes(b"See [guide][id] here", false)?;
    assert_eq!(ref_only.warnings, vec!["stripped-external-url"]);
    // sanitize: multiline label or multiline dest is not stripped as an inline bracket pair.
    let multiline_label = sanitize_user_bytes(b"[line1\nline2](dest) ok", false)?;
    assert!(multiline_label.warnings.is_empty());
    assert!(multiline_label.text.contains("[line1\nline2](dest)"));
    let multiline_dest = sanitize_user_bytes(b"[label](part1\npart2) ok", false)?;
    assert!(multiline_dest.warnings.is_empty());
    assert!(multiline_dest.text.contains("[label](part1\npart2)"));

    // config: local_http exact MAX_OUTPUT_TOKENS boundary succeeds; whitespace/control/query rejected.
    let exact_local = format!(
        "active_provider = \"local_http\"\n[local_http]\nbase_url = \"http://127.0.0.1:8080\"\nmodel_id = \"m\"\nmax_output_tokens = {MAX_OUTPUT_TOKENS}\n"
    );
    assert!(parse_provider_secrets(exact_local.as_bytes()).is_ok());
    for bad_url in [
        "http://127.0.0.1:8080/a b",
        "http://127.0.0.1:8080/a\x07b",
        "http://127.0.0.1:8080/a?x=1",
    ] {
        let toml = format!(
            "active_provider = \"local_http\"\n[local_http]\nbase_url = {bad_url:?}\nmodel_id = \"m\"\nmax_output_tokens = 16\n"
        );
        assert!(
            parse_provider_secrets(toml.as_bytes()).is_err(),
            "{bad_url}"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn mutation_and_boundary_invariants_for_ledger() -> TestResult {
    // spend_ledger: 30-day months, 1970-01-01 lower bound, dash/digit checks, output overflow, bad reconcile day.
    let dir = private_dir()?;
    let ledger = SpendLedger::new(dir.path());
    assert!(ledger.reserve("1970-01-01", 1, 100).is_ok());
    assert!(ledger.reserve("2026-04-30", 1, 100).is_ok());
    for bad_day in [
        "2026-04-31",
        "2026/04-01",
        "2026-04/01",
        "202a-04-01",
        "2026-0a-01",
        "2026-04-0a",
    ] {
        assert_code(ledger.reserve(bad_day, 1, 100), "invalid-utc-day");
    }
    assert_code(
        SpendLedger::worst_case_cost_usd_micros(0, 2_000_000, 0, u64::MAX),
        "spend-overflow",
    );
    let bad_res = SpendReservation {
        utc_day: "bad".to_owned(),
        reserved_usd_micros: 1,
    };
    assert_code(ledger.reconcile(&bad_res, 1), "invalid-utc-day");
    assert_code(
        SpendLedger::new(dir.path().join("missing-dir")).reserve("2026-04-30", 1, 100),
        "ledger-corrupt",
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn cli_flag_value_and_error_paths() -> TestResult {
    let dir = private_dir()?;
    // Exact MAX_USER_TEXT_BYTES succeeds; unknown flag on an existing file fails.
    let exact_prompt = dir.path().join("exact.txt");
    fs::write(&exact_prompt, vec![b'a'; MAX_USER_TEXT_BYTES])?;
    let exact_s = exact_prompt.to_str().ok_or("utf8")?;
    handle_cli(&str_args(&["sanitize", exact_s]))?;
    assert!(handle_cli(&str_args(&["sanitize", exact_s, "--bad-flag"])).is_err());

    for flag in [
        "--gateway-network",
        "--ack-vendor",
        "--ack-origin",
        "--ack-model",
        "--ack-terms",
        "--ledger-dir",
    ] {
        assert!(handle_cli(&str_args(&["check-config", "cfg.toml", flag])).is_err());
    }
    for flag in ["--session", "--context", "--warning"] {
        assert!(handle_cli(&str_args(&["validate-draft", "d.json", flag])).is_err());
    }
    for flag in [
        "--dir",
        "--day",
        "--prompt-bytes",
        "--max-output-tokens",
        "--input-price",
        "--output-price",
        "--daily-cap",
        "--actual-micros",
    ] {
        assert!(handle_cli(&str_args(&["spend-check", flag])).is_err());
    }
    for num_flag in [
        "--prompt-bytes",
        "--max-output-tokens",
        "--input-price",
        "--output-price",
        "--daily-cap",
        "--actual-micros",
    ] {
        assert!(handle_cli(&str_args(&["spend-check", num_flag, "not-a-num"])).is_err());
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn cli_command_error_propagation() -> TestResult {
    let dir = private_dir()?;
    let exact_prompt = dir.path().join("exact.txt");
    fs::write(&exact_prompt, b"plain prompt")?;
    let exact_s = exact_prompt.to_str().ok_or("utf8")?;
    let missing = dir.path().join("missing.txt");
    let missing_s = missing.to_str().ok_or("utf8")?;

    let cfg_path = dir.path().join("provider-secrets.toml");
    fs::write(&cfg_path, hosted_toml(false).as_bytes())?;
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600))?;
    let cfg_s = cfg_path.to_str().ok_or("utf8")?;
    assert!(handle_cli(&str_args(&[
        "check-config",
        cfg_s,
        "--gateway-mode",
        "air-gapped"
    ]))
    .is_err());
    assert!(handle_cli(&str_args(&[
        "check-config",
        cfg_s,
        "--gateway-mode",
        "local-quickstart",
        "--ack-vendor",
        "example-vendor",
        "--ack-origin",
        "https://api.example.test:443",
        "--ack-model",
        "model-2026-12",
        "--ack-terms",
        VALID_DIGEST,
        "--ledger-dir",
        missing_s,
    ]))
    .is_err());
    for bad_validate in [
        [missing_s, exact_s, exact_s],
        [exact_s, missing_s, exact_s],
        [exact_s, exact_s, missing_s],
        [exact_s, exact_s, exact_s],
    ] {
        assert!(handle_cli(&str_args(&[
            "validate-draft",
            bad_validate[0],
            "--session",
            bad_validate[1],
            "--context",
            bad_validate[2],
        ]))
        .is_err());
    }
    let dir_s = dir.path().to_str().ok_or("utf8")?;
    assert!(handle_cli(&str_args(&[
        "spend-check",
        "--dir",
        dir_s,
        "--day",
        "2027-01-02",
        "--prompt-bytes",
        "0",
        "--max-output-tokens",
        "2000000",
        "--input-price",
        "0",
        "--output-price",
        "18446744073709551615",
        "--daily-cap",
        "100",
    ]))
    .is_err());
    assert!(handle_cli(&str_args(&[
        "spend-check",
        "--dir",
        missing_s,
        "--day",
        "2027-01-02",
        "--prompt-bytes",
        "10",
        "--max-output-tokens",
        "10",
        "--input-price",
        "1",
        "--output-price",
        "1",
        "--daily-cap",
        "100",
    ]))
    .is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn region_coverage_for_io_and_lock_error_paths() -> TestResult {
    let dir = private_dir()?;
    let dir_s = dir.path().to_str().ok_or("utf8")?;

    // cli.rs: read_to_end EISDIR on directory, missing config in check-config, reconcile overflow.
    assert!(handle_cli(&str_args(&["sanitize", dir_s])).is_err());
    assert!(handle_cli(&str_args(&[
        "check-config",
        "/nonexistent/provider-secrets.toml"
    ]))
    .is_err());
    handle_cli(&str_args(&[
        "spend-check",
        "--dir",
        dir_s,
        "--day",
        "2027-01-02",
        "--prompt-bytes",
        "10",
        "--max-output-tokens",
        "10",
        "--input-price",
        "1000000",
        "--output-price",
        "1000000",
        "--daily-cap",
        "1000",
        "--actual-micros",
        "10",
    ]))?;
    assert!(handle_cli(&str_args(&[
        "spend-check",
        "--dir",
        dir_s,
        "--day",
        "2027-01-02",
        "--prompt-bytes",
        "10",
        "--max-output-tokens",
        "10",
        "--input-price",
        "1000000",
        "--output-price",
        "1000000",
        "--daily-cap",
        "1000",
        "--actual-micros",
        "18446744073709551615",
    ]))
    .is_err());

    // config.rs: missing file_name (path ending in ..) and missing parent directory.
    assert_code(
        load_provider_secrets(Path::new("/tmp/..")),
        "invalid-provider-config",
    );
    assert_code(
        load_provider_secrets(&dir.path().join("no-such-dir/provider-secrets.toml")),
        "invalid-provider-config",
    );

    // spend_ledger.rs: corrupt JSON on reserve (with_locked_state), bad utc_day on disk,
    // symlink at lock file, and symlink at temp file.
    let bad_json_dir = private_dir()?;
    let ledger_file = bad_json_dir.path().join("authoring-spend-ledger.json");
    fs::write(&ledger_file, b"{corrupt")?;
    fs::set_permissions(&ledger_file, fs::Permissions::from_mode(0o600))?;
    assert_code(
        SpendLedger::new(bad_json_dir.path()).reserve("2027-01-02", 1, 100),
        "ledger-corrupt",
    );
    fs::write(
        &ledger_file,
        br#"{"schema_version":1,"utc_day":"bad","spent_usd_micros":0,"reserved_usd_micros":0}"#,
    )?;
    assert_code(
        SpendLedger::new(bad_json_dir.path()).read_state(),
        "invalid-utc-day",
    );

    let sym_lock_dir = private_dir()?;
    symlink(
        "/dev/null",
        sym_lock_dir.path().join("authoring-spend-ledger.lock"),
    )?;
    assert_code(
        SpendLedger::new(sym_lock_dir.path()).read_state(),
        "ledger-corrupt",
    );

    let sym_tmp_dir = private_dir()?;
    symlink(
        "/dev/null",
        sym_tmp_dir.path().join("authoring-spend-ledger.json.tmp"),
    )?;
    assert_code(
        SpendLedger::new(sym_tmp_dir.path()).reserve("2027-01-02", 1, 100),
        "ledger-corrupt",
    );
    Ok(())
}
