//! Subprocess integration tests for offline `pos authoring-helper` subcommands.

#![forbid(unsafe_code)]

use std::{error::Error, fs, process::Command};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;

use serde_json::Value as JsonValue;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[cfg(unix)]
const SESSION_LOCAL_EXAMPLE: &str =
    include_str!("../../../contracts/gateway/v1/examples/session-local.json");
#[cfg(unix)]
const CONTEXT_LOCAL_EXAMPLE: &str =
    include_str!("../../../contracts/gateway/v1/examples/authoring-context-local.json");

fn run_pos(args: &[&str]) -> TestResult<std::process::Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_pos"))
        .args(args)
        .output()?)
}

#[test]
fn pos_authoring_helper_sanitize_and_strict_no_urls_work_offline() -> TestResult {
    let dir = tempfile::tempdir()?;
    let prompt_path = dir.path().join("brief.md");
    fs::write(
        &prompt_path,
        b"Compare [zoning infill](https://example.test/doc) against caps",
    )?;
    let p = prompt_path.to_str().ok_or("utf8 path")?;

    let ok = run_pos(&["authoring-helper", "sanitize", p])?;
    assert!(
        ok.status.success(),
        "{:?}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let parsed: JsonValue = serde_json::from_slice(&ok.stdout)?;
    assert_eq!(parsed["text"], "Compare zoning infill against caps");
    assert_eq!(parsed["warnings"][0], "stripped-external-url");

    let strict = run_pos(&["authoring-helper", "sanitize", p, "--strict-no-urls"])?;
    assert!(!strict.status.success());
    assert!(String::from_utf8_lossy(&strict.stderr).contains("url-disallowed"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn pos_authoring_helper_check_config_and_spend_check_work_offline() -> TestResult {
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let cfg_path = dir.path().join("provider-secrets.toml");
    fs::write(&cfg_path, b"active_provider = \"none\"\n")?;
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600))?;

    let cfg = cfg_path.to_str().ok_or("utf8")?;
    let dir_s = dir.path().to_str().ok_or("utf8")?;

    let check = run_pos(&[
        "authoring-helper",
        "check-config",
        cfg,
        "--ledger-dir",
        dir_s,
    ])?;
    assert!(
        check.status.success(),
        "{:?}",
        String::from_utf8_lossy(&check.stderr)
    );
    let parsed: JsonValue = serde_json::from_slice(&check.stdout)?;
    assert_eq!(parsed["provider"]["active_provider"], "none");

    let spend = run_pos(&[
        "authoring-helper",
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
        "300",
    ])?;
    assert!(
        spend.status.success(),
        "{:?}",
        String::from_utf8_lossy(&spend.stderr)
    );
    let spend_json: JsonValue = serde_json::from_slice(&spend.stdout)?;
    assert_eq!(spend_json["spent_usd_micros"], 300);
    assert_eq!(spend_json["reserved_usd_micros"], 0);

    let session_env: JsonValue = serde_json::from_str(SESSION_LOCAL_EXAMPLE)?;
    let context_env: JsonValue = serde_json::from_str(CONTEXT_LOCAL_EXAMPLE)?;
    let session_path = dir.path().join("session.json");
    let context_path = dir.path().join("context.json");
    let bad_draft_path = dir.path().join("bad-draft.json");
    fs::write(
        &session_path,
        serde_json::to_vec(&session_env["response"]["body"])?,
    )?;
    fs::write(
        &context_path,
        serde_json::to_vec(&context_env["response"]["body"])?,
    )?;
    fs::write(&bad_draft_path, b"{\"schema_version\": 1.0}")?;

    let validate = run_pos(&[
        "authoring-helper",
        "validate-draft",
        bad_draft_path.to_str().ok_or("utf8")?,
        "--session",
        session_path.to_str().ok_or("utf8")?,
        "--context",
        context_path.to_str().ok_or("utf8")?,
    ])?;
    assert!(!validate.status.success());
    assert!(String::from_utf8_lossy(&validate.stderr).contains("invalid-json"));
    Ok(())
}
