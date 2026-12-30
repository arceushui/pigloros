//! Offline CLI verification for `pos starter-worlds`.

#![forbid(unsafe_code)]

use std::{error::Error, fs, process::Command};

use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SESSION_LOCAL_EXAMPLE: &str =
    include_str!("../../../contracts/gateway/v1/examples/session-local.json");
const CONTEXT_LOCAL_EXAMPLE: &str =
    include_str!("../../../contracts/gateway/v1/examples/authoring-context-local.json");

fn run_pos(args: &[&str]) -> TestResult<(bool, String, String)> {
    let output = Command::new(env!("CARGO_BIN_EXE_pos"))
        .args(args)
        .output()?;
    Ok((
        output.status.success(),
        String::from_utf8(output.stdout)?,
        String::from_utf8(output.stderr)?,
    ))
}

#[test]
fn starter_worlds_list_show_verify_and_bind_work_offline() -> TestResult {
    let (ok, table_out, stderr) = run_pos(&["starter-worlds", "list"])?;
    assert!(ok, "stderr: {stderr}");
    assert_eq!(table_out.lines().count(), 4);
    assert!(table_out.contains("housing-zoning-reform\tstarter-template\t"));

    let (ok, stdout, stderr) = run_pos(&["starter-worlds", "list", "--json"])?;
    assert!(ok, "stderr: {stderr}");
    let items: Value = serde_json::from_str(&stdout)?;
    let list = items.as_array().ok_or("expected JSON array")?;
    assert_eq!(list.len(), 4);

    let dir = tempfile::tempdir()?;
    let session_path = dir.path().join("session.json");
    let context_path = dir.path().join("context.json");
    let mut session_body =
        serde_json::from_str::<Value>(SESSION_LOCAL_EXAMPLE)?["response"]["body"].clone();
    session_body["consents"] = json!([
        {
            "consent_ref": "01JC0GATEWAYW90C0NSENT0001",
            "state": "granted",
            "export_permitted": true
        }
    ]);
    let context_body =
        serde_json::from_str::<Value>(CONTEXT_LOCAL_EXAMPLE)?["response"]["body"].clone();
    fs::write(&session_path, serde_json::to_vec(&session_body)?)?;
    fs::write(&context_path, serde_json::to_vec(&context_body)?)?;
    let session_arg = session_path.to_str().ok_or("UTF-8 session path")?;
    let context_arg = context_path.to_str().ok_or("UTF-8 context path")?;

    for item in list {
        let template_id = item["template_id"].as_str().ok_or("template_id")?;
        let digest = item["template_digest"].as_str().ok_or("template_digest")?;
        assert_eq!(item["source_kind"], json!("starter-template"));

        let (ok, shown, stderr) = run_pos(&["starter-worlds", "show", template_id])?;
        assert!(ok, "show {template_id}: {stderr}");

        let saved = dir.path().join(format!("{template_id}.json"));
        fs::write(&saved, &shown)?;
        let saved_arg = saved.to_str().ok_or("UTF-8 saved path")?;
        let (ok, verified, stderr) = run_pos(&["starter-worlds", "verify", saved_arg])?;
        assert!(ok, "verify {template_id}: {stderr}");
        assert!(verified.contains(digest), "{verified}");

        let (ok, bound_out, stderr) = run_pos(&[
            "starter-worlds",
            "bind",
            template_id,
            "--session",
            session_arg,
            "--context",
            context_arg,
        ])?;
        assert!(ok, "bind {template_id}: {stderr}");
        let bundle: Value = serde_json::from_str(&bound_out)?;
        assert_eq!(bundle["schema_version"], json!(1));
        assert_eq!(bundle["source_kind"], json!("starter-template"));
        assert_eq!(bundle["template_digest"], json!(digest));
    }

    // Tampered template fails closed with non-zero exit code.
    let tampered = dir.path().join("tampered.json");
    let (_, shown, _) = run_pos(&["starter-worlds", "show", "housing-zoning-reform"])?;
    let mut doc: Value = serde_json::from_str(&shown)?;
    doc["body"]["scenario_room_template"]["descriptor"]["max_ticks"] = json!(999);
    fs::write(&tampered, serde_json::to_vec(&doc)?)?;
    let tampered_arg = tampered.to_str().ok_or("UTF-8 tampered path")?;
    let (ok, _, stderr) = run_pos(&["starter-worlds", "verify", tampered_arg])?;
    assert!(!ok);
    assert!(stderr.contains("template-digest-mismatch"), "{stderr}");
    Ok(())
}
