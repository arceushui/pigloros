//! Public-boundary integration tests for `pos report export` (`SRB1` v1).

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use serde_json::{json, Value as JsonValue};
use tempfile::TempDir;
use tokio::net::TcpListener;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const ACTOR_ID: &str = "01JC0GATEWAYW90ACTOR00001";
const PREVIEW_ID: &str = "01JC0GATEWAYW90PREVIEW001";
const ROOM_ID: &str = "01JC0GATEWAYW90ROOM000001";
const ENSEMBLE_ID: &str = "01JC0GATEWAYW90ENSEMBLE01";
const FACTUAL_TL: &str = "01JC0GATEWAYW90TLFACTUAL1";
const FORK_TL: &str = "01JC0GATEWAYW90TLFORK0001";
const ADV_TL: &str = "01JC0GATEWAYW90TLADV00001";
const EVENT_ID_1: &str = "01JC0GATEWAYW90EVENT00001";
const EVENT_ID_2: &str = "01JC0GATEWAYW90EVENT00002";
const GOV_REF: &str = "01JC0GATEWAYW90GOVREF0001";
const PRIV_REF: &str = "01JC0GATEWAYW90PRIVREF001";
const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DISCLOSURE: &str = "copies-outside-pigloros-cannot-be-recalled";

#[derive(Clone)]
struct MockGatewayConfig {
    rise_gen_on_second_ctx: bool,
    degrade_preview_on_second_read: bool,
    forbid_fork_timeline: bool,
    event_count: usize,
    xss_title: bool,
}

impl Default for MockGatewayConfig {
    fn default() -> Self {
        Self {
            rise_gen_on_second_ctx: false,
            degrade_preview_on_second_read: false,
            forbid_fork_timeline: false,
            event_count: 2,
            xss_title: false,
        }
    }
}

fn run_pos(args: &[&str]) -> TestResult<(bool, String, String)> {
    let out = Command::new(env!("CARGO_BIN_EXE_pos"))
        .args(args)
        .output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn sample_preview(degraded: bool) -> JsonValue {
    json!({
        "preview_id": PREVIEW_ID,
        "room_id": ROOM_ID,
        "room_revision": 1,
        "ensemble_id": ENSEMBLE_ID,
        "state": if degraded { "degraded" } else { "ready" },
        "availability": {
            "state": if degraded { "partial" } else { "available" },
            "withheld": if degraded { json!([{"member": "/recommendation", "reason": "deleted"}]) } else { json!([]) }
        },
        "execution_profile": { "state": "unavailable", "reason": "not-installed" },
        "produced_under_mode_profiles": [{
            "mode_profile_id": "gateway-mode-local-v1",
            "mode_profile_digest": DIGEST_A,
            "binding_epoch": 1
        }],
        "calibration": { "status": "unavailable" },
        "replay_claim": "exact",
        "provenance": { "digest": DIGEST_A },
        "inputs": {
            "preference": { "id": "pref-1", "digest": "secret-pref-digest", "blind": "secret-blind", "weights": [999] },
            "option_spec": { "id": "opt-1", "digest": "secret-opt-digest", "label": "Secret Option Label" }
        },
        "recommendation": {
            "option_key": "secret-zoning-key",
            "scores": [
                { "option_key": "baseline-key", "score_micro": 100, "label": "Baseline Label" },
                { "option_key": "secret-zoning-key", "score_micro": 250, "label": "Secret Zoning Label" }
            ]
        },
        "api_key": "sk-must-never-appear",
        "chain_of_thought": "hidden-cot-must-never-appear"
    })
}

fn sample_evidence() -> JsonValue {
    json!({
        "reactions": [{"agent": "resident-1", "text": "Concerned about rent"}],
        "causal_trace": [{"step": 1, "kind": "knowledge"}],
        "knowledge_highlights": [{"topic": "zoning"}],
        "uncertainty": {"summary": "not measured"},
        "calibration": {"status": "unavailable"},
        "availability": {"state": "available", "withheld": []},
        "hidden_cot": "never-leak-cot"
    })
}

fn sample_room_revision(xss_title: bool) -> JsonValue {
    let title = if xss_title {
        "</script><img onerror=alert(1)> <!-- __proto__ --> \u{2028} Room"
    } else {
        "Housing Zoning Reform"
    };
    json!({
        "room_id": ROOM_ID,
        "revision": 1,
        "descriptor": {
            "title": title,
            "summary": "Compare zoning reform forks",
            "plugins": [],
            "participants": [{ "entity_id": ACTOR_ID, "role": "society" }],
            "interventions": [{ "target": "signal_a", "value_micro": -1250 }],
            "governance_ref": GOV_REF,
            "privacy_export_ref": PRIV_REF
        },
        "host_path": "/var/private/secret.db"
    })
}

async fn spawn_mock_gateway(cfg: MockGatewayConfig) -> TestResult<SocketAddr> {
    let ctx_calls = Arc::new(AtomicU64::new(0));
    let preview_calls = Arc::new(AtomicU64::new(0));
    let ctx_calls_c = Arc::clone(&ctx_calls);
    let preview_calls_c = Arc::clone(&preview_calls);
    let MockGatewayConfig {
        rise_gen_on_second_ctx: rise_gen,
        degrade_preview_on_second_read: degrade_second,
        forbid_fork_timeline: forbid_fork,
        event_count,
        xss_title,
    } = cfg;

    let app = Router::new()
        .route(
            "/v1/authoring-context",
            get(move || {
                let n = ctx_calls_c.fetch_add(1, Ordering::SeqCst);
                let gen_val = if rise_gen && n > 0 { 8 } else { 7 };
                async move { (StatusCode::OK, json!({ "redaction_generation": gen_val }).to_string()) }
            }),
        )
        .route(
            &format!("/v1/decision-previews/{PREVIEW_ID}"),
            get(move || {
                let n = preview_calls_c.fetch_add(1, Ordering::SeqCst);
                let degraded = degrade_second && n > 0;
                async move { (StatusCode::OK, sample_preview(degraded).to_string()) }
            }),
        )
        .route(
            &format!("/v1/decision-previews/{PREVIEW_ID}/evidence"),
            get(|| async { (StatusCode::OK, sample_evidence().to_string()) }),
        )
        .route(
            &format!("/v1/scenario-rooms/{ROOM_ID}/revisions/1"),
            get(move || async move { (StatusCode::OK, sample_room_revision(xss_title).to_string()) }),
        )
        .route(
            &format!("/v1/ensembles/{ENSEMBLE_ID}"),
            get(move || async move {
                let at_seq = u64::try_from(event_count).unwrap_or(2);
                (
                    StatusCode::OK,
                    json!({
                        "ensemble_id": ENSEMBLE_ID,
                        "preview_id": PREVIEW_ID,
                        "factual_timeline_id": FACTUAL_TL,
                        "factual_at_seq": at_seq,
                        "forks": [
                            { "timeline_id": FORK_TL, "kind": "ordinary-fork", "at_seq": at_seq },
                            { "timeline_id": ADV_TL, "kind": "adversarial-fork", "at_seq": at_seq }
                        ],
                        "replay_claim": "exact"
                    })
                    .to_string(),
                )
            }),
        )
        .route(
            &format!("/v1/timelines/{FACTUAL_TL}/events"),
            get(move || async move { (StatusCode::OK, make_events(event_count, false).to_string()) }),
        )
        .route(
            &format!("/v1/timelines/{FORK_TL}/events"),
            get(move || async move {
                if forbid_fork {
                    (StatusCode::FORBIDDEN, json!({ "code": "deleted" }).to_string())
                } else {
                    (StatusCode::OK, make_events(event_count, false).to_string())
                }
            }),
        )
        .route(
            &format!("/v1/timelines/{ADV_TL}/events"),
            get(move || async move { (StatusCode::OK, make_events(event_count, true).to_string()) }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(addr)
}

fn make_events(count: usize, redacted: bool) -> JsonValue {
    let mut events = Vec::with_capacity(count);
    for idx in 1..=count {
        let ev_id = if idx % 2 == 0 { EVENT_ID_2 } else { EVENT_ID_1 };
        events.push(json!({
            "seq": u64::try_from(idx).unwrap_or(1),
            "event_id": ev_id,
            "entity_id": ACTOR_ID,
            "event_type": "society.signal",
            "payload_hex": "a1617801",
            "summary": format!("tick {idx}"),
            "signal_value": i64::try_from(idx % 100).unwrap_or(1),
            "redacted": redacted
        }));
    }
    json!({ "events": events })
}

#[tokio::test]
async fn dry_run_preview_and_missing_disclosure_gate() -> TestResult {
    let gw = spawn_mock_gateway(MockGatewayConfig::default()).await?;
    let gw_s = gw.to_string();
    let dir = TempDir::new()?;
    let out_s = dir.path().to_str().ok_or("utf8")?;

    // Dry-run prints redaction preview and writes nothing.
    let (ok, stdout, _) = run_pos(&[
        "report",
        "export",
        "--gateway",
        &gw_s,
        "--actor",
        ACTOR_ID,
        "--preview",
        PREVIEW_ID,
        "--dry-run-preview",
    ])?;
    assert!(ok);
    let preview: JsonValue = serde_json::from_str(&stdout)?;
    assert_eq!(preview["external_copy_disclosure"], json!(DISCLOSURE));
    assert!(preview["persistent_ulids"].to_string().contains(GOV_REF));

    // Exporting without --ack-external-copy fails closed before writing.
    let (ok2, _, stderr2) = run_pos(&[
        "report",
        "export",
        "--gateway",
        &gw_s,
        "--actor",
        ACTOR_ID,
        "--preview",
        PREVIEW_ID,
        "--out",
        out_s,
    ])?;
    assert!(!ok2);
    assert!(
        stderr2.contains("external-copy-disclosure-required"),
        "{stderr2}"
    );
    Ok(())
}

#[tokio::test]
async fn directory_and_zip_export_redacts_secrets_and_locks_csp3_viewer() -> TestResult {
    let gw = spawn_mock_gateway(MockGatewayConfig {
        xss_title: true,
        event_count: 205,
        ..MockGatewayConfig::default()
    })
    .await?;
    let gw_s = gw.to_string();
    let dir = TempDir::new()?;
    let out_s = dir.path().to_str().ok_or("utf8")?;

    let (ok, stdout, stderr) = run_pos(&[
        "report",
        "export",
        "--gateway",
        &gw_s,
        "--actor",
        ACTOR_ID,
        "--preview",
        PREVIEW_ID,
        "--out",
        out_s,
        "--ack-external-copy",
        DISCLOSURE,
    ])?;
    assert!(ok, "{stderr}");
    let summary: JsonValue = serde_json::from_str(&stdout)?;
    let bundle_dir = Path::new(summary["output_path"].as_str().ok_or("path")?);
    assert!(bundle_dir.join("bundle-index.cbor").is_file());
    assert!(bundle_dir.join("VERIFY.txt").is_file());
    assert!(bundle_dir.join("evidence/preview-closure.cbor").is_file());
    assert!(bundle_dir
        .join(format!("evidence/timelines/{FACTUAL_TL}.cbor"))
        .is_file());
    assert!(bundle_dir.join("viewer/report.html").is_file());

    // Privacy allowlist: none of the forbidden secrets/digests/default option keys appear.
    let closure_bytes = fs::read(bundle_dir.join("evidence/preview-closure.cbor"))?;
    let closure_lossy = String::from_utf8_lossy(&closure_bytes);
    for forbidden in [
        "secret-pref-digest",
        "secret-opt-digest",
        "secret-blind",
        "secret-zoning-key",
        "Secret Zoning Label",
        "sk-must-never-appear",
        "hidden-cot-must-never-appear",
        "never-leak-cot",
        "/var/private/secret.db",
    ] {
        assert!(!closure_lossy.contains(forbidden), "leaked: {forbidden}");
    }
    assert!(closure_lossy.contains("option-1"));

    // Static viewer: CSP3 meta is first child of <head>, RFC 8259 escapes neutralize </script>,
    // zero type="module", and VERIFY.txt prints both digests.
    let html = fs::read_to_string(bundle_dir.join("viewer/report.html"))?;
    assert!(html.contains("<head>\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'sha256-"));
    assert!(!html.contains("type=\"module\""));
    assert!(!html.contains("</script><img"));
    assert!(html.contains("\\u003c/script\\u003e\\u003cimg"));
    assert!(html.contains("\\u2028"));
    let verify = fs::read_to_string(bundle_dir.join("VERIFY.txt"))?;
    assert!(verify.contains(summary["evidence_closure_digest"].as_str().ok_or("ev")?));
    assert!(verify.contains(summary["viewer_digest"].as_str().ok_or("vw")?));

    // Stored-ZIP export + --no-viewer.
    let zip_path = dir.path().join("report.zip");
    let (ok_z, stdout_z, stderr_z) = run_pos(&[
        "report",
        "export",
        "--gateway",
        &gw_s,
        "--actor",
        ACTOR_ID,
        "--preview",
        PREVIEW_ID,
        "--out",
        zip_path.to_str().ok_or("utf8")?,
        "--zip",
        "--no-viewer",
        "--ack-external-copy",
        DISCLOSURE,
    ])?;
    assert!(ok_z, "{stderr_z}");
    let z_summary: JsonValue = serde_json::from_str(&stdout_z)?;
    assert!(z_summary["viewer_digest"].is_null());
    let zip_bytes = fs::read(&zip_path)?;
    assert!(zip_bytes.starts_with(&[0x50, 0x4b, 0x03, 0x04]));
    Ok(())
}

#[tokio::test]
async fn erasure_race_and_post_erasure_monotonic_replay_claim() -> TestResult {
    let dir = TempDir::new()?;
    let out_s = dir.path().to_str().ok_or("utf8")?;

    // 1. Mid-export redaction_generation rise aborts immediately.
    let gw_rise = spawn_mock_gateway(MockGatewayConfig {
        rise_gen_on_second_ctx: true,
        ..MockGatewayConfig::default()
    })
    .await?;
    let (ok, _, stderr) = run_pos(&[
        "report",
        "export",
        "--gateway",
        &gw_rise.to_string(),
        "--actor",
        ACTOR_ID,
        "--preview",
        PREVIEW_ID,
        "--out",
        out_s,
        "--ack-external-copy",
        DISCLOSURE,
    ])?;
    assert!(!ok);
    assert!(stderr.contains("erasure-race-aborted"), "{stderr}");

    // 2. Mid-export preview degradation aborts immediately.
    let gw_drift = spawn_mock_gateway(MockGatewayConfig {
        degrade_preview_on_second_read: true,
        ..MockGatewayConfig::default()
    })
    .await?;
    let (ok2, _, stderr2) = run_pos(&[
        "report",
        "export",
        "--gateway",
        &gw_drift.to_string(),
        "--actor",
        ACTOR_ID,
        "--preview",
        PREVIEW_ID,
        "--out",
        out_s,
        "--ack-external-copy",
        DISCLOSURE,
    ])?;
    assert!(!ok2);
    assert!(stderr2.contains("erasure-race-aborted"), "{stderr2}");

    // 3. Post-erasure 403 deleted timeline marks member evidence-missing (state=3)
    //    and monotonically degrades replay_claim to >= 3.
    let gw_erased = spawn_mock_gateway(MockGatewayConfig {
        forbid_fork_timeline: true,
        ..MockGatewayConfig::default()
    })
    .await?;
    let (ok3, stdout3, stderr3) = run_pos(&[
        "report",
        "export",
        "--gateway",
        &gw_erased.to_string(),
        "--actor",
        ACTOR_ID,
        "--preview",
        PREVIEW_ID,
        "--out",
        out_s,
        "--ack-external-copy",
        DISCLOSURE,
    ])?;
    assert!(ok3, "{stderr3}");
    let summary3: JsonValue = serde_json::from_str(&stdout3)?;
    assert_eq!(summary3["replay_claim"], json!(3));
    let bdir = Path::new(summary3["output_path"].as_str().ok_or("path")?);
    assert!(!bdir
        .join(format!("evidence/timelines/{FORK_TL}.cbor"))
        .exists());
    Ok(())
}
