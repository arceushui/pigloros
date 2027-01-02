//! End-to-end privacy-redaction, post-erasure `ReplayClaim` honesty, trojan
//! viewer defense, and exporter-to-offline-verifier round-trip tests for `SRB1`
//! shareable Fork Comparison Report bundles.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;

use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use pos_conformance::shareable_report::{
    verify_shareable_report_dir, verify_shareable_report_zip, CheckVerdict,
    ShareableReportVerifyOptions,
};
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
const EVENT_ID: &str = "01JC0GATEWAYW90EVENT00001";
const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DISCLOSURE: &str = "copies-outside-pigloros-cannot-be-recalled";

#[derive(Clone, Copy, PartialEq, Eq)]
enum ErasureScenario {
    CleanUnerased,
    DegradedPreviewWithheldDeleted,
    ErasedForkEvidenceMissing,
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

fn parse_hex32(hex: &str) -> TestResult<[u8; 32]> {
    let mut out = [0_u8; 32];
    for (slot, pair) in out.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        let hi = u8::from_str_radix(std::str::from_utf8(&pair[0..1])?, 16)?;
        let lo = u8::from_str_radix(std::str::from_utf8(&pair[1..2])?, 16)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn sample_mode_profile() -> JsonValue {
    json!({
        "profile_kind": "gateway-mode-v1",
        "mode_profile_id": "gateway-mode-local-v1",
        "mode": "local",
        "mode_profile_digest": DIGEST_A,
        "binding_epoch": 1
    })
}

fn sample_preview_json(degraded: bool) -> JsonValue {
    json!({
        "id": PREVIEW_ID,
        "state": if degraded { "degraded" } else { "ready" },
        "mode_profile": sample_mode_profile(),
        "availability": {
            "state": if degraded { "partial" } else { "available" },
            "withheld": if degraded {
                json!([{"member": "/recommendation", "reason": "deleted"}])
            } else {
                json!([])
            }
        },
        "execution_profile": {
            "profile_kind": "epf1",
            "state": "unavailable",
            "reason": "not-installed"
        },
        "calibration": { "status": "unavailable" },
        "replay_claim": "exact",
        "provenance": { "digest": DIGEST_A },
        "inputs": {
            "scenario_room": { "id": ROOM_ID, "revision": 1, "digest": DIGEST_A },
            "preference": { "id": "p1", "digest": "secret-pref-digest", "blind": "secret-blind" },
            "option_spec": { "id": "o1", "digest": "secret-opt-digest", "label": "Private Option" }
        },
        "recommendation": {
            "option_key": "private-opt-key",
            "scores": [{ "option_key": "private-opt-key", "score_micro": 500, "label": "Private Option" }]
        },
        "api_key": "sk-never-export",
        "chain_of_thought": "hidden-cot-never-export",
        "host_path": "/etc/piglor/private.key"
    })
}

async fn spawn_gateway(scenario: ErasureScenario) -> TestResult<SocketAddr> {
    let degraded = scenario == ErasureScenario::DegradedPreviewWithheldDeleted;
    let fork_deleted = scenario == ErasureScenario::ErasedForkEvidenceMissing;
    let app = Router::new()
        .route(
            "/v1/authoring-context",
            get(|| async { (StatusCode::OK, json!({ "redaction_generation": 9 }).to_string()) }),
        )
        .route(
            &format!("/v1/decision-previews/{PREVIEW_ID}"),
            get(move || async move { (StatusCode::OK, sample_preview_json(degraded).to_string()) }),
        )
        .route(
            &format!("/v1/decision-previews/{PREVIEW_ID}/evidence"),
            get(|| async {
                (
                    StatusCode::OK,
                    json!({
                        "id": PREVIEW_ID,
                        "preview_id": PREVIEW_ID,
                        "ensemble_id": ENSEMBLE_ID,
                        "mode_profile": sample_mode_profile(),
                        "reactions": [],
                        "knowledge": [],
                        "uncertainty": { "summary": "not measured" },
                        "calibration": { "status": "unavailable" },
                        "availability": { "state": "available", "withheld": [] }
                    })
                    .to_string(),
                )
            }),
        )
        .route(
            &format!("/v1/scenario-rooms/{ROOM_ID}/revisions/1"),
            get(|| async {
                (
                    StatusCode::OK,
                    json!({
                        "id": ROOM_ID,
                        "revision": 1,
                        "mode_profile": sample_mode_profile(),
                        "descriptor": {
                            "title": "</script><img onerror=alert(1)> <!-- __proto__ -->",
                            "summary": "Adversarial XSS & privacy test",
                            "plugins": [],
                            "participants": [{ "entity_id": ACTOR_ID, "role": "society" }],
                            "interventions": [{ "target": "signal_a", "value_micro": -500 }]
                        }
                    })
                    .to_string(),
                )
            }),
        )
        .route(
            &format!("/v1/ensembles/{ENSEMBLE_ID}"),
            get(|| async {
                (
                    StatusCode::OK,
                    json!({
                        "id": ENSEMBLE_ID,
                        "preview_id": PREVIEW_ID,
                        "mode_profile": sample_mode_profile(),
                        "parent_cut": { "timeline_id": FACTUAL_TL, "seq": 1 },
                        "horizon_ticks": 1,
                        "forks": [
                            { "timeline_id": FORK_TL, "condition": "ordinary", "recomputed_through_tick": 1 }
                        ],
                        "replay_claim": "exact"
                    })
                    .to_string(),
                )
            }),
        )
        .route(
            &format!("/v1/timelines/{FACTUAL_TL}/events"),
            get(|| async {
                (
                    StatusCode::OK,
                    json!({
                        "events": [{
                            "id": EVENT_ID,
                            "entity": ACTOR_ID,
                            "event_type": "society.signal",
                            "seq": 1,
                            "payload_hex": "a1617801"
                        }],
                        "next_from_seq": null,
                        "next_cursor": null
                    })
                    .to_string(),
                )
            }),
        )
        .route(
            &format!("/v1/timelines/{FORK_TL}/events"),
            get(move || async move {
                if fork_deleted {
                    (StatusCode::FORBIDDEN, json!({ "code": "deleted" }).to_string())
                } else {
                    (
                        StatusCode::OK,
                        json!({
                            "events": [{
                                "id": EVENT_ID,
                                "entity": ACTOR_ID,
                                "event_type": "society.signal",
                                "seq": 1,
                                "payload_hex": "a1617802"
                            }],
                            "next_from_seq": null,
                            "next_cursor": null
                        })
                        .to_string(),
                    )
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    Ok(addr)
}

#[tokio::test]
async fn exported_dir_and_zip_verify_offline_with_zero_privacy_leaks_and_trojan_defense(
) -> TestResult {
    let gw = spawn_gateway(ErasureScenario::CleanUnerased).await?;
    let dir = TempDir::new()?;
    let out_s = dir.path().to_str().ok_or("utf8")?;

    // 1. Export directory bundle via real CLI and verify with pos-conformance offline verifier.
    let (ok, stdout, stderr) = run_pos(&[
        "report",
        "export",
        "--gateway",
        &gw.to_string(),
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
    assert_eq!(summary["replay_claim"], json!(0));
    let bundle_dir = Path::new(summary["output_path"].as_str().ok_or("path")?);
    let ev_digest = parse_hex32(summary["evidence_closure_digest"].as_str().ok_or("ev")?)?;
    let vw_digest = parse_hex32(summary["viewer_digest"].as_str().ok_or("vw")?)?;

    // Without --expected-viewer-digest: evidence passes (even with execution_profile=unavailable
    // + replay_claim=0), viewer is unverified-self-declared (never pass!), replay is not-applicable.
    let self_decl = verify_shareable_report_dir(
        bundle_dir,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            expected_viewer_digest: None,
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert_eq!(self_decl.evidence_integrity, CheckVerdict::Pass);
    assert!(matches!(
        self_decl.viewer_integrity,
        CheckVerdict::UnverifiedSelfDeclared { .. }
    ));
    assert!(matches!(
        self_decl.replay_verification,
        CheckVerdict::NotApplicable { .. }
    ));

    // With both out-of-band digests: both evidence and viewer pass.
    let verified = verify_shareable_report_dir(
        bundle_dir,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            expected_viewer_digest: Some(vw_digest),
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert_eq!(verified.evidence_integrity, CheckVerdict::Pass);
    assert_eq!(verified.viewer_integrity, CheckVerdict::Pass);

    // Zero secrets, host paths, hidden CoT, or unblinded digests anywhere in the bundle.
    for rel in [
        "bundle-index.cbor",
        "VERIFY.txt",
        "evidence/preview-closure.cbor",
        "viewer/report.html",
    ] {
        let raw = String::from_utf8_lossy(&fs::read(bundle_dir.join(rel))?).into_owned();
        for secret in [
            "secret-pref-digest",
            "secret-opt-digest",
            "secret-blind",
            "private-opt-key",
            "Private Option",
            "sk-never-export",
            "hidden-cot-never-export",
            "/etc/piglor/private.key",
        ] {
            assert!(!raw.contains(secret), "{rel} leaked {secret}");
        }
    }

    // Tampering with viewer/report.html fails viewer_integrity while evidence_integrity stays Pass.
    fs::write(
        bundle_dir.join("viewer/report.html"),
        b"<html>tampered</html>",
    )?;
    let tampered_vw = verify_shareable_report_dir(
        bundle_dir,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            expected_viewer_digest: Some(vw_digest),
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert_eq!(tampered_vw.evidence_integrity, CheckVerdict::Pass);
    assert!(matches!(
        tampered_vw.viewer_integrity,
        CheckVerdict::Fail { .. }
    ));
    Ok(())
}

#[tokio::test]
async fn exported_zip_round_trips_through_offline_verifier() -> TestResult {
    let gw = spawn_gateway(ErasureScenario::CleanUnerased).await?;
    let dir = TempDir::new()?;
    let zip_path = dir.path().join("share.zip");
    let (ok_z, stdout_z, stderr_z) = run_pos(&[
        "report",
        "export",
        "--gateway",
        &gw.to_string(),
        "--actor",
        ACTOR_ID,
        "--preview",
        PREVIEW_ID,
        "--out",
        zip_path.to_str().ok_or("utf8")?,
        "--zip",
        "--ack-external-copy",
        DISCLOSURE,
    ])?;
    assert!(ok_z, "{stderr_z}");
    let z_sum: JsonValue = serde_json::from_str(&stdout_z)?;
    let z_ev = parse_hex32(z_sum["evidence_closure_digest"].as_str().ok_or("ev")?)?;
    let z_vw = parse_hex32(z_sum["viewer_digest"].as_str().ok_or("vw")?)?;
    let z_verdict = verify_shareable_report_zip(
        &fs::read(&zip_path)?,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(z_ev),
            expected_viewer_digest: Some(z_vw),
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert_eq!(z_verdict.evidence_integrity, CheckVerdict::Pass);
    assert_eq!(z_verdict.viewer_integrity, CheckVerdict::Pass);
    Ok(())
}

#[tokio::test]
async fn post_erasure_degraded_and_evidence_missing_bundles_verify_honestly() -> TestResult {
    let dir = TempDir::new()?;
    let out_s = dir.path().to_str().ok_or("utf8")?;

    for (scenario, expected_claim) in [
        (ErasureScenario::DegradedPreviewWithheldDeleted, 1),
        (ErasureScenario::ErasedForkEvidenceMissing, 3),
    ] {
        let gw = spawn_gateway(scenario).await?;
        let (ok, stdout, stderr) = run_pos(&[
            "report",
            "export",
            "--gateway",
            &gw.to_string(),
            "--actor",
            ACTOR_ID,
            "--preview",
            PREVIEW_ID,
            "--out",
            out_s,
            "--no-viewer",
            "--ack-external-copy",
            DISCLOSURE,
        ])?;
        assert!(ok, "{stderr}");
        let sum: JsonValue = serde_json::from_str(&stdout)?;
        assert_eq!(sum["replay_claim"], json!(expected_claim));
        let bdir = Path::new(sum["output_path"].as_str().ok_or("path")?);
        let ev_digest = parse_hex32(sum["evidence_closure_digest"].as_str().ok_or("ev")?)?;
        let verdict = verify_shareable_report_dir(
            bdir,
            &ShareableReportVerifyOptions {
                expected_evidence_digest: Some(ev_digest),
                ..ShareableReportVerifyOptions::default()
            },
        );
        assert_eq!(verdict.evidence_integrity, CheckVerdict::Pass);
        assert!(matches!(
            verdict.viewer_integrity,
            CheckVerdict::NotApplicable { .. }
        ));
    }
    Ok(())
}
