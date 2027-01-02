//! End-to-end privacy-redaction, post-erasure `ReplayClaim` honesty, trojan
//! viewer defense, and exporter-to-offline-verifier round-trip tests for `SRB1`
//! shareable Fork Comparison Report bundles.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use pos_conformance::shareable_report::zip_reader::load_bundle_zip;
use pos_conformance::shareable_report::{
    verify_shareable_report_dir, verify_shareable_report_zip, CheckVerdict,
    ShareableReportVerifyOptions,
};
use serde_json::{json, Value as JsonValue};
use tempfile::TempDir;
use tokio::net::TcpListener;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const ACTOR_ID: &str = "01JC0GATEWAYW90ACT0R000001";
const PREVIEW_ID: &str = "01JC0GATEWAYW90PREV1EW0001";
const ROOM_ID: &str = "01JC0GATEWAYW90R00M0000001";
const ENSEMBLE_ID: &str = "01JC0GATEWAYW90ENSEMB1E001";
const FACTUAL_TL: &str = "01JC0GATEWAYW90T1FACT00001";
const FORK_TL: &str = "01JC0GATEWAYW90T1F0RK00001";
const UNRELATED_TL: &str = "01JC0GATEWAYW90T1X00000099";
const EVENT_ID: &str = "01JC0GATEWAYW90EVENT000001";
const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DISCLOSURE: &str = "copies-outside-pigloros-cannot-be-recalled";
const XSS_TITLE: &str = "</script><img onerror=alert(1)> <!-- __proto__ -->";
const ESCAPED_XSS_SNIPPET: &str = "\\u003c/script\\u003e\\u003cimg onerror=alert(1)\\u003e";
const FORBIDDEN_SECRETS: &[&str] = &[
    "secret-pref-digest",
    "secret-opt-digest",
    "secret-blind",
    "blind",
    "secret-weight-424242",
    "weights",
    "private-opt-key",
    "Private Option",
    "sk-secret",
    "hidden-cot-never-export",
    "/etc/piglor/private.key",
    UNRELATED_TL,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum ErasureScenario {
    CleanUnerased,
    RedactedTimelineViews,
    DegradedPreviewWithheldDeleted,
    ErasedForkEvidenceMissing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CborVal {
    Uint(u64),
    Neg(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Self>),
    Map(Vec<(Self, Self)>),
    Bool(bool),
    Null,
}

fn read_cbor_arg(bytes: &[u8], pos: &mut usize, addl: u8) -> TestResult<u64> {
    match addl {
        0..=23 => Ok(u64::from(addl)),
        24 => {
            let byte = *bytes.get(*pos).ok_or("truncated cbor u8")?;
            *pos += 1;
            Ok(u64::from(byte))
        }
        25 => {
            let slice = bytes.get(*pos..*pos + 2).ok_or("truncated cbor u16")?;
            *pos += 2;
            Ok(u64::from(u16::from_be_bytes(slice.try_into()?)))
        }
        26 => {
            let slice = bytes.get(*pos..*pos + 4).ok_or("truncated cbor u32")?;
            *pos += 4;
            Ok(u64::from(u32::from_be_bytes(slice.try_into()?)))
        }
        27 => {
            let slice = bytes.get(*pos..*pos + 8).ok_or("truncated cbor u64")?;
            *pos += 8;
            Ok(u64::from_be_bytes(slice.try_into()?))
        }
        other => Err(format!("unsupported cbor additional info {other}").into()),
    }
}

fn read_cbor_item(bytes: &[u8], pos: &mut usize) -> TestResult<CborVal> {
    let head = *bytes.get(*pos).ok_or("unexpected cbor eof")?;
    *pos += 1;
    let major = head >> 5;
    let addl = head & 0x1f;
    match major {
        0 => Ok(CborVal::Uint(read_cbor_arg(bytes, pos, addl)?)),
        1 => Ok(CborVal::Neg(read_cbor_arg(bytes, pos, addl)?)),
        2 => {
            let len = usize::try_from(read_cbor_arg(bytes, pos, addl)?)?;
            let slice = bytes.get(*pos..*pos + len).ok_or("truncated cbor bytes")?;
            *pos += len;
            Ok(CborVal::Bytes(slice.to_vec()))
        }
        3 => {
            let len = usize::try_from(read_cbor_arg(bytes, pos, addl)?)?;
            let slice = bytes.get(*pos..*pos + len).ok_or("truncated cbor text")?;
            *pos += len;
            Ok(CborVal::Text(std::str::from_utf8(slice)?.to_owned()))
        }
        4 => {
            let len = usize::try_from(read_cbor_arg(bytes, pos, addl)?)?;
            let mut items = Vec::with_capacity(len);
            for _ in 0..len {
                items.push(read_cbor_item(bytes, pos)?);
            }
            Ok(CborVal::Array(items))
        }
        5 => {
            let len = usize::try_from(read_cbor_arg(bytes, pos, addl)?)?;
            let mut entries = Vec::with_capacity(len);
            for _ in 0..len {
                let key = read_cbor_item(bytes, pos)?;
                let val = read_cbor_item(bytes, pos)?;
                entries.push((key, val));
            }
            Ok(CborVal::Map(entries))
        }
        7 => match addl {
            20 => Ok(CborVal::Bool(false)),
            21 => Ok(CborVal::Bool(true)),
            22 => Ok(CborVal::Null),
            other => Err(format!("unsupported cbor simple value {other}").into()),
        },
        other => Err(format!("unsupported cbor major type {other}").into()),
    }
}

fn decode_cbor(bytes: &[u8]) -> TestResult<CborVal> {
    let mut pos = 0;
    let val = read_cbor_item(bytes, &mut pos)?;
    if pos != bytes.len() {
        return Err("trailing cbor bytes".into());
    }
    Ok(val)
}

fn write_cbor_head(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if let Ok(small) = u8::try_from(val) {
        if small <= 23 {
            out.push(prefix | small);
        } else {
            out.push(prefix | 0x18);
            out.push(small);
        }
    } else if let Ok(v16) = u16::try_from(val) {
        out.push(prefix | 0x19);
        out.extend_from_slice(&v16.to_be_bytes());
    } else if let Ok(v32) = u32::try_from(val) {
        out.push(prefix | 0x1a);
        out.extend_from_slice(&v32.to_be_bytes());
    } else {
        out.push(prefix | 0x1b);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_cbor(val: &CborVal, out: &mut Vec<u8>) -> TestResult {
    match val {
        CborVal::Uint(n) => write_cbor_head(0, *n, out),
        CborVal::Neg(n) => write_cbor_head(1, *n, out),
        CborVal::Bytes(b) => {
            write_cbor_head(2, u64::try_from(b.len())?, out);
            out.extend_from_slice(b);
        }
        CborVal::Text(s) => {
            write_cbor_head(3, u64::try_from(s.len())?, out);
            out.extend_from_slice(s.as_bytes());
        }
        CborVal::Array(items) => {
            write_cbor_head(4, u64::try_from(items.len())?, out);
            for item in items {
                encode_cbor(item, out)?;
            }
        }
        CborVal::Map(entries) => {
            write_cbor_head(5, u64::try_from(entries.len())?, out);
            for (k, v) in entries {
                encode_cbor(k, out)?;
                encode_cbor(v, out)?;
            }
        }
        CborVal::Bool(false) => out.push(0xf4),
        CborVal::Bool(true) => out.push(0xf5),
        CborVal::Null => out.push(0xf6),
    }
    Ok(())
}

fn cbor_map_get<'a>(val: &'a CborVal, key: &str) -> Option<&'a CborVal> {
    let CborVal::Map(entries) = val else {
        return None;
    };
    entries.iter().find_map(|(k, v)| match k {
        CborVal::Text(s) if s == key => Some(v),
        _ => None,
    })
}

fn find_member_row<'a>(index: &'a CborVal, rel_path: &str) -> TestResult<&'a [CborVal]> {
    let CborVal::Array(root) = index else {
        return Err("SRB1 root must be array".into());
    };
    let CborVal::Array(members) = root.get(9).ok_or("missing evidence_members")? else {
        return Err("evidence_members must be array".into());
    };
    for member in members {
        if let CborVal::Array(cols) = member {
            if matches!(cols.first(), Some(CborVal::Text(p)) if p == rel_path) {
                return Ok(cols.as_slice());
            }
        }
    }
    Err(format!("member {rel_path} not found in bundle-index.cbor").into())
}

fn compute_viewer_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PiglorOS.ShareableReportViewer.v1\0");
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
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

fn export_bundle(gw: SocketAddr, out_path: &Path, extra_args: &[&str]) -> TestResult<JsonValue> {
    let gw_s = gw.to_string();
    let out_s = out_path.to_str().ok_or("non-utf8 output path")?;
    let mut args = vec![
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
    ];
    args.extend_from_slice(extra_args);
    let (ok, stdout, stderr) = run_pos(&args)?;
    assert!(ok, "pos report export failed: {stderr}");
    Ok(serde_json::from_str(&stdout)?)
}

fn parse_hex32(hex: &str) -> TestResult<[u8; 32]> {
    if hex.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", hex.len()).into());
    }
    let mut out = [0_u8; 32];
    for (slot, pair) in out.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        let hi = u8::from_str_radix(std::str::from_utf8(&pair[0..1])?, 16)?;
        let lo = u8::from_str_radix(std::str::from_utf8(&pair[1..2])?, 16)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> TestResult {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_files_recursive(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

fn assert_no_secrets(label: &str, bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    for secret in FORBIDDEN_SECRETS {
        assert!(!text.contains(secret), "{label} leaked forbidden {secret}");
    }
}

fn assert_dir_has_no_secrets(bundle_dir: &Path) -> TestResult {
    let mut files = Vec::new();
    collect_files_recursive(bundle_dir, &mut files)?;
    assert!(
        files
            .iter()
            .any(|p| p.ends_with(format!("{FACTUAL_TL}.cbor"))),
        "expected timeline CBOR artifact to be scanned"
    );
    for path in files {
        let label = path.display().to_string();
        assert_no_secrets(&label, &fs::read(&path)?);
    }
    Ok(())
}

fn assert_viewer_csp_and_xss_safety(html: &str) {
    let after_head = html.split_once("<head>\n").map_or("", |(_, rest)| rest);
    let mut lines = after_head.lines();
    let first = lines.next().unwrap_or_default();
    let second = lines.next().unwrap_or_default();
    assert!(
        first.starts_with("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'sha256-"),
        "CSP meta must be first child of <head>, got: {first}"
    );
    assert_eq!(
        second, "<meta charset=\"utf-8\">",
        "charset meta must immediately follow CSP meta"
    );
    assert!(
        html.contains("<script>(function(){"),
        "viewer must use classic inline <script>"
    );
    assert!(
        !html.contains("type=\"module\""),
        "viewer must not use module script"
    );
    assert!(
        !html.contains(XSS_TITLE) && !html.contains("</script><img onerror=alert(1)>"),
        "viewer must not contain unescaped XSS payload"
    );
    assert!(
        html.contains(ESCAPED_XSS_SNIPPET),
        "viewer JSON payload must use RFC 8259 \\u003c/\\u003e escapes"
    );
}

fn assert_recommendation_ordinals_match(bundle_dir: &Path) -> TestResult {
    let srp = decode_cbor(&fs::read(bundle_dir.join("evidence/preview-closure.cbor"))?)?;
    let CborVal::Array(items) = srp else {
        return Err("SRP1 root must be array".into());
    };
    let pe = items.get(9).ok_or("missing preview_and_ensemble")?;
    let rec = cbor_map_get(pe, "decision_preview")
        .and_then(|dp| cbor_map_get(dp, "recommendation"))
        .ok_or("missing recommendation")?;
    assert_eq!(
        cbor_map_get(rec, "option_key"),
        Some(&CborVal::Text("option-0".to_owned()))
    );
    let CborVal::Array(scores) = cbor_map_get(rec, "scores").ok_or("missing scores")? else {
        return Err("scores must be array".into());
    };
    assert_eq!(
        scores.first().and_then(|s| cbor_map_get(s, "option_key")),
        Some(&CborVal::Text("option-0".to_owned()))
    );
    Ok(())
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
            "preference": {
                "id": "p1",
                "digest": "secret-pref-digest",
                "blind": "secret-blind",
                "weights": ["secret-weight-424242"]
            },
            "option_spec": { "id": "o1", "digest": "secret-opt-digest", "label": "Private Option" }
        },
        "recommendation": {
            "option_key": "private-opt-key",
            "scores": [{ "option_key": "private-opt-key", "score_micro": 500, "label": "Private Option" }]
        },
        "api_key": "sk-secret-never-export",
        "chain_of_thought": "hidden-cot-never-export",
        "host_path": "/etc/piglor/private.key"
    })
}

fn evidence_json() -> JsonValue {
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
}

fn room_revision_json() -> JsonValue {
    json!({
        "id": ROOM_ID,
        "revision": 1,
        "mode_profile": sample_mode_profile(),
        "descriptor": {
            "title": XSS_TITLE,
            "summary": "Adversarial XSS & privacy test",
            "plugins": [],
            "participants": [{ "entity_id": ACTOR_ID, "role": "society" }],
            "interventions": [{ "target": "signal_a", "value_micro": -500 }]
        }
    })
}

fn ensemble_json() -> JsonValue {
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
}

fn timeline_events_json(payload_hex: &str, redacted: bool) -> JsonValue {
    json!({
        "events": [{
            "id": EVENT_ID,
            "entity": ACTOR_ID,
            "event_type": "society.signal",
            "seq": 1,
            "payload_hex": payload_hex,
            "redacted": redacted
        }],
        "next_from_seq": null,
        "next_cursor": null
    })
}

async fn spawn_gateway(scenario: ErasureScenario) -> TestResult<SocketAddr> {
    let degraded = scenario == ErasureScenario::DegradedPreviewWithheldDeleted;
    let fork_deleted = scenario == ErasureScenario::ErasedForkEvidenceMissing;
    let fork_redacted = scenario == ErasureScenario::RedactedTimelineViews;
    let app = Router::new()
        .route(
            "/v1/authoring-context",
            get(|| async {
                (
                    StatusCode::OK,
                    json!({ "redaction_generation": 9 }).to_string(),
                )
            }),
        )
        .route(
            &format!("/v1/decision-previews/{PREVIEW_ID}"),
            get(move || async move { (StatusCode::OK, sample_preview_json(degraded).to_string()) }),
        )
        .route(
            &format!("/v1/decision-previews/{PREVIEW_ID}/evidence"),
            get(|| async { (StatusCode::OK, evidence_json().to_string()) }),
        )
        .route(
            &format!("/v1/scenario-rooms/{ROOM_ID}/revisions/1"),
            get(|| async { (StatusCode::OK, room_revision_json().to_string()) }),
        )
        .route(
            &format!("/v1/ensembles/{ENSEMBLE_ID}"),
            get(|| async { (StatusCode::OK, ensemble_json().to_string()) }),
        )
        .route(
            &format!("/v1/timelines/{FACTUAL_TL}/events"),
            get(|| async {
                (
                    StatusCode::OK,
                    timeline_events_json("a1617801", false).to_string(),
                )
            }),
        )
        .route(
            &format!("/v1/timelines/{UNRELATED_TL}/events"),
            get(|| async {
                (
                    StatusCode::OK,
                    timeline_events_json("a1617809", false).to_string(),
                )
            }),
        )
        .route(
            &format!("/v1/timelines/{FORK_TL}/events"),
            get(move || async move {
                if fork_deleted {
                    (
                        StatusCode::FORBIDDEN,
                        json!({ "code": "deleted" }).to_string(),
                    )
                } else {
                    (
                        StatusCode::OK,
                        timeline_events_json("a1617802", fork_redacted).to_string(),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exported_dir_verifies_offline_with_zero_privacy_leaks_and_trojan_defense() -> TestResult {
    let gw = spawn_gateway(ErasureScenario::CleanUnerased).await?;
    let dir = TempDir::new()?;
    let summary = export_bundle(gw, dir.path(), &[])?;
    assert_eq!(summary["replay_claim"], json!(0));
    let bundle_dir = Path::new(summary["output_path"].as_str().ok_or("path")?);
    let ev_digest = parse_hex32(summary["evidence_closure_digest"].as_str().ok_or("ev")?)?;
    let vw_digest = parse_hex32(summary["viewer_digest"].as_str().ok_or("vw")?)?;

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
    assert!(matches!(
        verified.replay_verification,
        CheckVerdict::NotApplicable { .. }
    ));

    assert_dir_has_no_secrets(bundle_dir)?;
    assert_recommendation_ordinals_match(bundle_dir)?;
    assert_viewer_csp_and_xss_safety(&fs::read_to_string(bundle_dir.join("viewer/report.html"))?);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_viewer_with_rewritten_bundle_index_cannot_pass_viewer_integrity() -> TestResult {
    let gw = spawn_gateway(ErasureScenario::CleanUnerased).await?;
    let dir = TempDir::new()?;
    let summary = export_bundle(gw, dir.path(), &[])?;
    let bundle_dir = Path::new(summary["output_path"].as_str().ok_or("path")?);
    let ev_digest = parse_hex32(summary["evidence_closure_digest"].as_str().ok_or("ev")?)?;
    let orig_vw_digest = parse_hex32(summary["viewer_digest"].as_str().ok_or("vw")?)?;

    let trojan_html = b"<!DOCTYPE html><html><body>trojan viewer</body></html>";
    fs::write(bundle_dir.join("viewer/report.html"), trojan_html)?;
    let trojan_digest = compute_viewer_digest(trojan_html);

    let index_path = bundle_dir.join("bundle-index.cbor");
    let mut index = decode_cbor(&fs::read(&index_path)?)?;
    let CborVal::Array(items) = &mut index else {
        return Err("SRB1 root must be array".into());
    };
    *items.get_mut(10).ok_or("missing viewer_entry")? = CborVal::Array(vec![
        CborVal::Text("viewer/report.html".to_owned()),
        CborVal::Bytes(trojan_digest.to_vec()),
        CborVal::Uint(u64::try_from(trojan_html.len())?),
    ]);
    let mut rewritten = Vec::new();
    encode_cbor(&index, &mut rewritten)?;
    fs::write(&index_path, rewritten)?;

    let with_pin = verify_shareable_report_dir(
        bundle_dir,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            expected_viewer_digest: Some(orig_vw_digest),
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert_eq!(with_pin.evidence_integrity, CheckVerdict::Pass);
    assert!(matches!(
        with_pin.viewer_integrity,
        CheckVerdict::Fail { .. }
    ));

    let without_pin = verify_shareable_report_dir(
        bundle_dir,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            expected_viewer_digest: None,
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert_eq!(without_pin.evidence_integrity, CheckVerdict::Pass);
    assert!(matches!(
        without_pin.viewer_integrity,
        CheckVerdict::UnverifiedSelfDeclared { .. }
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evidence_tamper_and_repro_manifest_trust_enforced_offline() -> TestResult {
    let gw = spawn_gateway(ErasureScenario::CleanUnerased).await?;
    let dir = TempDir::new()?;
    let summary = export_bundle(gw, dir.path(), &["--no-viewer"])?;
    let bundle_dir = Path::new(summary["output_path"].as_str().ok_or("path")?);
    let ev_digest = parse_hex32(summary["evidence_closure_digest"].as_str().ok_or("ev")?)?;

    let manifest_bytes: &[u8] = &[0xa0];
    let manifest_path = bundle_dir.join("evidence/repro-manifest.cbor");
    fs::write(&manifest_path, manifest_bytes)?;

    let untrusted = verify_shareable_report_dir(
        bundle_dir,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert!(matches!(
        untrusted.replay_verification,
        CheckVerdict::Fail { ref code, .. } if code == "invalid-manifest"
    ));

    let mut trusted_digests = BTreeSet::new();
    trusted_digests.insert(*blake3::hash(manifest_bytes).as_bytes());
    let trusted = verify_shareable_report_dir(
        bundle_dir,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            trusted_repro_manifest_digests: trusted_digests,
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert!(matches!(
        trusted.replay_verification,
        CheckVerdict::Unavailable { ref reason } if reason == "profile-not-installed"
    ));

    fs::remove_file(&manifest_path)?;
    let preview_path = bundle_dir.join("evidence/preview-closure.cbor");
    let mut tampered = fs::read(&preview_path)?;
    if let Some(last) = tampered.last_mut() {
        *last ^= 0xff;
    }
    fs::write(&preview_path, tampered)?;
    let tampered_ev = verify_shareable_report_dir(
        bundle_dir,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert!(matches!(
        tampered_ev.evidence_integrity,
        CheckVerdict::Fail { .. }
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redacted_timeline_views_bundle_marks_state_1_and_verifies() -> TestResult {
    let gw = spawn_gateway(ErasureScenario::RedactedTimelineViews).await?;
    let dir = TempDir::new()?;
    let summary = export_bundle(gw, dir.path(), &[])?;
    let claim = summary["replay_claim"].as_u64().ok_or("replay_claim")?;
    assert!(
        claim >= 1,
        "redacted timeline views must raise replay_claim"
    );

    let bundle_dir = Path::new(summary["output_path"].as_str().ok_or("path")?);
    let ev_digest = parse_hex32(summary["evidence_closure_digest"].as_str().ok_or("ev")?)?;
    let vw_digest = parse_hex32(summary["viewer_digest"].as_str().ok_or("vw")?)?;

    let index = decode_cbor(&fs::read(bundle_dir.join("bundle-index.cbor"))?)?;
    let preview_row = find_member_row(&index, "evidence/preview-closure.cbor")?;
    assert_eq!(preview_row.get(2), Some(&CborVal::Uint(1)));
    let fork_row = find_member_row(&index, &format!("evidence/timelines/{FORK_TL}.cbor"))?;
    assert_eq!(fork_row.get(2), Some(&CborVal::Uint(1)));

    let verdict = verify_shareable_report_dir(
        bundle_dir,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            expected_viewer_digest: Some(vw_digest),
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert_eq!(verdict.evidence_integrity, CheckVerdict::Pass);
    assert_eq!(verdict.viewer_integrity, CheckVerdict::Pass);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exported_zip_round_trips_through_offline_verifier() -> TestResult {
    let gw = spawn_gateway(ErasureScenario::CleanUnerased).await?;
    let dir = TempDir::new()?;
    let zip_path = dir.path().join("share.zip");
    let z_sum = export_bundle(gw, &zip_path, &["--zip"])?;
    let z_ev = parse_hex32(z_sum["evidence_closure_digest"].as_str().ok_or("ev")?)?;
    let z_vw = parse_hex32(z_sum["viewer_digest"].as_str().ok_or("vw")?)?;

    let zip_bytes = fs::read(&zip_path)?;
    let loaded = load_bundle_zip(&zip_bytes).map_err(|e| format!("{}: {}", e.code, e.detail))?;
    for (rel, bytes) in &loaded.files {
        assert_no_secrets(rel, bytes);
    }

    let z_verdict = verify_shareable_report_zip(
        &zip_bytes,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(z_ev),
            expected_viewer_digest: Some(z_vw),
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert_eq!(z_verdict.evidence_integrity, CheckVerdict::Pass);
    assert_eq!(z_verdict.viewer_integrity, CheckVerdict::Pass);
    assert!(matches!(
        z_verdict.replay_verification,
        CheckVerdict::NotApplicable { .. }
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_erasure_degraded_and_evidence_missing_bundles_verify_honestly() -> TestResult {
    let dir = TempDir::new()?;
    for (scenario, expected_claim) in [
        (ErasureScenario::DegradedPreviewWithheldDeleted, 1_u64),
        (ErasureScenario::ErasedForkEvidenceMissing, 3_u64),
    ] {
        let gw = spawn_gateway(scenario).await?;
        let sum = export_bundle(gw, dir.path(), &["--no-viewer"])?;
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
        assert!(matches!(
            verdict.replay_verification,
            CheckVerdict::NotApplicable { .. }
        ));
        if scenario == ErasureScenario::ErasedForkEvidenceMissing {
            assert_erased_fork_and_reject_downward_claim_tamper(bdir)?;
        }
    }
    Ok(())
}

fn assert_erased_fork_and_reject_downward_claim_tamper(bdir: &Path) -> TestResult {
    let fork_rel = format!("evidence/timelines/{FORK_TL}.cbor");
    assert!(
        !bdir.join(&fork_rel).exists(),
        "state=3 erased timeline file must be absent on disk"
    );
    let index_path = bdir.join("bundle-index.cbor");
    let mut index = decode_cbor(&fs::read(&index_path)?)?;
    let fork_row = find_member_row(&index, &fork_rel)?;
    assert_eq!(fork_row.get(2), Some(&CborVal::Uint(3)));
    assert_eq!(fork_row.get(3), Some(&CborVal::Null));
    assert_eq!(fork_row.get(4), Some(&CborVal::Null));

    let CborVal::Array(items) = &mut index else {
        return Err("SRB1 root must be array".into());
    };
    assert_eq!(items.get(6), Some(&CborVal::Uint(3)));
    *items.get_mut(6).ok_or("missing replay_claim")? = CborVal::Uint(0);
    let mut tampered = Vec::new();
    encode_cbor(&index, &mut tampered)?;
    fs::write(&index_path, tampered)?;

    let tampered_verdict =
        verify_shareable_report_dir(bdir, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        tampered_verdict.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "replay-claim-too-strong"
    ));
    Ok(())
}
