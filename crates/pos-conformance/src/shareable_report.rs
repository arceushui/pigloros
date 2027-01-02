//! Offline independent verifier for `SRB1` v1 Shareable Fork Comparison Report bundles.
//!
//! Verifies `bundle-index.cbor`, `evidence/preview-closure.cbor`,
//! `evidence/timelines/<ULID>.cbor`, optional `viewer/report.html`, and
//! optional `evidence/repro-manifest.cbor`.

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
pub mod zip_reader;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ciborium::value::Value as CborValue;
use serde::Serialize;

use self::zip_reader::{load_bundle_dir, load_bundle_zip, validate_rel_path_syntax, LoadedBundle};

/// Maximum encoded size of `bundle-index.cbor` (256 KiB).
pub const MAX_SRB1_INDEX_BYTES: usize = 262_144;
/// Maximum CBOR nesting depth across `SRB1`, `SRP1`, and `SRT1`.
pub const MAX_SRB1_CBOR_DEPTH: usize = 32;

const DOMAIN_MEMBER: &[u8] = b"PiglorOS.ShareableReportMember.v1\0";
const DOMAIN_VIEWER: &[u8] = b"PiglorOS.ShareableReportViewer.v1\0";
const DOMAIN_EVIDENCE: &[u8] = b"PiglorOS.ShareableReportEvidence.v1\0";

/// Independent out-of-band inputs supplied to the offline verifier.
#[derive(Debug, Clone, Default)]
pub struct ShareableReportVerifyOptions {
    /// Expected `evidence_closure_digest` supplied out-of-band by publisher.
    pub expected_evidence_digest: Option<[u8; 32]>,
    /// Expected `viewer_digest` supplied out-of-band by publisher.
    pub expected_viewer_digest: Option<[u8; 32]>,
    /// Evaluator-pinned release digests for any archival `evidence/schemas/*`
    /// files (the evaluator never compiles or executes archive schemas).
    pub pinned_schema_digests: BTreeMap<String, [u8; 32]>,
    /// Evaluator-trusted BLAKE3 digests for verified `evidence/repro-manifest.cbor`
    /// files (any present manifest whose digest is absent fails closed).
    pub trusted_repro_manifest_digests: BTreeSet<[u8; 32]>,
}

/// Verdict for a single independent check in `ShareableReportVerificationV1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum CheckVerdict {
    Pass,
    UnverifiedSelfDeclared { reason: String },
    NotApplicable { reason: String },
    Unavailable { reason: String },
    Fail { code: String, detail: String },
}

impl CheckVerdict {
    fn fail(code: &str, detail: impl Into<String>) -> Self {
        Self::Fail {
            code: code.to_string(),
            detail: detail.into(),
        }
    }
}

/// Standalone `ShareableReportVerificationV1` JSON report with three
/// independent verdicts (`evidence_integrity`, `viewer_integrity`,
/// `replay_verification`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShareableReportVerificationV1 {
    pub schema_version: u64,
    pub evidence_closure_digest: Option<String>,
    pub viewer_digest: Option<String>,
    pub evidence_integrity: CheckVerdict,
    pub viewer_integrity: CheckVerdict,
    pub replay_verification: CheckVerdict,
}

/// Verify a shareable report bundle directory on disk offline.
#[must_use]
pub fn verify_shareable_report_dir(
    dir: &Path,
    opts: &ShareableReportVerifyOptions,
) -> ShareableReportVerificationV1 {
    match load_bundle_dir(dir) {
        Ok(loaded) => verify_loaded_bundle(&loaded, opts),
        Err(err) => fail_all(err.code, err.detail),
    }
}

/// Verify a shareable report `.zip` archive buffer offline.
#[must_use]
pub fn verify_shareable_report_zip(
    zip_bytes: &[u8],
    opts: &ShareableReportVerifyOptions,
) -> ShareableReportVerificationV1 {
    match load_bundle_zip(zip_bytes) {
        Ok(loaded) => verify_loaded_bundle(&loaded, opts),
        Err(err) => fail_all(err.code, err.detail),
    }
}

fn fail_all(code: &str, detail: String) -> ShareableReportVerificationV1 {
    ShareableReportVerificationV1 {
        schema_version: 1,
        evidence_closure_digest: None,
        viewer_digest: None,
        evidence_integrity: CheckVerdict::fail(code, detail.clone()),
        viewer_integrity: CheckVerdict::fail(code, detail.clone()),
        replay_verification: CheckVerdict::fail(code, detail),
    }
}

type TimelineCut = ([u8; 16], u64, u64);
type ViewerEntry = ([u8; 32], u64);
type VerifyErr = (&'static str, String);

#[derive(Debug)]
struct ParsedSrb1 {
    bundle_id: [u8; 16],
    preview_id: [u8; 16],
    mode_profiles: Vec<CborValue>,
    execution_profile: CborValue,
    execution_profile_kind: u64,
    replay_claim: u64,
    calibration_status: u64,
    timeline_cuts: Vec<TimelineCut>,
    evidence_members: Vec<ParsedMember>,
    viewer_entry: Option<ViewerEntry>,
    evidence_closure_digest: [u8; 32],
}

#[derive(Debug)]
struct ParsedMember {
    rel_path: String,
    state: u64,
    digest: Option<[u8; 32]>,
    byte_len: Option<u64>,
}

/// Verify a loaded bundle tree and return the 3 independent verdicts.
#[must_use]
pub fn verify_loaded_bundle(
    loaded: &LoadedBundle,
    opts: &ShareableReportVerifyOptions,
) -> ShareableReportVerificationV1 {
    let Some(index_bytes) = loaded.files.get("bundle-index.cbor") else {
        return fail_all(
            "missing-bundle-index",
            "bundle-index.cbor is missing".into(),
        );
    };
    let parsed = match parse_srb1_index(index_bytes) {
        Ok(p) => p,
        Err((code, detail)) => return fail_all(code, detail),
    };

    let ev_hex = encode_hex32(&parsed.evidence_closure_digest);
    let viewer_hex = parsed.viewer_entry.map(|(d, _)| encode_hex32(&d));

    let evidence_integrity = check_evidence_integrity(loaded, &parsed, opts);
    let viewer_integrity = check_viewer_integrity(loaded, &parsed, opts);
    let replay_verification = check_replay_verification(loaded, &parsed, opts);

    ShareableReportVerificationV1 {
        schema_version: 1,
        evidence_closure_digest: Some(ev_hex),
        viewer_digest: viewer_hex,
        evidence_integrity,
        viewer_integrity,
        replay_verification,
    }
}

fn check_evidence_integrity(
    loaded: &LoadedBundle,
    srb: &ParsedSrb1,
    opts: &ShareableReportVerifyOptions,
) -> CheckVerdict {
    if let Some(ref prefix) = loaded.wrapper_dir {
        let expected = format!("piglor-report-{}/", format_ulid_upper(srb.bundle_id));
        if *prefix != expected {
            return CheckVerdict::fail(
                "wrapper-dir-mismatch",
                format!("zip wrapper directory {prefix} does not match expected {expected}"),
            );
        }
    }
    if let Some(expected) = opts.expected_evidence_digest {
        if expected != srb.evidence_closure_digest {
            return CheckVerdict::fail(
                "evidence-digest-mismatch",
                "evidence_closure_digest does not match --expected-evidence-digest",
            );
        }
    }
    if let Err((code, detail)) = check_closed_archive_allowlist(loaded, srb) {
        return CheckVerdict::fail(code, detail);
    }
    let preview_bytes = match check_members_and_bijection(loaded, srb, opts) {
        Ok(bytes) => bytes,
        Err((code, detail)) => return CheckVerdict::fail(code, detail),
    };
    if let Err((code, detail)) = check_srp1_and_srt1_consistency(loaded, srb, preview_bytes) {
        return CheckVerdict::fail(code, detail);
    }
    CheckVerdict::Pass
}

fn is_allowed_bundle_dir(dir: &str, has_viewer: bool) -> bool {
    dir == "evidence/"
        || dir == "evidence/timelines/"
        || dir == "evidence/schemas/"
        || (has_viewer && dir == "viewer/")
}

fn check_closed_archive_allowlist(
    loaded: &LoadedBundle,
    srb: &ParsedSrb1,
) -> Result<(), VerifyErr> {
    let has_viewer = srb.viewer_entry.is_some();
    for dir in &loaded.dirs {
        if !is_allowed_bundle_dir(dir, has_viewer) {
            return Err((
                "disallowed-directory",
                format!("unexpected directory in bundle: {dir}"),
            ));
        }
    }
    let declared: BTreeSet<&str> = srb
        .evidence_members
        .iter()
        .map(|m| m.rel_path.as_str())
        .collect();
    for path in loaded.files.keys() {
        // Also enforce closed directory allowlist for implicit parent directories.
        if let Some((parent, _)) = path.rsplit_once('/') {
            let parent_dir = format!("{parent}/");
            if !is_allowed_bundle_dir(&parent_dir, has_viewer) {
                return Err((
                    "disallowed-directory",
                    format!("file under disallowed directory: {path}"),
                ));
            }
        }
        let allowed = path == "bundle-index.cbor"
            || path == "VERIFY.txt"
            || (has_viewer && path == "viewer/report.html")
            || declared.contains(path.as_str());
        if !allowed {
            return Err((
                "unexpected-file",
                format!("undeclared or disallowed file in bundle: {path}"),
            ));
        }
    }
    Ok(())
}

fn verify_present_member<'a>(
    loaded: &'a LoadedBundle,
    member: &ParsedMember,
    opts: &ShareableReportVerifyOptions,
) -> Result<&'a [u8], VerifyErr> {
    let Some(bytes) = loaded.files.get(&member.rel_path) else {
        return Err((
            "missing-evidence-member",
            format!("declared evidence member missing: {}", member.rel_path),
        ));
    };
    let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if member.byte_len != Some(actual_len) {
        return Err((
            "member-length-mismatch",
            format!("byte_len mismatch on {}", member.rel_path),
        ));
    }
    let actual_digest = member_digest(&member.rel_path, bytes);
    if member.digest != Some(actual_digest) {
        return Err((
            "member-digest-mismatch",
            format!("BLAKE3 digest mismatch on {}", member.rel_path),
        ));
    }
    if member.rel_path.starts_with("evidence/schemas/") {
        let raw_digest = *blake3::hash(bytes).as_bytes();
        if opts.pinned_schema_digests.get(&member.rel_path) != Some(&raw_digest) {
            return Err((
                "unpinned-schema-file",
                format!(
                    "archive schema {} does not match pinned release digest",
                    member.rel_path
                ),
            ));
        }
    }
    Ok(bytes.as_slice())
}

fn check_members_and_bijection<'a>(
    loaded: &'a LoadedBundle,
    srb: &ParsedSrb1,
    opts: &ShareableReportVerifyOptions,
) -> Result<&'a [u8], VerifyErr> {
    let mut preview_bytes: Option<&'a [u8]> = None;
    let mut timeline_member_paths: BTreeSet<&str> = BTreeSet::new();

    for member in &srb.evidence_members {
        if let Some((parent, _)) = member.rel_path.rsplit_once('/') {
            let parent_dir = format!("{parent}/");
            if !is_allowed_bundle_dir(&parent_dir, false) {
                return Err((
                    "disallowed-directory",
                    format!(
                        "evidence member under disallowed directory: {}",
                        member.rel_path
                    ),
                ));
            }
        }
        if member.rel_path.starts_with("evidence/timelines/") {
            timeline_member_paths.insert(member.rel_path.as_str());
        }
        if member.state == 3 {
            if member.rel_path == "evidence/preview-closure.cbor" {
                return Err((
                    "missing-preview-closure",
                    "evidence/preview-closure.cbor cannot have state=3".into(),
                ));
            }
            if loaded.files.contains_key(&member.rel_path) {
                return Err((
                    "evidence-missing-present",
                    format!("state=3 member must be absent: {}", member.rel_path),
                ));
            }
            continue;
        }
        let bytes = verify_present_member(loaded, member, opts)?;
        if member.rel_path == "evidence/preview-closure.cbor" {
            preview_bytes = Some(bytes);
        }
    }

    let Some(preview_slice) = preview_bytes else {
        return Err((
            "missing-preview-closure",
            "evidence/preview-closure.cbor is mandatory in evidence_members".into(),
        ));
    };

    let expected_tl_paths: BTreeSet<String> = srb
        .timeline_cuts
        .iter()
        .map(|(tid, _, _)| format!("evidence/timelines/{}.cbor", format_ulid_upper(*tid)))
        .collect();
    let expected_refs: BTreeSet<&str> = expected_tl_paths.iter().map(String::as_str).collect();
    if timeline_member_paths != expected_refs {
        return Err((
            "timeline-bijection-mismatch",
            "timeline_cuts and evidence/timelines/*.cbor members do not form a 1-to-1 bijection"
                .into(),
        ));
    }
    Ok(preview_slice)
}

fn check_srp1_and_srt1_consistency(
    loaded: &LoadedBundle,
    srb: &ParsedSrb1,
    preview_bytes: &[u8],
) -> Result<(), VerifyErr> {
    let srp = decode_canonical_cbor(preview_bytes, MAX_SRB1_CBOR_DEPTH)?;
    let CborValue::Array(items) = srp else {
        return Err(("invalid-srp1", "SRP1 root must be a CBOR array".into()));
    };
    if items.len() != 11
        || items[0] != CborValue::Text("SRP1".into())
        || cbor_u64(&items[1]) != Some(1)
        || cbor_u64(&items[6]).is_none_or(|a| a > 2)
    {
        return Err((
            "invalid-srp1",
            "invalid SRP1 header or availability_state".into(),
        ));
    }
    let CborValue::Bool(preview_degraded) = items[7] else {
        return Err(("invalid-srp1", "SRP1 preview_degraded must be bool".into()));
    };
    if !matches!(items[8], CborValue::Map(_))
        || !matches!(items[9], CborValue::Map(_))
        || !matches!(items[10], CborValue::Map(_) | CborValue::Null)
    {
        return Err((
            "invalid-srp1",
            "SRP1 leaf sections must be maps (or null for replay outcome)".into(),
        ));
    }
    if cbor_bytes16(&items[2]) != Some(srb.preview_id)
        || items[3] != CborValue::Array(srb.mode_profiles.clone())
        || items[4] != srb.execution_profile
        || cbor_u64(&items[5]) != Some(srb.calibration_status)
    {
        return Err((
            "srp1-srb1-mismatch",
            "SRP1 header fields do not match SRB1".into(),
        ));
    }
    check_srp1_degraded_consistency(&items[9], preview_degraded)?;

    let (embedded_max_claim, srp_erased_signal) =
        scan_srp1_claims_and_erasure(&items[9], &items[10])?;
    check_monotonic_replay_claim(
        srb,
        preview_degraded || srp_erased_signal,
        embedded_max_claim,
    )?;

    for (tid, _, at_seq) in &srb.timeline_cuts {
        let rel = format!("evidence/timelines/{}.cbor", format_ulid_upper(*tid));
        let Some(bytes) = loaded.files.get(&rel) else {
            continue;
        };
        verify_srt1(bytes, *tid, *at_seq)?;
    }
    Ok(())
}

fn check_srp1_degraded_consistency(
    preview_and_ensemble: &CborValue,
    preview_degraded: bool,
) -> Result<(), VerifyErr> {
    if let Some(state_val) = cbor_map_get(preview_and_ensemble, "decision_preview")
        .and_then(|dp| cbor_map_get(dp, "state"))
    {
        let CborValue::Text(state_str) = state_val else {
            return Err((
                "invalid-srp1",
                "SRP1 decision_preview.state must be text".into(),
            ));
        };
        if (state_str == "degraded") != preview_degraded {
            return Err((
                "srp1-degraded-mismatch",
                "SRP1 decision_preview.state contradicts preview_degraded flag".into(),
            ));
        }
    }
    Ok(())
}

fn check_monotonic_replay_claim(
    srb: &ParsedSrb1,
    srp_erased_or_degraded: bool,
    embedded_max_claim: u64,
) -> Result<(), VerifyErr> {
    let mut min_claim: u64 = embedded_max_claim;
    let mut preview_member_state: u64 = 0;
    let mut any_redacted_member = false;
    for m in &srb.evidence_members {
        if m.rel_path == "evidence/preview-closure.cbor" {
            preview_member_state = m.state;
        }
        if m.state == 3 {
            min_claim = min_claim.max(3);
        } else if m.state == 2 {
            min_claim = min_claim.max(2);
        } else if m.state == 1 {
            any_redacted_member = true;
            min_claim = min_claim.max(1);
        }
    }
    if srp_erased_or_degraded || any_redacted_member {
        if preview_member_state < 1 {
            return Err((
                "replay-claim-too-strong",
                "erased/redacted/degraded preview requires preview-closure.cbor state >= 1".into(),
            ));
        }
        min_claim = min_claim.max(1);
    }
    if srb.replay_claim < min_claim {
        return Err((
            "replay-claim-too-strong",
            format!(
                "SRB1 replay_claim {} is stronger than permitted minimum {min_claim}",
                srb.replay_claim
            ),
        ));
    }
    Ok(())
}

fn parse_replay_claim_text(val: &CborValue) -> Result<u64, VerifyErr> {
    let CborValue::Text(s) = val else {
        return Err(("invalid-srp1", "SRP1 replay_claim must be text".into()));
    };
    match s.as_str() {
        "exact" => Ok(0),
        "exact-authoritative-with-redacted-views" => Ok(1),
        "structural-only" => Ok(2),
        "unverifiable-artifacts-missing" => Ok(3),
        "incompatible-profile" => Ok(4),
        other => Err((
            "invalid-srp1",
            format!("unknown SRP1 replay_claim value: {other}"),
        )),
    }
}

fn scan_srp1_claims_and_erasure(
    pe: &CborValue,
    replay: &CborValue,
) -> Result<(u64, bool), VerifyErr> {
    let mut max_claim: u64 = 0;
    let mut erased_signal = false;

    let mut check_claim = |val: Option<&CborValue>| -> Result<(), VerifyErr> {
        if let Some(raw) = val {
            max_claim = max_claim.max(parse_replay_claim_text(raw)?);
        }
        Ok(())
    };

    if let Some(CborValue::Array(withheld)) = cbor_map_get(pe, "withheld") {
        for item in withheld {
            if matches!(cbor_map_get(item, "reason"), Some(CborValue::Text(r)) if r == "deleted") {
                erased_signal = true;
            }
        }
    }
    for sub in ["decision_preview", "preview_evidence"] {
        if let Some(cal) = cbor_map_get(pe, sub).and_then(|v| cbor_map_get(v, "calibration")) {
            if matches!(cbor_map_get(cal, "reason"), Some(CborValue::Text(r)) if r == "erased") {
                erased_signal = true;
            }
            check_claim(cbor_map_get(cal, "replay_claim"))?;
        }
    }
    check_claim(cbor_map_get(pe, "ensemble").and_then(|e| cbor_map_get(e, "replay_claim")))?;
    check_claim(
        cbor_map_get(pe, "decision_preview").and_then(|p| cbor_map_get(p, "replay_claim")),
    )?;
    check_claim(
        cbor_map_get(pe, "preview_evidence")
            .and_then(|e| cbor_map_get(e, "claims"))
            .and_then(|c| cbor_map_get(c, "replay_claim")),
    )?;
    check_claim(cbor_map_get(replay, "replay_claim"))?;
    Ok((max_claim, erased_signal))
}

fn cbor_map_get<'a>(val: &'a CborValue, key: &str) -> Option<&'a CborValue> {
    let CborValue::Map(entries) = val else {
        return None;
    };
    entries.iter().find_map(|(k, v)| match k {
        CborValue::Text(s) if s == key => Some(v),
        _ => None,
    })
}

fn verify_srt1(
    bytes: &[u8],
    expected_tid: [u8; 16],
    expected_at_seq: u64,
) -> Result<(), VerifyErr> {
    let val = decode_canonical_cbor(bytes, MAX_SRB1_CBOR_DEPTH)?;
    let CborValue::Array(items) = val else {
        return Err(("invalid-srt1", "SRT1 root must be a CBOR array".into()));
    };
    if items.len() != 5
        || items[0] != CborValue::Text("SRT1".into())
        || cbor_u64(&items[1]) != Some(1)
        || cbor_bytes16(&items[2]) != Some(expected_tid)
        || cbor_u64(&items[3]) != Some(expected_at_seq)
    {
        return Err((
            "srt1-srb1-mismatch",
            "SRT1 header does not match SRB1 cut".into(),
        ));
    }
    let CborValue::Array(events) = &items[4] else {
        return Err(("invalid-srt1", "SRT1 events must be a CBOR array".into()));
    };
    let mut prev_seq: Option<u64> = None;
    for ev in events {
        let CborValue::Array(row) = ev else {
            return Err((
                "invalid-srt1",
                "SRT1 event row must be a 5-element array".into(),
            ));
        };
        if row.len() != 5 {
            return Err(("invalid-srt1", "SRT1 event row length must be 5".into()));
        }
        let Some(seq) = cbor_u64(&row[0]) else {
            return Err(("invalid-srt1", "SRT1 event seq must be u64".into()));
        };
        if seq > expected_at_seq || prev_seq.is_some_and(|p| seq <= p) {
            return Err((
                "invalid-srt1-seq",
                "SRT1 event seq out of order or exceeds at_seq".into(),
            ));
        }
        if cbor_bytes16(&row[1]).is_none()
            || cbor_bytes16(&row[2]).is_none()
            || !matches!(row[3], CborValue::Text(ref s) if !s.is_empty() && s.len() <= 256)
            || !matches!(row[4], CborValue::Bytes(_))
        {
            return Err(("invalid-srt1", "malformed SRT1 event row fields".into()));
        }
        prev_seq = Some(seq);
    }
    Ok(())
}

fn check_viewer_integrity(
    loaded: &LoadedBundle,
    srb: &ParsedSrb1,
    opts: &ShareableReportVerifyOptions,
) -> CheckVerdict {
    let html = loaded.files.get("viewer/report.html");
    match (srb.viewer_entry, html) {
        (None, None) => CheckVerdict::NotApplicable {
            reason: "viewer-omitted".to_string(),
        },
        (None, Some(_)) => CheckVerdict::fail(
            "tampered-or-missing-viewer",
            "viewer/report.html exists when viewer_entry is null",
        ),
        (Some(_), None) => CheckVerdict::fail(
            "tampered-or-missing-viewer",
            "viewer/report.html missing when viewer_entry is non-null",
        ),
        (Some((declared_digest, declared_len)), Some(bytes)) => {
            let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            let actual_digest = viewer_digest(bytes);
            if actual_len != declared_len || actual_digest != declared_digest {
                return CheckVerdict::fail(
                    "tampered-or-missing-viewer",
                    "viewer/report.html digest or byte_len differs from viewer_entry",
                );
            }
            match opts.expected_viewer_digest {
                None => CheckVerdict::UnverifiedSelfDeclared {
                    reason: "no --expected-viewer-digest supplied out-of-band".to_string(),
                },
                Some(expected) if expected == actual_digest => CheckVerdict::Pass,
                Some(_) => CheckVerdict::fail(
                    "tampered-or-missing-viewer",
                    "viewer_digest does not match --expected-viewer-digest",
                ),
            }
        }
    }
}

fn check_replay_verification(
    loaded: &LoadedBundle,
    srb: &ParsedSrb1,
    opts: &ShareableReportVerifyOptions,
) -> CheckVerdict {
    let Some(manifest_bytes) = loaded.files.get("evidence/repro-manifest.cbor") else {
        return CheckVerdict::NotApplicable {
            reason: "no-repro-manifest".to_string(),
        };
    };
    // Always validate manifest structure/trust BEFORE profile availability so
    // an untrusted or malformed manifest unconditionally fails with invalid-manifest.
    if decode_canonical_cbor(manifest_bytes, MAX_SRB1_CBOR_DEPTH).is_err() {
        return CheckVerdict::fail("invalid-manifest", "repro-manifest.cbor is malformed CBOR");
    }
    let raw_digest = *blake3::hash(manifest_bytes).as_bytes();
    if !opts.trusted_repro_manifest_digests.contains(&raw_digest) {
        return CheckVerdict::fail(
            "invalid-manifest",
            "repro-manifest.cbor lacks a trusted release digest",
        );
    }
    if srb.execution_profile_kind == 0 {
        CheckVerdict::Unavailable {
            reason: "profile-not-installed".to_string(),
        }
    } else {
        CheckVerdict::Unavailable {
            reason: "replay-executor-not-configured".to_string(),
        }
    }
}

fn parse_srb1_index(bytes: &[u8]) -> Result<ParsedSrb1, VerifyErr> {
    if bytes.len() > MAX_SRB1_INDEX_BYTES {
        return Err((
            "bundle-index-too-large",
            "bundle-index.cbor exceeds 262,144 bytes".into(),
        ));
    }
    let val = decode_canonical_cbor(bytes, MAX_SRB1_CBOR_DEPTH)?;
    let CborValue::Array(items) = val else {
        return Err((
            "invalid-srb1",
            "SRB1 root must be an 11-element array".into(),
        ));
    };
    if items.len() != 11
        || items[0] != CborValue::Text("SRB1".into())
        || cbor_u64(&items[1]) != Some(1)
    {
        return Err(("invalid-srb1", "invalid SRB1 header".into()));
    }
    let Some(bundle_id) = cbor_bytes16(&items[2]) else {
        return Err(("invalid-srb1", "SRB1 bundle_id must be bstr(16)".into()));
    };
    let Some(preview_id) = cbor_bytes16(&items[3]) else {
        return Err(("invalid-srb1", "SRB1 preview_id must be bstr(16)".into()));
    };
    let mode_profiles = validate_mode_profiles_cbor(&items[4])?;
    let execution_profile_kind = validate_execution_profile_cbor(&items[5])?;
    let Some(replay_claim) = cbor_u64(&items[6]).filter(|&c| c <= 4) else {
        return Err(("invalid-srb1", "replay_claim must be 0..=4".into()));
    };
    let Some(calibration_status) = cbor_u64(&items[7]).filter(|&c| c <= 2) else {
        return Err(("invalid-srb1", "calibration_status must be 0..=2".into()));
    };
    let timeline_cuts = parse_timeline_cuts(&items[8])?;
    let evidence_members = parse_evidence_members(&items[9])?;
    let viewer_entry = parse_viewer_entry(&items[10])?;

    let array_0_to_9 = CborValue::Array(items[..10].to_vec());
    let fields_0_to_9 = encode_cbor_checked(&array_0_to_9)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_EVIDENCE);
    hasher.update(&fields_0_to_9);
    let evidence_closure_digest = *hasher.finalize().as_bytes();

    Ok(ParsedSrb1 {
        bundle_id,
        preview_id,
        mode_profiles,
        execution_profile: items[5].clone(),
        execution_profile_kind,
        replay_claim,
        calibration_status,
        timeline_cuts,
        evidence_members,
        viewer_entry,
        evidence_closure_digest,
    })
}

fn validate_mode_profiles_cbor(val: &CborValue) -> Result<Vec<CborValue>, VerifyErr> {
    let CborValue::Array(rows) = val else {
        return Err((
            "invalid-srb1",
            "produced_under_mode_profiles must be array".into(),
        ));
    };
    if rows.is_empty() || rows.len() > 64 {
        return Err((
            "invalid-srb1",
            "produced_under_mode_profiles out of 1..=64".into(),
        ));
    }
    let mut prev: Option<(u64, &[u8])> = None;
    for row in rows {
        let CborValue::Array(cols) = row else {
            return Err((
                "invalid-srb1",
                "mode_profile row must be 3-element array".into(),
            ));
        };
        if cols.len() != 3 {
            return Err((
                "invalid-srb1",
                "mode_profile row must have 3 elements".into(),
            ));
        }
        let CborValue::Text(id) = &cols[0] else {
            return Err(("invalid-srb1", "mode_profile_id must be tstr".into()));
        };
        if id.is_empty() || id.len() > 64 || cbor_bytes32(&cols[1]).is_none() {
            return Err(("invalid-srb1", "invalid mode_profile_id or digest".into()));
        }
        let Some(epoch) = cbor_u64(&cols[2]) else {
            return Err(("invalid-srb1", "binding_epoch must be u64".into()));
        };
        let key = (epoch, id.as_bytes());
        if prev.is_some_and(|p| key <= p) {
            return Err((
                "invalid-srb1",
                "produced_under_mode_profiles must be strictly sorted".into(),
            ));
        }
        prev = Some(key);
    }
    Ok(rows.clone())
}

fn validate_execution_profile_cbor(val: &CborValue) -> Result<u64, VerifyErr> {
    let CborValue::Array(cols) = val else {
        return Err((
            "invalid-srb1",
            "execution_profile must be a CBOR array".into(),
        ));
    };
    match cols.first().and_then(cbor_u64) {
        Some(0) if cols.len() == 2 => {
            if matches!(&cols[1], CborValue::Text(r) if !r.is_empty() && r.len() <= 64) {
                Ok(0)
            } else {
                Err((
                    "invalid-srb1",
                    "unavailable execution_profile reason must be tstr(1..=64)".into(),
                ))
            }
        }
        Some(1) if cols.len() == 3 => {
            if matches!(&cols[1], CborValue::Text(id) if !id.is_empty() && id.len() <= 64)
                && cbor_bytes32(&cols[2]).is_some()
            {
                Ok(1)
            } else {
                Err((
                    "invalid-srb1",
                    "installed execution_profile id/digest invalid".into(),
                ))
            }
        }
        _ => Err(("invalid-srb1", "invalid execution_profile variant".into())),
    }
}

fn parse_timeline_cuts(val: &CborValue) -> Result<Vec<TimelineCut>, VerifyErr> {
    let CborValue::Array(rows) = val else {
        return Err(("invalid-srb1", "timeline_cuts must be an array".into()));
    };
    if rows.is_empty() || rows.len() > 64 {
        return Err(("invalid-srb1", "timeline_cuts must have 1..=64 rows".into()));
    }
    let mut out = Vec::with_capacity(rows.len());
    let mut seen_tids = BTreeSet::new();
    let mut prev_key: Option<(u64, [u8; 16])> = None;
    for row in rows {
        let CborValue::Array(cols) = row else {
            return Err((
                "invalid-srb1",
                "timeline_cut row must be 3-element array".into(),
            ));
        };
        if cols.len() != 3 {
            return Err((
                "invalid-srb1",
                "timeline_cut row must have 3 elements".into(),
            ));
        }
        let Some(tid) = cbor_bytes16(&cols[0]) else {
            return Err(("invalid-srb1", "timeline_id must be bstr(16)".into()));
        };
        let Some(role) = cbor_u64(&cols[1]).filter(|&r| r <= 3) else {
            return Err(("invalid-srb1", "timeline role must be 0..=3".into()));
        };
        let Some(at_seq) = cbor_u64(&cols[2]) else {
            return Err(("invalid-srb1", "at_seq must be u64".into()));
        };
        if !seen_tids.insert(tid) {
            return Err((
                "duplicate-timeline-id",
                "duplicate timeline_id in timeline_cuts".into(),
            ));
        }
        let sort_key = (role, tid);
        if prev_key.is_some_and(|p| sort_key <= p) {
            return Err((
                "unsorted-timeline-cuts",
                "timeline_cuts must be strictly sorted by (role, timeline_id)".into(),
            ));
        }
        prev_key = Some(sort_key);
        out.push((tid, role, at_seq));
    }
    Ok(out)
}

fn parse_evidence_members(val: &CborValue) -> Result<Vec<ParsedMember>, VerifyErr> {
    let CborValue::Array(rows) = val else {
        return Err(("invalid-srb1", "evidence_members must be an array".into()));
    };
    if rows.is_empty() || rows.len() > 1016 {
        return Err((
            "invalid-srb1",
            "evidence_members must have 1..=1016 rows".into(),
        ));
    }
    let mut out = Vec::with_capacity(rows.len());
    let mut prev_path: Option<String> = None;
    for row in rows {
        let CborValue::Array(cols) = row else {
            return Err((
                "invalid-srb1",
                "evidence_member row must be 5-element array".into(),
            ));
        };
        if cols.len() != 5 {
            return Err((
                "invalid-srb1",
                "evidence_member row must have 5 elements".into(),
            ));
        }
        let CborValue::Text(rel_path) = &cols[0] else {
            return Err(("invalid-srb1", "rel_path must be tstr".into()));
        };
        if !rel_path.starts_with("evidence/")
            || rel_path.len() > 256
            || validate_rel_path_syntax(rel_path).is_err()
        {
            return Err((
                "disallowed-member-path",
                format!("invalid evidence path: {rel_path}"),
            ));
        }
        if !matches!(&cols[1], CborValue::Text(mt) if !mt.is_empty() && mt.len() <= 128) {
            return Err(("invalid-srb1", "media_type must be tstr(1..=128)".into()));
        }
        if prev_path
            .as_ref()
            .is_some_and(|p| rel_path.as_bytes() <= p.as_bytes())
        {
            return Err((
                "unsorted-members",
                "evidence_members must be strictly sorted".into(),
            ));
        }
        prev_path = Some(rel_path.clone());
        let Some(state) = cbor_u64(&cols[2]).filter(|&s| s <= 3) else {
            return Err(("invalid-srb1", "member state must be 0..=3".into()));
        };
        let digest = match &cols[3] {
            CborValue::Null => None,
            other => Some(cbor_bytes32(other).ok_or_else(|| {
                (
                    "invalid-srb1",
                    "member digest must be bstr(32) or null".into(),
                )
            })?),
        };
        let byte_len =
            match &cols[4] {
                CborValue::Null => None,
                other => Some(cbor_u64(other).ok_or_else(|| {
                    ("invalid-srb1", "member byte_len must be u64 or null".into())
                })?),
            };
        let valid_nullability = (state == 3 && digest.is_none() && byte_len.is_none())
            || (state != 3 && digest.is_some() && byte_len.is_some());
        if !valid_nullability {
            return Err((
                "invalid-member-state",
                "digest and byte_len must both be null iff state == 3".into(),
            ));
        }
        out.push(ParsedMember {
            rel_path: rel_path.clone(),
            state,
            digest,
            byte_len,
        });
    }
    Ok(out)
}

fn parse_viewer_entry(val: &CborValue) -> Result<Option<ViewerEntry>, VerifyErr> {
    match val {
        CborValue::Null => Ok(None),
        CborValue::Array(cols)
            if cols.len() == 3 && cols[0] == CborValue::Text("viewer/report.html".into()) =>
        {
            let Some(digest) = cbor_bytes32(&cols[1]) else {
                return Err((
                    "invalid-srb1",
                    "viewer_entry digest must be bstr(32)".into(),
                ));
            };
            let Some(len) = cbor_u64(&cols[2]) else {
                return Err(("invalid-srb1", "viewer_entry byte_len must be u64".into()));
            };
            Ok(Some((digest, len)))
        }
        _ => Err(("invalid-srb1", "invalid viewer_entry".into())),
    }
}

fn encode_cbor_checked(val: &CborValue) -> Result<Vec<u8>, VerifyErr> {
    let mut out = Vec::new();
    ciborium::into_writer(val, &mut out)
        .map_err(|err| ("cbor-encode-failed", format!("CBOR encode failed: {err}")))?;
    Ok(out)
}

fn decode_canonical_cbor(bytes: &[u8], max_depth: usize) -> Result<CborValue, VerifyErr> {
    let mut cursor = std::io::Cursor::new(bytes);
    let val: CborValue = ciborium::from_reader(&mut cursor)
        .map_err(|err| ("invalid-cbor", format!("CBOR decode failed: {err}")))?;
    if usize::try_from(cursor.position()).unwrap_or(usize::MAX) != bytes.len() {
        return Err((
            "trailing-cbor-bytes",
            "trailing bytes after CBOR value".into(),
        ));
    }
    check_cbor_depth_and_order(&val, 1, max_depth)?;
    let reencoded = encode_cbor_checked(&val)?;
    if reencoded != bytes {
        return Err((
            "non-canonical-cbor",
            "CBOR bytes are not RFC 8949 canonical".into(),
        ));
    }
    Ok(val)
}

fn check_cbor_depth_and_order(
    val: &CborValue,
    depth: usize,
    max_depth: usize,
) -> Result<(), VerifyErr> {
    if depth > max_depth {
        return Err((
            "cbor-depth-exceeded",
            format!("CBOR depth exceeds {max_depth}"),
        ));
    }
    match val {
        CborValue::Array(items) => {
            for item in items {
                check_cbor_depth_and_order(item, depth + 1, max_depth)?;
            }
        }
        CborValue::Map(entries) => {
            let mut prev_key_bytes: Option<Vec<u8>> = None;
            for (k, v) in entries {
                check_cbor_depth_and_order(k, depth + 1, max_depth)?;
                check_cbor_depth_and_order(v, depth + 1, max_depth)?;
                let key_bytes = encode_cbor_checked(k)?;
                if prev_key_bytes.as_ref().is_some_and(|p| key_bytes <= *p) {
                    return Err((
                        "non-canonical-cbor",
                        "CBOR map keys must be unique and sorted in RFC 8949 \
                         section 4.2.1 byte order"
                            .into(),
                    ));
                }
                prev_key_bytes = Some(key_bytes);
            }
        }
        CborValue::Tag(_, _) | CborValue::Float(_) => {
            return Err((
                "forbidden-cbor-type",
                "CBOR tags and floats are forbidden".into(),
            ));
        }
        _ => {}
    }
    Ok(())
}

fn cbor_u64(val: &CborValue) -> Option<u64> {
    match val {
        CborValue::Integer(int) => u64::try_from(*int).ok(),
        _ => None,
    }
}

fn cbor_bytes16(val: &CborValue) -> Option<[u8; 16]> {
    match val {
        CborValue::Bytes(b) => b.as_slice().try_into().ok(),
        _ => None,
    }
}

fn cbor_bytes32(val: &CborValue) -> Option<[u8; 32]> {
    match val {
        CborValue::Bytes(b) => b.as_slice().try_into().ok(),
        _ => None,
    }
}

fn member_digest(rel_path: &str, bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_MEMBER);
    hasher.update(rel_path.as_bytes());
    hasher.update(b"\0");
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

fn viewer_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_VIEWER);
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

fn encode_hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Format 16 big-endian ULID bytes as canonical 26-char Crockford Base32 uppercase.
fn format_ulid_upper(bytes: [u8; 16]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut v = u128::from_be_bytes(bytes);
    let mut chars = [0_u8; 26];
    for idx in (0..26).rev() {
        let nibble = usize::from(v.to_le_bytes()[0] & 0x1f);
        chars[idx] = ALPHABET[nibble];
        v >>= 5;
    }
    chars.into_iter().map(char::from).collect()
}
