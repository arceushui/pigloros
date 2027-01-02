//! Offline verification tests for `SRB1` / `SRP1` / `SRT1` bundles.
//!
//! Covers trojan viewer defense, post-erasure `ReplayClaim` rules, replay
//! manifest verification posture, and hardened `.zip`/directory traversal.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ciborium::value::Value as CborValue;

use super::zip_reader::{
    crc32_ieee, load_bundle_dir, load_bundle_zip, validate_rel_path_syntax, LoadedBundle,
    MAX_SRB1_BUNDLE_BYTES,
};
use super::{
    decode_canonical_cbor, format_ulid_upper, member_digest, parse_evidence_members,
    parse_srb1_index, parse_timeline_cuts, parse_viewer_entry, scan_srp1_claims_and_erasure,
    validate_execution_profile_cbor, validate_mode_profiles_cbor, verify_loaded_bundle,
    verify_shareable_report_dir, verify_shareable_report_zip, verify_srt1, viewer_digest,
    CheckVerdict, ShareableReportVerifyOptions, MAX_SRB1_CBOR_DEPTH, MAX_SRB1_INDEX_BYTES,
};

const PREVIEW_ID: [u8; 16] = [0x01; 16];
const BUNDLE_ID: [u8; 16] = [0x02; 16];
const TIMELINE_ID: [u8; 16] = [0x03; 16];
const TIMELINE_ID_2: [u8; 16] = [0x06; 16];
const EVENT_ID: [u8; 16] = [0x04; 16];
const ENTITY_ID: [u8; 16] = [0x05; 16];
const MODE_DIGEST: [u8; 32] = [0xaa; 32];
const PROFILE_DIGEST: [u8; 32] = [0xbb; 32];

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("pos-srb1-{label}-{}-{id}", std::process::id()));
        drop(fs::remove_dir_all(&path));
        assert!(fs::create_dir_all(&path).is_ok());
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.path));
    }
}

fn encode_cbor(val: &CborValue) -> Vec<u8> {
    let mut buf = Vec::new();
    assert!(ciborium::into_writer(val, &mut buf).is_ok());
    buf
}

fn build_stored_zip(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
    build_zip_with_opts(entries, 0x0800, 0, &[])
}

fn build_zip_with_opts(
    entries: &[(&str, &[u8], u32)],
    flags: u16,
    method: u16,
    extra: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    let extra_len = u16::try_from(extra.len()).unwrap_or(0);
    for &(name, data, ext_attr) in entries {
        let off = u32::try_from(out.len()).unwrap_or(0);
        let size = u32::try_from(data.len()).unwrap_or(0);
        let nlen = u16::try_from(name.len()).unwrap_or(0);
        let crc = crc32_ieee(data);
        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(&extra_len.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(extra);
        out.extend_from_slice(data);

        cd.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        cd.extend_from_slice(&((3_u16 << 8) | 0x0014).to_le_bytes());
        cd.extend_from_slice(&20_u16.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&nlen.to_le_bytes());
        cd.extend_from_slice(&extra_len.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&ext_attr.to_le_bytes());
        cd.extend_from_slice(&off.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
        cd.extend_from_slice(extra);
    }
    let cd_off = u32::try_from(out.len()).unwrap_or(0);
    let cd_size = u32::try_from(cd.len()).unwrap_or(0);
    let count = u16::try_from(entries.len()).unwrap_or(0);
    out.extend_from_slice(&cd);
    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out
}

fn default_mode_profiles() -> CborValue {
    CborValue::Array(vec![CborValue::Array(vec![
        CborValue::Text("gateway-mode-local-v1".into()),
        CborValue::Bytes(MODE_DIGEST.to_vec()),
        CborValue::Integer(1.into()),
    ])])
}

fn unavailable_exec_profile() -> CborValue {
    CborValue::Array(vec![
        CborValue::Integer(0.into()),
        CborValue::Text("not-installed".into()),
    ])
}

fn installed_exec_profile() -> CborValue {
    CborValue::Array(vec![
        CborValue::Integer(1.into()),
        CborValue::Text("profile-v1".into()),
        CborValue::Bytes(PROFILE_DIGEST.to_vec()),
    ])
}

fn build_srp1_custom(
    ep: &CborValue,
    preview_degraded: bool,
    pe: CborValue,
    replay: CborValue,
) -> Vec<u8> {
    let srp1 = CborValue::Array(vec![
        CborValue::Text("SRP1".into()),
        CborValue::Integer(1.into()),
        CborValue::Bytes(PREVIEW_ID.to_vec()),
        default_mode_profiles(),
        ep.clone(),
        CborValue::Integer(0.into()),
        CborValue::Integer(0.into()),
        CborValue::Bool(preview_degraded),
        CborValue::Map(vec![]),
        pe,
        replay,
    ]);
    encode_cbor(&srp1)
}

fn build_srt1_bytes() -> Vec<u8> {
    let srt1 = CborValue::Array(vec![
        CborValue::Text("SRT1".into()),
        CborValue::Integer(1.into()),
        CborValue::Bytes(TIMELINE_ID.to_vec()),
        CborValue::Integer(2.into()),
        CborValue::Array(vec![
            CborValue::Array(vec![
                CborValue::Integer(1.into()),
                CborValue::Bytes(EVENT_ID.to_vec()),
                CborValue::Bytes(ENTITY_ID.to_vec()),
                CborValue::Text("society.signal".into()),
                CborValue::Bytes(vec![0xa0]),
            ]),
            CborValue::Array(vec![
                CborValue::Integer(2.into()),
                CborValue::Bytes(EVENT_ID.to_vec()),
                CborValue::Bytes(ENTITY_ID.to_vec()),
                CborValue::Text("society.signal".into()),
                CborValue::Bytes(vec![0xa0]),
            ]),
        ]),
    ]);
    encode_cbor(&srt1)
}

struct BundleSpec {
    include_viewer: bool,
    replay_claim: u64,
    preview_degraded: bool,
    preview_state_override: Option<u64>,
    tl_state: u64,
    installed_profile: bool,
    pe_map: CborValue,
    replay_outcome: CborValue,
    extra_members: Vec<(String, u64, Option<Vec<u8>>)>,
}

impl Default for BundleSpec {
    fn default() -> Self {
        Self {
            include_viewer: false,
            replay_claim: 0,
            preview_degraded: false,
            preview_state_override: None,
            tl_state: 0,
            installed_profile: false,
            pe_map: CborValue::Map(vec![]),
            replay_outcome: CborValue::Null,
            extra_members: Vec::new(),
        }
    }
}

fn make_member_row(rel: &str, state: u64, data: Option<&[u8]>) -> CborValue {
    if state == 3 {
        CborValue::Array(vec![
            CborValue::Text(rel.into()),
            CborValue::Text("application/cbor".into()),
            CborValue::Integer(3.into()),
            CborValue::Null,
            CborValue::Null,
        ])
    } else {
        let bytes = data.unwrap_or(&[]);
        let len = u64::try_from(bytes.len()).unwrap_or(0);
        CborValue::Array(vec![
            CborValue::Text(rel.into()),
            CborValue::Text("application/cbor".into()),
            CborValue::Integer(state.into()),
            CborValue::Bytes(member_digest(rel, bytes).to_vec()),
            CborValue::Integer(len.into()),
        ])
    }
}

fn encode_srb1_index_with_digest(
    ep: CborValue,
    replay_claim: u64,
    member_rows: Vec<CborValue>,
    viewer_entry: CborValue,
) -> (Vec<u8>, [u8; 32]) {
    let fields_0_to_9 = vec![
        CborValue::Text("SRB1".into()),
        CborValue::Integer(1.into()),
        CborValue::Bytes(BUNDLE_ID.to_vec()),
        CborValue::Bytes(PREVIEW_ID.to_vec()),
        default_mode_profiles(),
        ep,
        CborValue::Integer(replay_claim.into()),
        CborValue::Integer(0.into()),
        CborValue::Array(vec![CborValue::Array(vec![
            CborValue::Bytes(TIMELINE_ID.to_vec()),
            CborValue::Integer(0.into()),
            CborValue::Integer(2.into()),
        ])]),
        CborValue::Array(member_rows),
    ];
    let mut ev_hasher = blake3::Hasher::new();
    ev_hasher.update(super::DOMAIN_EVIDENCE);
    ev_hasher.update(&encode_cbor(&CborValue::Array(fields_0_to_9.clone())));
    let ev_digest = *ev_hasher.finalize().as_bytes();
    let mut all_fields = fields_0_to_9;
    all_fields.push(viewer_entry);
    (encode_cbor(&CborValue::Array(all_fields)), ev_digest)
}

fn build_bundle(spec: &BundleSpec) -> (LoadedBundle, [u8; 32], Option<[u8; 32]>) {
    let ep = if spec.installed_profile {
        installed_exec_profile()
    } else {
        unavailable_exec_profile()
    };
    let preview_cbor = build_srp1_custom(
        &ep,
        spec.preview_degraded,
        spec.pe_map.clone(),
        spec.replay_outcome.clone(),
    );
    let timeline_cbor = build_srt1_bytes();
    let tl_rel = format!("evidence/timelines/{}.cbor", format_ulid_upper(TIMELINE_ID));
    let preview_rel = "evidence/preview-closure.cbor".to_string();
    let preview_state = spec
        .preview_state_override
        .unwrap_or_else(|| u64::from(spec.preview_degraded));

    let mut all_members: Vec<(String, u64, Option<Vec<u8>>)> = vec![
        (preview_rel, preview_state, Some(preview_cbor)),
        (
            tl_rel,
            spec.tl_state,
            (spec.tl_state != 3).then_some(timeline_cbor),
        ),
    ];
    all_members.extend(spec.extra_members.clone());
    all_members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let member_rows: Vec<CborValue> = all_members
        .iter()
        .map(|(rel, st, data)| make_member_row(rel, *st, data.as_deref()))
        .collect();

    let viewer_html = b"<!DOCTYPE html><html></html>".to_vec();
    let (viewer_entry, v_digest) = if spec.include_viewer {
        let d = viewer_digest(&viewer_html);
        let vlen = u64::try_from(viewer_html.len()).unwrap_or(0);
        (
            CborValue::Array(vec![
                CborValue::Text("viewer/report.html".into()),
                CborValue::Bytes(d.to_vec()),
                CborValue::Integer(vlen.into()),
            ]),
            Some(d),
        )
    } else {
        (CborValue::Null, None)
    };

    let (index_bytes, ev_digest) =
        encode_srb1_index_with_digest(ep, spec.replay_claim, member_rows, viewer_entry);

    let mut files = BTreeMap::new();
    files.insert("bundle-index.cbor".into(), index_bytes);
    let mut dirs = BTreeSet::new();
    dirs.insert("evidence/".into());
    dirs.insert("evidence/timelines/".into());
    for (rel, st, data) in all_members {
        if rel.starts_with("evidence/schemas/") {
            dirs.insert("evidence/schemas/".into());
        }
        if st != 3 {
            if let Some(bytes) = data {
                files.insert(rel, bytes);
            }
        }
    }
    if spec.include_viewer {
        files.insert("viewer/report.html".into(), viewer_html);
        dirs.insert("viewer/".into());
    }
    (
        LoadedBundle {
            wrapper_dir: None,
            files,
            dirs,
        },
        ev_digest,
        v_digest,
    )
}

#[test]
fn valid_dir_and_zip_bundles_verify_and_enforce_wrapper_ulid() {
    let (bundle, ev_digest, v_digest) = build_bundle(&BundleSpec {
        include_viewer: true,
        ..BundleSpec::default()
    });

    // Without --expected-viewer-digest -> unverified-self-declared (never pass).
    let no_v = verify_loaded_bundle(
        &bundle,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert_eq!(no_v.evidence_integrity, CheckVerdict::Pass);
    assert!(matches!(
        no_v.viewer_integrity,
        CheckVerdict::UnverifiedSelfDeclared { .. }
    ));
    assert!(matches!(
        no_v.replay_verification,
        CheckVerdict::NotApplicable { .. }
    ));

    // Round-trip through real directory on disk + verify_shareable_report_dir.
    let tmp = TempDir::new("dir-ok");
    for (rel, bytes) in &bundle.files {
        let dest = tmp.path().join(rel);
        if let Some(p) = dest.parent() {
            assert!(fs::create_dir_all(p).is_ok());
        }
        assert!(fs::write(&dest, bytes).is_ok());
    }
    assert!(fs::write(tmp.path().join("VERIFY.txt"), b"verify").is_ok());
    let dir_res = verify_shareable_report_dir(
        tmp.path(),
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            expected_viewer_digest: v_digest,
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert_eq!(dir_res.evidence_integrity, CheckVerdict::Pass);
    assert_eq!(dir_res.viewer_integrity, CheckVerdict::Pass);
}

#[test]
fn valid_zip_bundle_enforces_wrapper_ulid_and_entrypoint_errors() {
    let (bundle, ev_digest, v_digest) = build_bundle(&BundleSpec {
        include_viewer: true,
        ..BundleSpec::default()
    });

    // Matching wrapper prefix piglor-report-<ULID>/ passes.
    let expected_wrapper = format!("piglor-report-{}/", format_ulid_upper(BUNDLE_ID));
    let mut owned_entries: Vec<(String, Vec<u8>, u32)> = vec![
        (expected_wrapper.clone(), vec![], 0o040_755_u32 << 16),
        (
            format!("{expected_wrapper}evidence/"),
            vec![],
            0o040_755_u32 << 16,
        ),
    ];
    for (k, v) in &bundle.files {
        owned_entries.push((
            format!("{expected_wrapper}{k}"),
            v.clone(),
            0o100_644_u32 << 16,
        ));
    }
    let zip_refs: Vec<(&str, &[u8], u32)> = owned_entries
        .iter()
        .map(|(k, v, m)| (k.as_str(), v.as_slice(), *m))
        .collect();
    let zip_bytes = build_stored_zip(&zip_refs);
    let zip_verdict = verify_shareable_report_zip(
        &zip_bytes,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            expected_viewer_digest: v_digest,
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert_eq!(zip_verdict.evidence_integrity, CheckVerdict::Pass);
    assert_eq!(zip_verdict.viewer_integrity, CheckVerdict::Pass);

    // Mismatched wrapper prefix fails with wrapper-dir-mismatch.
    let bad_entries: Vec<(String, &[u8])> = bundle
        .files
        .iter()
        .map(|(k, v)| (format!("piglor-report-WRONGULID/{k}"), v.as_slice()))
        .collect();
    let bad_refs: Vec<(&str, &[u8], u32)> = bad_entries
        .iter()
        .map(|(k, v)| (k.as_str(), *v, 0o100_644_u32 << 16))
        .collect();
    let bad_zip = build_stored_zip(&bad_refs);
    let mismatch_verdict =
        verify_shareable_report_zip(&bad_zip, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        mismatch_verdict.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "wrapper-dir-mismatch"
    ));

    // Error paths on dir and zip entrypoints.
    let tmp = TempDir::new("zip-err");
    let missing_dir_verdict = verify_shareable_report_dir(
        &tmp.path().join("does-not-exist"),
        &ShareableReportVerifyOptions::default(),
    );
    assert!(matches!(
        missing_dir_verdict.evidence_integrity,
        CheckVerdict::Fail { .. }
    ));
    let corrupt_zip_verdict =
        verify_shareable_report_zip(b"not-a-zip", &ShareableReportVerifyOptions::default());
    assert!(matches!(
        corrupt_zip_verdict.evidence_integrity,
        CheckVerdict::Fail { .. }
    ));
}

#[test]
fn evidence_integrity_allowlist_members_schemas_and_bijection_paths() {
    // Missing bundle-index.cbor.
    let empty = LoadedBundle {
        wrapper_dir: None,
        files: BTreeMap::new(),
        dirs: BTreeSet::new(),
    };
    let r = verify_loaded_bundle(&empty, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "missing-bundle-index"
    ));

    // Invalid bundle-index.cbor.
    let mut bad_idx = empty;
    bad_idx.files.insert("bundle-index.cbor".into(), vec![0xff]);
    let r = verify_loaded_bundle(&bad_idx, &ShareableReportVerifyOptions::default());
    assert!(matches!(r.evidence_integrity, CheckVerdict::Fail { .. }));

    // Expected evidence digest mismatch.
    let (bundle, _, _) = build_bundle(&BundleSpec::default());
    let r = verify_loaded_bundle(
        &bundle,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some([0x99; 32]),
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert!(matches!(
        r.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "evidence-digest-mismatch"
    ));

    // Disallowed dir in dirs.
    let mut bad_dir = bundle.clone();
    bad_dir.dirs.insert("viewer/".into());
    let r = verify_loaded_bundle(&bad_dir, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "disallowed-directory"
    ));

    // File under disallowed implicit parent dir.
    let mut bad_parent = bundle.clone();
    bad_parent.files.insert("evil/x.txt".into(), b"hi".to_vec());
    let r = verify_loaded_bundle(&bad_parent, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "disallowed-directory"
    ));

    // Undeclared file in root.
    let mut extra_file = bundle.clone();
    extra_file.files.insert("EXTRA.txt".into(), b"hi".to_vec());
    let r = verify_loaded_bundle(&extra_file, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "unexpected-file"
    ));
}

#[test]
fn evidence_integrity_checks_member_integrity_and_pinned_schemas() {
    let (bundle, _, _) = build_bundle(&BundleSpec::default());

    // Missing declared evidence member.
    let mut missing_member = bundle.clone();
    missing_member.files.remove("evidence/preview-closure.cbor");
    let r = verify_loaded_bundle(&missing_member, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "missing-evidence-member"
    ));

    // Length mismatch on declared member.
    let mut len_mismatch = bundle.clone();
    if let Some(b) = len_mismatch.files.get_mut("evidence/preview-closure.cbor") {
        b.push(0x00);
    }
    let r = verify_loaded_bundle(&len_mismatch, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "member-length-mismatch"
    ));

    // Digest mismatch on declared member.
    let mut digest_mismatch = bundle;
    if let Some(b) = digest_mismatch
        .files
        .get_mut("evidence/preview-closure.cbor")
    {
        b[0] ^= 0xff;
    }
    let r = verify_loaded_bundle(&digest_mismatch, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "member-digest-mismatch"
    ));

    // Pinned schema file: fails without pin, passes with pin.
    let schema_bytes = b"schema-bytes".to_vec();
    let schema_digest = *blake3::hash(&schema_bytes).as_bytes();
    let (with_schema, _, _) = build_bundle(&BundleSpec {
        extra_members: vec![("evidence/schemas/srb1.cddl".into(), 0, Some(schema_bytes))],
        ..BundleSpec::default()
    });
    let r_unpinned = verify_loaded_bundle(&with_schema, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r_unpinned.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "unpinned-schema-file"
    ));
    let mut pinned = BTreeMap::new();
    pinned.insert("evidence/schemas/srb1.cddl".into(), schema_digest);
    let r_pinned = verify_loaded_bundle(
        &with_schema,
        &ShareableReportVerifyOptions {
            pinned_schema_digests: pinned,
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert_eq!(r_pinned.evidence_integrity, CheckVerdict::Pass);
}

#[test]
fn state3_disallowed_path_preview_missing_and_timeline_bijection() {
    // state=3 under disallowed directory fails closed.
    let (disallowed_s3, _, _) = build_bundle(&BundleSpec {
        replay_claim: 3,
        extra_members: vec![("evidence/disallowed/foo.cbor".into(), 3, None)],
        ..BundleSpec::default()
    });
    let r = verify_loaded_bundle(&disallowed_s3, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "disallowed-directory"
    ));

    // state=3 on preview-closure.cbor fails closed.
    let (preview_s3, _, _) = build_bundle(&BundleSpec {
        replay_claim: 3,
        preview_state_override: Some(3),
        ..BundleSpec::default()
    });
    let r = verify_loaded_bundle(&preview_s3, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "missing-preview-closure"
    ));

    // state=3 timeline member present in loaded.files fails closed.
    let (mut s3_present, _, _) = build_bundle(&BundleSpec {
        replay_claim: 3,
        tl_state: 3,
        ..BundleSpec::default()
    });
    let tl_rel = format!("evidence/timelines/{}.cbor", format_ulid_upper(TIMELINE_ID));
    s3_present.files.insert(tl_rel, vec![1, 2, 3]);
    let r = verify_loaded_bundle(&s3_present, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "evidence-missing-present"
    ));

    // Extra timeline member breaks 1-to-1 bijection.
    let second_timeline_path = format!(
        "evidence/timelines/{}.cbor",
        format_ulid_upper(TIMELINE_ID_2)
    );
    let (extra_tl, _, _) = build_bundle(&BundleSpec {
        replay_claim: 3,
        extra_members: vec![(second_timeline_path, 3, None)],
        ..BundleSpec::default()
    });
    let r = verify_loaded_bundle(&extra_tl, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "timeline-bijection-mismatch"
    ));

    // Missing preview-closure.cbor from evidence_members entirely.
    let ep = unavailable_exec_profile();
    let tl_rel = format!("evidence/timelines/{}.cbor", format_ulid_upper(TIMELINE_ID));
    let fields = vec![
        CborValue::Text("SRB1".into()),
        CborValue::Integer(1.into()),
        CborValue::Bytes(BUNDLE_ID.to_vec()),
        CborValue::Bytes(PREVIEW_ID.to_vec()),
        default_mode_profiles(),
        ep,
        CborValue::Integer(3.into()),
        CborValue::Integer(0.into()),
        CborValue::Array(vec![CborValue::Array(vec![
            CborValue::Bytes(TIMELINE_ID.to_vec()),
            CborValue::Integer(0.into()),
            CborValue::Integer(2.into()),
        ])]),
        CborValue::Array(vec![make_member_row(&tl_rel, 3, None)]),
        CborValue::Null,
    ];
    let mut files = BTreeMap::new();
    files.insert(
        "bundle-index.cbor".into(),
        encode_cbor(&CborValue::Array(fields)),
    );
    let no_preview = LoadedBundle {
        wrapper_dir: None,
        files,
        dirs: BTreeSet::new(),
    };
    let r = verify_loaded_bundle(&no_preview, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "missing-preview-closure"
    ));
}

#[test]
fn srp1_claims_erasure_degraded_consistency_and_monotonic_rules() {
    // state=1 (redacted) requires replay_claim >= 1; state=2 requires >= 2; state=3 requires >= 3.
    let (s1_ok, _, _) = build_bundle(&BundleSpec {
        replay_claim: 1,
        preview_state_override: Some(1),
        tl_state: 1,
        ..BundleSpec::default()
    });
    assert_eq!(
        verify_loaded_bundle(&s1_ok, &ShareableReportVerifyOptions::default()).evidence_integrity,
        CheckVerdict::Pass
    );

    let (s2_fail, _, _) = build_bundle(&BundleSpec {
        replay_claim: 1,
        tl_state: 2,
        ..BundleSpec::default()
    });
    assert!(matches!(
        verify_loaded_bundle(&s2_fail, &ShareableReportVerifyOptions::default()).evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "replay-claim-too-strong"
    ));

    let (s3_fail, _, _) = build_bundle(&BundleSpec {
        replay_claim: 0,
        tl_state: 3,
        ..BundleSpec::default()
    });
    assert!(matches!(
        verify_loaded_bundle(&s3_fail, &ShareableReportVerifyOptions::default()).evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "replay-claim-too-strong"
    ));

    let (s3_ok, _, _) = build_bundle(&BundleSpec {
        replay_claim: 3,
        tl_state: 3,
        ..BundleSpec::default()
    });
    assert_eq!(
        verify_loaded_bundle(&s3_ok, &ShareableReportVerifyOptions::default()).evidence_integrity,
        CheckVerdict::Pass
    );

    // Degraded preview with preview_state=0 fails closed.
    let (deg_s0, _, _) = build_bundle(&BundleSpec {
        replay_claim: 1,
        preview_degraded: true,
        preview_state_override: Some(0),
        ..BundleSpec::default()
    });
    assert!(matches!(
        verify_loaded_bundle(&deg_s0, &ShareableReportVerifyOptions::default()).evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "replay-claim-too-strong"
    ));
}

#[test]
fn srp1_degraded_consistency_enforced() {
    // decision_preview.state == "degraded" contradicts preview_degraded == false.
    let pe_degraded = CborValue::Map(vec![(
        CborValue::Text("decision_preview".into()),
        CborValue::Map(vec![(
            CborValue::Text("state".into()),
            CborValue::Text("degraded".into()),
        )]),
    )]);
    let (mismatch_deg, _, _) = build_bundle(&BundleSpec {
        preview_degraded: false,
        pe_map: pe_degraded.clone(),
        ..BundleSpec::default()
    });
    assert!(matches!(
        verify_loaded_bundle(&mismatch_deg, &ShareableReportVerifyOptions::default())
            .evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "srp1-degraded-mismatch"
    ));

    // Matching preview_degraded == true + decision_preview.state == "degraded" passes.
    let (match_deg, _, _) = build_bundle(&BundleSpec {
        replay_claim: 1,
        preview_degraded: true,
        pe_map: pe_degraded,
        ..BundleSpec::default()
    });
    assert_eq!(
        verify_loaded_bundle(&match_deg, &ShareableReportVerifyOptions::default())
            .evidence_integrity,
        CheckVerdict::Pass
    );

    // Non-text decision_preview.state fails closed.
    let pe_bad_state = CborValue::Map(vec![(
        CborValue::Text("decision_preview".into()),
        CborValue::Map(vec![(
            CborValue::Text("state".into()),
            CborValue::Integer(1.into()),
        )]),
    )]);
    let (bad_state, _, _) = build_bundle(&BundleSpec {
        pe_map: pe_bad_state,
        ..BundleSpec::default()
    });
    assert!(matches!(
        verify_loaded_bundle(&bad_state, &ShareableReportVerifyOptions::default())
            .evidence_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "invalid-srp1"
    ));
}

#[test]
fn scan_srp1_claims_and_erasure_edge_cases() {
    // scan_srp1_claims_and_erasure: all valid claims, withheld deleted, calibration erased, unknown/non-text.
    let pe_full = CborValue::Map(vec![
        (
            CborValue::Text("decision_preview".into()),
            CborValue::Map(vec![
                (
                    CborValue::Text("calibration".into()),
                    CborValue::Map(vec![
                        (
                            CborValue::Text("reason".into()),
                            CborValue::Text("erased".into()),
                        ),
                        (
                            CborValue::Text("replay_claim".into()),
                            CborValue::Text("exact".into()),
                        ),
                    ]),
                ),
                (
                    CborValue::Text("replay_claim".into()),
                    CborValue::Text("exact-authoritative-with-redacted-views".into()),
                ),
            ]),
        ),
        (
            CborValue::Text("ensemble".into()),
            CborValue::Map(vec![(
                CborValue::Text("replay_claim".into()),
                CborValue::Text("structural-only".into()),
            )]),
        ),
        (
            CborValue::Text("preview_evidence".into()),
            CborValue::Map(vec![(
                CborValue::Text("claims".into()),
                CborValue::Map(vec![(
                    CborValue::Text("replay_claim".into()),
                    CborValue::Text("unverifiable-artifacts-missing".into()),
                )]),
            )]),
        ),
        (
            CborValue::Text("withheld".into()),
            CborValue::Array(vec![CborValue::Map(vec![(
                CborValue::Text("reason".into()),
                CborValue::Text("deleted".into()),
            )])]),
        ),
    ]);
    let replay_incompat = CborValue::Map(vec![(
        CborValue::Text("replay_claim".into()),
        CborValue::Text("incompatible-profile".into()),
    )]);
    assert_eq!(
        scan_srp1_claims_and_erasure(&pe_full, &replay_incompat),
        Ok((4, true))
    );

    let replay_unknown = CborValue::Map(vec![(
        CborValue::Text("replay_claim".into()),
        CborValue::Text("made-up-claim".into()),
    )]);
    assert!(scan_srp1_claims_and_erasure(&CborValue::Map(vec![]), &replay_unknown).is_err());

    let replay_non_text = CborValue::Map(vec![(
        CborValue::Text("replay_claim".into()),
        CborValue::Integer(2.into()),
    )]);
    assert!(scan_srp1_claims_and_erasure(&CborValue::Map(vec![]), &replay_non_text).is_err());
    // Non-map / non-text map key returns None cleanly.
    let int_key_map = CborValue::Map(vec![(
        CborValue::Integer(1.into()),
        CborValue::Text("x".into()),
    )]);
    assert_eq!(
        scan_srp1_claims_and_erasure(&int_key_map, &CborValue::Null),
        Ok((0, false))
    );
}

fn check_custom_srp1(raw_srp1: Vec<u8>) -> CheckVerdict {
    let (mut b, _, _) = build_bundle(&BundleSpec::default());
    let tl_rel = format!("evidence/timelines/{}.cbor", format_ulid_upper(TIMELINE_ID));
    let srt1_bytes = b.files.get(&tl_rel).cloned().unwrap_or_default();
    let fields = vec![
        CborValue::Text("SRB1".into()),
        CborValue::Integer(1.into()),
        CborValue::Bytes(BUNDLE_ID.to_vec()),
        CborValue::Bytes(PREVIEW_ID.to_vec()),
        default_mode_profiles(),
        unavailable_exec_profile(),
        CborValue::Integer(0.into()),
        CborValue::Integer(0.into()),
        CborValue::Array(vec![CborValue::Array(vec![
            CborValue::Bytes(TIMELINE_ID.to_vec()),
            CborValue::Integer(0.into()),
            CborValue::Integer(2.into()),
        ])]),
        CborValue::Array(vec![
            make_member_row("evidence/preview-closure.cbor", 0, Some(&raw_srp1)),
            make_member_row(&tl_rel, 0, Some(&srt1_bytes)),
        ]),
        CborValue::Null,
    ];
    b.files.insert(
        "bundle-index.cbor".into(),
        encode_cbor(&CborValue::Array(fields)),
    );
    b.files
        .insert("evidence/preview-closure.cbor".into(), raw_srp1);
    verify_loaded_bundle(&b, &ShareableReportVerifyOptions::default()).evidence_integrity
}

#[test]
fn srp1_structural_error_paths() {
    // Non-array SRP1.
    assert!(matches!(
        check_custom_srp1(encode_cbor(&CborValue::Map(vec![]))),
        CheckVerdict::Fail { ref code, .. } if code == "invalid-srp1"
    ));
    // Wrong header / length.
    assert!(matches!(
        check_custom_srp1(encode_cbor(&CborValue::Array(vec![CborValue::Text("NOPE".into())]))),
        CheckVerdict::Fail { ref code, .. } if code == "invalid-srp1"
    ));
    // preview_degraded not bool.
    assert!(matches!(
        check_custom_srp1(encode_cbor(&CborValue::Array(vec![
            CborValue::Text("SRP1".into()),
            CborValue::Integer(1.into()),
            CborValue::Bytes(PREVIEW_ID.to_vec()),
            default_mode_profiles(),
            unavailable_exec_profile(),
            CborValue::Integer(0.into()),
            CborValue::Integer(0.into()),
            CborValue::Integer(0.into()),
            CborValue::Map(vec![]),
            CborValue::Map(vec![]),
            CborValue::Null,
        ]))),
        CheckVerdict::Fail { ref code, .. } if code == "invalid-srp1"
    ));
    // Leaf sections not Map / Map / Map|Null.
    assert!(matches!(
        check_custom_srp1(encode_cbor(&CborValue::Array(vec![
            CborValue::Text("SRP1".into()),
            CborValue::Integer(1.into()),
            CborValue::Bytes(PREVIEW_ID.to_vec()),
            default_mode_profiles(),
            unavailable_exec_profile(),
            CborValue::Integer(0.into()),
            CborValue::Integer(0.into()),
            CborValue::Bool(false),
            CborValue::Array(vec![]),
            CborValue::Map(vec![]),
            CborValue::Null,
        ]))),
        CheckVerdict::Fail { ref code, .. } if code == "invalid-srp1"
    ));
    // SRP1 header mismatch with SRB1.
    assert!(matches!(
        check_custom_srp1(encode_cbor(&CborValue::Array(vec![
            CborValue::Text("SRP1".into()),
            CborValue::Integer(1.into()),
            CborValue::Bytes([0x99; 16].to_vec()),
            default_mode_profiles(),
            unavailable_exec_profile(),
            CborValue::Integer(0.into()),
            CborValue::Integer(0.into()),
            CborValue::Bool(false),
            CborValue::Map(vec![]),
            CborValue::Map(vec![]),
            CborValue::Null,
        ]))),
        CheckVerdict::Fail { ref code, .. } if code == "srp1-srb1-mismatch"
    ));
}

#[test]
fn srt1_structural_error_paths() {
    // verify_srt1 error cases.
    assert!(verify_srt1(&encode_cbor(&CborValue::Map(vec![])), TIMELINE_ID, 2).is_err());
    assert!(verify_srt1(
        &encode_cbor(&CborValue::Array(vec![CborValue::Text("NOPE".into())])),
        TIMELINE_ID,
        2
    )
    .is_err());
    let bad_events_type = CborValue::Array(vec![
        CborValue::Text("SRT1".into()),
        CborValue::Integer(1.into()),
        CborValue::Bytes(TIMELINE_ID.to_vec()),
        CborValue::Integer(2.into()),
        CborValue::Null,
    ]);
    assert!(verify_srt1(&encode_cbor(&bad_events_type), TIMELINE_ID, 2).is_err());

    let mk_srt1 = |events: Vec<CborValue>| {
        encode_cbor(&CborValue::Array(vec![
            CborValue::Text("SRT1".into()),
            CborValue::Integer(1.into()),
            CborValue::Bytes(TIMELINE_ID.to_vec()),
            CborValue::Integer(2.into()),
            CborValue::Array(events),
        ]))
    };
    assert!(verify_srt1(&mk_srt1(vec![CborValue::Null]), TIMELINE_ID, 2).is_err());
    assert!(verify_srt1(&mk_srt1(vec![CborValue::Array(vec![])]), TIMELINE_ID, 2).is_err());
    assert!(verify_srt1(
        &mk_srt1(vec![CborValue::Array(vec![
            CborValue::Text("x".into()),
            CborValue::Bytes(EVENT_ID.to_vec()),
            CborValue::Bytes(ENTITY_ID.to_vec()),
            CborValue::Text("t".into()),
            CborValue::Bytes(vec![]),
        ])]),
        TIMELINE_ID,
        2
    )
    .is_err());
    // Out-of-order / exceeds at_seq.
    assert!(verify_srt1(
        &mk_srt1(vec![CborValue::Array(vec![
            CborValue::Integer(3.into()),
            CborValue::Bytes(EVENT_ID.to_vec()),
            CborValue::Bytes(ENTITY_ID.to_vec()),
            CborValue::Text("t".into()),
            CborValue::Bytes(vec![]),
        ])]),
        TIMELINE_ID,
        2
    )
    .is_err());
    // Malformed event fields.
    assert!(verify_srt1(
        &mk_srt1(vec![CborValue::Array(vec![
            CborValue::Integer(1.into()),
            CborValue::Bytes(vec![1]),
            CborValue::Bytes(ENTITY_ID.to_vec()),
            CborValue::Text("t".into()),
            CborValue::Bytes(vec![]),
        ])]),
        TIMELINE_ID,
        2
    )
    .is_err());
}

#[test]
fn viewer_integrity_and_replay_verification_all_verdict_arms() {
    // Viewer omitted when viewer_entry is null -> NotApplicable.
    let (mut b_no_viewer, _, _) = build_bundle(&BundleSpec::default());
    let r = verify_loaded_bundle(&b_no_viewer, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.viewer_integrity,
        CheckVerdict::NotApplicable { .. }
    ));

    // viewer/report.html present when viewer_entry is null -> Fail.
    b_no_viewer
        .files
        .insert("viewer/report.html".into(), b"<html/>".to_vec());
    let r = verify_loaded_bundle(&b_no_viewer, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.viewer_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "tampered-or-missing-viewer"
    ));

    // viewer/report.html missing when viewer_entry is non-null -> Fail.
    let (mut b_viewer, _, _) = build_bundle(&BundleSpec {
        include_viewer: true,
        ..BundleSpec::default()
    });
    b_viewer.files.remove("viewer/report.html");
    let r = verify_loaded_bundle(&b_viewer, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.viewer_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "tampered-or-missing-viewer"
    ));

    // Tampered viewer html -> Fail.
    let (mut b_tampered_v, _, _) = build_bundle(&BundleSpec {
        include_viewer: true,
        ..BundleSpec::default()
    });
    b_tampered_v
        .files
        .insert("viewer/report.html".into(), b"tampered".to_vec());
    let r = verify_loaded_bundle(&b_tampered_v, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.viewer_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "tampered-or-missing-viewer"
    ));

    // Expected viewer digest mismatch -> Fail.
    let (b_ok_v, _, _) = build_bundle(&BundleSpec {
        include_viewer: true,
        ..BundleSpec::default()
    });
    let r = verify_loaded_bundle(
        &b_ok_v,
        &ShareableReportVerifyOptions {
            expected_viewer_digest: Some([0x77; 32]),
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert!(matches!(
        r.viewer_integrity,
        CheckVerdict::Fail { ref code, .. } if code == "tampered-or-missing-viewer"
    ));
}

#[test]
fn replay_verification_all_verdict_arms() {
    // replay_verification: malformed CBOR -> invalid-manifest.
    let (mut b_bad_m, _, _) = build_bundle(&BundleSpec::default());
    b_bad_m
        .files
        .insert("evidence/repro-manifest.cbor".into(), vec![0xff]);
    let r = verify_loaded_bundle(&b_bad_m, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.replay_verification,
        CheckVerdict::Fail { ref code, .. } if code == "invalid-manifest"
    ));

    // replay_verification: valid CBOR but untrusted digest -> invalid-manifest.
    let manifest_bytes = encode_cbor(&CborValue::Map(vec![]));
    let manifest_digest = *blake3::hash(&manifest_bytes).as_bytes();
    let (b_unavail_m, _, _) = build_bundle(&BundleSpec {
        extra_members: vec![(
            "evidence/repro-manifest.cbor".into(),
            0,
            Some(manifest_bytes.clone()),
        )],
        ..BundleSpec::default()
    });
    let r = verify_loaded_bundle(&b_unavail_m, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        r.replay_verification,
        CheckVerdict::Fail { ref code, .. } if code == "invalid-manifest"
    ));

    // replay_verification: trusted digest + unavailable profile -> Unavailable("profile-not-installed").
    let mut trusted = BTreeSet::new();
    trusted.insert(manifest_digest);
    let opts_trusted = ShareableReportVerifyOptions {
        trusted_repro_manifest_digests: trusted,
        ..ShareableReportVerifyOptions::default()
    };
    let r = verify_loaded_bundle(&b_unavail_m, &opts_trusted);
    assert_eq!(
        r.replay_verification,
        CheckVerdict::Unavailable {
            reason: "profile-not-installed".into()
        }
    );

    // replay_verification: trusted digest + installed profile -> Unavailable("replay-executor-not-configured").
    let (b_inst_m, _, _) = build_bundle(&BundleSpec {
        installed_profile: true,
        extra_members: vec![(
            "evidence/repro-manifest.cbor".into(),
            0,
            Some(manifest_bytes),
        )],
        ..BundleSpec::default()
    });
    let r = verify_loaded_bundle(&b_inst_m, &opts_trusted);
    assert_eq!(
        r.replay_verification,
        CheckVerdict::Unavailable {
            reason: "replay-executor-not-configured".into()
        }
    );
}

#[test]
fn srb1_index_parsers_and_canonical_cbor_edge_cases() {
    // Index size limit.
    let huge = vec![0_u8; MAX_SRB1_INDEX_BYTES + 1];
    assert_eq!(
        parse_srb1_index(&huge).err().map(|e| e.0),
        Some("bundle-index-too-large")
    );
    // Root not array / bad header / bad bundle_id / bad preview_id / bad replay_claim / bad cal.
    assert!(parse_srb1_index(&encode_cbor(&CborValue::Map(vec![]))).is_err());
    assert!(parse_srb1_index(&encode_cbor(&CborValue::Array(vec![]))).is_err());
    let mut valid_arr = vec![
        CborValue::Text("SRB1".into()),
        CborValue::Integer(1.into()),
        CborValue::Bytes(BUNDLE_ID.to_vec()),
        CborValue::Bytes(PREVIEW_ID.to_vec()),
        default_mode_profiles(),
        unavailable_exec_profile(),
        CborValue::Integer(0.into()),
        CborValue::Integer(0.into()),
        CborValue::Array(vec![CborValue::Array(vec![
            CborValue::Bytes(TIMELINE_ID.to_vec()),
            CborValue::Integer(0.into()),
            CborValue::Integer(1.into()),
        ])]),
        CborValue::Array(vec![make_member_row(
            "evidence/preview-closure.cbor",
            0,
            Some(b"x"),
        )]),
        CborValue::Null,
    ];
    for (idx, bad) in [
        (2_usize, CborValue::Bytes(vec![1])),
        (3, CborValue::Bytes(vec![1])),
        (6, CborValue::Integer(5.into())),
        (7, CborValue::Integer(3.into())),
    ] {
        let mut arr = valid_arr.clone();
        arr[idx] = bad;
        assert!(parse_srb1_index(&encode_cbor(&CborValue::Array(arr))).is_err());
    }
    valid_arr[1] = CborValue::Integer(2.into());
    assert!(parse_srb1_index(&encode_cbor(&CborValue::Array(valid_arr))).is_err());

    // validate_mode_profiles_cbor error paths.
    assert!(validate_mode_profiles_cbor(&CborValue::Null).is_err());
    assert!(validate_mode_profiles_cbor(&CborValue::Array(vec![])).is_err());
    assert!(validate_mode_profiles_cbor(&CborValue::Array(vec![CborValue::Null])).is_err());
    assert!(
        validate_mode_profiles_cbor(&CborValue::Array(vec![CborValue::Array(vec![])])).is_err()
    );
    assert!(
        validate_mode_profiles_cbor(&CborValue::Array(vec![CborValue::Array(vec![
            CborValue::Integer(1.into()),
            CborValue::Bytes(MODE_DIGEST.to_vec()),
            CborValue::Integer(1.into()),
        ])]))
        .is_err()
    );
    assert!(
        validate_mode_profiles_cbor(&CborValue::Array(vec![CborValue::Array(vec![
            CborValue::Text(String::new()),
            CborValue::Bytes(MODE_DIGEST.to_vec()),
            CborValue::Integer(1.into()),
        ])]))
        .is_err()
    );
    assert!(
        validate_mode_profiles_cbor(&CborValue::Array(vec![CborValue::Array(vec![
            CborValue::Text("m".into()),
            CborValue::Bytes(MODE_DIGEST.to_vec()),
            CborValue::Text("bad".into()),
        ])]))
        .is_err()
    );
    let dup_mp = CborValue::Array(vec![
        CborValue::Text("m".into()),
        CborValue::Bytes(MODE_DIGEST.to_vec()),
        CborValue::Integer(1.into()),
    ]);
    assert!(validate_mode_profiles_cbor(&CborValue::Array(vec![dup_mp.clone(), dup_mp])).is_err());
}

#[test]
fn srb1_execution_profile_and_timeline_cut_parsers() {
    // validate_execution_profile_cbor.
    assert!(validate_execution_profile_cbor(&CborValue::Null).is_err());
    assert!(validate_execution_profile_cbor(&CborValue::Array(vec![
        CborValue::Integer(0.into()),
        CborValue::Text(String::new()),
    ]))
    .is_err());
    assert!(validate_execution_profile_cbor(&CborValue::Array(vec![
        CborValue::Integer(1.into()),
        CborValue::Text(String::new()),
        CborValue::Bytes(PROFILE_DIGEST.to_vec()),
    ]))
    .is_err());
    assert!(validate_execution_profile_cbor(&CborValue::Array(
        vec![CborValue::Integer(2.into()),]
    ))
    .is_err());
    assert_eq!(
        validate_execution_profile_cbor(&installed_exec_profile()),
        Ok(1)
    );

    // parse_timeline_cuts.
    assert!(parse_timeline_cuts(&CborValue::Null).is_err());
    assert!(parse_timeline_cuts(&CborValue::Array(vec![])).is_err());
    assert!(parse_timeline_cuts(&CborValue::Array(vec![CborValue::Null])).is_err());
    assert!(parse_timeline_cuts(&CborValue::Array(vec![CborValue::Array(vec![])])).is_err());
    assert!(
        parse_timeline_cuts(&CborValue::Array(vec![CborValue::Array(vec![
            CborValue::Bytes(vec![1]),
            CborValue::Integer(0.into()),
            CborValue::Integer(1.into()),
        ])]))
        .is_err()
    );
    assert!(
        parse_timeline_cuts(&CborValue::Array(vec![CborValue::Array(vec![
            CborValue::Bytes(TIMELINE_ID.to_vec()),
            CborValue::Integer(4.into()),
            CborValue::Integer(1.into()),
        ])]))
        .is_err()
    );
    assert!(
        parse_timeline_cuts(&CborValue::Array(vec![CborValue::Array(vec![
            CborValue::Bytes(TIMELINE_ID.to_vec()),
            CborValue::Integer(0.into()),
            CborValue::Null,
        ])]))
        .is_err()
    );
    let cut_row = CborValue::Array(vec![
        CborValue::Bytes(TIMELINE_ID.to_vec()),
        CborValue::Integer(0.into()),
        CborValue::Integer(1.into()),
    ]);
    assert!(parse_timeline_cuts(&CborValue::Array(vec![cut_row.clone(), cut_row])).is_err());
    assert!(parse_timeline_cuts(&CborValue::Array(vec![
        CborValue::Array(vec![
            CborValue::Bytes(TIMELINE_ID_2.to_vec()),
            CborValue::Integer(0.into()),
            CborValue::Integer(1.into()),
        ]),
        CborValue::Array(vec![
            CborValue::Bytes(TIMELINE_ID.to_vec()),
            CborValue::Integer(0.into()),
            CborValue::Integer(1.into()),
        ]),
    ]))
    .is_err());
}

#[test]
fn srb1_evidence_members_and_viewer_entry_parsers() {
    // parse_evidence_members.
    assert!(parse_evidence_members(&CborValue::Null).is_err());
    assert!(parse_evidence_members(&CborValue::Array(vec![])).is_err());
    assert!(parse_evidence_members(&CborValue::Array(vec![CborValue::Null])).is_err());
    assert!(parse_evidence_members(&CborValue::Array(vec![CborValue::Array(vec![])])).is_err());
    let bad_member_cases = vec![
        vec![
            CborValue::Integer(1.into()),
            CborValue::Text("a/b".into()),
            CborValue::Integer(3.into()),
            CborValue::Null,
            CborValue::Null,
        ],
        vec![
            CborValue::Text("not-evidence/a.cbor".into()),
            CborValue::Text("a/b".into()),
            CborValue::Integer(3.into()),
            CborValue::Null,
            CborValue::Null,
        ],
        vec![
            CborValue::Text("evidence/a.cbor".into()),
            CborValue::Text(String::new()),
            CborValue::Integer(3.into()),
            CborValue::Null,
            CborValue::Null,
        ],
        vec![
            CborValue::Text("evidence/a.cbor".into()),
            CborValue::Text("a/b".into()),
            CborValue::Integer(4.into()),
            CborValue::Null,
            CborValue::Null,
        ],
        vec![
            CborValue::Text("evidence/a.cbor".into()),
            CborValue::Text("a/b".into()),
            CborValue::Integer(0.into()),
            CborValue::Bytes(vec![1]),
            CborValue::Integer(1.into()),
        ],
        vec![
            CborValue::Text("evidence/a.cbor".into()),
            CborValue::Text("a/b".into()),
            CborValue::Integer(0.into()),
            CborValue::Bytes(MODE_DIGEST.to_vec()),
            CborValue::Text("bad".into()),
        ],
        vec![
            CborValue::Text("evidence/a.cbor".into()),
            CborValue::Text("a/b".into()),
            CborValue::Integer(0.into()),
            CborValue::Null,
            CborValue::Null,
        ],
    ];
    for row in bad_member_cases {
        assert!(parse_evidence_members(&CborValue::Array(vec![CborValue::Array(row)])).is_err());
    }
    let m_row = make_member_row("evidence/a.cbor", 3, None);
    assert!(parse_evidence_members(&CborValue::Array(vec![m_row.clone(), m_row])).is_err());

    // parse_viewer_entry.
    assert!(parse_viewer_entry(&CborValue::Integer(1.into())).is_err());
    assert!(parse_viewer_entry(&CborValue::Array(vec![
        CborValue::Text("viewer/report.html".into()),
        CborValue::Bytes(vec![1]),
        CborValue::Integer(1.into()),
    ]))
    .is_err());
    assert!(parse_viewer_entry(&CborValue::Array(vec![
        CborValue::Text("viewer/report.html".into()),
        CborValue::Bytes(MODE_DIGEST.to_vec()),
        CborValue::Null,
    ]))
    .is_err());
}

#[test]
fn canonical_cbor_edge_cases() {
    // decode_canonical_cbor: trailing bytes, non-canonical, depth, unsorted map keys, tag, float.
    let mut trailing = encode_cbor(&CborValue::Integer(1.into()));
    trailing.push(0x00);
    assert_eq!(
        decode_canonical_cbor(&trailing, MAX_SRB1_CBOR_DEPTH)
            .err()
            .map(|e| e.0),
        Some("trailing-cbor-bytes")
    );
    // Overlong integer 0 encoded as 0x18 0x00 is non-canonical.
    assert_eq!(
        decode_canonical_cbor(&[0x18, 0x00], MAX_SRB1_CBOR_DEPTH)
            .err()
            .map(|e| e.0),
        Some("non-canonical-cbor")
    );
    // Depth exceeded.
    let mut deep = CborValue::Integer(0.into());
    for _ in 0..33 {
        deep = CborValue::Array(vec![deep]);
    }
    assert_eq!(
        decode_canonical_cbor(&encode_cbor(&deep), MAX_SRB1_CBOR_DEPTH)
            .err()
            .map(|e| e.0),
        Some("cbor-depth-exceeded")
    );
    // Unsorted map keys.
    let unsorted_map = CborValue::Map(vec![
        (CborValue::Text("b".into()), CborValue::Integer(1.into())),
        (CborValue::Text("a".into()), CborValue::Integer(2.into())),
    ]);
    assert_eq!(
        decode_canonical_cbor(&encode_cbor(&unsorted_map), MAX_SRB1_CBOR_DEPTH)
            .err()
            .map(|e| e.0),
        Some("non-canonical-cbor")
    );
    // Tag & Float forbidden.
    assert_eq!(
        decode_canonical_cbor(
            &encode_cbor(&CborValue::Tag(1, Box::new(CborValue::Integer(0.into())))),
            MAX_SRB1_CBOR_DEPTH
        )
        .err()
        .map(|e| e.0),
        Some("forbidden-cbor-type")
    );
    assert_eq!(
        decode_canonical_cbor(&encode_cbor(&CborValue::Float(1.5)), MAX_SRB1_CBOR_DEPTH)
            .err()
            .map(|e| e.0),
        Some("forbidden-cbor-type")
    );
}

#[test]
fn zip_hardening_rejects_all_malformed_and_hostile_archives() {
    // Oversized zip buffer.
    let huge = vec![0_u8; MAX_SRB1_BUNDLE_BYTES + 1];
    assert_eq!(
        load_bundle_zip(&huge).err().map(|e| e.code),
        Some("bundle-too-large")
    );

    // Polyglot leading bytes.
    let mut polyglot = b"<html>polyglot</html>".to_vec();
    polyglot.extend_from_slice(b"PK\x03\x04");
    assert_eq!(
        load_bundle_zip(&polyglot).err().map(|e| e.code),
        Some("invalid-zip")
    );

    // Trailing bytes after EOCD.
    let mut trailing = build_stored_zip(&[("bundle-index.cbor", b"x", 0o100_644_u32 << 16)]);
    trailing.push(0x00);
    assert_eq!(
        load_bundle_zip(&trailing).err().map(|e| e.code),
        Some("invalid-zip")
    );

    // > 1024 entries.
    let many_names: Vec<String> = (0..1025).map(|i| format!("evidence/f{i}.cbor")).collect();
    let many_refs: Vec<(&str, &[u8], u32)> = many_names
        .iter()
        .map(|n| (n.as_str(), b"".as_slice(), 0o100_644_u32 << 16))
        .collect();
    assert_eq!(
        load_bundle_zip(&build_stored_zip(&many_refs))
            .err()
            .map(|e| e.code),
        Some("archive-too-many-entries")
    );

    // Encrypted flag (0x0001).
    let enc = build_zip_with_opts(
        &[("bundle-index.cbor", b"x", 0o100_644_u32 << 16)],
        0x0801,
        0,
        &[],
    );
    assert_eq!(
        load_bundle_zip(&enc).err().map(|e| e.code),
        Some("encrypted-zip-forbidden")
    );

    // Data descriptor flag (0x0008).
    let dd = build_zip_with_opts(
        &[("bundle-index.cbor", b"x", 0o100_644_u32 << 16)],
        0x0808,
        0,
        &[],
    );
    assert_eq!(
        load_bundle_zip(&dd).err().map(|e| e.code),
        Some("data-descriptor-forbidden")
    );

    // Unsupported compression method (Deflate = 8).
    let deflate = build_zip_with_opts(
        &[("bundle-index.cbor", b"x", 0o100_644_u32 << 16)],
        0x0800,
        8,
        &[],
    );
    assert_eq!(
        load_bundle_zip(&deflate).err().map(|e| e.code),
        Some("unsupported-zip-method")
    );
}

#[test]
fn zip_hardening_rejects_hostile_entries_and_unicode_mismatches() {
    // Symlink Unix mode (0o120777).
    let sym = build_stored_zip(&[("bundle-index.cbor", b"x", 0o120_777_u32 << 16)]);
    assert_eq!(
        load_bundle_zip(&sym).err().map(|e| e.code),
        Some("non-regular-entry")
    );

    // Directory entry with non-empty payload.
    let dir_payload = build_stored_zip(&[("evidence/", b"oops", 0o040_755_u32 << 16)]);
    assert_eq!(
        load_bundle_zip(&dir_payload).err().map(|e| e.code),
        Some("invalid-zip")
    );

    // S_IFDIR Unix mode without trailing slash.
    let dir_no_slash = build_stored_zip(&[("evidence", b"", 0o040_755_u32 << 16)]);
    assert_eq!(
        load_bundle_zip(&dir_no_slash).err().map(|e| e.code),
        Some("invalid-zip")
    );

    // Duplicate wrapper dir entries.
    let dup_wrap = build_stored_zip(&[
        ("piglor-report-ABC/", b"", 0o040_755_u32 << 16),
        ("piglor-report-ABC/", b"", 0o040_755_u32 << 16),
        (
            "piglor-report-ABC/bundle-index.cbor",
            b"x",
            0o100_644_u32 << 16,
        ),
    ]);
    assert_eq!(
        load_bundle_zip(&dup_wrap).err().map(|e| e.code),
        Some("case-collision")
    );

    // Case-insensitive duplicate path.
    let dup = build_stored_zip(&[
        ("evidence/A.cbor", b"1", 0o100_644_u32 << 16),
        ("evidence/a.cbor", b"2", 0o100_644_u32 << 16),
    ]);
    assert_eq!(
        load_bundle_zip(&dup).err().map(|e| e.code),
        Some("case-collision")
    );

    // Path traversal ../ rejected.
    let trav = build_stored_zip(&[("../evil.cbor", b"x", 0o100_644_u32 << 16)]);
    assert_eq!(
        load_bundle_zip(&trav).err().map(|e| e.code),
        Some("invalid-path")
    );

    // Info-ZIP 0x7075 Unicode Path: matching passes, mismatched fails, truncated fails.
    let mut ok_extra = vec![0x75, 0x70, 22, 0, 1, 0, 0, 0, 0];
    ok_extra.extend_from_slice(b"bundle-index.cbor");
    let ok_zip = build_zip_with_opts(
        &[("bundle-index.cbor", b"x", 0o100_644_u32 << 16)],
        0x0800,
        0,
        &ok_extra,
    );
    assert!(load_bundle_zip(&ok_zip).is_ok());

    let mut bad_extra = vec![0x75, 0x70, 10, 0, 1, 0, 0, 0, 0];
    bad_extra.extend_from_slice(b"other");
    let bad_u = build_zip_with_opts(
        &[("bundle-index.cbor", b"x", 0o100_644_u32 << 16)],
        0x0800,
        0,
        &bad_extra,
    );
    assert_eq!(
        load_bundle_zip(&bad_u).err().map(|e| e.code),
        Some("zip-unicode-mismatch")
    );

    let short_u = build_zip_with_opts(
        &[("bundle-index.cbor", b"x", 0o100_644_u32 << 16)],
        0x0800,
        0,
        &[0x75, 0x70, 3, 0, 1, 2, 3],
    );
    assert_eq!(
        load_bundle_zip(&short_u).err().map(|e| e.code),
        Some("zip-unicode-mismatch")
    );

    let trunc_extra = build_zip_with_opts(
        &[("bundle-index.cbor", b"x", 0o100_644_u32 << 16)],
        0x0800,
        0,
        &[0x75, 0x70, 99, 0, 1],
    );
    assert_eq!(
        load_bundle_zip(&trunc_extra).err().map(|e| e.code),
        Some("invalid-zip")
    );
}

#[test]
fn zip_hardening_rejects_crc_header_and_path_mismatches() {
    // Bad CRC-32.
    let mut bad_crc = build_stored_zip(&[("bundle-index.cbor", b"hello", 0o100_644_u32 << 16)]);
    // Flip payload byte (at offset 30 + 17 = 47).
    bad_crc[47] ^= 0xff;
    assert_eq!(
        load_bundle_zip(&bad_crc).err().map(|e| e.code),
        Some("zip-crc-mismatch")
    );

    // Local vs Central Directory header mismatch (flip LFH CRC).
    let mut hdr_mismatch =
        build_stored_zip(&[("bundle-index.cbor", b"hello", 0o100_644_u32 << 16)]);
    hdr_mismatch[14] ^= 0xff;
    assert_eq!(
        load_bundle_zip(&hdr_mismatch).err().map(|e| e.code),
        Some("zip-header-mismatch")
    );

    // Non-UTF-8 filename in zip (mutate both LFH and CD filename bytes).
    let mut non_utf8 = build_stored_zip(&[("a", b"x", 0o100_644_u32 << 16)]);
    non_utf8[30] = 0xff;
    // CD starts at 30 + 1 + 1 = 32; CD filename at 32 + 46 = 78.
    non_utf8[78] = 0xff;
    assert_eq!(
        load_bundle_zip(&non_utf8).err().map(|e| e.code),
        Some("invalid-path")
    );

    // CD comp_size != uncomp_size.
    let mut size_mismatch = build_stored_zip(&[("a", b"x", 0o100_644_u32 << 16)]);
    // CD at 32; uncomp_size at 32 + 24 = 56.
    size_mismatch[56] = 2;
    assert_eq!(
        load_bundle_zip(&size_mismatch).err().map(|e| e.code),
        Some("invalid-zip")
    );

    // Bad CD bounds in EOCD.
    let mut bad_eocd = build_stored_zip(&[("a", b"x", 0o100_644_u32 << 16)]);
    let eocd = bad_eocd.len() - 22;
    bad_eocd[eocd + 16] = 99;
    assert_eq!(
        load_bundle_zip(&bad_eocd).err().map(|e| e.code),
        Some("invalid-zip")
    );

    // Bad CD magic.
    let mut bad_cd = build_stored_zip(&[("a", b"x", 0o100_644_u32 << 16)]);
    bad_cd[32] = 0x00;
    assert_eq!(
        load_bundle_zip(&bad_cd).err().map(|e| e.code),
        Some("invalid-zip")
    );

    // Bad LFH offset in CD (overlapping/non-contiguous).
    let mut bad_lfh_off = build_stored_zip(&[("a", b"x", 0o100_644_u32 << 16)]);
    // CD at 32; lfh_off at 32 + 42 = 74.
    bad_lfh_off[74] = 1;
    assert_eq!(
        load_bundle_zip(&bad_lfh_off).err().map(|e| e.code),
        Some("overlapping-zip-headers")
    );

    // LFH filename mismatch.
    let mut lfh_name_bad = build_stored_zip(&[("a", b"x", 0o100_644_u32 << 16)]);
    lfh_name_bad[30] = b'b';
    assert_eq!(
        load_bundle_zip(&lfh_name_bad).err().map(|e| e.code),
        Some("zip-header-mismatch")
    );

    // Path syntax checks.
    assert!(validate_rel_path_syntax("").is_err());
    assert!(validate_rel_path_syntax("/abs").is_err());
    assert!(validate_rel_path_syntax("a\\b").is_err());
    assert!(validate_rel_path_syntax("a/./b").is_err());
    assert!(validate_rel_path_syntax("a/../b").is_err());
    assert!(validate_rel_path_syntax("a\x01b").is_err());
    assert!(validate_rel_path_syntax("evidence/preview-closure.cbor").is_ok());
}

#[test]
fn dir_traversal_rejects_symlinks_non_regular_case_collisions_and_limits() {
    let tmp = TempDir::new("dir-hardening");

    // Missing directory fails cleanly.
    assert_eq!(
        load_bundle_dir(&tmp.path().join("nonexistent"))
            .err()
            .map(|e| e.code),
        Some("io-error")
    );

    // Regular file as root fails with symlink-forbidden.
    let reg_root = tmp.path().join("not-a-dir");
    assert!(fs::write(&reg_root, b"hi").is_ok());
    assert_eq!(
        load_bundle_dir(&reg_root).err().map(|e| e.code),
        Some("symlink-forbidden")
    );

    // Case-insensitive collision on files.
    let case_dir = tmp.path().join("case-files");
    assert!(fs::create_dir_all(&case_dir).is_ok());
    assert!(fs::write(case_dir.join("A.txt"), b"1").is_ok());
    assert!(fs::write(case_dir.join("a.txt"), b"2").is_ok());
    assert_eq!(
        load_bundle_dir(&case_dir).err().map(|e| e.code),
        Some("case-collision")
    );

    // Case-insensitive collision on subdirs.
    let case_subdirs = tmp.path().join("case-dirs");
    assert!(fs::create_dir_all(case_subdirs.join("Sub")).is_ok());
    assert!(fs::create_dir_all(case_subdirs.join("sub")).is_ok());
    assert_eq!(
        load_bundle_dir(&case_subdirs).err().map(|e| e.code),
        Some("case-collision")
    );

    // > 1024 entries in directory.
    let many_dir = tmp.path().join("many");
    assert!(fs::create_dir_all(&many_dir).is_ok());
    for i in 0..1025 {
        assert!(fs::write(many_dir.join(format!("f{i}")), b"").is_ok());
    }
    assert_eq!(
        load_bundle_dir(&many_dir).err().map(|e| e.code),
        Some("archive-too-many-entries")
    );

    // > 16 MiB total bytes in directory.
    let big_dir = tmp.path().join("big");
    assert!(fs::create_dir_all(&big_dir).is_ok());
    let nine_mib = vec![0_u8; 9 * 1024 * 1024];
    assert!(fs::write(big_dir.join("a.bin"), &nine_mib).is_ok());
    assert!(fs::write(big_dir.join("b.bin"), &nine_mib).is_ok());
    assert_eq!(
        load_bundle_dir(&big_dir).err().map(|e| e.code),
        Some("bundle-too-large")
    );

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::symlink;

        // Symlink as root.
        let sym_root = tmp.path().join("sym-root");
        assert!(symlink(&case_dir, &sym_root).is_ok());
        assert_eq!(
            load_bundle_dir(&sym_root).err().map(|e| e.code),
            Some("symlink-forbidden")
        );

        // Symlink inside bundle dir.
        let sym_inside = tmp.path().join("sym-inside");
        assert!(fs::create_dir_all(&sym_inside).is_ok());
        assert!(symlink(&reg_root, sym_inside.join("link.cbor")).is_ok());
        assert_eq!(
            load_bundle_dir(&sym_inside).err().map(|e| e.code),
            Some("symlink-forbidden")
        );

        // Non-UTF-8 entry name inside bundle dir.
        let non_utf8_dir = tmp.path().join("non-utf8");
        assert!(fs::create_dir_all(&non_utf8_dir).is_ok());
        let bad_name = std::ffi::OsStr::from_bytes(&[0xff, 0xfe]);
        assert!(fs::write(non_utf8_dir.join(bad_name), b"x").is_ok());
        assert_eq!(
            load_bundle_dir(&non_utf8_dir).err().map(|e| e.code),
            Some("invalid-path")
        );

        // Non-regular FIFO inside bundle dir.
        let fifo_dir = tmp.path().join("fifo-dir");
        assert!(fs::create_dir_all(&fifo_dir).is_ok());
        let fifo_path = fifo_dir.join("pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status();
        if status.is_ok_and(|s| s.success()) {
            assert_eq!(
                load_bundle_dir(&fifo_dir).err().map(|e| e.code),
                Some("non-regular-entry")
            );
        }
    }
}
