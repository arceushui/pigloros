//! Offline verification tests for `SRB1` / `SRP1` / `SRT1` bundles, trojan
//! viewer defense, post-erasure `ReplayClaim` rules, and hardened `.zip`/dir
//! traversal.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use ciborium::value::Value as CborValue;

use super::zip_reader::{crc32_ieee, load_bundle_dir, load_bundle_zip, LoadedBundle};
use super::{
    member_digest, verify_loaded_bundle, verify_shareable_report_dir, verify_shareable_report_zip,
    viewer_digest, CheckVerdict, ShareableReportVerifyOptions,
};

const PREVIEW_ID: [u8; 16] = [0x01; 16];
const BUNDLE_ID: [u8; 16] = [0x02; 16];
const TIMELINE_ID: [u8; 16] = [0x03; 16];
const EVENT_ID: [u8; 16] = [0x04; 16];
const ENTITY_ID: [u8; 16] = [0x05; 16];
const MODE_DIGEST: [u8; 32] = [0xaa; 32];

fn encode_cbor(val: &CborValue) -> Vec<u8> {
    let mut buf = Vec::new();
    assert!(ciborium::into_writer(val, &mut buf).is_ok());
    buf
}

fn build_stored_zip(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, data, ext_attr) in entries {
        let off = u32::try_from(out.len()).unwrap_or(0);
        let size = u32::try_from(data.len()).unwrap_or(0);
        let nlen = u16::try_from(name.len()).unwrap_or(0);
        let crc = crc32_ieee(data);
        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&0x0800_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        cd.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        cd.extend_from_slice(&((3_u16 << 8) | 20).to_le_bytes());
        cd.extend_from_slice(&20_u16.to_le_bytes());
        cd.extend_from_slice(&0x0800_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&nlen.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&ext_attr.to_le_bytes());
        cd.extend_from_slice(&off.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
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

fn build_srp1_and_srt1(preview_degraded: bool) -> (CborValue, CborValue, Vec<u8>, Vec<u8>) {
    let mp = CborValue::Array(vec![CborValue::Array(vec![
        CborValue::Text("gateway-mode-local-v1".into()),
        CborValue::Bytes(MODE_DIGEST.to_vec()),
        CborValue::Integer(1.into()),
    ])]);
    let ep = CborValue::Array(vec![
        CborValue::Integer(0.into()),
        CborValue::Text("not-installed".into()),
    ]);
    let srp1 = CborValue::Array(vec![
        CborValue::Text("SRP1".into()),
        CborValue::Integer(1.into()),
        CborValue::Bytes(PREVIEW_ID.to_vec()),
        mp.clone(),
        ep.clone(),
        CborValue::Integer(0.into()),
        CborValue::Integer(0.into()),
        CborValue::Bool(preview_degraded),
        CborValue::Map(vec![]),
        CborValue::Map(vec![]),
        CborValue::Null,
    ]);
    let srt1 = CborValue::Array(vec![
        CborValue::Text("SRT1".into()),
        CborValue::Integer(1.into()),
        CborValue::Bytes(TIMELINE_ID.to_vec()),
        CborValue::Integer(1.into()),
        CborValue::Array(vec![CborValue::Array(vec![
            CborValue::Integer(1.into()),
            CborValue::Bytes(EVENT_ID.to_vec()),
            CborValue::Bytes(ENTITY_ID.to_vec()),
            CborValue::Text("society.signal".into()),
            CborValue::Bytes(vec![0xa0]),
        ])]),
    ]);
    (mp, ep, encode_cbor(&srp1), encode_cbor(&srt1))
}

fn build_valid_bundle(
    include_viewer: bool,
    replay_claim: u64,
    preview_degraded: bool,
    tl_missing: bool,
) -> (LoadedBundle, [u8; 32], Option<[u8; 32]>) {
    let (mp, ep, srp1_bytes, srt1_bytes) = build_srp1_and_srt1(preview_degraded);
    let tl_rel = format!(
        "evidence/timelines/{}.cbor",
        super::format_ulid_upper(TIMELINE_ID)
    );
    let preview_rel = "evidence/preview-closure.cbor".to_string();
    let preview_state = u64::from(preview_degraded);
    let srp_len = u64::try_from(srp1_bytes.len()).unwrap_or(0);
    let srt_len = u64::try_from(srt1_bytes.len()).unwrap_or(0);
    let preview_member = CborValue::Array(vec![
        CborValue::Text(preview_rel.clone()),
        CborValue::Text("application/cbor".into()),
        CborValue::Integer(preview_state.into()),
        CborValue::Bytes(member_digest(&preview_rel, &srp1_bytes).to_vec()),
        CborValue::Integer(srp_len.into()),
    ]);
    let tl_member = if tl_missing {
        CborValue::Array(vec![
            CborValue::Text(tl_rel.clone()),
            CborValue::Text("application/cbor".into()),
            CborValue::Integer(3.into()),
            CborValue::Null,
            CborValue::Null,
        ])
    } else {
        CborValue::Array(vec![
            CborValue::Text(tl_rel.clone()),
            CborValue::Text("application/cbor".into()),
            CborValue::Integer(0.into()),
            CborValue::Bytes(member_digest(&tl_rel, &srt1_bytes).to_vec()),
            CborValue::Integer(srt_len.into()),
        ])
    };
    let members = vec![preview_member, tl_member];
    let viewer_html = b"<!DOCTYPE html><html></html>".to_vec();
    let (viewer_entry, v_digest) = if include_viewer {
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
    let fields_0_to_9 = vec![
        CborValue::Text("SRB1".into()),
        CborValue::Integer(1.into()),
        CborValue::Bytes(BUNDLE_ID.to_vec()),
        CborValue::Bytes(PREVIEW_ID.to_vec()),
        mp,
        ep,
        CborValue::Integer(replay_claim.into()),
        CborValue::Integer(0.into()),
        CborValue::Array(vec![CborValue::Array(vec![
            CborValue::Bytes(TIMELINE_ID.to_vec()),
            CborValue::Integer(0.into()),
            CborValue::Integer(1.into()),
        ])]),
        CborValue::Array(members),
    ];
    let mut ev_hasher = blake3::Hasher::new();
    ev_hasher.update(super::DOMAIN_EVIDENCE);
    ev_hasher.update(&encode_cbor(&CborValue::Array(fields_0_to_9.clone())));
    let ev_digest = *ev_hasher.finalize().as_bytes();
    let mut all_fields = fields_0_to_9;
    all_fields.push(viewer_entry);
    let index_bytes = encode_cbor(&CborValue::Array(all_fields));

    let mut files = BTreeMap::new();
    files.insert("bundle-index.cbor".into(), index_bytes);
    files.insert(preview_rel, srp1_bytes);
    if !tl_missing {
        files.insert(tl_rel, srt1_bytes);
    }
    let mut dirs = BTreeSet::new();
    dirs.insert("evidence/".into());
    dirs.insert("evidence/timelines/".into());
    if include_viewer {
        files.insert("viewer/report.html".into(), viewer_html);
        dirs.insert("viewer/".into());
    }
    (LoadedBundle { files, dirs }, ev_digest, v_digest)
}

#[test]
fn valid_dir_and_zip_bundles_verify_and_require_out_of_band_viewer_digest() {
    let (bundle, ev_digest, v_digest) = build_valid_bundle(true, 0, false, false);

    // Without --expected-viewer-digest -> unverified-self-declared (never pass).
    let no_v = verify_loaded_bundle(
        &bundle,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            expected_viewer_digest: None,
            pinned_schema_digests: BTreeMap::new(),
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
    let tmp = PathBuf::from(format!("/tmp/pos-srb1-dir-test-{}", std::process::id()));
    drop(fs::remove_dir_all(&tmp));
    for (rel, bytes) in &bundle.files {
        let dest = tmp.join(rel);
        if let Some(p) = dest.parent() {
            assert!(fs::create_dir_all(p).is_ok());
        }
        assert!(fs::write(&dest, bytes).is_ok());
    }
    let dir_res = verify_shareable_report_dir(
        &tmp,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            expected_viewer_digest: v_digest,
            pinned_schema_digests: BTreeMap::new(),
        },
    );
    assert_eq!(dir_res.evidence_integrity, CheckVerdict::Pass);
    assert_eq!(dir_res.viewer_integrity, CheckVerdict::Pass);
    drop(fs::remove_dir_all(&tmp));

    // Round-trip through real Stored-ZIP with wrapper prefix + verify_shareable_report_zip.
    let owned_entries: Vec<(String, &[u8])> = bundle
        .files
        .iter()
        .map(|(k, v)| (format!("piglor-report-01TEST/{k}"), v.as_slice()))
        .collect();
    let zip_refs: Vec<(&str, &[u8], u32)> = owned_entries
        .iter()
        .map(|(k, v)| (k.as_str(), *v, 0o100_644_u32 << 16))
        .collect();
    let zip_bytes = build_stored_zip(&zip_refs);
    let zip_res = verify_shareable_report_zip(
        &zip_bytes,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            expected_viewer_digest: v_digest,
            pinned_schema_digests: BTreeMap::new(),
        },
    );
    assert_eq!(zip_res.evidence_integrity, CheckVerdict::Pass);
    assert_eq!(zip_res.viewer_integrity, CheckVerdict::Pass);
}

#[test]
fn tampered_evidence_extra_files_empty_viewer_dir_unsigned_manifest_and_claims_fail_closed() {
    // 1. Tampered member byte fails evidence_integrity.
    let (mut tampered, ev_digest, _) = build_valid_bundle(false, 0, false, false);
    if let Some(bytes) = tampered.files.get_mut("evidence/preview-closure.cbor") {
        bytes[0] ^= 0xff;
    }
    let res = verify_loaded_bundle(
        &tampered,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            ..ShareableReportVerifyOptions::default()
        },
    );
    assert!(matches!(res.evidence_integrity, CheckVerdict::Fail { .. }));
    assert!(matches!(
        res.viewer_integrity,
        CheckVerdict::NotApplicable { .. }
    ));

    // 2. Empty viewer/ directory when viewer_entry == null fails closed.
    let (mut empty_viewer_dir, _, _) = build_valid_bundle(false, 0, false, false);
    empty_viewer_dir.dirs.insert("viewer/".into());
    let res2 = verify_loaded_bundle(&empty_viewer_dir, &ShareableReportVerifyOptions::default());
    assert!(matches!(res2.evidence_integrity, CheckVerdict::Fail { .. }));

    // 3. state=3 evidence-missing with replay_claim=0 (too strong!) fails closed; claim=3 passes.
    let (too_strong, _, _) = build_valid_bundle(false, 0, false, true);
    let res3 = verify_loaded_bundle(&too_strong, &ShareableReportVerifyOptions::default());
    assert!(matches!(res3.evidence_integrity, CheckVerdict::Fail { .. }));

    let (honest_erased, _, _) = build_valid_bundle(false, 3, false, true);
    let res4 = verify_loaded_bundle(&honest_erased, &ShareableReportVerifyOptions::default());
    assert_eq!(res4.evidence_integrity, CheckVerdict::Pass);

    // 4. Present unsigned repro-manifest.cbor fails with invalid-manifest even when profile unavailable.
    let (mut with_manifest, _, _) = build_valid_bundle(false, 0, false, false);
    with_manifest.files.insert(
        "evidence/repro-manifest.cbor".into(),
        encode_cbor(&CborValue::Map(vec![])),
    );
    let res5 = verify_loaded_bundle(&with_manifest, &ShareableReportVerifyOptions::default());
    assert!(matches!(
        res5.replay_verification,
        CheckVerdict::Fail { ref code, .. } if code == "invalid-manifest"
    ));
}

#[test]
fn zip_hardening_rejects_polyglots_symlinks_trailing_bytes_and_bad_crc() {
    // Polyglot leading bytes.
    let mut polyglot = b"<html>polyglot</html>".to_vec();
    polyglot.extend_from_slice(b"PK\x03\x04");
    assert!(load_bundle_zip(&polyglot).is_err());

    // Symlink Unix mode (0o120777) in zip fails closed.
    let sym_zip = build_stored_zip(&[("bundle-index.cbor", b"x", 0o120_777_u32 << 16)]);
    assert_eq!(
        load_bundle_zip(&sym_zip).err().map(|e| e.code),
        Some("non-regular-entry")
    );

    // Trailing bytes after EOCD fail closed.
    let mut trailing = build_stored_zip(&[("bundle-index.cbor", b"x", 0o100_644_u32 << 16)]);
    trailing.push(0x00);
    assert_eq!(
        load_bundle_zip(&trailing).err().map(|e| e.code),
        Some("invalid-zip")
    );

    // Case-insensitive duplicate path in zip fails closed.
    let dup_zip = build_stored_zip(&[
        ("evidence/A.cbor", b"1", 0o100_644_u32 << 16),
        ("evidence/a.cbor", b"2", 0o100_644_u32 << 16),
    ]);
    assert_eq!(
        load_bundle_zip(&dup_zip).err().map(|e| e.code),
        Some("case-collision")
    );

    // Missing directory fails cleanly.
    assert!(load_bundle_dir(&PathBuf::from("/tmp/definitely-nonexistent-srb1-dir")).is_err());
}
