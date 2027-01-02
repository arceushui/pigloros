//! Offline verification tests for `SRB1` / `SRP1` / `SRT1` bundles, trojan
//! viewer defense, post-erasure `ReplayClaim` rules, and hardened `.zip` parsing.

use std::collections::{BTreeMap, BTreeSet};

use ciborium::value::Value as CborValue;

use super::zip_reader::{load_bundle_zip, LoadedBundle};
use super::{
    member_digest, verify_loaded_bundle, verify_shareable_report_zip, viewer_digest, CheckVerdict,
    ShareableReportVerifyOptions,
};

const PREVIEW_ID: [u8; 16] = [0x01; 16];
const BUNDLE_ID: [u8; 16] = [0x02; 16];
const TIMELINE_ID: [u8; 16] = [0x03; 16];
const EVENT_ID: [u8; 16] = [0x04; 16];
const ENTITY_ID: [u8; 16] = [0x05; 16];
const MODE_DIGEST: [u8; 32] = [0xaa; 32];

fn encode_cbor(val: &CborValue) -> Vec<u8> {
    let mut buf = Vec::new();
    drop(ciborium::into_writer(val, &mut buf));
    buf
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
    let preview_member = CborValue::Array(vec![
        CborValue::Text(preview_rel.clone()),
        CborValue::Text("application/cbor".into()),
        CborValue::Integer(preview_state.into()),
        CborValue::Bytes(member_digest(&preview_rel, &srp1_bytes).to_vec()),
        CborValue::Integer((srp1_bytes.len() as u64).into()),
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
            CborValue::Integer((srt1_bytes.len() as u64).into()),
        ])
    };

    let mut members = vec![preview_member, tl_member];
    members.sort_by(|a, b| {
        let sa = match a {
            CborValue::Array(v) => match &v[0] {
                CborValue::Text(s) => s.as_str(),
                _ => "",
            },
            _ => "",
        };
        let sb = match b {
            CborValue::Array(v) => match &v[0] {
                CborValue::Text(s) => s.as_str(),
                _ => "",
            },
            _ => "",
        };
        sa.as_bytes().cmp(sb.as_bytes())
    });

    let viewer_html = b"<!DOCTYPE html><html></html>".to_vec();
    let (viewer_entry, v_digest) = if include_viewer {
        let d = viewer_digest(&viewer_html);
        (
            CborValue::Array(vec![
                CborValue::Text("viewer/report.html".into()),
                CborValue::Bytes(d.to_vec()),
                CborValue::Integer((viewer_html.len() as u64).into()),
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
fn valid_bundle_passes_evidence_and_requires_out_of_band_viewer_digest() {
    let (bundle, ev_digest, v_digest) = build_valid_bundle(true, 0, false, false);

    // Without --expected-viewer-digest, viewer_integrity is unverified-self-declared (never pass).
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

    // With both out-of-band digests, both evidence and viewer pass.
    let both = verify_loaded_bundle(
        &bundle,
        &ShareableReportVerifyOptions {
            expected_evidence_digest: Some(ev_digest),
            expected_viewer_digest: v_digest,
            pinned_schema_digests: BTreeMap::new(),
        },
    );
    assert_eq!(both.evidence_integrity, CheckVerdict::Pass);
    assert_eq!(both.viewer_integrity, CheckVerdict::Pass);
}

#[test]
fn tampered_evidence_extra_files_empty_viewer_dir_and_replay_claim_fail_closed() {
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

    // 3. state=3 evidence-missing with replay_claim=0 (too strong!) fails closed.
    let (too_strong, _, _) = build_valid_bundle(false, 0, false, true);
    let res3 = verify_loaded_bundle(&too_strong, &ShareableReportVerifyOptions::default());
    assert!(matches!(res3.evidence_integrity, CheckVerdict::Fail { .. }));

    // 4. state=3 evidence-missing with replay_claim=3 passes.
    let (honest_erased, _, _) = build_valid_bundle(false, 3, false, true);
    let res4 = verify_loaded_bundle(&honest_erased, &ShareableReportVerifyOptions::default());
    assert_eq!(res4.evidence_integrity, CheckVerdict::Pass);
}

#[test]
fn zip_polyglot_and_malformed_archives_fail_closed() {
    // Leading polyglot bytes before Local File Header fail closed.
    let mut polyglot = b"<html>polyglot</html>".to_vec();
    polyglot.extend_from_slice(b"PK\x03\x04");
    assert!(load_bundle_zip(&polyglot).is_err());

    let res = verify_shareable_report_zip(&polyglot, &ShareableReportVerifyOptions::default());
    assert!(matches!(res.evidence_integrity, CheckVerdict::Fail { .. }));
}
