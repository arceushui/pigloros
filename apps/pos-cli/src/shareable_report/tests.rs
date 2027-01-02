//! Unit tests for shareable report CBOR, redaction, viewer hashing, and archive
//! boundary invariants.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use serde_json::json;

use super::archive::{validate_bundle_files, BundleFile, MAX_BUNDLE_BYTES};
use super::cbor::{
    decode_hex, encode_hex32, encode_srb1, encode_srp1, encode_srt1, parse_hex_digest32,
    parse_ulid_bytes, EvidenceMemberWire, ExecutionProfileWire, ModeProfileEntry, Srb1Index,
    Srp1Closure, Srt1Event, TimelineCutWire,
};
use super::gateway_fetch::fetch_preview_snapshot;
use super::redact::{
    compute_monotonic_replay_claim, parse_availability_state, parse_calibration_status,
    parse_replay_claim, redact_preview_and_ensemble, RedactOptions,
};
use super::viewer::{escape_rfc8259_for_script, sha256, sha256_base64};

const SAMPLE_ULID: &str = "01JC0GATEWAYW90PREVIEW001";
const SAMPLE_DIGEST: [u8; 32] = [0xab; 32];

#[test]
fn sha256_and_base64_match_nist_vectors() {
    assert_eq!(
        encode_hex32(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        encode_hex32(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_base64(b"abc"),
        "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
    );
}

#[test]
fn cbor_encoders_enforce_bounds_and_reject_invalid_inputs() {
    assert!(parse_ulid_bytes("not-a-ulid").is_err());
    assert!(decode_hex("abc").is_err());
    assert!(decode_hex("zz").is_err());
    assert!(parse_hex_digest32("abcd").is_err());

    let uid = parse_ulid_bytes(SAMPLE_ULID).unwrap_or([0; 16]);
    let mp = vec![ModeProfileEntry {
        mode_profile_id: "local".to_string(),
        mode_profile_digest: SAMPLE_DIGEST,
        binding_epoch: 1,
    }];
    let ep = ExecutionProfileWire::Installed {
        profile_id: "epf1".to_string(),
        profile_digest: SAMPLE_DIGEST,
    };

    // SRP1 rejects floats and nesting depth > 32.
    let float_srp = Srp1Closure {
        preview_id: uid,
        produced_under_mode_profiles: mp.clone(),
        execution_profile: ep.clone(),
        calibration_status: 2,
        availability_state: 0,
        preview_degraded: false,
        room_revision: json!({ "f": 1.5 }),
        preview_and_ensemble: json!({}),
        optional_replay_outcome: None,
    };
    assert_eq!(
        encode_srp1(&float_srp).err().map(|e| e.code),
        Some("cbor-float-forbidden")
    );

    let mut deep = json!(1);
    for _ in 0..34 {
        deep = json!([deep]);
    }
    let deep_srp = Srp1Closure {
        room_revision: deep,
        ..float_srp
    };
    assert_eq!(
        encode_srp1(&deep_srp).err().map(|e| e.code),
        Some("cbor-depth-exceeded")
    );

    // SRT1 rejects events past at_seq, non-ascending seq, and empty event_type.
    let ev = Srt1Event {
        seq: 5,
        event_id: uid,
        entity_id: uid,
        event_type: "society.signal".to_string(),
        redacted_payload_cbor: vec![1, 2],
    };
    assert_eq!(
        encode_srt1(uid, 4, &[ev.clone()]).err().map(|e| e.code),
        Some("event-past-cut")
    );
    assert_eq!(
        encode_srt1(uid, 10, &[ev.clone(), ev])
            .err()
            .map(|e| e.code),
        Some("events-not-ascending")
    );
    let empty_type = Srt1Event {
        seq: 1,
        event_id: uid,
        entity_id: uid,
        event_type: String::new(),
        redacted_payload_cbor: Vec::new(),
    };
    assert_eq!(
        encode_srt1(uid, 10, &[empty_type]).err().map(|e| e.code),
        Some("invalid-event-type")
    );
}

#[test]
fn srb1_rejects_empty_required_arrays() {
    let uid = parse_ulid_bytes(SAMPLE_ULID).unwrap_or([0; 16]);
    let mp = vec![ModeProfileEntry {
        mode_profile_id: "local".to_string(),
        mode_profile_digest: SAMPLE_DIGEST,
        binding_epoch: 1,
    }];
    let ep = ExecutionProfileWire::Installed {
        profile_id: "epf1".to_string(),
        profile_digest: SAMPLE_DIGEST,
    };
    let mut srb = Srb1Index {
        bundle_id: uid,
        preview_id: uid,
        produced_under_mode_profiles: Vec::new(),
        execution_profile: ep,
        replay_claim: 0,
        calibration_status: 0,
        timeline_cuts: vec![TimelineCutWire {
            timeline_id: uid,
            role: 0,
            at_seq: 1,
        }],
        evidence_members: vec![EvidenceMemberWire {
            rel_path: "evidence/preview-closure.cbor".to_string(),
            media_type: "application/cbor".to_string(),
            state: 0,
            digest: Some(SAMPLE_DIGEST),
            byte_len: Some(4),
        }],
        viewer_entry: None,
    };
    assert_eq!(
        encode_srb1(&srb).err().map(|e| e.code),
        Some("invalid-mode-profiles")
    );
    srb.produced_under_mode_profiles = mp;
    srb.timeline_cuts.clear();
    assert_eq!(
        encode_srb1(&srb).err().map(|e| e.code),
        Some("invalid-timeline-cuts")
    );
}

#[test]
fn archive_validation_rejects_unsafe_paths_collisions_and_oversize() {
    for bad in ["../escape", "/abs", "evidence\\win", "extra.txt", "a\0b"] {
        let files = vec![BundleFile {
            rel_path: bad.to_string(),
            bytes: vec![1],
        }];
        assert!(validate_bundle_files(&files).is_err(), "accepted: {bad}");
    }
    let dup = vec![
        BundleFile {
            rel_path: "evidence/timelines/A.cbor".to_string(),
            bytes: vec![1],
        },
        BundleFile {
            rel_path: "evidence/timelines/a.cbor".to_string(),
            bytes: vec![1],
        },
    ];
    assert_eq!(
        validate_bundle_files(&dup).err().map(|e| e.code),
        Some("duplicate-path")
    );
    let huge = vec![BundleFile {
        rel_path: "evidence/preview-closure.cbor".to_string(),
        bytes: vec![0; MAX_BUNDLE_BYTES + 1],
    }];
    assert_eq!(
        validate_bundle_files(&huge).err().map(|e| e.code),
        Some("bundle-too-large")
    );
}

#[test]
fn redact_enums_monotonic_claims_and_rfc8259_escaping() {
    assert_eq!(parse_replay_claim("exact"), Ok(0));
    assert_eq!(
        parse_replay_claim("exact-authoritative-with-redacted-views"),
        Ok(1)
    );
    assert_eq!(parse_replay_claim("structural-only"), Ok(2));
    assert_eq!(parse_replay_claim("unverifiable-artifacts-missing"), Ok(3));
    assert_eq!(parse_replay_claim("incompatible-profile"), Ok(4));
    assert!(parse_replay_claim("bogus").is_err());

    assert_eq!(parse_calibration_status("unavailable"), Ok(0));
    assert_eq!(parse_calibration_status("insufficient-evidence"), Ok(1));
    assert_eq!(parse_calibration_status("reported"), Ok(2));
    assert!(parse_calibration_status("bogus").is_err());

    assert_eq!(parse_availability_state("available"), Ok(0));
    assert_eq!(parse_availability_state("partial"), Ok(1));
    assert_eq!(parse_availability_state("unavailable"), Ok(2));
    assert!(parse_availability_state("bogus").is_err());

    assert_eq!(compute_monotonic_replay_claim(&[0], false, &[0]), 0);
    assert_eq!(compute_monotonic_replay_claim(&[0], true, &[0]), 1);
    assert_eq!(compute_monotonic_replay_claim(&[2], false, &[0]), 2);
    assert_eq!(compute_monotonic_replay_claim(&[3], false, &[0]), 3);
    assert_eq!(compute_monotonic_replay_claim(&[0], false, &[4]), 4);

    // Opt-in include_option_keys preserves original keys.
    let pe = redact_preview_and_ensemble(
        &json!({
            "recommendation": {
                "option_key": "keep-me",
                "scores": [{ "option_key": "keep-me", "score_micro": 10 }]
            }
        }),
        &json!({}),
        &json!({}),
        RedactOptions {
            include_option_keys: true,
        },
    );
    assert_eq!(
        pe["decision_preview"]["recommendation"]["option_key"],
        json!("keep-me")
    );

    let escaped = escape_rfc8259_for_script(&json!({ "x": "</script>\u{2028}\u{2029}" }));
    assert!(escaped.contains("\\u003c/script\\u003e\\u2028\\u2029"));
}

#[tokio::test]
async fn non_loopback_gateway_is_rejected() {
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 8080);
    let err = fetch_preview_snapshot(remote, SAMPLE_ULID, SAMPLE_ULID, None).await;
    assert_eq!(err.err().map(|e| e.code), Some("gateway-not-loopback"));
}

#[test]
fn cbor_and_archive_edge_limits_and_redaction_fallbacks() {
    let uid = parse_ulid_bytes(SAMPLE_ULID).unwrap_or([0; 16]);
    // SRP1 covers Null, Bool(true/false), negative i64, u32/u64 heads, and Installed profile.
    let valid_srp = Srp1Closure {
        preview_id: uid,
        produced_under_mode_profiles: vec![ModeProfileEntry {
            mode_profile_id: "local".to_string(),
            mode_profile_digest: SAMPLE_DIGEST,
            binding_epoch: 1,
        }],
        execution_profile: ExecutionProfileWire::Installed {
            profile_id: "epf1".to_string(),
            profile_digest: SAMPLE_DIGEST,
        },
        calibration_status: 2,
        availability_state: 1,
        preview_degraded: true,
        room_revision: json!({ "n": null, "t": true, "f": false, "neg": -42, "big": 70_000_u64, "huge": 5_000_000_000_u64 }),
        preview_and_ensemble: json!({}),
        optional_replay_outcome: Some(json!({ "ok": true })),
    };
    assert!(encode_srp1(&valid_srp).is_ok());

    // Duplicate/unsorted mode profiles and empty profile_id fail closed.
    let dup_mp = Srp1Closure {
        produced_under_mode_profiles: vec![
            ModeProfileEntry {
                mode_profile_id: "b".to_string(),
                mode_profile_digest: SAMPLE_DIGEST,
                binding_epoch: 1,
            },
            ModeProfileEntry {
                mode_profile_id: "a".to_string(),
                mode_profile_digest: SAMPLE_DIGEST,
                binding_epoch: 1,
            },
        ],
        ..valid_srp.clone()
    };
    assert_eq!(
        encode_srp1(&dup_mp).err().map(|e| e.code),
        Some("invalid-mode-profiles")
    );
    let empty_ep = Srp1Closure {
        execution_profile: ExecutionProfileWire::Unavailable {
            reason: String::new(),
        },
        ..valid_srp
    };
    assert_eq!(
        encode_srp1(&empty_ep).err().map(|e| e.code),
        Some("invalid-execution-profile")
    );

    // Archive > MAX_ARCHIVE_ENTRIES fails closed.
    let too_many: Vec<BundleFile> = (0..1020)
        .map(|i| BundleFile {
            rel_path: format!("evidence/timelines/T{i:04}.cbor"),
            bytes: vec![1],
        })
        .collect();
    assert_eq!(
        validate_bundle_files(&too_many).err().map(|e| e.code),
        Some("archive-too-many-entries")
    );

    // Redaction: non-object recommendation -> null; unmatched option_key -> option-{score_count}.
    let pe_null = redact_preview_and_ensemble(
        &json!({ "recommendation": "pending" }),
        &json!({}),
        &json!({}),
        RedactOptions::default(),
    );
    assert!(pe_null["decision_preview"]["recommendation"].is_null());

    let pe_fallback = redact_preview_and_ensemble(
        &json!({
            "recommendation": {
                "option_key": "unmatched-key",
                "scores": [{ "option_key": "first", "score_micro": 1 }]
            }
        }),
        &json!({}),
        &json!({}),
        RedactOptions::default(),
    );
    assert_eq!(
        pe_fallback["decision_preview"]["recommendation"]["option_key"],
        json!("option-1")
    );
}
