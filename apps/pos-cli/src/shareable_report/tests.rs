//! Unit tests for shareable report CBOR, redaction, viewer hashing, and archive
//! boundary invariants.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::extract::Query;
use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use serde::Deserialize;
use serde_json::{json, Value as JsonValue};
use tempfile::TempDir;
use tokio::net::TcpListener;

use super::archive::{
    validate_bundle_files, write_directory_bundle, write_stored_zip, BundleFile, MAX_BUNDLE_BYTES,
};
use super::cbor::{
    decode_hex, encode_hex32, encode_srb1, encode_srp1, encode_srt1, parse_hex_digest32,
    parse_ulid_bytes, EvidenceMemberWire, ExecutionProfileWire, ModeProfileEntry, Srb1Index,
    Srp1Closure, Srt1Event, TimelineCutWire,
};
use super::gateway_fetch::{fetch_preview_snapshot, FetchedPreviewSnapshot, FetchedTimeline};
use super::redact::{
    build_redaction_preview, compute_monotonic_replay_claim, parse_availability_state,
    parse_calibration_status, parse_replay_claim, redact_preview_and_ensemble,
    redact_room_revision, RedactOptions, EXTERNAL_COPY_DISCLOSURE,
};
use super::viewer::{escape_rfc8259_for_script, sha256, sha256_base64};
use super::{
    calibration_label, export_snapshot, format_uncertainty_label, handle_cli, parse_export_args,
    replay_claim_label, role_label,
};

const SAMPLE_ULID: &str = "01JC0GATEWAYW90PREV0000001";
const SAMPLE_ULID_2: &str = "01JC0GATEWAYW90PREV0000002";
const SAMPLE_DIGEST: [u8; 32] = [0xab; 32];
const DIGEST_HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST_HEX_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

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
        produced_under_mode_profiles: mp,
        execution_profile: ep,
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
        encode_srt1(uid, 4, std::slice::from_ref(&ev))
            .err()
            .map(|e| e.code),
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
    let err = fetch_preview_snapshot(remote, SAMPLE_ULID, SAMPLE_ULID, None, None).await;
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

fn strs(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn sample_snapshot(
    exec_profile: &JsonValue,
    redacted_event: bool,
    uncertainty: &JsonValue,
) -> FetchedPreviewSnapshot {
    let mp = json!({
        "mode_profile_id": "local",
        "mode_profile_digest": DIGEST_HEX,
        "binding_epoch": 1
    });
    FetchedPreviewSnapshot {
        redaction_generation: 3,
        preview: json!({
            "id": SAMPLE_ULID,
            "state": "ready",
            "mode_profile": mp,
            "execution_profile": exec_profile,
            "calibration": { "status": "reported" },
            "availability": { "state": "available", "withheld": [] }
        }),
        evidence: json!({
            "preview_id": SAMPLE_ULID,
            "ensemble_id": SAMPLE_ULID_2,
            "uncertainty": uncertainty,
            "forks": [{ "replay_claim": "exact" }],
            "availability": { "state": "available", "withheld": [] }
        }),
        room_revision: json!({
            "id": SAMPLE_ULID,
            "revision": 1,
            "descriptor": { "title": "Room", "summary": "Summary" }
        }),
        ensemble: json!({
            "id": SAMPLE_ULID_2,
            "parent_cut": { "timeline_id": SAMPLE_ULID, "seq": 2 },
            "forks": []
        }),
        replay: None,
        timelines: vec![FetchedTimeline {
            timeline_id: SAMPLE_ULID.to_string(),
            role: 1,
            label: Some("reform".to_string()),
            replicate_index: Some(0),
            at_seq: 2,
            events: Some(vec![json!({
                "id": SAMPLE_ULID,
                "entity": SAMPLE_ULID_2,
                "event_type": "society.signal",
                "seq": 1,
                "payload_hex": "a0",
                "payload": { "summary": "nested summary", "value": 42 },
                "redacted": redacted_event
            })]),
        }],
    }
}

#[test]
fn cli_and_arg_parsing_cover_all_error_arms_and_ensemble_flag() {
    assert!(handle_cli(&[]).is_err());
    assert!(handle_cli(&strs(&["unknown"])).is_err());

    let parsed = parse_export_args(&strs(&[
        "--gateway",
        "127.0.0.1:9000",
        "--actor",
        SAMPLE_ULID,
        "--preview",
        SAMPLE_ULID,
        "--ensemble",
        SAMPLE_ULID_2,
        "--replay",
        SAMPLE_ULID_2,
        "--out",
        "/tmp/out",
        "--zip",
        "--no-viewer",
        "--include-option-keys",
        "--dry-run-preview",
        "--ack-external-copy",
        EXTERNAL_COPY_DISCLOSURE,
    ]));
    assert!(parsed.is_ok());
    if let Ok(args) = parsed {
        assert_eq!(args.ensemble.as_deref(), Some(SAMPLE_ULID_2));
    }

    let cases: &[(&[&str], &str)] = &[
        (&["--gateway", "not-an-addr"], "invalid-gateway"),
        (&["--unknown"], "unknown-flag"),
        (
            &["--actor", SAMPLE_ULID, "--preview", SAMPLE_ULID],
            "missing-gateway",
        ),
        (
            &["--gateway", "127.0.0.1:9000", "--preview", SAMPLE_ULID],
            "missing-actor",
        ),
        (
            &["--gateway", "127.0.0.1:9000", "--actor", SAMPLE_ULID],
            "missing-preview",
        ),
        (&["--gateway"], "missing-arg-value"),
    ];
    for (argv, expected) in cases {
        assert_eq!(
            parse_export_args(&strs(argv)).err().map(|e| e.code),
            Some(*expected),
            "argv={argv:?}"
        );
    }
}

fn make_srb_fixture(
    uid: [u8; 16],
    mps: Vec<ModeProfileEntry>,
    ep: ExecutionProfileWire,
    members: Vec<EvidenceMemberWire>,
) -> Srb1Index {
    Srb1Index {
        bundle_id: uid,
        preview_id: uid,
        produced_under_mode_profiles: mps,
        execution_profile: ep,
        replay_claim: 0,
        calibration_status: 0,
        timeline_cuts: vec![TimelineCutWire {
            timeline_id: uid,
            role: 0,
            at_seq: 1,
        }],
        evidence_members: members,
        viewer_entry: None,
    }
}

#[test]
fn cbor_profile_and_event_validation_errors() {
    let uid = parse_ulid_bytes(SAMPLE_ULID).unwrap_or([0; 16]);
    let valid_mp = vec![ModeProfileEntry {
        mode_profile_id: "local".to_string(),
        mode_profile_digest: SAMPLE_DIGEST,
        binding_epoch: 1,
    }];
    let installed_exec = ExecutionProfileWire::Installed {
        profile_id: "epf1".to_string(),
        profile_digest: SAMPLE_DIGEST,
    };
    let one_member = vec![EvidenceMemberWire {
        rel_path: "evidence/preview-closure.cbor".to_string(),
        media_type: "application/cbor".to_string(),
        state: 0,
        digest: Some(SAMPLE_DIGEST),
        byte_len: Some(4),
    }];

    for bad_id in [String::new(), "x".repeat(65)] {
        let bad_mp = vec![ModeProfileEntry {
            mode_profile_id: bad_id,
            mode_profile_digest: SAMPLE_DIGEST,
            binding_epoch: 1,
        }];
        assert_eq!(
            encode_srb1(&make_srb_fixture(
                uid,
                bad_mp,
                installed_exec.clone(),
                one_member.clone()
            ))
            .err()
            .map(|e| e.code),
            Some("invalid-mode-profiles")
        );
    }

    for bad_ep in [
        ExecutionProfileWire::Installed {
            profile_id: String::new(),
            profile_digest: SAMPLE_DIGEST,
        },
        ExecutionProfileWire::Installed {
            profile_id: "p".repeat(65),
            profile_digest: SAMPLE_DIGEST,
        },
        ExecutionProfileWire::Unavailable {
            reason: "r".repeat(65),
        },
    ] {
        assert_eq!(
            encode_srb1(&make_srb_fixture(
                uid,
                valid_mp.clone(),
                bad_ep,
                one_member.clone()
            ))
            .err()
            .map(|e| e.code),
            Some("invalid-execution-profile")
        );
    }

    let long_ev = Srt1Event {
        seq: 1,
        event_id: uid,
        entity_id: uid,
        event_type: "t".repeat(257),
        redacted_payload_cbor: Vec::new(),
    };
    assert_eq!(
        encode_srt1(uid, 10, &[long_ev]).err().map(|e| e.code),
        Some("invalid-event-type")
    );
}

#[test]
fn cbor_index_member_and_size_errors() {
    let uid = parse_ulid_bytes(SAMPLE_ULID).unwrap_or([0; 16]);
    let valid_mp = vec![ModeProfileEntry {
        mode_profile_id: "local".to_string(),
        mode_profile_digest: SAMPLE_DIGEST,
        binding_epoch: 1,
    }];
    let installed_exec = ExecutionProfileWire::Installed {
        profile_id: "epf1".to_string(),
        profile_digest: SAMPLE_DIGEST,
    };
    assert_eq!(
        encode_srb1(&make_srb_fixture(
            uid,
            valid_mp.clone(),
            installed_exec.clone(),
            Vec::new()
        ))
        .err()
        .map(|e| e.code),
        Some("invalid-evidence-members")
    );

    let long_members: Vec<EvidenceMemberWire> = (0..1016)
        .map(|i| EvidenceMemberWire {
            rel_path: format!("evidence/timelines/{}{i:04}.cbor", "a".repeat(260)),
            media_type: "application/cbor".to_string(),
            state: 0,
            digest: Some(SAMPLE_DIGEST),
            byte_len: Some(1),
        })
        .collect();
    assert_eq!(
        encode_srb1(&make_srb_fixture(
            uid,
            valid_mp,
            installed_exec,
            long_members
        ))
        .err()
        .map(|e| e.code),
        Some("bundle-index-too-large")
    );
}

#[test]
fn archive_io_error_paths_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let blocker = tmp.path().join("blocker");
    fs::write(&blocker, b"file")?;

    let files = vec![BundleFile {
        rel_path: "evidence/preview-closure.cbor".to_string(),
        bytes: vec![1, 2, 3],
    }];
    assert_eq!(
        write_directory_bundle(&blocker.join("child"), &files)
            .err()
            .map(|e| e.code),
        Some("io-error")
    );

    let dir_with_file = tmp.path().join("bundle_dir");
    fs::create_dir_all(&dir_with_file)?;
    fs::write(dir_with_file.join("evidence"), b"not-a-dir")?;
    assert_eq!(
        write_directory_bundle(&dir_with_file, &files)
            .err()
            .map(|e| e.code),
        Some("io-error")
    );

    assert_eq!(
        write_stored_zip(&blocker.join("out.zip"), "root", &files)
            .err()
            .map(|e| e.code),
        Some("io-error")
    );
    assert_eq!(
        write_stored_zip(&dir_with_file, "root", &files)
            .err()
            .map(|e| e.code),
        Some("io-error")
    );

    let near_max = vec![BundleFile {
        rel_path: "evidence/preview-closure.cbor".to_string(),
        bytes: vec![0; MAX_BUNDLE_BYTES],
    }];
    assert_eq!(
        write_stored_zip(&tmp.path().join("huge.zip"), "root", &near_max)
            .err()
            .map(|e| e.code),
        Some("bundle-too-large")
    );
    Ok(())
}

#[test]
fn redaction_preview_openapi_fields_and_null_option_key() {
    let room = json!({
        "id": SAMPLE_ULID,
        "revision": 2,
        "descriptor": {
            "room_id": SAMPLE_ULID,
            "revision": 2,
            "schema_version": 1,
            "tick_duration_ms": 1000,
            "max_ticks": 100,
            "initial_conditions": {},
            "descriptor_hash": DIGEST_HEX,
            "rule_set_hash": DIGEST_HEX,
            "plugin_composition_hash": DIGEST_HEX,
            "governance_ref": SAMPLE_ULID,
            "participants": [{ "entity_id": SAMPLE_ULID_2 }]
        }
    });
    let prev_default = build_redaction_preview(&room, RedactOptions::default());
    assert!(!prev_default.persistent_ulid_linkability_notice.is_empty());
    assert!(!prev_default.included_fields.is_empty());
    assert!(prev_default
        .omitted_categories
        .contains(&"option-keys-and-option-spec-labels"));

    let prev_opt_in = build_redaction_preview(
        &room,
        RedactOptions {
            include_option_keys: true,
        },
    );
    assert!(prev_opt_in
        .included_fields
        .contains(&"decision_preview.recommendation.option_keys"));

    let redacted_room = redact_room_revision(&room);
    assert_eq!(redacted_room["descriptor"]["schema_version"], json!(1));
    assert_eq!(
        redacted_room["descriptor"]["descriptor_hash"],
        json!(DIGEST_HEX)
    );

    let pe = redact_preview_and_ensemble(
        &json!({
            "recommendation": { "option_key": null, "scores": [] }
        }),
        &json!({
            "id": SAMPLE_ULID_2,
            "tier": "standard",
            "people_after_cut": 4,
            "counterfactual_claim": "exact",
            "mode_profiles": []
        }),
        &json!({
            "preview_id": SAMPLE_ULID,
            "ensemble_id": SAMPLE_ULID_2,
            "forks": [],
            "plugins": [],
            "plugin_metadata": {}
        }),
        RedactOptions {
            include_option_keys: true,
        },
    );
    assert!(pe["decision_preview"]["recommendation"]["option_key"].is_null());
    assert_eq!(pe["ensemble"]["tier"], json!("standard"));
    assert_eq!(pe["preview_evidence"]["preview_id"], json!(SAMPLE_ULID));
}

#[test]
fn export_snapshot_covers_installed_profile_redacted_state_and_errors(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let installed_ep = json!({
        "state": "installed",
        "profile_id": "epf1-local",
        "profile_digest": DIGEST_HEX
    });
    let reported_unc = json!({
        "status": "reported",
        "method": "bootstrap",
        "ensemble_size": 8,
        "spread_micro": 125
    });
    let snap = sample_snapshot(&installed_ep, true, &reported_unc);
    let summary = export_snapshot(&snap, tmp.path(), false, true, RedactOptions::default())
        .map_err(|e| format!("{}: {}", e.code, e.detail))?;
    assert_eq!(summary["replay_claim"], json!(1));
    let bdir = std::path::Path::new(summary["output_path"].as_str().unwrap_or(""));
    let html = fs::read_to_string(bdir.join("viewer/report.html"))?;
    assert!(html.contains("Profile: epf1-local"));
    assert!(html.contains("method=bootstrap, n=8, spread_micro=125"));
    assert!(html.contains("nested summary"));
    assert!(html.contains("reform"));

    // Verify preview-closure.cbor member has state == 1 in bundle-index.cbor when a timeline is redacted.
    let index_bytes = fs::read(bdir.join("bundle-index.cbor"))?;
    let needle = b"evidence/preview-closure.cbor";
    let pos = index_bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .ok_or("missing preview-closure member")?;
    // After rel_path + tstr("application/cbor") (1 + 16 bytes), the next byte is CBOR uint state (1).
    let state_byte = index_bytes[pos + needle.len() + 17];
    assert_eq!(state_byte, 1);

    // Calibration erased & withheld deleted & evidence.forks replay_claim.
    let mut erased_snap = sample_snapshot(
        &json!({ "state": "unavailable", "reason": "not-installed" }),
        false,
        &json!({ "status": "reported" }),
    );
    erased_snap.preview["calibration"] = json!({ "status": "unavailable", "reason": "erased" });
    erased_snap.preview["availability"] = json!({
        "state": "partial",
        "withheld": [{ "member": "/recommendation", "reason": "deleted" }]
    });
    erased_snap.evidence["forks"] = json!([{ "replay_claim": "structural-only" }]);
    let summary2 = export_snapshot(
        &erased_snap,
        tmp.path(),
        false,
        false,
        RedactOptions::default(),
    )
    .map_err(|e| format!("{}: {}", e.code, e.detail))?;
    assert_eq!(summary2["replay_claim"], json!(2));

    assert_eq!(format_uncertainty_label(None), "not measured");
    assert_eq!(
        format_uncertainty_label(Some(&json!({ "uncertainty": { "status": "unavailable" } }))),
        "not measured"
    );
    assert_eq!(
        format_uncertainty_label(Some(&json!({ "uncertainty": { "status": "reported" } }))),
        "reported"
    );
    assert_eq!(role_label(3), "scenario-room");
    assert_eq!(calibration_label(1), "insufficient-evidence");
    assert_eq!(calibration_label(2), "reported");
    assert_eq!(replay_claim_label(2), "structural-only");
    assert_eq!(replay_claim_label(4), "incompatible-profile");
    Ok(())
}

#[test]
fn export_snapshot_rejects_invalid_profiles_and_duplicate_timelines() {
    let tmp = TempDir::new().ok();
    let Some(tmp) = tmp else {
        return;
    };
    let base = sample_snapshot(
        &json!({ "state": "unavailable" }),
        false,
        &json!({ "status": "unavailable" }),
    );

    // Invalid execution profiles.
    for bad_ep in [
        json!({ "state": "installed" }),
        json!({ "state": "installed", "profile_id": "p" }),
        json!({ "state": "bogus" }),
    ] {
        let mut s = base.clone();
        s.preview["execution_profile"] = bad_ep;
        assert_eq!(
            export_snapshot(&s, tmp.path(), false, false, RedactOptions::default())
                .err()
                .map(|e| e.code),
            Some("invalid-execution-profile")
        );
    }
    let mut missing_ep = base.clone();
    if let Some(obj) = missing_ep.preview.as_object_mut() {
        obj.remove("execution_profile");
    }
    assert_eq!(
        export_snapshot(
            &missing_ep,
            tmp.path(),
            false,
            false,
            RedactOptions::default()
        )
        .err()
        .map(|e| e.code),
        Some("missing-execution-profile")
    );

    // Conflicting & missing mode profiles.
    let mut conflict = base.clone();
    conflict.evidence["mode_profile"] = json!({
        "mode_profile_id": "local",
        "mode_profile_digest": DIGEST_HEX_B,
        "binding_epoch": 1
    });
    assert_eq!(
        export_snapshot(
            &conflict,
            tmp.path(),
            false,
            false,
            RedactOptions::default()
        )
        .err()
        .map(|e| e.code),
        Some("conflicting-mode-profile")
    );
    let mut no_mp = base.clone();
    if let Some(obj) = no_mp.preview.as_object_mut() {
        obj.remove("mode_profile");
    }
    assert_eq!(
        export_snapshot(&no_mp, tmp.path(), false, false, RedactOptions::default())
            .err()
            .map(|e| e.code),
        Some("missing-mode-profiles")
    );

    // Duplicate timeline_id.
    let mut dup_tl = base;
    let extra = dup_tl.timelines[0].clone();
    dup_tl.timelines.push(extra);
    assert_eq!(
        export_snapshot(&dup_tl, tmp.path(), false, false, RedactOptions::default())
            .err()
            .map(|e| e.code),
        Some("duplicate-timeline-id")
    );
}

#[derive(Deserialize)]
struct EvidenceQuery {
    ensemble_id: Option<String>,
    cursor: Option<String>,
    knowledge_cursor: Option<String>,
}

async fn spawn_router(app: Router) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    Ok(addr)
}

fn ok_json(val: &JsonValue) -> (StatusCode, String) {
    (StatusCode::OK, val.to_string())
}

fn build_pagination_mock_router(hits_c: Arc<AtomicUsize>) -> Router {
    let preview_s = json!({
        "id": SAMPLE_ULID,
        "state": "ready",
        "inputs": { "scenario_room": { "id": SAMPLE_ULID, "revision": 1 } }
    })
    .to_string();
    let ensemble_s = json!({
        "id": SAMPLE_ULID_2,
        "forks": [
            { "timeline_id": SAMPLE_ULID, "condition": "ordinary", "recomputed_through_tick": 1 },
            { "timeline_id": SAMPLE_ULID_2, "condition": "adversarial", "recomputed_through_tick": 1 }
        ]
    })
    .to_string();
    let events_s = json!({
        "events": [
            { "seq": 1, "id": SAMPLE_ULID, "entity": SAMPLE_ULID, "event_type": "e" },
            { "seq": 5, "id": SAMPLE_ULID, "entity": SAMPLE_ULID, "event_type": "e" }
        ],
        "next_from_seq": null
    })
    .to_string();
    Router::new()
        .route(
            "/v1/authoring-context",
            get(|| async { ok_json(&json!({ "redaction_generation": 5 })) }),
        )
        .route(
            &format!("/v1/decision-previews/{SAMPLE_ULID}"),
            get(move || {
                let body = preview_s.clone();
                async move { (StatusCode::OK, body) }
            }),
        )
        .route(
            &format!("/v1/decision-previews/{SAMPLE_ULID}/evidence"),
            get(move |Query(q): Query<EvidenceQuery>| {
                let hits = Arc::clone(&hits_c);
                async move {
                    if q.ensemble_id.as_deref() == Some(SAMPLE_ULID_2) {
                        hits.fetch_add(1, Ordering::SeqCst);
                    }
                    let body = if q.cursor.is_none() && q.knowledge_cursor.is_none() {
                        json!({
                            "preview_id": SAMPLE_ULID,
                            "reactions": [{ "r": 1 }],
                            "knowledge": [{ "k": 1 }],
                            "next_cursor": "c2",
                            "knowledge_next_cursor": "k2"
                        })
                    } else {
                        json!({
                            "preview_id": SAMPLE_ULID,
                            "reactions": [{ "r": 2 }],
                            "knowledge": [{ "k": 2 }],
                            "next_cursor": null,
                            "knowledge_next_cursor": null
                        })
                    };
                    ok_json(&body)
                }
            }),
        )
        .route(
            &format!("/v1/scenario-rooms/{SAMPLE_ULID}/revisions/1"),
            get(|| async { ok_json(&json!({ "id": SAMPLE_ULID, "revision": 1 })) }),
        )
        .route(
            &format!("/v1/ensembles/{SAMPLE_ULID_2}"),
            get(move || {
                let body = ensemble_s.clone();
                async move { (StatusCode::OK, body) }
            }),
        )
        .route(
            &format!("/v1/timelines/{SAMPLE_ULID}/events"),
            get(move || {
                let body = events_s.clone();
                async move { (StatusCode::OK, body) }
            }),
        )
        .route(
            &format!("/v1/timelines/{SAMPLE_ULID_2}/events"),
            get(|| async { ok_json(&json!({ "events": [], "next_from_seq": null })) }),
        )
}

#[tokio::test]
async fn gateway_fetch_handles_ensemble_pagination_and_fork_at_seq(
) -> Result<(), Box<dyn std::error::Error>> {
    let ensemble_hits = Arc::new(AtomicUsize::new(0));
    let addr = spawn_router(build_pagination_mock_router(Arc::clone(&ensemble_hits))).await?;
    let snap = fetch_preview_snapshot(addr, SAMPLE_ULID, SAMPLE_ULID, Some(SAMPLE_ULID_2), None)
        .await
        .map_err(|e| format!("{}: {}", e.code, e.detail))?;
    assert!(ensemble_hits.load(Ordering::SeqCst) >= 3);
    assert_eq!(snap.evidence["reactions"].as_array().map(Vec::len), Some(2));
    assert_eq!(snap.evidence["knowledge"].as_array().map(Vec::len), Some(2));
    assert_eq!(snap.timelines[0].at_seq, 5);
    assert_eq!(snap.timelines[1].at_seq, 0);

    let cli_args = strs(&[
        "export",
        "--gateway",
        &addr.to_string(),
        "--actor",
        SAMPLE_ULID,
        "--preview",
        SAMPLE_ULID,
        "--ensemble",
        SAMPLE_ULID_2,
        "--ack-external-copy",
        EXTERNAL_COPY_DISCLOSURE,
    ]);
    let res = tokio::task::spawn_blocking(move || handle_cli(&cli_args).map_err(|e| e.to_string()))
        .await?;
    assert!(res.is_err_and(|e| e.contains("missing-out-path")));
    Ok(())
}

#[tokio::test]
async fn gateway_fetch_http_and_evidence_errors() -> Result<(), Box<dyn std::error::Error>> {
    for (status, expected) in [
        (StatusCode::FORBIDDEN, "erasure-race-aborted"),
        (StatusCode::GONE, "erasure-race-aborted"),
        (StatusCode::CONFLICT, "erasure-race-aborted"),
        (StatusCode::INTERNAL_SERVER_ERROR, "gateway-http-error"),
    ] {
        let app = Router::new().route(
            "/v1/authoring-context",
            get(move || async move { (status, "{}") }),
        );
        let addr = spawn_router(app).await?;
        let err = fetch_preview_snapshot(addr, SAMPLE_ULID, SAMPLE_ULID, None, None).await;
        assert_eq!(err.err().map(|e| e.code), Some(expected));
    }

    let bad_json_app = Router::new().route(
        "/v1/authoring-context",
        get(|| async { (StatusCode::OK, "not-json") }),
    );
    let addr_bad = spawn_router(bad_json_app).await?;
    assert_eq!(
        fetch_preview_snapshot(addr_bad, SAMPLE_ULID, SAMPLE_ULID, None, None)
            .await
            .err()
            .map(|e| e.code),
        Some("gateway-invalid-json")
    );

    let stall_ev_app = Router::new()
        .route(
            "/v1/authoring-context",
            get(|| async {
                (
                    StatusCode::OK,
                    json!({ "redaction_generation": 1 }).to_string(),
                )
            }),
        )
        .route(
            &format!("/v1/decision-previews/{SAMPLE_ULID}"),
            get(|| async { (StatusCode::OK, json!({ "id": SAMPLE_ULID }).to_string()) }),
        )
        .route(
            &format!("/v1/decision-previews/{SAMPLE_ULID}/evidence"),
            get(|| async { (StatusCode::OK, json!({ "next_cursor": "same" }).to_string()) }),
        );
    let addr_stall_ev = spawn_router(stall_ev_app).await?;
    assert_eq!(
        fetch_preview_snapshot(addr_stall_ev, SAMPLE_ULID, SAMPLE_ULID, None, None)
            .await
            .err()
            .map(|e| e.code),
        Some("evidence-pagination-stalled")
    );
    Ok(())
}

#[tokio::test]
async fn gateway_fetch_timeline_error_paths() -> Result<(), Box<dyn std::error::Error>> {
    for (tl_status, tl_body, expected) in [
        (StatusCode::CONFLICT, "{}", "erasure-race-aborted"),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "{}",
            "gateway-http-error",
        ),
        (StatusCode::OK, "not-json", "gateway-invalid-json"),
        (
            StatusCode::OK,
            r#"{"events":[],"next_from_seq":1}"#,
            "timeline-pagination-stalled",
        ),
    ] {
        let app = Router::new()
            .route(
                "/v1/authoring-context",
                get(|| async {
                    (
                        StatusCode::OK,
                        json!({ "redaction_generation": 1 }).to_string(),
                    )
                }),
            )
            .route(
                &format!("/v1/decision-previews/{SAMPLE_ULID}"),
                get(|| async {
                    (
                        StatusCode::OK,
                        json!({ "inputs": { "scenario_room": { "id": SAMPLE_ULID, "revision": 1 } } })
                            .to_string(),
                    )
                }),
            )
            .route(
                &format!("/v1/decision-previews/{SAMPLE_ULID}/evidence"),
                get(|| async {
                    (
                        StatusCode::OK,
                        json!({ "ensemble_id": SAMPLE_ULID_2 }).to_string(),
                    )
                }),
            )
            .route(
                &format!("/v1/scenario-rooms/{SAMPLE_ULID}/revisions/1"),
                get(|| async { (StatusCode::OK, json!({}).to_string()) }),
            )
            .route(
                &format!("/v1/ensembles/{SAMPLE_ULID_2}"),
                get(|| async {
                    (
                        StatusCode::OK,
                        json!({ "parent_cut": { "timeline_id": SAMPLE_ULID, "seq": 10 } })
                            .to_string(),
                    )
                }),
            )
            .route(
                &format!("/v1/timelines/{SAMPLE_ULID}/events"),
                get(move || async move { (tl_status, tl_body) }),
            );
        let addr = spawn_router(app).await?;
        let err = fetch_preview_snapshot(addr, SAMPLE_ULID, SAMPLE_ULID, None, None).await;
        assert_eq!(err.err().map(|e| e.code), Some(expected));
    }
    Ok(())
}
