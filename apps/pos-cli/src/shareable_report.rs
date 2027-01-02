//! Shareable interactive Fork Comparison Report (`SRB1` v1) exporter.
//!
//! Reads a single selected `DecisionPreview` closure strictly through public
//! loopback Gateway v1 routes while enforcing Client Cache rule 3
//! (`redaction_generation` pinning and abort-on-erasure), applies strict
//! allowlist privacy redaction, encodes canonical RFC 8949 section 4.2 CBOR
//! (`SRB1`, `SRP1`, `SRT1`), builds a zero-CDN CSP3-locked static HTML viewer,
//! and writes a directory bundle or deterministic Stored-ZIP archive.

pub mod archive;
pub mod cbor;
pub mod gateway_fetch;
pub mod redact;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
pub mod viewer;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value as JsonValue};
use ulid::Ulid;

use self::archive::{build_verify_txt, write_directory_bundle, write_stored_zip, BundleFile};
use self::cbor::{
    decode_hex, encode_hex32, encode_srb1, encode_srp1, encode_srt1, format_ulid_upper,
    member_digest, parse_hex_digest32, parse_ulid_bytes, viewer_digest, EvidenceMemberWire,
    ExecutionProfileWire, ModeProfileEntry, ReportError, Srb1Index, Srp1Closure, Srt1Event,
    TimelineCutWire,
};
use self::gateway_fetch::{fetch_preview_snapshot, FetchedPreviewSnapshot};
use self::redact::{
    build_redaction_preview, compute_monotonic_replay_claim, parse_availability_state,
    parse_calibration_status, parse_replay_claim, redact_preview_and_ensemble,
    redact_room_revision, RedactOptions, EXTERNAL_COPY_DISCLOSURE,
};
use self::viewer::{build_viewer_html, ViewerEvent, ViewerInput, ViewerTimeline};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Directory,
    Zip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunMode {
    Export,
    DryRunPreview,
}

/// Parsed CLI options for `pos report export`.
#[derive(Debug, Clone)]
struct ExportArgs {
    gateway: SocketAddr,
    actor: String,
    preview: String,
    ensemble: Option<String>,
    replay: Option<String>,
    out: Option<PathBuf>,
    format: OutputFormat,
    mode: RunMode,
    include_viewer: bool,
    include_option_keys: bool,
    ack_external_copy: Option<String>,
}

/// Entry point for `pos report <export ...>`.
///
/// # Errors
///
/// Returns an error if CLI flags are invalid, external-copy disclosure is not
/// acknowledged, Gateway v1 reads fail or detect a mid-export erasure race, or
/// writing the output bundle fails.
pub(crate) fn handle_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    match args.first().map(String::as_str) {
        Some("export") => handle_export(&args[1..]),
        _ => Err(
            "Usage: pos report export --gateway <host:port> --actor <ULID> --preview <ULID> \
             --out <path> [--zip] [--ensemble <ULID>] [--replay <ULID>] [--no-viewer] \
             [--include-option-keys] \
             [--ack-external-copy copies-outside-pigloros-cannot-be-recalled] [--dry-run-preview]"
                .into(),
        ),
    }
}

fn handle_export(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let parsed = parse_export_args(args).map_err(|err| format_err(&err))?;
    if parsed.mode == RunMode::Export
        && parsed.ack_external_copy.as_deref() != Some(EXTERNAL_COPY_DISCLOSURE)
    {
        return Err(format_err(&ReportError::new(
            "external-copy-disclosure-required",
            format!(
                "pass --ack-external-copy {EXTERNAL_COPY_DISCLOSURE} after reviewing redaction preview"
            ),
        )));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let snapshot = runtime
        .block_on(fetch_preview_snapshot(
            parsed.gateway,
            &parsed.actor,
            &parsed.preview,
            parsed.ensemble.as_deref(),
            parsed.replay.as_deref(),
        ))
        .map_err(|err| format_err(&err))?;

    let redact_opts = RedactOptions {
        include_option_keys: parsed.include_option_keys,
    };
    if parsed.mode == RunMode::DryRunPreview {
        let preview = build_redaction_preview(&snapshot.room_revision, redact_opts);
        let summary = json!({
            "external_copy_disclosure": preview.external_copy_disclosure,
            "persistent_ulid_linkability_notice": preview.persistent_ulid_linkability_notice,
            "redaction_generation": snapshot.redaction_generation,
            "included_fields": preview.included_fields,
            "persistent_ulids": preview.persistent_ulids,
            "omitted_categories": preview.omitted_categories,
        });
        writeln!(io::stdout(), "{}", serde_json::to_string_pretty(&summary)?)?;
        return Ok(());
    }

    let out_path = parsed.out.as_deref().ok_or_else(|| {
        format_err(&ReportError::new(
            "missing-out-path",
            "--out <path> is required unless --dry-run-preview is set",
        ))
    })?;
    let summary = export_snapshot(
        &snapshot,
        out_path,
        parsed.format == OutputFormat::Zip,
        parsed.include_viewer,
        redact_opts,
    )
    .map_err(|err| format_err(&err))?;
    writeln!(io::stdout(), "{}", serde_json::to_string_pretty(&summary)?)?;
    Ok(())
}

fn format_err(err: &ReportError) -> Box<dyn std::error::Error> {
    format!("{}: {}", err.code, err.detail).into()
}

fn parse_export_args(args: &[String]) -> Result<ExportArgs, ReportError> {
    let mut gateway: Option<SocketAddr> = None;
    let mut actor: Option<String> = None;
    let mut preview: Option<String> = None;
    let mut ensemble: Option<String> = None;
    let mut replay: Option<String> = None;
    let mut out: Option<PathBuf> = None;
    let mut format = OutputFormat::Directory;
    let mut mode = RunMode::Export;
    let mut include_viewer = true;
    let mut include_option_keys = false;
    let mut ack_external_copy: Option<String> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--gateway" => {
                let raw = next_arg(args, &mut idx, "--gateway")?;
                gateway = Some(raw.parse::<SocketAddr>().map_err(|err| {
                    ReportError::new("invalid-gateway", format!("bad --gateway {raw}: {err}"))
                })?);
            }
            "--actor" => actor = Some(next_arg(args, &mut idx, "--actor")?.to_string()),
            "--preview" => preview = Some(next_arg(args, &mut idx, "--preview")?.to_string()),
            "--ensemble" => ensemble = Some(next_arg(args, &mut idx, "--ensemble")?.to_string()),
            "--replay" => replay = Some(next_arg(args, &mut idx, "--replay")?.to_string()),
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut idx, "--out")?)),
            "--ack-external-copy" => {
                ack_external_copy =
                    Some(next_arg(args, &mut idx, "--ack-external-copy")?.to_string());
            }
            "--zip" => format = OutputFormat::Zip,
            "--no-viewer" => include_viewer = false,
            "--include-option-keys" => include_option_keys = true,
            "--dry-run-preview" => mode = RunMode::DryRunPreview,
            other => {
                return Err(ReportError::new(
                    "unknown-flag",
                    format!("unknown flag: {other}"),
                ));
            }
        }
        idx += 1;
    }

    Ok(ExportArgs {
        gateway: gateway
            .ok_or_else(|| ReportError::new("missing-gateway", "--gateway is required"))?,
        actor: actor.ok_or_else(|| ReportError::new("missing-actor", "--actor is required"))?,
        preview: preview
            .ok_or_else(|| ReportError::new("missing-preview", "--preview is required"))?,
        ensemble,
        replay,
        out,
        format,
        mode,
        include_viewer,
        include_option_keys,
        ack_external_copy,
    })
}

fn next_arg<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, ReportError> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| ReportError::new("missing-arg-value", format!("{flag} requires a value")))
}

/// Build and write an `SRB1` shareable report bundle from a pinned snapshot.
pub(crate) fn export_snapshot(
    snapshot: &FetchedPreviewSnapshot,
    out_path: &Path,
    as_zip: bool,
    include_viewer: bool,
    redact_opts: RedactOptions,
) -> Result<JsonValue, ReportError> {
    let bundle_ulid = generate_bundle_ulid(&snapshot.preview);
    let bundle_id_bytes = bundle_ulid.to_bytes();
    let bundle_id_text = bundle_ulid.to_string();

    let preview_id_str = snapshot
        .preview
        .get("id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ReportError::new("invalid-preview", "preview missing id"))?;
    let preview_id_bytes = parse_ulid_bytes(preview_id_str)?;

    let mode_profiles = collect_mode_profiles(snapshot)?;
    let execution_profile = parse_execution_profile(&snapshot.preview)?;
    let calibration_status = parse_calibration_from_preview(&snapshot.preview)?;
    let availability_state = parse_availability_from_preview(&snapshot.preview)?;
    let preview_degraded = snapshot
        .preview
        .get("state")
        .and_then(JsonValue::as_str)
        .is_some_and(|state| state == "degraded");

    let redacted_room = redact_room_revision(&snapshot.room_revision);
    let redacted_pe = redact_preview_and_ensemble(
        &snapshot.preview,
        &snapshot.ensemble,
        &snapshot.evidence,
        redact_opts,
    );
    let srp1_bytes = encode_srp1(&Srp1Closure {
        preview_id: preview_id_bytes,
        produced_under_mode_profiles: mode_profiles.clone(),
        execution_profile: execution_profile.clone(),
        calibration_status,
        availability_state,
        preview_degraded,
        room_revision: redacted_room.clone(),
        preview_and_ensemble: redacted_pe.clone(),
        optional_replay_outcome: snapshot.replay.as_ref().map(redact::strip_forbidden_keys),
    })?;

    let (timeline_cuts, mut evidence_members, mut files, viewer_timelines) =
        build_timeline_artifacts(snapshot)?;
    let preview_erased_or_redacted = is_preview_erased(snapshot, &redacted_pe, preview_degraded)
        || evidence_members.iter().any(|m| m.state == 1);
    append_preview_member(
        &mut evidence_members,
        &mut files,
        srp1_bytes,
        u64::from(preview_erased_or_redacted),
    );
    let member_states: Vec<u64> = evidence_members.iter().map(|m| m.state).collect();
    let replay_claim = compute_monotonic_replay_claim(
        &member_states,
        preview_erased_or_redacted,
        &collect_embedded_claims(snapshot)?,
    );
    let meta = ViewerMeta {
        bundle_id: &bundle_id_text,
        preview_id: preview_id_str,
        mode_profiles: &mode_profiles,
        exec_profile: &execution_profile,
        replay_claim,
        calibration_status,
        preview_degraded,
    };
    let (viewer_entry, viewer_digest_opt) = maybe_build_viewer(
        include_viewer,
        &meta,
        &redacted_room,
        &redacted_pe,
        viewer_timelines,
        &mut files,
    );

    let srb1 = Srb1Index {
        bundle_id: bundle_id_bytes,
        preview_id: preview_id_bytes,
        produced_under_mode_profiles: mode_profiles,
        execution_profile,
        replay_claim,
        calibration_status,
        timeline_cuts,
        evidence_members,
        viewer_entry,
    };
    write_srb1_outputs(
        &srb1,
        &bundle_id_text,
        viewer_digest_opt.as_ref(),
        snapshot.redaction_generation,
        files,
        out_path,
        as_zip,
    )
}

fn maybe_build_viewer(
    include_viewer: bool,
    meta: &ViewerMeta<'_>,
    redacted_room: &JsonValue,
    redacted_pe: &JsonValue,
    viewer_timelines: Vec<ViewerTimeline>,
    files: &mut Vec<BundleFile>,
) -> (Option<cbor::ViewerEntryWire>, Option<[u8; 32]>) {
    if include_viewer {
        build_viewer_entry(meta, redacted_room, redacted_pe, viewer_timelines, files)
    } else {
        (None, None)
    }
}

fn generate_bundle_ulid(preview: &JsonValue) -> Ulid {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let mut seed = blake3::Hasher::new();
    seed.update(&millis.to_be_bytes());
    seed.update(&std::process::id().to_be_bytes());
    seed.update(preview.to_string().as_bytes());
    let hash = seed.finalize();
    let b = hash.as_bytes();
    let rand_u128 = u128::from_be_bytes([
        0, 0, 0, 0, 0, 0, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9],
    ]);
    Ulid::from_parts(millis, rand_u128)
}

fn is_preview_erased(
    snapshot: &FetchedPreviewSnapshot,
    redacted_pe: &JsonValue,
    preview_degraded: bool,
) -> bool {
    let cal_erased = |src: &JsonValue| {
        src.get("calibration")
            .and_then(|c| c.get("reason"))
            .and_then(JsonValue::as_str)
            .is_some_and(|r| r == "erased")
    };
    preview_degraded
        || has_deleted_withheld(redacted_pe)
        || cal_erased(&snapshot.preview)
        || cal_erased(&snapshot.evidence)
}

fn append_preview_member(
    evidence_members: &mut Vec<EvidenceMemberWire>,
    files: &mut Vec<BundleFile>,
    srp1_bytes: Vec<u8>,
    state: u64,
) {
    let preview_rel = "evidence/preview-closure.cbor".to_string();
    evidence_members.push(EvidenceMemberWire {
        rel_path: preview_rel.clone(),
        media_type: "application/cbor".to_string(),
        state,
        digest: Some(member_digest(&preview_rel, &srp1_bytes)),
        byte_len: Some(u64::try_from(srp1_bytes.len()).unwrap_or(u64::MAX)),
    });
    files.push(BundleFile {
        rel_path: preview_rel,
        bytes: srp1_bytes,
    });
    evidence_members.sort_by(|a, b| a.rel_path.as_bytes().cmp(b.rel_path.as_bytes()));
}

fn build_viewer_entry(
    meta: &ViewerMeta<'_>,
    redacted_room: &JsonValue,
    redacted_pe: &JsonValue,
    viewer_timelines: Vec<ViewerTimeline>,
    files: &mut Vec<BundleFile>,
) -> (Option<cbor::ViewerEntryWire>, Option<[u8; 32]>) {
    let viewer_input = build_viewer_input(meta, redacted_room, redacted_pe, viewer_timelines);
    let html_bytes = build_viewer_html(&viewer_input);
    let v_digest = viewer_digest(&html_bytes);
    let v_len = u64::try_from(html_bytes.len()).unwrap_or(u64::MAX);
    files.push(BundleFile {
        rel_path: "viewer/report.html".to_string(),
        bytes: html_bytes,
    });
    (
        Some(cbor::ViewerEntryWire {
            digest: v_digest,
            byte_len: v_len,
        }),
        Some(v_digest),
    )
}

fn write_srb1_outputs(
    srb1: &Srb1Index,
    bundle_id_text: &str,
    viewer_digest_opt: Option<&[u8; 32]>,
    redaction_generation: u64,
    mut files: Vec<BundleFile>,
    out_path: &Path,
    as_zip: bool,
) -> Result<JsonValue, ReportError> {
    let (index_bytes, ev_digest) = encode_srb1(srb1)?;
    files.push(BundleFile {
        rel_path: "bundle-index.cbor".to_string(),
        bytes: index_bytes,
    });
    files.push(BundleFile {
        rel_path: "VERIFY.txt".to_string(),
        bytes: build_verify_txt(bundle_id_text, &ev_digest, viewer_digest_opt),
    });
    files.sort_by(|a, b| a.rel_path.as_bytes().cmp(b.rel_path.as_bytes()));

    let root_prefix = format!("piglor-report-{bundle_id_text}");
    let written_path = if as_zip {
        write_stored_zip(out_path, &root_prefix, &files)?;
        out_path.to_path_buf()
    } else {
        let dir = out_path.join(&root_prefix);
        write_directory_bundle(&dir, &files)?;
        dir
    };

    Ok(json!({
        "bundle_id": bundle_id_text,
        "output_path": written_path.display().to_string(),
        "evidence_closure_digest": encode_hex32(&ev_digest),
        "viewer_digest": viewer_digest_opt.map(encode_hex32),
        "redaction_generation": redaction_generation,
        "replay_claim": srb1.replay_claim,
    }))
}

type TimelineArtifacts = (
    Vec<TimelineCutWire>,
    Vec<EvidenceMemberWire>,
    Vec<BundleFile>,
    Vec<ViewerTimeline>,
);

fn parse_timeline_events(
    raw_events: &[JsonValue],
) -> Result<(Vec<Srt1Event>, Vec<ViewerEvent>, bool), ReportError> {
    let mut srt_events = Vec::with_capacity(raw_events.len());
    let mut v_events = Vec::with_capacity(raw_events.len());
    let mut any_redacted = false;
    for ev in raw_events {
        let seq = ev.get("seq").and_then(JsonValue::as_u64).unwrap_or(0);
        let event_id = parse_ulid_bytes(
            ev.get("id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| ReportError::new("invalid-event", "EventView missing id"))?,
        )?;
        let entity_id = parse_ulid_bytes(
            ev.get("entity")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| ReportError::new("invalid-event", "EventView missing entity"))?,
        )?;
        let event_type = ev
            .get("event_type")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| ReportError::new("invalid-event", "EventView missing event_type"))?
            .to_string();
        let payload_hex = ev
            .get("payload_hex")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let payload_bytes = decode_hex(payload_hex)?;
        let redacted = ev
            .get("redacted")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        if redacted {
            any_redacted = true;
        }
        let summary = ev
            .get("payload")
            .and_then(|p| p.get("summary"))
            .and_then(JsonValue::as_str)
            .or_else(|| ev.get("summary").and_then(JsonValue::as_str))
            .unwrap_or("")
            .to_string();
        let signal_value = ev
            .get("payload")
            .and_then(|p| p.get("value"))
            .and_then(JsonValue::as_i64)
            .or_else(|| ev.get("signal_value").and_then(JsonValue::as_i64));
        srt_events.push(Srt1Event {
            seq,
            event_id,
            entity_id,
            event_type: event_type.clone(),
            redacted_payload_cbor: payload_bytes,
        });
        v_events.push(ViewerEvent {
            seq,
            event_type,
            summary,
            signal_value,
            redacted,
        });
    }
    Ok((srt_events, v_events, any_redacted))
}

fn build_timeline_artifacts(
    snapshot: &FetchedPreviewSnapshot,
) -> Result<TimelineArtifacts, ReportError> {
    let mut cuts = Vec::new();
    let mut members = Vec::new();
    let mut files = Vec::new();
    let mut viewer_tls = Vec::new();
    let mut seen_ids: BTreeSet<[u8; 16]> = BTreeSet::new();

    for tl in &snapshot.timelines {
        let tid_bytes = parse_ulid_bytes(&tl.timeline_id)?;
        if !seen_ids.insert(tid_bytes) {
            return Err(ReportError::new(
                "duplicate-timeline-id",
                format!("duplicate timeline_id {}", tl.timeline_id),
            ));
        }
        let upper_id = format_ulid_upper(tid_bytes);
        let rel_path = format!("evidence/timelines/{upper_id}.cbor");
        cuts.push(TimelineCutWire {
            timeline_id: tid_bytes,
            role: tl.role,
            at_seq: tl.at_seq,
        });

        if let Some(raw_events) = &tl.events {
            let (srt_events, v_events, any_redacted) = parse_timeline_events(raw_events)?;
            let srt_bytes = encode_srt1(tid_bytes, tl.at_seq, &srt_events)?;
            let state = u64::from(any_redacted);
            members.push(EvidenceMemberWire {
                rel_path: rel_path.clone(),
                media_type: "application/cbor".to_string(),
                state,
                digest: Some(member_digest(&rel_path, &srt_bytes)),
                byte_len: Some(u64::try_from(srt_bytes.len()).unwrap_or(u64::MAX)),
            });
            files.push(BundleFile {
                rel_path,
                bytes: srt_bytes,
            });
            viewer_tls.push(ViewerTimeline {
                timeline_id: upper_id,
                role: role_label(tl.role),
                label: tl.label.clone(),
                replicate_index: tl.replicate_index,
                at_seq: tl.at_seq,
                state,
                events: v_events,
            });
        } else {
            members.push(EvidenceMemberWire {
                rel_path,
                media_type: "application/cbor".to_string(),
                state: 3,
                digest: None,
                byte_len: None,
            });
            viewer_tls.push(ViewerTimeline {
                timeline_id: upper_id,
                role: role_label(tl.role),
                label: tl.label.clone(),
                replicate_index: tl.replicate_index,
                at_seq: tl.at_seq,
                state: 3,
                events: Vec::new(),
            });
        }
    }
    cuts.sort_by_key(|a| (a.role, a.timeline_id));
    Ok((cuts, members, files, viewer_tls))
}

fn collect_mode_profiles(
    snapshot: &FetchedPreviewSnapshot,
) -> Result<Vec<ModeProfileEntry>, ReportError> {
    let mut by_key: BTreeMap<(u64, String), [u8; 32]> = BTreeMap::new();
    let resources = [
        Some(&snapshot.preview),
        Some(&snapshot.evidence),
        Some(&snapshot.room_revision),
        Some(&snapshot.ensemble),
        snapshot.replay.as_ref(),
    ];
    for resource in resources.into_iter().flatten() {
        if let Some(mp) = resource.get("mode_profile") {
            let entry = parse_one_mode_profile(mp)?;
            let key = (entry.binding_epoch, entry.mode_profile_id);
            if let Some(existing) = by_key.insert(key.clone(), entry.mode_profile_digest) {
                if existing != entry.mode_profile_digest {
                    return Err(ReportError::new(
                        "conflicting-mode-profile",
                        format!("conflicting mode_profile_digest for {}", key.1),
                    ));
                }
            }
        }
    }
    if by_key.is_empty() {
        return Err(ReportError::new(
            "missing-mode-profiles",
            "preview resources missing mode_profile",
        ));
    }
    Ok(by_key
        .into_iter()
        .map(
            |((binding_epoch, mode_profile_id), mode_profile_digest)| ModeProfileEntry {
                mode_profile_id,
                mode_profile_digest,
                binding_epoch,
            },
        )
        .collect())
}

fn parse_one_mode_profile(item: &JsonValue) -> Result<ModeProfileEntry, ReportError> {
    let id = item
        .get("mode_profile_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ReportError::new("invalid-mode-profile", "missing mode_profile_id"))?
        .to_string();
    let digest = parse_hex_digest32(
        item.get("mode_profile_digest")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ReportError::new("invalid-mode-profile", "missing mode_profile_digest")
            })?,
    )?;
    let epoch = item
        .get("binding_epoch")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    Ok(ModeProfileEntry {
        mode_profile_id: id,
        mode_profile_digest: digest,
        binding_epoch: epoch,
    })
}

fn parse_execution_profile(preview: &JsonValue) -> Result<ExecutionProfileWire, ReportError> {
    let ep = preview.get("execution_profile").ok_or_else(|| {
        ReportError::new(
            "missing-execution-profile",
            "preview missing execution_profile",
        )
    })?;
    match ep.get("state").and_then(JsonValue::as_str) {
        Some("installed") => {
            let id = ep
                .get("profile_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    ReportError::new("invalid-execution-profile", "installed missing profile_id")
                })?
                .to_string();
            let digest = parse_hex_digest32(
                ep.get("profile_digest")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| {
                        ReportError::new(
                            "invalid-execution-profile",
                            "installed missing profile_digest",
                        )
                    })?,
            )?;
            Ok(ExecutionProfileWire::Installed {
                profile_id: id,
                profile_digest: digest,
            })
        }
        Some("unavailable") => Ok(ExecutionProfileWire::Unavailable {
            reason: ep
                .get("reason")
                .and_then(JsonValue::as_str)
                .unwrap_or("not-installed")
                .to_string(),
        }),
        other => Err(ReportError::new(
            "invalid-execution-profile",
            format!("unsupported execution_profile.state: {other:?}"),
        )),
    }
}

fn parse_calibration_from_preview(preview: &JsonValue) -> Result<u64, ReportError> {
    let status = preview
        .get("calibration")
        .and_then(|c| c.get("status"))
        .and_then(JsonValue::as_str)
        .unwrap_or("unavailable");
    parse_calibration_status(status)
}

fn parse_availability_from_preview(preview: &JsonValue) -> Result<u64, ReportError> {
    let state = preview
        .get("availability")
        .and_then(|a| a.get("state"))
        .and_then(JsonValue::as_str)
        .unwrap_or("available");
    parse_availability_state(state)
}

fn has_deleted_withheld(redacted_pe: &JsonValue) -> bool {
    redacted_pe
        .get("withheld")
        .and_then(JsonValue::as_array)
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("reason")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|r| r == "deleted")
            })
        })
}

fn collect_embedded_claims(snapshot: &FetchedPreviewSnapshot) -> Result<Vec<u64>, ReportError> {
    let mut claims = Vec::new();
    for source in [
        snapshot.preview.get("replay_claim"),
        snapshot.ensemble.get("replay_claim"),
        snapshot
            .preview
            .get("calibration")
            .and_then(|c| c.get("replay_claim")),
        snapshot
            .evidence
            .get("calibration")
            .and_then(|c| c.get("replay_claim")),
        snapshot
            .evidence
            .get("claims")
            .and_then(|c| c.get("replay_claim")),
        snapshot.replay.as_ref().and_then(|r| r.get("replay_claim")),
    ] {
        if let Some(text) = source.and_then(JsonValue::as_str) {
            claims.push(parse_replay_claim(text)?);
        }
    }
    if let Some(forks) = snapshot.evidence.get("forks").and_then(JsonValue::as_array) {
        for fork in forks {
            if let Some(text) = fork.get("replay_claim").and_then(JsonValue::as_str) {
                claims.push(parse_replay_claim(text)?);
            }
        }
    }
    Ok(claims)
}

struct ViewerMeta<'a> {
    bundle_id: &'a str,
    preview_id: &'a str,
    mode_profiles: &'a [ModeProfileEntry],
    exec_profile: &'a ExecutionProfileWire,
    replay_claim: u64,
    calibration_status: u64,
    preview_degraded: bool,
}

fn build_viewer_input(
    meta: &ViewerMeta<'_>,
    room: &JsonValue,
    pe: &JsonValue,
    timelines: Vec<ViewerTimeline>,
) -> ViewerInput {
    let desc = room.get("descriptor");
    let room_title = desc
        .and_then(|d| d.get("title"))
        .and_then(JsonValue::as_str)
        .unwrap_or("Scenario Room")
        .to_string();
    let room_summary = desc
        .and_then(|d| d.get("summary"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let mode_label = meta
        .mode_profiles
        .first()
        .map_or_else(|| "unknown".to_string(), |m| m.mode_profile_id.clone());
    let execution_profile_label = match meta.exec_profile {
        ExecutionProfileWire::Unavailable { reason } => format!("Profile: unavailable ({reason})"),
        ExecutionProfileWire::Installed { profile_id, .. } => format!("Profile: {profile_id}"),
    };
    let ev = pe.get("preview_evidence");
    let uncertainty_label = format_uncertainty_label(ev);

    ViewerInput {
        bundle_id: meta.bundle_id.to_string(),
        preview_id: meta.preview_id.to_string(),
        room_title,
        room_summary,
        mode_label,
        execution_profile_label,
        replay_claim_label: replay_claim_label(meta.replay_claim).to_string(),
        calibration_status_label: calibration_label(meta.calibration_status).to_string(),
        uncertainty_label,
        preview_degraded: meta.preview_degraded,
        interventions: desc
            .and_then(|d| d.get("interventions"))
            .cloned()
            .unwrap_or_else(|| json!([])),
        causal_trace: ev
            .and_then(|e| e.get("causal_trace"))
            .cloned()
            .unwrap_or_else(|| json!([])),
        knowledge_highlights: ev
            .and_then(|e| e.get("knowledge").or_else(|| e.get("knowledge_highlights")))
            .cloned()
            .unwrap_or_else(|| json!([])),
        speech_highlights: ev
            .and_then(|e| e.get("speech_highlights"))
            .cloned()
            .unwrap_or_else(|| json!([])),
        world_body_measures: pe
            .get("ensemble")
            .and_then(|e| e.get("world_body_measures"))
            .cloned()
            .unwrap_or_else(|| json!({})),
        timelines,
    }
}

const fn role_label(role: u64) -> &'static str {
    match role {
        0 => "factual",
        1 => "ordinary-fork",
        2 => "adversarial-fork",
        _ => "scenario-room",
    }
}

const fn replay_claim_label(claim: u64) -> &'static str {
    match claim {
        0 => "exact",
        1 => "exact-authoritative-with-redacted-views",
        2 => "structural-only",
        3 => "unverifiable-artifacts-missing",
        _ => "incompatible-profile",
    }
}

const fn calibration_label(status: u64) -> &'static str {
    match status {
        1 => "insufficient-evidence",
        2 => "reported",
        _ => "unavailable",
    }
}

fn format_uncertainty_label(ev: Option<&JsonValue>) -> String {
    let Some(u) = ev.and_then(|e| e.get("uncertainty")) else {
        return "not measured".to_string();
    };
    if u.get("status").and_then(JsonValue::as_str) != Some("reported") {
        return "not measured".to_string();
    }
    let mut parts = Vec::new();
    if let Some(method) = u.get("method").and_then(JsonValue::as_str) {
        parts.push(format!("method={method}"));
    }
    if let Some(size) = u.get("ensemble_size").and_then(JsonValue::as_u64) {
        parts.push(format!("n={size}"));
    }
    if let Some(spread) = u.get("spread_micro").and_then(JsonValue::as_i64) {
        parts.push(format!("spread_micro={spread}"));
    }
    if parts.is_empty() {
        "reported".to_string()
    } else {
        parts.join(", ")
    }
}
