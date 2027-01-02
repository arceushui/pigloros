//! Canonical RFC 8949 section 4.2 CBOR encoding and domain-separated BLAKE3
//! digests for `SRB1` shareable report bundles (`SRB1`, `SRP1`, `SRT1`).

use serde_json::Value as JsonValue;
use ulid::Ulid;

/// Maximum encoded size of `bundle-index.cbor` in bytes (256 KiB).
pub(crate) const MAX_BUNDLE_INDEX_BYTES: usize = 262_144;
/// Maximum CBOR nesting depth across `SRB1`, `SRP1`, and `SRT1`.
pub(crate) const MAX_CBOR_DEPTH: usize = 32;
/// Maximum number of `produced_under_mode_profiles` entries.
pub(crate) const MAX_MODE_PROFILES: usize = 64;
/// Maximum number of `timeline_cuts` entries.
pub(crate) const MAX_TIMELINE_CUTS: usize = 64;
/// Maximum number of `evidence_members` entries (`1016 + 3 + 5 = 1024`).
pub(crate) const MAX_EVIDENCE_MEMBERS: usize = 1016;

const DOMAIN_MEMBER: &[u8] = b"PiglorOS.ShareableReportMember.v1\0";
const DOMAIN_VIEWER: &[u8] = b"PiglorOS.ShareableReportViewer.v1\0";
const DOMAIN_EVIDENCE: &[u8] = b"PiglorOS.ShareableReportEvidence.v1\0";

/// Closed error type for shareable report encoding and export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReportError {
    pub(crate) code: &'static str,
    pub(crate) detail: String,
}

impl ReportError {
    pub(crate) fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

/// Mode profile entry in `SRB1` field 4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModeProfileEntry {
    pub(crate) mode_profile_id: String,
    pub(crate) mode_profile_digest: [u8; 32],
    pub(crate) binding_epoch: u64,
}

/// Closed 2-variant `ExecutionProfile` in `SRB1` field 5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExecutionProfileWire {
    Unavailable {
        reason: String,
    },
    Installed {
        profile_id: String,
        profile_digest: [u8; 32],
    },
}

/// Canonical `TimelineCut` entry in `SRB1` field 8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TimelineCutWire {
    pub(crate) timeline_id: [u8; 16],
    /// `0=factual`, `1=ordinary-fork`, `2=adversarial-fork`, `3=scenario-room`.
    pub(crate) role: u64,
    pub(crate) at_seq: u64,
}

/// Canonical `evidence_members` entry in `SRB1` field 9.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EvidenceMemberWire {
    pub(crate) rel_path: String,
    pub(crate) media_type: String,
    /// `0=none`, `1=redacted-views`, `2=structural-only`, `3=evidence-missing`.
    pub(crate) state: u64,
    pub(crate) digest: Option<[u8; 32]>,
    pub(crate) byte_len: Option<u64>,
}

/// Optional `viewer_entry` in `SRB1` field 10.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ViewerEntryWire {
    pub(crate) digest: [u8; 32],
    pub(crate) byte_len: u64,
}

/// Top-level `SRB1` bundle index structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Srb1Index {
    pub(crate) bundle_id: [u8; 16],
    pub(crate) preview_id: [u8; 16],
    pub(crate) produced_under_mode_profiles: Vec<ModeProfileEntry>,
    pub(crate) execution_profile: ExecutionProfileWire,
    pub(crate) replay_claim: u64,
    pub(crate) calibration_status: u64,
    pub(crate) timeline_cuts: Vec<TimelineCutWire>,
    pub(crate) evidence_members: Vec<EvidenceMemberWire>,
    pub(crate) viewer_entry: Option<ViewerEntryWire>,
}

/// Inner `SRP1` preview closure structure.
#[derive(Debug, Clone)]
pub(crate) struct Srp1Closure {
    pub(crate) preview_id: [u8; 16],
    pub(crate) produced_under_mode_profiles: Vec<ModeProfileEntry>,
    pub(crate) execution_profile: ExecutionProfileWire,
    pub(crate) calibration_status: u64,
    pub(crate) availability_state: u64,
    pub(crate) preview_degraded: bool,
    pub(crate) room_revision: JsonValue,
    pub(crate) preview_and_ensemble: JsonValue,
    pub(crate) optional_replay_outcome: Option<JsonValue>,
}

/// Single event row inside `SRT1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Srt1Event {
    pub(crate) seq: u64,
    pub(crate) event_id: [u8; 16],
    pub(crate) entity_id: [u8; 16],
    pub(crate) event_type: String,
    pub(crate) redacted_payload_cbor: Vec<u8>,
}

/// Parse a canonical 26-character ULID string into 16 big-endian bytes.
pub(crate) fn parse_ulid_bytes(text: &str) -> Result<[u8; 16], ReportError> {
    let parsed = Ulid::from_string(text)
        .map_err(|_| ReportError::new("invalid-ulid", format!("invalid ULID: {text}")))?;
    Ok(parsed.to_bytes())
}

/// Format 16 big-endian ULID bytes as canonical uppercase 26-char ULID text.
#[must_use]
pub(crate) fn format_ulid_upper(bytes: [u8; 16]) -> String {
    Ulid::from_bytes(bytes).to_string()
}

/// Parse a 64-char hex digest into 32 raw bytes.
pub(crate) fn parse_hex_digest32(hex: &str) -> Result<[u8; 32], ReportError> {
    let bytes = decode_hex(hex)?;
    bytes.try_into().map_err(|_| {
        ReportError::new(
            "invalid-digest",
            "expected 32-byte (64-hex-char) BLAKE3 digest",
        )
    })
}

/// Decode an even-length hexadecimal string into bytes.
pub(crate) fn decode_hex(hex: &str) -> Result<Vec<u8>, ReportError> {
    if !hex.len().is_multiple_of(2) {
        return Err(ReportError::new("invalid-hex", "hex length must be even"));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> Result<u8, ReportError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ReportError {
            code: "invalid-hex",
            detail: String::new(),
        }),
    }
}

/// Format 32 bytes as lowercase 64-char hex.
#[must_use]
pub(crate) fn encode_hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Compute `BLAKE3("PiglorOS.ShareableReportMember.v1\0" || rel_path || "\0" || file_bytes)`.
#[must_use]
pub(crate) fn member_digest(rel_path: &str, file_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_MEMBER);
    hasher.update(rel_path.as_bytes());
    hasher.update(b"\0");
    hasher.update(file_bytes);
    *hasher.finalize().as_bytes()
}

/// Compute `BLAKE3("PiglorOS.ShareableReportViewer.v1\0" || viewer_html_bytes)`.
#[must_use]
pub(crate) fn viewer_digest(viewer_html_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_VIEWER);
    hasher.update(viewer_html_bytes);
    *hasher.finalize().as_bytes()
}

/// Encode `SRB1` and return `(bundle_index_cbor, evidence_closure_digest)`.
pub(crate) fn encode_srb1(index: &Srb1Index) -> Result<(Vec<u8>, [u8; 32]), ReportError> {
    validate_srb1_bounds(index)?;
    let mut fields_0_to_9 = Vec::new();
    encode_srb1_fields_0_to_9(&mut fields_0_to_9, index);

    let mut evidence_hasher = blake3::Hasher::new();
    evidence_hasher.update(DOMAIN_EVIDENCE);
    evidence_hasher.update(&[0x8a]); // CBOR definite 10-element array head
    evidence_hasher.update(&fields_0_to_9);
    let evidence_closure_digest = *evidence_hasher.finalize().as_bytes();

    let mut full = Vec::with_capacity(fields_0_to_9.len() + 64);
    write_head(&mut full, 4, 11);
    full.extend_from_slice(&fields_0_to_9);
    match &index.viewer_entry {
        None => full.push(0xf6),
        Some(entry) => {
            write_head(&mut full, 4, 3);
            write_tstr(&mut full, "viewer/report.html");
            write_bstr(&mut full, &entry.digest);
            write_head(&mut full, 0, entry.byte_len);
        }
    }

    if full.len() > MAX_BUNDLE_INDEX_BYTES {
        return Err(ReportError::new(
            "bundle-index-too-large",
            format!("bundle-index.cbor exceeds {MAX_BUNDLE_INDEX_BYTES} bytes"),
        ));
    }
    Ok((full, evidence_closure_digest))
}

/// Encode `SRP1` canonical CBOR bytes.
pub(crate) fn encode_srp1(closure: &Srp1Closure) -> Result<Vec<u8>, ReportError> {
    validate_mode_profiles(&closure.produced_under_mode_profiles)?;
    validate_execution_profile(&closure.execution_profile)?;
    let mut out = Vec::new();
    write_head(&mut out, 4, 11);
    write_tstr(&mut out, "SRP1");
    write_head(&mut out, 0, 1);
    write_bstr(&mut out, &closure.preview_id);
    write_mode_profiles(&mut out, &closure.produced_under_mode_profiles);
    write_execution_profile(&mut out, &closure.execution_profile);
    write_head(&mut out, 0, closure.calibration_status);
    write_head(&mut out, 0, closure.availability_state);
    out.push(if closure.preview_degraded { 0xf5 } else { 0xf4 });
    // Outer SRP1 array is container depth 1, so child JSON containers start at depth 2.
    encode_json_cbor(&mut out, &closure.room_revision, 2)?;
    encode_json_cbor(&mut out, &closure.preview_and_ensemble, 2)?;
    match &closure.optional_replay_outcome {
        None => out.push(0xf6),
        Some(replay) => encode_json_cbor(&mut out, replay, 2)?,
    }
    Ok(out)
}

/// Encode `SRT1` canonical CBOR bytes for one Timeline.
pub(crate) fn encode_srt1(
    timeline_id: [u8; 16],
    at_seq: u64,
    events: &[Srt1Event],
) -> Result<Vec<u8>, ReportError> {
    let mut prev_seq: Option<u64> = None;
    for event in events {
        if event.seq > at_seq {
            return Err(ReportError::new(
                "event-past-cut",
                format!("event seq {} exceeds at_seq {at_seq}", event.seq),
            ));
        }
        if prev_seq.is_some_and(|prev| event.seq <= prev) {
            return Err(ReportError::new(
                "events-not-ascending",
                "SRT1 events must be strictly ascending by seq",
            ));
        }
        if event.event_type.is_empty() || event.event_type.len() > 256 {
            return Err(ReportError::new(
                "invalid-event-type",
                "event_type length must be 1..=256 bytes",
            ));
        }
        prev_seq = Some(event.seq);
    }

    let mut out = Vec::new();
    write_head(&mut out, 4, 5);
    write_tstr(&mut out, "SRT1");
    write_head(&mut out, 0, 1);
    write_bstr(&mut out, &timeline_id);
    write_head(&mut out, 0, at_seq);
    write_head(&mut out, 4, u64::try_from(events.len()).unwrap_or(u64::MAX));
    for event in events {
        write_head(&mut out, 4, 5);
        write_head(&mut out, 0, event.seq);
        write_bstr(&mut out, &event.event_id);
        write_bstr(&mut out, &event.entity_id);
        write_tstr(&mut out, &event.event_type);
        write_bstr(&mut out, &event.redacted_payload_cbor);
    }
    Ok(out)
}

fn validate_mode_profiles(entries: &[ModeProfileEntry]) -> Result<(), ReportError> {
    if entries.is_empty() || entries.len() > MAX_MODE_PROFILES {
        return Err(ReportError::new(
            "invalid-mode-profiles",
            "produced_under_mode_profiles must have 1..=64 entries",
        ));
    }
    let mut prev: Option<(u64, &[u8])> = None;
    for entry in entries {
        if entry.mode_profile_id.is_empty() || entry.mode_profile_id.len() > 64 {
            return Err(ReportError::new(
                "invalid-mode-profiles",
                "mode_profile_id length must be 1..=64 bytes",
            ));
        }
        let key = (entry.binding_epoch, entry.mode_profile_id.as_bytes());
        if prev.is_some_and(|p| key <= p) {
            return Err(ReportError::new(
                "invalid-mode-profiles",
                "produced_under_mode_profiles must be strictly ascending and unique",
            ));
        }
        prev = Some(key);
    }
    Ok(())
}

fn validate_execution_profile(profile: &ExecutionProfileWire) -> Result<(), ReportError> {
    match profile {
        ExecutionProfileWire::Unavailable { reason } => {
            if reason.is_empty() || reason.len() > 64 {
                return Err(ReportError::new(
                    "invalid-execution-profile",
                    "execution_profile reason length must be 1..=64 bytes",
                ));
            }
        }
        ExecutionProfileWire::Installed { profile_id, .. } => {
            if profile_id.is_empty() || profile_id.len() > 64 {
                return Err(ReportError::new(
                    "invalid-execution-profile",
                    "execution_profile profile_id length must be 1..=64 bytes",
                ));
            }
        }
    }
    Ok(())
}

fn validate_srb1_bounds(index: &Srb1Index) -> Result<(), ReportError> {
    validate_mode_profiles(&index.produced_under_mode_profiles)?;
    validate_execution_profile(&index.execution_profile)?;
    if index.timeline_cuts.is_empty() || index.timeline_cuts.len() > MAX_TIMELINE_CUTS {
        return Err(ReportError::new(
            "invalid-timeline-cuts",
            "timeline_cuts must have 1..=64 entries",
        ));
    }
    if index.evidence_members.is_empty() || index.evidence_members.len() > MAX_EVIDENCE_MEMBERS {
        return Err(ReportError::new(
            "invalid-evidence-members",
            "evidence_members must have 1..=1016 entries",
        ));
    }
    Ok(())
}

fn encode_srb1_fields_0_to_9(out: &mut Vec<u8>, index: &Srb1Index) {
    write_tstr(out, "SRB1");
    write_head(out, 0, 1);
    write_bstr(out, &index.bundle_id);
    write_bstr(out, &index.preview_id);
    write_mode_profiles(out, &index.produced_under_mode_profiles);
    write_execution_profile(out, &index.execution_profile);
    write_head(out, 0, index.replay_claim);
    write_head(out, 0, index.calibration_status);

    write_head(
        out,
        4,
        u64::try_from(index.timeline_cuts.len()).unwrap_or(u64::MAX),
    );
    for cut in &index.timeline_cuts {
        write_head(out, 4, 3);
        write_bstr(out, &cut.timeline_id);
        write_head(out, 0, cut.role);
        write_head(out, 0, cut.at_seq);
    }

    write_head(
        out,
        4,
        u64::try_from(index.evidence_members.len()).unwrap_or(u64::MAX),
    );
    for member in &index.evidence_members {
        write_head(out, 4, 5);
        write_tstr(out, &member.rel_path);
        write_tstr(out, &member.media_type);
        write_head(out, 0, member.state);
        match member.digest {
            None => out.push(0xf6),
            Some(digest) => write_bstr(out, &digest),
        }
        match member.byte_len {
            None => out.push(0xf6),
            Some(len) => write_head(out, 0, len),
        }
    }
}

fn write_mode_profiles(out: &mut Vec<u8>, entries: &[ModeProfileEntry]) {
    write_head(out, 4, u64::try_from(entries.len()).unwrap_or(u64::MAX));
    for entry in entries {
        write_head(out, 4, 3);
        write_tstr(out, &entry.mode_profile_id);
        write_bstr(out, &entry.mode_profile_digest);
        write_head(out, 0, entry.binding_epoch);
    }
}

fn write_execution_profile(out: &mut Vec<u8>, profile: &ExecutionProfileWire) {
    match profile {
        ExecutionProfileWire::Unavailable { reason } => {
            write_head(out, 4, 2);
            write_head(out, 0, 0);
            write_tstr(out, reason);
        }
        ExecutionProfileWire::Installed {
            profile_id,
            profile_digest,
        } => {
            write_head(out, 4, 3);
            write_head(out, 0, 1);
            write_tstr(out, profile_id);
            write_bstr(out, profile_digest);
        }
    }
}

fn encode_json_cbor(out: &mut Vec<u8>, value: &JsonValue, depth: usize) -> Result<(), ReportError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(ReportError::new(
            "cbor-depth-exceeded",
            format!("CBOR nesting depth exceeds {MAX_CBOR_DEPTH}"),
        ));
    }
    match value {
        JsonValue::Null => out.push(0xf6),
        JsonValue::Bool(false) => out.push(0xf4),
        JsonValue::Bool(true) => out.push(0xf5),
        JsonValue::Number(num) => {
            if let Some(u) = num.as_u64() {
                write_head(out, 0, u);
            } else if let Some(i) = num.as_i64() {
                write_head(out, 1, (-1_i64 - i).unsigned_abs());
            } else {
                return Err(ReportError::new(
                    "cbor-float-forbidden",
                    "floating-point numbers are forbidden in canonical SRP1 CBOR",
                ));
            }
        }
        JsonValue::String(text) => write_tstr(out, text),
        JsonValue::Array(items) => {
            write_head(out, 4, u64::try_from(items.len()).unwrap_or(u64::MAX));
            for item in items {
                encode_json_cbor(out, item, depth + 1)?;
            }
        }
        JsonValue::Object(map) => {
            let mut entries: Vec<(Vec<u8>, &JsonValue)> = map
                .iter()
                .map(|(k, v)| {
                    let mut key_cbor = Vec::new();
                    write_tstr(&mut key_cbor, k);
                    (key_cbor, v)
                })
                .collect();
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            write_head(out, 5, u64::try_from(entries.len()).unwrap_or(u64::MAX));
            for (key_cbor, val) in entries {
                out.extend_from_slice(&key_cbor);
                encode_json_cbor(out, val, depth + 1)?;
            }
        }
    }
    Ok(())
}

fn write_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let prefix = major << 5;
    if let Ok(small) = u8::try_from(value) {
        if small < 24 {
            out.push(prefix + small);
        } else {
            out.extend_from_slice(&[prefix + 0x18, small]);
        }
    } else if let Ok(short) = u16::try_from(value) {
        out.push(prefix + 0x19);
        out.extend_from_slice(&short.to_be_bytes());
    } else if let Ok(word) = u32::try_from(value) {
        out.push(prefix + 0x1a);
        out.extend_from_slice(&word.to_be_bytes());
    } else {
        out.push(prefix + 0x1b);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn write_bstr(out: &mut Vec<u8>, bytes: &[u8]) {
    write_head(out, 2, u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    out.extend_from_slice(bytes);
}

fn write_tstr(out: &mut Vec<u8>, text: &str) {
    write_head(out, 3, u64::try_from(text.len()).unwrap_or(u64::MAX));
    out.extend_from_slice(text.as_bytes());
}
