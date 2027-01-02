//! Preview-scoped strict allowlist privacy redaction and monotonic
//! `ArtifactRedactionStateV1` / `ReplayClaimV1` calculation.

use std::collections::BTreeMap;

use serde_json::{Map, Value as JsonValue};

use super::cbor::ReportError;

/// Canonical external-copy disclosure token required before writing any bundle.
pub(crate) const EXTERNAL_COPY_DISCLOSURE: &str = "copies-outside-pigloros-cannot-be-recalled";

/// Disclosure notice explaining persistent ULID linkability across exports.
pub(crate) const PERSISTENT_ULID_LINKABILITY_NOTICE: &str =
    "Included persistent ULIDs (preview_id, timeline_ids, entity_ids, and governance/privacy refs) \
     are stable identifiers from the local store and can be linked across separate exports.";

/// User export options controlling opt-in option key/label inclusion.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RedactOptions {
    /// When `false` (default), `recommendation.option_key`,
    /// `recommendation.scores[].option_key`, and `OptionSpec` labels are replaced
    /// with deterministic ordinals (`"option-0"`, `"option-1"`, ...).
    pub(crate) include_option_keys: bool,
}

/// Summary of persistent store ULIDs included in the bundle for pre-export review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RedactionPreview {
    pub(crate) external_copy_disclosure: &'static str,
    pub(crate) persistent_ulid_linkability_notice: &'static str,
    pub(crate) included_fields: Vec<&'static str>,
    pub(crate) persistent_ulids: Vec<String>,
    pub(crate) omitted_categories: Vec<&'static str>,
}

/// Build the pre-export redaction preview disclosing included persistent ULIDs.
#[must_use]
pub(crate) fn build_redaction_preview(
    room_revision: &JsonValue,
    options: RedactOptions,
) -> RedactionPreview {
    let mut persistent_ulids = Vec::new();
    if let Some(desc) = room_revision.get("descriptor") {
        for field in ["governance_ref", "privacy_export_ref"] {
            if let Some(val) = desc.get(field).and_then(JsonValue::as_str) {
                persistent_ulids.push(format!("descriptor.{field}:{val}"));
            }
        }
        if let Some(parts) = desc.get("participants").and_then(JsonValue::as_array) {
            for part in parts {
                if let Some(id) = part.get("entity_id").and_then(JsonValue::as_str) {
                    persistent_ulids.push(format!("participant:{id}"));
                }
            }
        }
    }
    let mut included_fields = vec![
        "room_revision.descriptor",
        "decision_preview.metadata",
        "decision_preview.recommendation",
        "ensemble.cuts_and_forks",
        "preview_evidence.allowlisted_views",
        "timelines.redacted_events",
    ];
    let mut omitted = vec![
        "unrelated-timelines",
        "private-preferences-and-blind-fields",
        "unblinded-preference-and-option-spec-digests",
        "credentials-host-paths-and-hidden-cot",
    ];
    if options.include_option_keys {
        included_fields.push("decision_preview.recommendation.option_keys");
    } else {
        omitted.push("option-keys-and-option-spec-labels");
    }
    RedactionPreview {
        external_copy_disclosure: EXTERNAL_COPY_DISCLOSURE,
        persistent_ulid_linkability_notice: PERSISTENT_ULID_LINKABILITY_NOTICE,
        included_fields,
        persistent_ulids,
        omitted_categories: omitted,
    }
}

/// Allowlist-redact a `ScenarioRoomRevision` JSON object.
#[must_use]
pub(crate) fn redact_room_revision(raw: &JsonValue) -> JsonValue {
    let mut out = Map::new();
    for key in ["id", "revision", "descriptor", "mode_profile"] {
        if let Some(val) = raw.get(key) {
            if key == "descriptor" {
                out.insert(key.to_string(), redact_room_descriptor(val));
            } else {
                out.insert(key.to_string(), strip_forbidden_keys(val));
            }
        }
    }
    JsonValue::Object(out)
}

fn redact_room_descriptor(raw: &JsonValue) -> JsonValue {
    let mut out = Map::new();
    for key in [
        "room_id",
        "revision",
        "schema_version",
        "tick_duration_ms",
        "max_ticks",
        "initial_conditions",
        "descriptor_hash",
        "rule_set_hash",
        "plugin_composition_hash",
        "title",
        "summary",
        "plugins",
        "participants",
        "interventions",
        "rules",
        "intervention_policy",
        "governance_ref",
        "privacy_export_ref",
    ] {
        if let Some(val) = raw.get(key) {
            out.insert(key.to_string(), strip_forbidden_keys(val));
        }
    }
    JsonValue::Object(out)
}

/// Allowlist-redact the combined preview, ensemble, and evidence projection.
#[must_use]
pub(crate) fn redact_preview_and_ensemble(
    preview: &JsonValue,
    ensemble: &JsonValue,
    evidence: &JsonValue,
    options: RedactOptions,
) -> JsonValue {
    let mut out = Map::new();
    out.insert(
        "decision_preview".to_string(),
        redact_decision_preview(preview, options),
    );
    out.insert("ensemble".to_string(), redact_ensemble(ensemble));
    out.insert("preview_evidence".to_string(), redact_evidence(evidence));
    let mut combined_withheld = Vec::new();
    for src in [preview, evidence] {
        if let Some(items) = src
            .get("availability")
            .and_then(|a| a.get("withheld"))
            .and_then(JsonValue::as_array)
        {
            combined_withheld.extend(items.iter().map(strip_forbidden_keys));
        }
    }
    out.insert("withheld".to_string(), JsonValue::Array(combined_withheld));
    JsonValue::Object(out)
}

fn redact_decision_preview(preview: &JsonValue, options: RedactOptions) -> JsonValue {
    let mut out = Map::new();
    for key in [
        "id",
        "state",
        "availability",
        "execution_profile",
        "mode_profile",
        "calibration",
        "replay_claim",
    ] {
        if let Some(val) = preview.get(key) {
            out.insert(key.to_string(), strip_forbidden_keys(val));
        }
    }
    if let Some(inputs) = preview.get("inputs").and_then(JsonValue::as_object) {
        out.insert("inputs".to_string(), redact_preview_inputs(inputs));
    }
    if let Some(rec) = preview.get("recommendation") {
        out.insert(
            "recommendation".to_string(),
            redact_recommendation(rec, options),
        );
    }
    JsonValue::Object(out)
}

/// Strip unblinded `inputs.preference.digest`, `inputs.option_spec.digest`,
/// `blind` fields, private weights, and default `OptionSpec` labels.
fn redact_preview_inputs(inputs: &Map<String, JsonValue>) -> JsonValue {
    let mut out = Map::new();
    for (key, val) in inputs {
        if key == "preference" || key == "option_spec" {
            let mut inner = Map::new();
            if let Some(obj) = val.as_object() {
                for (inner_k, inner_v) in obj {
                    if inner_k != "digest"
                        && inner_k != "blind"
                        && inner_k != "weights"
                        && inner_k != "options"
                        && inner_k != "label"
                    {
                        inner.insert(inner_k.clone(), strip_forbidden_keys(inner_v));
                    }
                }
            }
            out.insert(key.clone(), JsonValue::Object(inner));
        } else {
            out.insert(key.clone(), strip_forbidden_keys(val));
        }
    }
    JsonValue::Object(out)
}

/// Replace `recommendation.scores[].option_key` and top-level
/// `recommendation.option_key` with deterministic ordinals (`"option-0"`, ...)
/// unless `options.include_option_keys` is explicitly set.
fn redact_recommendation(raw: &JsonValue, options: RedactOptions) -> JsonValue {
    let Some(obj) = raw.as_object() else {
        return JsonValue::Null;
    };
    let mut out = Map::new();
    let mut key_map: BTreeMap<String, String> = BTreeMap::new();
    let mut score_count = 0usize;
    if let Some(scores) = obj.get("scores").and_then(JsonValue::as_array) {
        score_count = scores.len();
        let mut new_scores = Vec::with_capacity(scores.len());
        for (idx, item) in scores.iter().enumerate() {
            let mut score_obj = item.as_object().map_or_else(Map::new, strip_map_forbidden);
            if !options.include_option_keys {
                let ordinal = format!("option-{idx}");
                if let Some(orig) = score_obj
                    .get("option_key")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned)
                {
                    key_map.insert(orig, ordinal.clone());
                }
                score_obj.insert("option_key".to_string(), JsonValue::String(ordinal));
                score_obj.remove("label");
            }
            new_scores.push(JsonValue::Object(score_obj));
        }
        out.insert("scores".to_string(), JsonValue::Array(new_scores));
    }
    if let Some(top_key) = obj.get("option_key") {
        if options.include_option_keys || top_key.is_null() {
            out.insert("option_key".to_string(), top_key.clone());
        } else if let Some(orig) = top_key.as_str() {
            let mapped = key_map
                .get(orig)
                .cloned()
                .unwrap_or_else(|| format!("option-{score_count}"));
            out.insert("option_key".to_string(), JsonValue::String(mapped));
        }
    }
    for (k, v) in obj {
        if k != "scores" && k != "option_key" && k != "label" && k != "blind" {
            out.insert(k.clone(), strip_forbidden_keys(v));
        }
    }
    JsonValue::Object(out)
}

fn redact_ensemble(raw: &JsonValue) -> JsonValue {
    let mut out = Map::new();
    for key in [
        "id",
        "preview_id",
        "state",
        "parent_cut",
        "horizon_ticks",
        "tier",
        "people_after_cut",
        "counterfactual_claim",
        "forks",
        "replicates",
        "replay_claim",
        "execution_profile",
        "mode_profile",
        "mode_profiles",
        "world_body_measures",
    ] {
        if let Some(val) = raw.get(key) {
            out.insert(key.to_string(), strip_forbidden_keys(val));
        }
    }
    JsonValue::Object(out)
}

fn redact_evidence(raw: &JsonValue) -> JsonValue {
    let mut out = Map::new();
    for key in [
        "preview_id",
        "ensemble_id",
        "forks",
        "reactions",
        "causal_trace",
        "knowledge",
        "knowledge_highlights",
        "uncertainty",
        "calibration",
        "claims",
        "plugins",
        "plugin_metadata",
        "speech_highlights",
        "availability",
    ] {
        if let Some(val) = raw.get(key) {
            out.insert(key.to_string(), strip_forbidden_keys(val));
        }
    }
    JsonValue::Object(out)
}

/// Recursively remove sensitive or private keys from allowlisted JSON payloads.
#[must_use]
pub(crate) fn strip_forbidden_keys(value: &JsonValue) -> JsonValue {
    match value {
        JsonValue::Array(items) => {
            JsonValue::Array(items.iter().map(strip_forbidden_keys).collect())
        }
        JsonValue::Object(map) => JsonValue::Object(strip_map_forbidden(map)),
        other => other.clone(),
    }
}

fn strip_map_forbidden(map: &Map<String, JsonValue>) -> Map<String, JsonValue> {
    const FORBIDDEN: &[&str] = &[
        "api_key",
        "authorization",
        "bearer_token",
        "blind",
        "chain_of_thought",
        "cookie",
        "credentials",
        "hidden_cot",
        "host_path",
        "private_key",
        "reasoning_trace",
        "secret",
        "token",
    ];
    let mut out = Map::new();
    for (k, v) in map {
        let lower = k.to_ascii_lowercase();
        if FORBIDDEN.iter().any(|bad| lower == *bad) {
            continue;
        }
        out.insert(k.clone(), strip_forbidden_keys(v));
    }
    out
}

/// Map Gateway `ReplayClaim` string to canonical `ReplayClaimV1` wire code (`0..=4`).
pub(crate) fn parse_replay_claim(text: &str) -> Result<u64, ReportError> {
    match text {
        "exact" => Ok(0),
        "exact-authoritative-with-redacted-views" => Ok(1),
        "structural-only" => Ok(2),
        "unverifiable-artifacts-missing" => Ok(3),
        "incompatible-profile" => Ok(4),
        other => Err(ReportError::new(
            "invalid-replay-claim",
            format!("unknown replay_claim: {other}"),
        )),
    }
}

/// Map Gateway `CalibrationStatus.status` to canonical wire code (`0..=2`).
pub(crate) fn parse_calibration_status(text: &str) -> Result<u64, ReportError> {
    match text {
        "unavailable" => Ok(0),
        "insufficient-evidence" => Ok(1),
        "reported" => Ok(2),
        other => Err(ReportError::new(
            "invalid-calibration-status",
            format!("unknown calibration status: {other}"),
        )),
    }
}

/// Map Gateway `Availability.state` to canonical wire code (`0..=2`).
pub(crate) fn parse_availability_state(text: &str) -> Result<u64, ReportError> {
    match text {
        "available" => Ok(0),
        "partial" => Ok(1),
        "unavailable" => Ok(2),
        other => Err(ReportError::new(
            "invalid-availability-state",
            format!("unknown availability state: {other}"),
        )),
    }
}

/// Compute the monotonic `SRB1.replay_claim` (`0..=4`) from member redaction
/// states, preview degradation/withheld-deleted signals, and embedded claims.
#[must_use]
pub(crate) fn compute_monotonic_replay_claim(
    member_states: &[u64],
    preview_degraded_or_erased: bool,
    embedded_claims: &[u64],
) -> u64 {
    let mut claim = embedded_claims.iter().copied().max().unwrap_or(0);
    if preview_degraded_or_erased || member_states.contains(&1) {
        claim = claim.max(1);
    }
    if member_states.contains(&2) {
        claim = claim.max(2);
    }
    if member_states.contains(&3) {
        claim = claim.max(3);
    }
    claim.min(4)
}
