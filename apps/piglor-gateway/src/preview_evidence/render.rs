//! The JSON of the evidence resource and the sizing of its pages.

use pos_core::{Kind, RecordedDependencyClassV1, TimelineId};
use pos_plugin_society::SocietyArea;
use pos_runtime::counterfactual::evidence::{
    EvidenceChangeV1, EvidenceInputV1, EvidenceKnowledgeV1, EvidenceReactionV1,
};
use pos_runtime::{RoomPluginEvidenceV1, RoomPluginTrustV1};
use serde_json::{json, Value};

/// The schema of the resource.
const SCHEMA_ID: &str = "urn:pigloros:gateway:v1:schema:preview-evidence";
/// The most Event types one knowledge entry names in `writes` or `reads`.
const MAXIMUM_KINDS: usize = 32;
/// The class names, in wire code order.
const CLASS_NAMES: [&str; 5] = [
    "exogenous-frozen",
    "intervention-assigned",
    "endogenous-recomputed",
    "fixed-policy",
    "presentation-only",
];

/// `digest` in lower-case hex.
pub(super) fn hex(digest: [u8; 32]) -> String {
    blake3::Hash::from_bytes(digest).to_hex().to_string()
}

/// The items one page shows of `items`: at most `maximum`, and as many as
/// stay within `bytes` of JSON, but always the first one.
pub(super) fn page_of(
    items: impl Iterator<Item = Value>,
    maximum: usize,
    bytes: usize,
) -> Vec<Value> {
    let mut size = 0_usize;
    let mut page = Vec::new();
    for item in items.take(maximum) {
        // Each item is followed by a comma.
        size = size.saturating_add(item.to_string().len().saturating_add(1));
        if size > bytes && !page.is_empty() {
            break;
        }
        page.push(item);
    }
    page
}

/// The names of `kinds`.
fn names(kinds: &[Kind]) -> Vec<&str> {
    kinds.iter().map(Kind::as_str).collect()
}

const fn class_name(class: RecordedDependencyClassV1) -> &'static str {
    CLASS_NAMES[class as usize]
}

fn change_json(change: &EvidenceChangeV1) -> Value {
    json!({
        "effective_tick": change.effective_tick,
        "ordinal": change.ordinal,
        "entity_id": change.entity_id,
        "field": change.field,
        "value_micro": change.value_micro,
    })
}

fn input_json(input: &EvidenceInputV1) -> Value {
    match input {
        EvidenceInputV1::Event { seq } => json!({"kind": "event", "seq": seq.as_u64()}),
        EvidenceInputV1::Intervention { change, rationale } => {
            let mut input = change_json(change);
            input["kind"] = json!("intervention");
            input["rationale"] = json!(rationale);
            input
        }
        EvidenceInputV1::Other { class } => {
            json!({"kind": "other", "class": class_name(*class)})
        }
    }
}

/// The `kind` of a reaction the Plugin `producer` recorded: a society area's
/// Driver writes society signals, and another Driver is an agent's.
fn kind_name(producer: &str) -> &'static str {
    let areas = SocietyArea::all();
    if areas.iter().any(|area| area.plugin_name() == producer) {
        "society-signal"
    } else {
        "agent-reaction"
    }
}

/// One reaction of the Fork `timeline`, which has the ordinal `fork_ordinal`,
/// or `None` when the installed registry names no Plugin for the Driver that
/// recorded it, so its kind is not known.
pub(super) fn reaction_json(
    fork_ordinal: u8,
    timeline: TimelineId,
    reaction: &EvidenceReactionV1,
) -> Option<Value> {
    reaction.producer.as_deref().map(|producer| {
        json!({
            "fork_ordinal": fork_ordinal,
            "timeline_id": timeline.to_string(),
            "seq": reaction.seq.as_u64(),
            "event_id": reaction.event_id.to_string(),
            "entity_id": reaction.entity_id.to_string(),
            "kind": kind_name(producer),
            "event_schema_id": reaction.event_type.as_str(),
            "tick": reaction.tick,
            "inputs_total": reaction.inputs_total,
            "inputs": reaction.inputs.iter().map(input_json).collect::<Vec<_>>(),
        })
    })
}

/// The knowledge entries of one Fork, ordered by what they write, or `None`
/// when one would name more Event types than the resource holds. No list is
/// ever cut.
pub(super) fn knowledge_json(
    fork_ordinal: u8,
    entity: &str,
    entries: &mut [EvidenceKnowledgeV1],
) -> Option<Vec<Value>> {
    let listable = entries
        .iter()
        .all(|entry| entry.writes.len().max(entry.reads.len()) <= MAXIMUM_KINDS);
    entries.sort_by(|left, right| names(&left.writes).cmp(&names(&right.writes)));
    listable.then(|| {
        entries
            .iter()
            .map(|entry| {
                json!({
                    "fork_ordinal": fork_ordinal,
                    "entity_id": entity,
                    "writes": names(&entry.writes),
                    "reads": names(&entry.reads),
                    "from_seq": entry.from_seq.map(pos_core::Seq::as_u64),
                    "through_seq": entry.through_seq.map(pos_core::Seq::as_u64),
                    "changes_total": entry.changes_total,
                    "changes": entry.changes.iter().map(change_json).collect::<Vec<_>>(),
                    "basis": "derived",
                })
            })
            .collect()
    })
}

const fn trust_name(trust: RoomPluginTrustV1) -> &'static str {
    match trust {
        RoomPluginTrustV1::Admitted => "admitted",
        RoomPluginTrustV1::Revoked => "revoked",
    }
}

fn plugin_json(plugin: &RoomPluginEvidenceV1) -> Value {
    json!({
        "plugin_id": plugin.plugin_id,
        "version": plugin.version,
        "release_digest": null,
        "trust_state": plugin.trust_state.map(trust_name),
        "capability_set_hash": plugin.capability_set_hash.map(|hash| hex(*hash.as_bytes())),
        "may_write": plugin.may_write,
    })
}

/// The members that repeat on every page.
pub(super) struct FixedV1<'a> {
    /// The preview's ID.
    pub(super) preview_id: String,
    /// The preview's generation.
    pub(super) generation: u64,
    /// The provenance digest of the resource.
    pub(super) provenance: [u8; 32],
    /// The mode profile the resource is bound to.
    pub(super) mode_profile: Value,
    /// The execution profile the resource is bound to.
    pub(super) execution_profile: Value,
    /// The ensemble the read names.
    pub(super) ensemble_id: Option<String>,
    /// Every Fork of the ensemble.
    pub(super) forks: Vec<Value>,
    /// The consents the read was checked against.
    pub(super) authorization: Vec<Value>,
    /// The `replay_claim` of the resource.
    pub(super) replay_claim: &'static str,
    /// The `counterfactual_claim` of the resource.
    pub(super) counterfactual_claim: Option<&'static str>,
    /// The room's Plugins.
    pub(super) plugins: &'a [RoomPluginEvidenceV1],
}

/// The resource without its reactions, knowledge and availability.
pub(super) fn resource_json(fixed: &FixedV1<'_>) -> Value {
    json!({
        "schema_id": SCHEMA_ID,
        "id": fixed.preview_id,
        "generation": fixed.generation,
        "provenance": {"digest": hex(fixed.provenance), "origin": "host-derived"},
        "mode_profile": fixed.mode_profile,
        "execution_profile": fixed.execution_profile,
        "preview_id": fixed.preview_id,
        "ensemble_id": fixed.ensemble_id,
        "forks": fixed.forks,
        "authorization": fixed.authorization,
        "uncertainty": {"status": "unavailable"},
        "calibration": {"status": "unavailable", "reason": "no-resolved-predictions"},
        "claims": {
            "replay_claim": fixed.replay_claim,
            "counterfactual_claim": fixed.counterfactual_claim,
        },
        "plugins": fixed.plugins.iter().map(plugin_json).collect::<Vec<_>>(),
        "plugin_metadata": "disclosure-only",
    })
}
