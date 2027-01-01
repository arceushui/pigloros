//! The Replay records of the `EXP1` member of one volume.

use std::collections::{BTreeMap, BTreeSet};

use ciborium::value::Value;
use serde::{Deserialize, Serialize};

use super::manifest::{Manifest, Position, Row, TimelineKey, EVENTS_CLASS, REDACTED_VIEWS};
use super::volume::{Header, Timelines};
use super::{
    decode_canonical, digest_of, encode, is_ascending, Blob, Fixed, SubjectExportRecord,
    SubjectExportResult,
};

const RECORD_DOMAIN: &[u8] = b"PiglorOS.ReproManifest.v1\0";
const TIMELINE_DOMAIN: &[u8] = b"PiglorOS.GatewayExportTimeline.v1\0";
const INPUT_DOMAIN: &[u8] = b"PiglorOS.GatewayExportReplayInput.v2\0";
const CLOSURE_DOMAIN: &[u8] = b"PiglorOS.RecordedReplayClosure.v1\0";
const PROFILE_DOMAIN: &[u8] = b"PiglorOS.ExecutionProfile.v1\0";
const BUDGET_DOMAIN: &[u8] = b"PiglorOS.ExecutionProfile.BudgetDigest.v1\0";
const NO_ROOM_DOMAIN: &[u8] = b"PiglorOS.ReproManifest.NoScenarioRoom.v1\0";
const NO_SCHEDULER_DOMAIN: &[u8] = b"PiglorOS.ReproManifest.NoScheduler.v1\0";
/// The one profile an export can be replayed under.
const REPLAY_PROFILE: &str = "replay-v1";
/// The closure of a record: the exported Timeline and the licence.
const CLOSURE_MEMBERS: u64 = 2;
const EXPORTED_TIMELINE_ROLE: u8 = 1;
const LICENCE_ROLE: u8 = 3;
const MAX_RECORD_BYTES: usize = 16 * 1024;
const MAX_PLUGIN_VERSIONS: usize = 256;

/// The `EXP1` shared inputs: `EPF1`, `TPS1`, continuity and licence.
type Shared = (Blob, Blob, Option<(u64, Fixed<32>)>, Blob);

/// One `EXP1` entry: Timeline, Event count, record, disclosure and expected.
type Entry = (Fixed<16>, u64, Blob, u64, Fixed<32>);

/// The `EXP1` array: magic, version, export ID, shared inputs, entries and
/// skipped Timelines.
#[derive(Deserialize, Serialize)]
struct Records(
    String,
    u64,
    Fixed<16>,
    Option<Shared>,
    Vec<Entry>,
    Vec<(Fixed<16>, u64)>,
);

/// What a check takes from a `ReproManifestV1` itself.
///
/// The evaluator and Plugin versions only the seal holds, and the Fork point
/// serves a Timeline whose members were not saved.
#[derive(Deserialize)]
struct StatedRecord {
    evaluator_digest: [u8; 32],
    plugin_versions: BTreeMap<String, String>,
    fork_cut_seq: Option<u64>,
}

/// What every record takes from the `EXP1` shared inputs.
struct ReplayInputs {
    profile: [u8; 32],
    budget: [u8; 32],
    policy: [u8; 32],
    licence: [u8; 32],
}

/// What the records of one volume are checked against.
pub(super) struct Scope<'saved> {
    pub(super) manifest: &'saved Manifest,
    /// The Timelines of the volume, or of the whole series it belongs to.
    pub(super) timelines: &'saved Timelines,
}

/// The records of `EXP1`, one for every Timeline that has a record digest.
///
/// A skipped Timeline has bytes now and no record.
pub(super) fn check_records(bytes: &[u8], scope: &Scope<'_>) -> Option<Vec<SubjectExportRecord>> {
    let Records(magic, version, export_id, shared, entries, skipped) = decode_canonical(bytes)?;
    let inputs = match &shared {
        Some(shared) => Some(replay_inputs(shared)?),
        None => None,
    };
    let manifest = scope.manifest;
    let recorded: BTreeSet<TimelineKey> = manifest
        .rows
        .iter()
        .filter(|row| row.9.is_some())
        .filter_map(Row::timeline)
        .collect();
    let entry_ids: Vec<_> = entries.iter().map(|entry| entry.0 .0).collect();
    let skip_ids: Vec<_> = skipped.iter().map(|skip| skip.0 .0).collect();
    let skips_hold = skipped.iter().all(|(timeline, reason)| {
        matches!(reason, 1 | 2) && is_skippable(manifest, (EVENTS_CLASS, timeline.0))
    });
    let header = magic == "EXP1" && version == 1 && export_id.0 == manifest.export_id;
    let listed = is_ascending(&entry_ids) && is_ascending(&skip_ids);
    let erased = inputs.is_none() && !skipped.is_empty();
    if !(header && listed && skips_hold && !erased && entries.len() == recorded.len()) {
        return None;
    }
    entries
        .iter()
        .map(|entry| check_record(entry, inputs.as_ref()?, scope))
        .collect()
}

/// Whether the Timeline is wholly in the volume, with bytes and no record.
fn is_skippable(manifest: &Manifest, timeline: TimelineKey) -> bool {
    let cut = [manifest.start_at, manifest.next_at]
        .into_iter()
        .filter_map(Position::continued)
        .any(|part| part.timeline == timeline);
    let parts = manifest.parts_of(timeline);
    !cut && !parts.is_empty() && parts.iter().all(|row| row.6.is_some() && row.9.is_none())
}

/// What the shared inputs give every record.
///
/// The licence is not empty and the `EPF1` is the Replay profile with its own
/// digest.
fn replay_inputs((epf1, tps1, _, licence): &Shared) -> Option<ReplayInputs> {
    let value = decode_canonical::<Value>(&epf1.0)?;
    let (embedded, unsigned_fields) = value.as_array()?.split_last()?;
    let profile_digest = digest_of(PROFILE_DOMAIN, &encode(&unsigned_fields));
    let head = [
        Value::from("EPF1"),
        Value::from(1_u8),
        Value::from(REPLAY_PROFILE),
    ];
    let holds = unsigned_fields.len() == 16
        && unsigned_fields[..3] == head
        && *embedded == Value::from(profile_digest.to_vec())
        && !licence.0.is_empty();
    holds.then(|| ReplayInputs {
        profile: profile_digest,
        budget: digest_of(BUDGET_DOMAIN, &encode(&unsigned_fields[12])),
        policy: *blake3::hash(&tps1.0).as_bytes(),
        licence: *blake3::hash(&licence.0).as_bytes(),
    })
}

/// The Timeline digest over the digests of all the parts of a recorded
/// Timeline, which all have bytes, in order.
fn timeline_digest(parts: &[&Row]) -> [u8; 32] {
    let digests: Vec<_> = parts
        .iter()
        .filter_map(|row| row.6.as_ref().map(|digest| Fixed(digest.0)))
        .collect();
    digest_of(TIMELINE_DOMAIN, &encode(&digests))
}

fn check_record(
    entry: &Entry,
    inputs: &ReplayInputs,
    scope: &Scope<'_>,
) -> Option<SubjectExportRecord> {
    let (timeline, event_count, record_bytes, disclosure, _) = entry;
    let key = (EVENTS_CLASS, timeline.0);
    let parts = scope.manifest.parts_of(key);
    let record_digest = parts.first()?.9.as_ref()?.0;
    let member_digest = timeline_digest(&parts);
    let redacted = parts.iter().any(|row| row.3 == REDACTED_VIEWS);
    let bytes = &record_bytes.0;
    let stated: StatedRecord = ciborium::from_reader(bytes.as_slice()).ok()?;
    let member = scope
        .timelines
        .get(&key)
        .and_then(|timeline| timeline.header);
    let fork_seq = member.map_or(stated.fork_cut_seq, |header| {
        header.parent.map(|(_, fork_seq)| fork_seq)
    });
    // The record covers the inherited Events and the Timeline's own.
    let counted = member.is_none_or(|header| {
        fork_seq.unwrap_or(0).checked_add(header.local_head) == Some(*event_count)
    });
    // A Timeline with withheld rows never publishes a plain result.
    let (result, claim) = match disclosure {
        0 if !redacted => (plain_result(member, scope)?, "exact"),
        1 => (
            SubjectExportResult::OnlyGatewayCanCheck,
            "exact_authoritative_with_redacted_views",
        ),
        _ => return None,
    };
    let replayed = encode(&(Fixed(timeline.0), event_count, Fixed(member_digest)));
    let closure = [
        &CLOSURE_MEMBERS.to_be_bytes()[..],
        &[EXPORTED_TIMELINE_ROLE],
        &member_digest,
        &[LICENCE_ROLE],
        &inputs.licence,
    ]
    .concat();
    let plugins = stated
        .plugin_versions
        .iter()
        .map(|(name, version)| (name.as_str(), Value::from(version.as_str())))
        .collect();
    let expected = canonical_map(vec![
        ("format_version", Value::from(1_u8)),
        ("input_digest", integers(digest_of(INPUT_DOMAIN, &replayed))),
        ("execution_mode", Value::from("replay")),
        ("fork_cut_seq", fork_seq.map_or(Value::Null, Value::from)),
        ("seed", Value::from(0_u8)),
        ("resource_limit", Value::from((*event_count).max(1))),
        ("network_enabled", Value::from(false)),
        ("reproducibility_class", Value::from("recorded_replay")),
        ("execution_profile", Value::from(REPLAY_PROFILE)),
        ("execution_profile_digest", integers(inputs.profile)),
        ("trust_policy_snapshot_digest", integers(inputs.policy)),
        (
            "artifact_closure_digest",
            integers(digest_of(CLOSURE_DOMAIN, &closure)),
        ),
        ("evaluator_digest", integers(stated.evaluator_digest)),
        ("replay_claim", Value::from(claim)),
        ("plugin_versions", canonical_map(plugins)),
        (
            "scenario_room_digest",
            integers(digest_of(NO_ROOM_DOMAIN, &[])),
        ),
        (
            "scheduler_digest",
            integers(digest_of(NO_SCHEDULER_DOMAIN, &[])),
        ),
        ("budget_digest", integers(inputs.budget)),
    ]);
    let agrees = counted
        && bytes.len() <= MAX_RECORD_BYTES
        && stated.plugin_versions.len() <= MAX_PLUGIN_VERSIONS
        && record_digest == digest_of(RECORD_DOMAIN, bytes)
        && *bytes == encode(&expected);
    agrees.then_some(SubjectExportRecord {
        timeline_id: timeline.0,
        result,
    })
}

/// What a plain result allows, `None` when an ancestor refutes it.
fn plain_result(member: Option<Header>, scope: &Scope<'_>) -> Option<SubjectExportResult> {
    let checked = match member {
        Some(header) => ancestors_checked(header, scope)?,
        None => false,
    };
    Some(if checked {
        SubjectExportResult::NotRecomputed
    } else {
        SubjectExportResult::AncestorsNotChecked
    })
}

/// Whether the saved rows hold every row `member` inherits, or `None` when an
/// ancestor refutes a plain result.
///
/// No saved row that is inherited may be withheld.
fn ancestors_checked(member: Header, scope: &Scope<'_>) -> Option<bool> {
    let mut parent = member.parent;
    let mut inherited_to = u64::MAX;
    let mut passed = BTreeSet::new();
    let mut checked = true;
    while let Some((id, fork_seq)) = parent {
        inherited_to = inherited_to.min(fork_seq);
        if !passed.insert(id) {
            return None;
        }
        let Some(ancestor) = scope.timelines.get(&(EVENTS_CLASS, id)) else {
            // Only a series of one volume has nowhere else to list it.
            return (!scope.manifest.is_whole()).then_some(false);
        };
        let Some(header) = ancestor.header else {
            return Some(false);
        };
        let offset = header.parent.map_or(0, |(_, fork_seq)| fork_seq);
        if ancestor.withholds(offset, inherited_to) {
            return None;
        }
        checked &= ancestor.covers(inherited_to.saturating_sub(offset));
        parent = header.parent;
    }
    Some(checked)
}

/// A map with text keys in deterministic order: shorter keys first.
fn canonical_map(mut fields: Vec<(&str, Value)>) -> Value {
    fields.sort_unstable_by_key(|(key, _)| (key.len(), *key));
    let pairs = fields
        .into_iter()
        .map(|(key, value)| (Value::from(key), value));
    Value::Map(pairs.collect())
}

/// A digest as a `ReproManifestV1` holds it: an array of integers.
fn integers(digest: [u8; 32]) -> Value {
    Value::Array(digest.into_iter().map(Value::from).collect())
}
