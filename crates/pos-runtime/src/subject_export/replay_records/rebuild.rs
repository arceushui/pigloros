//! The `EXP1` member as a read rebuilds it from the seal.
//!
//! Each record is a `ReproManifestV1` made from the seal, public values and
//! the Timeline's `events` member. No result is computed here: the expected
//! value is the stored one, or the commitment to it when something is hidden.

use std::collections::BTreeMap;

use pos_conformance::verification_execution::recorded_replay_closure_digest_v1;
use pos_conformance::{
    budget_digest_v1, ExecutionModeV1, ExecutionProfileV1, ExportResultDisclosureV1,
    ExportTimelineResultV1, ReplayClaimV1, ReproManifestV1, ReproducibilityClassV1,
    NO_SCENARIO_ROOM_DIGEST_V1, NO_SCHEDULER_DIGEST_V1,
};
use pos_core::{EventId, TimelineId};

use super::{
    cbor, export_domain_digest, write_export_id, ExportExpectedFormV1, ExportReplayEntryV1,
    ExportReplayRecordsV1, ExportSealResultV1, ExportSealV1, SubjectExportErrorV1,
};

const INPUT_DOMAIN: &[u8] = b"PiglorOS.GatewayExportReplayInput.v2\0";
/// The one profile an export can be replayed under.
const REPLAY_PROFILE_ID: &str = "replay-v1";

/// One Timeline that is wholly in the volume and whose parts all have bytes
/// now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportReplayMemberV1 {
    /// The Timeline.
    pub timeline_id: TimelineId,
    /// Its Timeline digest over the digests of all its parts.
    pub member_digest: [u8; 32],
    /// The parent sequence it was forked at, or `None` for a root.
    pub fork_seq: Option<u64>,
}

/// The `EXP1` member of volume `export_id` from its seal and Timelines.
///
/// `seal` is `None` once it is erased, which leaves no shared inputs, entry or
/// skipped Timeline. A Timeline without a member in `members` has no record and
/// is not named as skipped.
///
/// # Errors
/// [`SubjectExportErrorV1::Corrupt`] when the seal's EPF1 does not decode or is
/// not the `replay-v1` profile, and [`SubjectExportErrorV1::Invalid`] when a
/// record cannot be encoded.
pub fn export_replay_records_v1(
    export_id: EventId,
    seal: Option<&ExportSealV1>,
    members: &[ExportReplayMemberV1],
) -> Result<ExportReplayRecordsV1, SubjectExportErrorV1> {
    seal.map_or_else(
        || {
            Ok(ExportReplayRecordsV1 {
                export_id,
                shared: None,
                entries: Vec::new(),
                skipped: Vec::new(),
            })
        },
        |seal| export_sealed_records(export_id, seal, members),
    )
}

fn export_sealed_records(
    export_id: EventId,
    seal: &ExportSealV1,
    members: &[ExportReplayMemberV1],
) -> Result<ExportReplayRecordsV1, SubjectExportErrorV1> {
    let profile = export_replay_profile(&seal.shared.epf1)?;
    let members: BTreeMap<TimelineId, &ExportReplayMemberV1> = members
        .iter()
        .map(|member| (member.timeline_id, member))
        .collect();
    let entries: Result<Vec<_>, _> = seal
        .results
        .iter()
        .filter_map(|result| {
            members
                .get(&result.timeline_id)
                .map(|member| export_replay_entry(export_id, seal, &profile, result, member))
        })
        .collect();
    let skipped = seal
        .skipped
        .iter()
        .filter(|skipped| members.contains_key(&skipped.timeline_id))
        .copied()
        .collect();
    entries.map(|entries| ExportReplayRecordsV1 {
        export_id,
        shared: Some(seal.shared.clone()),
        entries,
        skipped,
    })
}

/// The sealed EPF1, which must be the Replay profile.
fn export_replay_profile(epf1: &[u8]) -> Result<ExecutionProfileV1, SubjectExportErrorV1> {
    ExecutionProfileV1::from_canonical_cbor(epf1)
        .ok()
        .filter(|profile| profile.profile_id == REPLAY_PROFILE_ID)
        .ok_or(SubjectExportErrorV1::Corrupt)
}

/// The entry of one Timeline that has a result and a member.
fn export_replay_entry(
    export_id: EventId,
    seal: &ExportSealV1,
    profile: &ExecutionProfileV1,
    result: &ExportSealResultV1,
    member: &ExportReplayMemberV1,
) -> Result<ExportReplayEntryV1, SubjectExportErrorV1> {
    let timeline = result.timeline_id.inner().to_bytes();
    let (expected_form, disclosure, replay_claim) = if result.hidden {
        (
            ExportExpectedFormV1::Commitment,
            ExportResultDisclosureV1::Committed {
                secret: &seal.secret,
                export_id: export_id.inner().to_bytes(),
            },
            ReplayClaimV1::ExactAuthoritativeWithRedactedViews,
        )
    } else {
        (
            ExportExpectedFormV1::Plain,
            ExportResultDisclosureV1::Plain,
            ReplayClaimV1::Exact,
        )
    };
    let expected = disclosure.publish(
        timeline,
        ExportTimelineResultV1 {
            event_count: result.event_count,
            result_digest: result.result_digest,
            history_digest: result.history_digest,
        },
    );
    let manifest = ReproManifestV1 {
        format_version: 1,
        input_digest: export_replay_input_digest(result, member.member_digest),
        execution_mode: ExecutionModeV1::Replay,
        fork_cut_seq: member.fork_seq,
        seed: 0,
        resource_limit: result.event_count.max(1),
        network_enabled: false,
        reproducibility_class: ReproducibilityClassV1::RecordedReplay,
        execution_profile: profile.profile_id.clone(),
        execution_profile_digest: profile.profile_digest,
        trust_policy_snapshot_digest: *blake3::hash(&seal.shared.tps1).as_bytes(),
        artifact_closure_digest: recorded_replay_closure_digest_v1(
            member.member_digest,
            &seal.shared.licence,
        ),
        evaluator_digest: seal.evaluator_digest,
        replay_claim,
        plugin_versions: seal.plugin_versions.clone(),
        scenario_room_digest: NO_SCENARIO_ROOM_DIGEST_V1,
        scheduler_digest: NO_SCHEDULER_DIGEST_V1,
        budget_digest: budget_digest_v1(profile),
    };
    pos_crypto::canonical::encode(&manifest)
        .or(Err(SubjectExportErrorV1::Invalid))
        .map(|bytes| ExportReplayEntryV1 {
            timeline_id: result.timeline_id,
            event_count: result.event_count,
            manifest: bytes.as_slice().to_vec(),
            expected_form,
            expected,
        })
}

/// The `input_digest` of a record: its Timeline, Event count and Timeline
/// digest.
fn export_replay_input_digest(result: &ExportSealResultV1, member_digest: [u8; 32]) -> [u8; 32] {
    let mut input = Vec::new();
    cbor::array(&mut input, 3);
    write_export_id(&mut input, result.timeline_id.inner());
    cbor::unsigned(&mut input, result.event_count);
    cbor::bytes(&mut input, &member_digest);
    export_domain_digest(INPUT_DOMAIN, &input)
}
