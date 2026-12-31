//! `RecordedReplay` of one Timeline of a subject export against the one
//! result stored when the export was made.
//!
//! [`export_timeline_result_v1`] computes a Timeline's result at creation and
//! [`execute_export_replay_v1`] computes it again. Both fold the full logical
//! history, inherited Events included, the same way and take the same result
//! digest and history digest in that one pass. Both take the Timeline's Fork
//! ancestry, so that the erasure of an ancestor denies the result too.
//!
//! # Published result
//!
//! An export whose Timeline hides nothing publishes the result digest itself.
//! Otherwise it publishes a commitment, BLAKE3 keyed with the export's secret
//! over `PiglorOS.GatewayExportResultCommitment.v1`, a zero byte, the export
//! id (16 bytes), the Timeline id (16 bytes), the Event count (`u64`, big
//! endian) and the result digest. A plain digest of a history with hidden
//! Events would let someone test guesses, so a Replay of a committed result
//! seals and reports commitments only.
//!
//! # History digest
//!
//! The result covers what the Reducers and the recorded-replay digest read,
//! not every stored field. The history digest covers them all: BLAKE3 over
//! `PiglorOS.GatewayExportHistory.v1`, a zero byte, the Timeline id (16
//! bytes), the Event count (`u64`, big endian) and then each Event of the full
//! history as one canonical CBOR array of 13 items:
//!
//! | # | Item | Encoding |
//! |---|---|---|
//! | 0 | `id` | 16 bytes |
//! | 1 | `entity` | 16 bytes |
//! | 2 | `event_type` | text |
//! | 3 | `payload` | byte string |
//! | 4 | `payload_hash` | 32 bytes, as stored |
//! | 5 | `seq` | unsigned |
//! | 6 | `causation_id` | 16 bytes or null |
//! | 7 | `correlation_id` | 16 bytes or null |
//! | 8 | `schema_version` | unsigned |
//! | 9 | `wall_time` | unsigned, microseconds |
//! | 10 | `signature` | 64 bytes or null |
//! | 11 | `signature_identity` | `[owner text, role code, epoch]` or null |
//! | 12 | `origin` | `[Timeline id 16 bytes, logical sequence]` or null |
//!
//! A new [`Event`] field must be added here under a new domain. It is an
//! unkeyed digest over hidden Events, so it never leaves the export's seal
//! and the comparison: no export member, record, response or log holds it.

use std::collections::BTreeMap;

use ciborium::value::Value;
use pos_core::{
    CoreError, ErasureReferenceV1, Event, ReplayClaimEvaluationV1, TimelineExport, TimelineId,
    TimelineMeta,
};
use pos_state::ProjectionRegistry;

use crate::authoritative_comparison::AuthoritativeStreamV1;
use crate::recorded_replay::{admit_recorded_replay, in_timeline_order, RecordedReplayClosureV1};
use crate::verification_execution::{
    checkpoint_coordinate, checkpoint_digest, event_count, fenced_snapshot, missing, Refusal,
    ResultDigestV1, ResultHeader, VerificationExecutionOutcomeV1,
};
use crate::{
    ReplayClaimV1, SafeErrorCodeV1, VerificationOutcomeV1, VerificationPreflightCoordinateV1,
    VerificationPreflightInputV1,
};

const RESULT_COMMITMENT_DOMAIN_V1: &[u8] = b"PiglorOS.GatewayExportResultCommitment.v1";
const HISTORY_DOMAIN_V1: &[u8] = b"PiglorOS.GatewayExportHistory.v1";

/// The `scenario_room_digest` that means no Scenario Room.
///
/// It is BLAKE3 of `PiglorOS.ReproManifest.NoScenarioRoom.v1` and a zero byte.
pub const NO_SCENARIO_ROOM_DIGEST_V1: [u8; 32] = [
    0x0c, 0x65, 0x08, 0xad, 0xbb, 0xfa, 0x07, 0x4a, 0xd3, 0x21, 0xfb, 0xa8, 0xf5, 0x94, 0x1b, 0x3c,
    0xaf, 0x41, 0x58, 0xb0, 0x8e, 0x51, 0x36, 0xf2, 0x29, 0xec, 0x60, 0xc8, 0x5d, 0x30, 0x14, 0xf6,
];

/// The `scheduler_digest` that means no scheduler.
///
/// It is BLAKE3 of `PiglorOS.ReproManifest.NoScheduler.v1` and a zero byte.
pub const NO_SCHEDULER_DIGEST_V1: [u8; 32] = [
    0x10, 0x75, 0xb5, 0x75, 0x32, 0x3f, 0x55, 0xb3, 0x7d, 0xe4, 0x96, 0x49, 0x37, 0xa1, 0x9d, 0x5c,
    0x67, 0x64, 0x35, 0x22, 0xd9, 0x44, 0x01, 0x2c, 0x53, 0x82, 0xf9, 0x64, 0x0e, 0x58, 0x2c, 0xec,
];

/// The result of one Timeline's full logical history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExportTimelineResultV1 {
    /// The number of Events folded, inherited Events included.
    pub event_count: u64,
    /// The authoritative result digest; publish it only through
    /// [`ExportResultDisclosureV1::publish`].
    pub result_digest: [u8; 32],
    /// The digest of every field of those Events; keep it in the export's seal
    /// and publish it nowhere.
    pub history_digest: [u8; 32],
}

/// Why [`export_timeline_result_v1`] has no result.
#[derive(Debug, thiserror::Error)]
pub enum ExportTimelineResultErrorV1 {
    /// The history's sequences are not strictly increasing.
    #[error("the history is not in Timeline Order")]
    NonCanonicalOrder,
    /// The host stopped the computation.
    #[error("the host stopped the result computation")]
    Stopped,
    /// The erasure fence denies the Projection Snapshot.
    #[error("the Projection Snapshot is unavailable")]
    Unavailable,
    /// The Projection Snapshot cannot be encoded as canonical CBOR.
    #[error("the Projection Snapshot cannot be encoded")]
    Encoding(#[source] CoreError),
}

/// How an export publishes the result of one Timeline.
#[derive(Clone, Copy)]
pub enum ExportResultDisclosureV1<'a> {
    /// Nothing is hidden: the result digest itself.
    Plain,
    /// Something is hidden: a commitment to the result.
    Committed {
        /// The secret of the export, which the export never holds.
        secret: &'a [u8; 32],
        /// The export the commitment belongs to.
        export_id: [u8; 16],
    },
}

impl ExportResultDisclosureV1<'_> {
    /// The value the export publishes for `result` of `timeline_id`.
    #[must_use]
    pub fn publish(self, timeline_id: [u8; 16], result: ExportTimelineResultV1) -> [u8; 32] {
        match self {
            Self::Plain => result.result_digest,
            Self::Committed { secret, export_id } => {
                let mut commitment = blake3::Hasher::new_keyed(secret);
                commitment.update(RESULT_COMMITMENT_DOMAIN_V1);
                commitment.update(&[0]);
                commitment.update(&export_id);
                commitment.update(&timeline_id);
                commitment.update(&result.event_count.to_be_bytes());
                commitment.update(&result.result_digest);
                *commitment.finalize().as_bytes()
            }
        }
    }
}

/// Compute the result of `timeline` over its full logical history `events`.
///
/// `events` are in Timeline Order with the inherited Events of a Fork, and
/// `ancestry` is the chain [`pos_core::fork_ancestry()`] gives for
/// `timeline`. `projections` must hold the Reducers the export names and a
/// host-bound erasure gate; its State is cleared and rebuilt. `may_continue`
/// is asked before each Event is folded and before and after the final digest.
///
/// # Errors
/// Returns `NonCanonicalOrder` for a history a Replay would refuse, `Stopped`
/// once `may_continue` says no, `Unavailable` when the ancestry is not the
/// Timeline's or the erasure fence of the Timeline or of an ancestor denies the
/// Snapshot, and `Encoding` when the Snapshot cannot be encoded as canonical
/// CBOR.
pub fn export_timeline_result_v1(
    projections: &mut ProjectionRegistry,
    timeline: TimelineId,
    ancestry: &[TimelineMeta],
    events: &[Event],
    mut may_continue: impl FnMut() -> bool,
) -> Result<ExportTimelineResultV1, ExportTimelineResultErrorV1> {
    ExportTimelineFoldV1::new(projections, timeline, events).and_then(|mut fold| {
        fold.fold(projections, events, usize::MAX, &mut may_continue)?;
        fold.finish(projections, ancestry, events, may_continue)
    })
}

/// The result of one Timeline, folded a part at a time.
///
/// Its State is in the Reducers that each call is given, which must be the
/// same ones every time and serve no other fold meanwhile.
pub struct ExportTimelineFoldV1 {
    timeline: TimelineId,
    folded: usize,
    /// The inventory generation the folded State belongs to.
    generation: Option<ErasureReferenceV1>,
    history: blake3::Hasher,
    result: ResultDigestV1,
}

impl ExportTimelineFoldV1 {
    /// Start the result of `timeline` over its full logical history `events`.
    ///
    /// # Errors
    /// Returns `NonCanonicalOrder` for a history a Replay would refuse.
    pub fn new(
        projections: &ProjectionRegistry,
        timeline: TimelineId,
        events: &[Event],
    ) -> Result<Self, ExportTimelineResultErrorV1> {
        if !in_timeline_order(events) {
            return Err(ExportTimelineResultErrorV1::NonCanonicalOrder);
        }
        let generation = inventory_generation_of(projections);
        Ok(Self::unfolded(timeline, events, generation))
    }

    fn unfolded(
        timeline: TimelineId,
        events: &[Event],
        generation: Option<ErasureReferenceV1>,
    ) -> Self {
        Self {
            timeline,
            folded: 0,
            generation,
            history: history_hasher(timeline, events),
            result: ResultDigestV1::new(events.len()),
        }
    }

    /// Fold up to `most` further Events of `events`, the history the fold was
    /// started with, and answer whether all of them are folded.
    ///
    /// The State cannot outlive an inventory generation, so a fold whose
    /// generation was replaced since its last part starts again.
    ///
    /// # Errors
    /// Returns `Stopped` once `may_continue`, asked before each Event, says
    /// no.
    pub fn fold(
        &mut self,
        projections: &mut ProjectionRegistry,
        events: &[Event],
        most: usize,
        may_continue: &mut dyn FnMut() -> bool,
    ) -> Result<bool, ExportTimelineResultErrorV1> {
        let generation = inventory_generation_of(projections);
        if generation != self.generation {
            *self = Self::unfolded(self.timeline, events, generation);
        }
        if self.folded == 0 {
            projections.clear_state();
        }
        let timeline_id = self.timeline.inner().to_bytes();
        for event in events.iter().skip(self.folded).take(most) {
            if !may_continue() {
                return Err(ExportTimelineResultErrorV1::Stopped);
            }
            projections.fold_events(self.timeline, std::slice::from_ref(event));
            hash_event(&mut self.history, event);
            self.result.event(timeline_id, event);
            self.folded += 1;
        }
        Ok(self.folded >= events.len())
    }

    /// The result of the folded `events`, fenced by `ancestry`.
    ///
    /// # Errors
    /// Returns `Stopped`, `Unavailable` and `Encoding` as
    /// [`export_timeline_result_v1`] does.
    pub fn finish(
        self,
        projections: &mut ProjectionRegistry,
        ancestry: &[TimelineMeta],
        events: &[Event],
        mut may_continue: impl FnMut() -> bool,
    ) -> Result<ExportTimelineResultV1, ExportTimelineResultErrorV1> {
        if !may_continue() {
            return Err(ExportTimelineResultErrorV1::Stopped);
        }
        let timeline = self.timeline;
        fenced_snapshot(projections, timeline, Some(ancestry))
            .map_err(|_| ExportTimelineResultErrorV1::Unavailable)
            .and_then(|snapshot| {
                checkpoint_digest(&snapshot).map_err(ExportTimelineResultErrorV1::Encoding)
            })
            .and_then(|checkpoint| {
                let coordinate = checkpoint_coordinate(timeline.inner().to_bytes(), events);
                let checkpoints = AuthoritativeStreamV1 {
                    checkpoints: BTreeMap::from([(coordinate, checkpoint)]),
                    ..AuthoritativeStreamV1::default()
                };
                let result = ExportTimelineResultV1 {
                    event_count: event_count(events),
                    result_digest: self.result.finish(&checkpoints),
                    history_digest: *self.history.finalize().as_bytes(),
                };
                may_continue()
                    .then_some(result)
                    .ok_or(ExportTimelineResultErrorV1::Stopped)
            })
    }
}

/// The inventory generation of the erasure gate bound to `projections`.
fn inventory_generation_of(projections: &ProjectionRegistry) -> Option<ErasureReferenceV1> {
    projections
        .clone_erasure_gate()
        .and_then(|gate| gate.inventory_generation().ok())
}

/// The hasher of one Timeline's history digest, before its first Event.
fn history_hasher(timeline: TimelineId, events: &[Event]) -> blake3::Hasher {
    let mut history = blake3::Hasher::new();
    history.update(HISTORY_DOMAIN_V1);
    history.update(&[0]);
    history.update(&timeline.inner().to_bytes());
    history.update(&event_count(events).to_be_bytes());
    history
}

/// Add every field of one Event to the history digest.
fn hash_event(history: &mut blake3::Hasher, event: &Event) {
    // Neither writing into a hasher nor encoding these items can fail.
    drop(ciborium::into_writer(&history_row(event), history));
}

/// The 13 items of one Event, as the module documentation lists them.
fn history_row(event: &Event) -> Value {
    let bytes = |value: &[u8]| Value::Bytes(value.to_vec());
    let id = |value: [u8; 16]| bytes(&value);
    Value::Array(vec![
        id(event.id.inner().to_bytes()),
        id(event.entity.inner().to_bytes()),
        Value::from(event.event_type.as_str()),
        bytes(event.payload.as_slice()),
        bytes(event.payload_hash.as_bytes()),
        Value::from(event.seq.as_u64()),
        event
            .causation_id
            .map_or(Value::Null, |cause| id(cause.inner().to_bytes())),
        event.correlation_id.map_or(Value::Null, |correlation| {
            id(correlation.inner().to_bytes())
        }),
        Value::from(event.schema_version.as_u32()),
        Value::from(event.wall_time.as_micros()),
        event
            .signature
            .map_or(Value::Null, |signature| bytes(signature.as_bytes())),
        event.signature_identity.map_or(Value::Null, |identity| {
            Value::Array(vec![
                Value::from(identity.owner_id.as_str()),
                Value::from(identity.role.code()),
                Value::from(identity.epoch),
            ])
        }),
        event.origin.map_or(Value::Null, |origin| {
            Value::Array(vec![
                id(origin.origin_timeline_id.inner().to_bytes()),
                Value::from(origin.origin_logical_seq.as_u64()),
            ])
        }),
    ])
}

/// Inputs to the Replay of one exported Timeline.
pub struct ExportReplayInputV1<'a> {
    /// The preflight input of the Timeline's record.
    pub preflight: VerificationPreflightInputV1<'a>,
    /// The licence, and as `timeline_export` the full logical history,
    /// inherited Events included, under the identity the claim evaluation
    /// knows the Timeline's exported member by. `None` when the history cannot
    /// be read.
    pub closure: RecordedReplayClosureV1<'a>,
    /// The host-owned claim evaluation of the closure artifacts.
    pub replay_claim_evaluation: &'a ReplayClaimEvaluationV1,
    /// The chain [`pos_core::fork_ancestry()`] gives for the Timeline.
    pub ancestry: &'a [TimelineMeta],
    /// How the stored value was published.
    pub disclosure: ExportResultDisclosureV1<'a>,
    /// The result as the export's record holds it.
    pub expected: [u8; 32],
    /// The history digest as the export's seal holds it.
    pub expected_history: [u8; 32],
}

/// Why [`execute_export_replay_v1`] has no result.
#[derive(Debug, thiserror::Error)]
pub enum ExportReplayErrorV1 {
    /// The host stopped the Replay; it has no outcome.
    #[error("the host stopped the Replay")]
    Stopped,
    /// The Projection Snapshot, the divergence report or the result cannot be
    /// encoded.
    #[error("the Replay cannot be encoded")]
    Codec(#[source] CoreError),
}

/// Replay one exported Timeline and compare it with what its export stored.
///
/// The steps and refusals before the fold are those of
/// [`execute_recorded_replay_v1`](crate::recorded_replay::execute_recorded_replay_v1),
/// and the fold is that of [`export_timeline_result_v1`], `may_continue`
/// included. The rebuilt State is also fenced by the Timeline's ancestry, so a
/// denied ancestor, like an ancestry that is not the Timeline's, is
/// `UnverifiableArtifactsMissing`.
///
/// The result is compared first. A difference is `Diverged`: the outcome holds
/// the published form of the computed digest, and the divergence report is at
/// the Timeline's checkpoint with mismatch kind `Artifact`. Only when the
/// result is equal is the history digest compared; a difference there is
/// `InvalidManifest` with `DigestMismatch` at `artifact_closure`, and neither
/// a result digest nor a report.
///
/// # Errors
/// Returns `Stopped` once `may_continue` says no, and `Codec` when the
/// Projection Snapshot cannot be encoded as canonical CBOR, when the
/// checkpoint is a coordinate the closed `DVR1` shape rejects, or when the
/// result cannot be sealed as a `VRR1`.
pub fn execute_export_replay_v1(
    input: ExportReplayInputV1<'_>,
    projections: &mut ProjectionRegistry,
    may_continue: impl FnMut() -> bool,
) -> Result<VerificationExecutionOutcomeV1, ExportReplayErrorV1> {
    let ancestry = input.ancestry;
    seal_export_replay_v1(input, |export| {
        export_timeline_result_v1(
            projections,
            export.timeline.id(),
            ancestry,
            &export.events,
            may_continue,
        )
    })
}

/// Whether a Replay of `closure` gets as far as its fold: no step before it
/// refuses.
#[must_use]
pub fn export_replay_is_admitted_v1(
    preflight: VerificationPreflightInputV1<'_>,
    closure: RecordedReplayClosureV1<'_>,
    replay_claim_evaluation: &ReplayClaimEvaluationV1,
) -> bool {
    admit_recorded_replay(preflight, closure, replay_claim_evaluation, None)
        .1
        .is_ok()
}

/// Seal a Replay whose history was folded, as `computed` answers it, which is
/// asked only when no step before the fold refuses.
///
/// The steps, refusals and comparison are those of
/// [`execute_export_replay_v1`].
///
/// # Errors
/// The errors of [`execute_export_replay_v1`]; a `computed` result that is
/// `Stopped` is `Stopped`.
pub fn seal_export_replay_v1(
    input: ExportReplayInputV1<'_>,
    computed: impl FnOnce(
        &TimelineExport,
    ) -> Result<ExportTimelineResultV1, ExportTimelineResultErrorV1>,
) -> Result<VerificationExecutionOutcomeV1, ExportReplayErrorV1> {
    let ExportReplayInputV1 {
        preflight,
        closure,
        replay_claim_evaluation,
        ancestry: _,
        disclosure,
        expected,
        expected_history,
    } = input;
    let (header, admitted) =
        admit_recorded_replay(preflight, closure, replay_claim_evaluation, None);
    admitted.map_or_else(
        |refusal| header.refuse(refusal).map_err(ExportReplayErrorV1::Codec),
        |(claim, export)| {
            computed(export).map_or_else(
                |error| {
                    replay_failure(error).and_then(|()| {
                        header
                            .refuse(missing(claim))
                            .map_err(ExportReplayErrorV1::Codec)
                    })
                },
                |actual| {
                    let stored = (expected, expected_history);
                    compare_stored(&header, claim, export, disclosure, stored, actual)
                        .map_err(ExportReplayErrorV1::Codec)
                },
            )
        },
    )
}

/// How a Replay whose admitted history gave no result ends: with an error, or
/// with `Ok` when it is the refusal of a denied Snapshot.
fn replay_failure(error: ExportTimelineResultErrorV1) -> Result<(), ExportReplayErrorV1> {
    match error {
        ExportTimelineResultErrorV1::Stopped => Err(ExportReplayErrorV1::Stopped),
        ExportTimelineResultErrorV1::Encoding(error) => Err(ExportReplayErrorV1::Codec(error)),
        // The order was admitted before the fold, so only a denied Snapshot
        // gets here.
        ExportTimelineResultErrorV1::Unavailable
        | ExportTimelineResultErrorV1::NonCanonicalOrder => Ok(()),
    }
}

/// Seal the comparison of `actual` with the stored result and history digest.
fn compare_stored(
    header: &ResultHeader,
    claim: ReplayClaimV1,
    export: &TimelineExport,
    disclosure: ExportResultDisclosureV1<'_>,
    (expected, expected_history): ([u8; 32], [u8; 32]),
    actual: ExportTimelineResultV1,
) -> Result<VerificationExecutionOutcomeV1, CoreError> {
    let timeline_id = export.timeline.id().inner().to_bytes();
    let published = disclosure.publish(timeline_id, actual);
    if published == expected && actual.history_digest != expected_history {
        header.refuse(Refusal {
            outcome: VerificationOutcomeV1::InvalidManifest,
            replay_claim: claim,
            code: SafeErrorCodeV1::DigestMismatch,
            coordinate: Some(VerificationPreflightCoordinateV1::ArtifactClosure),
        })
    } else {
        let checkpoint = checkpoint_coordinate(timeline_id, &export.events);
        header.compare_published(claim, checkpoint, expected, published)
    }
}

/// The refusal of a Replay whose export manifest has no valid signature.
///
/// It is `InvalidManifest` with `SignatureInvalid` and no coordinate: the
/// closed coordinates name no manifest signature.
#[must_use]
pub const fn export_manifest_signature_invalid(claim: ReplayClaimV1) -> Refusal {
    Refusal {
        outcome: VerificationOutcomeV1::InvalidManifest,
        replay_claim: claim,
        code: SafeErrorCodeV1::SignatureInvalid,
        coordinate: None,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn a_snapshot_that_cannot_be_encoded_is_a_codec_error() {
        let cause = CoreError::CanonicalCborSerialization("unencodable".to_owned());
        let failure = replay_failure(ExportTimelineResultErrorV1::Encoding(cause));
        assert!(matches!(failure, Err(ExportReplayErrorV1::Codec(_))));
    }
}
