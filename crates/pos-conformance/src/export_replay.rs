//! `RecordedReplay` of one Timeline of a subject export against the one
//! result stored when the export was made.
//!
//! [`export_timeline_result_v1`] computes a Timeline's result at creation and
//! [`execute_export_replay_v1`] computes it again. Both fold the full logical
//! history, inherited Events included, the same way and take the same result
//! digest. Both take the Timeline's Fork ancestry, so that the erasure of an
//! ancestor denies the result too.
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

use pos_core::{CoreError, Event, ReplayClaimEvaluationV1, TimelineId, TimelineMeta};
use pos_state::ProjectionRegistry;

use crate::recorded_replay::{
    history_stream, in_timeline_order, run_recorded_replay, RecordedReplayClosureV1,
};
use crate::verification_execution::{
    authoritative_result_digest, checkpoint_coordinate, event_count, fenced_snapshot, fold_history,
    Refusal, VerificationExecutionOutcomeV1,
};
use crate::{ReplayClaimV1, SafeErrorCodeV1, VerificationOutcomeV1, VerificationPreflightInputV1};

const RESULT_COMMITMENT_DOMAIN_V1: &[u8] = b"PiglorOS.GatewayExportResultCommitment.v1";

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
/// host-bound
/// erasure gate; its State is cleared and rebuilt. `may_continue` is asked
/// before each Event is folded and before and after the final digest.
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
    if !in_timeline_order(events) {
        return Err(ExportTimelineResultErrorV1::NonCanonicalOrder);
    }
    if !fold_history(projections, timeline, events, &mut may_continue) || !may_continue() {
        return Err(ExportTimelineResultErrorV1::Stopped);
    }
    fenced_snapshot(projections, timeline, Some(ancestry))
        .map_err(|_| ExportTimelineResultErrorV1::Unavailable)
        .and_then(|snapshot| {
            history_stream(timeline, events, &snapshot)
                .map_err(ExportTimelineResultErrorV1::Encoding)
        })
        .and_then(|stream| {
            let result = ExportTimelineResultV1 {
                event_count: event_count(events),
                result_digest: authoritative_result_digest(&stream),
            };
            may_continue()
                .then_some(result)
                .ok_or(ExportTimelineResultErrorV1::Stopped)
        })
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
}

/// Replay one exported Timeline and compare it with its stored result.
///
/// The steps and refusals are those of
/// [`execute_recorded_replay_v1`](crate::recorded_replay::execute_recorded_replay_v1).
/// The rebuilt State is also fenced by the Timeline's ancestry, so a denied
/// ancestor, like an ancestry that is not the Timeline's, is
/// `UnverifiableArtifactsMissing`.
/// The result holds the published form of the computed digest, and a
/// divergence report is at the Timeline's checkpoint with mismatch kind
/// `Artifact`.
///
/// # Errors
/// Returns the codec error when the Projection Snapshot cannot be encoded as
/// canonical CBOR, when the checkpoint is a coordinate the closed `DVR1` shape
/// rejects, or when the result cannot be sealed as a `VRR1`.
pub fn execute_export_replay_v1(
    input: ExportReplayInputV1<'_>,
    projections: &mut ProjectionRegistry,
) -> Result<VerificationExecutionOutcomeV1, CoreError> {
    let ExportReplayInputV1 {
        preflight,
        closure,
        replay_claim_evaluation,
        ancestry,
        disclosure,
        expected,
    } = input;
    run_recorded_replay(
        preflight,
        closure,
        replay_claim_evaluation,
        Some(ancestry),
        None,
        projections,
        |header, claim, export, actual| {
            let timeline_id = export.timeline.id().inner().to_bytes();
            let published = disclosure.publish(
                timeline_id,
                ExportTimelineResultV1 {
                    event_count: event_count(&export.events),
                    result_digest: authoritative_result_digest(actual),
                },
            );
            let checkpoint = checkpoint_coordinate(timeline_id, &export.events);
            header.compare_published(claim, checkpoint, expected, published)
        },
    )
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
