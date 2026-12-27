//! The store records a claim's run reads and writes, as commands on the erasure host.
//!
//! Each function runs inside one store command, so a lookup and the append it
//! guards are one serialized step.

use pos_core::{
    CanonicalBytes, EntityId, ErasureHostErrorV1, Event, EventDraft, EventId, Kind, TimelineId,
};
use pos_runtime::{ConsentSnapshotReadErrorV1, ErasureExecutionHostV1};
use ulid::Ulid;

use super::{
    claim_run::{ClaimInputV1, WriteRefusalV1},
    commit::{read_actor_root, GatewayInterventionValuesV1, InterventionValuesErrorV1},
    host::{append_terminal_marker, RequestsErrorV1},
    records::{ClaimRecordV1, MemberResultV1, TerminalMarkerV1},
    timelines::actor_results_root,
};

/// The reserved Event type of a member result record.
pub const RESULT_EVENT_TYPE: &str = "gateway.counterfactual.result.v1";

/// One stored claim whose records a run reads and writes.
#[derive(Clone, Copy, Debug)]
pub struct ClaimRefV1<'a> {
    /// The claim Event.
    pub claim_event_id: Ulid,
    /// The claim Event's entity, which every record of the claim shares.
    pub entity: EntityId,
    /// The claim record.
    pub record: &'a ClaimRecordV1,
}

/// Whether the input check also reads the claim's parent Timeline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParentCheckV1 {
    /// Under the Local erasure composition a member's run meets an erased
    /// parent itself.
    Skip,
    /// Without one, an erased parent erases the claim's inputs.
    Read,
}

/// Why a store command did not read or write, from the host's answer.
#[must_use]
pub const fn refusal_of(error: ErasureHostErrorV1) -> WriteRefusalV1 {
    match error {
        ErasureHostErrorV1::AccessFrozen => WriteRefusalV1::Erased,
        ErasureHostErrorV1::ModeBindingStale => WriteRefusalV1::Stale,
        _ => WriteRefusalV1::Refused,
    }
}

pub(super) const fn read_refusal(
    error: ConsentSnapshotReadErrorV1<ErasureHostErrorV1>,
) -> WriteRefusalV1 {
    match error {
        ConsentSnapshotReadErrorV1::Host(error) | ConsentSnapshotReadErrorV1::Read(error) => {
            refusal_of(error)
        }
        ConsentSnapshotReadErrorV1::Authority(_) => WriteRefusalV1::Refused,
    }
}

/// How a refused command on the host requests Timeline is answered.
#[must_use]
pub const fn marker_refusal(error: RequestsErrorV1) -> WriteRefusalV1 {
    match error {
        RequestsErrorV1::Host(error) => refusal_of(error),
        RequestsErrorV1::Read(error) => read_refusal(error),
        RequestsErrorV1::ClaimMissing | RequestsErrorV1::Full | RequestsErrorV1::Record => {
            WriteRefusalV1::Refused
        }
    }
}

const fn content_answer(
    loaded: Result<(), InterventionValuesErrorV1>,
) -> Result<ClaimInputV1, WriteRefusalV1> {
    match loaded {
        Ok(()) => Ok(ClaimInputV1::Readable),
        Err(InterventionValuesErrorV1::Erased) => Ok(ClaimInputV1::Erased),
        Err(InterventionValuesErrorV1::Missing | InterventionValuesErrorV1::Corrupt) => {
            Ok(ClaimInputV1::Corrupt)
        }
        Err(InterventionValuesErrorV1::Host(error)) => Err(refusal_of(error)),
        Err(InterventionValuesErrorV1::Authority(_)) => Err(WriteRefusalV1::Refused),
    }
}

fn root_of(claim: ClaimRefV1<'_>) -> TimelineId {
    actor_results_root(claim.record.actor_entity_id)
}

fn root_events(
    host: &mut ErasureExecutionHostV1,
    root: TimelineId,
) -> Result<Vec<Event>, WriteRefusalV1> {
    read_actor_root(host, root).map_err(read_refusal)
}

/// Whether an Event of the actor root is meant as a result of `claim`.
fn belongs(event: &Event, claim: ClaimRefV1<'_>) -> bool {
    let cause = EventId::from_ulid(claim.claim_event_id);
    event.event_type.as_str() == RESULT_EVENT_TYPE
        && (event.entity == claim.entity || event.causation_id == Some(cause))
}

/// The result an Event records, unless the record is corrupt.
fn bound_result(event: &Event, claim: ClaimRefV1<'_>) -> Option<MemberResultV1> {
    let cause = EventId::from_ulid(claim.claim_event_id);
    let bound = event.entity == claim.entity && event.causation_id == Some(cause);
    MemberResultV1::from_payload(event.payload.as_slice())
        .ok()
        .filter(|result| bound && result.claim_event_id == claim.claim_event_id)
}

/// A stored member result of a claim.
pub(super) struct StoredResultV1 {
    /// The decoded record.
    pub(super) record: MemberResultV1,
    /// The BLAKE3 digest of the stored Event payload.
    pub(super) payload_digest: [u8; 32],
}

fn stored_result(event: &Event, claim: ClaimRefV1<'_>) -> Option<StoredResultV1> {
    bound_result(event, claim).map(|record| StoredResultV1 {
        record,
        payload_digest: *blake3::hash(event.payload.as_slice()).as_bytes(),
    })
}

/// Every result of `claim`, or `None` when one of them is corrupt.
pub(super) fn claim_results(
    events: &[Event],
    claim: ClaimRefV1<'_>,
) -> Option<Vec<StoredResultV1>> {
    events
        .iter()
        .filter(|event| belongs(event, claim))
        .map(|event| stored_result(event, claim))
        .collect()
}

fn results_state(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
) -> Result<ClaimInputV1, WriteRefusalV1> {
    root_events(host, root_of(claim)).map(|events| {
        claim_results(&events, claim).map_or(ClaimInputV1::Corrupt, |_| ClaimInputV1::Readable)
    })
}

fn parent_state(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
) -> Result<ClaimInputV1, WriteRefusalV1> {
    let parent = TimelineId::from_ulid(claim.record.parent_cut.timeline_id);
    let read = host
        .read_fenced(|reads| reads.timeline(parent))
        .map_err(read_refusal);
    match read {
        Err(WriteRefusalV1::Erased) => Ok(ClaimInputV1::Erased),
        read => read.and_then(|timeline| {
            timeline
                .map(|_| ClaimInputV1::Readable)
                .ok_or(WriteRefusalV1::Refused)
        }),
    }
}

/// Whether the claim's content and result records still read.
///
/// The content Event and the results are checked before the parent, so an
/// erased actor root answers without a parent read.
///
/// # Errors
/// The refusal of a read that did not answer, including a parent that is not
/// recorded.
pub fn read_claim_inputs(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    parent: ParentCheckV1,
) -> Result<ClaimInputV1, WriteRefusalV1> {
    let loaded = GatewayInterventionValuesV1::load(host, claim.entity, claim.record).map(drop);
    content_answer(loaded)
        .and_then(|state| match state {
            ClaimInputV1::Readable => results_state(host, claim),
            state => Ok(state),
        })
        .and_then(|state| match (state, parent) {
            (ClaimInputV1::Readable, ParentCheckV1::Read) => parent_state(host, claim),
            (state, _) => Ok(state),
        })
}

/// The results already written for the claim's members, in Timeline order.
///
/// A member outside the claim or written twice is left for the run to judge.
///
/// # Errors
/// The refusal of the read, and [`WriteRefusalV1::Refused`] when a result
/// record of the claim is corrupt.
pub fn read_member_results(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
) -> Result<Vec<MemberResultV1>, WriteRefusalV1> {
    root_events(host, root_of(claim))
        .and_then(|events| claim_results(&events, claim).ok_or(WriteRefusalV1::Refused))
        .map(|results| results.into_iter().map(|stored| stored.record).collect())
}

fn append_result_event(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    result: &MemberResultV1,
    max_events: u64,
) -> Result<(), WriteRefusalV1> {
    let root = root_of(claim);
    result
        .to_payload()
        .map_err(|_| WriteRefusalV1::Refused)
        .and_then(|payload| {
            let mut draft = EventDraft::new(
                claim.entity,
                Kind::new(RESULT_EVENT_TYPE),
                CanonicalBytes::from_vec(payload),
            );
            draft.causation_id = Some(EventId::from_ulid(claim.claim_event_id));
            host.command_sender()
                .and_then(|mut commands| {
                    commands.append_bounded(root, std::slice::from_ref(&draft), max_events)
                })
                .map_err(refusal_of)
        })
        .and_then(|appended| appended.map(drop).ok_or(WriteRefusalV1::Refused))
}

/// Append a member's result to the actor root unless the member has one.
///
/// `max_events` is the most Events the actor root may hold after the append.
///
/// # Errors
/// The refusal of the read or the append; a corrupt result record of the claim,
/// a result outside its bounds and a full actor root are refused.
pub fn append_member_result(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    result: &MemberResultV1,
    max_events: u64,
) -> Result<(), WriteRefusalV1> {
    read_member_results(host, claim).and_then(|written| {
        if written.iter().any(|other| other.member == result.member) {
            Ok(())
        } else {
            append_result_event(host, claim, result, max_events)
        }
    })
}

/// Append the claim's terminal marker unless it has one.
///
/// `max_events` is the most Events the host Timeline may hold after the append.
///
/// # Errors
/// The refusal of [`append_terminal_marker`]'s failure.
pub fn append_claim_marker(
    host: &mut ErasureExecutionHostV1,
    marker: &TerminalMarkerV1,
    max_events: u64,
) -> Result<(), WriteRefusalV1> {
    append_terminal_marker(host, marker, max_events)
        .map(drop)
        .map_err(marker_refusal)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
