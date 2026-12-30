//! The stored records of a Replay claim and the reads every step shares.

use pos_core::{
    CanonicalBytes, CoreError, EntityId, Event, EventDraft, EventId, Kind, Seq, TimelineId,
};
use pos_runtime::ErasureExecutionHostV1;
use ulid::Ulid;

use super::{
    claim_records::{read_refusal, refusal_of, RESULT_EVENT_TYPE},
    claim_run::WriteRefusalV1,
    commit::{read_actor_root, CONTENT_EVENT_TYPE},
    records::replay::{
        ReplayClaimRecordV1, ReplayContentV1, ReplayOutcomeV1, ReplayResultRecordV1,
    },
};
use crate::{
    executor::subject_export::{replay_export_claim, ReplayExportQueryV1},
    host_timelines::ResultsRootsV1,
    subject_export::SubjectExportFailureV1,
};

pub mod run;

/// A Replay claim as the host requests Timeline holds it.
#[derive(Clone, Debug)]
pub(crate) struct StoredReplayV1 {
    pub(crate) claim_event_id: Ulid,
    /// The claim Event's entity, which every record of the claim shares.
    pub(crate) entity: EntityId,
    pub(crate) seq: Seq,
    pub(crate) claim: ReplayClaimRecordV1,
    pub(crate) payload: Vec<u8>,
}

impl StoredReplayV1 {
    /// The claim of `event`, if it decodes as a Replay claim.
    pub(crate) fn of(event: &Event) -> Option<Self> {
        ReplayClaimRecordV1::from_payload(event.payload.as_slice())
            .ok()
            .map(|claim| Self {
                claim_event_id: event.id.inner(),
                entity: event.entity,
                seq: event.seq,
                claim,
                payload: event.payload.as_slice().to_vec(),
            })
    }

    /// The export the claim names, as its owner reads it.
    pub(crate) const fn export_query(&self) -> ReplayExportQueryV1 {
        ReplayExportQueryV1 {
            export_id: EventId::from_ulid(self.claim.export_id),
            principal_id: self.claim.principal_id.to_bytes(),
            actor: EntityId::from_ulid(self.claim.actor_entity_id),
        }
    }
}

/// The content record a Replay claim names among the Events of its root.
pub(crate) fn replay_content(
    events: &[Event],
    entity: EntityId,
    claim: &ReplayClaimRecordV1,
) -> Option<ReplayContentV1> {
    let id = EventId::from_ulid(claim.request_content_ref.event_id);
    events
        .iter()
        .find(|event| {
            event.id == id
                && event.entity == entity
                && event.event_type.as_str() == CONTENT_EVENT_TYPE
        })
        .and_then(|event| ReplayContentV1::from_payload(event.payload.as_slice()).ok())
        .filter(|content| content.agrees_with(claim))
}

/// A Replay's result record and its stored bytes.
pub(crate) type StoredResultV1 = (ReplayResultRecordV1, Vec<u8>);

/// The one result of a claim among the Events of its root; a record that does
/// not bind the claim, and a second one, are `Err`.
fn replay_result(
    events: &[Event],
    replay: &StoredReplayV1,
) -> Result<Option<StoredResultV1>, ()> {
    let cause = EventId::from_ulid(replay.claim_event_id);
    let mut found = events.iter().filter(|event| {
        event.event_type.as_str() == RESULT_EVENT_TYPE
            && (event.entity == replay.entity || event.causation_id == Some(cause))
    });
    let first = found.next();
    if found.next().is_some() {
        return Err(());
    }
    first.map_or(Ok(None), |event| {
        let bound = event.entity == replay.entity && event.causation_id == Some(cause);
        ReplayResultRecordV1::from_payload(event.payload.as_slice())
            .ok()
            .filter(|record| bound && record.claim_event_id == replay.claim_event_id)
            .map(|record| Some((record, event.payload.as_slice().to_vec())))
            .ok_or(())
    })
}

/// Why the records of a Replay claim do not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplayInputErrorV1 {
    /// An erasure reached the content or a source Timeline of the export.
    Erased,
    /// A record the claim depends on is corrupt or lost.
    Corrupt,
    /// The store did not answer.
    Read(WriteRefusalV1),
}

/// The content and, once it ended, the result of a Replay claim.
#[derive(Debug)]
pub(crate) struct ReplayRecordsV1 {
    pub(crate) content: ReplayContentV1,
    pub(crate) result: Option<StoredResultV1>,
}

const fn input_error(refusal: WriteRefusalV1) -> ReplayInputErrorV1 {
    match refusal {
        WriteRefusalV1::Erased => ReplayInputErrorV1::Erased,
        refusal => ReplayInputErrorV1::Read(refusal),
    }
}

/// The Events of the results root that the claim names, which must be one of
/// the claim's own actor.
fn replay_root_events(
    host: &mut ErasureExecutionHostV1,
    claim: &ReplayClaimRecordV1,
) -> Result<Vec<Event>, ReplayInputErrorV1> {
    let actor = EntityId::from_ulid(claim.actor_entity_id);
    let root = TimelineId::from_ulid(claim.request_content_ref.timeline_id);
    ResultsRootsV1::of_host(host)
        .map_err(|error| input_error(refusal_of(error)))
        .and_then(|roots| {
            roots
                .is_results_root(actor, root)
                .then_some(())
                .ok_or(ReplayInputErrorV1::Corrupt)
        })
        .and_then(|()| {
            read_actor_root(host, root).map_err(|error| input_error(read_refusal(error)))
        })
}

const fn export_error(failure: &SubjectExportFailureV1) -> ReplayInputErrorV1 {
    match failure {
        SubjectExportFailureV1::Store(CoreError::ErasureAccessFrozen) => ReplayInputErrorV1::Erased,
        SubjectExportFailureV1::Store(_) | SubjectExportFailureV1::Gateway(_) => {
            ReplayInputErrorV1::Read(WriteRefusalV1::Refused)
        }
        _ => ReplayInputErrorV1::Corrupt,
    }
}

/// Refuse a claim whose export had a Timeline available that an erasure has
/// reached since.
fn require_sources(
    host: &mut ErasureExecutionHostV1,
    replay: &StoredReplayV1,
) -> Result<(), ReplayInputErrorV1> {
    let sources = replay_export_claim(host, replay.export_query())
        .map_err(|failure| export_error(&failure))?
        .sources;
    sources.into_iter().try_for_each(|timeline| {
        host.read_fenced(|reads| reads.timeline(timeline))
            .map(drop)
            .map_err(|error| input_error(refusal_of(error)))
    })
}

/// The records of `replay`, once no erasure reached its inputs.
///
/// # Errors
/// The [`ReplayInputErrorV1`] of the first read that fails.
pub(crate) fn replay_records(
    host: &mut ErasureExecutionHostV1,
    replay: &StoredReplayV1,
) -> Result<ReplayRecordsV1, ReplayInputErrorV1> {
    let events = replay_root_events(host, &replay.claim)?;
    require_sources(host, replay)?;
    let content = replay_content(&events, replay.entity, &replay.claim);
    content
        .zip(replay_result(&events, replay).ok())
        .map(|(content, result)| ReplayRecordsV1 { content, result })
        .ok_or(ReplayInputErrorV1::Corrupt)
}

/// Append the result of `replay` to the results root its claim names.
///
/// `max_events` is the most Events that root may hold after the append.
///
/// # Errors
/// The refusal of the append; a record outside its bounds and a full root are
/// refused.
pub(crate) fn append_replay_result(
    host: &mut ErasureExecutionHostV1,
    replay: &StoredReplayV1,
    outcome: ReplayOutcomeV1,
    max_events: u64,
) -> Result<(), WriteRefusalV1> {
    let root = TimelineId::from_ulid(replay.claim.request_content_ref.timeline_id);
    let record = ReplayResultRecordV1 {
        claim_event_id: replay.claim_event_id,
        outcome,
    };
    record
        .to_payload()
        .map_err(|_| WriteRefusalV1::Refused)
        .and_then(|payload| {
            let mut draft = EventDraft::new(
                replay.entity,
                Kind::new(RESULT_EVENT_TYPE),
                CanonicalBytes::from_vec(payload),
            );
            draft.causation_id = Some(EventId::from_ulid(replay.claim_event_id));
            host.command_sender()
                .and_then(|mut commands| {
                    commands.append_bounded(root, std::slice::from_ref(&draft), max_events)
                })
                .map_err(refusal_of)
        })
        .and_then(|appended| appended.map(drop).ok_or(WriteRefusalV1::Refused))
}
