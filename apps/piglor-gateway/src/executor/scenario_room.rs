//! The Scenario Room store command (#1398, parent #303).
//!
//! Each operation runs as one command on the store worker, so the head
//! check of a derive and its append are one serialized step. A room is one
//! root Timeline named `scenario-room/` (`ROOM_TIMELINE_PREFIX`) followed
//! by the room ID; each revision is one `room.revision.v1` Event whose
//! payload is the admitted ADR-041 descriptor, appended under its ADR-041
//! append identity (ADR-041 section 7).
//! A document a revision brings is one `room.document.v1` Event whose payload
//! is its exact bytes, appended in one commit with the revision, so no
//! document is stored without one.
//!
//! An `Idempotency-Key` is claimed on the host's request Timeline as one
//! Event whose entity is derived from the key and whose payload is the
//! request digest. Claims are looked up by that entity, not only by the
//! ADR-038 append identity, so they last as long as the Timeline (the
//! identity's retention, `APPEND_IDENTITY_RETENTION_MICROS`, does not end
//! them). A new room's ID is its claim's `EventId`, so a retry finds the
//! room, or the room Timeline an interrupted attempt left, by name.
//!
//! Everything that can refuse a request is checked before the claim commits:
//! the bound mode, the input, governance, the model resident members, a stale
//! or duplicate derive and the Timeline and Event ceilings. Only a host failure after the claim can
//! leave a claim without its revision; the retry then finishes it.

use std::{num::NonZeroU64, sync::Arc, time::Instant};

use pos_core::{
    store::{AppendIdentity, AppendIntent, AppendOrDuplicateOutcome, EventReadBounds, SeqRange},
    CanonicalBytes, CoreError, EntityId, ErasureHostErrorV1, ErasureReferenceV1, Event, EventDraft,
    EventId, Kind, Seq, Timeline, TimelineId,
};
use pos_plugin_agent::resident::{documents::MAX_DOCUMENT_BYTES, rules::ResidentAdmissionError};
use pos_runtime::{
    ErasureExecutionHostV1, ErasureReadSenderV1, RoomCorrelationIdV1, RoomDocumentKindV1,
    ScenarioRoomCatalogueV1, ScenarioRoomDescriptorV1, ScenarioRoomErrorV1, ScenarioRoomInputV1,
};
use tokio::sync::oneshot;

use crate::{mode_profile::GatewayModeProfileIdV1, scenario_room::revision_provenance_digest_v1};

use super::consent_read::{core_error, is_frozen, FencedReadErrorV1};
use super::{
    await_command_result, host_error_to_core, sender_timelines, CommandLifecycle, ExecutorState,
    ExecutorStore, StoreExecutor, StoreExecutorError, WorkerCommandV1,
};

mod residents;

use residents::{admit_residents, held_document};

/// The event type of one Scenario Room revision (ADR-041 section 1).
pub(crate) const ROOM_REVISION_EVENT_TYPE: &str = "room.revision.v1";
/// The event type of one document of a room.
pub(crate) const ROOM_DOCUMENT_EVENT_TYPE: &str = "room.document.v1";
/// The largest payload a room or request Timeline holds: a document, which a
/// descriptor and a claim are smaller than.
const MAX_ROOM_EVENT_BYTES: usize = MAX_DOCUMENT_BYTES;
/// The event type of one claimed `Idempotency-Key`.
pub(crate) const ROOM_REQUEST_EVENT_TYPE: &str = "room.request.v1";
/// The name prefix of a room's Timeline.
pub(crate) const ROOM_TIMELINE_PREFIX: &str = "scenario-room/";
/// The name of the host's Scenario Room request Timeline.
pub(crate) const ROOM_REQUESTS_TIMELINE: &str = "scenario-room-requests";

/// One claimed `Idempotency-Key`: the keyed digest that names it and the
/// digest of the request it was first used with.
#[derive(Debug)]
pub(crate) struct RoomClaimV1 {
    pub(crate) key: [u8; 32],
    pub(crate) request_digest: [u8; 32],
}

/// The document strings a write request carries, which are not part of its
/// descriptor.
#[derive(Clone, Debug, Default)]
pub(crate) struct RoomDocumentTextsV1([Option<String>; 4]);

impl RoomDocumentTextsV1 {
    /// The strings in the order of [`RoomDocumentKindV1::ALL`].
    pub(crate) const fn new(texts: [Option<String>; 4]) -> Self {
        Self(texts)
    }

    fn get(&self, kind: RoomDocumentKindV1) -> Option<&[u8]> {
        self.0[kind as usize].as_deref().map(str::as_bytes)
    }
}

/// One Scenario Room operation.
#[derive(Debug)]
pub(crate) enum RoomOperationV1 {
    Create {
        claim: RoomClaimV1,
        input: Box<ScenarioRoomInputV1>,
        documents: RoomDocumentTextsV1,
    },
    Derive {
        claim: RoomClaimV1,
        room_id: EntityId,
        parent_revision: u64,
        input: Box<ScenarioRoomInputV1>,
        documents: RoomDocumentTextsV1,
    },
    Read {
        room_id: EntityId,
        revision: u64,
    },
}

/// What the host admits a room against.
#[derive(Debug)]
pub(crate) struct RoomAdmissionV1 {
    /// The Plugins the deployment bundles.
    pub(crate) catalogue: ScenarioRoomCatalogueV1,
    /// The host's single-participant governance record, if provisioned.
    pub(crate) governance_record: Option<EntityId>,
    /// The owned-Event ceiling of every room and request Timeline.
    pub(crate) max_events: u64,
    /// The root-Timeline ceiling of the host.
    pub(crate) max_timelines: usize,
    /// The entity the decision admitted, who makes a new room and owns its
    /// Timeline; `None` on a composition that protects nothing.
    pub(crate) actor: Option<EntityId>,
    /// The host Timelines, which the root-Timeline ceiling leaves out.
    pub(crate) host_timelines: crate::host_timelines::HostTimelinesV1,
}

/// One stored revision and where it committed.
#[derive(Debug)]
pub(crate) struct StoredRoomRevisionV1 {
    pub(crate) descriptor: ScenarioRoomDescriptorV1,
    pub(crate) timeline: TimelineId,
    pub(crate) event_id: EventId,
    pub(crate) seq: Seq,
    pub(crate) generation: ErasureReferenceV1,
    /// The profile bound at the epoch the commit recorded, its digest and
    /// that epoch.
    pub(crate) produced_under: (GatewayModeProfileIdV1, [u8; 32], NonZeroU64),
}

/// The outcome of one room operation.
#[derive(Debug)]
pub(crate) enum RoomOutcomeV1 {
    /// The operation committed this revision.
    Committed(Box<StoredRoomRevisionV1>),
    /// The revision already existed: an exact retry, an ADR-041 section 7
    /// duplicate, or a read.
    Existing(Box<StoredRoomRevisionV1>),
}

/// The closed refusals of a room operation.
///
/// `Deleted` is a room whose content is gone: an erasure froze it, or the key
/// of its maker is not active. A room request answers it only to the maker.
#[derive(Debug)]
pub(crate) enum RoomStoreErrorV1 {
    /// The descriptor seam refused the input.
    Room(ScenarioRoomErrorV1),
    /// `governance_ref` names no governance record of the host.
    GovernanceUnknown,
    /// No such room, revision or parent revision.
    NotFound,
    /// The content of the room is gone.
    Deleted,
    /// The parent is not the head and the proposal is not its revision.
    StaleParent,
    /// The `Idempotency-Key` was used for a different request.
    IdempotencyConflict,
    /// The host reached its root-Timeline ceiling; this is permanent.
    TimelineCeiling,
    /// A room or the request Timeline reached its Event ceiling; this is
    /// permanent for that Timeline.
    EventCeiling,
    /// The commit's binding epoch or profile cannot be read.
    ModeUnavailable,
    /// The room's model resident members are refused.
    Resident(ResidentAdmissionError),
    /// A room with model residents needs the inference service, which cannot
    /// be reached.
    InferenceUnavailable,
    /// The store refused or failed the operation.
    Store(CoreError),
}

impl From<FencedReadErrorV1> for RoomStoreErrorV1 {
    fn from(error: FencedReadErrorV1) -> Self {
        Self::Store(core_error(error))
    }
}

impl From<ErasureHostErrorV1> for RoomStoreErrorV1 {
    fn from(error: ErasureHostErrorV1) -> Self {
        Self::Store(host_error_to_core(error))
    }
}

impl From<ScenarioRoomErrorV1> for RoomStoreErrorV1 {
    fn from(error: ScenarioRoomErrorV1) -> Self {
        Self::Room(error)
    }
}

impl From<ResidentAdmissionError> for RoomStoreErrorV1 {
    fn from(error: ResidentAdmissionError) -> Self {
        Self::Resident(error)
    }
}

type RoomResult<T> = Result<T, RoomStoreErrorV1>;

pub(super) struct ScenarioRoomCommandV1 {
    operation: RoomOperationV1,
    admission: RoomAdmissionV1,
    reply: oneshot::Sender<Result<RoomResult<RoomOutcomeV1>, StoreExecutorError>>,
}

impl WorkerCommandV1 for ScenarioRoomCommandV1 {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let result = match &mut state.store {
            ExecutorStore::Host(host, _) => {
                run_room_operation(host, self.operation, &self.admission)
            }
            #[cfg(test)]
            ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => Err(RoomStoreErrorV1::Store(
                CoreError::ErasureContainmentUnavailable,
            )),
        };
        drop(self.reply.send(Ok(result)));
    }

    fn expire_unrun(self: Box<Self>) {
        drop(self.reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}

/// The read of one document of one room revision.
struct RoomDocumentCommandV1 {
    room_id: EntityId,
    revision: u64,
    kind: RoomDocumentKindV1,
    actor: Option<EntityId>,
    reply: oneshot::Sender<Result<RoomResult<Vec<u8>>, StoreExecutorError>>,
}

impl WorkerCommandV1 for RoomDocumentCommandV1 {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let result = match &mut state.store {
            ExecutorStore::Host(host, _) => {
                room_document(host, self.room_id, self.revision, self.kind)
                    .map_err(|error| erased_answer(host, self.room_id, self.actor, error))
            }
            #[cfg(test)]
            ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => Err(RoomStoreErrorV1::Store(
                CoreError::ErasureContainmentUnavailable,
            )),
        };
        drop(self.reply.send(Ok(result)));
    }

    fn expire_unrun(self: Box<Self>) {
        drop(self.reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}

impl StoreExecutor {
    /// Read one document of one room revision on the store worker, for `actor`.
    pub(crate) async fn scenario_room_document(
        &self,
        room_id: EntityId,
        revision: u64,
        kind: RoomDocumentKindV1,
        actor: Option<EntityId>,
    ) -> Result<RoomResult<Vec<u8>>, StoreExecutorError> {
        submit!(self, |reply| super::Command::Action(Box::new(
            RoomDocumentCommandV1 {
                room_id,
                revision,
                kind,
                actor,
                reply
            }
        )))
    }

    /// Run one Scenario Room operation on the store worker.
    pub(crate) async fn scenario_room(
        &self,
        operation: RoomOperationV1,
        admission: RoomAdmissionV1,
    ) -> Result<RoomResult<RoomOutcomeV1>, StoreExecutorError> {
        submit!(self, |reply| super::Command::Action(Box::new(
            ScenarioRoomCommandV1 {
                operation,
                admission,
                reply
            }
        )))
    }
}

pub(super) fn run_room_operation(
    host: &mut ErasureExecutionHostV1,
    operation: RoomOperationV1,
    admission: &RoomAdmissionV1,
) -> RoomResult<RoomOutcomeV1> {
    match operation {
        RoomOperationV1::Create {
            claim,
            input,
            documents,
        } => require_mode(host)
            .and_then(|()| create_room(host, &claim, *input, &documents, admission)),
        RoomOperationV1::Derive {
            claim,
            room_id,
            parent_revision,
            input,
            documents,
        } => require_mode(host).and_then(|()| {
            let proposal = (*input, &documents);
            derive_room(host, &claim, room_id, parent_revision, proposal, admission)
        }),
        RoomOperationV1::Read { room_id, revision } => room_revisions(host, room_id)
            .and_then(|(timeline, revisions)| existing_at(host, timeline, &revisions, revision))
            .map_err(|error| erased_answer(host, room_id, admission.actor, error)),
    }
}

/// What a room request is told of `error`: a room whose content is gone is
/// deleted for its maker, and for anybody else no room.
fn erased_answer(
    host: &mut ErasureExecutionHostV1,
    room_id: EntityId,
    actor: Option<EntityId>,
    error: RoomStoreErrorV1,
) -> RoomStoreErrorV1 {
    if !matches!(error, RoomStoreErrorV1::Deleted) {
        return error;
    }
    match room_maker(host, room_id) {
        Ok(maker) if maker.is_some() && maker == actor => RoomStoreErrorV1::Deleted,
        Ok(_) => RoomStoreErrorV1::NotFound,
        Err(error) => error,
    }
}

/// The Timeline of `room_id`, also one that an erasure has frozen.
pub(super) fn recorded_room(
    host: &mut ErasureExecutionHostV1,
    room_id: EntityId,
) -> Result<Option<TimelineId>, FencedReadErrorV1> {
    let name = room_timeline_name(room_id);
    host.read_fenced(|reads| reads.timeline_ids_with_name_prefix(&name))
        .map(|timelines| timelines.first().copied())
}

/// The entity that owns the Timeline of `room_id`: its maker.
fn room_maker(
    host: &mut ErasureExecutionHostV1,
    room_id: EntityId,
) -> RoomResult<Option<EntityId>> {
    let maker = recorded_room(host, room_id).and_then(|timeline| {
        timeline.map_or(Ok(None), |timeline| {
            host.read_fenced(|reads| reads.recorded_timeline_owner(timeline))
        })
    });
    maker.map_err(RoomStoreErrorV1::from)
}

/// The store must be bound to a known GMP1 profile before anything commits,
/// so every revision can disclose the mode it was produced under.
fn require_mode(host: &mut ErasureExecutionHostV1) -> RoomResult<()> {
    host.gateway_mode_binding()
        .load_mode_binding()
        .ok()
        .flatten()
        .and_then(|record| {
            record
                .profile()
                .profile_id()
                .parse::<GatewayModeProfileIdV1>()
                .ok()
        })
        .map(|_| ())
        .ok_or(RoomStoreErrorV1::ModeUnavailable)
}

/// The existing revision `revision` of a room, counting from 1.
fn existing_at(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    revisions: &[Event],
    revision: u64,
) -> RoomResult<RoomOutcomeV1> {
    revision_at(revisions, revision)
        .ok_or(RoomStoreErrorV1::NotFound)
        .and_then(|event| stored(host, timeline, event))
        .map(|stored| RoomOutcomeV1::Existing(Box::new(stored)))
}

/// An admitted revision and the documents to store with it.
struct AdmittedRoomV1 {
    descriptor: ScenarioRoomDescriptorV1,
    documents: Vec<Vec<u8>>,
}

/// A new room admitted under `room_id`.
fn admit_room(
    room_id: EntityId,
    input: ScenarioRoomInputV1,
    documents: &RoomDocumentTextsV1,
    admission: &RoomAdmissionV1,
) -> RoomResult<AdmittedRoomV1> {
    let listed = input.model_residents.listed.is_some();
    RoomCorrelationIdV1::generate()
        .and_then(|correlation_id| {
            ScenarioRoomDescriptorV1::admit_first(
                room_id,
                correlation_id,
                input,
                &admission.catalogue,
            )
        })
        .map_err(RoomStoreErrorV1::from)
        .and_then(|descriptor| require_governance(descriptor, admission))
        .and_then(|descriptor| {
            admit_residents(&descriptor, listed, documents, &[]).map(|documents| AdmittedRoomV1 {
                descriptor,
                documents,
            })
        })
}

fn create_room(
    host: &mut ErasureExecutionHostV1,
    claim: &RoomClaimV1,
    input: ScenarioRoomInputV1,
    documents: &RoomDocumentTextsV1,
    admission: &RoomAdmissionV1,
) -> RoomResult<RoomOutcomeV1> {
    // Every refusal of the input is answered before the claim.
    admit_room(EntityId::new(), input.clone(), documents, admission)
        .and_then(|admitted| {
            claim_request(host, claim, admission, ClaimPlace::Requests, |host| {
                // The room's Timeline takes its documents and revision 1.
                require_event_headroom(admitted.documents.len(), admission)
                    .and_then(|()| require_root_headroom(host, admission))
            })
        })
        .and_then(|causation| {
            let room_id = EntityId::from_ulid(causation.inner());
            claimed_room(host, room_id, (input, documents), causation, admission)
                .map_err(|error| erased_answer(host, room_id, admission.actor, error))
        })
}

/// Revision 1 of the room of the claim `causation`, admitted and appended
/// unless it is already there.
fn claimed_room(
    host: &mut ErasureExecutionHostV1,
    room_id: EntityId,
    (input, documents): (ScenarioRoomInputV1, &RoomDocumentTextsV1),
    causation: EventId,
    admission: &RoomAdmissionV1,
) -> RoomResult<RoomOutcomeV1> {
    let name = room_timeline_name(room_id);
    find_root(host, &name).and_then(|existing| match existing {
        // The claim's room exists: an exact retry, or a retry of an attempt
        // the host interrupted after creating its Timeline.
        Some(timeline) => {
            read_room_events::<RoomStoreErrorV1>(host, timeline.id(), ROOM_REVISION_EVENT_TYPE)
                .and_then(|events| {
                    if events.is_empty() {
                        admit_room(room_id, input, documents, admission).and_then(|admitted| {
                            append_admitted(host, timeline.id(), &admitted, causation, admission)
                        })
                    } else {
                        existing_at(host, timeline.id(), &events, 1)
                    }
                })
        }
        None => absent_room::<RoomStoreErrorV1>(host, room_id)
            .and_then(|()| admit_room(room_id, input, documents, admission))
            .and_then(|admitted| {
                create_root(host, &name, admission.actor, admission).and_then(|timeline| {
                    append_admitted(host, timeline.id(), &admitted, causation, admission)
                })
            }),
    })
}

/// Refuse as deleted a room that has a Timeline nobody is shown: an erasure
/// froze it.
fn absent_room<E>(host: &mut ErasureExecutionHostV1, room_id: EntityId) -> Result<(), E>
where
    E: From<FencedReadErrorV1> + From<RoomStoreErrorV1>,
{
    recorded_room(host, room_id)
        .map_err(E::from)
        .and_then(|timeline| timeline.map_or(Ok(()), |_| Err(E::from(RoomStoreErrorV1::Deleted))))
}

/// The Events of `event_type` on a room's Timeline; a room whose content no
/// key opens any more is deleted.
fn read_room_events<E>(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    event_type: &str,
) -> Result<Vec<Event>, E>
where
    E: From<FencedReadErrorV1> + From<RoomStoreErrorV1>,
{
    let read = read_events::<FencedReadErrorV1>(host, timeline, event_type, MAX_ROOM_EVENT_BYTES);
    if is_frozen(&read) {
        return Err(E::from(RoomStoreErrorV1::Deleted));
    }
    read.map_err(E::from)
}

/// The Timelines of every room, those that an erasure has frozen included: what
/// an export leaves out by name.
pub(crate) fn room_timelines(
    reads: &mut ErasureReadSenderV1<'_>,
) -> Result<Vec<TimelineId>, ErasureHostErrorV1> {
    reads.timeline_ids_with_name_prefix(ROOM_TIMELINE_PREFIX)
}

fn room_timeline_name(room_id: EntityId) -> String {
    format!("{ROOM_TIMELINE_PREFIX}{room_id}")
}

fn derive_room(
    host: &mut ErasureExecutionHostV1,
    claim: &RoomClaimV1,
    room_id: EntityId,
    parent_revision: u64,
    (input, documents): (ScenarioRoomInputV1, &RoomDocumentTextsV1),
    admission: &RoomAdmissionV1,
) -> RoomResult<RoomOutcomeV1> {
    let listed = input.model_residents.listed.is_some();
    let (timeline, revisions) = room_revisions::<RoomStoreErrorV1>(host, room_id)
        .map_err(|error| erased_answer(host, room_id, admission.actor, error))?;
    let candidate = revision_at(&revisions, parent_revision)
        .ok_or(RoomStoreErrorV1::NotFound)
        .and_then(descriptor_of)
        .and_then(|parent| {
            parent
                .admit_next(input, &admission.catalogue)
                .map_err(RoomStoreErrorV1::from)
        })
        .and_then(|candidate| require_governance(candidate, admission))?;
    let held = read_room_events::<RoomStoreErrorV1>(host, timeline, ROOM_DOCUMENT_EVENT_TYPE)?;
    let admitted = AdmittedRoomV1 {
        documents: admit_residents(&candidate, listed, documents, &held)?,
        descriptor: candidate,
    };
    let next = parent_revision.saturating_add(1);
    match revision_at(&revisions, next) {
        // `parent_revision` is not the head: the ADR-041 section 7 duplicate
        // of the revision already derived from it (which an exact retry also
        // is), or a stale proposal. Neither claims the key.
        Some(derived) => descriptor_of(derived).and_then(|derived| {
            if derived.descriptor_hash() == admitted.descriptor.descriptor_hash() {
                existing_at(host, timeline, &revisions, next)
            } else {
                Err(RoomStoreErrorV1::StaleParent)
            }
        }),
        None => {
            let place = ClaimPlace::Room(timeline, admitted.documents.len());
            claim_request(host, claim, admission, place, |_| Ok(())).and_then(|causation| {
                append_admitted(host, timeline, &admitted, causation, admission)
            })
        }
    }
}

/// `governance_ref` must name the host's governance record (#303
/// decision 1a).
fn require_governance(
    descriptor: ScenarioRoomDescriptorV1,
    admission: &RoomAdmissionV1,
) -> RoomResult<ScenarioRoomDescriptorV1> {
    if admission.governance_record == Some(descriptor.input().governance_ref) {
        Ok(descriptor)
    } else {
        Err(RoomStoreErrorV1::GovernanceUnknown)
    }
}

/// Room for a new room's Timeline, and the request Timeline if it is not
/// there yet, under the host's root-Timeline ceiling.
fn require_root_headroom(
    host: &mut ErasureExecutionHostV1,
    admission: &RoomAdmissionV1,
) -> RoomResult<()> {
    find_root(host, ROOM_REQUESTS_TIMELINE)
        .and_then(|requests| {
            root_count(host, admission).map(|roots| roots + usize::from(requests.is_none()) + 1)
        })
        .and_then(|needed| {
            if needed <= admission.max_timelines {
                Ok(())
            } else {
                Err(RoomStoreErrorV1::TimelineCeiling)
            }
        })
}

fn require_event_headroom(owned: usize, admission: &RoomAdmissionV1) -> RoomResult<()> {
    if u64::try_from(owned).is_ok_and(|owned| owned < admission.max_events) {
        Ok(())
    } else {
        Err(RoomStoreErrorV1::EventCeiling)
    }
}

/// Where a claim is recorded: a room's creation claims on the host's
/// request Timeline, a derive on the room's own Timeline. Creations are
/// bounded by the root-Timeline ceiling, so the request Timeline never fills;
/// a room holds its derive claims next to its revisions and documents.
#[derive(Clone, Copy)]
enum ClaimPlace {
    Requests,
    /// A room's Timeline and the documents the derive adds to it.
    Room(TimelineId, usize),
}

impl ClaimPlace {
    /// The Events a new claim adds with what it is for: a creation's claim
    /// alone (its room has its own Timeline), a derive's claim, revision and
    /// documents.
    const fn events(self) -> usize {
        match self {
            Self::Requests => 1,
            Self::Room(_, documents) => documents + 2,
        }
    }
}

/// Claim `claim`'s key for its request and return the claim's `EventId`.
///
/// A key already claimed for the same request returns its claim (a retry);
/// for another request it is a conflict. A new claim commits only after the
/// Event ceiling and `headroom` admit what the request will create. The
/// lookup reads the claim Timeline once (the host has no entity index), so
/// it costs one read of at most `events_per_timeline` Events.
fn claim_request(
    host: &mut ErasureExecutionHostV1,
    claim: &RoomClaimV1,
    admission: &RoomAdmissionV1,
    place: ClaimPlace,
    headroom: impl FnOnce(&mut ErasureExecutionHostV1) -> RoomResult<()>,
) -> RoomResult<EventId> {
    // The claim acts as an entity named by its key, so claims stay apart.
    let mut entity = [0; 16];
    entity.copy_from_slice(&claim.key[..16]);
    let entity = EntityId::from_ulid(ulid::Ulid::from_bytes(entity));
    let located = match place {
        ClaimPlace::Requests => find_root(host, ROOM_REQUESTS_TIMELINE)
            .map(|requests| requests.map(|timeline| timeline.id())),
        ClaimPlace::Room(timeline, _) => Ok(Some(timeline)),
    };
    located
        .and_then(|timeline| {
            timeline
                .map_or(Ok(Vec::new()), |timeline| read_all(host, timeline))
                .map(|events| (timeline, events))
        })
        .and_then(|(timeline, events)| {
            let claimed = events.iter().find(|event| {
                event.event_type.as_str() == ROOM_REQUEST_EVENT_TYPE && event.entity == entity
            });
            match claimed {
                Some(claimed) => same_request(host, claimed, claim, admission, place),
                None => require_event_headroom(events.len() + place.events() - 1, admission)
                    .and_then(|()| headroom(host))
                    .and_then(|()| {
                        timeline.map_or_else(
                            || {
                                create_root(host, ROOM_REQUESTS_TIMELINE, None, admission)
                                    .map(|requests| requests.id())
                            },
                            Ok,
                        )
                    })
                    .and_then(|timeline| {
                        claim_payload(host, claim, admission.actor, place).and_then(|payload| {
                            let draft = EventDraft::new(
                                entity,
                                Kind::new(ROOM_REQUEST_EVENT_TYPE),
                                CanonicalBytes::from_vec(payload),
                            );
                            host.command_sender()
                                .and_then(|mut sender| {
                                    sender.append_bounded(
                                        timeline,
                                        std::slice::from_ref(&draft),
                                        admission.max_events,
                                    )
                                })
                                .map_err(RoomStoreErrorV1::from)
                        })
                    })
                    .and_then(|appended| {
                        appended
                            .and_then(|events| events.into_iter().next())
                            .map(|event| event.id)
                            .ok_or(RoomStoreErrorV1::EventCeiling)
                    }),
            }
        })
}

/// The payload of a new claim.
///
/// The request Timeline is not sealed and the plain digest of a request can be
/// guessed, so a creation's claim holds its maker's key epoch and the digest
/// keyed by that key. A derive's claim is on the room's own, sealed Timeline.
fn claim_payload(
    host: &mut ErasureExecutionHostV1,
    claim: &RoomClaimV1,
    actor: Option<EntityId>,
    place: ClaimPlace,
) -> RoomResult<Vec<u8>> {
    match (place, actor) {
        (ClaimPlace::Requests, Some(maker)) => {
            keyed_digest(host, maker, None, &claim.request_digest)
        }
        _ => Ok(claim.request_digest.to_vec()),
    }
}

/// The key epoch of `maker`, as 8 big-endian bytes, and `digest` keyed by the
/// key of `epoch`, or of their highest epoch without one.
fn keyed_digest(
    host: &mut ErasureExecutionHostV1,
    maker: EntityId,
    epoch: Option<u64>,
    digest: &[u8; 32],
) -> RoomResult<Vec<u8>> {
    host.room_request_mac(maker, epoch, digest)
        .map(|(epoch, keyed)| [epoch.to_be_bytes().as_slice(), &keyed].concat())
        .map_err(RoomStoreErrorV1::from)
}

/// The `EventId` of `claimed` when it was made for this request.
///
/// A creation's claim is compared under the maker's key of the epoch it
/// notes: the maker is who owns the claim's room, or the actor while there is
/// none yet. With that key gone nothing is compared.
fn same_request(
    host: &mut ErasureExecutionHostV1,
    claimed: &Event,
    claim: &RoomClaimV1,
    admission: &RoomAdmissionV1,
    place: ClaimPlace,
) -> RoomResult<EventId> {
    let stored = claimed.payload.as_slice();
    let expected = match (place, admission.actor) {
        (ClaimPlace::Requests, Some(actor)) => {
            let room_id = EntityId::from_ulid(claimed.id.inner());
            let epoch = stored.first_chunk().copied().unwrap_or_default();
            room_maker(host, room_id).and_then(|maker| {
                let maker = maker.unwrap_or(actor);
                keyed_digest(
                    host,
                    maker,
                    Some(u64::from_be_bytes(epoch)),
                    &claim.request_digest,
                )
                .map_err(|error| match error {
                    RoomStoreErrorV1::Store(CoreError::ErasureAccessFrozen) if maker == actor => {
                        RoomStoreErrorV1::Deleted
                    }
                    RoomStoreErrorV1::Store(CoreError::ErasureAccessFrozen) => {
                        RoomStoreErrorV1::NotFound
                    }
                    other => other,
                })
            })
        }
        _ => Ok(claim.request_digest.to_vec()),
    };
    expected.and_then(|expected| {
        (stored == expected.as_slice())
            .then_some(claimed.id)
            .ok_or(RoomStoreErrorV1::IdempotencyConflict)
    })
}

/// An append identity the worker already used: impossible while the worker
/// serializes every room operation and checks before it appends.
fn identity_reused() -> RoomStoreErrorV1 {
    RoomStoreErrorV1::Store(CoreError::Storage(
        "scenario room append identity already used".to_owned(),
    ))
}

/// Append one identified Event under the owned-Event ceiling.
fn append_identified(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    identity: AppendIdentity,
    draft: &EventDraft,
    admission: &RoomAdmissionV1,
) -> RoomResult<AppendOrDuplicateOutcome> {
    host.command_sender()
        .and_then(|mut sender| {
            sender.append_intent_or_duplicate_bounded(
                timeline,
                identity,
                AppendIntent::new(draft),
                admission.max_events,
            )
        })
        .map_err(RoomStoreErrorV1::from)
        .and_then(|outcome| outcome.ok_or(RoomStoreErrorV1::EventCeiling))
}

/// Append an admitted revision, with its documents in one commit where it
/// brings any.
fn append_admitted(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    admitted: &AdmittedRoomV1,
    causation: EventId,
    admission: &RoomAdmissionV1,
) -> RoomResult<RoomOutcomeV1> {
    let AdmittedRoomV1 {
        descriptor,
        documents,
    } = admitted;
    if documents.is_empty() {
        return append_revision(host, timeline, descriptor, causation, admission);
    }
    let drafts: Vec<EventDraft> = documents
        .iter()
        .map(|bytes| {
            let room_id = descriptor.room_id();
            room_draft(room_id, ROOM_DOCUMENT_EVENT_TYPE, bytes, causation)
        })
        .chain(std::iter::once(revision_draft(descriptor, causation)))
        .collect();
    host.command_sender()
        .and_then(|mut sender| sender.append_bounded(timeline, &drafts, admission.max_events))
        .map_err(RoomStoreErrorV1::from)
        .and_then(|appended| {
            appended
                .and_then(|events| events.into_iter().last())
                .ok_or(RoomStoreErrorV1::EventCeiling)
        })
        .and_then(|event| committed(host, timeline, &event))
}

/// A draft of one Event of the room `room_id`, caused by its request's claim.
fn room_draft(room_id: EntityId, kind: &str, payload: &[u8], causation: EventId) -> EventDraft {
    let mut draft = EventDraft::new(
        room_id,
        Kind::new(kind),
        CanonicalBytes::from_vec(payload.to_vec()),
    );
    draft.causation_id = Some(causation);
    draft
}

fn revision_draft(descriptor: &ScenarioRoomDescriptorV1, causation: EventId) -> EventDraft {
    room_draft(
        descriptor.room_id(),
        ROOM_REVISION_EVENT_TYPE,
        descriptor.payload(),
        causation,
    )
}

/// The outcome of the revision Event a request just committed.
fn committed(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    event: &Event,
) -> RoomResult<RoomOutcomeV1> {
    stored(host, timeline, event).map(|stored| RoomOutcomeV1::Committed(Box::new(stored)))
}

/// Append a revision under its append identity.
fn append_revision(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    descriptor: &ScenarioRoomDescriptorV1,
    causation: EventId,
    admission: &RoomAdmissionV1,
) -> RoomResult<RoomOutcomeV1> {
    let draft = revision_draft(descriptor, causation);
    append_identified(
        host,
        timeline,
        descriptor.append_identity(),
        &draft,
        admission,
    )
    .and_then(|outcome| match outcome {
        AppendOrDuplicateOutcome::Appended(event) => committed(host, timeline, &event),
        _ => Err(identity_reused()),
    })
}

/// The Timeline and revision Events of `room_id`, in revision order.
pub(super) fn room_revisions<E>(
    host: &mut ErasureExecutionHostV1,
    room_id: EntityId,
) -> Result<(TimelineId, Vec<Event>), E>
where
    E: From<FencedReadErrorV1> + From<RoomStoreErrorV1>,
{
    find_root(host, &room_timeline_name(room_id))
        .and_then(|timeline| {
            timeline.map_or_else(
                || {
                    absent_room::<E>(host, room_id)
                        .and_then(|()| Err(E::from(RoomStoreErrorV1::NotFound)))
                },
                |timeline| Ok(timeline.id()),
            )
        })
        .and_then(|timeline| {
            read_room_events(host, timeline, ROOM_REVISION_EVENT_TYPE)
                .map(|events| (timeline, events))
        })
}

/// The document of `kind` of revision `revision`, as its writer sent it.
fn room_document(
    host: &mut ErasureExecutionHostV1,
    room_id: EntityId,
    revision: u64,
    kind: RoomDocumentKindV1,
) -> RoomResult<Vec<u8>> {
    let (timeline, revisions) = room_revisions::<RoomStoreErrorV1>(host, room_id)?;
    let digest = revision_at(&revisions, revision)
        .ok_or(RoomStoreErrorV1::NotFound)
        .and_then(descriptor_of)
        .and_then(|descriptor| {
            let documents = descriptor.input().model_residents.documents;
            documents.get(kind).ok_or(RoomStoreErrorV1::NotFound)
        })?;
    read_room_events::<RoomStoreErrorV1>(host, timeline, ROOM_DOCUMENT_EVENT_TYPE).and_then(
        |held| {
            held_document(&held, digest)
                .map(<[u8]>::to_vec)
                .ok_or(RoomStoreErrorV1::NotFound)
        },
    )
}

/// Every Event of `event_type` on `timeline`, in Timeline Order.
fn read_events<E: From<FencedReadErrorV1>>(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    event_type: &str,
    payload_bytes: usize,
) -> Result<Vec<Event>, E> {
    let bounds = EventReadBounds::new(payload_bytes, event_type.len(), 0, usize::MAX);
    host.read_fenced(|sender| sender.read_bounded(timeline, SeqRange::all(), bounds))
        .map(|events| {
            events
                .into_iter()
                .filter(|event| event.event_type.as_str() == event_type)
                .collect()
        })
        .map_err(E::from)
}

/// Every Event of a room or the request Timeline: revisions, documents and
/// claims.
fn read_all(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> RoomResult<Vec<Event>> {
    let bounds = EventReadBounds::new(
        MAX_ROOM_EVENT_BYTES,
        ROOM_REVISION_EVENT_TYPE.len(),
        0,
        usize::MAX,
    );
    host.read_fenced(|sender| sender.read_bounded(timeline, SeqRange::all(), bounds))
        .map_err(RoomStoreErrorV1::from)
}

/// The Event of revision `revision`, counting from 1.
pub(super) fn revision_at(revisions: &[Event], revision: u64) -> Option<&Event> {
    usize::try_from(revision)
        .ok()
        .and_then(|revision| revision.checked_sub(1))
        .and_then(|index| revisions.get(index))
}

pub(super) fn descriptor_of(event: &Event) -> RoomResult<ScenarioRoomDescriptorV1> {
    ScenarioRoomDescriptorV1::from_payload(event.payload.as_slice()).map_err(RoomStoreErrorV1::from)
}

/// The descriptor of the revision of `room_id` whose `provenance.digest` is
/// `provenance`; an absent revision and another digest are both not found.
///
/// The error type is the caller's, so a failed read can keep the host's cause.
pub(crate) fn bound_revision<E>(
    host: &mut ErasureExecutionHostV1,
    room_id: EntityId,
    revision: u64,
    provenance: [u8; 32],
) -> Result<ScenarioRoomDescriptorV1, E>
where
    E: From<FencedReadErrorV1> + From<RoomStoreErrorV1>,
{
    let (_, revisions) = room_revisions::<E>(host, room_id)?;
    let event = revision_at(&revisions, revision).ok_or(RoomStoreErrorV1::NotFound)?;
    let descriptor = descriptor_of(event)?;
    let digest = revision_provenance_digest_v1(&descriptor.descriptor_hash(), event.id);
    (digest == blake3::Hash::from_bytes(provenance).to_hex().as_str())
        .then_some(descriptor)
        .ok_or_else(|| E::from(RoomStoreErrorV1::NotFound))
}

/// The erasure generation the Event at `seq` of `timeline` reads under.
fn event_generation(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    seq: Seq,
) -> RoomResult<ErasureReferenceV1> {
    let range = SeqRange {
        from: seq,
        to: Some(seq),
    };
    let bounds = EventReadBounds::new(MAX_ROOM_EVENT_BYTES, ROOM_REVISION_EVENT_TYPE.len(), 0, 1);
    host.read_fenced(|sender| sender.read_bounded_at_generation(timeline, range, bounds, None))
        .map(|(_, generation)| generation)
        .map_err(RoomStoreErrorV1::from)
}

/// A revision Event with its commit's cursor generation and the mode
/// binding it was produced under: the profile the binding history names for
/// the epoch the commit recorded.
fn stored(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    event: &Event,
) -> RoomResult<StoredRoomRevisionV1> {
    let generation = event_generation(host, timeline, event.seq);
    let binding = host.gateway_mode_binding();
    let produced_under = binding
        .load_commit_epoch(timeline, event.seq)
        .ok()
        .flatten()
        .and_then(|epoch| {
            binding
                .load_mode_binding_history()
                .ok()
                .and_then(|history| {
                    history
                        .into_iter()
                        .find(|entry| entry.record().binding_epoch() == epoch)
                        .and_then(|entry| {
                            let profile = entry.record().profile();
                            profile
                                .profile_id()
                                .parse::<GatewayModeProfileIdV1>()
                                .ok()
                                .map(|id| (id, profile.profile_digest(), epoch))
                        })
                })
        })
        .ok_or(RoomStoreErrorV1::ModeUnavailable);
    descriptor_of(event)
        .and_then(|descriptor| generation.map(|generation| (descriptor, generation)))
        .and_then(|(descriptor, generation)| {
            produced_under.map(|produced_under| StoredRoomRevisionV1 {
                descriptor,
                timeline,
                event_id: event.id,
                seq: event.seq,
                generation,
                produced_under,
            })
        })
}

fn host_timelines<E: From<FencedReadErrorV1>>(
    host: &mut ErasureExecutionHostV1,
) -> Result<Vec<Timeline>, E> {
    host.read_fenced(sender_timelines).map_err(E::from)
}

/// The root Timeline named `name`. The host has no name index, so this lists
/// its Timelines, at most the root-Timeline ceiling of them.
fn find_root<E: From<FencedReadErrorV1>>(
    host: &mut ErasureExecutionHostV1,
    name: &str,
) -> Result<Option<Timeline>, E> {
    host_timelines(host).map(|timelines| {
        timelines
            .into_iter()
            .find(|timeline| timeline.meta.name.as_deref() == Some(name))
    })
}

/// The client root Timelines of the host, at most one past its ceiling; the
/// host Timelines are not counted.
fn root_count(host: &mut ErasureExecutionHostV1, admission: &RoomAdmissionV1) -> RoomResult<usize> {
    host.read_fenced(|sender| {
        sender.client_root_timeline_count_bounded(
            admission.max_timelines,
            &admission.host_timelines.roots(),
        )
    })
    .map_err(RoomStoreErrorV1::from)
}

/// A new root Timeline under the host's ceiling, a room's one owned by its
/// maker and the request Timeline by nobody.
fn create_root(
    host: &mut ErasureExecutionHostV1,
    name: &str,
    owner: Option<EntityId>,
    admission: &RoomAdmissionV1,
) -> RoomResult<Timeline> {
    root_count(host, admission).and_then(|roots| {
        if roots < admission.max_timelines {
            host.command_sender()
                .and_then(|mut sender| match owner {
                    Some(owner) => sender.create_owned_timeline(name, owner),
                    None => sender.create_timeline(name),
                })
                .map_err(RoomStoreErrorV1::from)
        } else {
            Err(RoomStoreErrorV1::TimelineCeiling)
        }
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

#[cfg(all(test, target_os = "linux"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod consent_tests;
