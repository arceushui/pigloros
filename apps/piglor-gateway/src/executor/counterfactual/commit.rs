//! The commit command of a counterfactual Fork or Ensemble request.
//!
//! One call runs inside one store command: it looks the claim key up again,
//! admits the inputs, derives the member plans, checks the quotas, opens the
//! host Timeline and the actor root, and appends the content Event and then
//! the claim. A retry that finds the claim appends nothing; its caller still
//! re-checks both consents before it answers.

mod plan;
pub mod replay;
pub mod sources;
mod values;

pub use plan::{
    build_content, pinned_authority, request_entity, AdmittedInputsV1, CommitRequestV1,
    StoredContentV1,
};
pub(super) use plan::{horizon_of, replay_claim_of, MemberPlanner};
pub use sources::{
    load_commit_sources, load_room_sources, CommitSourcesErrorV1, CommitSourcesV1,
    RoomSourcesErrorV1, RoomSourcesV1,
};
pub(super) use values::load_claim_content;
pub use values::{GatewayInterventionValuesV1, InterventionValuesErrorV1};

use std::{
    sync::{Mutex, MutexGuard, PoisonError, RwLock},
    time::Instant,
};

use pos_core::{
    counterfactual_requests_timeline,
    store::{EventReadBounds, SeqRange},
    CanonicalBytes, ConsentAuthorityErrorV1, EntityId, ErasureHostErrorV1, Event, EventDraft,
    EventId, Kind, TimelineId,
};
use pos_runtime::{ConsentSnapshotReadErrorV1, ErasureExecutionHostV1};
use ulid::Ulid;

use super::{
    host::{open_requests_timeline, scan_requests, RequestsErrorV1, REQUEST_EVENT_TYPE},
    quota::{CounterfactualQuotaV1, QuotaRefusalV1},
    rebuild::HostClassificationV1,
    records::{
        ClaimRecordV1, ConsentRefsV1, CounterfactualKindV1, EventRefV1, RecordErrorV1,
        MAX_CONTENT_BYTES,
    },
    timelines::CounterfactualTimelinesV1,
};
use crate::host_timelines::ResultsRootsV1;

/// The reserved Event type of a request content record.
pub const CONTENT_EVENT_TYPE: &str = "gateway.counterfactual.request-content.v1";
/// The reserved Event type of a re-issue dispatch record, the longest on an actor root.
pub const REISSUE_DISPATCH_EVENT_TYPE: &str = "gateway.counterfactual.reissue-dispatch.v1";
/// The name an actor's results root is created with.
pub const ACTOR_ROOT_NAME: &str = "counterfactual-results";

/// Why a commit did not answer with a claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitErrorV1 {
    /// The claim key names another request.
    IdempotencyConflict,
    /// An input or the stored content is erased.
    Deleted,
    /// The preview, room or parent cut is not one the requester may use.
    NotFound,
    /// A request field is out of bounds, or the request and room give no admissible plan.
    Rejected,
    /// A quota or ceiling refused the request.
    Quota(QuotaRefusalV1),
    /// A record cannot be encoded.
    Record(RecordErrorV1),
    /// A stored record or a host answer is not what the commit requires.
    Internal,
    /// The host refused or failed a command.
    Host(ErasureHostErrorV1),
    /// The consent read authority refused a fenced read.
    Authority(ConsentAuthorityErrorV1),
}

impl From<ErasureHostErrorV1> for CommitErrorV1 {
    fn from(error: ErasureHostErrorV1) -> Self {
        if error == ErasureHostErrorV1::AccessFrozen {
            Self::Deleted
        } else {
            Self::Host(error)
        }
    }
}

impl From<RequestsErrorV1> for CommitErrorV1 {
    fn from(error: RequestsErrorV1) -> Self {
        match error {
            RequestsErrorV1::Host(error)
            | RequestsErrorV1::Read(
                ConsentSnapshotReadErrorV1::Host(error) | ConsentSnapshotReadErrorV1::Read(error),
            ) => error.into(),
            RequestsErrorV1::Read(ConsentSnapshotReadErrorV1::Authority(error)) => {
                Self::Authority(error)
            }
            _ => Self::Internal,
        }
    }
}

impl From<ConsentSnapshotReadErrorV1<ErasureHostErrorV1>> for CommitErrorV1 {
    fn from(error: ConsentSnapshotReadErrorV1<ErasureHostErrorV1>) -> Self {
        RequestsErrorV1::from(error).into()
    }
}

/// The host reads that re-validate a fresh request inside the commit.
pub trait CommitInputsV1 {
    /// Re-validate the preview, room, parent cut and Interventions.
    ///
    /// # Errors
    /// The refusal of the admission step that fails.
    fn admit(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        request: &CommitRequestV1,
    ) -> Result<AdmittedInputsV1, CommitErrorV1>;
}

/// The acting Principal, its pinned consent decision and the claim key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequesterV1 {
    /// The raw Principal identifier.
    pub principal_id: [u8; 16],
    /// The acting entity.
    pub actor: Ulid,
    /// The consent Timeline position of the admission decision.
    pub consent_epoch: u64,
    /// The digest of the admission decision.
    pub consent_decision_digest: [u8; 32],
    /// The room consent and the grant consent.
    pub consent_refs: ConsentRefsV1,
    /// The raw `Idempotency-Key` bytes.
    pub idempotency_key: Vec<u8>,
}

/// One commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitCommandV1 {
    /// Who asks.
    pub requester: RequesterV1,
    /// What is asked.
    pub request: CommitRequestV1,
    /// The quota clock reading.
    pub now: Instant,
}

/// The store ceilings a commit runs under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitLimitsV1 {
    /// The most client root Timelines.
    pub max_roots: usize,
    /// The host-owned roots the root ceiling leaves out.
    pub host_roots: Vec<TimelineId>,
    /// The most Events on an actor root.
    pub actor_root_events: u64,
    /// The most Events on the host requests Timeline.
    pub requests_events: u64,
}

/// The in-memory state a commit updates.
///
/// A commit locks each for one step only, never across a store call: client
/// routes take the same locks while it runs.
#[derive(Debug)]
pub struct CommitStateV1<'a> {
    /// The quota ledger.
    pub quota: &'a Mutex<CounterfactualQuotaV1>,
    /// The set of counterfactual Timelines.
    pub timelines: &'a RwLock<CounterfactualTimelinesV1>,
}

impl CommitStateV1<'_> {
    /// The ledger, locked until the guard is dropped.
    fn quota(&self) -> MutexGuard<'_, CounterfactualQuotaV1> {
        self.quota.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The claim a commit answers with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedClaimV1 {
    /// The claim Event, the Fork or Ensemble identifier.
    pub claim_event_id: Ulid,
    /// The claim record.
    pub claim: ClaimRecordV1,
    /// The content record the claim names.
    pub content: StoredContentV1,
    /// Whether the claim was committed before this call.
    pub retried: bool,
}

/// Whether [`commit_request`] would append for `command`: no claim has its key
/// and the request passes the admission, derivation and quota steps.
///
/// Nothing is written. The commit makes the same checks again and gives the
/// answer, so a check that fails here is `false`.
pub(super) fn commit_appends(
    host: &mut ErasureExecutionHostV1,
    inputs: &mut impl CommitInputsV1,
    state: &CommitStateV1<'_>,
    limits: &CommitLimitsV1,
    command: &CommitCommandV1,
) -> bool {
    let entity = claim_entity(command);
    lookup_claim(host, state, entity, &command.request, command.now)
        .and_then(|claimed| {
            if claimed.is_some() {
                return Ok(false);
            }
            current_root(host, command.requester.actor).and_then(|current| {
                derive_request(host, inputs, command, entity, current)
                    .and_then(|_| check_reservation(host, state, limits, command, current))
                    .map(|_| true)
            })
        })
        .unwrap_or(false)
}

/// The entity of the claim key of `command`.
fn claim_entity(command: &CommitCommandV1) -> EntityId {
    let requester = &command.requester;
    request_entity(
        command.request.kind(),
        requester.principal_id,
        requester.actor,
        &requester.idempotency_key,
    )
}

/// Commit one request, or answer the claim its key already has.
///
/// # Errors
/// The [`CommitErrorV1`] of the first step that fails. Nothing is appended
/// unless the request passes the admission, derivation and quota steps.
pub fn commit_request(
    host: &mut ErasureExecutionHostV1,
    inputs: &mut impl CommitInputsV1,
    state: &CommitStateV1<'_>,
    limits: &CommitLimitsV1,
    command: &CommitCommandV1,
) -> Result<CommittedClaimV1, CommitErrorV1> {
    let entity = claim_entity(command);
    lookup_claim(host, state, entity, &command.request, command.now)?.map_or_else(
        || commit_fresh(host, inputs, state, limits, command, entity),
        Ok,
    )
}

fn internal<E>(_: E) -> CommitErrorV1 {
    CommitErrorV1::Internal
}

/// Every Event of an actor's results root, read within the root's bounds in one fenced read.
pub(super) fn read_actor_root(
    host: &mut ErasureExecutionHostV1,
    root: TimelineId,
) -> Result<Vec<Event>, ConsentSnapshotReadErrorV1<ErasureHostErrorV1>> {
    let bounds = EventReadBounds::new(
        MAX_CONTENT_BYTES,
        REISSUE_DISPATCH_EVENT_TYPE.len(),
        0,
        usize::MAX,
    );
    host.read_fenced(|reads| reads.read_bounded(root, SeqRange::all(), bounds))
}

/// Count a stored claim the ledger missed after an append that persisted but errored.
fn count_stored(
    quota: &mut CounterfactualQuotaV1,
    events: &[Event],
    claim_event_id: Ulid,
    claim: &ClaimRecordV1,
    now: Instant,
) {
    quota.admit_claim(
        claim_event_id,
        claim.principal_id,
        claim.actor_entity_id,
        claim.member_count,
        now,
    );
    if HostClassificationV1::of(events)
        .marker_of(claim_event_id)
        .is_some()
    {
        quota.claim_ended(claim_event_id);
    }
}

/// The claim Event of a claim key.
fn claim_of(events: &[Event], entity: EntityId) -> Option<&Event> {
    events
        .iter()
        .find(|event| event.event_type.as_str() == REQUEST_EVENT_TYPE && event.entity == entity)
}

/// The digest a stored claim of `request` holds.
///
/// An ensemble of one member has no canonical form, so no claim is for it.
fn retried_digest(request: &CommitRequestV1) -> Result<[u8; 32], CommitErrorV1> {
    if matches!(request, CommitRequestV1::Ensemble(ensemble) if ensemble.forks.len() < 2) {
        return Err(CommitErrorV1::IdempotencyConflict);
    }
    request.request_digest().map_err(CommitErrorV1::Record)
}

/// The stored claim of `event` with its content, when it is for `request`.
fn matched_claim(
    host: &mut ErasureExecutionHostV1,
    event: &Event,
    claim: ClaimRecordV1,
    request: &CommitRequestV1,
) -> Result<CommittedClaimV1, CommitErrorV1> {
    let content = stored_content(host, event.entity, &claim)?;
    let digest = retried_digest(request)?;
    if content.request_digest() != digest {
        return Err(CommitErrorV1::IdempotencyConflict);
    }
    Ok(CommittedClaimV1 {
        claim_event_id: event.id.inner(),
        claim,
        content,
        retried: true,
    })
}

/// The claim the claim key `entity` already has, if any, when it is for
/// `request`. A stored claim the ledger misses is counted.
///
/// # Errors
/// [`CommitErrorV1::Deleted`] when its content is erased,
/// [`CommitErrorV1::IdempotencyConflict`] when it is for another request, and
/// the causes of a failed read.
pub fn lookup_claim(
    host: &mut ErasureExecutionHostV1,
    state: &CommitStateV1<'_>,
    entity: EntityId,
    request: &CommitRequestV1,
    now: Instant,
) -> Result<Option<CommittedClaimV1>, CommitErrorV1> {
    let scan = scan_requests(host)?;
    claim_of(&scan.events, entity)
        .map(|event| {
            ClaimRecordV1::from_payload(event.payload.as_slice())
                .map_err(internal)
                .and_then(|claim| {
                    let id = event.id.inner();
                    count_stored(&mut state.quota(), &scan.events, id, &claim, now);
                    matched_claim(host, event, claim, request)
                })
        })
        .transpose()
}

/// The Timeline a claim names for its content, or none when it is no results
/// root of the claim's own actor.
fn content_root(
    host: &mut ErasureExecutionHostV1,
    claim: &ClaimRecordV1,
) -> Result<Option<TimelineId>, ErasureHostErrorV1> {
    let actor = EntityId::from_ulid(claim.actor_entity_id);
    let named = TimelineId::from_ulid(claim.request_content_ref.timeline_id);
    ResultsRootsV1::of_host(host).map(|roots| roots.is_results_root(actor, named).then_some(named))
}

/// The content record of an Event that is a content Event of the claim's entity.
fn bound_content(
    kind: CounterfactualKindV1,
    entity: EntityId,
    event: &Event,
) -> Result<StoredContentV1, CommitErrorV1> {
    (event.event_type.as_str() == CONTENT_EVENT_TYPE && event.entity == entity)
        .then_some(event.payload.as_slice())
        .and_then(|payload| StoredContentV1::from_payload(kind, payload).ok())
        .ok_or(CommitErrorV1::Internal)
}

/// The Event the claim's content reference names on `root`, if it is there.
fn read_content_event(
    host: &mut ErasureExecutionHostV1,
    root: TimelineId,
    claim: &ClaimRecordV1,
) -> Result<Option<Event>, ConsentSnapshotReadErrorV1<ErasureHostErrorV1>> {
    let id = EventId::from_ulid(claim.request_content_ref.event_id);
    host.read_fenced(|reads| reads.event_by_id(root, id))
}

pub(super) fn stored_content(
    host: &mut ErasureExecutionHostV1,
    entity: EntityId,
    claim: &ClaimRecordV1,
) -> Result<StoredContentV1, CommitErrorV1> {
    let root = content_root(host, claim)
        .map_err(CommitErrorV1::from)
        .and_then(|root| root.ok_or(CommitErrorV1::Internal))?;
    read_content_event(host, root, claim)?
        .ok_or(CommitErrorV1::Internal)
        .and_then(|event| bound_content(claim.kind, entity, &event))
}

/// The actor root as the commit finds it, loaded whole by every fresh commit.
struct ActorRoot {
    id: TimelineId,
    recorded: bool,
    events: Vec<Event>,
}

/// The results root that the actor's current key epoch writes to.
fn current_root(
    host: &mut ErasureExecutionHostV1,
    actor: Ulid,
) -> Result<TimelineId, CommitErrorV1> {
    ResultsRootsV1::of_host(host)
        .map(|roots| roots.current(EntityId::from_ulid(actor)))
        .map_err(CommitErrorV1::from)
}

fn actor_root(
    host: &mut ErasureExecutionHostV1,
    id: TimelineId,
) -> Result<ActorRoot, CommitErrorV1> {
    host.command_sender()
        .and_then(|mut commands| commands.records_timeline(id))
        .map_err(CommitErrorV1::from)
        .and_then(|recorded| {
            let events = if recorded {
                read_actor_root(host, id).map_err(CommitErrorV1::from)
            } else {
                Ok(Vec::new())
            };
            events.map(|events| ActorRoot {
                id,
                recorded,
                events,
            })
        })
}

fn root_slot_free(
    host: &mut ErasureExecutionHostV1,
    root: &ActorRoot,
    limits: &CommitLimitsV1,
) -> Result<bool, CommitErrorV1> {
    if root.recorded {
        return Ok(true);
    }
    host.read_fenced(|reads| {
        reads.client_root_timeline_count_bounded(limits.max_roots, &limits.host_roots)
    })
    .map(|roots| roots < limits.max_roots)
    .map_err(CommitErrorV1::from)
}

/// Whose members a commit adds, and when.
#[derive(Clone, Copy)]
struct RequestedMembers {
    principal: Ulid,
    actor: Ulid,
    members: u8,
    now: Instant,
}

fn check_quota(
    host: &mut ErasureExecutionHostV1,
    quota: &CounterfactualQuotaV1,
    root: &ActorRoot,
    limits: &CommitLimitsV1,
    command: &CommitCommandV1,
) -> Result<(), CommitErrorV1> {
    let requested = RequestedMembers {
        principal: Ulid::from_bytes(command.requester.principal_id),
        actor: command.requester.actor,
        members: command.request.member_count(),
        now: command.now,
    };
    check_members(host, quota, root, limits, requested)
}

fn check_members(
    host: &mut ErasureExecutionHostV1,
    quota: &CounterfactualQuotaV1,
    root: &ActorRoot,
    limits: &CommitLimitsV1,
    requested: RequestedMembers,
) -> Result<(), CommitErrorV1> {
    let used = u64::try_from(root.events.len()).unwrap_or(u64::MAX);
    let mut slot = Ok(true);
    let checked = quota.check_commit(
        requested.principal,
        requested.actor,
        requested.members,
        limits.actor_root_events.saturating_sub(used),
        requested.now,
        || {
            slot = root_slot_free(host, root, limits);
            slot == Ok(true)
        },
    );
    slot.and_then(|_| checked.map_err(CommitErrorV1::Quota))
}

fn open_timelines(
    host: &mut ErasureExecutionHostV1,
    root: &ActorRoot,
    actor: Ulid,
) -> Result<(), CommitErrorV1> {
    open_requests_timeline(host)?;
    if root.recorded {
        return Ok(());
    }
    host.command_sender()
        .and_then(|mut commands| {
            commands.create_owned_root_with_id(root.id, ACTOR_ROOT_NAME, EntityId::from_ulid(actor))
        })
        .map(drop)
        .map_err(CommitErrorV1::from)
}

fn append(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    (entity, event_type, payload): (EntityId, &str, Vec<u8>),
    max_events: u64,
) -> Result<Ulid, CommitErrorV1> {
    let draft = EventDraft::new(
        entity,
        Kind::new(event_type),
        CanonicalBytes::from_vec(payload),
    );
    host.command_sender()
        .and_then(|mut commands| {
            commands.append_bounded(timeline, std::slice::from_ref(&draft), max_events)
        })
        .map_err(CommitErrorV1::from)?
        .and_then(|events| events.into_iter().next())
        .map(|event| event.id.inner())
        .ok_or(CommitErrorV1::Internal)
}

/// The content Event of an earlier, unfinished commit with exactly these bytes, or a new one.
fn content_event(
    host: &mut ErasureExecutionHostV1,
    root: &ActorRoot,
    entity: EntityId,
    payload: Vec<u8>,
    max_events: u64,
) -> Result<Ulid, CommitErrorV1> {
    let reusable = root.events.iter().rev().find(|event| {
        event.event_type.as_str() == CONTENT_EVENT_TYPE
            && event.entity == entity
            && event.payload.as_slice() == payload
    });
    reusable.map_or_else(
        || {
            append(
                host,
                root.id,
                (entity, CONTENT_EVENT_TYPE, payload),
                max_events,
            )
        },
        |event| Ok(event.id.inner()),
    )
}

fn claim_record(
    command: &CommitCommandV1,
    inputs: AdmittedInputsV1,
    content_ref: EventRefV1,
) -> ClaimRecordV1 {
    let requester = &command.requester;
    let request = &command.request;
    ClaimRecordV1 {
        kind: request.kind(),
        principal_id: Ulid::from_bytes(requester.principal_id),
        actor_entity_id: requester.actor,
        preview_id: request.preview_id(),
        scenario_room: inputs.room,
        parent_cut: request.parent_cut().clone(),
        horizon_ticks: request.horizon_ticks(),
        profile_id: request.profile_id().to_owned(),
        profile_digest: inputs.profile_digest,
        trust_policy_digest: inputs.bindings.trust_policy.snapshot_digest,
        consent_refs: requester.consent_refs.clone(),
        member_count: request.member_count(),
        request_content_ref: content_ref,
        mode_profile_digest: inputs.mode_profile_digest,
    }
}

fn append_claim(
    host: &mut ErasureExecutionHostV1,
    entity: EntityId,
    claim: &ClaimRecordV1,
    max_events: u64,
) -> Result<Ulid, CommitErrorV1> {
    claim
        .to_payload()
        .map_err(CommitErrorV1::Record)
        .and_then(|payload| {
            append(
                host,
                counterfactual_requests_timeline(),
                (entity, REQUEST_EVENT_TYPE, payload),
                max_events,
            )
        })
}

/// A request that passed admission, derivation and encoding, with nothing written yet.
struct DerivedRequest {
    content: StoredContentV1,
    content_payload: Vec<u8>,
    /// Complete but for the content Event identifier.
    claim: ClaimRecordV1,
    entity: EntityId,
}

/// Derive the content and claim records and prove both encode.
fn derive_request(
    host: &mut ErasureExecutionHostV1,
    inputs: &mut impl CommitInputsV1,
    command: &CommitCommandV1,
    entity: EntityId,
    current: TimelineId,
) -> Result<DerivedRequest, CommitErrorV1> {
    let admitted = inputs.admit(host, &command.request)?;
    let content = build_content(&command.request, &command.requester, &admitted, entity)?;
    let unwritten = EventRefV1 {
        timeline_id: current.inner(),
        event_id: Ulid::nil(),
    };
    let claim = claim_record(command, admitted, unwritten);
    content
        .to_payload()
        .and_then(|content_payload| claim.to_payload().map(|_| content_payload))
        .map_err(CommitErrorV1::Record)
        .map(|content_payload| DerivedRequest {
            content,
            content_payload,
            claim,
            entity,
        })
}

/// The requester's results root, once the quotas admit the request.
fn check_reservation(
    host: &mut ErasureExecutionHostV1,
    state: &CommitStateV1<'_>,
    limits: &CommitLimitsV1,
    command: &CommitCommandV1,
    current: TimelineId,
) -> Result<ActorRoot, CommitErrorV1> {
    let root = actor_root(host, current)?;
    // A copy, so the ledger is not held across the root count. Commits run one
    // at a time and nothing else adds to the ledger, so it is never too lax.
    let ledger = state.quota().clone();
    check_quota(host, &ledger, &root, limits, command)?;
    Ok(root)
}

/// Check the quotas, then open the Timelines the appends go to.
fn reserve(
    host: &mut ErasureExecutionHostV1,
    state: &CommitStateV1<'_>,
    limits: &CommitLimitsV1,
    command: &CommitCommandV1,
    current: TimelineId,
) -> Result<ActorRoot, CommitErrorV1> {
    let actor = command.requester.actor;
    let root = check_reservation(host, state, limits, command, current)?;
    // Recorded before it is created, so no client ever sees the root and no lock
    // spans its creation.
    state
        .timelines
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .insert_root(root.id);
    open_timelines(host, &root, actor)?;
    Ok(root)
}

/// Append the content Event and then the claim.
fn record(
    host: &mut ErasureExecutionHostV1,
    root: &ActorRoot,
    limits: &CommitLimitsV1,
    derived: DerivedRequest,
) -> Result<CommittedClaimV1, CommitErrorV1> {
    let DerivedRequest {
        content,
        content_payload,
        mut claim,
        entity,
    } = derived;
    claim.request_content_ref.event_id = content_event(
        host,
        root,
        entity,
        content_payload,
        limits.actor_root_events,
    )?;
    append_claim(host, entity, &claim, limits.requests_events).map(|claim_event_id| {
        CommittedClaimV1 {
            claim_event_id,
            claim,
            content,
            retried: false,
        }
    })
}

fn commit_fresh(
    host: &mut ErasureExecutionHostV1,
    inputs: &mut impl CommitInputsV1,
    state: &CommitStateV1<'_>,
    limits: &CommitLimitsV1,
    command: &CommitCommandV1,
    entity: EntityId,
) -> Result<CommittedClaimV1, CommitErrorV1> {
    current_root(host, command.requester.actor).and_then(|current| {
        let derived = derive_request(host, inputs, command, entity, current)?;
        let root = reserve(host, state, limits, command, current)?;
        let committed = record(host, &root, limits, derived)?;
        state.quota().admit_claim(
            committed.claim_event_id,
            committed.claim.principal_id,
            committed.claim.actor_entity_id,
            committed.claim.member_count,
            command.now,
        );
        Ok(committed)
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
