//! The read models of `getFork` and `getEnsemble`.
//!
//! Each function runs inside one store command and writes nothing. It finds the
//! requester's claim, checks the erasure of its inputs and derives every state
//! from the claim, its content Event, its member results and, for a member that
//! is still running, the committed generation of its Fork Timeline.
//!
//! No consent is checked here. A caller takes the claim from [`locate_claim`],
//! checks both of its consents, and only then reads the resource, so a revoked
//! consent is answered before anything is built.

use std::{collections::BTreeMap, num::NonZeroU64};

use pos_core::{
    counterfactual_requests_timeline, ConsentAuthorityErrorV1, CoreError,
    CounterfactualStoreErrorV1, EntityId, ErasureHostErrorV1, Event, EventId, Seq, TimelineId,
};
use pos_runtime::{
    counterfactual::request_plan::ForkProvenanceRecordV1, CounterfactualHostPortsV1,
    ErasureExecutionHostV1,
};
use ulid::Ulid;

use super::{
    claim_records::{claim_results, ClaimRefV1},
    commit::{read_actor_root, stored_content, CommitErrorV1, StoredContentV1},
    host::{scan_requests, REQUEST_EVENT_TYPE, TERMINAL_EVENT_TYPE},
    records::{
        is_replay_claim, ClaimRecordV1, ConditionV1, CounterfactualKindV1, FailureV1,
        ForkProvenanceV1, MemberResultV1, MemberStateV1, RequestedClaimV1, RoomRevisionRefV1,
        TerminalMarkerV1,
    },
    timelines::{actor_results_root, CounterfactualTimelinesV1},
    worker::ensemble_state,
};
use crate::{
    executor::scenario_room::{bound_revision, RoomStoreErrorV1},
    mode_profile::GatewayModeProfileIdV1,
};

/// The marker code of a claim whose inputs are erased.
const INPUT_DELETED: &str = "input-deleted";
/// The marker code of a claim ended by a corrupt or lost record.
const CORRUPT_ENDING: &str = "internal-safe-failure";

/// One read of a Fork or an Ensemble by its requester.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CounterfactualReadQueryV1 {
    /// The claim Event, the Fork or Ensemble identifier.
    pub claim_event_id: Ulid,
    /// The requesting Principal.
    pub principal_id: Ulid,
    /// The acting entity.
    pub actor: Ulid,
}

/// Why a read did not answer with the resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterfactualReadErrorV1 {
    /// The requester has no claim of the kind asked under this identifier.
    NotFound,
    /// The subject erased an input or a Fork Timeline of the claim.
    Deleted,
    /// A record the claim depends on is corrupt or lost.
    Corrupt,
    /// The host refused or failed a read.
    Host(ErasureHostErrorV1),
    /// The consent authority refused a fenced read.
    Authority(ConsentAuthorityErrorV1),
    /// The counterfactual store did not answer.
    Store(CounterfactualStoreErrorV1),
}

/// The reads shared with the commit answer the same causes; anything else they
/// report is a record that does not read as it was written.
impl From<CommitErrorV1> for CounterfactualReadErrorV1 {
    fn from(error: CommitErrorV1) -> Self {
        match error {
            CommitErrorV1::Deleted => Self::Deleted,
            CommitErrorV1::Host(error) => Self::Host(error),
            CommitErrorV1::Authority(error) => Self::Authority(error),
            _ => Self::Corrupt,
        }
    }
}

/// The derived state of a Fork, of an Ensemble member or of an Ensemble.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleV1 {
    /// No Fork Timeline exists yet.
    Admitted,
    /// The run has not finished.
    Forking,
    /// The run completed.
    Complete,
    /// A generation committed and the run stopped.
    Incomplete,
    /// The run stopped before any generation committed.
    Failed,
}

impl LifecycleV1 {
    /// The served text of the state.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Forking => "forking",
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
            Self::Failed => "failed",
        }
    }
}

impl From<MemberStateV1> for LifecycleV1 {
    fn from(state: MemberStateV1) -> Self {
        match state {
            MemberStateV1::Complete => Self::Complete,
            MemberStateV1::Incomplete => Self::Incomplete,
            MemberStateV1::Failed => Self::Failed,
        }
    }
}

/// The execution-mode binding the claim was committed under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimModeProfileV1 {
    /// The bound execution-mode profile.
    pub profile: GatewayModeProfileIdV1,
    /// Its digest, equal to the one the claim records.
    pub digest: [u8; 32],
    /// The binding epoch the claim's commit recorded.
    pub binding_epoch: NonZeroU64,
}

/// What a Fork and an Ensemble read alike.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CounterfactualResourceV1 {
    /// The Fork or Ensemble identifier.
    pub claim_event_id: Ulid,
    /// The claim record: the preview, parent cut, horizon and profile.
    pub claim: ClaimRecordV1,
    /// The binding the claim's commit evidence records.
    pub mode_profile: ClaimModeProfileV1,
    /// The weakest replay claim of the members.
    pub replay_claim: RequestedClaimV1,
}

/// The members a Fork and every Ensemble Fork share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkMemberViewV1 {
    /// The requested label.
    pub label: String,
    /// The derived state.
    pub state: LifecycleV1,
    /// The Fork Timeline, once it exists.
    pub timeline_id: Option<Ulid>,
    /// The committed Fork generation.
    pub fork_generation: Option<u64>,
    /// The suffix digest of a completed member.
    pub suffix_digest: Option<[u8; 32]>,
    /// The last committed Tick of the generation.
    pub recomputed_through_tick: Option<u64>,
    /// The failure of an incomplete or failed member.
    pub failure: Option<FailureV1>,
}

/// One Fork as `getFork` reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkViewV1 {
    /// The shared resource values.
    pub resource: CounterfactualResourceV1,
    /// The Fork's one member.
    pub member: ForkMemberViewV1,
    /// The bound Scenario Room's correlation ID.
    pub correlation_id: [u8; 16],
    /// The Fork provenance digest, once the member's result records it.
    pub provenance_digest: Option<[u8; 32]>,
}

/// One Fork of an Ensemble, whose ordinal is its position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnsembleForkViewV1 {
    /// The declared condition.
    pub condition: ConditionV1,
    /// The members shared with a Fork.
    pub member: ForkMemberViewV1,
}

/// One Ensemble as `getEnsemble` reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnsembleViewV1 {
    /// The shared resource values.
    pub resource: CounterfactualResourceV1,
    /// The state derived from the Forks.
    pub state: LifecycleV1,
    /// The Forks in ordinal order.
    pub forks: Vec<EnsembleForkViewV1>,
}

/// A claim of the requester whose inputs are not erased.
///
/// The marker and the content record are judged only when the resource is
/// built, after the consent check.
struct LocatedV1 {
    record: ClaimRecordV1,
    entity: EntityId,
    seq: Seq,
    marker: Result<Option<String>, CounterfactualReadErrorV1>,
    content: Result<StoredContentV1, CommitErrorV1>,
}

/// What the content record says of one member.
struct ContentMemberV1 {
    label: String,
    condition: ConditionV1,
    plan_digest: [u8; 32],
}

/// What the content record says of the request.
struct ContentV1 {
    requested: RequestedClaimV1,
    members: Vec<ContentMemberV1>,
}

/// One member as derived, with what only its resource kind serves.
struct MemberV1 {
    condition: ConditionV1,
    plan_digest: [u8; 32],
    replay_claim: RequestedClaimV1,
    provenance: Option<ForkProvenanceV1>,
    /// The state of the member's result, once it has one.
    ended: Option<MemberStateV1>,
    view: ForkMemberViewV1,
}

struct ReadV1 {
    resource: CounterfactualResourceV1,
    members: Vec<MemberV1>,
}

fn decoded_claim(payload: &[u8]) -> Result<ClaimRecordV1, CounterfactualReadErrorV1> {
    ClaimRecordV1::from_payload(payload).map_err(|_| {
        if is_replay_claim(payload) {
            CounterfactualReadErrorV1::NotFound
        } else {
            CounterfactualReadErrorV1::Corrupt
        }
    })
}

/// The claim Event the query names, when its requester asks for its kind.
fn owned_claim(
    events: &[Event],
    kind: CounterfactualKindV1,
    query: CounterfactualReadQueryV1,
) -> Result<(&Event, ClaimRecordV1), CounterfactualReadErrorV1> {
    let event = events
        .iter()
        .find(|event| {
            event.id.inner() == query.claim_event_id
                && event.event_type.as_str() == REQUEST_EVENT_TYPE
        })
        .ok_or(CounterfactualReadErrorV1::NotFound)?;
    let record = decoded_claim(event.payload.as_slice())?;
    let owned = record.kind == kind
        && record.principal_id == query.principal_id
        && record.actor_entity_id == query.actor;
    owned
        .then_some((event, record))
        .ok_or(CounterfactualReadErrorV1::NotFound)
}

/// A marker that is the claim's own.
fn bound_marker(
    marker: &Event,
    claim_event_id: Ulid,
    entity: EntityId,
) -> Result<TerminalMarkerV1, CounterfactualReadErrorV1> {
    TerminalMarkerV1::from_payload(marker.payload.as_slice())
        .ok()
        .filter(|record| marker.entity == entity && record.claim_event_id == claim_event_id)
        .ok_or(CounterfactualReadErrorV1::Corrupt)
}

/// The code of the claim's marker; a second marker is a corrupt record.
fn marker_code(
    events: &[Event],
    claim_event_id: Ulid,
    entity: EntityId,
) -> Result<Option<String>, CounterfactualReadErrorV1> {
    let cause = Some(EventId::from_ulid(claim_event_id));
    let mut markers = events.iter().filter(|event| {
        event.event_type.as_str() == TERMINAL_EVENT_TYPE && event.causation_id == cause
    });
    match (markers.next(), markers.next()) {
        (None, _) => Ok(None),
        (Some(marker), None) => {
            bound_marker(marker, claim_event_id, entity).map(|record| record.code)
        }
        _ => Err(CounterfactualReadErrorV1::Corrupt),
    }
}

/// Refuse an erased parent or member Fork Timeline.
fn check_timelines(
    host: &mut ErasureExecutionHostV1,
    timelines: &CounterfactualTimelinesV1,
    claim_event_id: Ulid,
    record: &ClaimRecordV1,
) -> Result<(), CounterfactualReadErrorV1> {
    let parent = TimelineId::from_ulid(record.parent_cut.timeline_id);
    let forks =
        (0..record.member_count).filter_map(|member| timelines.member(claim_event_id, member));
    for timeline in std::iter::once(parent).chain(forks) {
        host.read_fenced(|reads| reads.timeline(timeline))
            .map_err(CommitErrorV1::from)?;
    }
    Ok(())
}

fn locate(
    host: &mut ErasureExecutionHostV1,
    timelines: &CounterfactualTimelinesV1,
    kind: CounterfactualKindV1,
    query: CounterfactualReadQueryV1,
) -> Result<LocatedV1, CounterfactualReadErrorV1> {
    let scan = scan_requests(host).map_err(CommitErrorV1::from)?;
    let (event, record) = owned_claim(&scan.events, kind, query)?;
    check_timelines(host, timelines, query.claim_event_id, &record)?;
    let content = stored_content(host, event.entity, &record);
    let marker = marker_code(&scan.events, query.claim_event_id, event.entity);
    let erased = matches!(content, Err(CommitErrorV1::Deleted))
        || matches!(&marker, Ok(Some(code)) if code == INPUT_DELETED);
    if erased {
        return Err(CounterfactualReadErrorV1::Deleted);
    }
    Ok(LocatedV1 {
        entity: event.entity,
        seq: event.seq,
        record,
        marker,
        content,
    })
}

/// The content of a request that still has its stored digest.
fn intact_content(content: StoredContentV1) -> Result<ContentV1, CounterfactualReadErrorV1> {
    let (computed, stored, content) = match content {
        StoredContentV1::Fork(fork) => (
            fork.request.request_digest(),
            fork.request_digest,
            ContentV1 {
                requested: fork.replay_claim,
                members: vec![ContentMemberV1 {
                    label: fork.request.label,
                    condition: ConditionV1::Ordinary,
                    plan_digest: fork.plan_digest,
                }],
            },
        ),
        StoredContentV1::Ensemble(ensemble) => (
            ensemble.request.request_digest(),
            ensemble.request_digest,
            ContentV1 {
                requested: ensemble.replay_claim,
                members: ensemble
                    .request
                    .forks
                    .into_iter()
                    .zip(ensemble.plan_digests)
                    .map(|(fork, plan_digest)| ContentMemberV1 {
                        label: fork.label,
                        condition: fork.condition,
                        plan_digest,
                    })
                    .collect(),
            },
        ),
    };
    (computed == Ok(stored))
        .then_some(content)
        .ok_or(CounterfactualReadErrorV1::Corrupt)
}

/// The claim's results by member; a repeated or unknown member is corrupt.
fn member_results(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
) -> Result<BTreeMap<u8, MemberResultV1>, CounterfactualReadErrorV1> {
    let root = actor_results_root(claim.record.actor_entity_id);
    let events = read_actor_root(host, root).map_err(CommitErrorV1::from)?;
    let results = claim_results(&events, claim).ok_or(CounterfactualReadErrorV1::Corrupt)?;
    let mut members = BTreeMap::new();
    for result in results {
        let member = result.member;
        if member >= claim.record.member_count || members.insert(member, result).is_some() {
            return Err(CounterfactualReadErrorV1::Corrupt);
        }
    }
    Ok(members)
}

/// The binding the claim's commit evidence records, which must be the one the
/// claim names.
fn mode_profile(
    host: &mut ErasureExecutionHostV1,
    seq: Seq,
    digest: [u8; 32],
) -> Result<ClaimModeProfileV1, CounterfactualReadErrorV1> {
    let binding = host.gateway_mode_binding();
    let epoch = binding
        .load_commit_epoch(counterfactual_requests_timeline(), seq)
        .ok()
        .flatten();
    epoch
        .zip(binding.load_mode_binding_history().ok())
        .and_then(|(epoch, history)| {
            let entry = history
                .into_iter()
                .find(|entry| entry.record().binding_epoch() == epoch)?;
            let profile = entry.record().profile();
            let id = profile
                .profile_id()
                .parse::<GatewayModeProfileIdV1>()
                .ok()?;
            Some(ClaimModeProfileV1 {
                profile: id,
                digest: profile.profile_digest(),
                binding_epoch: epoch,
            })
        })
        .filter(|mode| mode.digest == digest)
        .ok_or(CounterfactualReadErrorV1::Corrupt)
}

/// The strongest claim an unfinished run keeps.
const fn weakened(claim: RequestedClaimV1) -> RequestedClaimV1 {
    match claim {
        RequestedClaimV1::Exact | RequestedClaimV1::ExactAuthoritativeWithRedactedViews => {
            RequestedClaimV1::StructuralOnly
        }
        RequestedClaimV1::StructuralOnly
        | RequestedClaimV1::UnverifiableArtifactsMissing
        | RequestedClaimV1::IncompatibleProfile => claim,
    }
}

fn failed_claim(requested: RequestedClaimV1, code: &str) -> RequestedClaimV1 {
    match code {
        "incompatible-profile" => RequestedClaimV1::IncompatibleProfile,
        "artifact-missing" | INPUT_DELETED => RequestedClaimV1::UnverifiableArtifactsMissing,
        _ => weakened(requested),
    }
}

/// The replay claim of a member with a result. A completed run seals the
/// requested claim.
fn result_claim(requested: RequestedClaimV1, result: &MemberResultV1) -> RequestedClaimV1 {
    match result.state {
        MemberStateV1::Complete => requested,
        MemberStateV1::Incomplete => weakened(requested),
        MemberStateV1::Failed => {
            let code = result.failure.as_ref().map_or("", |failure| &failure.code);
            failed_claim(requested, code)
        }
    }
}

/// How weak a claim is; an incompatible profile outweighs every other.
const fn weakness(claim: RequestedClaimV1) -> u8 {
    match claim {
        RequestedClaimV1::Exact => 0,
        RequestedClaimV1::ExactAuthoritativeWithRedactedViews => 1,
        RequestedClaimV1::StructuralOnly => 2,
        RequestedClaimV1::UnverifiableArtifactsMissing => 3,
        RequestedClaimV1::IncompatibleProfile => 4,
    }
}

fn ended_member(
    requested: RequestedClaimV1,
    content: ContentMemberV1,
    result: MemberResultV1,
) -> MemberV1 {
    MemberV1 {
        condition: content.condition,
        plan_digest: content.plan_digest,
        replay_claim: result_claim(requested, &result),
        provenance: result.fork_provenance,
        ended: Some(result.state),
        view: ForkMemberViewV1 {
            label: content.label,
            state: result.state.into(),
            timeline_id: result.timeline_id,
            fork_generation: result.fork_generation,
            suffix_digest: result.suffix_digest,
            recomputed_through_tick: result.committed_through_tick,
            failure: result.failure,
        },
    }
}

/// The committed generation of a Fork and its last Tick, if one committed.
fn committed_progress(
    ports: &dyn CounterfactualHostPortsV1,
    child: TimelineId,
) -> Result<Option<(u64, u64)>, CounterfactualStoreErrorV1> {
    let at = match ports.current_fork_generation(child) {
        Err(CounterfactualStoreErrorV1::ForkNotFound) => return Ok(None),
        read => read?,
    };
    if at.generation == 0 {
        return Ok(None);
    }
    ports
        .last_committed_tick(at)?
        .ok_or(CounterfactualStoreErrorV1::CorruptState)
        .map(|tick| Some((at.generation, tick)))
}

/// A store failure that no retry repairs is a corrupt record.
const fn store_error(error: CounterfactualStoreErrorV1) -> CounterfactualReadErrorV1 {
    match error {
        CounterfactualStoreErrorV1::CorruptState
        | CounterfactualStoreErrorV1::InvalidArtifactReuse
        | CounterfactualStoreErrorV1::ForkNotFound => CounterfactualReadErrorV1::Corrupt,
        error => CounterfactualReadErrorV1::Store(error),
    }
}

fn fork_progress(
    host: &mut ErasureExecutionHostV1,
    child: TimelineId,
) -> Result<Option<(u64, u64)>, CounterfactualReadErrorV1> {
    let read = host
        .command_sender()
        .and_then(|mut commands| {
            commands.with_counterfactual_store(child, |ports| committed_progress(ports, child))
        })
        .map_err(CommitErrorV1::from)?;
    read.map_err(store_error)
}

/// A member without a result: admitted until its Fork Timeline exists.
fn open_member(
    host: &mut ErasureExecutionHostV1,
    requested: RequestedClaimV1,
    content: ContentMemberV1,
    child: Option<TimelineId>,
) -> Result<MemberV1, CounterfactualReadErrorV1> {
    let progress = child
        .map(|child| fork_progress(host, child))
        .transpose()?
        .flatten();
    Ok(MemberV1 {
        condition: content.condition,
        plan_digest: content.plan_digest,
        replay_claim: requested,
        provenance: None,
        ended: None,
        view: ForkMemberViewV1 {
            label: content.label,
            state: child.map_or(LifecycleV1::Admitted, |_| LifecycleV1::Forking),
            timeline_id: child.map(|child| child.inner()),
            fork_generation: progress.map(|(generation, _)| generation),
            suffix_digest: None,
            recomputed_through_tick: progress.map(|(_, tick)| tick),
            failure: None,
        },
    })
}

fn read_resource(
    host: &mut ErasureExecutionHostV1,
    timelines: &CounterfactualTimelinesV1,
    kind: CounterfactualKindV1,
    query: CounterfactualReadQueryV1,
) -> Result<ReadV1, CounterfactualReadErrorV1> {
    let located = locate(host, timelines, kind, query)?;
    if matches!(located.marker?, Some(code) if code == CORRUPT_ENDING) {
        return Err(CounterfactualReadErrorV1::Corrupt);
    }
    let record = located.record;
    let content = intact_content(located.content?)?;
    if content.members.len() != usize::from(record.member_count) {
        return Err(CounterfactualReadErrorV1::Corrupt);
    }
    let claim = ClaimRefV1 {
        claim_event_id: query.claim_event_id,
        entity: located.entity,
        record: &record,
    };
    let mut results = member_results(host, claim)?;
    let mode_profile = mode_profile(host, located.seq, record.mode_profile_digest)?;
    let requested = content.requested;
    let members = content
        .members
        .into_iter()
        .zip(0..)
        .map(|(content, member)| {
            if let Some(result) = results.remove(&member) {
                Ok(ended_member(requested, content, result))
            } else {
                let child = timelines.member(query.claim_event_id, member);
                open_member(host, requested, content, child)
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let replay_claim = members
        .iter()
        .map(|member| member.replay_claim)
        .max_by_key(|claim| weakness(*claim))
        .unwrap_or_default();
    Ok(ReadV1 {
        resource: CounterfactualResourceV1 {
            claim_event_id: query.claim_event_id,
            claim: record,
            mode_profile,
            replay_claim,
        },
        members,
    })
}

/// A room that no longer reads as the claim names it is lost. Its read says
/// nothing about an erasure.
fn room_error(error: RoomStoreErrorV1) -> CounterfactualReadErrorV1 {
    match error {
        RoomStoreErrorV1::Store(CoreError::ConsentAuthority(error)) => {
            CounterfactualReadErrorV1::Authority(error)
        }
        RoomStoreErrorV1::Store(error) => {
            CounterfactualReadErrorV1::Host(ErasureHostErrorV1::from(&error))
        }
        _ => CounterfactualReadErrorV1::Corrupt,
    }
}

fn correlation_id(
    host: &mut ErasureExecutionHostV1,
    room: &RoomRevisionRefV1,
) -> Result<[u8; 16], CounterfactualReadErrorV1> {
    bound_revision(
        host,
        EntityId::from_ulid(room.room_id),
        room.revision,
        room.provenance_digest,
    )
    .map(|descriptor| *descriptor.correlation_id().as_bytes())
    .map_err(room_error)
}

fn provenance_digest(
    provenance: &ForkProvenanceV1,
    correlation_id: &[u8; 16],
    plan_digest: &[u8; 32],
    claim_event_id: Ulid,
) -> [u8; 32] {
    ForkProvenanceRecordV1 {
        descriptor_hash: provenance.descriptor_hash,
        parent_logical_head_seq: provenance.parent_logical_head_seq,
        parent_logical_head_digest: provenance.parent_logical_head_digest,
        tick_boundary_seq: provenance.tick_boundary_seq,
        scheduler_seed: provenance.scheduler_seed,
        plugin_composition_hash: provenance.plugin_composition_hash,
    }
    .digest(
        correlation_id,
        plan_digest,
        EventId::from_ulid(claim_event_id),
    )
}

/// The requester's claim of `kind`, once its inputs are known not to be erased.
///
/// A caller checks both consents of the claim before it reads the resource.
///
/// # Errors
/// [`CounterfactualReadErrorV1::NotFound`] before
/// [`CounterfactualReadErrorV1::Deleted`]; a claim Event that does not decode
/// is [`CounterfactualReadErrorV1::Corrupt`], and a failed read keeps its
/// cause.
pub fn locate_claim(
    host: &mut ErasureExecutionHostV1,
    timelines: &CounterfactualTimelinesV1,
    kind: CounterfactualKindV1,
    query: CounterfactualReadQueryV1,
) -> Result<ClaimRecordV1, CounterfactualReadErrorV1> {
    locate(host, timelines, kind, query).map(|located| located.record)
}

/// Read one Fork of the requester.
///
/// # Errors
/// Those of [`locate_claim`], [`CounterfactualReadErrorV1::Corrupt`] for any
/// record that does not read as it was written, and the causes of a failed
/// read.
pub fn read_fork(
    host: &mut ErasureExecutionHostV1,
    timelines: &CounterfactualTimelinesV1,
    query: CounterfactualReadQueryV1,
) -> Result<ForkViewV1, CounterfactualReadErrorV1> {
    let read = read_resource(host, timelines, CounterfactualKindV1::Fork, query)?;
    let correlation_id = correlation_id(host, &read.resource.claim.scenario_room)?;
    read.members
        .into_iter()
        .next()
        .map(|member| ForkViewV1 {
            provenance_digest: member.provenance.as_ref().map(|provenance| {
                provenance_digest(
                    provenance,
                    &correlation_id,
                    &member.plan_digest,
                    query.claim_event_id,
                )
            }),
            member: member.view,
            resource: read.resource,
            correlation_id,
        })
        .ok_or(CounterfactualReadErrorV1::Corrupt)
}

/// The state of an Ensemble: admitted until a Fork starts, forking until
/// every Fork ends, and then what their results give together.
fn ensemble_lifecycle(members: &[MemberV1]) -> LifecycleV1 {
    let ended: Option<Vec<_>> = members.iter().map(|member| member.ended).collect();
    if let Some(ended) = ended {
        return ensemble_state(&ended).into();
    }
    let started = members
        .iter()
        .any(|member| member.view.state != LifecycleV1::Admitted);
    if started {
        LifecycleV1::Forking
    } else {
        LifecycleV1::Admitted
    }
}

/// Read one Ensemble of the requester.
///
/// # Errors
/// Those of [`read_fork`].
pub fn read_ensemble(
    host: &mut ErasureExecutionHostV1,
    timelines: &CounterfactualTimelinesV1,
    query: CounterfactualReadQueryV1,
) -> Result<EnsembleViewV1, CounterfactualReadErrorV1> {
    let read = read_resource(host, timelines, CounterfactualKindV1::Ensemble, query)?;
    let state = ensemble_lifecycle(&read.members);
    let forks = read
        .members
        .into_iter()
        .map(|member| EnsembleForkViewV1 {
            condition: member.condition,
            member: member.view,
        })
        .collect();
    Ok(EnsembleViewV1 {
        resource: read.resource,
        state,
        forks,
    })
}

#[cfg(test)]
#[cfg(target_os = "linux")]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
