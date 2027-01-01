//! The read models of `getFork` and `getEnsemble`.
//!
//! Each function holds the host for its whole read, so it runs as one store
//! command, and writes nothing. It finds the requester's claim, checks the
//! erasure of its inputs and derives every state from the claim, its content
//! Event, its member results and, for a member that is still running, the
//! committed generation of its Fork Timeline.
//!
//! Both resources carry a `generation`, 1 plus the number of members that have
//! a result, and a provenance digest over the claim, the request, each member's
//! disclosed result and the mode binding. Both change only when a member ends.
//! No digest here binds an Event that may be withheld: the digest of a plan
//! or of a suffix is neither served nor hashed.
//!
//! No consent is checked here. A caller takes the claim from [`locate_claim`],
//! checks both of its consents, and only then reads the resource, so a revoked
//! consent is answered before anything is built.

use std::{collections::BTreeMap, num::NonZeroU64};

use pos_conformance::counterfactual::claim::CounterfactualClaimV1;
use pos_core::{
    counterfactual_requests_timeline, ConsentAuthorityErrorV1, CoreError,
    CounterfactualStoreErrorV1, EntityId, ErasureHostErrorV1, Event, GatewayModeBindingErrorV1,
    Seq, TimelineId,
};
use pos_runtime::{community_plugin_host::cbor, CounterfactualHostPortsV1, ErasureExecutionHostV1};
use ulid::Ulid;

use super::{
    claim_records::{claim_results, ensemble_result_of, ClaimRefV1},
    commit::{read_actor_root, stored_content, CommitErrorV1, StoredContentV1},
    held_member::{committed_at, committed_generation, lost_for_good, ForkHeldV1},
    host::{scan_requests, REQUEST_EVENT_TYPE, TERMINAL_EVENT_TYPE},
    records::{
        is_replay_claim, put_digest, put_opt, put_ulid, ClaimRecordV1, ConditionV1,
        CounterfactualKindV1, EnsembleRequestV1, EnsembleResultRecordV1, FailureV1, MemberResultV1,
        MemberStateV1, ParentCutV1, ReplayTierV1, RequestedClaimV1, RoomRevisionRefV1,
        TerminalMarkerV1,
    },
    timelines::CounterfactualTimelinesV1,
    worker::ensemble_state,
};
use crate::{
    executor::scenario_room::{bound_revision, RoomStoreErrorV1},
    mode_profile::GatewayModeProfileIdV1,
};

/// The marker code of a claim whose inputs are erased.
const INPUT_DELETED: &str = "input-deleted";
/// The code of a revoked consent.
const REVOKED: &str = "revoked";
/// The code of a consent that is not found or not valid.
const CONSENT_INVALID: &str = "consent-invalid";
/// People's actions after the parent cut are left out.
const PEOPLE_AFTER_CUT: &str = "absent";
/// The domain of the provenance digest of a Fork and of an Ensemble.
const PROVENANCE_DOMAIN: &[u8] = b"PiglorOS.GatewayForkProvenance.v1\0";
/// The origin the provenance digest names.
const PROVENANCE_ORIGIN: &str = "host-derived";
/// The items of the hashed provenance array.
const PROVENANCE_FIELDS: usize = 11;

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
    /// A claimed consent was revoked and stopped the claim; that stop is never
    /// served.
    Revoked,
    /// The store did not read its mode binding.
    Binding(GatewayModeBindingErrorV1),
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
    /// The served tier.
    pub tier: &'static str,
    /// Whether people's actions after the cut are left out or held fixed.
    pub people_after_cut: &'static str,
    /// 1 plus the number of members that have ended.
    pub generation: u64,
    /// The `host-derived` provenance digest.
    pub provenance_digest: [u8; 32],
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
    /// The last committed Tick of the generation.
    pub recomputed_through_tick: Option<u64>,
    /// The failure of an incomplete or failed member.
    pub failure: Option<FailureV1>,
    /// What the member claims.
    pub counterfactual_claim: &'static str,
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
}

/// One Fork of an Ensemble, whose ordinal is its position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnsembleForkViewV1 {
    /// The declared condition.
    pub condition: ConditionV1,
    /// The position of the Fork's condition in the request.
    pub condition_index: u8,
    /// The replicate of that condition.
    pub replicate_index: u8,
    /// Whether the Fork is the control's check run.
    pub control_check: bool,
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
    /// The weakest claim of the Forks.
    pub counterfactual_claim: &'static str,
    /// The Forks in ordinal order.
    pub forks: Vec<EnsembleForkViewV1>,
}

/// A claim of the requester whose inputs are not erased.
///
/// What is corrupt in it is answered only when the resource is built, after the
/// consent check.
struct LocatedV1 {
    record: ClaimRecordV1,
    /// The BLAKE3 digest of the claim Event's payload.
    claim_digest: [u8; 32],
    entity: EntityId,
    seq: Seq,
    marker: Result<Option<TerminalMarkerV1>, CounterfactualReadErrorV1>,
    /// `None` when the content record is missing or damaged.
    content: Option<StoredContentV1>,
    /// Whether a recorded Fork Timeline does not exist.
    missing_fork: bool,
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
    request_digest: [u8; 32],
    members: Vec<ContentMemberV1>,
}

/// One member as derived, with what only its resource kind serves.
struct MemberV1 {
    condition: ConditionV1,
    replay_claim: RequestedClaimV1,
    /// What the member claims.
    claim: CounterfactualClaimV1,
    /// The digest of the member's disclosed result, once it has one.
    disclosed_digest: Option<[u8; 32]>,
    /// The state of the member's result, once it has one.
    ended: Option<MemberStateV1>,
    view: ForkMemberViewV1,
}

struct ReadV1 {
    /// The entity every record of the claim shares.
    entity: EntityId,
    resource: CounterfactualResourceV1,
    members: Vec<MemberV1>,
    /// Whether the claim has its terminal marker.
    marked: bool,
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

/// The claim's marker: the first terminal Event it caused that follows the
/// claim Event in Timeline order. A second one is a corrupt record; an earlier
/// one is a stray.
fn claim_marker(
    events: &[Event],
    claim: &Event,
) -> Result<Option<TerminalMarkerV1>, CounterfactualReadErrorV1> {
    let cause = Some(claim.id);
    let mut markers = events
        .iter()
        .skip_while(|event| event.id != claim.id)
        .filter(|event| {
            event.event_type.as_str() == TERMINAL_EVENT_TYPE && event.causation_id == cause
        });
    match (markers.next(), markers.next()) {
        (None, _) => Ok(None),
        (Some(marker), None) => bound_marker(marker, claim.id.inner(), claim.entity).map(Some),
        _ => Err(CounterfactualReadErrorV1::Corrupt),
    }
}

/// Whether the marker says that an input of the claim is erased.
fn says_erased(marker: &TerminalMarkerV1) -> bool {
    marker.state == MemberStateV1::Failed && marker.code.as_deref() == Some(INPUT_DELETED)
}

/// Whether the store records the Timeline `timeline`.
///
/// The erasure host refuses to read one it does not record as unavailable, so a
/// missing record is told apart here and every refusal of a read stands.
fn records(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
) -> Result<bool, CounterfactualReadErrorV1> {
    let recorded = host
        .command_sender()
        .and_then(|mut commands| commands.records_timeline(timeline))
        .map_err(CommitErrorV1::from)?;
    Ok(recorded)
}

/// Refuse an erased Timeline, and answer whether the store records it.
fn check_erased(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
) -> Result<bool, CounterfactualReadErrorV1> {
    let recorded = records(host, timeline)?;
    if recorded {
        host.read_fenced(|reads| reads.timeline(timeline))
            .map_err(CommitErrorV1::from)?;
    }
    Ok(recorded)
}

/// Refuse an erased parent or member Fork Timeline, and answer whether a
/// member's Fork Timeline is missing. A missing parent is not an erased one.
fn check_timelines(
    host: &mut ErasureExecutionHostV1,
    timelines: &CounterfactualTimelinesV1,
    claim_event_id: Ulid,
    record: &ClaimRecordV1,
) -> Result<bool, CounterfactualReadErrorV1> {
    check_erased(host, TimelineId::from_ulid(record.parent_cut.timeline_id))?;
    let mut missing = false;
    let forks =
        (0..record.member_count).filter_map(|member| timelines.member(claim_event_id, member));
    for fork in forks {
        let recorded = check_erased(host, fork)?;
        missing = missing || !recorded;
    }
    Ok(missing)
}

/// The content on the root that the claim names, none when the store has no
/// such Timeline or no content there.
fn claim_content(
    host: &mut ErasureExecutionHostV1,
    entity: EntityId,
    record: &ClaimRecordV1,
) -> Result<Option<StoredContentV1>, CounterfactualReadErrorV1> {
    let root = TimelineId::from_ulid(record.request_content_ref.timeline_id);
    records(host, root).and_then(|recorded| {
        match recorded.then(|| stored_content(host, entity, record)) {
            None | Some(Err(CommitErrorV1::Internal)) => Ok(None),
            Some(content) => Ok(content.map(Some)?),
        }
    })
}

fn locate(
    host: &mut ErasureExecutionHostV1,
    timelines: &CounterfactualTimelinesV1,
    kind: CounterfactualKindV1,
    query: CounterfactualReadQueryV1,
) -> Result<LocatedV1, CounterfactualReadErrorV1> {
    let scan = scan_requests(host).map_err(CommitErrorV1::from)?;
    let (event, record) = owned_claim(&scan.events, kind, query)?;
    let missing_fork = check_timelines(host, timelines, query.claim_event_id, &record)?;
    let marker = claim_marker(&scan.events, event);
    if matches!(&marker, Ok(Some(marker)) if says_erased(marker)) {
        return Err(CounterfactualReadErrorV1::Deleted);
    }
    let content = claim_content(host, event.entity, &record)?;
    Ok(LocatedV1 {
        claim_digest: *blake3::hash(event.payload.as_slice()).as_bytes(),
        entity: event.entity,
        seq: event.seq,
        record,
        marker,
        content,
        missing_fork,
    })
}

/// Whether a request names what its claim records.
fn asks_as_claimed(
    claim: &ClaimRecordV1,
    preview_id: Ulid,
    parent_cut: &ParentCutV1,
    horizon_ticks: u16,
    profile_id: &str,
) -> bool {
    claim.preview_id == preview_id
        && claim.parent_cut == *parent_cut
        && claim.horizon_ticks == horizon_ticks
        && claim.profile_id == profile_id
}

/// Whether an Ensemble request has its stored digest and asks what its claim
/// says.
fn ensemble_asks_as_claimed(
    claim: &ClaimRecordV1,
    request: &EnsembleRequestV1,
    stored: [u8; 32],
) -> bool {
    request.request_digest() == Ok(stored)
        && asks_as_claimed(
            claim,
            request.preview_id,
            &request.parent_cut,
            request.horizon_ticks,
            &request.profile_id,
        )
}

/// Whether an Ensemble's members declare the adversarial condition it needs.
fn declares_adversarial(members: &[ContentMemberV1]) -> bool {
    members
        .iter()
        .any(|member| member.condition == ConditionV1::Adversarial)
}

/// The content of the claim's request, as it was stored.
fn intact_content(
    content: StoredContentV1,
    entity: EntityId,
    claim: &ClaimRecordV1,
) -> Result<ContentV1, CounterfactualReadErrorV1> {
    let (intact, content) = match content {
        StoredContentV1::Fork(fork) => {
            let request = fork.request;
            let intact = request.request_digest() == Ok(fork.request_digest)
                && asks_as_claimed(
                    claim,
                    request.preview_id,
                    &request.parent_cut,
                    request.horizon_ticks,
                    &request.profile_id,
                );
            let members = vec![ContentMemberV1 {
                label: request.label,
                condition: ConditionV1::Ordinary,
                plan_digest: fork.plan_digest,
            }];
            (
                intact,
                ContentV1 {
                    requested: fork.replay_claim,
                    request_digest: fork.request_digest,
                    members,
                },
            )
        }
        StoredContentV1::Ensemble(ensemble) => {
            let planned = ensemble.plan_is_intact(entity.inner());
            let request = ensemble.request;
            let asked = ensemble_asks_as_claimed(claim, &request, ensemble.request_digest);
            let members: Vec<_> = request
                .forks
                .into_iter()
                .zip(ensemble.plan.plan_digests())
                .map(|(fork, plan_digest)| ContentMemberV1 {
                    label: fork.label,
                    condition: fork.condition,
                    plan_digest,
                })
                .collect();
            let intact = asked && planned && declares_adversarial(&members);
            (
                intact,
                ContentV1 {
                    requested: ensemble.replay_claim,
                    request_digest: ensemble.request_digest,
                    members,
                },
            )
        }
    };
    (intact && content.members.len() == usize::from(claim.member_count))
        .then_some(content)
        .ok_or(CounterfactualReadErrorV1::Corrupt)
}

/// The claim's results by member; a repeated or unknown member is corrupt.
fn member_results(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
) -> Result<BTreeMap<u8, MemberResultV1>, CounterfactualReadErrorV1> {
    let root = TimelineId::from_ulid(claim.record.request_content_ref.timeline_id);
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

/// A marked claim is over: unless the marker ends it for an erased or corrupt
/// input, every member has a result and the marker states what they give. A
/// consent code also needs a member that stopped for consent; a revoked member
/// is answered before this, and a marker that says revoked is never served.
fn check_marker(
    marker: &TerminalMarkerV1,
    results: &BTreeMap<u8, MemberResultV1>,
    member_count: u8,
) -> Result<(), CounterfactualReadErrorV1> {
    let states: Vec<_> = results.values().map(|result| result.state).collect();
    let stopped = results
        .values()
        .filter_map(|result| result.failure.as_ref())
        .any(|failure| failure.code == CONSENT_INVALID);
    let code = marker.code.as_deref();
    let written = match code {
        None => true,
        Some(REVOKED | CONSENT_INVALID) => stopped,
        Some(_) => false,
    };
    let agrees = written
        && states.len() == usize::from(member_count)
        && ensemble_state(&states) == marker.state;
    if !agrees {
        return Err(CounterfactualReadErrorV1::Corrupt);
    }
    if code == Some(REVOKED) {
        return Err(CounterfactualReadErrorV1::Revoked);
    }
    Ok(())
}

/// A port failure that may pass, unless the stored binding itself is bad.
const fn binding_error(error: GatewayModeBindingErrorV1) -> CounterfactualReadErrorV1 {
    match error {
        GatewayModeBindingErrorV1::InvalidRecord => CounterfactualReadErrorV1::Corrupt,
        error => CounterfactualReadErrorV1::Binding(error),
    }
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
        .map_err(binding_error)?
        .ok_or(CounterfactualReadErrorV1::Corrupt)?;
    binding
        .load_mode_binding_history()
        .map_err(binding_error)?
        .into_iter()
        .find(|entry| entry.record().binding_epoch() == epoch)
        .and_then(|entry| {
            let profile = entry.record().profile();
            profile
                .profile_id()
                .parse::<GatewayModeProfileIdV1>()
                .ok()
                .map(|id| ClaimModeProfileV1 {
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

/// The claim of a member that stopped before any generation committed. An
/// erased or missing artifact never strengthens the requested claim.
fn failed_claim(requested: RequestedClaimV1, code: &str) -> RequestedClaimV1 {
    match code {
        "incompatible-profile" => RequestedClaimV1::IncompatibleProfile,
        "artifact-missing" | INPUT_DELETED => {
            weakest([requested, RequestedClaimV1::UnverifiableArtifactsMissing])
        }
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

pub(crate) fn weakest(claims: impl IntoIterator<Item = RequestedClaimV1>) -> RequestedClaimV1 {
    claims
        .into_iter()
        .max_by_key(|claim| weakness(*claim))
        .unwrap_or_default()
}

fn ended_member(
    requested: RequestedClaimV1,
    content: ContentMemberV1,
    result: MemberResultV1,
) -> MemberV1 {
    MemberV1 {
        condition: content.condition,
        replay_claim: result_claim(requested, &result),
        claim: result.labels.counterfactual_claim,
        disclosed_digest: Some(*blake3::hash(&result.disclosed_bytes()).as_bytes()),
        ended: Some(result.state),
        view: ForkMemberViewV1 {
            label: content.label,
            state: result.state.into(),
            timeline_id: result.timeline_id,
            fork_generation: result.fork_generation,
            recomputed_through_tick: result.committed_through_tick,
            failure: result.failure,
            counterfactual_claim: result.labels.counterfactual_claim.as_str(),
        },
    }
}

/// What the store holds of a running member's generation; `None` when nothing
/// committed.
fn held_generation(
    ports: &dyn CounterfactualHostPortsV1,
    child: TimelineId,
) -> Result<Option<ForkHeldV1>, CounterfactualStoreErrorV1> {
    committed_generation(ports, child)
        .map(|generation| {
            generation
                .and_then(|at| committed_at(ports, at))
                .or_else(lost_for_good)
        })
        .transpose()
}

/// The committed generation of a running member and its last Tick. Its stored
/// frontier must verify and be of the member's plan.
fn running_progress(
    host: &mut ErasureExecutionHostV1,
    child: TimelineId,
    plan_digest: [u8; 32],
) -> Result<Option<(u64, u64)>, CounterfactualReadErrorV1> {
    let held = host
        .command_sender()
        .and_then(|mut commands| {
            commands.with_counterfactual_store(child, |ports| held_generation(ports, child))
        })
        .map_err(CommitErrorV1::from)?
        .map_err(CounterfactualReadErrorV1::Store)?;
    match held {
        None => Ok(None),
        Some(ForkHeldV1::Committed(committed)) if committed.plan_digest == plan_digest => {
            Ok(Some((committed.at.generation, committed.tick)))
        }
        Some(_) => Err(CounterfactualReadErrorV1::Corrupt),
    }
}

/// A member without a result: admitted until its Fork Timeline exists. It
/// claims what the tier of its claim's profile claims.
fn open_member(
    host: &mut ErasureExecutionHostV1,
    requested: RequestedClaimV1,
    claim: CounterfactualClaimV1,
    content: ContentMemberV1,
    child: Option<TimelineId>,
) -> Result<MemberV1, CounterfactualReadErrorV1> {
    let progress = child
        .map(|child| running_progress(host, child, content.plan_digest))
        .transpose()?
        .flatten();
    Ok(MemberV1 {
        condition: content.condition,
        replay_claim: requested,
        claim,
        disclosed_digest: None,
        ended: None,
        view: ForkMemberViewV1 {
            label: content.label,
            state: child.map_or(LifecycleV1::Admitted, |_| LifecycleV1::Forking),
            timeline_id: child.map(|child| child.inner()),
            fork_generation: progress.map(|(generation, _)| generation),
            recomputed_through_tick: progress.map(|(_, tick)| tick),
            failure: None,
            counterfactual_claim: claim.as_str(),
        },
    })
}

/// No result names a Fork Timeline other than its own member's.
fn check_named_forks(
    timelines: &CounterfactualTimelinesV1,
    claim_event_id: Ulid,
    results: &BTreeMap<u8, MemberResultV1>,
) -> Result<(), CounterfactualReadErrorV1> {
    let own = results.iter().all(|(member, result)| {
        let known = timelines.member(claim_event_id, *member);
        result
            .timeline_id
            .is_none_or(|named| known.map(|child| child.inner()) == Some(named))
    });
    own.then_some(()).ok_or(CounterfactualReadErrorV1::Corrupt)
}

/// The kind as the provenance digest names it.
const fn provenance_kind(kind: CounterfactualKindV1) -> &'static str {
    match kind {
        CounterfactualKindV1::Fork => "fork",
        CounterfactualKindV1::Ensemble => "ensemble",
    }
}

/// Append each member's disclosed result digest, or null until it has ended.
fn put_disclosed_digests(out: &mut Vec<u8>, digests: &[Option<[u8; 32]>]) {
    cbor::array(out, digests.len());
    for digest in digests {
        put_opt(out, digest.as_ref(), put_digest);
    }
}

/// The digest a Fork or an Ensemble reports as its provenance.
///
/// The hashed bytes are the domain, then one canonical CBOR array of eleven
/// items: the origin, the resource kind, the Principal, the actor, the claim
/// Event ID, the claim payload digest, the request digest, a list with each
/// member's disclosed result digest or null in ordinal order, and the mode
/// profile's identifier, digest and binding epoch. IDs are ULID text and
/// digests lowercase hex text.
fn provenance_digest(
    claim_event_id: Ulid,
    claim: &ClaimRecordV1,
    claim_digest: &[u8; 32],
    request_digest: &[u8; 32],
    members: &[MemberV1],
    mode: ClaimModeProfileV1,
) -> [u8; 32] {
    let digests: Vec<Option<[u8; 32]>> = members
        .iter()
        .map(|member| member.disclosed_digest)
        .collect();
    hashed_provenance(&ProvenanceV1 {
        kind: provenance_kind(claim.kind),
        principal_id: claim.principal_id,
        actor_entity_id: claim.actor_entity_id,
        claim_event_id,
        claim_digest,
        request_digest,
        digests: &digests,
        mode,
    })
}

/// The items a resource's provenance digest hashes.
struct ProvenanceV1<'a> {
    kind: &'static str,
    principal_id: Ulid,
    actor_entity_id: Ulid,
    claim_event_id: Ulid,
    claim_digest: &'a [u8; 32],
    request_digest: &'a [u8; 32],
    /// Each member's disclosed result digest, or `None` until it has ended.
    digests: &'a [Option<[u8; 32]>],
    mode: ClaimModeProfileV1,
}

fn hashed_provenance(items: &ProvenanceV1<'_>) -> [u8; 32] {
    let mut out = PROVENANCE_DOMAIN.to_vec();
    cbor::array(&mut out, PROVENANCE_FIELDS);
    cbor::text(&mut out, PROVENANCE_ORIGIN);
    cbor::text(&mut out, items.kind);
    put_ulid(&mut out, &items.principal_id);
    put_ulid(&mut out, &items.actor_entity_id);
    put_ulid(&mut out, &items.claim_event_id);
    put_digest(&mut out, items.claim_digest);
    put_digest(&mut out, items.request_digest);
    put_disclosed_digests(&mut out, items.digests);
    cbor::text(&mut out, items.mode.profile.as_str());
    put_digest(&mut out, &items.mode.digest);
    cbor::unsigned(&mut out, items.mode.binding_epoch.get());
    *blake3::hash(&out).as_bytes()
}

/// The claim's terminal marker, if it has one that agrees with its results.
fn checked_marker(
    located: Result<Option<TerminalMarkerV1>, CounterfactualReadErrorV1>,
    results: &BTreeMap<u8, MemberResultV1>,
    member_count: u8,
) -> Result<Option<TerminalMarkerV1>, CounterfactualReadErrorV1> {
    let marker = located?;
    if let Some(marker) = &marker {
        check_marker(marker, results, member_count)?;
    }
    Ok(marker)
}

/// The results a read reports. A Fork reports its result only once its claim
/// is marked, so it is never finished before its run is.
fn reported_results(
    kind: CounterfactualKindV1,
    marked: bool,
    results: BTreeMap<u8, MemberResultV1>,
) -> BTreeMap<u8, MemberResultV1> {
    if marked || kind == CounterfactualKindV1::Ensemble {
        results
    } else {
        BTreeMap::new()
    }
}

fn read_resource(
    host: &mut ErasureExecutionHostV1,
    timelines: &CounterfactualTimelinesV1,
    kind: CounterfactualKindV1,
    query: CounterfactualReadQueryV1,
) -> Result<ReadV1, CounterfactualReadErrorV1> {
    let located = locate(host, timelines, kind, query)?;
    let record = located.record;
    // A claim whose content is lost may have no actor root to read.
    let content = located.content.ok_or(CounterfactualReadErrorV1::Corrupt)?;
    let claim = ClaimRefV1 {
        claim_event_id: query.claim_event_id,
        entity: located.entity,
        record: &record,
    };
    let results = member_results(host, claim)?;
    let revoked = results
        .values()
        .filter_map(|result| result.failure.as_ref())
        .any(|failure| failure.code == REVOKED);
    if revoked {
        return Err(CounterfactualReadErrorV1::Revoked);
    }
    let marker = checked_marker(located.marker, &results, record.member_count)?;
    if located.missing_fork {
        return Err(CounterfactualReadErrorV1::Corrupt);
    }
    let content = intact_content(content, located.entity, &record)?;
    let mode_profile = mode_profile(host, located.seq, record.mode_profile_digest)?;
    // Every stored result is checked, also one that is not reported yet.
    check_named_forks(timelines, query.claim_event_id, &results)?;
    let mut results = reported_results(kind, marker.is_some(), results);
    let requested = content.requested;
    let tier = ReplayTierV1::of_profile(&record.profile_id);
    let members = content
        .members
        .into_iter()
        .zip(0..)
        .map(|(content, member)| {
            if let Some(result) = results.remove(&member) {
                Ok(ended_member(requested, content, result))
            } else {
                let child = timelines.member(query.claim_event_id, member);
                open_member(host, requested, tier.claim(), content, child)
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let replay_claim = weakest(members.iter().map(|member| member.replay_claim));
    let generation = members.iter().fold(1, |generation, member| {
        generation + u64::from(member.disclosed_digest.is_some())
    });
    let provenance_digest = provenance_digest(
        query.claim_event_id,
        &record,
        &located.claim_digest,
        &content.request_digest,
        &members,
        mode_profile,
    );
    Ok(ReadV1 {
        entity: located.entity,
        resource: CounterfactualResourceV1 {
            claim_event_id: query.claim_event_id,
            claim: record,
            mode_profile,
            replay_claim,
            tier: tier.as_str(),
            people_after_cut: PEOPLE_AFTER_CUT,
            generation,
            provenance_digest,
        },
        members,
        marked: marker.is_some(),
    })
}

/// A room whose content is gone is deleted; one that no longer reads as the
/// claim names it is lost.
pub(crate) fn room_error(error: RoomStoreErrorV1) -> CounterfactualReadErrorV1 {
    match error {
        RoomStoreErrorV1::Store(CoreError::ConsentAuthority(error)) => {
            CounterfactualReadErrorV1::Authority(error)
        }
        RoomStoreErrorV1::Store(error) => {
            CounterfactualReadErrorV1::Host(ErasureHostErrorV1::from(&error))
        }
        other => unnamed_room(&other),
    }
}

const fn unnamed_room(error: &RoomStoreErrorV1) -> CounterfactualReadErrorV1 {
    if matches!(error, RoomStoreErrorV1::Deleted) {
        CounterfactualReadErrorV1::Deleted
    } else {
        CounterfactualReadErrorV1::Corrupt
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

/// The requester's claim of `kind`, once its inputs are known not to be erased.
///
/// A caller checks both consents of the claim before it reads the resource.
///
/// # Errors
/// [`CounterfactualReadErrorV1::NotFound`] before
/// [`CounterfactualReadErrorV1::Deleted`]; a claim Event that does not decode
/// is [`CounterfactualReadErrorV1::Corrupt`], and a failed read keeps its
/// cause. A missing or damaged record found here is answered by the read of the
/// resource.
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
/// record that does not read as it was written,
/// [`CounterfactualReadErrorV1::Revoked`] when a revoked consent stopped the
/// claim, and the causes of a failed read.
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
            member: member.view,
            resource: read.resource,
            correlation_id,
        })
        .ok_or(CounterfactualReadErrorV1::Corrupt)
}

/// The state of an Ensemble: admitted until a Fork starts, forking until
/// every Fork ends and the claim is marked, and then what their results give
/// together.
fn ensemble_lifecycle(members: &[MemberV1], marked: bool) -> LifecycleV1 {
    let ended: Option<Vec<_>> = members.iter().map(|member| member.ended).collect();
    if let Some(ended) = ended.filter(|_| marked) {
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
    read_ensemble_evidence(host, timelines, query).map(|read| read.view)
}

/// An Ensemble with what its evidence also reads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnsembleEvidenceReadV1 {
    /// The Ensemble.
    pub view: EnsembleViewV1,
    /// The entity every record of the claim shares.
    pub entity: EntityId,
    /// Each Fork's Replay claim and disclosed result digest, in ordinal
    /// order.
    pub forks: Vec<(RequestedClaimV1, Option<[u8; 32]>)>,
}

/// [`read_ensemble`] with each Fork's Replay claim and disclosed result
/// digest.
///
/// # Errors
/// Those of [`read_fork`].
pub fn read_ensemble_evidence(
    host: &mut ErasureExecutionHostV1,
    timelines: &CounterfactualTimelinesV1,
    query: CounterfactualReadQueryV1,
) -> Result<EnsembleEvidenceReadV1, CounterfactualReadErrorV1> {
    let read = read_resource(host, timelines, CounterfactualKindV1::Ensemble, query)?;
    let state = ensemble_lifecycle(&read.members, read.marked);
    let evidence = read
        .members
        .iter()
        .map(|member| (member.replay_claim, member.disclosed_digest))
        .collect();
    let counterfactual_claim = read
        .members
        .iter()
        .map(|member| member.claim)
        .max()
        .unwrap_or_default()
        .as_str();
    // Every condition has one Fork, so its index is the Fork's ordinal.
    let forks = read
        .members
        .into_iter()
        .zip(0..)
        .map(|(member, condition_index)| EnsembleForkViewV1 {
            condition: member.condition,
            condition_index,
            replicate_index: 0,
            control_check: false,
            member: member.view,
        })
        .collect();
    Ok(EnsembleEvidenceReadV1 {
        view: EnsembleViewV1 {
            resource: read.resource,
            state,
            counterfactual_claim,
            forks,
        },
        entity: read.entity,
        forks: evidence,
    })
}

/// An Ensemble's stored result with the resource it is served under.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnsembleResultReadV1 {
    /// The Ensemble resource.
    pub resource: CounterfactualResourceV1,
    /// Its stored result.
    pub record: EnsembleResultRecordV1,
}

/// Read the stored result of one Ensemble of the requester.
///
/// # Errors
/// Those of [`read_fork`], [`CounterfactualReadErrorV1::NotFound`] for an
/// Ensemble that has no result yet and
/// [`CounterfactualReadErrorV1::Corrupt`] for a result that does not read.
pub fn read_ensemble_result(
    host: &mut ErasureExecutionHostV1,
    timelines: &CounterfactualTimelinesV1,
    query: CounterfactualReadQueryV1,
) -> Result<EnsembleResultReadV1, CounterfactualReadErrorV1> {
    let read = read_ensemble_evidence(host, timelines, query)?;
    // A result is served only for a finished Ensemble.
    if matches!(
        read.view.state,
        LifecycleV1::Admitted | LifecycleV1::Forking
    ) {
        return Err(CounterfactualReadErrorV1::NotFound);
    }
    let resource = read.view.resource;
    let root = TimelineId::from_ulid(resource.claim.request_content_ref.timeline_id);
    let events = read_actor_root(host, root).map_err(CommitErrorV1::from)?;
    let claim = ClaimRefV1 {
        claim_event_id: query.claim_event_id,
        entity: read.entity,
        record: &resource.claim,
    };
    let record = ensemble_result_of(&events, claim)
        .map_err(|_| CounterfactualReadErrorV1::Corrupt)?
        .ok_or(CounterfactualReadErrorV1::NotFound)?;
    Ok(EnsembleResultReadV1 { resource, record })
}

/// The preview of the requester's Ensemble claim, before any erasure check,
/// so an Ensemble of another preview reads as a missing one.
///
/// # Errors
/// [`CounterfactualReadErrorV1::NotFound`] for no such claim of the requester,
/// and the causes of a failed read.
pub fn ensemble_preview(
    host: &mut ErasureExecutionHostV1,
    query: CounterfactualReadQueryV1,
) -> Result<Ulid, CounterfactualReadErrorV1> {
    let scan = scan_requests(host).map_err(CommitErrorV1::from)?;
    owned_claim(&scan.events, CounterfactualKindV1::Ensemble, query)
        .map(|(_, record)| record.preview_id)
}

pub mod replay;

#[cfg(test)]
#[cfg(target_os = "linux")]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
