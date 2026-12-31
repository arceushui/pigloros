//! The plan of a claim member, rebuilt before its Fork Timeline is created.
//!
//! The claim and its content record give the request, the consent values, the
//! requested claim and the parent cut. The room revision and the parent
//! Timeline give their digests, and the parent its cut Tick. The host gives the
//! other plan bindings. The rebuilt digest must equal the one the content record
//! stored.
//!
//! A member that already committed a generation takes the parent's values from
//! that generation's frontier instead, so its parent is not read.

use pos_conformance::counterfactual::plan::CounterfactualPlanV1;
use pos_core::{
    ConsentAuthorityErrorV1, CounterfactualGenerationReceiptV1, ErasureHostErrorV1, FactualCutV1,
    ForkGenerationV1, FrontierSuffixBindingV1, Seq, TimelineId,
};
use pos_runtime::counterfactual::request_plan::PlanBindingsV1;
use pos_runtime::{ConsentSnapshotReadErrorV1, ErasureExecutionHostV1, RoomParticipantV1};

use super::{
    admission::{member_schemas, InstalledAdmissionV1},
    claim_records::{refusal_of, ClaimRefV1},
    claim_run::WriteRefusalV1,
    commit::{
        horizon_of, load_claim_content, load_commit_sources, load_room_sources, pinned_authority,
        replay_claim_of, AdmittedInputsV1, CommitSourcesErrorV1, CommitSourcesV1,
        InterventionValuesErrorV1, MemberPlanner, RoomSourcesErrorV1, StoredContentV1,
    },
    held_member::{committed_receipt, committed_record, CommittedV1, ForkHeldV1},
    host_inputs::authority::{PinnedAuthorityV1, RoomScopeV1},
    member_fork::host_poisoned,
    member_run::{ForkRefusalV1, GuardFailureV1},
    records::{
        worker_identities, ClaimRecordV1, ConditionV1, ForkProvenanceV1, InterventionRequestV1,
        ParentCutV1, RequestedClaimV1,
    },
    run::{FailureAnswerV1, FailureCodeV1},
    worker::{pre_fork_check, stale_pin, ClaimEndV1, PlanComparisonV1},
};

const INTERNAL: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::InternalSafeFailure,
    retryable: false,
};
const INPUT_DELETED: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::InputDeleted,
    retryable: false,
};

/// Why the plan of a member was not rebuilt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanRebuildErrorV1 {
    /// The member ends with this answer.
    Answer(FailureAnswerV1),
    /// The host refused or failed a read; it is answered as a refused Fork
    /// Timeline creation is.
    Host(ErasureHostErrorV1),
    /// The consent read authority refused a fenced read.
    Authority(ConsentAuthorityErrorV1),
}

impl PlanRebuildErrorV1 {
    /// How the pre-Fork step refuses.
    #[must_use]
    pub const fn fork_refusal(self) -> ForkRefusalV1 {
        match self {
            Self::Answer(answer) => ForkRefusalV1::Check(answer),
            Self::Host(error) => ForkRefusalV1::Create(error),
            Self::Authority(ConsentAuthorityErrorV1::Busy) => {
                ForkRefusalV1::Guard(GuardFailureV1::Step(stale_pin()))
            }
            Self::Authority(
                ConsentAuthorityErrorV1::LeaseFenced | ConsentAuthorityErrorV1::Quarantined,
            ) => ForkRefusalV1::Guard(GuardFailureV1::Held),
        }
    }
}

/// The plan of a member, the provenance its committed generation records and
/// what its Interventions are decided against.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RebuiltMemberV1 {
    /// The sealed plan, with the stored digest.
    pub plan: CounterfactualPlanV1,
    /// The provenance of a generation committed under the plan.
    pub provenance: ForkProvenanceV1,
    /// The principal, capability and consent the Interventions must carry.
    pub authority: PinnedAuthorityV1,
    /// The room's scope for them.
    pub scope: RoomScopeV1,
    /// Every participant of the room revision with its kind.
    pub participants: Vec<RoomParticipantV1>,
}

/// What the content record stored for one member.
#[derive(Clone, Copy)]
struct StoredMemberV1<'a> {
    request_digest: [u8; 32],
    plan_digest: [u8; 32],
    consent_epoch: u64,
    consent_decision_digest: [u8; 32],
    replay_claim: RequestedClaimV1,
    interventions: &'a [InterventionRequestV1],
}

/// The member `member` of `content`, if it has one.
fn stored_member(content: &StoredContentV1, member: u8) -> Option<StoredMemberV1<'_>> {
    match content {
        StoredContentV1::Fork(fork) => (member == 0).then_some(StoredMemberV1 {
            request_digest: fork.request_digest,
            plan_digest: fork.plan_digest,
            consent_epoch: fork.consent_epoch,
            consent_decision_digest: fork.consent_decision_digest,
            replay_claim: fork.replay_claim,
            interventions: &fork.request.interventions,
        }),
        StoredContentV1::Ensemble(ensemble) => ensemble
            .plan
            .members
            .get(usize::from(member))
            .zip(ensemble.request.forks.get(usize::from(member)))
            .map(|(planned, fork)| StoredMemberV1 {
                request_digest: ensemble.request_digest,
                plan_digest: planned.plan_digest,
                consent_epoch: ensemble.consent_epoch,
                consent_decision_digest: ensemble.consent_decision_digest,
                replay_claim: ensemble.replay_claim,
                interventions: &fork.interventions,
            }),
    }
}

/// The Interventions of every member, in member order.
fn content_interventions(content: &StoredContentV1) -> Vec<&[InterventionRequestV1]> {
    match content {
        StoredContentV1::Fork(fork) => vec![&fork.request.interventions],
        StoredContentV1::Ensemble(ensemble) => ensemble
            .request
            .forks
            .iter()
            .map(|fork| fork.interventions.as_slice())
            .collect(),
    }
}

/// What the commit's derivation takes, from what is installed now and what the
/// claim fixes; `None` when a field is not declared by exactly one Driver.
fn inputs_now(
    record: &ClaimRecordV1,
    content: &StoredContentV1,
    replay_claim: RequestedClaimV1,
    sources: &CommitSourcesV1,
    installed: InstalledAdmissionV1,
) -> Option<AdmittedInputsV1> {
    let members = content_interventions(content);
    member_schemas(&members, &installed.targets)
        .ok()
        .map(|schema_ids| AdmittedInputsV1 {
            bindings: PlanBindingsV1 {
                replay_claim: replay_claim_of(replay_claim),
                ..sources.bind(&record.parent_cut, installed.bindings)
            },
            room: record.scenario_room.clone(),
            mode_profile_digest: record.mode_profile_digest,
            profile_digest: installed.profile_digest,
            schema_ids,
        })
}

/// Whether an ensemble declares the adversarial member it needs; a Fork needs
/// none.
fn declares_adversarial(content: &StoredContentV1) -> bool {
    match content {
        StoredContentV1::Fork(_) => true,
        StoredContentV1::Ensemble(ensemble) => ensemble
            .request
            .forks
            .iter()
            .any(|fork| fork.condition == ConditionV1::Adversarial),
    }
}

/// The plan the commit's derivation gives now, with every value the claim,
/// the content record, the room revision and the parent fix taken from them.
fn derived_plan(
    claim: ClaimRefV1<'_>,
    member: u8,
    (content, stored): (&StoredContentV1, StoredMemberV1<'_>),
    pinned: PinnedAuthorityV1,
    sources: &CommitSourcesV1,
    installed: InstalledAdmissionV1,
) -> Option<CounterfactualPlanV1> {
    let record = claim.record;
    inputs_now(record, content, stored.replay_claim, sources, installed).and_then(|inputs| {
        let planner = MemberPlanner {
            consent_refs: &record.consent_refs,
            pinned,
            inputs: &inputs,
            entity: claim.entity,
            request_digest: stored.request_digest,
            horizon: horizon_of(record.horizon_ticks),
        };
        planner.member_plan(member, stored.interventions).ok()
    })
}

/// Whether the composition, execution profile and trust policy all still match.
fn profile_unchanged(
    record: &ClaimRecordV1,
    installed: &InstalledAdmissionV1,
    room_composition: [u8; 32],
    composition_unchanged: bool,
) -> bool {
    composition_unchanged
        && installed.bindings.plugin_composition_digest == room_composition
        && installed.profile_digest == record.profile_digest
        && installed.bindings.trust_policy.snapshot_digest == record.trust_policy_digest
}

/// The rebuilt plan, unless the pre-Fork check ends the member.
fn checked_member(
    claim: ClaimRefV1<'_>,
    member: u8,
    content: &StoredContentV1,
    sources: CommitSourcesV1,
    installed: InstalledAdmissionV1,
    composition_unchanged: bool,
) -> Result<RebuiltMemberV1, FailureAnswerV1> {
    let record = claim.record;
    let profile = profile_unchanged(
        record,
        &installed,
        sources.room.plugin_composition_hash,
        composition_unchanged,
    );
    let rebuilt = stored_member(content, member)
        .filter(|_| declares_adversarial(content))
        .and_then(|stored| {
            let pinned = pinned_authority(
                record.kind,
                record.principal_id.to_bytes(),
                stored.consent_epoch,
                stored.consent_decision_digest,
            );
            let content = (content, stored);
            derived_plan(claim, member, content, pinned.clone(), &sources, installed)
                .filter(|plan| plan.plan_digest == stored.plan_digest)
                .map(|plan| (plan, pinned))
        });
    pre_fork_check(PlanComparisonV1 {
        plan_digest: rebuilt.is_some(),
        profile,
    })
    .and_then(|()| rebuilt.ok_or(INTERNAL))
    .map(|(plan, authority)| RebuiltMemberV1 {
        authority,
        scope: sources.room.scope,
        participants: sources.room.participants,
        provenance: ForkProvenanceV1 {
            descriptor_hash: plan.room_digest,
            parent_logical_head_seq: plan.parent_cut_seq,
            parent_logical_head_digest: plan.parent_cut_digest,
            tick_boundary_seq: plan.parent_cut_seq,
            scheduler_seed: sources.room.scheduler_seed,
            plugin_composition_hash: sources.room.plugin_composition_hash,
        },
        plan,
    })
}

/// A content record that is missing or damaged is the Gateway's own fault.
const fn content_refusal(error: InterventionValuesErrorV1) -> PlanRebuildErrorV1 {
    match error {
        InterventionValuesErrorV1::Missing | InterventionValuesErrorV1::Corrupt => {
            PlanRebuildErrorV1::Answer(INTERNAL)
        }
        InterventionValuesErrorV1::Erased => PlanRebuildErrorV1::Answer(INPUT_DELETED),
        InterventionValuesErrorV1::Host(error) => PlanRebuildErrorV1::Host(error),
        InterventionValuesErrorV1::Authority(error) => PlanRebuildErrorV1::Authority(error),
    }
}

/// The answer for a room that a plan can't read.
const fn absent_room_answer(room: RoomSourcesErrorV1) -> FailureAnswerV1 {
    if matches!(room, RoomSourcesErrorV1::Erased) {
        INPUT_DELETED
    } else {
        INTERNAL
    }
}

/// A room lost for good ends the member; every other failure keeps its cause.
const fn source_refusal(error: CommitSourcesErrorV1) -> PlanRebuildErrorV1 {
    match error {
        CommitSourcesErrorV1::Room(
            room @ (RoomSourcesErrorV1::NotFound
            | RoomSourcesErrorV1::Unreadable
            | RoomSourcesErrorV1::Erased),
        ) => PlanRebuildErrorV1::Answer(absent_room_answer(room)),
        CommitSourcesErrorV1::Room(RoomSourcesErrorV1::Host(error))
        | CommitSourcesErrorV1::Parent(
            ConsentSnapshotReadErrorV1::Host(error) | ConsentSnapshotReadErrorV1::Read(error),
        ) => PlanRebuildErrorV1::Host(error),
        CommitSourcesErrorV1::Room(RoomSourcesErrorV1::Authority(error))
        | CommitSourcesErrorV1::Parent(ConsentSnapshotReadErrorV1::Authority(error)) => {
            PlanRebuildErrorV1::Authority(error)
        }
    }
}

/// The room and parent sources of the claim and the Tick its parent cut ends.
fn load_cut_sources(
    host: &mut ErasureExecutionHostV1,
    record: &ClaimRecordV1,
) -> Result<(CommitSourcesV1, u64), PlanRebuildErrorV1> {
    load_commit_sources(host, &record.scenario_room, &record.parent_cut)
        .map_err(source_refusal)
        .and_then(|sources| {
            parent_cut_tick(host, &record.parent_cut).map(|cut_tick| (sources, cut_tick))
        })
}

/// The Tick the claim's parent cut ends.
fn parent_cut_tick(
    host: &mut ErasureExecutionHostV1,
    cut: &ParentCutV1,
) -> Result<u64, PlanRebuildErrorV1> {
    let parent = TimelineId::from_ulid(cut.timeline_id);
    let seq = Seq::from_u64(cut.seq);
    host.read_fenced(|reads| reads.cut_tick_at(parent, seq))
        .map_err(|error| source_refusal(CommitSourcesErrorV1::Parent(error)))
        .and_then(|found| match found {
            FactualCutV1::Boundary { cut_tick } => Ok(cut_tick),
            // The engine's admission refuses a cut inside a Tick.
            FactualCutV1::MidTick { .. } => Err(PlanRebuildErrorV1::Answer(INTERNAL)),
        })
}

/// `installed` with the cut Tick `cut_tick`.
fn at_cut(installed: InstalledAdmissionV1, cut_tick: u64) -> InstalledAdmissionV1 {
    InstalledAdmissionV1 {
        bindings: PlanBindingsV1 {
            parent_cut_tick: cut_tick,
            ..installed.bindings
        },
        ..installed
    }
}

/// Rebuild the plan of member `member` of the claim and check it before its
/// Fork Timeline is created.
///
/// `installed` holds what the host binds now. Of its bindings, the room values,
/// parent Timeline, cut sequence, cut digest, cut Tick and requested claim are
/// replaced by the values the claim fixes, and `plan_id` and
/// `exogenous_descriptors` are derived for the member. Each Intervention's
/// schema is taken from its targets, as at the commit.
///
/// `composition_unchanged` says whether the installed registry's structural
/// `composition()` equals that of the registry built for the Fork.
///
/// # Errors
/// The refusal of the content, room or parent read, then
/// `incompatible-profile` when the composition, profile or trust policy
/// changed, and `internal-safe-failure` when the cut ends no Tick, an ensemble
/// declares no adversarial member or the plan otherwise differs from the stored
/// one.
pub fn rebuild_member_plan(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    member: u8,
    installed: InstalledAdmissionV1,
    composition_unchanged: bool,
) -> Result<RebuiltMemberV1, PlanRebuildErrorV1> {
    let record = claim.record;
    let content = load_claim_content(host, claim.entity, record).map_err(content_refusal)?;
    let (sources, cut_tick) = load_cut_sources(host, record)?;
    checked_member(
        claim,
        member,
        &content,
        sources,
        at_cut(installed, cut_tick),
        composition_unchanged,
    )
    .map_err(PlanRebuildErrorV1::Answer)
}

/// Why a resumed committed member was not rebuilt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResumeRefusalV1 {
    /// The member ends with this answer.
    Member(FailureAnswerV1),
    /// The claim ends with its host terminal marker only.
    Claim(ClaimEndV1),
    /// A read failed that may succeed later: nothing is written.
    Unread,
    /// The store's mode binding is stale: stop the process.
    Stale,
    /// The host is poisoned or the consent read authority is fenced: nothing
    /// may be written until an operator restarts the process.
    Held,
}

/// A lost room or a record that does not fit ends the claim.
const CORRUPT: ResumeRefusalV1 = ResumeRefusalV1::Claim(ClaimEndV1::Corrupt);

/// How a refused read of a committed member is answered.
const fn read_answer(refusal: WriteRefusalV1) -> ResumeRefusalV1 {
    match refusal {
        WriteRefusalV1::Erased => ResumeRefusalV1::Claim(ClaimEndV1::InputDeleted),
        WriteRefusalV1::Stale => ResumeRefusalV1::Stale,
        WriteRefusalV1::Refused => ResumeRefusalV1::Unread,
    }
}

/// How a consent read authority's refusal is answered.
const fn authority_answer(error: ConsentAuthorityErrorV1) -> ResumeRefusalV1 {
    match error {
        ConsentAuthorityErrorV1::Busy => ResumeRefusalV1::Unread,
        ConsentAuthorityErrorV1::LeaseFenced | ConsentAuthorityErrorV1::Quarantined => {
            ResumeRefusalV1::Held
        }
    }
}

/// How a resume ends for a room that it can't read.
const fn absent_room_end(room: RoomSourcesErrorV1) -> ResumeRefusalV1 {
    if matches!(room, RoomSourcesErrorV1::Erased) {
        ResumeRefusalV1::Claim(ClaimEndV1::InputDeleted)
    } else {
        CORRUPT
    }
}

/// A lost room ends the claim; only the Fork, parent and content reads say
/// that an input is erased.
const fn room_resume(error: RoomSourcesErrorV1) -> ResumeRefusalV1 {
    match error {
        room @ (RoomSourcesErrorV1::NotFound
        | RoomSourcesErrorV1::Unreadable
        | RoomSourcesErrorV1::Erased) => absent_room_end(room),
        RoomSourcesErrorV1::Host(ErasureHostErrorV1::AccessFrozen) => ResumeRefusalV1::Unread,
        RoomSourcesErrorV1::Host(error) => read_answer(refusal_of(error)),
        RoomSourcesErrorV1::Authority(error) => authority_answer(error),
    }
}

/// An erased content record ends the claim, so that no result is written; any
/// other refusal is answered as in an ordinary rebuild.
const fn content_resume(error: InterventionValuesErrorV1) -> ResumeRefusalV1 {
    if matches!(error, InterventionValuesErrorV1::Erased) {
        return ResumeRefusalV1::Claim(ClaimEndV1::InputDeleted);
    }
    match content_refusal(error) {
        PlanRebuildErrorV1::Answer(answer) => ResumeRefusalV1::Member(answer),
        PlanRebuildErrorV1::Host(error) => read_answer(refusal_of(error)),
        PlanRebuildErrorV1::Authority(error) => authority_answer(error),
    }
}

/// The cut Tick the frontier fixes, unless its field 13 or 15 does not fit
/// member `member` of the claim.
fn committed_cut_tick(
    claim: ClaimRefV1<'_>,
    member: u8,
    binding: Option<FrontierSuffixBindingV1>,
) -> Option<u64> {
    let admitted = worker_identities(claim.claim_event_id, member).provenance_digest;
    binding
        .filter(|binding| *binding.provenance_digest.as_bytes() == admitted)
        .and_then(|binding| {
            let horizon = u64::from(claim.record.horizon_ticks);
            binding.endogenous_suffix_end_tick.checked_sub(horizon)
        })
}

/// The records of the committed generation `at`, unless one is lost.
fn committed_frontier(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    at: ForkGenerationV1,
) -> Result<CommittedV1, ResumeRefusalV1> {
    committed_record(host, claim, at.fork, Ok(at))
        .map_err(read_answer)
        .and_then(|held| match held {
            ForkHeldV1::Committed(committed) => Ok(committed),
            ForkHeldV1::Lost => Err(CORRUPT),
        })
}

/// A failed read on a poisoned host holds the member.
fn unless_poisoned(host: &mut ErasureExecutionHostV1, refusal: ResumeRefusalV1) -> ResumeRefusalV1 {
    match refusal {
        ResumeRefusalV1::Unread if host_poisoned(host) => ResumeRefusalV1::Held,
        other => other,
    }
}

/// The receipt of the committed generation `at`.
///
/// # Errors
/// As [`rebuild_committed_member_plan`] answers its receipt read: an erased
/// Fork, a receipt that is lost, then a failed read.
pub fn reload_receipt(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    at: ForkGenerationV1,
) -> Result<CounterfactualGenerationReceiptV1, ResumeRefusalV1> {
    committed_receipt(host, claim, at)
        .map_err(read_answer)
        .and_then(|receipt| receipt.ok_or(CORRUPT))
        .map_err(|refusal| unless_poisoned(host, refusal))
}

/// Rebuild the plan of member `member`, which committed generation `at`,
/// without reading the parent.
///
/// The parent cut digest and the cut Tick come from the generation's frontier,
/// and the other values as [`rebuild_member_plan`] takes them.
///
/// # Errors
/// In read order: an erased Fork or parent, a generation record that is lost or
/// does not fit the claim, a lost room, the content record, which ends the
/// claim when erased, then the pre-Fork check of [`rebuild_member_plan`]. A
/// read that failed on a poisoned host is [`ResumeRefusalV1::Held`].
pub fn rebuild_committed_member_plan(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    member: u8,
    at: ForkGenerationV1,
    installed: InstalledAdmissionV1,
    composition_unchanged: bool,
) -> Result<RebuiltMemberV1, ResumeRefusalV1> {
    committed_rebuild(host, claim, member, at, installed, composition_unchanged)
        .map_err(|refusal| unless_poisoned(host, refusal))
}

/// [`rebuild_committed_member_plan`] before the poisoned host probe.
fn committed_rebuild(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    member: u8,
    at: ForkGenerationV1,
    installed: InstalledAdmissionV1,
    composition_unchanged: bool,
) -> Result<RebuiltMemberV1, ResumeRefusalV1> {
    let record = claim.record;
    let committed = committed_frontier(host, claim, at)?;
    let cut_tick = committed_cut_tick(claim, member, committed.suffix_binding).ok_or(CORRUPT)?;
    let room = load_room_sources(host, &record.scenario_room).map_err(room_resume)?;
    let content = load_claim_content(host, claim.entity, record).map_err(content_resume)?;
    if stored_member(&content, member).map(|stored| stored.plan_digest)
        != Some(committed.plan_digest)
    {
        return Err(CORRUPT);
    }
    let sources = CommitSourcesV1 {
        room,
        parent_cut_digest: committed.parent_cut_digest,
    };
    checked_member(
        claim,
        member,
        &content,
        sources,
        at_cut(installed, cut_tick),
        composition_unchanged,
    )
    .map_err(ResumeRefusalV1::Member)
}

pub mod evidence_plan;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;
