//! The plan of a claim member, rebuilt before its Fork Timeline is created.
//!
//! The claim and its content record give the request, the consent values, the
//! requested claim and the parent cut. The room revision and the parent
//! Timeline give their digests. The host gives the other plan bindings. The
//! rebuilt digest must equal the one the content record stored.

use pos_conformance::counterfactual::plan::CounterfactualPlanV1;
use pos_core::{ConsentAuthorityErrorV1, ErasureHostErrorV1};
use pos_runtime::counterfactual::request_plan::PlanBindingsV1;
use pos_runtime::{ConsentSnapshotReadErrorV1, ErasureExecutionHostV1};

use super::{
    claim_records::ClaimRefV1,
    commit::{
        horizon_of, load_claim_content, load_commit_sources, pinned_authority, replay_claim_of,
        AdmittedInputsV1, CommitSourcesErrorV1, CommitSourcesV1, InterventionValuesErrorV1,
        MemberPlanner, RoomSourcesErrorV1, StoredContentV1,
    },
    host_inputs::authority::{PinnedAuthorityV1, RoomScopeV1},
    member_run::{ForkRefusalV1, GuardFailureV1},
    records::{
        ClaimRecordV1, ConditionV1, ForkProvenanceV1, InterventionRequestV1, RequestedClaimV1,
    },
    run::{FailureAnswerV1, FailureCodeV1},
    worker::{pre_fork_check, stale_pin, PlanComparisonV1},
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
            .plan_digests
            .get(usize::from(member))
            .zip(ensemble.request.forks.get(usize::from(member)))
            .map(|(plan_digest, fork)| StoredMemberV1 {
                request_digest: ensemble.request_digest,
                plan_digest: *plan_digest,
                consent_epoch: ensemble.consent_epoch,
                consent_decision_digest: ensemble.consent_decision_digest,
                replay_claim: ensemble.replay_claim,
                interventions: &fork.interventions,
            }),
    }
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
    stored: StoredMemberV1<'_>,
    pinned: PinnedAuthorityV1,
    sources: &CommitSourcesV1,
    installed: AdmittedInputsV1,
) -> Option<CounterfactualPlanV1> {
    let record = claim.record;
    let inputs = AdmittedInputsV1 {
        bindings: PlanBindingsV1 {
            replay_claim: replay_claim_of(stored.replay_claim),
            ..sources.bind(&record.parent_cut, installed.bindings)
        },
        ..installed
    };
    let planner = MemberPlanner {
        consent_refs: &record.consent_refs,
        pinned,
        inputs: &inputs,
        entity: claim.entity,
        request_digest: stored.request_digest,
        horizon: horizon_of(record.horizon_ticks),
    };
    planner.member_plan(member, stored.interventions).ok()
}

/// Whether the composition, execution profile and trust policy all still match.
fn profile_unchanged(
    record: &ClaimRecordV1,
    bindings: &PlanBindingsV1,
    room_composition: [u8; 32],
    composition_unchanged: bool,
) -> bool {
    composition_unchanged
        && bindings.plugin_composition_digest == room_composition
        && bindings.execution_profile.profile_digest == record.profile_digest
        && bindings.trust_policy.snapshot_digest == record.trust_policy_digest
}

/// The rebuilt plan, unless the pre-Fork check ends the member.
fn checked_member(
    claim: ClaimRefV1<'_>,
    member: u8,
    content: &StoredContentV1,
    sources: CommitSourcesV1,
    installed: AdmittedInputsV1,
    composition_unchanged: bool,
) -> Result<RebuiltMemberV1, FailureAnswerV1> {
    let record = claim.record;
    let profile = profile_unchanged(
        record,
        &installed.bindings,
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
            derived_plan(claim, member, stored, pinned.clone(), &sources, installed)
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

/// A room lost for good ends the member; every other failure keeps its cause.
const fn source_refusal(error: CommitSourcesErrorV1) -> PlanRebuildErrorV1 {
    match error {
        CommitSourcesErrorV1::Room(
            RoomSourcesErrorV1::NotFound | RoomSourcesErrorV1::Unreadable,
        ) => PlanRebuildErrorV1::Answer(INTERNAL),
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

/// Rebuild the plan of member `member` of the claim and check it before its
/// Fork Timeline is created.
///
/// `installed` holds what the host binds now. Of its bindings, the room values,
/// parent Timeline, cut sequence, cut digest and requested claim are replaced
/// by the values the claim fixes, and `plan_id` and `exogenous_descriptors` are
/// derived for the member. Its `room` and `mode_profile_digest` are not read.
/// The caller must take `parent_cut_tick` from the claim's cut.
///
/// `composition_unchanged` says whether the installed registry's structural
/// `composition()` equals that of the registry built for the Fork.
///
/// # Errors
/// The refusal of the content, room or parent read, then
/// `incompatible-profile` when the composition, profile or trust policy
/// changed, and `internal-safe-failure` when an ensemble declares no
/// adversarial member or the plan otherwise differs from the stored one.
pub fn rebuild_member_plan(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    member: u8,
    installed: AdmittedInputsV1,
    composition_unchanged: bool,
) -> Result<RebuiltMemberV1, PlanRebuildErrorV1> {
    let record = claim.record;
    let content = load_claim_content(host, claim.entity, record).map_err(content_refusal)?;
    let sources = load_commit_sources(host, &record.scenario_room, &record.parent_cut)
        .map_err(source_refusal)?;
    checked_member(
        claim,
        member,
        &content,
        sources,
        installed,
        composition_unchanged,
    )
    .map_err(PlanRebuildErrorV1::Answer)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;
