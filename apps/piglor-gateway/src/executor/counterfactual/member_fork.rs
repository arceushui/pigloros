//! The host side of a member's worker steps before its generation.
//!
//! [`fork_member`] rebuilds the member's plan, compares the structural
//! composition and creates the Fork Timeline, all in one store command. Its
//! caller holds the member guard across that command. The two probes answer
//! what the run asks about a failed step.

use pos_core::{ErasureHostErrorV1, ErasureReferenceV1, Seq, TimelineId};
use pos_runtime::{ErasureExecutionHostV1, PluginComposition};

use super::{
    claim_records::ClaimRefV1,
    claim_run::WriteRefusalV1,
    commit::AdmittedInputsV1,
    held_member::check_erasure,
    member_run::ForkRefusalV1,
    plan_rebuild::{rebuild_member_plan, PlanRebuildErrorV1, RebuiltMemberV1},
    records::fork_operation,
    timelines::CounterfactualTimelinesV1,
    worker::{pre_fork_check, PlanComparisonV1},
};

/// What the host supplies for one member's pre-Fork check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreForkInputsV1 {
    /// What the host binds for the member's plan, as [`rebuild_member_plan`]
    /// takes it.
    pub admitted: AdmittedInputsV1,
    /// The composition of the installed registry.
    pub installed: PluginComposition,
    /// The composition of the registry built for the Fork.
    pub built: PluginComposition,
}

/// A member whose Fork Timeline exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkedMemberV1 {
    /// The member's Fork Timeline.
    pub timeline_id: TimelineId,
    /// The plan and provenance the later steps run under.
    pub rebuilt: RebuiltMemberV1,
}

/// The structural composition check, made next to the composition hash check.
fn same_composition(
    installed: &PluginComposition,
    built: &PluginComposition,
) -> Result<(), ForkRefusalV1> {
    pre_fork_check(PlanComparisonV1 {
        plan_digest: true,
        profile: installed == built,
    })
    .map_err(ForkRefusalV1::Check)
}

/// Create the member's Fork Timeline at the claim's parent cut, with arguments
/// that are the same on every restart.
fn create_fork(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    member: u8,
) -> Result<TimelineId, ErasureHostErrorV1> {
    let operation = ErasureReferenceV1::from_digest(fork_operation(claim.claim_event_id, member));
    let cut = &claim.record.parent_cut;
    let parent = TimelineId::from_ulid(cut.timeline_id);
    let name = format!("counterfactual-fork-{}-{member}", claim.claim_event_id);
    host.command_sender()
        .and_then(|mut commands| {
            commands.fork_timeline_identified(operation, parent, Seq::from_u64(cut.seq), &name)
        })
        .map(|timeline| timeline.id())
}

/// Check the rebuilt plan of member `member` and create its Fork Timeline.
///
/// A restart gets the same Fork Timeline back, with nothing written again. The
/// Timeline is added to `timelines` in the same call.
///
/// # Errors
/// The refusal of the plan rebuild, then `incompatible-profile` for a
/// structural composition that differs, then the host's refusal of the Fork
/// Timeline. A refusal of either check writes nothing.
pub fn fork_member(
    host: &mut ErasureExecutionHostV1,
    timelines: &mut CounterfactualTimelinesV1,
    claim: ClaimRefV1<'_>,
    member: u8,
    inputs: PreForkInputsV1,
) -> Result<ForkedMemberV1, ForkRefusalV1> {
    let PreForkInputsV1 {
        admitted,
        installed,
        built,
    } = inputs;
    let rebuilt = rebuild_member_plan(host, claim, member, admitted)
        .map_err(PlanRebuildErrorV1::fork_refusal)?;
    same_composition(&installed, &built)?;
    let timeline_id = create_fork(host, claim, member).map_err(ForkRefusalV1::Create)?;
    timelines.insert_member(claim.claim_event_id, member, timeline_id);
    Ok(ForkedMemberV1 {
        timeline_id,
        rebuilt,
    })
}

/// Whether the host's probe read also answers that recovery is unavailable.
#[must_use]
pub fn host_poisoned(host: &mut ErasureExecutionHostV1) -> bool {
    matches!(
        host.read_sender().map(drop),
        Err(ErasureHostErrorV1::RecoveryUnavailable)
    )
}

/// Whether the claim's parent, or the member's Fork Timeline when it has one,
/// is erased.
#[must_use]
pub fn member_input_erased(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    child: Option<TimelineId>,
) -> bool {
    let parent = TimelineId::from_ulid(claim.record.parent_cut.timeline_id);
    std::iter::once(parent)
        .chain(child)
        .any(|timeline| check_erasure(host, timeline) == Err(WriteRefusalV1::Erased))
}

#[cfg(test)]
#[cfg(target_os = "linux")]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
