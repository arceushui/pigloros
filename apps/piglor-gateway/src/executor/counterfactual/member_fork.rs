//! The host side of a member's worker steps before its generation.
//!
//! [`fork_member`] rebuilds the member's plan, compares the structural
//! composition and creates the Fork Timeline, all in one store command.
//! [`resume_fork`] does the same for a member that committed a generation,
//! whose Fork Timeline exists. The caller holds the member guard across either
//! command. The two probes answer what the run asks about a failed step.

use std::sync::{PoisonError, RwLock};

use pos_core::{
    EntityId, ErasureHostErrorV1, ErasureReferenceV1, ForkGenerationV1, Seq, TimelineId,
};
use pos_runtime::{ErasureExecutionHostV1, PluginComposition};

use super::{
    admission::InstalledAdmissionV1,
    claim_records::ClaimRefV1,
    claim_run::WriteRefusalV1,
    held_member::check_erasure,
    member_run::ForkRefusalV1,
    plan_rebuild::{
        rebuild_committed_member_plan, rebuild_member_plan, PlanRebuildErrorV1, RebuiltMemberV1,
        ResumeRefusalV1,
    },
    records::fork_operation,
    timelines::CounterfactualTimelinesV1,
};
use crate::executor::scenario_room::recorded_room;

/// What the host supplies for one member's pre-Fork check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreForkInputsV1 {
    /// What the host binds for the member's plan, as [`rebuild_member_plan`]
    /// takes it.
    pub admission: InstalledAdmissionV1,
    /// The composition of the installed registry.
    pub installed: PluginComposition,
    /// The composition of the registry built for the Fork.
    pub built: PluginComposition,
    /// Whether the member's execution profile admits every model of `built`.
    pub models_admitted: bool,
}

impl PreForkInputsV1 {
    /// Whether the Fork's composition is the installed one and every model in
    /// it is admitted.
    fn unchanged(&self) -> bool {
        self.installed == self.built && self.models_admitted
    }
}

/// A member whose Fork Timeline exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkedMemberV1 {
    /// The member's Fork Timeline.
    pub timeline_id: TimelineId,
    /// The plan and provenance the later steps run under.
    pub rebuilt: RebuiltMemberV1,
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
/// Timeline is added to `timelines` under one write lock with its creation, so
/// no check sees the Fork without it.
///
/// # Errors
/// The refusal of the plan rebuild, which answers a composition that differs,
/// in structure or models, or holds a model the profile does not admit as
/// `incompatible-profile`, then the host's refusal of the Fork
/// Timeline. A refused rebuild writes nothing.
pub fn fork_member(
    host: &mut ErasureExecutionHostV1,
    timelines: &RwLock<CounterfactualTimelinesV1>,
    claim: ClaimRefV1<'_>,
    member: u8,
    inputs: PreForkInputsV1,
) -> Result<ForkedMemberV1, ForkRefusalV1> {
    let unchanged = inputs.unchanged();
    let PreForkInputsV1 { admission, .. } = inputs;
    let rebuilt = rebuild_member_plan(host, claim, member, admission, unchanged)
        .map_err(PlanRebuildErrorV1::fork_refusal)?;
    let mut set = timelines.write().unwrap_or_else(PoisonError::into_inner);
    let timeline_id = create_fork(host, claim, member).map_err(ForkRefusalV1::Create)?;
    set.insert_member(claim.claim_event_id, member, timeline_id);
    drop(set);
    Ok(ForkedMemberV1 {
        timeline_id,
        rebuilt,
    })
}

/// Rebuild the plan of member `member`, which committed generation `at`, and
/// add its Fork Timeline to `timelines`.
///
/// No Fork Timeline call is made, and the parent is not read.
///
/// # Errors
/// The refusal of [`rebuild_committed_member_plan`]. The Timeline is added
/// whether or not the rebuild is refused.
pub fn resume_fork(
    host: &mut ErasureExecutionHostV1,
    timelines: &RwLock<CounterfactualTimelinesV1>,
    claim: ClaimRefV1<'_>,
    member: u8,
    at: ForkGenerationV1,
    inputs: PreForkInputsV1,
) -> Result<ForkedMemberV1, ResumeRefusalV1> {
    let unchanged = inputs.unchanged();
    let PreForkInputsV1 { admission, .. } = inputs;
    timelines
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .insert_member(claim.claim_event_id, member, at.fork);
    rebuild_committed_member_plan(host, claim, member, at, admission, unchanged).map(|rebuilt| {
        ForkedMemberV1 {
            timeline_id: at.fork,
            rebuilt,
        }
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

/// Whether the claim's parent, its room, or the member's Fork Timeline when it
/// has one, is erased.
#[must_use]
pub fn member_input_erased(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    child: Option<TimelineId>,
) -> bool {
    let parent = TimelineId::from_ulid(claim.record.parent_cut.timeline_id);
    let room_id = EntityId::from_ulid(claim.record.scenario_room.room_id);
    let room = recorded_room(host, room_id).ok().flatten();
    [Some(parent), room, child]
        .into_iter()
        .flatten()
        .any(|timeline| check_erasure(host, timeline) == Err(WriteRefusalV1::Erased))
}

#[cfg(test)]
#[cfg(target_os = "linux")]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;
