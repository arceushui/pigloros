//! The declared steps of the registered Drivers on a Fork.
//!
//! A Fork's recomputation Tick is declared by stepping every registered Driver
//! against the immutable prefix the Fork inherits at its cut. The step stages
//! no Driver state: each call aborts what it staged, so the same registry
//! stages the same steps for every Tick and for a resumed run.

use pos_conformance::counterfactual::InterventionV1;
use pos_core::{
    ids::{PluginId, TimelineId},
    output_policy::OutputAuthorityV1,
    Event, Hash, Seq, TimelineMeta,
};

use super::{
    factual_dependencies::output_authorities, owner_id::entry_identity, AnchoredSelection,
    OperationContext, PassInputs, PendingStep, PluginEntry, PluginRegistry,
};
use crate::{
    counterfactual::coordinator::CounterfactualDeclaredStepV1,
    driver::{DeclaredOutputV1, InterventionInputV1, InterventionTargetV1, StepOutput},
    error::RuntimeError,
};

impl PluginRegistry {
    /// Step every registered Driver against the Fork's prefix through
    /// `observed_through` and return each Driver's declared step.
    ///
    /// The Driver at position `i` (0-based among the stepped Drivers) holds
    /// scheduler position `i + 1`. Each step carries the Driver's owner ID, its
    /// replay identity, its own output, and the replay obligation its output
    /// policy declares for every output. `committed_events` is the
    /// host-filtered Event prefix of the Fork through `observed_through`.
    /// `interventions` are the Interventions effective at the Tick; each
    /// Driver sees those that match a target it declared. The staged Driver
    /// state is aborted before the call returns.
    ///
    /// # Errors
    /// Returns the fence, profile, Driver or draft validation error of the
    /// anchored pass, or the abort error of a Driver that panics while its
    /// staged state is discarded.
    pub fn step_fork_drivers(
        &mut self,
        fork: TimelineId,
        ancestry: &[TimelineMeta],
        observed_through: Seq,
        committed_events: &[Event],
        interventions: &[InterventionV1],
    ) -> Result<Vec<CounterfactualDeclaredStepV1>, RuntimeError> {
        let delivered: Vec<InterventionInputV1> = interventions
            .iter()
            .filter_map(intervention_input)
            .collect();
        self.step_anchored_transaction(
            fork,
            ancestry,
            observed_through,
            AnchoredSelection::All,
            PassInputs {
                events: committed_events,
                interventions: &delivered,
            },
            &OperationContext::Public,
        )?;
        let pending: Vec<PendingStep> = self.pending_step.take().into_iter().collect();
        let steps: Vec<CounterfactualDeclaredStepV1> = pending
            .iter()
            .flat_map(|staged| self.declared_steps(staged))
            .collect();
        let staged: Vec<PluginId> = pending
            .into_iter()
            .flat_map(|staged| staged.driver_ids)
            .collect();
        self.abort_drivers(&staged).map_or(Ok(steps), Err)
    }

    /// The declared step of each Driver the pass staged, in schedule order.
    fn declared_steps(&self, pending: &PendingStep) -> Vec<CounterfactualDeclaredStepV1> {
        (1_u32..)
            .zip(&pending.driver_ids)
            .enumerate()
            .map(|(index, (position, id))| {
                declared_step(&self.plugins[id], position, pending, index)
            })
            .collect()
    }
}

/// The view of `intervention` a Driver may see, or `None` when it has no valid
/// digest.
fn intervention_input(intervention: &InterventionV1) -> Option<InterventionInputV1> {
    intervention.digest().ok().map(|digest| {
        InterventionInputV1::new(
            Hash::from_bytes(digest),
            InterventionTargetV1 {
                target_schema_id: intervention.target_schema_id,
                target_field: intervention.target_field.clone(),
            },
            intervention.target_entity_id.clone(),
            Hash::from_bytes(intervention.value_digest),
            intervention.effective_tick,
        )
    })
}

/// The declared step of the Driver at `index` of the pass.
fn declared_step(
    entry: &PluginEntry,
    scheduler_position: u32,
    pending: &PendingStep,
    index: usize,
) -> CounterfactualDeclaredStepV1 {
    let authorities = output_authorities(entry);
    let staged = &pending.factual;
    let outputs: Vec<DeclaredOutputV1> = staged.draft_ranges[index]
        .clone()
        .map(|draft_index| DeclaredOutputV1 {
            draft: pending.staged_drafts[draft_index].clone(),
            direct_inputs: staged.direct_inputs[draft_index].clone(),
        })
        .collect();
    let per_output: Vec<OutputAuthorityV1> = outputs
        .iter()
        .map(|output| authorities[output.draft.event_type.as_str()])
        .collect();
    CounterfactualDeclaredStepV1 {
        owner: entry.pass_state.owner_id.clone(),
        scheduler_position,
        policy_identity: entry_identity(entry),
        output: StepOutput {
            step_inputs: staged.step_inputs[index].clone(),
            outputs,
        },
        output_authorities: per_output,
    }
}
