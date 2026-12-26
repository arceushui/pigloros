//! The declared steps of the registered Drivers on a Fork.
//!
//! A Fork's recomputation Tick is declared by stepping every registered Driver
//! from its state at the cut, over the immutable prefix the Fork inherits
//! followed by the provisional window of the generation's earlier Ticks. The
//! step stages no Driver state: each call aborts what it staged, so the same
//! registry stages the same steps for the same window, on every Tick and for a
//! resumed run.
//!
//! The call fails closed with [`RuntimeError::ForkPassRefused`] when a Driver
//! with Event subscriptions does not stand at the parent cut with an empty
//! carried set, or when the pass would have to trim a Driver's forwarded
//! Events.

use pos_core::{
    ids::{PluginId, TimelineId},
    output_policy::OutputAuthorityV1,
    Event, Hash, Seq, TimelineMeta,
};

use super::{
    factual_dependencies::output_authorities, owner_id::entry_identity, AnchoredSelection,
    ForkEvidence, OperationContext, PassInputs, PendingStep, PluginEntry, PluginRegistry,
};
use crate::{
    counterfactual::coordinator::{CounterfactualDeclaredStepV1, DeliveredInterventionV1},
    driver::{DeclaredOutputV1, InterventionInputV1, StepOutput},
    error::RuntimeError,
};

impl PluginRegistry {
    /// Step every registered Driver on the Fork and return each Driver's
    /// declared step.
    ///
    /// The Driver at position `i` (0-based among the stepped Drivers) holds
    /// scheduler position `i + 1`. Each step carries the Driver's owner ID, its
    /// replay identity, its own output, and the replay obligation its output
    /// policy declares for every output.
    ///
    /// `prefix` is the host-filtered Event prefix of the Fork through
    /// `parent_cut_seq`, and `window` the committed Events of the generation's
    /// earlier Ticks, ending at or before `observed_through`. The Drivers are
    /// forwarded from the prefix followed by the window. A verified-prefix
    /// Driver's recovery evidence is `prefix` alone, ending at
    /// `parent_cut_seq`, and its verified-prefix Events continue with the
    /// window's.
    ///
    /// `interventions` are Interventions effective at or before the Tick, each
    /// with its checked value bytes; each Driver sees those that match a target
    /// it declared. The staged Driver state is aborted before the call returns.
    ///
    /// # Errors
    /// Returns [`RuntimeError::InvalidRecoveryEvidence`] before any Driver runs
    /// when a `window` Event is at or before `parent_cut_seq`, or after
    /// `observed_through`. Returns [`RuntimeError::ForkPassRefused`] before any
    /// Driver runs when a subscribing Driver's Event cursor is not
    /// `parent_cut_seq` or its carried set is not empty, and after the pass when
    /// a Driver's forwarded Events were trimmed. Otherwise returns the fence,
    /// profile, Driver or draft validation error of the anchored pass, or the
    /// abort error of a Driver that panics while its staged state is discarded.
    pub fn step_fork_drivers(
        &mut self,
        fork: TimelineId,
        ancestry: &[TimelineMeta],
        parent_cut_seq: Seq,
        observed_through: Seq,
        prefix: &[Event],
        window: &[Event],
        interventions: &[DeliveredInterventionV1<'_>],
    ) -> Result<Vec<CounterfactualDeclaredStepV1>, RuntimeError> {
        let delivered: Vec<InterventionInputV1> = interventions
            .iter()
            .filter_map(intervention_input)
            .collect();
        let committed = [prefix, window].concat();
        ensure_window_in_range(window, parent_cut_seq, observed_through)
            .and_then(|()| self.ensure_drivers_at_cut(parent_cut_seq))
            .and_then(|()| {
                self.step_anchored_transaction(
                    fork,
                    ancestry,
                    observed_through,
                    AnchoredSelection::All,
                    PassInputs {
                        events: &committed,
                        interventions: &delivered,
                        fork_evidence: Some(ForkEvidence {
                            prefix,
                            parent_cut_seq,
                        }),
                    },
                    &OperationContext::Public,
                )
            })?;
        let pending: Vec<PendingStep> = self.pending_step.take().into_iter().collect();
        let steps = self.untrimmed_steps(&pending, observed_through);
        let staged: Vec<PluginId> = pending
            .into_iter()
            .flat_map(|staged| staged.driver_ids)
            .collect();
        self.abort_drivers(&staged).map_or(steps, Err)
    }

    /// Refuse the pass unless every subscribing Driver stands at the cut.
    ///
    /// A pass over all Drivers steps every entry that has one, and refuses
    /// whole when one is unavailable, so the entries checked here are exactly
    /// the stepped Drivers.
    fn ensure_drivers_at_cut(&self, parent_cut_seq: Seq) -> Result<(), RuntimeError> {
        self.plugins
            .values()
            .filter(|entry| is_subscribing_driver(entry))
            .try_for_each(|entry| ensure_at_cut(entry, parent_cut_seq))
    }

    /// The declared steps of the pass, unless it trimmed a Driver's forwarded
    /// Events: then the Driver's cursor stays before `observed_through`.
    fn untrimmed_steps(
        &self,
        pending: &[PendingStep],
        observed_through: Seq,
    ) -> Result<Vec<CounterfactualDeclaredStepV1>, RuntimeError> {
        let trimmed = pending
            .iter()
            .flat_map(|staged| &staged.event_cursors)
            .find(|(_, cursor)| *cursor < observed_through);
        if let Some((id, _)) = trimmed {
            return Err(refused(&self.plugins[id], TRIMMED));
        }
        Ok(pending
            .iter()
            .flat_map(|staged| self.declared_steps(staged))
            .collect())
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

const CURSOR_NOT_AT_CUT: &str = "event cursor is not the parent cut";
const CARRIED_NOT_EMPTY: &str = "carried set is not empty";
const TRIMMED: &str = "forward plan trimmed";
const WINDOW_OUT_OF_RANGE: &str = "window event is outside the Fork pass range";

/// Require every `window` Event after the cut and no later than
/// `observed_through`.
fn ensure_window_in_range(
    window: &[Event],
    parent_cut_seq: Seq,
    observed_through: Seq,
) -> Result<(), RuntimeError> {
    if window
        .iter()
        .all(|event| event.seq > parent_cut_seq && event.seq <= observed_through)
    {
        Ok(())
    } else {
        Err(RuntimeError::InvalidRecoveryEvidence {
            reason: WINDOW_OUT_OF_RANGE,
        })
    }
}

fn is_subscribing_driver(entry: &PluginEntry) -> bool {
    entry.driver.is_some() && !entry.event_observation.event_subscriptions.is_empty()
}

/// Require `entry` to stand at the cut with nothing carried.
fn ensure_at_cut(entry: &PluginEntry, parent_cut_seq: Seq) -> Result<(), RuntimeError> {
    if entry.event_cursor != parent_cut_seq {
        Err(refused(entry, CURSOR_NOT_AT_CUT))
    } else if entry.pass_state.carried.is_empty() {
        Ok(())
    } else {
        Err(refused(entry, CARRIED_NOT_EMPTY))
    }
}

fn refused(entry: &PluginEntry, reason: &'static str) -> RuntimeError {
    RuntimeError::ForkPassRefused {
        driver: entry.name.clone(),
        reason,
    }
}

/// The view of `delivered` a Driver may see, or `None` when its Intervention
/// has no valid digest.
fn intervention_input(delivered: &DeliveredInterventionV1<'_>) -> Option<InterventionInputV1> {
    let intervention = delivered.intervention();
    intervention
        .digest()
        .ok()
        .map(|digest| InterventionInputV1 {
            root: Hash::from_bytes(digest),
            target_schema_id: intervention.target_schema_id,
            target_entity_id: intervention.target_entity_id.clone(),
            target_field: intervention.target_field.clone(),
            value_digest: Hash::from_bytes(intervention.value_digest),
            value: delivered.shared_value(),
            effective_tick: intervention.effective_tick,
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
