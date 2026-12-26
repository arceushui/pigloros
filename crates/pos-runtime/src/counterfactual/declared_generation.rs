//! A dry run of the first generation's declared dependency graph.
//!
//! The dry run stages every Tick of a plan through the same seam the
//! coordinator stages with, so the nodes and edges it returns are the records
//! admission and the suffix will commit for a stager that declares the same
//! steps. It reads the Fork's inherited prefix through the lent port and the
//! delivered Intervention values through the host's value port, and writes
//! nothing, so a host can predict the graph its frontier source must report
//! before it admits.
//!
//! Each later Tick is staged over a synthesized provisional window of the same
//! shape as the suffix's, built from the earlier Ticks' drafts: each Event
//! takes the `Seq` the committed Tick will give it, the drafted entity, type,
//! payload, schema version, causation and correlation, and the payload's
//! BLAKE3 hash. The store assigns the Event ID, origin, signature and, unless
//! the draft sets one, wall time, so those are placeholders here.

use pos_conformance::counterfactual::plan::CounterfactualPlanV1;
use pos_core::{
    DependencyEdgeRecordV1, DependencyNodeRecordV1, Event, EventDraft, EventId,
    FactualDependencyErrorV1, FactualPrefixReadPortV1, ForkGenerationV1, Hash, Seq, WallTime,
};
use ulid::Ulid;

use super::carry::ProvisionalCarryV1;
use super::coordinator::{
    stage_declared_tick, CounterfactualAdmissionErrorV1, CounterfactualDeclaringTickStagerV1,
    TickStageV1,
};
use super::host_ports::CounterfactualInterventionValueReadPortV1;
use super::window::ProvisionalWindowV1;

/// The nodes and edges one generation declares, in Tick order.
///
/// Within a Tick the nodes are in canonical order, and the nodes and edges of
/// the Ticks follow one another from the first Tick to the horizon.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CounterfactualDeclaredGenerationV1 {
    /// Every declared node, including the plan's Intervention roots.
    pub nodes: Vec<DependencyNodeRecordV1>,
    /// Every declared edge.
    pub edges: Vec<DependencyEdgeRecordV1>,
}

/// Declare every Tick of `plan` from `first_tick`, the frontier Tick the
/// admission will stage, through the plan's horizon.
///
/// `fork_logical_head` is the Fork's committed head before the first Tick's
/// Events. The first Tick commits its drafts alone; every later Tick commits
/// its drafts followed by one checkpoint Event. A step that reads an Event of
/// an earlier Tick of the generation therefore resolves to the node at the
/// `Seq` the committed Tick will give it.
///
/// Only the staging seam's checks and the window bound run here. Plan
/// validation, authorization, the Fork's basis and the frontier derivation are
/// the caller's.
///
/// # Errors
/// Returns the first error the coordinator's staging gives for a Tick: a
/// rejected or failed Intervention value read, a failed stager, a rejected
/// declaration, or a failed prefix read; and
/// `DriverDeclarationRejected(SetExhausted)` when the provisional window of a
/// Tick is over its bounds, as the suffix would.
pub fn declare_generation<S: ?Sized + FactualPrefixReadPortV1>(
    stager: &mut impl CounterfactualDeclaringTickStagerV1,
    values: &dyn CounterfactualInterventionValueReadPortV1,
    store: &S,
    plan: &CounterfactualPlanV1,
    generation: ForkGenerationV1,
    (first_tick, fork_logical_head): (u64, u64),
) -> Result<CounterfactualDeclaredGenerationV1, CounterfactualAdmissionErrorV1> {
    let mut walk = DeclaredWalkV1 {
        store,
        values,
        plan,
        generation,
        carry: ProvisionalCarryV1::new(&plan.interventions),
        after_tick: plan.parent_cut_tick,
        next_seq: fork_logical_head.saturating_add(1),
        checkpoint: 0,
        observed_through: Seq::from_u64(plan.parent_cut_seq),
        window: ProvisionalWindowV1::new(&stager.declared_observation().driver_observations),
        declared: CounterfactualDeclaredGenerationV1::default(),
    };
    (first_tick..=plan.horizon_tick).try_for_each(|tick| walk.stage(stager, tick))?;
    Ok(walk.declared)
}

/// The state carried from one declared Tick to the next.
struct DeclaredWalkV1<'a, S: ?Sized> {
    store: &'a S,
    values: &'a dyn CounterfactualInterventionValueReadPortV1,
    plan: &'a CounterfactualPlanV1,
    generation: ForkGenerationV1,
    carry: ProvisionalCarryV1,
    after_tick: u64,
    next_seq: u64,
    checkpoint: u64,
    observed_through: Seq,
    window: ProvisionalWindowV1,
    declared: CounterfactualDeclaredGenerationV1,
}

impl<S: ?Sized + FactualPrefixReadPortV1> DeclaredWalkV1<'_, S> {
    /// Stage `tick` and fold its record in as if it had committed.
    fn stage(
        &mut self,
        stager: &mut impl CounterfactualDeclaringTickStagerV1,
        tick: u64,
    ) -> Result<(), CounterfactualAdmissionErrorV1> {
        let (batch, record) = self.ensure_window_fits().and_then(|()| {
            stage_declared_tick(
                stager,
                self.store,
                &TickStageV1 {
                    plan: self.plan,
                    generation: self.generation,
                    tick,
                    after_tick: self.after_tick,
                    carry: &self.carry,
                    observed_through: self.observed_through,
                    window: self.window.events(),
                    values: self.values,
                },
            )
        })?;
        self.carry.record_committed(&record, self.next_seq);
        self.retain(batch.drafts());
        let events = (batch.drafts().len() as u64).saturating_add(self.checkpoint);
        self.next_seq = self.next_seq.saturating_add(events);
        self.observed_through = Seq::from_u64(self.next_seq.saturating_sub(1));
        self.checkpoint = 1;
        self.after_tick = tick;
        self.declared.nodes.extend_from_slice(record.nodes());
        self.declared.edges.extend_from_slice(record.edges());
        Ok(())
    }

    /// Refuse to stage a Tick over a window that is over its bounds.
    const fn ensure_window_fits(&self) -> Result<(), CounterfactualAdmissionErrorV1> {
        if self.window.is_full() {
            Err(CounterfactualAdmissionErrorV1::DriverDeclarationRejected(
                FactualDependencyErrorV1::SetExhausted,
            ))
        } else {
            Ok(())
        }
    }

    /// Fold one Tick's drafts, whose first takes `next_seq`, into the window.
    fn retain(&mut self, drafts: &[EventDraft]) {
        for (seq, draft) in (self.next_seq..).zip(drafts) {
            self.window.retain(&synthesized_event(seq, draft));
        }
    }
}

/// The Event the committed `draft` at `seq` will be, with placeholders for
/// what the store assigns. Its ID has a zero ULID timestamp, so it names no
/// stored Event.
fn synthesized_event(seq: u64, draft: &EventDraft) -> Event {
    Event {
        id: EventId::from_ulid(Ulid::from(u128::from(seq))),
        entity: draft.entity,
        event_type: draft.event_type.clone(),
        payload: draft.payload.clone(),
        wall_time: draft.wall_time.unwrap_or(WallTime::from_micros(0)),
        seq: Seq::from_u64(seq),
        causation_id: draft.causation_id,
        correlation_id: draft.correlation_id,
        schema_version: draft.schema_version,
        signature: None,
        signature_identity: None,
        origin: None,
        payload_hash: Hash::from_bytes(*blake3::hash(draft.payload.as_slice()).as_bytes()),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
