//! A stager that declares a Fork's Ticks from the registered Drivers.
//!
//! The stager holds the registry restored over the Fork's prefix and steps its
//! Drivers from that state for every Tick, over the prefix followed by the
//! Tick's provisional window. Each Driver's declared step
//! takes its policy identity and one output authority per output from the
//! registry entry, so a Driver cannot declare an authority its output policy
//! does not bind. The stager never receives a store: the host supplies the
//! Fork's ancestry and its committed Event prefix once. Each Tick delivers the
//! Interventions effective at or before it to the Drivers that declared their target.

use pos_core::{ids::TimelineId, Event, Seq, TimelineMeta};

use super::coordinator::{
    CounterfactualDeclaringTickStagerV1, CounterfactualStagedTickV1, CounterfactualTickFailureV1,
    CounterfactualTickInputsV1,
};
use super::declared_observation::DeclaredDriverObservationV1;
use crate::driver::InterventionTargetV1;
use crate::registry::PluginRegistry;

/// Stages every Tick of a Fork as the steps its registered Drivers declare.
pub struct RegistryBackedStagerV1<'a> {
    registry: &'a mut PluginRegistry,
    fork: TimelineId,
    ancestry: Vec<TimelineMeta>,
    parent_cut_seq: Seq,
    committed_events: Vec<Event>,
}

impl<'a> RegistryBackedStagerV1<'a> {
    /// Build a stager over `registry`, restored over the prefix of `fork`
    /// through `parent_cut_seq`.
    ///
    /// `ancestry` is the Fork's ancestry from `pos_core::fork_ancestry`, and
    /// `committed_events` the host-filtered Event prefix of the Fork through
    /// `parent_cut_seq`.
    #[must_use]
    pub const fn new(
        registry: &'a mut PluginRegistry,
        fork: TimelineId,
        ancestry: Vec<TimelineMeta>,
        parent_cut_seq: Seq,
        committed_events: Vec<Event>,
    ) -> Self {
        Self {
            registry,
            fork,
            ancestry,
            parent_cut_seq,
            committed_events,
        }
    }
}

impl CounterfactualDeclaringTickStagerV1 for RegistryBackedStagerV1<'_> {
    fn stage_tick_with_dependencies(
        &mut self,
        inputs: &CounterfactualTickInputsV1<'_>,
    ) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1> {
        let steps = self
            .registry
            .step_fork_drivers(
                self.fork,
                &self.ancestry,
                self.parent_cut_seq,
                inputs.observed_through(),
                &self.committed_events,
                inputs.provisional_events(),
                inputs.effective_interventions(),
            )
            .map_err(|_| CounterfactualTickFailureV1)?;
        Ok(CounterfactualStagedTickV1 {
            steps,
            ..CounterfactualStagedTickV1::default()
        })
    }

    fn declared_intervention_targets(&self) -> Vec<InterventionTargetV1> {
        self.registry.declared_intervention_targets()
    }

    fn declared_driver_observations(&self) -> Vec<DeclaredDriverObservationV1> {
        self.registry.declared_driver_observations()
    }
}
