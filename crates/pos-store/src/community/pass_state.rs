//! The Memory domain's pass state and its pass read port (#560 A4c-1;
//! ADR-129 revisions 10, 11, 13 and 14).
//!
//! Everything here is domain-private and has no wire form. Initialization
//! creates T's state: the cumulative recorded-set counters (R10.3(6)) and
//! the selected CGR1 counts of the Initial frontier (R11.3(1)). The pass
//! writers ([`super::pass_writer`]: Reserve, and the Commit and Abort
//! transitions that A5 and A4e-2 call) add the rest; the retained-outcome,
//! control-operation, closure, observation, scope-row and
//! pending-reservation reads serve what the state holds.
//! [`CommunityPassReadPortV1`] reads them all under the caller's guard.

use std::collections::{BTreeMap, BTreeSet};

use pos_core::community_lifecycle::{
    CommunityGraphCountsV1, CommunityLifecycleErrorV1 as Error, CommunityNativeNodeReferenceV1,
    CommunityPassGraphTermsV1, CommunityScopeMemberV1, CommunitySharedCountsV1,
    CommunityTypedInputRefV1,
};
use pos_core::{EntityId, Hash, TimelineId};

use super::erasure_budget::CommunityPendingErasureV1;
use super::memory_domain::MemoryCommunityDomainV1;
use super::native_graph::{CommunityAssembledRecordV1, CommunityInitializationGraphV1};
use super::observation::CommunityObservationCutV1;
use super::pass_planner::CommunityPassReadPortV1;

/// One generation's retained operation counts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct CommunityGenerationCountsV1 {
    /// Passes holding a CPR1 whose detailed outcome is not disposed:
    /// Committed, Aborted and unresolved (R10.4(4)).
    pub(super) outcomes: u64,
    /// Committed observation materializations: +1 in their Reserve
    /// transaction, and counted for as long as their records are retained,
    /// an Aborted pass's too (R14, RN.1(1)).
    pub(super) materializations: u64,
    /// Committed Annotation CPN1s: +1 in the Commit transaction that binds
    /// each (R14, RN.1(1)).
    pub(super) annotations: u64,
}

impl CommunityGenerationCountsV1 {
    /// The retained control and protection operations: exactly the
    /// materializations and the Annotation CPN1s (R14, RN.1(1)). A pass
    /// Reserve, Seal, Commit or Abort, a `SetReason`, a reset, an
    /// initialization, a fork, a CGC1 and a `ProtectArtifacts`
    /// suboperation are never counted.
    pub(super) const fn control_operations(self) -> u64 {
        self.materializations.saturating_add(self.annotations)
    }
}

/// One Timeline's pass state.
pub(super) struct CommunityPassStateV1 {
    /// T's active generation G (R10.5).
    pub(super) generation: [u8; 16],
    /// `H(CDP1)` of the profile T was initialized under.
    ///
    /// Every Reserve on T must name it and the installed profile (R10.7 5j).
    /// A Timeline initializes once (a second code-0 `initialize` gives
    /// `StaleGeneration` before staging, and the writer's own check gives
    /// `Conflict`), so after a reinstallation of another CDP1 every Reserve
    /// on an initialized T gives 3 and T stays stranded until the original
    /// CDP1 is installed again. A Timeline's context is bound to its profile.
    pub(super) profile_digest: Hash,
    /// `H(CSH1)`, T's selected head: the head and frontier a Reserve must
    /// still find (R10.7 step 5j).
    pub(super) head: Hash,
    /// The cumulative recorded-set counters (R10.3(6)).
    pub(super) counters: CommunitySharedCountsV1,
    /// The selected CGR1 `graph_counts` (R11.3(1)).
    pub(super) graph: CommunityGraphCountsV1,
    /// The logical digests of the CES1s in the selected closure (R11.3(3)).
    pub(super) closure: BTreeSet<Hash>,
    /// The registration addresses of every registration a selected closure
    /// has reached, and of each materialization a Reserve has published,
    /// which the pass extractor takes as its closure index.
    ///
    /// It is a second set beside `closure` because the two answer different
    /// questions: the planner asks whether a CES1 is in the selected
    /// closure by its logical digest, and the extractor asks whether a
    /// retained record is registered by its registration address. A CES1
    /// digest does not determine an address, so neither set derives the
    /// other. Initialization seeds it, a Reserve that publishes a
    /// materialization adds its registrations, and each Commit replaces it
    /// with the closure the pass batch leaves selected.
    pub(super) registrations: BTreeSet<Hash>,
    /// What a committed Observation CPN1 adds to the selected closure when
    /// its records are not in it yet; a missing entry adds nothing
    /// (R11.3(3)).
    pub(super) observations: BTreeMap<CommunityNativeNodeReferenceV1, CommunityPassGraphTermsV1>,
    /// The scope rows of a ref, by its digest (R11.4(3)).
    pub(super) scope_rows: BTreeMap<Hash, Vec<CommunityScopeMemberV1>>,
    /// The retained operation counts per generation.
    pub(super) generations: BTreeMap<[u8; 16], CommunityGenerationCountsV1>,
    /// The highest pass ordinal ever allocated on T, never decreased by an
    /// Abort: the in-memory mirror of the CSI1 floor row (R15, annex "Identity
    /// floor").
    pub(super) highest_pass_ordinal: u64,
    /// The host Tick of T's selected CST1: 0 for the initial `[0]`, replaced
    /// by each Commit.
    pub(super) committed_tick: u64,
    /// Every observation a Reserve minted, kept for reuse after its Commit
    /// (R9.2).
    pub(super) retained: BTreeMap<CommunityNativeNodeReferenceV1, CommunityRetainedObservationV1>,
}

/// What a later Reserve needs to reuse a minted observation (R9.2, R9.7).
#[derive(Clone)]
pub(super) struct CommunityRetainedObservationV1 {
    /// The generation that minted it: a reuse is of the same `(T, G)`
    /// (R9.2).
    pub(super) generation: [u8; 16],
    /// The earliest `evidence_not_after` of its records.
    pub(super) not_after_micros: u64,
    /// The cut it observed, which T must still be at.
    pub(super) cut: CommunityObservationCutV1,
}

impl CommunityPassStateV1 {
    /// The state of a Timeline just initialized: the counters are the
    /// seed, the actual counts of its history, plus the initialization's
    /// own additions (R10.3(6)), and the graph is the initial CGR1's.
    ///
    /// The initialization adds one node per CPN1 of its graph (an
    /// `InitialState` and a `StateRevision` per member), each with one
    /// direct input, so as many edges, and its records' plaintext bytes.
    /// The store reports no byte count for the history, so the byte
    /// counter starts at the initialization's own bytes.
    pub(super) fn initialized(
        generation: [u8; 16],
        profile_digest: Hash,
        history: CommunitySharedCountsV1,
        graph: &CommunityInitializationGraphV1,
        registrations: BTreeSet<Hash>,
    ) -> Self {
        let records = graph.records();
        let nodes = records
            .iter()
            .filter(|record| record.record_magic() == CPN1)
            .count() as u64;
        let bytes = records
            .iter()
            .map(CommunityAssembledRecordV1::plaintext_length)
            .fold(0_u64, u64::saturating_add);
        Self {
            generation,
            profile_digest,
            head: graph.selected_head_digest(),
            counters: CommunitySharedCountsV1 {
                nodes: history.nodes.saturating_add(nodes),
                edges: history.edges.saturating_add(nodes),
                declared_inputs: history.declared_inputs,
                encoded_record_bytes: history.encoded_record_bytes.saturating_add(bytes),
            },
            graph: graph.graph_counts(),
            closure: BTreeSet::new(),
            registrations,
            observations: BTreeMap::new(),
            scope_rows: BTreeMap::new(),
            generations: BTreeMap::new(),
            highest_pass_ordinal: 0,
            committed_tick: 0,
            retained: BTreeMap::new(),
        }
    }
}

/// The magic of a native node record.
const CPN1: [u8; 4] = *b"CPN1";

impl CommunityPassReadPortV1 for MemoryCommunityDomainV1 {
    fn recorded_set_counters(&self, timeline: TimelineId) -> CommunitySharedCountsV1 {
        self.pass_states
            .get(&timeline)
            .map(|state| state.counters)
            .unwrap_or_default()
    }

    fn retained_pass_outcomes(&self, timeline: TimelineId, generation: [u8; 16]) -> u64 {
        self.generation_counts(timeline, generation).outcomes
    }

    fn control_operations(&self, timeline: TimelineId, generation: [u8; 16]) -> u64 {
        self.generation_counts(timeline, generation)
            .control_operations()
    }

    /// Memory has no key destruction yet, so every vault key is live.
    fn live_keys(&self) -> u64 {
        self.keys.len() as u64
    }

    fn selected_graph(&self, timeline: TimelineId) -> CommunityGraphCountsV1 {
        self.pass_states
            .get(&timeline)
            .map_or(EMPTY_GRAPH, |state| state.graph)
    }

    fn event_source_in_closure(&self, timeline: TimelineId, event_source: Hash) -> bool {
        self.pass_states
            .get(&timeline)
            .is_some_and(|state| state.closure.contains(&event_source))
    }

    fn observation_graph(
        &self,
        timeline: TimelineId,
        observation: CommunityNativeNodeReferenceV1,
    ) -> CommunityPassGraphTermsV1 {
        self.pass_states
            .get(&timeline)
            .and_then(|state| state.observations.get(&observation))
            .copied()
            .unwrap_or_default()
    }

    fn scope_rows(
        &self,
        timeline: TimelineId,
        reference: CommunityTypedInputRefV1<'_>,
    ) -> Result<Vec<CommunityScopeMemberV1>, Error> {
        self.pass_states
            .get(&timeline)
            .and_then(|state| state.scope_rows.get(&reference.digest()))
            .cloned()
            .ok_or(Error::EvidenceUnavailable)
    }

    fn pending_erasure_demand(&self, actor: EntityId) -> CommunityPendingErasureV1 {
        let affected = self.store.community_affected_scope(actor);
        self.pending_reservations
            .iter()
            .filter(|((timeline, _), _)| affected.contains(timeline))
            .fold(
                CommunityPendingErasureV1::default(),
                |mut demand, ((timeline, _), entry)| {
                    demand.targets += entry.targets;
                    *demand.rows.entry(*timeline).or_default() += entry.rows;
                    demand
                },
            )
    }
}

/// The selected graph of a Timeline with no pass state.
const EMPTY_GRAPH: CommunityGraphCountsV1 = CommunityGraphCountsV1 {
    registrations: 0,
    edges: 0,
    keys: 0,
    maximum_depth: 0,
    registration_bytes: 0,
    artifact_bytes: 0,
};

impl MemoryCommunityDomainV1 {
    /// The host Tick of `timeline`'s selected CST1: 0 for the initial `[0]`
    /// and for a Timeline with no pass state. A call reads it under its
    /// context guard.
    pub(super) fn committed_host_tick(&self, timeline: TimelineId) -> u64 {
        self.pass_states
            .get(&timeline)
            .map_or(0, |state| state.committed_tick)
    }

    /// The registration addresses of `timeline`'s selected closure and of
    /// every materialization a Reserve published, selected or not, sorted:
    /// the pass extractor's closure index. Empty for a Timeline with no pass
    /// state.
    #[must_use]
    pub fn registration_closure(&self, timeline: TimelineId) -> Vec<Hash> {
        self.pass_states
            .get(&timeline)
            .map(|state| state.registrations.iter().copied().collect())
            .unwrap_or_default()
    }

    fn generation_counts(
        &self,
        timeline: TimelineId,
        generation: [u8; 16],
    ) -> CommunityGenerationCountsV1 {
        self.pass_states
            .get(&timeline)
            .and_then(|state| state.generations.get(&generation))
            .copied()
            .unwrap_or_default()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
