//! What the earlier provisional Ticks of one Fork generation recorded.
//!
//! The steps form of a staged Tick resolves a Driver's inputs against the
//! Fork's inherited prefix and against this carry. The carry is rebuilt from
//! the generation's stored rows at the start of every recompute call, so a
//! call that follows an earlier one, or a restart, sees exactly what an
//! uninterrupted call would have seen; the Ticks a call commits are then
//! folded in as they commit. An admission starts from an empty carry because
//! its generation is new.
//!
//! Both ways of filling the carry take the output nodes of a Tick to be the
//! nodes at scheduler position above zero and output ordinal above zero, one
//! Event each in draft order. The steps form records exactly that; a Tick in
//! the records form is folded the same way, so a records-form declaration
//! that records its output nodes in another shape resolves a `Seq` to the
//! wrong node.

use std::collections::BTreeMap;

use pos_conformance::counterfactual::InterventionV1;
use pos_core::{
    ensure_factual_set_headroom, CounterfactualDependencyReadPortV1, CounterfactualStoreErrorV1,
    DependencyNodeCoordinateV1, DependencyNodeRecordV1, DependencyPageCursorV1,
    DependencyPageRequestV1, DependencyPageV1, DependencyPagedRowV1, DependencyReadScopeV1,
    FactualDependencyErrorV1, FactualOwnerIdV1, FactualPriorNodeV1, ForkGenerationV1, Hash,
    ProvisionalInputV1, ProvisionalRootV1, RecordedDependencyClassV1, RecordedSetCountsV1, Seq,
    TickDependencyRecordV1, MAX_DEPENDENCY_PAGE_ROWS_V1,
};

/// Owner ID of the node an Intervention records.
const INTERVENTION_ROOT_OWNER: &str = "intervention";

/// An Intervention root of the plan.
#[derive(Debug)]
pub(crate) struct PlanRootV1 {
    pub(crate) digest: Hash,
    pub(crate) authorization: Hash,
    pub(crate) root: ProvisionalRootV1,
}

impl PlanRootV1 {
    /// The root of `intervention`, at the ordinal the plan gives it among the
    /// Interventions of its Tick, or `None` for an Intervention that is not
    /// valid.
    fn of(intervention: &InterventionV1) -> Option<Self> {
        intervention.digest().ok().and_then(|digest| {
            let digest = Hash::from_bytes(digest);
            let coordinate = DependencyNodeCoordinateV1::try_new(
                intervention.effective_tick,
                0,
                INTERVENTION_ROOT_OWNER.to_owned(),
                intervention.ordinal,
                intervention.target_schema_id,
                digest,
            );
            coordinate.ok().map(|coordinate| Self {
                digest,
                authorization: Hash::from_bytes(intervention.consent_decision_digest),
                root: ProvisionalRootV1 {
                    coordinate,
                    class: RecordedDependencyClassV1::InterventionAssigned,
                    provenance_digest: Hash::from_bytes(intervention.provenance_digest),
                },
            })
        })
    }

    /// The root as the input of a node of a later record.
    pub(crate) fn prior(&self) -> ProvisionalInputV1 {
        ProvisionalInputV1::Prior(FactualPriorNodeV1::new(
            self.root.coordinate.clone(),
            self.root.class,
        ))
    }
}

/// The Driver nodes of one generation, and the size of the set they are
/// recorded in.
///
/// It holds each owner's latest step node, and every step and output node by
/// artifact digest, with the output nodes also by the `Seq` of their Event.
/// The counts cover the whole generation set, roots included. It also holds
/// the roots of the plan's Interventions, computed once, for the Ticks that
/// stage against it.
#[derive(Debug, Default)]
pub(crate) struct ProvisionalCarryV1 {
    steps: BTreeMap<FactualOwnerIdV1, FactualPriorNodeV1>,
    events: BTreeMap<Seq, FactualPriorNodeV1>,
    digests: BTreeMap<Hash, FactualPriorNodeV1>,
    counts: RecordedSetCountsV1,
    roots: Vec<PlanRootV1>,
}

impl ProvisionalCarryV1 {
    /// An empty carry for a plan with `interventions`, which are in plan
    /// order. A plan is validated before it stages, so every Intervention
    /// has a root; one that has none would only shorten the list.
    pub(crate) fn new(interventions: &[InterventionV1]) -> Self {
        Self {
            roots: interventions.iter().filter_map(PlanRootV1::of).collect(),
            ..Self::default()
        }
    }

    /// A carry for a plan with `interventions` whose set already holds
    /// `counts`.
    #[cfg(test)]
    pub(crate) fn with_counts(
        interventions: &[InterventionV1],
        counts: RecordedSetCountsV1,
    ) -> Self {
        Self {
            counts,
            ..Self::new(interventions)
        }
    }

    /// The roots of the plan's Interventions, in plan order.
    pub(crate) fn roots(&self) -> &[PlanRootV1] {
        &self.roots
    }

    /// The latest step node of `owner` in the generation.
    pub(crate) fn step(&self, owner: &FactualOwnerIdV1) -> Option<&FactualPriorNodeV1> {
        self.steps.get(owner)
    }

    /// The output node of the generation's Event at `seq`.
    pub(crate) fn event(&self, seq: Seq) -> Option<&FactualPriorNodeV1> {
        self.events.get(&seq)
    }

    /// The Driver node of the generation with artifact digest `digest`.
    pub(crate) fn digest(&self, digest: Hash) -> Option<&FactualPriorNodeV1> {
        self.digests.get(&digest)
    }

    /// Refuse a generation whose recorded set cannot take another worst-case
    /// Tick.
    pub(crate) const fn ensure_headroom(&self) -> Result<(), FactualDependencyErrorV1> {
        ensure_factual_set_headroom(self.counts)
    }

    /// Fold in a committed record whose Events start at `first_seq`.
    ///
    /// The output nodes of the record are in canonical order, which is the
    /// order of the Tick's drafts, so they take consecutive `Seq` values from
    /// `first_seq`.
    pub(crate) fn record_committed(&mut self, record: &TickDependencyRecordV1, first_seq: u64) {
        let mut seq = first_seq;
        for node in record.nodes() {
            if let Some(output) = self.absorb(node) {
                self.place(output, &mut seq);
            }
        }
        self.counts.edges = self.counts.edges.saturating_add(record.edges().len());
    }

    /// Rebuild the carry of `generation` from its stored rows, for a plan
    /// with `interventions`.
    ///
    /// `starts` gives, for every committed Tick, the Fork `Seq` of its first
    /// draft; the output nodes of a Tick take consecutive `Seq` values from
    /// it.
    ///
    /// # Errors
    /// Returns the port's error for a failed read, and `CorruptState` for an
    /// output node of a Tick that has no start.
    pub(crate) fn rebuild<P: ?Sized + CounterfactualDependencyReadPortV1>(
        port: &P,
        generation: ForkGenerationV1,
        starts: &BTreeMap<u64, u64>,
        interventions: &[InterventionV1],
    ) -> Result<Self, CounterfactualStoreErrorV1> {
        let scope = DependencyReadScopeV1::ForkGeneration(generation);
        let mut carry = Self::new(interventions);
        let mut seqs = starts.clone();
        drain(
            scope,
            |request| port.read_dependency_nodes(request),
            |node| {
                if let Some(output) = carry.absorb(node) {
                    let next = seqs
                        .get_mut(&node.coordinate().tick())
                        .ok_or(CounterfactualStoreErrorV1::CorruptState)?;
                    carry.place(output, next);
                }
                Ok(())
            },
        )?;
        // The store counts the edges from its records, so no edge is opened.
        port.count_dependency_edges(scope).map(|edges| {
            carry.counts.edges = usize::try_from(edges).unwrap_or(usize::MAX);
            carry
        })
    }

    /// Count `node`, and index it when a Driver recorded it; an output node
    /// is returned for the caller to place at its `Seq`.
    fn absorb(&mut self, node: &DependencyNodeRecordV1) -> Option<FactualPriorNodeV1> {
        let coordinate = node.coordinate();
        self.counts.nodes = self.counts.nodes.saturating_add(1);
        self.counts.inputs = self
            .counts
            .inputs
            .saturating_add(node.input_digests().len());
        if coordinate.scheduler_position() == 0 {
            return None;
        }
        let prior = FactualPriorNodeV1::from_record(node);
        self.digests
            .insert(coordinate.artifact_digest(), prior.clone());
        if coordinate.output_ordinal() == 0 {
            let owner = FactualOwnerIdV1::new(coordinate.owner_id().to_owned());
            self.steps.insert(owner, prior);
            None
        } else {
            Some(prior)
        }
    }

    /// Index an output node at `seq` and advance it.
    fn place(&mut self, output: FactualPriorNodeV1, seq: &mut u64) {
        self.events.insert(Seq::from_u64(*seq), output);
        *seq = seq.saturating_add(1);
    }
}

/// Page every row of one kind of `scope` into `each`.
fn drain<T: DependencyPagedRowV1>(
    scope: DependencyReadScopeV1,
    mut read: impl FnMut(
        &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<T>, CounterfactualStoreErrorV1>,
    mut each: impl FnMut(&T) -> Result<(), CounterfactualStoreErrorV1>,
) -> Result<(), CounterfactualStoreErrorV1> {
    let mut after: Option<DependencyPageCursorV1> = None;
    loop {
        let page = next_page(scope, after.take(), MAX_DEPENDENCY_PAGE_ROWS_V1, &mut read)?;
        page.items().iter().try_for_each(&mut each)?;
        match page.next() {
            Some(cursor) => after = Some(cursor.clone()),
            None => return Ok(()),
        }
    }
}

/// Read the page of at most `limit` rows of `scope` after `after`.
pub(super) fn next_page<T: DependencyPagedRowV1>(
    scope: DependencyReadScopeV1,
    after: Option<DependencyPageCursorV1>,
    limit: usize,
    read: &mut impl FnMut(
        &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<T>, CounterfactualStoreErrorV1>,
) -> Result<DependencyPageV1<T>, CounterfactualStoreErrorV1> {
    let request = DependencyPageRequestV1::try_new(scope, after, limit)?;
    read(&request)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::output_policy::OutputAuthorityV1;
    use pos_core::{
        assemble_provisional_tick, CanonicalBytes, DependencyEdgeRecordV1, EntityId, EventDraft,
        Kind, ProvisionalDriverStepV1, ProvisionalOutputV1, ProvisionalRootAuthorizationV1,
        ProvisionalTickContextV1, ProvisionalTickShapeV1, RecordedNodeOriginV1, TimelineId,
        MAX_RECORDED_DEPENDENCY_EDGES_V1, MAX_RECORDED_DEPENDENCY_NODES_V1,
        MAX_TICK_DEPENDENCY_EDGES_V1, MAX_TICK_DEPENDENCY_NODES_V1,
    };
    use ulid::Ulid;

    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const TICK: u64 = 12;
    const FIRST_SEQ: u64 = 100;

    fn hash(seed: u8) -> Hash {
        Hash::from_bytes([seed; 32])
    }

    fn generation() -> ForkGenerationV1 {
        ForkGenerationV1 {
            fork: TimelineId::new(),
            generation: 1,
        }
    }

    fn root_node(tick: u64) -> TestResult<DependencyNodeRecordV1> {
        let coordinate =
            DependencyNodeCoordinateV1::try_new(tick, 0, "root".to_owned(), 0, 7, hash(1))?;
        Ok(DependencyNodeRecordV1::try_new(
            coordinate,
            RecordedDependencyClassV1::InterventionAssigned,
            RecordedNodeOriginV1::Provisional,
            Vec::new(),
            hash(2),
        )?)
    }

    fn driver(index: usize, outputs: usize) -> ProvisionalDriverStepV1 {
        let draft = EventDraft::new(
            EntityId::from_ulid(Ulid::from(9_u128)),
            Kind::new("carry.event"),
            CanonicalBytes::from_vec(vec![1]),
        );
        ProvisionalDriverStepV1 {
            owner: FactualOwnerIdV1::new(format!("d{index:04}")),
            scheduler_position: u32::try_from(index + 1).unwrap_or(u32::MAX),
            policy_identity: hash(3),
            step_inputs: vec![ProvisionalInputV1::Root(0)],
            outputs: vec![
                ProvisionalOutputV1 {
                    draft,
                    authority: OutputAuthorityV1::Authoritative,
                    direct_inputs: Vec::new(),
                };
                outputs
            ],
        }
    }

    /// The record of one Tick whose Drivers have `outputs[i]` outputs each,
    /// every step consuming the one root.
    fn assembled(outputs: &[usize]) -> TestResult<TickDependencyRecordV1> {
        let coordinate =
            DependencyNodeCoordinateV1::try_new(TICK, 0, "root".to_owned(), 0, 7, hash(1))?;
        let context = ProvisionalTickContextV1 {
            fork_id: TimelineId::new(),
            tick: TICK,
            plan_digest: hash(4),
            root_authorizations: vec![ProvisionalRootAuthorizationV1 {
                root: hash(1),
                authorization_digest: hash(5),
            }],
        };
        let shape = ProvisionalTickShapeV1 {
            roots: vec![ProvisionalRootV1 {
                coordinate,
                class: RecordedDependencyClassV1::InterventionAssigned,
                provenance_digest: hash(2),
            }],
            drivers: outputs
                .iter()
                .enumerate()
                .map(|(index, count)| driver(index, *count))
                .collect(),
        };
        Ok(assemble_provisional_tick(&context, &shape)?)
    }

    /// The artifact digest of the node of `owner` at `ordinal`.
    fn digest_of(record: &TickDependencyRecordV1, owner: &str, ordinal: u32) -> Option<Hash> {
        record
            .nodes()
            .iter()
            .map(DependencyNodeRecordV1::coordinate)
            .find(|at| at.owner_id() == owner && at.output_ordinal() == ordinal)
            .map(DependencyNodeCoordinateV1::artifact_digest)
    }

    fn event_digest(carry: &ProvisionalCarryV1, seq: u64) -> Option<Hash> {
        carry
            .event(Seq::from_u64(seq))
            .map(|node| node.coordinate().artifact_digest())
    }

    fn step_digest(carry: &ProvisionalCarryV1, owner: &str) -> Option<Hash> {
        carry
            .step(&FactualOwnerIdV1::new(owner.to_owned()))
            .map(|node| node.coordinate().artifact_digest())
    }

    /// Whether `carry` indexes the small record: two Drivers with two and one
    /// outputs.
    fn assert_small(carry: &ProvisionalCarryV1, record: &TickDependencyRecordV1) {
        let at = |owner, ordinal| digest_of(record, owner, ordinal);
        assert_eq!(event_digest(carry, 100), at("d0000", 1));
        assert_eq!(event_digest(carry, 101), at("d0000", 2));
        assert_eq!(event_digest(carry, 102), at("d0001", 1));
        assert_eq!(event_digest(carry, 103), None);
        assert_eq!(event_digest(carry, 99), None);
        assert_eq!(step_digest(carry, "d0000"), at("d0000", 0));
        assert_eq!(step_digest(carry, "d0001"), at("d0001", 0));
        assert_eq!(step_digest(carry, "root"), None);
        assert_eq!(step_digest(carry, "d0002"), None);
        assert!(
            carry.digest(hash(1)).is_none(),
            "a root is not a Driver node"
        );
        let held = at("d0001", 1).and_then(|digest| carry.digest(digest));
        assert!(held.is_some());
        assert_eq!(carry.digests.len(), 5);
        assert_eq!(carry.counts.nodes, 6);
        assert_eq!(carry.counts.edges, record.edges().len());
        assert!(carry.counts.edges > 0);
        assert_eq!(carry.counts.inputs, 5);
    }

    #[test]
    fn a_committed_record_is_folded_in() -> TestResult {
        let record = assembled(&[2, 1])?;
        let mut carry = ProvisionalCarryV1::default();
        carry.record_committed(&record, FIRST_SEQ);
        assert_small(&carry, &record);
        Ok(())
    }

    /// A read port over stored rows that serves them page by page.
    struct Port {
        nodes: Vec<DependencyNodeRecordV1>,
        edges: Vec<DependencyEdgeRecordV1>,
    }

    impl Port {
        fn of(record: &TickDependencyRecordV1) -> Self {
            Self {
                nodes: record.nodes().to_vec(),
                edges: record.edges().to_vec(),
            }
        }
    }

    impl CounterfactualDependencyReadPortV1 for Port {
        fn read_sealed_prefix(
            &self,
            _: pos_core::TimelineId,
            _: u64,
            _: &[pos_core::Hash],
        ) -> Result<Option<pos_core::SealedPrefixV1>, CounterfactualStoreErrorV1> {
            Ok(None)
        }

        fn read_dependency_nodes(
            &self,
            request: &DependencyPageRequestV1,
        ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, CounterfactualStoreErrorV1> {
            Ok(DependencyPageV1::from_ordered(request, &self.nodes)?)
        }

        /// A rebuild opens no edge, so a read of one fails it.
        fn read_dependency_edges(
            &self,
            _: &DependencyPageRequestV1,
        ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, CounterfactualStoreErrorV1> {
            Err(CounterfactualStoreErrorV1::StorageFailure)
        }

        fn count_dependency_edges(
            &self,
            _: DependencyReadScopeV1,
        ) -> Result<u64, CounterfactualStoreErrorV1> {
            Ok(u64::try_from(self.edges.len()).unwrap_or(u64::MAX))
        }
    }

    fn starts() -> BTreeMap<u64, u64> {
        BTreeMap::from([(TICK, FIRST_SEQ)])
    }

    #[test]
    fn a_generation_is_rebuilt_from_its_rows() -> TestResult {
        let record = assembled(&[2, 1])?;
        let port = Port::of(&record);
        let carry = ProvisionalCarryV1::rebuild(&port, generation(), &starts(), &[])?;
        assert_small(&carry, &record);
        Ok(())
    }

    #[test]
    fn a_generation_wider_than_a_page_is_rebuilt_as_it_was_committed() -> TestResult {
        let record = assembled(&[1; 600])?;
        let page = MAX_DEPENDENCY_PAGE_ROWS_V1;
        assert!(record.nodes().len() > page && record.edges().len() > page);
        let mut committed = ProvisionalCarryV1::default();
        committed.record_committed(&record, FIRST_SEQ);
        let port = Port::of(&record);
        let rebuilt = ProvisionalCarryV1::rebuild(&port, generation(), &starts(), &[])?;
        assert_eq!(rebuilt.counts.nodes, 1201);
        assert_eq!(rebuilt.counts.edges, record.edges().len());
        assert_eq!(rebuilt.counts, committed.counts);
        assert_eq!(rebuilt.counts.inputs, committed.counts.inputs);
        let last = digest_of(&record, "d0599", 0);
        assert!(last.is_some());
        assert_eq!(step_digest(&rebuilt, "d0599"), last);
        assert_eq!(step_digest(&committed, "d0599"), last);
        let last_output = digest_of(&record, "d0599", 1);
        assert_eq!(event_digest(&rebuilt, FIRST_SEQ + 599), last_output);
        assert_eq!(event_digest(&rebuilt, FIRST_SEQ + 600), None);
        assert_eq!(rebuilt.events.len(), 600);
        assert_eq!(rebuilt.steps.len(), 600);
        assert_eq!(rebuilt.digests.len(), 1200);
        Ok(())
    }

    #[test]
    fn an_output_node_of_a_tick_without_a_start_is_corrupt() -> TestResult {
        let record = assembled(&[1])?;
        let port = Port::of(&record);
        let result = ProvisionalCarryV1::rebuild(&port, generation(), &BTreeMap::new(), &[]);
        assert!(matches!(
            result,
            Err(CounterfactualStoreErrorV1::CorruptState)
        ));
        Ok(())
    }

    #[test]
    fn a_root_needs_no_start() -> TestResult {
        let port = Port {
            nodes: vec![root_node(TICK - 1)?],
            edges: Vec::new(),
        };
        let carry = ProvisionalCarryV1::rebuild(&port, generation(), &BTreeMap::new(), &[])?;
        assert_eq!(carry.counts.nodes, 1);
        assert!(carry.events.is_empty() && carry.digests.is_empty());
        Ok(())
    }

    #[test]
    fn headroom_is_exactly_one_worst_case_tick() {
        let nodes = MAX_RECORDED_DEPENDENCY_NODES_V1 - MAX_TICK_DEPENDENCY_NODES_V1;
        let edges = MAX_RECORDED_DEPENDENCY_EDGES_V1 - MAX_TICK_DEPENDENCY_EDGES_V1;
        let at = RecordedSetCountsV1 {
            nodes,
            edges,
            inputs: edges,
        };
        let cases = [
            (at, true),
            (
                RecordedSetCountsV1 {
                    nodes: nodes + 1,
                    ..at
                },
                false,
            ),
            (
                RecordedSetCountsV1 {
                    edges: edges + 1,
                    ..at
                },
                false,
            ),
            (
                RecordedSetCountsV1 {
                    inputs: edges + 1,
                    ..at
                },
                false,
            ),
        ];
        for (counts, accepted) in cases {
            let carry = ProvisionalCarryV1::with_counts(&[], counts);
            assert_eq!(carry.ensure_headroom().is_ok(), accepted);
        }
    }
}
