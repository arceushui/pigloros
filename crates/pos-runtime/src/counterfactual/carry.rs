//! What the earlier provisional Ticks of one Fork generation recorded.
//!
//! The steps form of a staged Tick resolves a Driver's inputs against the
//! Fork's inherited prefix and against this carry. The carry is rebuilt from
//! the generation's stored rows at the start of every call, so a call that
//! follows an earlier one, or a restart, sees exactly what an uninterrupted
//! call would have seen; the Ticks a call commits are then folded in as they
//! commit.

use std::collections::BTreeMap;

use pos_core::{
    ensure_factual_set_headroom, CounterfactualDependencyErrorV1,
    CounterfactualDependencyReadPortV1, CounterfactualStoreErrorV1, DependencyEdgeRecordV1,
    DependencyNodeRecordV1, DependencyPageCursorV1, DependencyPageRequestV1, DependencyPageV1,
    DependencyPagedRowV1, DependencyReadScopeV1, FactualDependencyErrorV1, FactualOwnerIdV1,
    FactualPriorNodeV1, ForkGenerationV1, Hash, RecordedSetCountsV1, Seq, TickDependencyRecordV1,
    MAX_DEPENDENCY_PAGE_ROWS_V1,
};

/// The Driver nodes of one generation, and the size of the set they are
/// recorded in.
///
/// It holds each owner's latest step node, and every step and output node by
/// artifact digest, with the output nodes also by the `Seq` of their Event.
/// The counts are those of the whole generation set, root nodes included.
#[derive(Debug, Default)]
pub(crate) struct ProvisionalCarryV1 {
    steps: BTreeMap<FactualOwnerIdV1, FactualPriorNodeV1>,
    events: BTreeMap<Seq, FactualPriorNodeV1>,
    digests: BTreeMap<Hash, FactualPriorNodeV1>,
    counts: RecordedSetCountsV1,
}

impl ProvisionalCarryV1 {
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
    /// The Driver nodes of the record are in canonical order, which is the
    /// order of the Tick's drafts, so the output nodes take consecutive `Seq`
    /// values from `first_seq`.
    pub(crate) fn record_committed(&mut self, record: &TickDependencyRecordV1, first_seq: u64) {
        let mut seq = first_seq;
        for node in record.nodes() {
            self.absorb(node, &mut seq);
        }
        self.counts.edges = self.counts.edges.saturating_add(record.edges().len());
    }

    /// Rebuild the carry of `generation` from its stored rows.
    ///
    /// `starts` gives, for every committed Tick, the Fork `Seq` of its first
    /// draft; the output nodes of a Tick take consecutive `Seq` values from it.
    ///
    /// # Errors
    /// Returns the port's error for a failed read.
    pub(crate) fn rebuild<P: CounterfactualDependencyReadPortV1>(
        port: &P,
        generation: ForkGenerationV1,
        starts: &BTreeMap<u64, u64>,
    ) -> Result<Self, CounterfactualStoreErrorV1> {
        let scope = DependencyReadScopeV1::ForkGeneration(generation);
        let mut carry = Self::default();
        let mut seqs = starts.clone();
        drain(
            scope,
            |request| port.read_dependency_nodes(request),
            |node| {
                let next = seqs.entry(node.coordinate().tick()).or_default();
                carry.absorb(node, next);
            },
        )?;
        let mut edges = 0_usize;
        drain(
            scope,
            |request| port.read_dependency_edges(request),
            |_: &DependencyEdgeRecordV1| edges = edges.saturating_add(1),
        )?;
        carry.counts.edges = edges;
        Ok(carry)
    }

    /// Count `node`, and index it when a Driver recorded it; an output node
    /// takes `seq` and advances it.
    fn absorb(&mut self, node: &DependencyNodeRecordV1, seq: &mut u64) {
        let coordinate = node.coordinate();
        self.counts.nodes = self.counts.nodes.saturating_add(1);
        self.counts.inputs = self
            .counts
            .inputs
            .saturating_add(node.input_digests().len());
        if coordinate.scheduler_position() == 0 {
            return;
        }
        let prior = FactualPriorNodeV1::from_record(node);
        self.digests
            .insert(coordinate.artifact_digest(), prior.clone());
        if coordinate.output_ordinal() == 0 {
            let owner = FactualOwnerIdV1::new(coordinate.owner_id().to_owned());
            self.steps.insert(owner, prior);
        } else {
            self.events.insert(Seq::from_u64(*seq), prior);
            *seq = seq.saturating_add(1);
        }
    }
}

/// Page every row of one kind of `scope` into `each`.
fn drain<T: DependencyPagedRowV1>(
    scope: DependencyReadScopeV1,
    mut read: impl FnMut(
        &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<T>, CounterfactualStoreErrorV1>,
    mut each: impl FnMut(&T),
) -> Result<(), CounterfactualStoreErrorV1> {
    let mut after: Option<DependencyPageCursorV1> = None;
    loop {
        let request =
            DependencyPageRequestV1::try_new(scope, after.take(), MAX_DEPENDENCY_PAGE_ROWS_V1)
                .or(Err(CounterfactualDependencyErrorV1::READ_BACK_FAULT))?;
        let page = read(&request)?;
        page.items().iter().for_each(&mut each);
        match page.next() {
            Some(cursor) => after = Some(cursor.clone()),
            None => return Ok(()),
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::{
        CounterfactualDependencyReadPortV1, DependencyNodeCoordinateV1, RecordedDependencyClassV1,
        RecordedNodeOriginV1, TimelineId, MAX_RECORDED_DEPENDENCY_EDGES_V1,
        MAX_RECORDED_DEPENDENCY_NODES_V1, MAX_TICK_DEPENDENCY_EDGES_V1,
        MAX_TICK_DEPENDENCY_NODES_V1,
    };

    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn digest(seed: u8) -> Hash {
        Hash::from_bytes([seed; 32])
    }

    fn node(
        position: u32,
        owner: &str,
        ordinal: u32,
        seed: u8,
        inputs: Vec<Hash>,
    ) -> TestResult<DependencyNodeRecordV1> {
        let coordinate = DependencyNodeCoordinateV1::try_new(
            12,
            position,
            owner.to_owned(),
            ordinal,
            40,
            digest(seed),
        )?;
        Ok(DependencyNodeRecordV1::try_new(
            coordinate,
            RecordedDependencyClassV1::EndogenousRecomputed,
            RecordedNodeOriginV1::Provisional,
            inputs,
            digest(0x71),
        )?)
    }

    fn rows() -> TestResult<Vec<DependencyNodeRecordV1>> {
        Ok(vec![
            node(0, "root", 0, 1, Vec::new())?,
            node(1, "a", 0, 2, vec![digest(8), digest(9)])?,
            node(1, "a", 1, 3, Vec::new())?,
            node(1, "a", 2, 4, Vec::new())?,
            node(2, "b", 0, 5, Vec::new())?,
        ])
    }

    fn seq_digests(carry: &ProvisionalCarryV1) -> Vec<(u64, Hash)> {
        carry
            .events
            .iter()
            .map(|(seq, prior)| (seq.as_u64(), prior.coordinate().artifact_digest()))
            .collect()
    }

    fn owner_digests(carry: &ProvisionalCarryV1) -> Vec<(String, Hash)> {
        carry
            .steps
            .iter()
            .map(|(owner, prior)| {
                (
                    owner.as_str().to_owned(),
                    prior.coordinate().artifact_digest(),
                )
            })
            .collect()
    }

    fn assert_carry(carry: &ProvisionalCarryV1) {
        assert_eq!(seq_digests(carry), vec![(100, digest(3)), (101, digest(4))]);
        assert_eq!(
            owner_digests(carry),
            vec![("a".to_owned(), digest(2)), ("b".to_owned(), digest(5))]
        );
        let keys: Vec<Hash> = carry.digests.keys().copied().collect();
        assert_eq!(keys, vec![digest(2), digest(3), digest(4), digest(5)]);
        let counts = RecordedSetCountsV1 {
            nodes: 5,
            edges: 0,
            inputs: 2,
        };
        assert_eq!(carry.counts, counts);
        assert!(carry.step(&FactualOwnerIdV1::new("a".to_owned())).is_some());
        assert!(carry.step(&FactualOwnerIdV1::new("c".to_owned())).is_none());
        assert!(carry.event(Seq::from_u64(101)).is_some());
        assert!(carry.event(Seq::from_u64(102)).is_none());
        assert!(carry.digest(digest(5)).is_some());
        assert!(carry.digest(digest(1)).is_none());
    }

    #[test]
    fn a_committed_record_is_folded_in() -> TestResult {
        let record = TickDependencyRecordV1::try_new(
            12,
            RecordedNodeOriginV1::Provisional,
            rows()?,
            Vec::new(),
        )?;
        let mut carry = ProvisionalCarryV1::default();
        carry.record_committed(&record, 100);
        assert_carry(&carry);
        Ok(())
    }

    struct Port(Vec<DependencyNodeRecordV1>);

    impl CounterfactualDependencyReadPortV1 for Port {
        fn read_dependency_nodes(
            &self,
            request: &DependencyPageRequestV1,
        ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, CounterfactualStoreErrorV1> {
            Ok(DependencyPageV1::try_new(request, self.0.clone(), None)?)
        }

        fn read_dependency_edges(
            &self,
            request: &DependencyPageRequestV1,
        ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, CounterfactualStoreErrorV1> {
            Ok(DependencyPageV1::try_new(request, Vec::new(), None)?)
        }
    }

    #[test]
    fn a_generation_is_rebuilt_from_its_rows() -> TestResult {
        let generation = ForkGenerationV1 {
            fork: TimelineId::new(),
            generation: 1,
        };
        let starts = BTreeMap::from([(12, 100)]);
        let carry = ProvisionalCarryV1::rebuild(&Port(rows()?), generation, &starts)?;
        assert_carry(&carry);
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
            let carry = ProvisionalCarryV1 {
                counts,
                ..ProvisionalCarryV1::default()
            };
            assert_eq!(carry.ensure_headroom().is_ok(), accepted);
        }
    }
}
