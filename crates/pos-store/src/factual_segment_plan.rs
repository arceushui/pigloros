//! The segment a factual commit belongs to, and the boundary it writes.
//!
//! Both pipeline adapters read their open segment into [`OpenSegmentV1`], and
//! the plan here derives from it whether the next committing Tick opens a
//! segment (check (xii)), the seal and frontier of that boundary, and the
//! Tick's record-chain digest.

use pos_core::{
    ensure_factual_set_headroom, factual_record_chain_digest_v1, CoreError, FactualNextSegmentV1,
    FactualSegmentBindingV1, Hash, RecordedSetCountsV1, SegmentFoldBindingV1, SegmentFrontierV1,
    SegmentSealV1, Seq, TimelineId,
};

use crate::factual_tick_plan::TickPrefixV1;

/// The latest visible fold-head row: its Tick, its scanned-through `seq` and
/// its head artifact digest.
pub(crate) type FoldHeadRowV1 = (u64, Seq, Hash);

/// The record-chain rows of a segment, as far as a commit needs them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SegmentChainV1 {
    /// The first Tick of the segment with a chain row.
    pub(crate) from_tick: u64,
    /// The chain digest of the latest chained Tick.
    pub(crate) latest: Hash,
}

/// The open segment of a Timeline's own factual set, as the store holds it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OpenSegmentV1 {
    /// The frontier that opened it; segment 0 has none.
    pub(crate) frontier: Option<SegmentFrontierV1>,
    /// The Tick number of the Timeline's first own factual Tick.
    pub(crate) first_own_tick: Option<u64>,
    /// The segment's own counts.
    pub(crate) counts: RecordedSetCountsV1,
    /// Its record-chain rows, if a Tick of it has one.
    pub(crate) chain: Option<SegmentChainV1>,
}

impl OpenSegmentV1 {
    /// What a Tick of this segment declares.
    fn binding(&self) -> FactualSegmentBindingV1 {
        let opened = self.frontier.map(|frontier| frontier.binding());
        opened.unwrap_or(FactualSegmentBindingV1::FIRST)
    }

    /// The segment's first Tick, while it has one.
    fn first_tick(&self) -> Option<u64> {
        let opened = self.frontier.map(|frontier| frontier.opening_tick);
        opened.or(self.first_own_tick)
    }
}

/// The seal of the segment a commit closes and the frontier of the one it
/// opens.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SegmentBoundaryV1 {
    pub(crate) seal: SegmentSealV1,
    pub(crate) frontier: SegmentFrontierV1,
}

/// The segment rows a checked Tick installs.
pub(crate) struct SegmentInstallV1 {
    /// The boundary the Tick opens a segment with, if it opens one.
    pub(crate) boundary: Option<Box<SegmentBoundaryV1>>,
    /// The digest of the Tick's declaration.
    pub(crate) dependencies_digest: Hash,
    /// The Tick's record-chain digest.
    pub(crate) chain_digest: Hash,
}

/// The segment the next committing Tick belongs to.
pub(crate) struct SegmentPlanV1 {
    open: OpenSegmentV1,
    boundary: Option<SegmentBoundaryV1>,
}

impl SegmentPlanV1 {
    /// What the next Tick must declare.
    pub(crate) fn binding(&self) -> FactualSegmentBindingV1 {
        let opening = self.boundary.map(|boundary| boundary.frontier.binding());
        opening.unwrap_or_else(|| self.open.binding())
    }

    /// Whether the next Tick opens a segment, so that it counts from zero.
    pub(crate) const fn opens_segment(&self) -> bool {
        self.boundary.is_some()
    }

    /// The segment rows of the Tick `tick` whose declaration digest is
    /// `dependencies`.
    pub(crate) fn into_install(
        self,
        timeline: TimelineId,
        tick: u64,
        dependencies: Hash,
    ) -> SegmentInstallV1 {
        let chained = self.open.chain.filter(|_| !self.opens_segment());
        let opening = self.binding().opening_frontier_digest;
        let previous = chained.map_or(opening, |chain| chain.latest);
        SegmentInstallV1 {
            boundary: self.boundary.map(Box::new),
            dependencies_digest: dependencies,
            chain_digest: factual_record_chain_digest_v1(timeline, tick, previous, dependencies),
        }
    }
}

/// The rollover rule: an open segment without headroom for a Tick is closed
/// by the next one, except where rollover is unavailable.
const fn rolls_over(open: &OpenSegmentV1, unavailable: bool) -> bool {
    !unavailable && ensure_factual_set_headroom(open.counts).is_err()
}

/// The fold state the frontier binds, from the latest visible fold-head row.
fn fold_binding(row: Option<FoldHeadRowV1>) -> SegmentFoldBindingV1 {
    row.map_or(
        SegmentFoldBindingV1::NONE,
        |(tick, scanned_through, head)| SegmentFoldBindingV1 {
            fold_head_tick: tick,
            scanned_through,
            head_artifact_digest: head,
            last_fold_node_digest: head,
        },
    )
}

/// Whether a full segment is closed by the next Tick.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SegmentRolloverV1 {
    /// The next Tick opens the following segment.
    #[default]
    Active,
    /// The host turned rollover off.
    Off,
}

/// The boundary that closes `open`, whose Ticks are `first` to `last`.
fn boundary_of(
    timeline: TimelineId,
    open: &OpenSegmentV1,
    (first, last): (u64, u64),
    fold: Option<FoldHeadRowV1>,
) -> SegmentBoundaryV1 {
    let next = last.saturating_add(1);
    let index = open.binding().index;
    let previous_seal = open.frontier.map(|frontier| frontier.previous_seal_digest);
    let seal = SegmentSealV1 {
        timeline_id: timeline,
        segment_index: index,
        first_tick: first,
        last_tick: last,
        counts: open.counts,
        chain_from_tick: open.chain.map_or(next, |chain| chain.from_tick),
        record_chain_digest: open.chain.map_or_else(Hash::zero, |chain| chain.latest),
        opening_frontier_digest: open.binding().opening_frontier_digest,
        previous_seal_digest: previous_seal.unwrap_or_else(Hash::zero),
    };
    let frontier = SegmentFrontierV1 {
        timeline_id: timeline,
        segment_index: index.saturating_add(1),
        opening_tick: next,
        previous_seal_digest: seal.digest(),
        fold: fold_binding(fold),
        previous_counts: open.counts,
    };
    SegmentBoundaryV1 { seal, frontier }
}

/// The boundary due at the next Tick, if one is. A segment without a Tick is
/// never sealed.
fn due_boundary<P: TickPrefixV1>(
    prefix: &P,
    timeline: TimelineId,
    open: &OpenSegmentV1,
) -> Result<Option<SegmentBoundaryV1>, CoreError> {
    let unavailable = prefix.rollover_unavailable();
    let closing =
        unavailable.map(|unavailable| open.first_tick().filter(|_| rolls_over(open, unavailable)));
    closing.and_then(|first| {
        let boundary = first.map(|first| {
            prefix.last_tick().and_then(|last| {
                let fold = prefix.fold_head_row();
                fold.map(|fold| boundary_of(timeline, open, (first, last), fold))
            })
        });
        boundary.transpose()
    })
}

/// Read the open segment and derive the segment of the next committing Tick.
pub(crate) fn plan_segment<P: TickPrefixV1>(
    prefix: &P,
    timeline: TimelineId,
) -> Result<SegmentPlanV1, CoreError> {
    prefix.open_segment().and_then(|open| {
        let boundary = due_boundary(prefix, timeline, &open);
        boundary.map(|boundary| SegmentPlanV1 { open, boundary })
    })
}

/// What the next committing Tick declares, with the counts its record is
/// taken against.
pub(crate) fn next_segment<P: TickPrefixV1>(
    prefix: &P,
    timeline: TimelineId,
) -> Result<FactualNextSegmentV1, CoreError> {
    plan_segment(prefix, timeline).and_then(|plan| {
        prefix.counts().map(|open_counts| FactualNextSegmentV1 {
            open_counts,
            binding: plan.binding(),
            opens: plan.opens_segment(),
        })
    })
}
