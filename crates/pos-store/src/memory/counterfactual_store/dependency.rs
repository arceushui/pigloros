//! `MemoryStore` adapter for the ADR-064 counterfactual dependency record.
//!
//! The recording methods are thin compositions of the counterfactual write
//! path in the parent module: they validate the record against the stored
//! set, run the existing recheck/stage/install commit, and add the record's
//! rows only after that commit installed. Reads page the stored rows through
//! [`DependencyPageV1`].
//!
//! # ADR gap decisions
//!
//! - **Storage layout.** Provisional rows live in the Fork's counterfactual
//!   state, in the one set of the generation that has a record: the node rows
//!   keyed by their own page cursor (the canonical node order), the edge rows
//!   by their consumer and their position in their record (the `IDP1` edge
//!   order), so a read is a keyset range scan and never depends on insertion
//!   order, the sealed artifact digests of the nodes, the largest persisted record Tick, and the
//!   stored row counts. The state holds that single set as a generation and
//!   its rows, and a dependency write of the current generation replaces a set
//!   of any other generation, so the rows of a quarantined generation, which
//!   no read can reach, are dropped by the next write. The Fork's receipt of
//!   the current generation persists its first Tick, which bounds the first
//!   record of the set.
//! - **Atomicity is structural.** Every fallible step (the record checks, the
//!   basis recheck, staging, the receipt, and the sealing of the rows) runs
//!   before anything is installed, and the rows are added by an infallible step that runs only
//!   after the Tick's Events and the generation were installed. A conflict, an
//!   error, or an injected failure therefore leaves the Events, the
//!   generation, and the dependency rows unchanged. The same holds for
//!   `OutcomeUnknown`, which `MemoryStore` never produces.
//! - **Check order.** An invalidation checks its record before the basis,
//!   mirroring the contract, so a misplaced record is a `BindingMismatch` even
//!   for a stale basis. A later Tick rechecks the basis first, so a stale
//!   basis is `Stale` even for a misplaced record; the record is then checked
//!   in the order provisional, Tick, node identity, and set capacity.
//! - **No capacity check for an invalidation.** The set of a new generation
//!   is empty and a record is capped far below the set bounds, so the
//!   capacity check of the first record cannot fail and is not made. Later
//!   records check capacity against the stored counts.
//! - **A generation without a persisted first Tick takes no record.** A Fork
//!   that was published but never invalidated (generation 0), or a generic
//!   Fork re-created at its generation floor, has no receipt and so no first Tick
//!   to bound its first record. A later Tick with a record there is a
//!   `BindingMismatch`, and the dependency set of a generation starts at an
//!   invalidation. This is stricter than the contract's reference model,
//!   which starts with a first Tick; it is the confirmed decision.
//! - **Parent-cut Ticks are not enforced.** The contract leaves this to the
//!   coordinator (#552). A Memory Fork row has no cut Tick, only a
//!   `fork_point` (a parent Timeline and a `Seq`), so the adapter cannot
//!   compare, and roots may legitimately carry Ticks below the first Tick.
//! - **Committed prefix.** The committed prefix of a Timeline is kept once
//!   per Timeline, outside any Fork, and served as
//!   [`DependencyReadScopeV1::ParentPrefix`] up to its `through_tick`, stitched
//!   with every ancestor's set through that ancestor's cut Tick. The set also
//!   keeps the factual indexes behind [`FactualPrefixReadPortV1`]: the commit
//!   range of each Tick keyed by its last `seq`, the Tick and node digest bound
//!   to each committed `seq`, the nodes by artifact digest, the step nodes by
//!   owner and Tick, and the row counts. The pipeline commit fills it: it
//!   checks the Tick declaration of the admission basis against the visible
//!   prefix (R3.7.2) and installs the Tick's rows with its Events through the
//!   one install function; the `test-support` seeding function installs Ticks
//!   through the same function. Deleting the Timeline purges it.
//! - **Fold reads (ADR-064 R4).** The prefix set also keeps the fold-head
//!   rows of its scheduled Ticks, by Tick, purged with the set. The pipeline
//!   commit installs one with every scheduled Tick, and none with a human
//!   Tick or a seeded one (a seeded Tick stands for one before Revision 4).
//!   The fold cursor is the latest row of the nearest set that holds one at
//!   or below its visible Tick (an ancestor's cut Tick, as for every other
//!   prefix read), with the node its head digest names resolved through the
//!   visible sets; a head digest of 32 zero bytes names none, and one that
//!   names no visible node is a storage fault. The fold window reads the
//!   newest at most 65,537 Events of the logical range through the fork
//!   chain, newest first, without cloning a payload, and keeps the newest
//!   65,536 with their visible node bindings.
//! - **Segments.** The committed prefix set is one set of rows; its segments
//!   are Tick ranges. Each pipeline commit writes the Tick's record-chain row,
//!   and the commit that opens a segment also writes the seal of the closed
//!   one and the frontier of the new one, all sealed like the other rows. The
//!   open segment's counts are kept apart, and the counts of each Tick stay,
//!   so a Timeline that a community profile binds is counted as a whole. It
//!   serves no Fork cut, and a Fork made from its bound prefix is bound too.
//! - **Reads and fences.** A parent-prefix read of an unknown or concealed
//!   Timeline is `ForkNotFound`, and one of an existing Timeline without rows
//!   is an empty page. It runs under that Timeline's own erasure read fence
//!   including its inherited scopes. A Fork-generation read runs under the
//!   Fork's read fence like every other counterfactual read and is
//!   `ForkNotFound` for a Fork that is not visible and published, and
//!   `MixedForkGeneration` for any generation but the current one. Both fail
//!   closed without a bound erasure gate; writes run under the write fence
//!   and the admitted-Fork guard of the Tick append they compose.
//! - **Purge.** Deleting a Fork drops its dependency sets with the rest of its
//!   counterfactual state (the generation floor stays), so a re-created
//!   generic Fork starts with no rows. An admitted (ADR-099) Fork is never
//!   deleted (ADR-099 revision 13), so its sets are never purged.
//! - **Sealed rows.** The rows are stored as `SQLite` stores them: node rows
//!   and edge blocks sealed under their Tick's record, digests in their sealed
//!   form, and fold heads as records, under the key of the set's Timeline. A
//!   read opens only the rows it returns and the blocks that hold them.
//! - **Corrupt rows.** A stored row that doesn't open or fails page
//!   re-validation reads back as `CorruptState`; a request cursor of the other
//!   row kind is the caller's `BindingMismatch`.

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;

use pos_core::counterfactual_dependency::{decode_row_values_v1, encode_row_values_v1};
#[cfg(any(test, feature = "test-support"))]
use pos_core::counterfactual_store::test_fixtures::{FactualSegmentRowsV1, SeededFactualTickV1};
use pos_core::factual_dependency::BoundFactualNodeV1;
use pos_core::{
    CoreError, CounterfactualBasisV1, CounterfactualDependencyErrorV1,
    CounterfactualDependencyReadPortV1, CounterfactualDependencyRecordingPortV1,
    CounterfactualInvalidationCommandV1, CounterfactualInvalidationOutcomeV1,
    CounterfactualStoreErrorV1, CounterfactualTickOutcomeV1, DependencyEdgeRecordV1,
    DependencyNodeCoordinateV1, DependencyNodeRecordV1, DependencyPageCursorV1,
    DependencyPageRequestV1, DependencyPageV1, DependencyPagedRowV1, DependencyReadScopeV1,
    ErasureProtectedOperationV1, Event, FactualCutV1, FactualFoldCursorV1, FactualFoldWindowV1,
    FactualHeadV1, FactualNextSegmentV1, FactualOwnerIdV1, FactualPrefixReadPortV1,
    ForkGenerationV1, Hash, PersonColumnV1, PersonKeyColumnV1, PersonRecordRefV1,
    PersonTickRowRefV1, PersonTickTableV1, PipelineAdmissionBasisV1, PipelineDraftBatchV1,
    PrefixCommitmentEntryV1, RecordedDependencyClassV1, RecordedNodeOriginV1, RecordedSetCountsV1,
    ReferencedRootProofV1, ReferencedRootV1, SealedPrefixV1, SegmentFrontierV1, SegmentSealV1, Seq,
    SeqRange, TickDependencyRecordV1, Timeline, TimelineId,
};

use super::sealed::{
    stored_digest, then_staged, timeline_key, MemoryReadV1, OpenTickV1, SealedTickV1,
    SealedValuesV1, Staged,
};
use super::{fenced_result, stage_tick, CounterfactualForkStateV1, ForkEntriesV1, StagedTickV1};
use crate::edge_blocks::{
    edge_blocks, edge_spans, gather_edges, node_edges, EdgeBlockNameV1, EdgeSpanV1, LastBlockV1,
};
use crate::factual_segment_plan::{
    next_segment, FoldHeadRowV1, OpenSegmentV1, SegmentBoundaryV1, SegmentChainV1,
    SegmentInstallV1, SegmentRolloverV1,
};
use crate::factual_tick_plan::{
    fold_cursor_of, fold_window_of, plan_tick, FactualInstallV1, FoldEntryV1, PlannedTickV1,
    TickPrefixV1, FOLD_READ_LIMIT,
};
use crate::memory::{ForkChain, MemoryStore};
use crate::person_seal::PersonStoreKeyV1;

type StoreError = CounterfactualStoreErrorV1;
/// Node rows are keyed by their own page cursor: the canonical coordinate
/// order.
type RowKey = DependencyPageCursorV1;
/// Opens the nodes or the edges of one segment of a page: after the cursor,
/// within the Tick bound, at most so many.
type WindowFnV1<T> =
    fn(&MemoryReadV1<'_>, &Segment<'_>, Option<&RowKey>, u64, usize) -> Staged<Vec<T>>;

/// The generation that a committed prefix's rows are sealed under, as
/// `SQLite` keys it.
const PREFIX_GENERATION: i64 = -1;

/// The tables of the sealed rows, as `SQLite` names them.
const FOLD_HEADS_TABLE_NAME: &str = "counterfactual_dependency_fold_heads";
const SEALS_TABLE_NAME: &str = "counterfactual_dependency_segment_seals";
const FRONTIERS_TABLE_NAME: &str = "counterfactual_dependency_segment_frontiers";
const CHAIN_TABLE_NAME: &str = "counterfactual_dependency_record_chain";

const READ: ErasureProtectedOperationV1 = ErasureProtectedOperationV1::Read;
const APPEND: ErasureProtectedOperationV1 = ErasureProtectedOperationV1::Append;

/// The rows of a Timeline or Fork generation that has none.
static NO_ROWS: DependencyRowsV1 = DependencyRowsV1::new();
/// The set of a generation that has no record.
static NO_SET: ForkDependencySetV1 = ForkDependencySetV1::new();

/// The Tick number and first `seq` of one committed factual Tick.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CommitRange {
    tick: u64,
    first_seq: u64,
}

/// The Tick that recorded an Event-backed node and the node's sealed artifact
/// digest.
#[derive(Clone, Debug, Eq, PartialEq)]
struct EventBinding {
    tick: u64,
    digest: Vec<u8>,
}

/// One node row as stored, keyed by its position key.
#[derive(Clone, Debug, Eq, PartialEq)]
struct SealedNodeV1 {
    schema_id: u32,
    /// The sealed artifact digest.
    digest: Vec<u8>,
    class: RecordedDependencyClassV1,
    origin: RecordedNodeOriginV1,
    /// The sealed input and provenance digests.
    sealed: Vec<u8>,
    record_tick: u64,
    place: u64,
    /// Where the node's edges are in its record.
    edges: EdgeSpanV1,
}

/// The committed dependency prefix of each parent Timeline, and whether
/// their segments roll over.
#[derive(Default)]
pub(in crate::memory) struct DependencyPrefixesV1 {
    pub(in crate::memory) sets: HashMap<TimelineId, DependencyRowsV1>,
    pub(in crate::memory) rollover: SegmentRolloverV1,
}

/// The nodes and edges of one recorded set, sealed, with the factual indexes
/// of a Timeline's committed prefix.
///
/// Fork sets carry empty commit ranges, Event bindings and fold heads by
/// design: only a Timeline's committed prefix set is filled through
/// `install_factual_tick`.
///
/// When slice 8 unifies the set counts, `ForkDependencySetV1.counts` goes away.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(in crate::memory) struct DependencyRowsV1 {
    /// What opens the rows of each record, by record Tick.
    records: BTreeMap<u64, SealedTickV1>,
    nodes: BTreeMap<RowKey, SealedNodeV1>,
    /// The sealed edge blocks, by record Tick and block number.
    blocks: BTreeMap<(u64, u64), Vec<u8>>,
    /// Commit ranges of the committed factual Ticks, by last `seq`.
    commit_ranges: BTreeMap<u64, CommitRange>,
    // Invariant: `event_nodes`, `bound_seqs` and `digest_rows` are kept in sync
    // by `absorb`.
    /// Event-backed node bindings, by committed `seq`.
    event_nodes: BTreeMap<u64, EventBinding>,
    /// Row keys of the nodes, by sealed artifact digest. Artifact digests are
    /// unique within a Timeline's set, so a digest names at most one node.
    digest_rows: BTreeMap<Vec<u8>, RowKey>,
    /// The `seq` each Event-backed node is bound to, by sealed artifact digest.
    bound_seqs: BTreeMap<Vec<u8>, u64>,
    /// Row keys of the step nodes (output ordinal zero), by owner and Tick.
    owners: BTreeMap<FactualOwnerIdV1, BTreeMap<u64, RowKey>>,
    /// Stored row counts of the set's open segment. Only the prefix set's are
    /// read; they are the set's own, not the ancestry's.
    counts: RecordedSetCountsV1,
    /// The counts of each Tick's record, by Tick.
    tallies: BTreeMap<u64, RecordedSetCountsV1>,
    /// The record chain, seals and frontiers of a prefix set.
    segments: SegmentRowsV1,
    /// The Tick a community profile binds the Timeline from: its head Tick at
    /// the initialization, or the one a Fork took over from its parent.
    bound_from: Option<u64>,
    /// Fold-head rows of the scheduled Ticks (ADR-064 R4.4), by Tick: the
    /// scanned-through `seq` and the sealed head artifact digest. The pipeline
    /// commit writes one per scheduled Tick; seeding writes none.
    fold_heads: BTreeMap<u64, (Seq, SealedValuesV1)>,
}

/// The segment rows of a Timeline's committed prefix set.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct SegmentRowsV1 {
    /// The sealed `SGS1` bytes of each sealed segment, by segment index.
    seals: BTreeMap<u64, SealedValuesV1>,
    /// The segment index and the sealed `SGF1` bytes and digest of each
    /// segment after the first, by the Tick it opens at.
    frontiers: BTreeMap<u64, (u64, SealedValuesV1)>,
    /// The sealed declaration and chain digests of each chained Tick, by Tick.
    chain: BTreeMap<u64, SealedValuesV1>,
}

impl SegmentRowsV1 {
    const fn new() -> Self {
        Self {
            seals: BTreeMap::new(),
            frontiers: BTreeMap::new(),
            chain: BTreeMap::new(),
        }
    }

    /// Add the sealed seal and frontier of a boundary.
    fn seal_boundary(
        &mut self,
        key: &PersonStoreKeyV1,
        timeline: TimelineId,
        boundary: &SegmentBoundaryV1,
    ) -> Result<(), CoreError> {
        let SegmentBoundaryV1 { seal, frontier } = boundary;
        let index = seal.segment_index;
        let sealed = sealed_row(key, timeline, SEALS_TABLE_NAME, index, &[&seal.encode()]);
        let next = frontier.segment_index;
        let bytes = frontier.encode();
        let digest = frontier.digest();
        let values = [bytes.as_slice(), digest.as_bytes().as_slice()];
        let opened = sealed_row(key, timeline, FRONTIERS_TABLE_NAME, next, &values);
        sealed.and_then(|seal_row| {
            opened.map(|frontier_row| {
                self.seals.insert(index, seal_row);
                let opening = frontier.opening_tick;
                self.frontiers.insert(opening, (next, frontier_row));
            })
        })
    }

    /// Add sealed rows. Infallible.
    fn absorb(&mut self, added: Self) {
        self.seals.extend(added.seals);
        self.frontiers.extend(added.frontiers);
        self.chain.extend(added.chain);
    }
}

/// The chain digest of a record-chain row.
fn chain_digest(
    store: &MemoryStore,
    owner: TimelineId,
    tick: u64,
    sealed: &SealedValuesV1,
) -> Result<Hash, CoreError> {
    let row = opened_row::<2>(store, owner, CHAIN_TABLE_NAME, tick, sealed);
    settle_factual(then_staged(row, |[_, chain]| Ok(stored_digest(chain))))
}

/// The head of a Timeline without a recorded Tick.
const NO_HEAD: FactualHeadV1 = FactualHeadV1 {
    tick: 0,
    last_seq: Seq::ZERO,
};

/// One segment of a Timeline's fork ancestry, as far as it is visible.
#[derive(Clone, Copy)]
struct VisibleSetV1<'a> {
    /// The Timeline that owns the segment's set.
    owner: TimelineId,
    /// The segment's own committed prefix set.
    rows: &'a DependencyRowsV1,
    /// Last `seq` a Tick of the set may end on to be visible.
    limit: u64,
    /// Highest Tick number of the set that is visible, not a `seq`. Tick-0 rows
    /// only live in Fork sets, which are not read through this view, so a bound
    /// of 0 hides every row of a prefix set.
    bound: u64,
}

/// The declared input digests of a node as one value of 32-byte digests.
fn input_bytes(node: &DependencyNodeRecordV1) -> Vec<u8> {
    node.input_digests()
        .iter()
        .flat_map(|digest| *digest.as_bytes())
        .collect()
}

/// The row key of a node of the set.
fn node_row_key<'a>(
    timeline: &'a str,
    generation: i64,
    tick: u64,
    scheduler_position: u32,
    owner_id: &'a str,
    output_ordinal: u32,
) -> [PersonKeyColumnV1<'a>; 6] {
    [
        PersonKeyColumnV1::Text(timeline),
        PersonKeyColumnV1::Integer(generation),
        PersonKeyColumnV1::Integer(i64::try_from(tick).unwrap_or(i64::MAX)),
        PersonKeyColumnV1::Integer(i64::from(scheduler_position)),
        PersonKeyColumnV1::Text(owner_id),
        PersonKeyColumnV1::Integer(i64::from(output_ordinal)),
    ]
}

/// Run `use_row` on the record reference of a prefix row that its Timeline and
/// one number key: a Tick, or a segment index.
fn with_prefix_row<T>(
    timeline: TimelineId,
    table: &str,
    number: u64,
    use_row: impl FnOnce(&PersonRecordRefV1<'_>) -> T,
) -> T {
    let id = timeline.to_string();
    let row_key = [
        PersonKeyColumnV1::Text(&id),
        PersonKeyColumnV1::Integer(i64::try_from(number).unwrap_or(i64::MAX)),
    ];
    use_row(&PersonRecordRefV1 {
        timeline,
        table,
        row_key: &row_key,
    })
}

/// Seal the values of one prefix row.
fn sealed_row(
    key: &PersonStoreKeyV1,
    timeline: TimelineId,
    table: &str,
    number: u64,
    values: &[&[u8]],
) -> Result<SealedValuesV1, CoreError> {
    with_prefix_row(timeline, table, number, |row| {
        SealedValuesV1::seal(key, row, values)
    })
}

/// Open the `N` values of one prefix row.
fn opened_row<const N: usize>(
    store: &MemoryStore,
    timeline: TimelineId,
    table: &str,
    number: u64,
    sealed: &SealedValuesV1,
) -> Staged<[Vec<u8>; N]> {
    with_prefix_row(timeline, table, number, |row| sealed.open::<N>(store, row))
}

/// Seal the fold-head row of a scheduled Tick: its scanned-through `seq` and
/// head artifact digest.
fn sealed_fold_head(
    key: &PersonStoreKeyV1,
    timeline: TimelineId,
    tick: u64,
    (scanned, head): (Seq, Hash),
) -> Result<(Seq, SealedValuesV1), CoreError> {
    let values = [head.as_bytes().as_slice()];
    sealed_row(key, timeline, FOLD_HEADS_TABLE_NAME, tick, &values).map(|sealed| (scanned, sealed))
}

/// The sealed segment rows of one Tick: its record-chain row, and the seal and
/// frontier of the boundary it opens a segment with.
fn sealed_segment_rows(
    key: &PersonStoreKeyV1,
    timeline: TimelineId,
    tick: u64,
    install: &SegmentInstallV1,
) -> Result<SegmentRowsV1, CoreError> {
    let values = [
        install.dependencies_digest.as_bytes().as_slice(),
        install.chain_digest.as_bytes().as_slice(),
    ];
    let chain = sealed_row(key, timeline, CHAIN_TABLE_NAME, tick, &values);
    chain.and_then(|chain| {
        let mut rows = SegmentRowsV1::new();
        rows.chain.insert(tick, chain);
        let boundary = install.boundary.as_ref();
        let sealed = boundary.map(|boundary| rows.seal_boundary(key, timeline, boundary));
        sealed.transpose().map(|_| rows)
    })
}

/// The sealed rows of one record of a set that `owner` owns, ready to add to
/// the set without a further fallible step.
fn sealed_record(
    key: &PersonStoreKeyV1,
    owner: TimelineId,
    generation: i64,
    record: &TickDependencyRecordV1,
) -> Result<DependencyRowsV1, CoreError> {
    let mut sealed_tick = SealedTickV1 {
        owner,
        generation,
        at: key.at(),
        salt: None,
    };
    let reference = sealed_tick.reference(record.tick());
    key.seal_tick(&reference).and_then(|mut sealer| {
        sealed_tick.salt = sealer.salt();
        let timeline = owner.to_string();
        let column = PersonColumnV1::Node(owner);
        let mut rows = DependencyRowsV1::new();
        rows.counts = counted(rows.counts, record);
        rows.tallies.insert(record.tick(), rows.counts);
        rows.records.insert(record.tick(), sealed_tick);
        let placed = record.nodes().iter().zip(edge_spans(record));
        let nodes = (0_u64..)
            .zip(placed)
            .try_for_each(|(place, (node, edges))| {
                let coordinate = node.coordinate();
                let row_key = node_row_key(
                    &timeline,
                    generation,
                    coordinate.tick(),
                    coordinate.scheduler_position(),
                    coordinate.owner_id(),
                    coordinate.output_ordinal(),
                );
                let row = PersonTickRowRefV1 {
                    table: PersonTickTableV1::Nodes,
                    row_key: &row_key,
                    position: place,
                };
                let inputs = input_bytes(node);
                let provenance = node.provenance_digest();
                let values = encode_row_values_v1(&[&inputs, provenance.as_bytes()]);
                key.seal_column(column, coordinate.artifact_digest().as_bytes())
                    .and_then(|digest| {
                        sealer.seal(&row, &values).map(|sealed| {
                            let stored = SealedNodeV1 {
                                schema_id: coordinate.schema_id(),
                                digest,
                                class: node.class(),
                                origin: node.origin(),
                                sealed,
                                record_tick: record.tick(),
                                place,
                                edges,
                            };
                            rows.index_node(node, &stored.digest);
                            rows.nodes.insert(node.cursor(), stored);
                        })
                    })
            });
        let record_tick = i64::try_from(record.tick()).unwrap_or(i64::MAX);
        let blocks = edge_blocks(record).try_for_each(|(block, edges)| {
            let name = EdgeBlockNameV1 {
                timeline: &timeline,
                generation,
                record_tick,
                block,
            };
            name.with_row(|row| sealer.seal(row, &edges)).map(|sealed| {
                rows.blocks.insert((record.tick(), block), sealed);
            })
        });
        nodes.and(blocks).map(|()| rows)
    })
}

/// The sealed rows of one committed factual Tick of `timeline`'s prefix set:
/// its record, commit range, Event bindings, fold head, if any, and segment
/// rows; a seeded Tick has none of the last.
fn sealed_factual_tick(
    key: &PersonStoreKeyV1,
    timeline: TimelineId,
    record: &TickDependencyRecordV1,
    (first_seq, last_seq): (Seq, Seq),
    event_nodes: &[(Seq, Hash)],
    fold_head: Option<(Seq, Hash)>,
    segment: Option<&SegmentInstallV1>,
) -> Result<DependencyRowsV1, CoreError> {
    let tick = record.tick();
    let column = PersonColumnV1::Node(timeline);
    let bindings = event_nodes
        .iter()
        .map(|(seq, digest)| {
            key.seal_column(column, digest.as_bytes())
                .map(|sealed| (seq.as_u64(), sealed))
        })
        .collect::<Result<Vec<_>, CoreError>>();
    let fold = fold_head
        .map(|head| sealed_fold_head(key, timeline, tick, head))
        .transpose();
    let segments = segment
        .map(|install| sealed_segment_rows(key, timeline, tick, install))
        .transpose();
    sealed_record(key, timeline, PREFIX_GENERATION, record).and_then(|mut rows| {
        let range = CommitRange {
            tick,
            first_seq: first_seq.as_u64(),
        };
        rows.commit_ranges.insert(last_seq.as_u64(), range);
        bindings.and_then(|bindings| {
            for (seq, digest) in bindings {
                rows.bound_seqs.insert(digest.clone(), seq);
                rows.event_nodes.insert(seq, EventBinding { tick, digest });
            }
            fold.and_then(|fold| {
                rows.fold_heads.extend(fold.map(|head| (tick, head)));
                segments.map(|segments| {
                    rows.segments = segments.unwrap_or_default();
                    rows
                })
            })
        })
    })
}

impl DependencyRowsV1 {
    // Const so the `NO_ROWS` static can hold it; the zero counts are written by
    // hand because `Default::default` is not const.
    const fn new() -> Self {
        Self {
            records: BTreeMap::new(),
            nodes: BTreeMap::new(),
            blocks: BTreeMap::new(),
            commit_ranges: BTreeMap::new(),
            event_nodes: BTreeMap::new(),
            digest_rows: BTreeMap::new(),
            bound_seqs: BTreeMap::new(),
            owners: BTreeMap::new(),
            counts: RecordedSetCountsV1 {
                nodes: 0,
                edges: 0,
                inputs: 0,
            },
            fold_heads: BTreeMap::new(),
            tallies: BTreeMap::new(),
            segments: SegmentRowsV1::new(),
            bound_from: None,
        }
    }

    /// The open segment of this committed prefix set, which `owner` owns.
    fn open_segment(
        &self,
        store: &MemoryStore,
        owner: TimelineId,
    ) -> Result<OpenSegmentV1, CoreError> {
        let first = self.commit_ranges.values().next().map(|range| range.tick);
        let latest = self.frontier_at(store, owner, u64::MAX);
        latest.and_then(|frontier| {
            let opening = frontier.map_or(0, |found| found.opening_tick);
            let chain = self.chain_since(store, owner, opening);
            chain.map(|chain| OpenSegmentV1 {
                frontier,
                first_own_tick: first,
                counts: self.counts,
                chain,
            })
        })
    }

    /// The frontier that opens the segment holding `tick`; segment 0 has
    /// none.
    fn frontier_at(
        &self,
        store: &MemoryStore,
        owner: TimelineId,
        tick: u64,
    ) -> Result<Option<SegmentFrontierV1>, CoreError> {
        let newest = self.segments.frontiers.range(..=tick).next_back();
        newest
            .map(|(_, (index, sealed))| {
                let row = opened_row::<2>(store, owner, FRONTIERS_TABLE_NAME, *index, sealed);
                let frontier = then_staged(row, |[bytes, _]| {
                    Ok(SegmentFrontierV1::decode(&bytes).or(Err(StoreError::CorruptState)))
                });
                settle_factual(frontier)
            })
            .transpose()
    }

    /// The chain rows of the segment that opens at `opening`, if it has one.
    fn chain_since(
        &self,
        store: &MemoryStore,
        owner: TimelineId,
        opening: u64,
    ) -> Result<Option<SegmentChainV1>, CoreError> {
        let mut rows = self.segments.chain.range(opening..);
        rows.next()
            .map(|(from_tick, first)| {
                let (tick, sealed) = rows.next_back().unwrap_or((from_tick, first));
                chain_digest(store, owner, *tick, sealed).map(|latest| SegmentChainV1 {
                    from_tick: *from_tick,
                    latest,
                })
            })
            .transpose()
    }

    /// The first Tick of the Timeline with a record-chain row, if it has one:
    /// segment 0's seal records it once that segment is sealed.
    fn chained_from(
        &self,
        store: &MemoryStore,
        owner: TimelineId,
    ) -> Result<Option<u64>, CoreError> {
        let open = || Ok(self.segments.chain.keys().next().copied());
        self.segments.seals.get(&0).map_or_else(open, |sealed| {
            let row = opened_row::<1>(store, owner, SEALS_TABLE_NAME, 0, sealed);
            let seal = then_staged(row, |[bytes]| {
                Ok(SegmentSealV1::decode(&bytes).or(Err(StoreError::CorruptState)))
            });
            settle_factual(seal).map(|seal| Some(seal.chain_from_tick))
        })
    }

    /// Index a node by its sealed artifact digest and, when its output ordinal
    /// is zero, by owner.
    ///
    /// Every ordinal-zero node is indexed, host-owned nodes included; the
    /// step nodes are not filtered on `scheduler_position >= 1`.
    fn index_node(&mut self, row: &DependencyNodeRecordV1, digest: &[u8]) {
        let coordinate = row.coordinate();
        self.digest_rows.insert(digest.to_vec(), row.cursor());
        if coordinate.output_ordinal() == 0 {
            let owner = FactualOwnerIdV1::new(coordinate.owner_id().to_owned());
            let ticks = self.owners.entry(owner).or_default();
            ticks.insert(coordinate.tick(), row.cursor());
        }
    }

    /// Add sealed rows to the set. Infallible.
    ///
    /// A reused artifact digest is unchecked here: it panics in debug builds,
    /// and the later rows silently take the index. The pipeline commit and
    /// every later record refuse one before they install.
    fn absorb(&mut self, added: Self) {
        for (digest, key) in added.digest_rows {
            let previous = self.digest_rows.insert(digest, key);
            debug_assert!(previous.is_none(), "artifact digest reused within a set");
        }
        for (owner, ticks) in added.owners {
            self.owners.entry(owner).or_default().extend(ticks);
        }
        self.records.extend(added.records);
        self.nodes.extend(added.nodes);
        self.blocks.extend(added.blocks);
        self.commit_ranges.extend(added.commit_ranges);
        self.event_nodes.extend(added.event_nodes);
        self.bound_seqs.extend(added.bound_seqs);
        self.fold_heads.extend(added.fold_heads);
        self.tallies.extend(added.tallies);
        self.counts = summed(self.carried_counts(&added.segments), added.counts);
        self.segments.absorb(added.segments);
    }

    /// The counts the rows of `added` are added to: a new frontier opens a
    /// segment, which counts from zero.
    fn carried_counts(&self, added: &SegmentRowsV1) -> RecordedSetCountsV1 {
        if added.frontiers.is_empty() {
            self.counts
        } else {
            RecordedSetCountsV1::default()
        }
    }

    /// What opens the rows of the record of `record_tick`; rows without their
    /// record are corrupt.
    fn opener(&self, read: &MemoryReadV1<'_>, record_tick: u64) -> Staged<OpenerV1<'_>> {
        self.records
            .get(&record_tick)
            .map_or(Ok(Err(StoreError::CorruptState)), |sealed| {
                read.tick(sealed, record_tick)
                    .map(|tick| Ok(OpenerV1 { sealed, tick }))
            })
    }

    /// Open the node row at `key`.
    fn open_node(
        &self,
        read: &MemoryReadV1<'_>,
        key: &RowKey,
        row: &SealedNodeV1,
    ) -> Staged<DependencyNodeRecordV1> {
        then_staged(self.opener(read, row.record_tick), |opener| {
            Ok(opener.node(key, row))
        })
    }

    /// The edges after the cursor `after` of the node at `key`.
    fn open_node_edges(
        &self,
        read: &MemoryReadV1<'_>,
        key: &RowKey,
        row: &SealedNodeV1,
        after: Option<&DependencyPageCursorV1>,
        last: &mut LastBlockV1,
    ) -> Staged<Vec<DependencyEdgeRecordV1>> {
        then_staged(self.opener(read, row.record_tick), |opener| {
            then_staged(Ok(opener.coordinate(key, row)), |consumer| {
                let record_tick = i64::try_from(row.record_tick).unwrap_or(i64::MAX);
                node_edges(&consumer, row.edges, after, |number| {
                    last.get(record_tick, number, || {
                        let sealed = self.blocks.get(&(row.record_tick, number));
                        Ok(opener.block(record_tick, number, sealed.map(Vec::as_slice)))
                    })
                })
            })
        })
    }

    /// The set as seen through the Ticks that end at or before `limit`.
    fn visible_through(&self, owner: TimelineId, limit: u64) -> VisibleSetV1<'_> {
        let head = self.head_through(limit);
        VisibleSetV1 {
            owner,
            rows: self,
            limit,
            bound: head.map_or(0, |found| found.tick),
        }
    }

    /// The edges of the consumers through `tick`; it opens none.
    fn edge_count_through(&self, tick: u64) -> u64 {
        let within = self.nodes.iter().filter(|(key, _)| key.tick() <= tick);
        within.fold(0, |sum, (_, row)| sum.saturating_add(row.edges.count))
    }

    /// The highest Tick that ends at or before `limit`.
    fn head_through(&self, limit: u64) -> Option<FactualHeadV1> {
        let ended = self.commit_ranges.range(..=limit).next_back();
        ended.map(|(last, range)| FactualHeadV1 {
            tick: range.tick,
            last_seq: Seq::from_u64(*last),
        })
    }

    /// The Tick that `at` splits: it starts at or before `at`, ends after it,
    /// and ends within `limit`.
    fn split_by(&self, at: u64, limit: u64) -> Option<u64> {
        let after = (Bound::Excluded(at), Bound::Unbounded);
        let next = self.commit_ranges.range(after).next();
        next.filter(|(last, range)| **last <= limit && range.first_seq <= at)
            .map(|(_, range)| range.tick)
    }

    /// Whether the set already holds the position key or the sealed artifact
    /// digest of a node of the sealed rows.
    fn records_any(&self, added: &Self) -> bool {
        let digests = added
            .digest_rows
            .keys()
            .map(|digest| self.digest_rows.contains_key(digest));
        let positions = added.nodes.keys().map(|key| self.nodes.contains_key(key));
        digests.chain(positions).any(|recorded| recorded)
    }

    /// The recorded node at a row key, opened.
    fn node_at(
        &self,
        read: &MemoryReadV1<'_>,
        key: Option<&RowKey>,
    ) -> Result<Option<DependencyNodeRecordV1>, CoreError> {
        key.and_then(|key| self.nodes.get_key_value(key))
            .map(|(key, row)| settle_factual(self.open_node(read, key, row)))
            .transpose()
    }
}

/// The rows of one record, ready to open.
struct OpenerV1<'a> {
    sealed: &'a SealedTickV1,
    tick: std::rc::Rc<OpenTickV1>,
}

impl OpenerV1<'_> {
    /// The `N` values of one row of the record.
    fn values<const N: usize>(
        &self,
        table: PersonTickTableV1,
        row_key: &[PersonKeyColumnV1<'_>],
        position: u64,
        sealed: &[u8],
    ) -> Result<[Vec<u8>; N], StoreError> {
        let row = PersonTickRowRefV1 {
            table,
            row_key,
            position,
        };
        self.tick
            .rows
            .open(&row, sealed)
            .ok()
            .and_then(|values| decode_row_values_v1(&values))
            .ok_or(StoreError::CorruptState)
    }

    /// The coordinate of the node at `key`, with its opened artifact digest.
    fn coordinate(
        &self,
        key: &RowKey,
        row: &SealedNodeV1,
    ) -> Result<DependencyNodeCoordinateV1, StoreError> {
        self.tick
            .key
            .open_column(PersonColumnV1::Node(self.sealed.owner), &row.digest)
            .or(Err(StoreError::CorruptState))
            .and_then(|digest| {
                DependencyNodeCoordinateV1::try_new(
                    key.tick(),
                    key.scheduler_position(),
                    key.owner_id().to_owned(),
                    key.output_ordinal(),
                    row.schema_id,
                    digest,
                )
                .or(Err(CounterfactualDependencyErrorV1::READ_BACK_FAULT))
            })
    }

    /// The edges of one block of the record, from its sealed form, if stored.
    fn block(
        &self,
        record_tick: i64,
        number: u64,
        sealed: Option<&[u8]>,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        let timeline = self.sealed.owner.to_string();
        let name = EdgeBlockNameV1 {
            timeline: &timeline,
            generation: self.sealed.generation,
            record_tick,
            block: number,
        };
        name.open(&self.tick.rows, sealed)
    }

    fn node(&self, key: &RowKey, row: &SealedNodeV1) -> Result<DependencyNodeRecordV1, StoreError> {
        let timeline = self.sealed.owner.to_string();
        let row_key = node_row_key(
            &timeline,
            self.sealed.generation,
            key.tick(),
            key.scheduler_position(),
            key.owner_id(),
            key.output_ordinal(),
        );
        let coordinate = self.coordinate(key, row);
        let values = self.values::<2>(PersonTickTableV1::Nodes, &row_key, row.place, &row.sealed);
        coordinate.and_then(|coordinate| {
            values.and_then(|[inputs, provenance]| {
                let inputs = inputs
                    .chunks(32)
                    .map(|chunk| stored_digest(chunk.to_vec()))
                    .collect::<Result<Vec<_>, _>>();
                stored_digest(provenance).and_then(|provenance| {
                    inputs.and_then(|inputs| {
                        DependencyNodeRecordV1::try_new(
                            coordinate, row.class, row.origin, inputs, provenance,
                        )
                        .or(Err(CounterfactualDependencyErrorV1::READ_BACK_FAULT))
                    })
                })
            })
        })
    }
}

impl VisibleSetV1<'_> {
    /// The highest visible Tick that ends at or before `at`.
    fn head_through(&self, at: u64) -> Option<FactualHeadV1> {
        self.rows.head_through(at.min(self.limit))
    }

    /// The visible Tick that `at` splits.
    fn split_by(&self, at: u64) -> Option<u64> {
        self.rows.split_by(at, self.limit)
    }

    /// Whether a visible Tick binds the committed `seq` to a node.
    fn is_bound(&self, seq: u64) -> bool {
        let binding = self.rows.event_nodes.get(&seq);
        binding.is_some_and(|held| held.tick <= self.bound)
    }

    /// The node bound to the committed `seq`, if its Tick is visible.
    fn event_node(
        &self,
        read: &MemoryReadV1<'_>,
        seq: u64,
    ) -> Result<Option<DependencyNodeRecordV1>, CoreError> {
        let binding = self.rows.event_nodes.get(&seq);
        let seen = binding.filter(|held| held.tick <= self.bound);
        let key = seen.and_then(|held| self.rows.digest_rows.get(&held.digest));
        self.rows.node_at(read, key)
    }

    /// The node with the artifact digest and its bound `seq`, if visible.
    fn digest_node(
        &self,
        read: &MemoryReadV1<'_>,
        digest: &Hash,
    ) -> Result<Option<BoundFactualNodeV1>, CoreError> {
        let column = PersonColumnV1::Node(self.owner);
        timeline_key(read.store, self.owner)
            .and_then(|key| key.seal_column(column, digest.as_bytes()))
            .and_then(|stored| {
                let key = self.rows.digest_rows.get(&stored);
                let seen = key.filter(|held| held.tick() <= self.bound);
                let bound = self
                    .rows
                    .bound_seqs
                    .get(&stored)
                    .copied()
                    .map(Seq::from_u64);
                let node = self.rows.node_at(read, seen);
                node.map(|node| node.map(|found| (found, bound)))
            })
    }

    /// The latest visible step node of the owner.
    fn step_node(
        &self,
        read: &MemoryReadV1<'_>,
        owner: &FactualOwnerIdV1,
    ) -> Result<Option<DependencyNodeRecordV1>, CoreError> {
        let ticks = self.rows.owners.get(owner);
        let latest = ticks.and_then(|held| held.range(..=self.bound).next_back());
        self.rows.node_at(read, latest.map(|(_, key)| key))
    }

    /// The latest visible fold-head row: its Tick, scanned-through `seq` and
    /// opened head digest.
    fn fold_head(&self, read: &MemoryReadV1<'_>) -> Result<Option<FoldHeadRowV1>, CoreError> {
        let latest = self.rows.fold_heads.range(..=self.bound).next_back();
        latest
            .map(|(tick, (scanned, sealed))| {
                let table = FOLD_HEADS_TABLE_NAME;
                let opened = opened_row::<1>(read.store, self.owner, table, *tick, sealed);
                let head = then_staged(opened, |[digest]| Ok(stored_digest(digest)));
                settle_factual(head).map(|head| (*tick, *scanned, head))
            })
            .transpose()
    }
}

impl VisibleSetV1<'_> {
    /// The set as seen through `tick`.
    fn capped(self, tick: u64) -> Self {
        Self {
            bound: self.bound.min(tick),
            ..self
        }
    }

    /// The frontier of the segment that holds the set's last visible Tick.
    fn cut_frontier(&self, store: &MemoryStore) -> Result<Option<SegmentFrontierV1>, CoreError> {
        self.rows.frontier_at(store, self.owner, self.bound)
    }

    /// What the set contributes to the prefix commitment, `frontier` being
    /// its [`Self::cut_frontier`].
    fn commitment_entry(
        &self,
        store: &MemoryStore,
        frontier: Option<&SegmentFrontierV1>,
    ) -> Result<PrefixCommitmentEntryV1, CoreError> {
        let opening = frontier.map_or(0, |found| found.opening_tick);
        let seal = frontier.map_or_else(Hash::zero, |found| found.previous_seal_digest);
        let mut chained = self.rows.segments.chain.range(opening..=self.bound);
        let latest = chained.next_back();
        latest
            .map(|(tick, sealed)| chain_digest(store, self.owner, *tick, sealed))
            .transpose()
            .map(|chain| PrefixCommitmentEntryV1 {
                timeline_id: self.owner,
                cut_tick: self.bound,
                seal_digest: seal,
                chain_digest: chain.unwrap_or_else(Hash::zero),
            })
    }

    /// The visible node with the digest and what proves its input edges.
    fn referenced_root(
        &self,
        read: &MemoryReadV1<'_>,
        digest: &Hash,
    ) -> Result<Option<ReferencedRootV1>, CoreError> {
        let found = self.digest_node(read, digest);
        found.and_then(|found| {
            found
                .map(|(node, _)| {
                    self.root_proof(read, &node).map(|proof| ReferencedRootV1 {
                        timeline_id: self.owner,
                        node,
                        proof,
                    })
                })
                .transpose()
        })
    }

    /// A chained Tick is proven by its chain row, and a Tick before the first
    /// chained one by its input edges.
    fn root_proof(
        &self,
        read: &MemoryReadV1<'_>,
        node: &DependencyNodeRecordV1,
    ) -> Result<ReferencedRootProofV1, CoreError> {
        let tick = node.coordinate().tick();
        if self.rows.segments.chain.contains_key(&tick) {
            return Ok(ReferencedRootProofV1::CommitChain);
        }
        self.rows
            .chained_from(read.store, self.owner)
            .and_then(|from| {
                if from.is_some_and(|from| tick >= from) {
                    Ok(ReferencedRootProofV1::Missing)
                } else {
                    let edges = self.input_edges(read, node);
                    edges.map(ReferencedRootProofV1::Legacy)
                }
            })
    }

    /// The stored input edges of a node of the set.
    fn input_edges(
        &self,
        read: &MemoryReadV1<'_>,
        node: &DependencyNodeRecordV1,
    ) -> Result<Vec<DependencyEdgeRecordV1>, CoreError> {
        let mut last = LastBlockV1::default();
        let row = self.rows.nodes.get_key_value(&node.cursor()).into_iter();
        row.map(|(key, row)| {
            settle_factual(self.rows.open_node_edges(read, key, row, None, &mut last))
        })
        .collect::<Result<Vec<_>, CoreError>>()
        .map(|edges| edges.concat())
    }
}

/// The cut frontier of each set.
fn cut_frontiers(
    store: &MemoryStore,
    sets: &[VisibleSetV1<'_>],
) -> Result<Vec<Option<SegmentFrontierV1>>, CoreError> {
    sets.iter().map(|set| set.cut_frontier(store)).collect()
}

/// The sealed prefix of `sets` through `through_tick`, with the node of each
/// digest, or `None` when no set has a segment that opened at or before its
/// cut.
fn sealed_prefix_over(
    read: &MemoryReadV1<'_>,
    sets: &[VisibleSetV1<'_>],
    through_tick: u64,
    digests: &[Hash],
) -> Result<Option<SealedPrefixV1>, CoreError> {
    let capped: Vec<_> = sets.iter().map(|set| set.capped(through_tick)).collect();
    cut_frontiers(read.store, &capped).and_then(|frontiers| {
        let sealed = frontiers.iter().any(Option::is_some);
        sealed
            .then(|| closure_of(read, &capped, &frontiers, digests))
            .transpose()
    })
}

/// The commitment and the asked nodes of a sealed prefix.
fn closure_of(
    read: &MemoryReadV1<'_>,
    sets: &[VisibleSetV1<'_>],
    frontiers: &[Option<SegmentFrontierV1>],
    digests: &[Hash],
) -> Result<SealedPrefixV1, CoreError> {
    let commitment = sets
        .iter()
        .zip(frontiers)
        .map(|(set, frontier)| set.commitment_entry(read.store, frontier.as_ref()))
        .collect::<Result<Vec<_>, CoreError>>();
    let roots = digests
        .iter()
        .map(|digest| first_visible(sets, |set| set.referenced_root(read, digest)))
        .collect::<Result<Vec<_>, CoreError>>();
    commitment.and_then(|commitment| {
        roots.map(|roots| SealedPrefixV1 {
            commitment,
            roots: roots.into_iter().flatten().collect(),
        })
    })
}

/// Whether a community profile binds the Timeline of the last set, on its own
/// rows or, for a Fork, on the prefix it was made with.
fn community_bound(sets: &[VisibleSetV1<'_>]) -> bool {
    sets.last().is_some_and(|own| own.rows.bound_from.is_some())
}

/// The counts of every visible Tick: each own segment and the inherited prefix
/// at each cut.
fn cumulative_counts(sets: &[VisibleSetV1<'_>]) -> RecordedSetCountsV1 {
    let visible = sets
        .iter()
        .flat_map(|set| set.rows.tallies.range(..=set.bound));
    visible.fold(RecordedSetCountsV1::default(), |sum, (_, counts)| {
        summed(sum, *counts)
    })
}

/// The counts a record on the Timeline of the last set is taken against: its
/// open segment's, or every visible Tick's on a bound Timeline.
fn admission_counts(sets: &[VisibleSetV1<'_>]) -> RecordedSetCountsV1 {
    if community_bound(sets) {
        cumulative_counts(sets)
    } else {
        sets.last().map(|own| own.rows.counts).unwrap_or_default()
    }
}

/// Settle a factual read: a closed rejection becomes a storage fault.
fn settle_factual<T>(staged: Staged<T>) -> Result<T, CoreError> {
    staged.and_then(|inner| {
        inner.map_err(|error| CoreError::Storage(format!("factual prefix read failed: {error:?}")))
    })
}

/// The fold cursor of the visible sets: the latest visible fold-head row and
/// the node its head digest names.
fn fold_cursor_over(
    read: &MemoryReadV1<'_>,
    sets: &[VisibleSetV1<'_>],
) -> Result<Option<FactualFoldCursorV1>, CoreError> {
    let latest = first_visible(sets, |set| set.fold_head(read));
    let row = latest.map(|row| row.map(|(_, scanned, head)| (scanned, head)));
    let lookup = |digest: &Hash| {
        let found = first_visible(sets, |set| set.digest_node(read, digest));
        found.map(|bound| bound.map(|bound| bound.0))
    };
    row.and_then(|row| fold_cursor_of(row, lookup))
}

/// The fold window of the newest Events of a range, with their nodes
/// resolved through the visible sets.
fn fold_window_over(
    read: &MemoryReadV1<'_>,
    newest: Vec<FoldEntryV1>,
    sets: &[VisibleSetV1<'_>],
) -> Result<FactualFoldWindowV1, CoreError> {
    fold_window_of(newest, |seqs| {
        let node = |seq: &Seq| first_visible(sets, |set| set.event_node(read, seq.as_u64()));
        seqs.iter().map(node).collect()
    })
}

/// The fold read entry of an own Event of a Timeline that inherits `prefix`
/// Events.
fn fold_entry(prefix: u64, event: &Event) -> FoldEntryV1 {
    let seq = Seq::from_u64(prefix.saturating_add(event.seq.as_u64()));
    (seq, event.event_type.clone(), event.payload_hash)
}

/// The result `pick` finds in the visible sets, searching from the
/// Timeline's own set up through its ancestors; no set above the first hit is
/// asked.
fn first_visible<T>(
    sets: &[VisibleSetV1<'_>],
    pick: impl Fn(&VisibleSetV1<'_>) -> Result<Option<T>, CoreError>,
) -> Result<Option<T>, CoreError> {
    sets.iter().rev().try_fold(None, |found, set| {
        found.map_or_else(|| pick(set), |done| Ok(Some(done)))
    })
}

/// The highest visible Tick that ends at or before `at`, searching from the
/// Timeline's own set up through its ancestors.
fn visible_head(sets: &[VisibleSetV1<'_>], at: u64) -> Option<FactualHeadV1> {
    sets.iter().rev().find_map(|set| set.head_through(at))
}

/// The cut a Fork at `at` makes, which a community-bound Timeline does not
/// serve.
fn served_cut(sets: &[VisibleSetV1<'_>], at: u64) -> Result<FactualCutV1, CoreError> {
    if community_bound(sets) {
        Err(CoreError::ArtifactUnavailable)
    } else {
        Ok(factual_cut(sets, at))
    }
}

/// Where a Fork at `at` cuts the visible Ticks.
fn factual_cut(sets: &[VisibleSetV1<'_>], at: u64) -> FactualCutV1 {
    let ended = visible_head(sets, at);
    let cut_tick = ended.map_or(0, |found| found.tick);
    // `visible_head` searches newest first for the head, while this search
    // runs oldest first: at most one set holds the Tick that `at` splits, so
    // the order does not change the result.
    let split = sets.iter().find_map(|set| set.split_by(at));
    let mid = |split_tick| FactualCutV1::MidTick {
        cut_tick,
        split_tick,
    };
    split.map_or(FactualCutV1::Boundary { cut_tick }, mid)
}

/// One segment of a paged read: the rows of one set, the Timeline that owns
/// it, and the highest Tick the segment may serve.
struct Segment<'a> {
    rows: &'a DependencyRowsV1,
    bound: u64,
}

/// The visible segments of a paged read, in ancestry order.
fn segments_of<'a>(sets: &[VisibleSetV1<'a>]) -> Vec<Segment<'a>> {
    sets.iter()
        .map(|set| Segment {
            rows: set.rows,
            bound: set.bound,
        })
        .collect()
}

/// Open the rows in order; a fault comes before a rejection.
fn opened<R, T>(rows: impl Iterator<Item = R>, open: impl Fn(R) -> Staged<T>) -> Staged<Vec<T>> {
    rows.map(open)
        .collect::<Result<Vec<_>, CoreError>>()
        .map(|items| items.into_iter().collect())
}

/// One segment's node rows after the cursor, through `through` and the
/// segment's own Tick bound, at most `room`.
fn node_window(
    read: &MemoryReadV1<'_>,
    segment: &Segment<'_>,
    after: Option<&RowKey>,
    through: u64,
    room: usize,
) -> Staged<Vec<DependencyNodeRecordV1>> {
    let ceiling = through.min(segment.bound);
    let start = after.map_or(Bound::Unbounded, Bound::Excluded);
    let later = segment
        .rows
        .nodes
        .range::<RowKey, _>((start, Bound::Unbounded));
    let within = later.take_while(|(cursor, _)| cursor.tick() <= ceiling);
    opened(within.take(room), |(key, row)| {
        segment.rows.open_node(read, key, row)
    })
}

/// [`node_window`] for edges: those after the cursor of the nodes from the
/// cursor's node on, out of the blocks that hold them.
fn edge_window(
    read: &MemoryReadV1<'_>,
    segment: &Segment<'_>,
    after: Option<&RowKey>,
    through: u64,
    room: usize,
) -> Staged<Vec<DependencyEdgeRecordV1>> {
    let ceiling = through.min(segment.bound);
    let start = after
        .and_then(node_key)
        .map_or(Bound::Unbounded, Bound::Included);
    let later = segment
        .rows
        .nodes
        .range::<RowKey, _>((start, Bound::Unbounded));
    let within = later.take_while(|(key, _)| key.tick() <= ceiling);
    let edged = within.filter(|(_, row)| row.edges.count != 0);
    let mut last = LastBlockV1::default();
    gather_edges(edged, room, |(key, row)| {
        segment
            .rows
            .open_node_edges(read, key, row, after, &mut last)
    })
}

/// The key of the node that an edge cursor names.
fn node_key(cursor: &DependencyPageCursorV1) -> Option<RowKey> {
    DependencyPageCursorV1::try_new(
        cursor.tick(),
        cursor.scheduler_position(),
        cursor.owner_id().to_owned(),
        cursor.output_ordinal(),
        None,
    )
    .ok()
}

/// The provisional rows of one Fork generation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct ForkDependencySetV1 {
    rows: DependencyRowsV1,
    /// Largest Tick of a persisted record, kept apart from the node Ticks.
    last_record_tick: Option<u64>,
    /// Stored row counts of the set.
    counts: RecordedSetCountsV1,
}

impl ForkDependencySetV1 {
    const fn new() -> Self {
        Self {
            rows: DependencyRowsV1::new(),
            last_record_tick: None,
            counts: RecordedSetCountsV1 {
                nodes: 0,
                edges: 0,
                inputs: 0,
            },
        }
    }

    /// Check a later record, with its sealed rows, against the set and the
    /// generation's first Tick.
    fn admit(
        &self,
        first_tick: Option<u64>,
        record: &TickDependencyRecordV1,
        sealed: &DependencyRowsV1,
    ) -> Result<(), StoreError> {
        record
            .ensure_provisional()
            .and_then(|()| self.ensure_tick_order(first_tick, record.tick()))
            .and_then(|()| self.ensure_unrecorded(sealed))
            .and_then(|()| self.ensure_capacity(record))
    }

    /// The Tick must be strictly after the last record's, or, in an empty
    /// set, not before the generation's first Tick.
    fn ensure_tick_order(&self, first_tick: Option<u64>, tick: u64) -> Result<(), StoreError> {
        let previous = self.last_record_tick;
        let earliest = previous.map_or(first_tick, |recorded| recorded.checked_add(1));
        let fits = earliest.is_some_and(|floor| tick >= floor);
        require_that(fits, StoreError::BindingMismatch)
    }

    /// No node may reuse a recorded position key or artifact digest.
    fn ensure_unrecorded(&self, sealed: &DependencyRowsV1) -> Result<(), StoreError> {
        require_that(
            !self.rows.records_any(sealed),
            StoreError::DuplicateIdentity,
        )
    }

    /// The record must fit the set's bounds on top of the stored counts.
    fn ensure_capacity(&self, record: &TickDependencyRecordV1) -> Result<(), StoreError> {
        record
            .ensure_set_capacity(self.counts)
            .map_err(StoreError::from)
    }

    /// Add an admitted record. Infallible.
    fn insert(&mut self, record: &TickDependencyRecordV1, sealed: DependencyRowsV1) {
        self.rows.absorb(sealed);
        self.counts = counted(self.counts, record);
        self.last_record_tick = Some(record.tick());
    }
}

/// The stored counts grown by one record.
fn counted(counts: RecordedSetCountsV1, record: &TickDependencyRecordV1) -> RecordedSetCountsV1 {
    let added = RecordedSetCountsV1 {
        nodes: record.nodes().len(),
        edges: record.edges().len(),
        inputs: record.declared_input_count(),
    };
    summed(counts, added)
}

/// The sum of two stored counts.
const fn summed(counts: RecordedSetCountsV1, added: RecordedSetCountsV1) -> RecordedSetCountsV1 {
    RecordedSetCountsV1 {
        nodes: counts.nodes.saturating_add(added.nodes),
        edges: counts.edges.saturating_add(added.edges),
        inputs: counts.inputs.saturating_add(added.inputs),
    }
}

impl CounterfactualForkStateV1 {
    /// The set of the current generation, if it has a record.
    fn current_set(&self) -> Option<&ForkDependencySetV1> {
        let current = self.dependencies.as_ref();
        current
            .filter(|(held, _)| *held == self.generation)
            .map(|(_, set)| set)
    }

    /// The last recorded Tick of the current generation `generation`, else
    /// the first Tick its receipt persists.
    pub(super) fn last_committed_tick(&self, generation: u64) -> Result<Option<u64>, StoreError> {
        let recorded = self.current_set().and_then(|set| set.last_record_tick);
        require_that(
            generation == self.generation,
            StoreError::MixedForkGeneration,
        )
        .map(|()| {
            let receipt = self.receipts.get(&generation);
            receipt.map(|persisted| recorded.unwrap_or(persisted.first_tick))
        })
    }

    /// Check a record, with its sealed rows, against the set of the current
    /// generation, whose receipt persists its first Tick.
    fn admit_dependencies(
        &self,
        record: &TickDependencyRecordV1,
        sealed: &DependencyRowsV1,
    ) -> Result<(), StoreError> {
        let receipt = self.receipts.get(&self.generation);
        let first_tick = receipt.map(|persisted| persisted.first_tick);
        let set = self.current_set().unwrap_or(&NO_SET);
        set.admit(first_tick, record, sealed)
    }

    /// Record under the current generation, replacing any other generation's
    /// set.
    fn record_dependencies(&mut self, record: &TickDependencyRecordV1, sealed: DependencyRowsV1) {
        let generation = self.generation;
        let kept = self.dependencies.take();
        let held = kept.filter(|(other, _)| *other == generation);
        let mut set = held.map_or_else(ForkDependencySetV1::new, |(_, set)| set);
        set.insert(record, sealed);
        self.dependencies = Some((generation, set));
    }

    /// One page of the current generation's rows; a request for any other
    /// generation is a mixed generation.
    fn page_of_current<T: DependencyPagedRowV1 + Clone>(
        &self,
        read: &MemoryReadV1<'_>,
        request: &DependencyPageRequestV1,
        window: WindowFnV1<T>,
    ) -> Staged<DependencyPageV1<T>> {
        then_staged(Ok(request.scope().ensure_current(self.generation)), |()| {
            let rows = self.current_set().map_or(&NO_ROWS, |held| &held.rows);
            let segment = Segment {
                rows,
                bound: u64::MAX,
            };
            page_after(read, &[segment], request, window)
        })
    }

    /// The edges of the current generation, which `scope` must name.
    fn edge_count_of_current(&self, scope: DependencyReadScopeV1) -> Result<u64, StoreError> {
        let current = scope.ensure_current(self.generation);
        current.map(|()| {
            let rows = self.current_set().map_or(&NO_ROWS, |held| &held.rows);
            rows.edge_count_through(u64::MAX)
        })
    }
}

/// The first record of an invalidation: provisional and at its first Tick.
fn admit_first(first_tick: u64, record: &TickDependencyRecordV1) -> Result<(), StoreError> {
    let tick_check = require_that(record.tick() == first_tick, StoreError::BindingMismatch);
    record.ensure_provisional().and(tick_check)
}

/// `Ok` if `holds`, else `error`.
fn require_that(holds: bool, error: StoreError) -> Result<(), StoreError> {
    holds.then_some(()).ok_or(error)
}

/// Page the rows of the segments, in order, after the request cursor and
/// within its Tick bound and each segment's own Tick bound.
///
/// Row Ticks increase across the ancestry segments: an ancestor's visible rows
/// end at its cut Tick and the next segment's rows are later Ticks. A cursor
/// in a later segment therefore sorts after every row of the earlier segments,
/// so the keyset range never admits an earlier row again.
fn page_after<T: DependencyPagedRowV1 + Clone>(
    read: &MemoryReadV1<'_>,
    segments: &[Segment<'_>],
    request: &DependencyPageRequestV1,
    window: WindowFnV1<T>,
) -> Staged<DependencyPageV1<T>> {
    let through = request.scope().through_tick().unwrap_or(u64::MAX);
    let limit = request.limit().saturating_add(1);
    let rows = window_of(read, segments, through, request.after(), limit, window);
    then_staged(rows, |rows| {
        Ok(DependencyPageV1::from_ordered(request, &rows)
            .map_err(StoreError::from)
            .and_then(|page| revalidated(request, &page)))
    })
}

/// The first `limit` rows of the segments, in order, after the cursor `after`
/// and within the Tick bound `through` and each segment's own Tick bound.
fn window_of<T>(
    read: &MemoryReadV1<'_>,
    segments: &[Segment<'_>],
    through: u64,
    after: Option<&RowKey>,
    limit: usize,
    window: WindowFnV1<T>,
) -> Staged<Vec<T>> {
    let start: Staged<Vec<T>> = Ok(Ok(Vec::new()));
    segments.iter().fold(start, |held, segment| {
        then_staged(held, |mut found| {
            let room = limit.saturating_sub(found.len());
            then_staged(window(read, segment, after, through, room), |more| {
                found.extend(more);
                Ok(Ok(found))
            })
        })
    })
}

/// Re-validate a page of stored rows; a failure is corrupt state, not a
/// caller fault.
fn revalidated<T: DependencyPagedRowV1 + Clone>(
    request: &DependencyPageRequestV1,
    page: &DependencyPageV1<T>,
) -> Result<DependencyPageV1<T>, StoreError> {
    // Copying the page is bounded by the page cap, so it stays cheap.
    let items = page.items().to_vec();
    DependencyPageV1::try_new(request, items, page.next().cloned())
        .or(Err(CounterfactualDependencyErrorV1::READ_BACK_FAULT))
}

impl MemoryStore {
    /// Check the first record of an invalidation against its command, once the
    /// Fork resolves.
    fn admit_first_record<E: From<StoreError>>(
        &self,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
    ) -> Result<(), E> {
        let state = self.counterfactual_fork(command.fork());
        let admitted = state.and_then(|_| admit_first(command.first_tick(), record));
        admitted.map_err(E::from)
    }

    /// Seal a later record and check it against the Fork's stored set, once
    /// the Fork resolves.
    fn admit_later_record(
        &self,
        fork: TimelineId,
        generation: u64,
        record: &TickDependencyRecordV1,
    ) -> Result<DependencyRowsV1, StoreError> {
        let state = self.counterfactual_fork(fork);
        state.and_then(|persisted| {
            self.sealed_fork_record(fork, generation, record)
                .and_then(|sealed| {
                    persisted
                        .admit_dependencies(record, &sealed)
                        .map(|()| sealed)
                })
        })
    }

    /// The sealed rows of a record of a Fork generation.
    fn sealed_fork_record(
        &self,
        fork: TimelineId,
        generation: u64,
        record: &TickDependencyRecordV1,
    ) -> Result<DependencyRowsV1, StoreError> {
        let generation = i64::try_from(generation).unwrap_or(i64::MAX);
        timeline_key(self, fork)
            .and_then(|key| sealed_record(&key, fork, generation, record))
            .map_err(|error| pos_core::CounterfactualStoreErrorV1::from(&error))
    }

    /// Add sealed rows to the Fork's current generation. Infallible.
    fn install_dependencies(
        &mut self,
        fork: TimelineId,
        record: &TickDependencyRecordV1,
        sealed: DependencyRowsV1,
    ) {
        let forks = &mut self.counterfactual_forks;
        // Infallible by design: the checks before the commit proved the Fork
        // exists, so a missing Fork is deliberately ignored, not an error.
        let found = forks.get_mut(&fork).into_iter().zip([sealed]);
        found.for_each(|(state, sealed)| state.record_dependencies(record, sealed));
    }

    /// Refuse a frontier whose version does not match the Fork's inherited
    /// prefix: version 2 is for a sealed one only.
    pub(super) fn check_frontier_version(
        &self,
        fork: TimelineId,
        sealed_frontier: bool,
    ) -> Result<(), StoreError> {
        let frontiers = self
            .visible_sets(fork)
            .and_then(|sets| cut_frontiers(self, &sets[..sets.len().saturating_sub(1)]));
        frontiers
            .or(Err(StoreError::StorageFailure))
            .and_then(|frontiers| {
                let sealed = frontiers.iter().any(Option::is_some);
                (sealed == sealed_frontier)
                    .then_some(())
                    .ok_or(StoreError::FieldOutOfBounds)
            })
    }

    /// Admit and seal the first record, commit the invalidation with the
    /// caller's staging `step`, and record the rows under the new generation
    /// only if it committed.
    pub(super) fn commit_recorded<E: From<StoreError>>(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
        step: impl Fn(&ForkEntriesV1<'_>, &PipelineDraftBatchV1) -> Result<StagedTickV1, E>,
    ) -> Result<CounterfactualInvalidationOutcomeV1, E> {
        let fork = command.fork();
        let generation = command.new_generation().generation;
        let sealed = self.admit_first_record(command, record).and_then(|()| {
            self.sealed_fork_record(fork, generation, record)
                .map_err(E::from)
        });
        sealed.and_then(|sealed| {
            let committed = self.commit_visible_counterfactual(command, step);
            if let Ok(CounterfactualInvalidationOutcomeV1::Committed(_)) = &committed {
                self.install_dependencies(fork, record, sealed);
            }
            committed
        })
    }

    /// Recheck the basis, admit the record, append the Tick with the caller's
    /// staging `step`, and record the rows only after it installed.
    pub(super) fn append_recorded<E: From<StoreError>>(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: &TickDependencyRecordV1,
        step: impl Fn(&ForkEntriesV1<'_>, &PipelineDraftBatchV1) -> Result<StagedTickV1, E>,
    ) -> Result<CounterfactualTickOutcomeV1, E> {
        let basis = self.persisted_counterfactual_basis(fork).map_err(E::from);
        basis.and_then(|persisted| {
            let found = expected.first_conflict(&persisted);
            found.map_or_else(
                || self.admit_and_append(fork, expected, drafts, record, step),
                |conflict| Ok(CounterfactualTickOutcomeV1::Stale(conflict)),
            )
        })
    }

    /// Admit the record, append the Tick, and record the rows only after it
    /// installed. The caller just rechecked the basis, so `Stale` is
    /// unreachable here and any `Ok` append is the committed Tick.
    fn admit_and_append<E: From<StoreError>>(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: &TickDependencyRecordV1,
        step: impl Fn(&ForkEntriesV1<'_>, &PipelineDraftBatchV1) -> Result<StagedTickV1, E>,
    ) -> Result<CounterfactualTickOutcomeV1, E> {
        let admitted = self
            .admit_later_record(fork, expected.generation, record)
            .map_err(E::from);
        admitted.and_then(|sealed| {
            let appended = self.append_visible_counterfactual_tick(fork, expected, drafts, step);
            appended.inspect(|_| self.install_dependencies(fork, record, sealed))
        })
    }

    /// The stored committed prefix rows of a Timeline, if any.
    fn prefix_rows(&self, timeline: TimelineId) -> &DependencyRowsV1 {
        self.dependency_prefixes
            .sets
            .get(&timeline)
            .unwrap_or(&NO_ROWS)
    }

    /// The Timeline's own committed prefix set and each ancestor's, root
    /// first, every ancestor's through its cut.
    fn visible_sets(&self, timeline: TimelineId) -> Result<Vec<VisibleSetV1<'_>>, CoreError> {
        self.fork_chain(timeline).map(|chain| {
            let ancestors = chain.timelines.iter().zip(chain.fork_seqs.iter());
            let mut sets: Vec<VisibleSetV1<'_>> = ancestors
                .map(|(id, fork)| self.prefix_rows(*id).visible_through(*id, fork.as_u64()))
                .collect();
            sets.push(VisibleSetV1 {
                owner: timeline,
                rows: self.prefix_rows(timeline),
                limit: u64::MAX,
                bound: u64::MAX,
            });
            sets
        })
    }

    /// The newest Events of the logical range `(after, through]` of a fork
    /// chain, at most [`FOLD_READ_LIMIT`], newest first: the chain is read from
    /// the Timeline itself up through its ancestors, each member showing its
    /// own Events above its fork point and, for an ancestor, at or below the
    /// next member's.
    fn newest_fold_events(&self, chain: &ForkChain, range: (Seq, Seq)) -> Vec<FoldEntryV1> {
        let (after, through) = (range.0.as_u64(), range.1.as_u64());
        let mut newest = Vec::new();
        for (index, member) in chain.timelines.iter().enumerate().rev() {
            let parent = index.checked_sub(1);
            let above = parent.and_then(|up| chain.fork_seqs.get(up));
            let prefix = above.copied().map_or(0, Seq::as_u64);
            let below = chain.fork_seqs.get(index);
            let limit = below.copied().map_or(u64::MAX, Seq::as_u64);
            let low = after.saturating_sub(prefix);
            let high = through.min(limit).saturating_sub(prefix);
            let room = FOLD_READ_LIMIT.saturating_sub(newest.len());
            let own = self.state(*member).events.iter().rev();
            let shown = own.skip_while(|event| event.seq.as_u64() > high);
            let kept = shown.take_while(|event| event.seq.as_u64() > low);
            newest.extend(kept.take(room).map(|event| fold_entry(prefix, event)));
        }
        newest
    }

    /// Run a factual read under the Timeline's erasure read fence and its
    /// inherited scopes.
    fn read_fenced<T>(
        &self,
        timeline: TimelineId,
        read: impl Fn(&Self) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        self.with_erasure_read_fence(timeline, READ, |store| {
            store
                .ensure_generic_timeline_visibility(timeline)
                .and_then(|()| store.authorize_inherited_scopes(timeline, READ))
                .and_then(|()| read(store))
        })
    }

    /// Run a factual read over the Timeline's visible sets.
    fn read_factual<T>(
        &self,
        timeline: TimelineId,
        read: impl Fn(&MemoryReadV1<'_>, &[VisibleSetV1<'_>]) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        self.read_fenced(timeline, |store| {
            let sets = store.visible_sets(timeline);
            sets.and_then(|found| read(&MemoryReadV1::new(store), found.as_slice()))
        })
    }

    /// One page of a Fork generation's rows, once the Fork resolves.
    fn fork_page<T: DependencyPagedRowV1 + Clone>(
        &self,
        at: ForkGenerationV1,
        request: &DependencyPageRequestV1,
        window: WindowFnV1<T>,
    ) -> Staged<DependencyPageV1<T>> {
        self.counterfactual_fork(at.fork).map_or_else(
            |rejected| Ok(Err(rejected)),
            |persisted| {
                let read = MemoryReadV1::new(self);
                persisted.page_of_current(&read, request, window)
            },
        )
    }

    /// One page of a Timeline's committed prefix rows, stitched over its
    /// ancestry, read via `read_factual` (fenced by `read_fenced`); the
    /// page's own contract failure stays a nested `StoreError` for
    /// `fenced_result` to lift.
    fn read_prefix_page<T: DependencyPagedRowV1 + Clone>(
        &self,
        timeline: TimelineId,
        request: &DependencyPageRequestV1,
        window: WindowFnV1<T>,
    ) -> Result<DependencyPageV1<T>, StoreError> {
        let read = self.read_factual(timeline, |read, sets| {
            let segments = segments_of(sets);
            page_after(read, &segments, request, window)
        });
        fenced_result(read)
    }

    fn read_fork_page<T: DependencyPagedRowV1 + Clone>(
        &self,
        at: ForkGenerationV1,
        request: &DependencyPageRequestV1,
        window: WindowFnV1<T>,
    ) -> Result<DependencyPageV1<T>, StoreError> {
        let read = self
            .with_erasure_read_fence(at.fork, READ, |store| store.fork_page(at, request, window));
        fenced_result(read)
    }

    fn read_dependency_page<T: DependencyPagedRowV1 + Clone>(
        &self,
        request: &DependencyPageRequestV1,
        window: WindowFnV1<T>,
    ) -> Result<DependencyPageV1<T>, StoreError> {
        match request.scope() {
            DependencyReadScopeV1::ParentPrefix { timeline, .. } => {
                self.read_prefix_page(timeline, request, window)
            }
            DependencyReadScopeV1::ForkGeneration(at) => self.read_fork_page(at, request, window),
        }
    }
}

impl CounterfactualDependencyRecordingPortV1 for MemoryStore {
    fn commit_counterfactual_invalidation_with_dependencies(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1> {
        let fork = command.fork();
        let write = self.with_erasure_fence(fork, APPEND, |store| {
            store
                .ensure_generic_fork_append_is_rejected(fork)
                .map(|()| store.commit_recorded(command, record, stage_tick))
        });
        fenced_result(write)
    }

    fn append_counterfactual_tick_with_dependencies(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualTickOutcomeV1, CounterfactualStoreErrorV1> {
        let write = self.with_erasure_fence(fork, APPEND, |store| {
            store
                .ensure_generic_fork_append_is_rejected(fork)
                .map(|()| store.append_recorded(fork, expected, drafts, record, stage_tick))
        });
        fenced_result(write)
    }
}

impl CounterfactualDependencyReadPortV1 for MemoryStore {
    fn read_sealed_prefix(
        &self,
        timeline: TimelineId,
        through_tick: u64,
        digests: &[Hash],
    ) -> Result<Option<SealedPrefixV1>, CounterfactualStoreErrorV1> {
        let read = self.read_factual(timeline, |read, sets| {
            sealed_prefix_over(read, sets, through_tick, digests)
        });
        fenced_result(read.map(Ok))
    }

    fn read_dependency_nodes(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, CounterfactualStoreErrorV1> {
        self.read_dependency_page(request, node_window)
    }

    fn read_dependency_edges(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, CounterfactualStoreErrorV1> {
        self.read_dependency_page(request, edge_window)
    }

    fn count_dependency_edges(
        &self,
        scope: DependencyReadScopeV1,
    ) -> Result<u64, CounterfactualStoreErrorV1> {
        match scope {
            DependencyReadScopeV1::ParentPrefix {
                timeline,
                through_tick,
            } => {
                let counted = self.read_factual(timeline, |_, sets| {
                    Ok(sets
                        .iter()
                        .map(|set| set.rows.edge_count_through(set.bound.min(through_tick)))
                        .sum())
                });
                fenced_result(counted.map(Ok))
            }
            DependencyReadScopeV1::ForkGeneration(at) => {
                fenced_result(self.with_erasure_read_fence(at.fork, READ, |store| {
                    Ok(store
                        .counterfactual_fork(at.fork)
                        .and_then(|state| state.edge_count_of_current(scope)))
                }))
            }
        }
    }
}

impl FactualPrefixReadPortV1 for MemoryStore {
    fn last_committed_factual_tick(
        &self,
        timeline: TimelineId,
    ) -> Result<FactualHeadV1, CoreError> {
        self.read_factual(timeline, |_, sets| {
            Ok(visible_head(sets, u64::MAX).unwrap_or(NO_HEAD))
        })
    }

    fn cut_tick_at(&self, timeline: TimelineId, seq: Seq) -> Result<FactualCutV1, CoreError> {
        self.read_factual(timeline, |_, sets| served_cut(sets, seq.as_u64()))
    }

    fn nodes_for_committed_events(
        &self,
        timeline: TimelineId,
        seqs: &[Seq],
    ) -> Result<Vec<Option<DependencyNodeRecordV1>>, CoreError> {
        self.read_factual(timeline, |read, sets| {
            let found = |seq: &Seq| first_visible(sets, |set| set.event_node(read, seq.as_u64()));
            seqs.iter().map(found).collect()
        })
    }

    fn nodes_by_digest(
        &self,
        timeline: TimelineId,
        digests: &[Hash],
    ) -> Result<Vec<Option<BoundFactualNodeV1>>, CoreError> {
        self.read_factual(timeline, |read, sets| {
            let found = |digest: &Hash| first_visible(sets, |set| set.digest_node(read, digest));
            digests.iter().map(found).collect()
        })
    }

    fn last_step_node(
        &self,
        timeline: TimelineId,
        owner: &FactualOwnerIdV1,
    ) -> Result<Option<DependencyNodeRecordV1>, CoreError> {
        self.read_factual(timeline, |read, sets| {
            first_visible(sets, |set| set.step_node(read, owner))
        })
    }

    fn next_factual_segment(
        &self,
        timeline: TimelineId,
    ) -> Result<FactualNextSegmentV1, CoreError> {
        self.read_fenced(timeline, |store| {
            store
                .tick_prefix(timeline)
                .and_then(|prefix| next_segment(&prefix, timeline))
        })
    }

    fn fold_cursor(&self, timeline: TimelineId) -> Result<Option<FactualFoldCursorV1>, CoreError> {
        self.read_factual(timeline, fold_cursor_over)
    }

    fn fold_window(
        &self,
        timeline: TimelineId,
        after: Seq,
        through: Seq,
    ) -> Result<FactualFoldWindowV1, CoreError> {
        self.read_fenced(timeline, |store| {
            let chain = store.fork_chain(timeline);
            let sets = store.visible_sets(timeline);
            let newest = chain.map(|held| store.newest_fold_events(&held, (after, through)));
            let read = MemoryReadV1::new(store);
            newest.and_then(|events| sets.and_then(|found| fold_window_over(&read, events, &found)))
        })
    }
}

/// The Timeline's visible committed prefix, as the Tick checks read it.
struct MemoryPrefixV1<'a> {
    read: MemoryReadV1<'a>,
    timeline: TimelineId,
    /// The Timeline's visible sets, ancestors first and its own last.
    sets: Vec<VisibleSetV1<'a>>,
}

impl MemoryPrefixV1<'_> {
    /// Whether an ancestor holds the artifact digest of a node of the record
    /// at or before its cut.
    fn inherits_any(&self, record: &TickDependencyRecordV1) -> Result<bool, CoreError> {
        let ancestors = &self.sets[..self.sets.len().saturating_sub(1)];
        record.nodes().iter().try_fold(false, |held, node| {
            let digest = node.coordinate().artifact_digest();
            let found = first_visible(ancestors, |set| set.digest_node(&self.read, &digest));
            found.map(|found| held || found.is_some())
        })
    }
}

impl TickPrefixV1 for MemoryPrefixV1<'_> {
    fn last_tick(&self) -> Result<u64, CoreError> {
        let head = visible_head(&self.sets, u64::MAX);
        Ok(head.map_or(0, |found| found.tick))
    }

    fn events_in(&self, range: SeqRange) -> Result<Vec<Event>, CoreError> {
        self.read
            .store
            .collect_events_in_range(self.timeline, range)
    }

    fn any_bound(&self, seqs: &[Seq]) -> Result<bool, CoreError> {
        let bound = |seq: &Seq| self.sets.iter().any(|set| set.is_bound(seq.as_u64()));
        Ok(seqs.iter().any(bound))
    }

    fn records_any(&self, record: &TickDependencyRecordV1) -> Result<bool, CoreError> {
        let store = self.read.store;
        let own = timeline_key(store, self.timeline)
            .and_then(|key| sealed_record(&key, self.timeline, PREFIX_GENERATION, record))
            .map(|sealed| store.prefix_rows(self.timeline).records_any(&sealed));
        own.and_then(|own| self.inherits_any(record).map(|inherited| own || inherited))
    }

    fn counts(&self) -> Result<RecordedSetCountsV1, CoreError> {
        Ok(admission_counts(&self.sets))
    }

    fn open_segment(&self) -> Result<OpenSegmentV1, CoreError> {
        let store = self.read.store;
        let own = store.prefix_rows(self.timeline);
        own.open_segment(store, self.timeline)
    }

    fn rollover_unavailable(&self) -> Result<bool, CoreError> {
        let rollover = self.read.store.dependency_prefixes.rollover;
        Ok(rollover == SegmentRolloverV1::Off || community_bound(&self.sets))
    }

    fn fold_head_row(&self) -> Result<Option<FoldHeadRowV1>, CoreError> {
        first_visible(&self.sets, |set| set.fold_head(&self.read))
    }

    fn sources_below(&self, digests: &[Hash], tick: u64) -> Result<bool, CoreError> {
        let below = |digest: &Hash| {
            first_visible(&self.sets, |set| set.digest_node(&self.read, digest)).map(|found| {
                found.is_some_and(|(node, _)| (..tick).contains(&node.coordinate().tick()))
            })
        };
        digests
            .iter()
            .try_fold(true, |all, digest| below(digest).map(|held| all && held))
    }

    fn fold_cursor(&self) -> Result<Option<FactualFoldCursorV1>, CoreError> {
        fold_cursor_over(&self.read, &self.sets)
    }

    fn fold_window(&self, after: Seq, through: Seq) -> Result<FactualFoldWindowV1, CoreError> {
        let chain = self.read.store.fork_chain(self.timeline);
        chain.and_then(|held| {
            let newest = self.read.store.newest_fold_events(&held, (after, through));
            fold_window_over(&self.read, newest, &self.sets)
        })
    }
}

impl MemoryStore {
    /// Check the factual Tick declaration of `basis` against the Timeline's
    /// visible committed prefix (R3.7.2), before any Event is appended, and
    /// prepare the rows the commit installs. Nothing is written.
    pub(in crate::memory) fn plan_factual_tick(
        &self,
        timeline: TimelineId,
        basis: &PipelineAdmissionBasisV1,
        grant: Hash,
        first_seq: Seq,
    ) -> Result<PlannedTickV1, CoreError> {
        self.tick_prefix(timeline)
            .and_then(|prefix| plan_tick(&prefix, timeline, basis, grant, first_seq))
    }

    /// The Timeline's visible prefix, as a Tick is planned against it.
    fn tick_prefix(&self, timeline: TimelineId) -> Result<MemoryPrefixV1<'_>, CoreError> {
        self.visible_sets(timeline).map(|sets| MemoryPrefixV1 {
            read: MemoryReadV1::new(self),
            timeline,
            sets,
        })
    }

    /// Seal the rows of a checked Tick: its rows, commit range and Event
    /// bindings, and the fold-head row of a scheduled Tick.
    /// Nothing is written.
    pub(in crate::memory) fn seal_planned_factual_tick(
        &self,
        timeline: TimelineId,
        record: &TickDependencyRecordV1,
        planned: &FactualInstallV1,
    ) -> Result<DependencyRowsV1, CoreError> {
        let range = (planned.first_seq, planned.last_seq);
        timeline_key(self, timeline).and_then(|key| {
            let bindings = &planned.event_nodes;
            let fold = planned.fold_head;
            let segment = Some(&planned.segment);
            sealed_factual_tick(&key, timeline, record, range, bindings, fold, segment)
        })
    }

    /// Install the sealed rows of a checked Tick. Infallible.
    pub(in crate::memory) fn install_planned_factual_tick(
        &mut self,
        timeline: TimelineId,
        sealed: DependencyRowsV1,
    ) {
        let rows = self.dependency_prefixes.sets.entry(timeline).or_default();
        rows.absorb(sealed);
    }

    /// Give a new Fork the binding its parent holds at or before the cut. A
    /// profile bound later is not on the Fork's prefix.
    pub(in crate::memory) fn inherit_community_binding(&mut self, fork: &Timeline) {
        let inherited = fork.meta.fork_point.and_then(|(parent, cut)| {
            let held = self.prefix_rows(parent).bound_from;
            held.filter(|from| *from <= self.head_tick_through(parent, cut.as_u64()))
        });
        if let Some(tick) = inherited {
            let rows = self.dependency_prefixes.sets.entry(fork.id()).or_default();
            rows.bound_from = Some(tick);
        }
    }

    /// The highest factual Tick of the Timeline's stitched prefix through
    /// `seq`.
    fn head_tick_through(&self, timeline: TimelineId, seq: u64) -> u64 {
        let ancestry = std::iter::successors(Some((timeline, seq)), |&(id, limit)| {
            let state = self.timelines.get(&id);
            let fork = state.and_then(|state| state.timeline.meta.fork_point);
            fork.map(|(parent, at)| (parent, limit.min(at.as_u64())))
        });
        let heads =
            ancestry.map(|(id, limit)| self.prefix_rows(id).visible_through(id, limit).bound);
        heads.max().unwrap_or(0)
    }
}

#[cfg(target_os = "linux")]
impl MemoryStore {
    /// Bind the Timeline to a community profile from the Tick after its head:
    /// it rolls over no more and is counted as a whole. The first binding
    /// stays.
    pub(crate) fn bind_community_profile(&mut self, timeline: TimelineId) {
        let rows = self.dependency_prefixes.sets.entry(timeline).or_default();
        let head = rows.commit_ranges.values().next_back();
        let tick = head.map_or(0, |range| range.tick);
        rows.bound_from.get_or_insert(tick);
    }

    /// The counts of every factual record of the Timeline's history, whatever
    /// its segment: what a community profile's counters start from.
    ///
    /// # Errors
    /// Returns what [`FactualPrefixReadPortV1::next_factual_segment`] returns.
    pub(crate) fn factual_history_counts(
        &self,
        timeline: TimelineId,
    ) -> Result<RecordedSetCountsV1, CoreError> {
        self.read_factual(timeline, |_, sets| Ok(cumulative_counts(sets)))
    }
}

#[cfg(test)]
impl MemoryStore {
    /// Count the Timeline's open segment from zero, as the Tick that opens a
    /// segment does; the Ticks already counted stay.
    pub(crate) fn restart_segment_counts(&mut self, timeline: TimelineId) {
        let rows = self.dependency_prefixes.sets.entry(timeline).or_default();
        rows.counts = RecordedSetCountsV1::default();
    }

    /// The rows of the Timeline's own committed prefix set: fold heads, nodes,
    /// edge blocks, commit ranges, then Event bindings. `sizes()` counts maps, not
    /// the rows inside `dependency_prefixes`.
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(in crate::memory) fn dependency_row_counts(&self, timeline: TimelineId) -> [usize; 5] {
        let rows = self.prefix_rows(timeline);
        [
            rows.fold_heads.len(),
            rows.nodes.len(),
            rows.blocks.len(),
            rows.commit_ranges.len(),
            rows.event_nodes.len(),
        ]
    }
}

#[cfg(any(test, feature = "test-support"))]
impl MemoryStore {
    /// Add `counts` to the Timeline's open segment, as if earlier Ticks had
    /// filled it.
    #[doc(hidden)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub fn fill_factual_set_for_test(&mut self, timeline: TimelineId, counts: RecordedSetCountsV1) {
        let rows = self.dependency_prefixes.sets.entry(timeline).or_default();
        rows.counts = summed(rows.counts, counts);
        let head = rows.commit_ranges.values().next_back();
        let tally = rows.tallies.entry(head.map_or(0, |range| range.tick));
        let tally = tally.or_default();
        *tally = summed(*tally, counts);
    }

    /// Drop the chain row of one Tick, as a faulty store would leave it.
    #[doc(hidden)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub fn drop_chain_row_for_test(&mut self, timeline: TimelineId, tick: u64) {
        let rows = self.dependency_prefixes.sets.entry(timeline).or_default();
        rows.segments.chain.remove(&tick);
    }

    /// Take the edges from every node the Tick `tick` recorded.
    #[doc(hidden)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub fn drop_record_edges_for_test(&mut self, timeline: TimelineId, tick: u64) {
        let rows = self.dependency_prefixes.sets.entry(timeline).or_default();
        for node in rows.nodes.values_mut() {
            if node.record_tick == tick {
                node.edges.count = 0;
            }
        }
    }

    /// The segment rows held for the Timeline, read by no fence: seals,
    /// frontiers, then chain rows.
    #[must_use]
    #[doc(hidden)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub fn segment_row_counts(&self, timeline: TimelineId) -> [usize; 3] {
        let rows = &self.prefix_rows(timeline).segments;
        [rows.seals.len(), rows.frontiers.len(), rows.chain.len()]
    }

    /// Bind the Timeline to a community profile as its initialization does.
    #[cfg(target_os = "linux")]
    #[doc(hidden)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub fn bind_community_profile_for_test(&mut self, timeline: TimelineId) {
        self.bind_community_profile(timeline);
    }

    /// The head Tick of the Timeline when a community profile bound it.
    #[must_use]
    #[doc(hidden)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub fn community_binding_for_test(&self, timeline: TimelineId) -> Option<u64> {
        self.prefix_rows(timeline).bound_from
    }

    /// The segment rows of a Timeline, under its erasure read fence.
    ///
    /// # Errors
    /// Returns the fence's refusal, or a storage fault for a row that does not
    /// open.
    #[doc(hidden)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub fn factual_segment_rows_for_test(
        &self,
        timeline: TimelineId,
    ) -> Result<FactualSegmentRowsV1, CoreError> {
        self.read_fenced(timeline, |store| {
            let rows = &store.prefix_rows(timeline).segments;
            let mut held = FactualSegmentRowsV1::default();
            for (index, sealed) in &rows.seals {
                let opened = opened_row::<1>(store, timeline, SEALS_TABLE_NAME, *index, sealed);
                let seal = then_staged(opened, |[bytes]| {
                    Ok(SegmentSealV1::decode(&bytes).or(Err(StoreError::CorruptState)))
                });
                let seal = settle_factual(seal)?;
                held.seals.push((seal, seal.digest()));
            }
            for (index, sealed) in rows.frontiers.values() {
                let table = FRONTIERS_TABLE_NAME;
                let opened = opened_row::<2>(store, timeline, table, *index, sealed);
                let row = then_staged(opened, |[bytes, digest]| {
                    Ok(stored_digest(digest).map(|digest| (bytes, digest)))
                });
                held.frontiers.push(settle_factual(row)?);
            }
            for (tick, sealed) in &rows.chain {
                let opened = opened_row::<2>(store, timeline, CHAIN_TABLE_NAME, *tick, sealed);
                let row = then_staged(opened, |[dependencies, chain]| {
                    Ok(stored_digest(dependencies).and_then(|dependencies| {
                        stored_digest(chain).map(|chain| (*tick, dependencies, chain))
                    }))
                });
                held.chain.push(settle_factual(row)?);
            }
            Ok(held)
        })
    }

    /// Seed committed factual Ticks into a Timeline's committed prefix set,
    /// through the install path the pipeline commit uses.
    ///
    /// Test seam only: it checks nothing about the Ticks it is given. A reused
    /// artifact digest panics in debug builds and is undefined in release; the
    /// pipeline commit refuses it as a real error.
    ///
    /// Tick numbers must increase from an ancestor to its descendants:
    /// `page_after` stitches the segments in ancestry order and relies on a
    /// later segment's rows sorting after every earlier row. The pipeline
    /// commit enforces it (`tick == last + 1`).
    ///
    /// # Errors
    /// Returns `TimelineNotFound` for an unknown Timeline, or the key's error
    /// when a row cannot be sealed.
    #[doc(hidden)]
    pub fn seed_factual_prefix(
        &mut self,
        timeline: TimelineId,
        ticks: &[SeededFactualTickV1],
    ) -> Result<(), CoreError> {
        let sealed = self
            .timeline(timeline)
            .and_then(|_| timeline_key(self, timeline))
            .and_then(|key| {
                ticks
                    .iter()
                    .map(|seeded| {
                        let range = (seeded.first_seq, seeded.last_seq);
                        let bindings = &seeded.event_nodes;
                        let record = &seeded.record;
                        sealed_factual_tick(&key, timeline, record, range, bindings, None, None)
                    })
                    .collect::<Result<Vec<_>, CoreError>>()
            })?;
        for rows in sealed {
            self.install_planned_factual_tick(timeline, rows);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pos_core::counterfactual_store::test_fixtures::{
        coord, edge_row, fork_scope, node_row, prefix_scope, record_of,
    };
    use pos_core::{
        CounterfactualStorePortV1, DependencyNodeCoordinateV1, ErasureContainmentGateV1,
        ErasureLifecycleV1, EventStore, ForkAdmissionRecordInputV1, ForkAdmissionRecordV1,
        ForkAttributionOriginV1, OwnerIdV1, RecordedNodeOriginV1, Seq,
        MAX_RECORDED_DEPENDENCY_EDGES_V1, MAX_RECORDED_DEPENDENCY_NODES_V1,
    };

    use super::super::tests::{command, draft, facts, inject, ok, published_store, snapshot};
    use super::super::InjectedFaultV1;
    use super::*;
    use crate::classified_fork_fixture::{
        hash as classified_hash, node_record, Authority, Fallible, Spec, FIRST_TICK,
    };
    use crate::{ClassifiedCounterfactualErrorV1, ClassifiedCounterfactualStorePortV1};

    type NodeRow = DependencyNodeRecordV1;
    type EdgeRow = DependencyEdgeRecordV1;
    type Coordinate = DependencyNodeCoordinateV1;
    type Scope = DependencyReadScopeV1;
    /// One capacity case: stored counts and a record that crosses one bound.
    type CapacityCase = (RecordedSetCountsV1, fn(u64) -> TickDependencyRecordV1);
    /// The rows held for one Timeline: its committed prefix set and its
    /// recorded Fork generation set.
    type HeldRows = (Option<DependencyRowsV1>, Option<(u64, ForkDependencySetV1)>);
    /// The node page and the edge page of one read scope.
    type Pages = (
        Result<DependencyPageV1<NodeRow>, StoreError>,
        Result<DependencyPageV1<EdgeRow>, StoreError>,
    );

    const PROVISIONAL: RecordedNodeOriginV1 = RecordedNodeOriginV1::Provisional;
    const COMMITTED: RecordedNodeOriginV1 = RecordedNodeOriginV1::Committed;

    /// A record of one provisional node `n` at `tick`, digest `tick`.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn lone_node(tick: u64) -> TickDependencyRecordV1 {
        let digest = u8::try_from(tick).unwrap_or(u8::MAX);
        let row = node_row(coord(tick, "n", digest), PROVISIONAL, Vec::new());
        record_of(tick, vec![row], Vec::new())
    }

    /// A record of one node declaring one input, with no edge.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn input_node(tick: u64) -> TickDependencyRecordV1 {
        let digest = u8::try_from(tick).unwrap_or(u8::MAX);
        let inputs = vec![Hash::from_bytes([200; 32])];
        let row = node_row(coord(tick, "n", digest), PROVISIONAL, inputs);
        record_of(tick, vec![row], Vec::new())
    }

    /// A record of one node declaring one input, with its edge.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn edge_node(tick: u64) -> TickDependencyRecordV1 {
        let digest = u8::try_from(tick).unwrap_or(u8::MAX);
        let consumer = coord(tick, "n", digest);
        let inputs = vec![Hash::from_bytes([200; 32])];
        let edges = vec![edge_row(&consumer, &coord(0, "w", 200))];
        record_of(tick, vec![node_row(consumer, PROVISIONAL, inputs)], edges)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn read_nodes(
        store: &MemoryStore,
        scope: Scope,
        limit: usize,
    ) -> Result<DependencyPageV1<NodeRow>, StoreError> {
        let request = ok(DependencyPageRequestV1::try_new(scope, None, limit));
        store.read_dependency_nodes(&request)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn read_edges(
        store: &MemoryStore,
        scope: Scope,
        limit: usize,
    ) -> Result<DependencyPageV1<EdgeRow>, StoreError> {
        let request = ok(DependencyPageRequestV1::try_new(scope, None, limit));
        store.read_dependency_edges(&request)
    }

    /// The Fork's current-generation rows, which are generation 1 here.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn fork_nodes(store: &MemoryStore, fork: TimelineId) -> Vec<NodeRow> {
        ok(read_nodes(store, fork_scope(fork, 1), 100))
            .items()
            .to_vec()
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn parent_of(store: &MemoryStore, fork: TimelineId) -> TimelineId {
        let point = store.state(fork).timeline.meta.fork_point;
        ok(point.ok_or("not a Fork")).0
    }

    /// Offset of a seeded prefix Tick's `seq` above its Tick number.
    const PREFIX_SEQ_OFFSET: u64 = 1000;

    /// A committed record of `tick` with the nodes and edges.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn committed_record(
        tick: u64,
        nodes: Vec<NodeRow>,
        edges: Vec<EdgeRow>,
    ) -> TickDependencyRecordV1 {
        let made = TickDependencyRecordV1::try_new(tick, COMMITTED, nodes, edges);
        ok(made)
    }

    /// A committed factual Tick at `tick` 1 of one step node, whose `seq` 2 is
    /// bound to that node.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn seeded_tick(owner: &str, digest: u8) -> SeededFactualTickV1 {
        let step = node_row(coord(1, owner, digest), COMMITTED, Vec::new());
        let seq = Seq::from_u64(2);
        SeededFactualTickV1 {
            record: committed_record(1, vec![step], Vec::new()),
            first_seq: seq,
            last_seq: seq,
            event_nodes: vec![(seq, Hash::from_bytes([digest; 32]))],
        }
    }

    /// Install the records into the Timeline's committed prefix set through the
    /// install path, each as the single-`seq` Tick it numbers plus
    /// `PREFIX_SEQ_OFFSET`, which is far above any Fork point.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn seed_prefix(
        store: &mut MemoryStore,
        parent: TimelineId,
        records: &[TickDependencyRecordV1],
    ) {
        let key = ok(timeline_key(store, parent));
        for record in records {
            let seq = Seq::from_u64(record.tick().saturating_add(PREFIX_SEQ_OFFSET));
            let range = (seq, seq);
            let sealed = sealed_factual_tick(&key, parent, record, range, &[], None, None);
            store.install_planned_factual_tick(parent, ok(sealed));
        }
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn dependency_set(store: &mut MemoryStore, fork: TimelineId) -> &mut ForkDependencySetV1 {
        let state = ok(store.counterfactual_forks.get_mut(&fork).ok_or("no state"));
        let held = state.dependencies.as_mut().map(|(_, set)| set);
        ok(held.ok_or("no set"))
    }

    /// A store whose Fork committed generation 1 with the tick 1 record `a`.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn recorded_store() -> (MemoryStore, TimelineId) {
        let (mut store, fork) = published_store();
        let first = lone_node(1);
        let invalidation = command(fork);
        let outcome =
            store.commit_counterfactual_invalidation_with_dependencies(&invalidation, &first);
        assert!(outcome.is_ok());
        (store, fork)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn append_record(
        store: &mut MemoryStore,
        fork: TimelineId,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualTickOutcomeV1, StoreError> {
        let expected = ok(store.current_counterfactual_basis(fork));
        let drafts = ok(PipelineDraftBatchV1::try_new(vec![draft(2)]));
        store.append_counterfactual_tick_with_dependencies(fork, &expected, &drafts, record)
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn c2_injected_failures_record_nothing() {
        let (mut store, fork) = published_store();
        let first = lone_node(1);
        let invalidation = command(fork);
        let before = snapshot(&store, fork);

        inject(InjectedFaultV1::Storage);
        let failed =
            store.commit_counterfactual_invalidation_with_dependencies(&invalidation, &first);
        inject(InjectedFaultV1::StalledHead);
        let stalled =
            store.commit_counterfactual_invalidation_with_dependencies(&invalidation, &first);

        assert_eq!(failed, Err(StoreError::StorageFailure));
        assert_eq!(stalled, Err(StoreError::CorruptState));
        assert_eq!(snapshot(&store, fork), before);
        let committed =
            store.commit_counterfactual_invalidation_with_dependencies(&invalidation, &first);
        assert!(committed.is_ok());
        assert_eq!(fork_nodes(&store, fork), first.nodes().to_vec());

        let second = lone_node(2);
        let after = snapshot(&store, fork);
        inject(InjectedFaultV1::Storage);
        let failed = append_record(&mut store, fork, &second);
        inject(InjectedFaultV1::StalledHead);
        let stalled = append_record(&mut store, fork, &second);

        assert_eq!(failed, Err(StoreError::StorageFailure));
        assert_eq!(stalled, Err(StoreError::CorruptState));
        assert_eq!(snapshot(&store, fork), after);
        assert!(append_record(&mut store, fork, &second).is_ok());
        assert_eq!(fork_nodes(&store, fork).len(), 2);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn c3_set_capacity_is_checked_against_the_stored_counts() {
        let limit_nodes = MAX_RECORDED_DEPENDENCY_NODES_V1;
        let limit_edges = MAX_RECORDED_DEPENDENCY_EDGES_V1;
        let cases: [CapacityCase; 3] = [
            (
                RecordedSetCountsV1 {
                    nodes: limit_nodes - 1,
                    ..RecordedSetCountsV1::default()
                },
                lone_node,
            ),
            (
                RecordedSetCountsV1 {
                    edges: limit_edges - 1,
                    ..RecordedSetCountsV1::default()
                },
                edge_node,
            ),
            (
                RecordedSetCountsV1 {
                    inputs: limit_edges - 1,
                    ..RecordedSetCountsV1::default()
                },
                input_node,
            ),
        ];
        for (counts, make) in cases {
            let (mut store, fork) = recorded_store();
            dependency_set(&mut store, fork).counts = counts;

            // The record that reaches the bound exactly is accepted.
            assert!(append_record(&mut store, fork, &make(2)).is_ok());
            let full = snapshot(&store, fork);
            // One more row of the same kind is over the bound.
            let over = append_record(&mut store, fork, &make(3));

            assert_eq!(over, Err(StoreError::FieldOutOfBounds));
            assert_eq!(snapshot(&store, fork), full);
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn c5_no_record_tick_follows_the_largest_tick() {
        let (mut store, fork) = recorded_store();
        dependency_set(&mut store, fork).last_record_tick = Some(u64::MAX);
        let before = snapshot(&store, fork);

        let outcome = append_record(&mut store, fork, &lone_node(u64::MAX));

        assert_eq!(outcome, Err(StoreError::BindingMismatch));
        assert_eq!(snapshot(&store, fork), before);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn c7_a_write_keeps_only_the_current_generations_set() {
        let (mut store, fork) = recorded_store();
        let second = lone_node(5);
        let sealed = ok(store.sealed_fork_record(fork, 2, &second));
        let state = ok(store.counterfactual_forks.get_mut(&fork).ok_or("no state"));
        let first = state.dependencies.as_ref().map(|(held, _)| *held);
        assert_eq!(first, Some(1));
        state.generation = 2;

        state.record_dependencies(&second, sealed);

        let page = ok(read_nodes(&store, fork_scope(fork, 2), 100));
        assert_eq!(page.items(), second.nodes());
        let state = ok(store.counterfactual_forks.get(&fork).ok_or("no state"));
        let (generation, set) = ok(state.dependencies.as_ref().ok_or("no set"));
        assert_eq!(*generation, 2);
        assert_eq!(set.counts.nodes, 1);
        assert_eq!(set.last_record_tick, Some(5));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn c8_sibling_forks_share_one_prefix_and_stitch_by_concatenation() {
        let (mut store, fork) = recorded_store();
        let root = parent_of(&store, fork);
        let sibling = ok(store.fork(root, Seq::from_u64(1), "sibling")).id();
        ok(store.publish_counterfactual_facts(sibling, facts()));
        let first = lone_node(1);
        let invalidation = command(sibling);
        let outcome =
            store.commit_counterfactual_invalidation_with_dependencies(&invalidation, &first);
        assert!(outcome.is_ok());
        assert!(append_record(&mut store, fork, &lone_node(2)).is_ok());
        let cut = 0;
        let committed_rows = [
            node_row(coord(cut, "p", 61), COMMITTED, Vec::new()),
            node_row(coord(cut, "q", 62), COMMITTED, Vec::new()),
        ];
        let prefix = committed_record(cut, committed_rows.to_vec(), Vec::new());
        seed_prefix(&mut store, root, &[prefix]);
        let prefix_of = |at| {
            let scope = prefix_scope(parent_of(&store, at), cut);
            ok(read_nodes(&store, scope, 10))
        };
        let ticks_of = |rows: &[NodeRow]| -> Vec<u64> {
            rows.iter().map(|row| row.coordinate().tick()).collect()
        };

        let shared = prefix_of(fork);

        assert_eq!(prefix_of(sibling), shared);
        assert_eq!(shared.items(), committed_rows.as_slice());
        assert!(ticks_of(shared.items()).iter().all(|tick| *tick <= cut));
        for (own_fork, expected) in [(fork, vec![1, 2]), (sibling, vec![1])] {
            let own = ok(read_nodes(&store, fork_scope(own_fork, 1), 10));
            let read_ticks = ticks_of(own.items());
            assert_eq!(read_ticks, expected);
            assert!(read_ticks.iter().all(|tick| *tick > cut));
            let stitched = [shared.items(), own.items()].concat();
            assert_eq!(ticks_of(&stitched), [vec![cut, cut], expected].concat());
            let cursors: Vec<RowKey> = stitched.iter().map(DependencyPagedRowV1::cursor).collect();
            assert!(cursors.windows(2).all(|pair| pair[0] < pair[1]));
        }
    }

    /// The committed node `p<tick>` at `tick`, digest `tick`.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn prefix_coordinate(tick: u64) -> Coordinate {
        coord(tick, &format!("p{tick}"), u8::try_from(tick).unwrap_or(0))
    }

    /// Committed prefix: nodes `p1`..`p4` at ticks 1 to 4, edges consumed by
    /// `p2` and `p4`.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn seeded_prefix() -> (MemoryStore, TimelineId, TimelineId) {
        let (mut store, fork) = published_store();
        let root = parent_of(&store, fork);
        let source = coord(0, "w", 200);
        let inputs = vec![Hash::from_bytes([200; 32])];
        let mut records = Vec::new();
        for tick in 1..=4 {
            let at = prefix_coordinate(tick);
            let row = node_row(at.clone(), COMMITTED, inputs.clone());
            let edges = if matches!(tick, 2 | 4) {
                vec![edge_row(&at, &source)]
            } else {
                Vec::new()
            };
            records.push(committed_record(tick, vec![row], edges));
        }
        seed_prefix(&mut store, root, &records);
        (store, root, fork)
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn c8_parent_prefix_serves_committed_rows_through_the_tick() {
        let (store, root, fork) = seeded_prefix();
        let ticks = |scope, limit| -> Vec<u64> {
            let page = ok(read_nodes(&store, scope, limit));
            let rows = page.items().iter();
            rows.map(|row| row.coordinate().tick()).collect()
        };
        let edge_ticks = |scope| -> Vec<u64> {
            let page = ok(read_edges(&store, scope, 10));
            let rows = page.items().iter();
            rows.map(|row| row.consumer().tick()).collect()
        };

        assert_eq!(ticks(prefix_scope(root, 4), 10), vec![1, 2, 3, 4]);
        assert_eq!(ticks(prefix_scope(root, 3), 10), vec![1, 2, 3]);
        assert_eq!(ticks(prefix_scope(root, 2), 10), vec![1, 2]);
        assert_eq!(ticks(prefix_scope(root, 0), 10), Vec::<u64>::new());
        assert_eq!(edge_ticks(prefix_scope(root, 4)), vec![2, 4]);
        assert_eq!(edge_ticks(prefix_scope(root, 3)), vec![2]);
        assert_eq!(edge_ticks(prefix_scope(root, 1)), Vec::<u64>::new());
        // Another Timeline's prefix and the Fork's own rows are not served.
        assert_eq!(ticks(prefix_scope(fork, 4), 10), Vec::<u64>::new());
        let unrecorded = ok(read_nodes(&store, fork_scope(fork, 0), 10));
        assert!(unrecorded.items().is_empty());
        // Paging resumes after the page's last row and stops at the bound.
        let first = ok(read_nodes(&store, prefix_scope(root, 3), 2));
        let after = first.next().cloned();
        let request = ok(DependencyPageRequestV1::try_new(
            prefix_scope(root, 3),
            after,
            2,
        ));
        let second = ok(store.read_dependency_nodes(&request));
        assert_eq!(first.items().len(), 2);
        assert_eq!(second.items().len(), 1);
        assert!(second.next().is_none());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn c8_corrupt_stored_rows_read_back_as_corrupt_state() {
        let (mut store, fork) = recorded_store();
        let root = parent_of(&store, fork);
        let committed = node_row(coord(30, "q", 31), COMMITTED, Vec::new());
        let foreign = committed_record(30, vec![committed], Vec::new());
        let sealed = ok(store.sealed_fork_record(fork, 1, &foreign));
        dependency_set(&mut store, fork).rows.absorb(sealed);
        let provisional = node_row(coord(8, "w", 32), PROVISIONAL, Vec::new());
        let corrupt = record_of(8, vec![provisional], Vec::new());
        seed_prefix(&mut store, root, &[corrupt]);

        assert_eq!(
            read_nodes(&store, fork_scope(fork, 1), 5).map(drop),
            Err(StoreError::CorruptState)
        );
        assert_eq!(
            read_nodes(&store, prefix_scope(root, 9), 5).map(drop),
            Err(StoreError::CorruptState)
        );
    }

    /// A committed prefix of two edged consumers: Tick 1 with two inputs from
    /// the sources 90 and 92, Tick 2 with none.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn edged_prefix() -> (MemoryStore, TimelineId, NodeRow) {
        let (mut store, fork) = recorded_store();
        let root = parent_of(&store, fork);
        let consumer = coord(1, "n", 1);
        let inputs = vec![Hash::from_bytes([90; 32]), Hash::from_bytes([92; 32])];
        let edges = vec![
            edge_row(&consumer, &coord(0, "w", 90)),
            edge_row(&consumer, &coord(0, "x", 92)),
        ];
        let row = node_row(consumer, COMMITTED, inputs);
        let lone = node_row(coord(2, "n", 2), COMMITTED, Vec::new());
        let first = committed_record(1, vec![row.clone()], edges);
        let second = committed_record(2, vec![lone], Vec::new());
        seed_prefix(&mut store, root, &[first, second]);
        (store, root, row)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn prefix_of(store: &mut MemoryStore, root: TimelineId) -> &mut DependencyRowsV1 {
        ok(store
            .dependency_prefixes
            .sets
            .get_mut(&root)
            .ok_or("no prefix"))
    }

    /// The sources of the edges after the position of `consumer` and `source`.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn sources_after(
        store: &MemoryStore,
        root: TimelineId,
        consumer: &NodeRow,
        source: u8,
    ) -> Vec<Hash> {
        let cursor = edge_row(consumer.coordinate(), &coord(0, "w", source)).cursor();
        let request = DependencyPageRequestV1::try_new(prefix_scope(root, 9), Some(cursor), 10);
        let page = ok(store.read_dependency_edges(&ok(request)));
        let sources = page
            .items()
            .iter()
            .map(DependencyEdgeRecordV1::source_digest);
        sources.collect()
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn edge_pages_resume_by_record_position() {
        let (store, root, consumer) = edged_prefix();
        let held = |byte: u8| Hash::from_bytes([byte; 32]);

        // A recorded source digest resumes after its own row.
        assert_eq!(sources_after(&store, root, &consumer, 90), vec![held(92)]);
        assert_eq!(
            sources_after(&store, root, &consumer, 92),
            Vec::<Hash>::new()
        );
        // An unrecorded one resumes after the last smaller source.
        assert_eq!(sources_after(&store, root, &consumer, 91), vec![held(92)]);
        assert_eq!(
            sources_after(&store, root, &consumer, 80),
            vec![held(90), held(92)]
        );
        let all = ok(read_edges(&store, prefix_scope(root, 9), 10));
        assert_eq!(all.items().len(), 2);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn an_edge_page_opens_no_block_of_a_node_before_its_cursor() {
        let (mut store, fork) = recorded_store();
        let root = parent_of(&store, fork);
        let consumers = [coord(1, "n", 1), coord(2, "n", 2)];
        let [first, second] = consumers.map(|consumer| {
            let source = Hash::from_bytes([90; 32]);
            let edges = vec![edge_row(&consumer, &coord(0, "w", 90))];
            let row = node_row(consumer, COMMITTED, vec![source]);
            (row, edges)
        });
        let cursor_at = second.0.clone();
        let records = [(1, first), (2, second)]
            .map(|(tick, (row, edges))| committed_record(tick, vec![row], edges));
        seed_prefix(&mut store, root, &records);
        let blocks = prefix_of(&mut store, root).blocks.iter_mut();
        blocks
            .filter(|((tick, _), _)| *tick == 1)
            .for_each(|(_, sealed)| sealed.clear());

        assert_eq!(
            sources_after(&store, root, &cursor_at, 80),
            vec![Hash::from_bytes([90; 32])]
        );
        assert_eq!(
            read_edges(&store, prefix_scope(root, 9), 10).map(drop),
            Err(StoreError::CorruptState)
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_row_that_does_not_open_is_corrupt_state() {
        let corrupted: [fn(&mut DependencyRowsV1); 5] = [
            |rows| rows.records.clear(),
            |rows| rows.nodes.values_mut().for_each(|row| row.sealed.clear()),
            |rows| rows.nodes.values_mut().for_each(|row| row.digest.clear()),
            |rows| rows.blocks.values_mut().for_each(Vec::clear),
            |rows| rows.blocks.clear(),
        ];
        for (index, corrupt) in corrupted.into_iter().enumerate() {
            let (mut store, root, consumer) = edged_prefix();
            corrupt(prefix_of(&mut store, root));
            let scope = prefix_scope(root, 9);
            let nodes = read_nodes(&store, scope, 10).map(drop);
            let edges = read_edges(&store, scope, 10).map(drop);
            let fault = Err(StoreError::CorruptState);
            // An edge page opens the artifact digest of each consumer, not its
            // node's sealed values.
            let expected = [
                (fault, fault),
                (fault, Ok(())),
                (fault, fault),
                (Ok(()), fault),
                (Ok(()), fault),
            ];
            assert_eq!((nodes, edges), expected[index], "case {index}");
            // A cursor between the sources opens the node's edges to resume.
            let cursor = edge_row(consumer.coordinate(), &coord(0, "w", 91)).cursor();
            let request = ok(DependencyPageRequestV1::try_new(scope, Some(cursor), 10));
            let resumed = store.read_dependency_edges(&request).map(drop);
            assert_eq!(resumed, edges, "case {index}");
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn c9_concealed_geographic_timelines_are_not_found() {
        let (mut store, fork) = recorded_store();
        let root = parent_of(&store, fork);
        let expected = ok(store.current_counterfactual_basis(fork));
        let drafts = ok(PipelineDraftBatchV1::try_new(vec![draft(2)]));
        let second = lone_node(2);
        store.geographic_timelines.insert(root);
        store.geographic_timelines.insert(fork);

        for scope in [prefix_scope(root, 5), fork_scope(fork, 1)] {
            assert_eq!(
                read_nodes(&store, scope, 5).map(drop),
                Err(StoreError::ForkNotFound)
            );
        }
        for timeline in [root, fork] {
            assert_fold_reads_fenced(&store, timeline);
        }
        let before = snapshot(&store, fork);
        let appended =
            store.append_counterfactual_tick_with_dependencies(fork, &expected, &drafts, &second);
        assert_eq!(appended, Err(StoreError::ForkNotFound));
        assert_eq!(snapshot(&store, fork), before);
    }

    /// Admit `fork` as an ADR-099 Fork by inserting its `FAR1` record.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn admit_fork(store: &mut MemoryStore, fork: TimelineId) {
        store.fork_admissions.insert(
            fork,
            ok(ForkAdmissionRecordV1::new(ForkAdmissionRecordInputV1 {
                operation_id: Hash::from_bytes([1; 32]),
                principal_owner_binding_digest: Hash::from_bytes([2; 32]),
                creator: OwnerIdV1::from_static("test-owner"),
                parent_timeline_id: TimelineId::new(),
                child_timeline_id: fork,
                room_revision_descriptor_hash: Hash::from_bytes([3; 32]),
                parent_logical_head: 0,
                parent_chain_head_hash: Hash::from_bytes([4; 32]),
                completed_fold_cursor: 0,
                post_fold_tick_boundary: 0,
                plugin_composition_hash: Hash::from_bytes([5; 32]),
                attribution_required: false,
                origin: ForkAttributionOriginV1::Local,
            })),
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn c9_admitted_fork_writes_fail_closed_without_recording() {
        let (mut store, fork) = recorded_store();
        admit_fork(&mut store, fork);
        let before = snapshot(&store, fork);
        let first = lone_node(1);
        let invalidation = command(fork);

        let commit =
            store.commit_counterfactual_invalidation_with_dependencies(&invalidation, &first);

        assert_eq!(commit, Err(StoreError::StorageFailure));
        assert_eq!(
            append_record(&mut store, fork, &lone_node(2)).map(drop),
            Err(StoreError::StorageFailure)
        );
        assert_eq!(snapshot(&store, fork), before);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn c12_deleting_timelines_purges_their_dependency_rows() {
        let (mut store, fork) = recorded_store();
        let root = parent_of(&store, fork);
        ok(store.seed_factual_prefix(root, &[seeded_tick("p", 40)]));
        ok(store.seed_factual_prefix(fork, &[seeded_tick("p", 41)]));
        let seeded = ok(store
            .dependency_prefixes
            .sets
            .get(&fork)
            .ok_or("not seeded"));
        assert!(!seeded.commit_ranges.is_empty());
        assert!(!seeded.event_nodes.is_empty());
        assert!(!seeded.digest_rows.is_empty());
        assert!(!seeded.bound_seqs.is_empty());
        assert!(!seeded.owners.is_empty());
        assert_eq!(seeded.counts.nodes, 1);

        // A refused delete (the root still has a Fork) keeps every row.
        assert!(store.delete_timeline(root).is_err());
        assert!(store.dependency_prefixes.sets.contains_key(&root));
        assert!(!dependency_set(&mut store, fork).rows.nodes.is_empty());

        ok(store.delete_timeline(fork));
        assert!(!store.counterfactual_forks.contains_key(&fork));
        assert!(!store.dependency_prefixes.sets.contains_key(&fork));
        assert!(store.dependency_prefixes.sets.contains_key(&root));
        ok(store.delete_timeline(root));
        assert!(store.dependency_prefixes.sets.is_empty());
    }

    // ADR-060, 2026-10-18 amendment: the rows of a Timeline that is never
    // deleted are kept. A refused delete and a `Complete` erasure each leave
    // the committed prefix sets and the Fork generation set unchanged.

    /// The rows held for one Timeline.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn held_rows(store: &MemoryStore, timeline: TimelineId) -> HeldRows {
        let prefix = store.dependency_prefixes.sets.get(&timeline).cloned();
        let state = store.counterfactual_forks.get(&timeline);
        (prefix, state.and_then(|held| held.dependencies.clone()))
    }

    /// A recorded Fork whose root and the Fork itself also hold a seeded
    /// committed prefix.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn recorded_lineage() -> (MemoryStore, TimelineId, TimelineId) {
        let (mut store, fork) = recorded_store();
        let root = parent_of(&store, fork);
        ok(store.seed_factual_prefix(root, &[seeded_tick("p", 40)]));
        ok(store.seed_factual_prefix(fork, &[seeded_tick("p", 41)]));
        let (root_rows, fork_rows) = (held_rows(&store, root), held_rows(&store, fork));
        assert!(root_rows.0.is_some());
        assert!(fork_rows.0.is_some() && fork_rows.1.is_some());
        (store, root, fork)
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_permit_requiring_store_keeps_every_dependency_row() {
        let (mut store, root, fork) = recorded_lineage();
        let before = [held_rows(&store, root), held_rows(&store, fork)];
        // Binding a fail-closed gate sets this flag, but a bound store cannot
        // be rebound and an unbound one cannot record.
        store.erasure_topology_requires_permit = true;
        for timeline in [fork, root] {
            let refused = store.delete_timeline(timeline);
            assert!(
                matches!(refused, Err(CoreError::ErasureContainmentUnavailable)),
                "{refused:?}"
            );
        }
        assert_eq!([held_rows(&store, root), held_rows(&store, fork)], before);
    }

    /// The node page and the edge page of one scope, or their errors.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn pages(store: &MemoryStore, scope: Scope) -> Pages {
        (read_nodes(store, scope, 5), read_edges(store, scope, 5))
    }

    /// Both fold reads of `timeline` fail closed.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn assert_fold_reads_fenced(store: &MemoryStore, timeline: TimelineId) {
        assert!(store.fold_cursor(timeline).is_err(), "{timeline}");
        let window = store.fold_window(timeline, Seq::ZERO, Seq::from_u64(1));
        assert!(window.is_err(), "{timeline}");
    }

    /// Both row kinds of `scope` fail closed behind the erasure fence.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn assert_fenced(store: &MemoryStore, scope: Scope) {
        let fenced = Err(StoreError::StorageFailure);
        assert_eq!(
            read_nodes(store, scope, 5).map(drop),
            fenced,
            "nodes {scope:?}"
        );
        assert_eq!(
            read_edges(store, scope, 5).map(drop),
            fenced,
            "edges {scope:?}"
        );
    }

    /// Drive one erasure request over `timeline` to `Complete` on the store's
    /// bound gate.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn complete_erasure(store: &MemoryStore, timeline: TimelineId) {
        let gate = ok(store.erasure_gate.clone().ok_or("no gate"));
        let completed = gate.complete_timeline_erasure_for_test(timeline);
        assert_eq!(completed, Ok(ErasureLifecycleV1::Complete));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_completed_fork_erasure_keeps_every_dependency_row() {
        let (store, root, fork) = recorded_lineage();
        let before = [held_rows(&store, root), held_rows(&store, fork)];
        let parent = pages(&store, prefix_scope(root, 9));
        let served = parent.0.as_ref().map(DependencyPageV1::items);
        assert!(served.is_ok_and(|items| !items.is_empty()));

        complete_erasure(&store, fork);

        for scope in [fork_scope(fork, 1), prefix_scope(fork, 9)] {
            assert_fenced(&store, scope);
        }
        assert_fold_reads_fenced(&store, fork);
        // The Fork's request does not fence its parent's own prefix.
        assert_eq!(pages(&store, prefix_scope(root, 9)), parent);
        assert_eq!([held_rows(&store, root), held_rows(&store, fork)], before);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_completed_parent_erasure_keeps_every_dependency_row() {
        let (store, root, fork) = recorded_lineage();
        let before = [held_rows(&store, root), held_rows(&store, fork)];

        complete_erasure(&store, root);

        for timeline in [root, fork] {
            assert_fenced(&store, prefix_scope(timeline, 9));
            assert_fold_reads_fenced(&store, timeline);
        }
        assert_eq!([held_rows(&store, root), held_rows(&store, fork)], before);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn an_admitted_fork_and_its_parent_keep_every_dependency_row() {
        let (mut store, root, fork) = recorded_lineage();
        admit_fork(&mut store, fork);
        let before = [held_rows(&store, root), held_rows(&store, fork)];

        let refused = store.delete_timeline(fork);
        let has_forks = store.delete_timeline(root);

        assert!(
            matches!(refused, Err(CoreError::AdmittedForkNotDeletable(id)) if id == fork),
            "{refused:?}"
        );
        let child_refusal = "cannot delete timeline that still has forks";
        assert!(
            matches!(&has_forks, Err(CoreError::Storage(message)) if message == child_refusal),
            "{has_forks:?}"
        );
        assert_eq!([held_rows(&store, root), held_rows(&store, fork)], before);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "artifact digest reused")]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_reused_artifact_digest_in_one_set_is_refused() {
        let (mut store, fork) = recorded_store();
        let root = parent_of(&store, fork);
        ok(store.seed_factual_prefix(root, &[seeded_tick("p", 40)]));
        ok(store.seed_factual_prefix(root, &[seeded_tick("q", 40)]));
    }

    /// The classified Tick append composes this module's record checks, so its
    /// set capacity is checked against the stored counts, as `SQLite` checks
    /// it against its stored record rows.
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_classified_later_record_must_fit_the_stored_set_counts() -> Fallible<()> {
        let mut store = MemoryStore::new();
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        let authority = Authority::open(&mut store)?;
        let fork = authority.admit(&mut store, 0xb1)?;
        let permit = authority.host_permit(&store, fork)?;
        let lent = authority.lend(&permit);
        let command = Spec::new(fork).command()?;
        let first = node_record(FIRST_TICK, "a", 1)?;
        let base = classified_hash(0x61);
        let committed =
            store.commit_classified_counterfactual_invalidation(&command, &first, &lent, base)?;
        assert!(
            matches!(committed, CounterfactualInvalidationOutcomeV1::Committed(_)),
            "the invalidation commits: {committed:?}"
        );
        // The set is full, so the next one-node record is over the bound.
        dependency_set(&mut store, fork).counts.nodes = MAX_RECORDED_DEPENDENCY_NODES_V1;
        let full = snapshot(&store, fork);
        let basis = store.current_counterfactual_basis(fork)?;
        let batch = PipelineDraftBatchV1::try_new(vec![draft(20)])?;
        let tick = node_record(18, "b", 2)?;
        let appended =
            store.append_classified_counterfactual_tick(fork, &basis, &batch, &tick, &lent, base);
        let over = ClassifiedCounterfactualErrorV1::Store(StoreError::FieldOutOfBounds);
        assert_eq!(appended, Err(over), "the record crosses the node bound");
        assert_eq!(snapshot(&store, fork), full, "nothing was installed");
        Ok(())
    }

    // Fold reads (ADR-064 Revision 4). These tests insert the fold-head rows
    // into the prefix sets directly, beside seeded Ticks, which write none.

    /// A committed factual Tick at `tick` of one step node of `owner`, digest
    /// `digest`, that owns and binds the single `seq`.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn fold_tick(tick: u64, seq: u64, owner: &str, digest: u8) -> SeededFactualTickV1 {
        let step = fold_step(tick, owner, digest);
        let at = Seq::from_u64(seq);
        SeededFactualTickV1 {
            record: committed_record(tick, vec![step], Vec::new()),
            first_seq: at,
            last_seq: at,
            event_nodes: vec![(at, Hash::from_bytes([digest; 32]))],
        }
    }

    /// The step node of `owner` at `tick`, digest `digest`.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn fold_step(tick: u64, owner: &str, digest: u8) -> NodeRow {
        node_row(coord(tick, owner, digest), COMMITTED, Vec::new())
    }

    /// Insert one fold-head row into the Timeline's committed prefix set.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn insert_fold_head(
        store: &mut MemoryStore,
        timeline: TimelineId,
        tick: u64,
        row: (u64, Hash),
    ) {
        let key = ok(timeline_key(store, timeline));
        let sealed = sealed_fold_head(&key, timeline, tick, (Seq::from_u64(row.0), row.1));
        let rows = store.dependency_prefixes.sets.entry(timeline).or_default();
        rows.fold_heads.insert(tick, ok(sealed));
    }

    /// A root with six Events, Ticks 1 to 3 owning `seq` 2, 3, and 5 and fold
    /// heads through 2, 3 (no head), and 5, and a Fork of it at 4, cut at
    /// Tick 2.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn folded_store() -> (MemoryStore, TimelineId, TimelineId) {
        let mut store = MemoryStore::new();
        ok(store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open())));
        let root = ok(store.create_timeline("fold-root")).id();
        let drafts: Vec<_> = (0..6).map(draft).collect();
        ok(store.append(root, &drafts));
        let ticks = [
            fold_tick(1, 2, "a", 61),
            fold_tick(2, 3, "b", 62),
            fold_tick(3, 5, "c", 63),
        ];
        ok(store.seed_factual_prefix(root, &ticks));
        let fork = ok(store.fork(root, Seq::from_u64(4), "fold-fork")).id();
        insert_fold_head(&mut store, root, 1, (2, Hash::from_bytes([61; 32])));
        insert_fold_head(&mut store, root, 2, (3, Hash::zero()));
        insert_fold_head(&mut store, root, 3, (5, Hash::from_bytes([63; 32])));
        (store, root, fork)
    }

    /// The fold cursor through `scanned` with `head`.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn expected_cursor(scanned: u64, head: Option<NodeRow>) -> FactualFoldCursorV1 {
        FactualFoldCursorV1 {
            scanned_through: Seq::from_u64(scanned),
            head,
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn f14_the_fold_cursor_is_the_latest_visible_fold_head_through_each_cut() {
        let (mut store, root, fork) = folded_store();
        let root_head = expected_cursor(5, Some(fold_step(3, "c", 63)));
        assert_eq!(ok(store.fold_cursor(root)), Some(root_head));
        // The Fork has no row and sees the root through its cut Tick 2.
        let inherited = expected_cursor(3, None);
        assert_eq!(ok(store.fold_cursor(fork)), Some(inherited));

        // The Fork's own row wins; its head is an inherited node.
        insert_fold_head(&mut store, fork, 3, (6, Hash::from_bytes([61; 32])));
        let own = expected_cursor(6, Some(fold_step(1, "a", 61)));
        assert_eq!(ok(store.fold_cursor(fork)), Some(own));
        let early = ok(store.fork(root, Seq::from_u64(1), "fold-early")).id();
        assert_eq!(ok(store.fold_cursor(early)), None);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn f14_a_fold_head_that_names_no_visible_node_is_a_storage_fault() {
        let (mut store, root, fork) = folded_store();
        // The root's Tick 3 node is past the Fork's cut; the other digest is
        // recorded nowhere.
        insert_fold_head(&mut store, fork, 1, (6, Hash::from_bytes([63; 32])));
        insert_fold_head(&mut store, root, 4, (6, Hash::from_bytes([250; 32])));
        for timeline in [fork, root] {
            let refused = store.fold_cursor(timeline);
            assert!(matches!(refused, Err(CoreError::Storage(_))), "{refused:?}");
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn f16_deleting_a_timeline_purges_its_fold_heads() {
        let (mut store, root, fork) = folded_store();
        insert_fold_head(&mut store, fork, 3, (6, Hash::zero()));
        assert_eq!(store.dependency_row_counts(root), [3, 3, 0, 3, 3]);
        assert_eq!(store.dependency_row_counts(fork), [1, 0, 0, 0, 0]);

        ok(store.delete_timeline(fork));
        assert_eq!(store.dependency_row_counts(fork), [0; 5]);
        assert_eq!(store.dependency_row_counts(root), [3, 3, 0, 3, 3]);
        ok(store.delete_timeline(root));
        assert_eq!(store.dependency_row_counts(root), [0; 5]);
    }
}
