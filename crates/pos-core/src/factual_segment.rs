//! The segments of a Timeline's factual dependency set.
//!
//! A set is a sequence of segments, each within the per-set bounds. When the
//! open segment takes no further Tick, the next committing Tick opens the
//! following one: the store seals the old segment and records the boundary.
//! This module holds the two records of a boundary, the binding a Tick
//! declares, the record chain, and the digests of the closure over a sealed
//! prefix. Every digest is BLAKE3 over its domain, a zero byte and the
//! preimage.

use crate::counterfactual_dependency::set_bound_exceeded;
use crate::{
    encode_bytes, encode_hash, encode_head, ensure_factual_set_headroom, CborCursor, CborReadError,
    CounterfactualDependencyErrorV1, Hash, RecordedSetCountsV1, Seq, TimelineId,
};

/// Maximum bytes of one `SGF1` segment frontier.
pub const MAX_SEGMENT_FRONTIER_BYTES_V1: usize = 225;
/// Maximum bytes of one `SGS1` segment seal.
pub const MAX_SEGMENT_SEAL_BYTES_V1: usize = 224;

const FRONTIER_DOMAIN: &[u8] = b"PiglorOS.SegmentFrontier.v1";
const SEAL_DOMAIN: &[u8] = b"PiglorOS.SegmentSeal.v1";
const CHAIN_DOMAIN: &[u8] = b"PiglorOS.FactualRecordChain.v1";
const CLOSURE_DOMAIN: &[u8] = b"PiglorOS.DependencyGraph.ReferencedRootClosure.v1";
const PREFIX_DOMAIN: &[u8] = b"PiglorOS.DependencyGraph.PrefixCommitment.v1";
const ROOTS_DOMAIN: &[u8] = b"PiglorOS.DependencyGraph.ReferencedRoots.v1";
const GENERATION_DOMAIN: &[u8] = b"PiglorOS.DependencyGraph.GenerationPart.v1";

const CBOR_UNSIGNED: u8 = 0;
const CBOR_BYTES: u8 = 2;
const CBOR_TEXT: u8 = 3;
const CBOR_ARRAY: u8 = 4;

/// Magic, version and the fields of `SGF1` that its digest covers.
const FRONTIER_HASHED_FIELDS: u64 = 8;
/// Magic, version and the fields of `SGS1` that its digest covers.
const SEAL_HASHED_FIELDS: u64 = 11;

type DepError = CounterfactualDependencyErrorV1;
type Read<T> = Result<T, CborReadError>;

/// The segment a factual Tick declares it belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FactualSegmentBindingV1 {
    /// The segment's number in its Timeline, from 0.
    pub index: u64,
    /// The digest of the frontier that opened the segment; zero for segment 0.
    pub opening_frontier_digest: Hash,
}

impl FactualSegmentBindingV1 {
    /// The binding of segment 0, which no frontier opens.
    pub const FIRST: Self = Self {
        index: 0,
        opening_frontier_digest: Hash::from_bytes([0; 32]),
    };
}

/// Why a Tick cannot be given a segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SegmentErrorV1 {
    /// The open segment takes no further Tick and the Timeline cannot open
    /// another.
    #[error("the Timeline cannot open another segment")]
    RolloverUnavailable,
    /// The next segment disagrees with the open segment's counts.
    #[error("the next segment disagrees with the open segment's counts")]
    SegmentBindingMismatch,
}

/// The segment the next committing Tick of a Timeline declares.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FactualNextSegmentV1 {
    /// The counts that Tick's record is taken against before it: the open
    /// segment's, or those of the whole history on a Timeline that cannot
    /// open another segment.
    pub open_counts: RecordedSetCountsV1,
    /// What the Tick declares.
    pub binding: FactualSegmentBindingV1,
    /// Whether the Tick opens the segment.
    pub opens: bool,
}

impl FactualNextSegmentV1 {
    /// The binding a Tick declares, once it agrees with the rollover rule:
    /// a segment opens exactly when the open one takes no further Tick.
    ///
    /// # Errors
    /// Returns `RolloverUnavailable` when the open segment takes no further
    /// Tick and none opens, and `SegmentBindingMismatch` when a segment opens
    /// although the open one has room.
    pub const fn declarable(&self) -> Result<FactualSegmentBindingV1, SegmentErrorV1> {
        match (
            ensure_factual_set_headroom(self.open_counts).is_err(),
            self.opens,
        ) {
            (true, false) => Err(SegmentErrorV1::RolloverUnavailable),
            (false, true) => Err(SegmentErrorV1::SegmentBindingMismatch),
            (true, true) | (false, false) => Ok(self.binding),
        }
    }
}

/// The fold state at a segment boundary: the latest fold-head row before it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SegmentFoldBindingV1 {
    /// The Tick of that row, or 0 without one.
    pub fold_head_tick: u64,
    /// The `seq` the row was scanned through, or zero without one.
    pub scanned_through: Seq,
    /// The row's head artifact digest; zero without a head.
    pub head_artifact_digest: Hash,
    /// The fold checkpoint node the next snapshot node inputs; zero without
    /// one.
    pub last_fold_node_digest: Hash,
}

impl SegmentFoldBindingV1 {
    /// The binding of a prefix without a fold-head row.
    pub const NONE: Self = Self {
        fold_head_tick: 0,
        scanned_through: Seq::ZERO,
        head_artifact_digest: Hash::from_bytes([0; 32]),
        last_fold_node_digest: Hash::from_bytes([0; 32]),
    };
}

/// The boundary record written when a segment opens (`SGF1`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SegmentFrontierV1 {
    /// The Timeline of the segment.
    pub timeline_id: TimelineId,
    /// The number of the segment that opens, at least 1.
    pub segment_index: u64,
    /// The first Tick of the segment, at least 1.
    pub opening_tick: u64,
    /// The seal digest of the segment before it.
    pub previous_seal_digest: Hash,
    /// The fold state at the boundary.
    pub fold: SegmentFoldBindingV1,
    /// The counts of the sealed segment.
    pub previous_counts: RecordedSetCountsV1,
}

impl SegmentFrontierV1 {
    /// The frontier digest over every other field.
    #[must_use]
    pub fn digest(&self) -> Hash {
        self_digest(FRONTIER_DOMAIN, FRONTIER_HASHED_FIELDS, &self.fields())
    }

    /// The binding the Ticks of the opened segment declare.
    #[must_use]
    pub fn binding(&self) -> FactualSegmentBindingV1 {
        FactualSegmentBindingV1 {
            index: self.segment_index,
            opening_frontier_digest: self.digest(),
        }
    }

    /// The canonical `SGF1` bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        framed(FRONTIER_HASHED_FIELDS, &self.fields(), self.digest())
    }

    /// Decode canonical `SGF1` bytes.
    ///
    /// # Errors
    /// Returns `FieldOutOfBounds` above [`MAX_SEGMENT_FRONTIER_BYTES_V1`], for
    /// segment 0, opening Tick 0 or counts above the per-set bounds, and
    /// `InvalidEncoding` for any other bytes that are not the canonical
    /// encoding of a frontier with its digest.
    pub fn decode(bytes: &[u8]) -> Result<Self, CounterfactualDependencyErrorV1> {
        bounded(bytes, MAX_SEGMENT_FRONTIER_BYTES_V1)
            .and_then(|()| {
                Self::read(&mut CborCursor::new(bytes)).or(Err(DepError::InvalidEncoding))
            })
            .and_then(|frontier| {
                let in_bounds = frontier.segment_index != 0
                    && frontier.opening_tick != 0
                    && counts_in_bounds(frontier.previous_counts);
                checked(in_bounds, DepError::FieldOutOfBounds)
                    .and_then(|()| canonical(&frontier.encode(), bytes))
                    .map(|()| frontier)
            })
    }

    fn fields(&self) -> Vec<u8> {
        let mut out = header(b"SGF1", self.timeline_id);
        encode_head(&mut out, CBOR_UNSIGNED, self.segment_index);
        encode_head(&mut out, CBOR_UNSIGNED, self.opening_tick);
        encode_hash(&mut out, self.previous_seal_digest);
        encode_head(&mut out, CBOR_ARRAY, 4);
        encode_head(&mut out, CBOR_UNSIGNED, self.fold.fold_head_tick);
        encode_head(&mut out, CBOR_UNSIGNED, self.fold.scanned_through.as_u64());
        encode_hash(&mut out, self.fold.head_artifact_digest);
        encode_hash(&mut out, self.fold.last_fold_node_digest);
        push_counts(&mut out, self.previous_counts);
        out
    }

    fn read(cursor: &mut CborCursor<'_>) -> Read<Self> {
        let timeline_id = read_header(cursor, b"SGF1", FRONTIER_HASHED_FIELDS)?;
        let segment_index = cursor.head(CBOR_UNSIGNED)?;
        let opening_tick = cursor.head(CBOR_UNSIGNED)?;
        let previous_seal_digest = read_hash(cursor)?;
        expect(cursor, CBOR_ARRAY, 4)?;
        let fold = SegmentFoldBindingV1 {
            fold_head_tick: cursor.head(CBOR_UNSIGNED)?,
            scanned_through: Seq::from_u64(cursor.head(CBOR_UNSIGNED)?),
            head_artifact_digest: read_hash(cursor)?,
            last_fold_node_digest: read_hash(cursor)?,
        };
        read_counts(cursor).map(|previous_counts| Self {
            timeline_id,
            segment_index,
            opening_tick,
            previous_seal_digest,
            fold,
            previous_counts,
        })
    }
}

/// The seal of a closed segment (`SGS1`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SegmentSealV1 {
    /// The Timeline of the segment.
    pub timeline_id: TimelineId,
    /// The number of the sealed segment.
    pub segment_index: u64,
    /// The segment's first Tick.
    pub first_tick: u64,
    /// The segment's last Tick.
    pub last_tick: u64,
    /// The segment's counts.
    pub counts: RecordedSetCountsV1,
    /// The first Tick with a record-chain row, or `last_tick + 1` without one.
    pub chain_from_tick: u64,
    /// The record-chain digest of the latest chained Tick; zero without one.
    pub record_chain_digest: Hash,
    /// The digest of the frontier that opened the segment; zero for segment 0.
    pub opening_frontier_digest: Hash,
    /// The seal digest of the segment before it; zero for segment 0.
    pub previous_seal_digest: Hash,
}

impl SegmentSealV1 {
    /// The seal digest over every other field.
    #[must_use]
    pub fn digest(&self) -> Hash {
        self_digest(SEAL_DOMAIN, SEAL_HASHED_FIELDS, &self.fields())
    }

    /// The canonical `SGS1` bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        framed(SEAL_HASHED_FIELDS, &self.fields(), self.digest())
    }

    /// Decode canonical `SGS1` bytes.
    ///
    /// # Errors
    /// Returns `FieldOutOfBounds` above [`MAX_SEGMENT_SEAL_BYTES_V1`], for a
    /// last Tick before the first, a chain-from Tick outside the segment and
    /// its following Tick, or counts above the per-set bounds, and
    /// `InvalidEncoding` for any other bytes that are not the canonical
    /// encoding of a seal with its digest.
    pub fn decode(bytes: &[u8]) -> Result<Self, CounterfactualDependencyErrorV1> {
        bounded(bytes, MAX_SEGMENT_SEAL_BYTES_V1)
            .and_then(|()| {
                Self::read(&mut CborCursor::new(bytes)).or(Err(DepError::InvalidEncoding))
            })
            .and_then(|seal| {
                let ticks = seal.first_tick..=seal.last_tick.saturating_add(1);
                let in_bounds = seal.first_tick <= seal.last_tick
                    && ticks.contains(&seal.chain_from_tick)
                    && counts_in_bounds(seal.counts);
                checked(in_bounds, DepError::FieldOutOfBounds)
                    .and_then(|()| canonical(&seal.encode(), bytes))
                    .map(|()| seal)
            })
    }

    fn fields(&self) -> Vec<u8> {
        let mut out = header(b"SGS1", self.timeline_id);
        encode_head(&mut out, CBOR_UNSIGNED, self.segment_index);
        encode_head(&mut out, CBOR_UNSIGNED, self.first_tick);
        encode_head(&mut out, CBOR_UNSIGNED, self.last_tick);
        push_counts(&mut out, self.counts);
        encode_head(&mut out, CBOR_UNSIGNED, self.chain_from_tick);
        encode_hash(&mut out, self.record_chain_digest);
        encode_hash(&mut out, self.opening_frontier_digest);
        encode_hash(&mut out, self.previous_seal_digest);
        out
    }

    fn read(cursor: &mut CborCursor<'_>) -> Read<Self> {
        let timeline_id = read_header(cursor, b"SGS1", SEAL_HASHED_FIELDS)?;
        let segment_index = cursor.head(CBOR_UNSIGNED)?;
        let first_tick = cursor.head(CBOR_UNSIGNED)?;
        let last_tick = cursor.head(CBOR_UNSIGNED)?;
        let counts = read_counts(cursor)?;
        let chain_from_tick = cursor.head(CBOR_UNSIGNED)?;
        let record_chain_digest = read_hash(cursor)?;
        let opening_frontier_digest = read_hash(cursor)?;
        read_hash(cursor).map(|previous_seal_digest| Self {
            timeline_id,
            segment_index,
            first_tick,
            last_tick,
            counts,
            chain_from_tick,
            record_chain_digest,
            opening_frontier_digest,
            previous_seal_digest,
        })
    }
}

/// The record-chain digest of one committed Tick.
///
/// `previous` is the digest of the latest earlier chained Tick of the same
/// segment, or the segment's opening frontier digest, and `dependencies` the
/// digest of the Tick's declaration.
#[must_use]
pub fn factual_record_chain_digest_v1(
    timeline: TimelineId,
    tick: u64,
    previous: Hash,
    dependencies: Hash,
) -> Hash {
    domain_digest(
        CHAIN_DOMAIN,
        &[
            &timeline.inner().to_bytes(),
            &tick.to_be_bytes(),
            previous.as_bytes(),
            dependencies.as_bytes(),
        ],
    )
}

/// What one stitched ancestor contributes to the prefix commitment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrefixCommitmentEntryV1 {
    /// The ancestor.
    pub timeline_id: TimelineId,
    /// The Tick the descendant cuts it at.
    pub cut_tick: u64,
    /// The seal digest of its last segment sealed before the cut; zero without
    /// one.
    pub seal_digest: Hash,
    /// The chain digest of the latest chained Tick at or before the cut, in
    /// the segment that holds the cut; zero without one.
    pub chain_digest: Hash,
}

/// The commitment to a sealed prefix.
///
/// It takes one entry per stitched ancestor, in stitching order.
#[must_use]
pub fn prefix_commitment_digest_v1(entries: &[PrefixCommitmentEntryV1]) -> Hash {
    let mut preimage = Vec::new();
    for entry in entries {
        preimage.extend_from_slice(&entry.timeline_id.inner().to_bytes());
        preimage.extend_from_slice(&entry.cut_tick.to_be_bytes());
        preimage.extend_from_slice(entry.seal_digest.as_bytes());
        preimage.extend_from_slice(entry.chain_digest.as_bytes());
    }
    domain_digest(PREFIX_DOMAIN, &[&preimage])
}

/// The digest of the referenced roots.
///
/// Each root is a Timeline and a node digest, which the caller orders by
/// stitching order and then node coordinate.
#[must_use]
pub fn referenced_roots_digest_v1(roots: &[(TimelineId, Hash)]) -> Hash {
    let mut preimage = Vec::new();
    encode_head(&mut preimage, CBOR_ARRAY, roots.len() as u64);
    for (timeline, node) in roots {
        encode_head(&mut preimage, CBOR_ARRAY, 2);
        encode_bytes(&mut preimage, &timeline.inner().to_bytes(), CBOR_BYTES);
        encode_hash(&mut preimage, *node);
    }
    domain_digest(ROOTS_DOMAIN, &[&preimage])
}

/// The digest of a generation's own graph.
///
/// It takes the node digests, which the caller orders by generation and then
/// node coordinate, and the edges as consumer and source digests in the
/// canonical edge order.
#[must_use]
pub fn generation_graph_digest_v1(nodes: &[Hash], edges: &[(Hash, Hash)]) -> Hash {
    let mut preimage = Vec::new();
    encode_head(&mut preimage, CBOR_ARRAY, 2);
    encode_head(&mut preimage, CBOR_ARRAY, nodes.len() as u64);
    for node in nodes {
        encode_hash(&mut preimage, *node);
    }
    encode_head(&mut preimage, CBOR_ARRAY, edges.len() as u64);
    for (consumer, source) in edges {
        encode_head(&mut preimage, CBOR_ARRAY, 2);
        encode_hash(&mut preimage, *consumer);
        encode_hash(&mut preimage, *source);
    }
    domain_digest(GENERATION_DOMAIN, &[&preimage])
}

/// The dependency-graph digest of a closure over a sealed prefix.
#[must_use]
pub fn referenced_root_closure_digest_v1(
    prefix_commitment: Hash,
    referenced_roots: Hash,
    generation_graph: Hash,
) -> Hash {
    domain_digest(
        CLOSURE_DOMAIN,
        &[
            prefix_commitment.as_bytes(),
            referenced_roots.as_bytes(),
            generation_graph.as_bytes(),
        ],
    )
}

fn domain_digest(domain: &[u8], parts: &[&[u8]]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[0]);
    for part in parts {
        hasher.update(part);
    }
    Hash::from_bytes(*hasher.finalize().as_bytes())
}

/// The digest of a record's fields, after the array head of those fields.
fn self_digest(domain: &[u8], count: u64, fields: &[u8]) -> Hash {
    let mut head = Vec::new();
    encode_head(&mut head, CBOR_ARRAY, count);
    domain_digest(domain, &[&head, fields])
}

/// The record bytes: the array of the hashed fields and their digest.
fn framed(count: u64, fields: &[u8], digest: Hash) -> Vec<u8> {
    let mut out = Vec::new();
    encode_head(&mut out, CBOR_ARRAY, count + 1);
    out.extend_from_slice(fields);
    encode_hash(&mut out, digest);
    out
}

/// Magic, version and Timeline.
fn header(magic: &[u8], timeline: TimelineId) -> Vec<u8> {
    let mut out = Vec::new();
    encode_bytes(&mut out, magic, CBOR_TEXT);
    encode_head(&mut out, CBOR_UNSIGNED, 1);
    encode_bytes(&mut out, &timeline.inner().to_bytes(), CBOR_BYTES);
    out
}

fn push_counts(out: &mut Vec<u8>, counts: RecordedSetCountsV1) {
    encode_head(out, CBOR_ARRAY, 3);
    for count in [counts.nodes, counts.edges, counts.inputs] {
        encode_head(out, CBOR_UNSIGNED, count as u64);
    }
}

fn expect(cursor: &mut CborCursor<'_>, major: u8, value: u64) -> Read<()> {
    cursor.head(major).and_then(|found| {
        (found == value)
            .then_some(())
            .ok_or(CborReadError::InvalidEncoding)
    })
}

/// The array head, magic, version and Timeline of a record of `hashed` fields
/// and a digest.
fn read_header(cursor: &mut CborCursor<'_>, magic: &[u8], hashed: u64) -> Read<TimelineId> {
    expect(cursor, CBOR_ARRAY, hashed + 1)?;
    expect(cursor, CBOR_TEXT, 4)?;
    cursor.fixed(magic)?;
    expect(cursor, CBOR_UNSIGNED, 1)?;
    read_fixed::<16>(cursor).map(|bytes| TimelineId::from_ulid(ulid::Ulid::from_bytes(bytes)))
}

fn read_fixed<const N: usize>(cursor: &mut CborCursor<'_>) -> Read<[u8; N]> {
    expect(cursor, CBOR_BYTES, N as u64)?;
    cursor.take(N).map(|bytes| {
        let mut out = [0; N];
        out.copy_from_slice(bytes);
        out
    })
}

fn read_hash(cursor: &mut CborCursor<'_>) -> Read<Hash> {
    read_fixed::<32>(cursor).map(Hash::from_bytes)
}

fn read_count(cursor: &mut CborCursor<'_>) -> Read<usize> {
    cursor
        .head(CBOR_UNSIGNED)
        .map(|count| usize::try_from(count).unwrap_or(usize::MAX))
}

fn read_counts(cursor: &mut CborCursor<'_>) -> Read<RecordedSetCountsV1> {
    expect(cursor, CBOR_ARRAY, 3)?;
    let nodes = read_count(cursor)?;
    let edges = read_count(cursor)?;
    read_count(cursor).map(|inputs| RecordedSetCountsV1 {
        nodes,
        edges,
        inputs,
    })
}

const fn counts_in_bounds(counts: RecordedSetCountsV1) -> bool {
    !set_bound_exceeded(counts, 0, 0, 0)
}

fn checked(holds: bool, error: DepError) -> Result<(), DepError> {
    holds.then_some(()).ok_or(error)
}

fn bounded(bytes: &[u8], limit: usize) -> Result<(), DepError> {
    checked(bytes.len() <= limit, DepError::FieldOutOfBounds)
}

fn canonical(encoded: &[u8], bytes: &[u8]) -> Result<(), DepError> {
    checked(encoded == bytes, DepError::InvalidEncoding)
}
