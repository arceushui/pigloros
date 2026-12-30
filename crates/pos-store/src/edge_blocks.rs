//! The stored form of the edges of a Tick's record: blocks of the edges that
//! follow each other in the record's order, each sealed as one row of the
//! record. A node row holds the position of its first edge and the number of
//! its edges, so a page finds a node's blocks without searching for a digest.

use std::ops::Range;
use std::rc::Rc;

use pos_core::counterfactual_dependency::{decode_row_value_list_v1, encode_row_values_v1};
use pos_core::{
    CoreError, CounterfactualDependencyErrorV1, CounterfactualStoreErrorV1, DependencyEdgeRecordV1,
    DependencyNodeCoordinateV1, DependencyPageCursorV1, DependencyPagedRowV1, PersonKeyColumnV1,
    PersonTickRowRefV1, PersonTickTableV1, TickDependencyRecordV1,
};

use crate::person_seal::PersonStoreTickOpenerV1;

/// The most edges one block holds.
pub(crate) const EDGES_PER_BLOCK: u16 = 256;

/// A read whose rejection of a stored row stays apart from a failing store.
type StagedV1<T> = Result<Result<T, CounterfactualStoreErrorV1>, CoreError>;

/// Where a node's edges are in its record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EdgeSpanV1 {
    pub(crate) first: u64,
    pub(crate) count: u64,
}

impl EdgeSpanV1 {
    /// The blocks that hold the span, each with the part of it that is the
    /// span's.
    fn parts(self) -> impl Iterator<Item = (u64, Range<usize>)> {
        let size = u64::from(EDGES_PER_BLOCK);
        let end = self.first.saturating_add(self.count);
        (self.first / size..end.div_ceil(size))
            .filter(move |_| self.count > 0)
            .map(move |block| {
                let start = block.saturating_mul(size);
                let within = |place: u64| {
                    usize::try_from(place.saturating_sub(start).min(size)).unwrap_or_default()
                };
                (block, within(self.first)..within(end))
            })
    }
}

/// The span of each node of `record`, in the record's order of nodes: the
/// edges of a record follow each other in that order of their consumers.
pub(crate) fn edge_spans(record: &TickDependencyRecordV1) -> impl Iterator<Item = EdgeSpanV1> + '_ {
    record
        .nodes()
        .iter()
        .scan((0_u64, record.edges()), |(first, rest), node| {
            let key = node.coordinate().position_key();
            let own = rest.partition_point(|edge| edge.consumer().position_key() == key);
            let count = u64::try_from(own).unwrap_or(u64::MAX);
            let span = EdgeSpanV1 {
                first: *first,
                count,
            };
            *first = first.saturating_add(count);
            let whole = *rest;
            *rest = whole.split_at(own).1;
            Some(span)
        })
}

/// The blocks of `record`'s edges in order: each block's number and the CBOR
/// array of the bytes of its edges.
pub(crate) fn edge_blocks(
    record: &TickDependencyRecordV1,
) -> impl Iterator<Item = (u64, Vec<u8>)> + '_ {
    (0_u64..)
        .zip(record.edges().chunks(usize::from(EDGES_PER_BLOCK)))
        .map(|(block, edges)| {
            let bytes: Vec<&[u8]> = edges.iter().map(DependencyEdgeRecordV1::as_bytes).collect();
            (block, encode_row_values_v1(&bytes))
        })
}

/// What names one stored block: the columns of its primary key.
#[derive(Clone, Copy)]
pub(crate) struct EdgeBlockNameV1<'a> {
    pub(crate) timeline: &'a str,
    pub(crate) generation: i64,
    pub(crate) record_tick: i64,
    pub(crate) block: u64,
}

impl EdgeBlockNameV1<'_> {
    /// The block number as stored.
    // The saturation is never reached: a record's edges are bounded.
    pub(crate) fn number(&self) -> i64 {
        i64::try_from(self.block).unwrap_or(i64::MAX)
    }

    /// Run `use_row` on the row reference that the block is sealed under.
    pub(crate) fn with_row<T>(&self, use_row: impl FnOnce(&PersonTickRowRefV1<'_>) -> T) -> T {
        let row_key = [
            PersonKeyColumnV1::Text(self.timeline),
            PersonKeyColumnV1::Integer(self.generation),
            PersonKeyColumnV1::Integer(self.record_tick),
            PersonKeyColumnV1::Integer(self.number()),
        ];
        use_row(&PersonTickRowRefV1 {
            table: PersonTickTableV1::Edges,
            row_key: &row_key,
            position: self.block,
        })
    }

    /// The edges of the stored block. A block that is missing, that doesn't
    /// open, or that isn't a list of byte strings is corrupt.
    pub(crate) fn open(
        &self,
        rows: &PersonStoreTickOpenerV1,
        sealed: Option<&[u8]>,
    ) -> Result<Vec<Vec<u8>>, CounterfactualStoreErrorV1> {
        sealed
            .and_then(|sealed| self.with_row(|row| rows.open(row, sealed).ok()))
            .and_then(|values| decode_row_value_list_v1(&values))
            .ok_or(CounterfactualStoreErrorV1::CorruptState)
    }
}

/// An opened block: its record Tick, its number and its edges.
type OpenedBlockV1 = (i64, u64, Rc<Vec<Vec<u8>>>);

/// The last block that a page opened. The edges of the next node mostly follow
/// in it.
#[derive(Default)]
pub(crate) struct LastBlockV1(Option<OpenedBlockV1>);

impl LastBlockV1 {
    /// The block `number` of the record of `record_tick`, from `open` unless it
    /// was the last one.
    pub(crate) fn get(
        &mut self,
        record_tick: i64,
        number: u64,
        open: impl FnOnce() -> StagedV1<Vec<Vec<u8>>>,
    ) -> StagedV1<Rc<Vec<Vec<u8>>>> {
        let held = self
            .0
            .as_ref()
            .filter(|(tick, block, _)| (*tick, *block) == (record_tick, number))
            .map(|(_, _, edges)| Rc::clone(edges));
        held.map_or_else(
            || {
                open().map(|opened| {
                    opened.map(|edges| {
                        let edges = Rc::new(edges);
                        self.0 = Some((record_tick, number, Rc::clone(&edges)));
                        edges
                    })
                })
            },
            |edges| Ok(Ok(edges)),
        )
    }
}

/// The edges of the node `consumer` at `span` that follow the cursor `after`.
/// `block` returns the edges of one block of the node's record.
pub(crate) fn node_edges(
    consumer: &DependencyNodeCoordinateV1,
    span: EdgeSpanV1,
    after: Option<&DependencyPageCursorV1>,
    mut block: impl FnMut(u64) -> StagedV1<Rc<Vec<Vec<u8>>>>,
) -> StagedV1<Vec<DependencyEdgeRecordV1>> {
    let mut found: Vec<DependencyEdgeRecordV1> = Vec::new();
    for (number, own) in span.parts() {
        let part = block(number)
            .map(|opened| opened.and_then(|edges| decoded_part(consumer, &edges, own)));
        match part {
            Ok(Ok(edges)) => found.extend(edges),
            refused => return refused,
        }
    }
    found.retain(|edge| after.is_none_or(|after| edge.cursor() > *after));
    Ok(Ok(found))
}

/// The edges at `own` of one block, each checked against its consumer.
fn decoded_part(
    consumer: &DependencyNodeCoordinateV1,
    block: &[Vec<u8>],
    own: Range<usize>,
) -> Result<Vec<DependencyEdgeRecordV1>, CounterfactualStoreErrorV1> {
    block
        .get(own)
        .ok_or(CounterfactualStoreErrorV1::CorruptState)
        .and_then(|edges| {
            edges
                .iter()
                .map(|bytes| {
                    DependencyEdgeRecordV1::try_from_consumer_bytes(bytes.clone(), consumer.clone())
                        .or(Err(CounterfactualDependencyErrorV1::READ_BACK_FAULT))
                })
                .collect()
        })
}

/// The first `room` edges of `nodes`, which are in page order. `of_node`
/// returns a node's edges; no node is asked once the page is full.
pub(crate) fn gather_edges<N>(
    nodes: impl IntoIterator<Item = N>,
    room: usize,
    mut of_node: impl FnMut(N) -> StagedV1<Vec<DependencyEdgeRecordV1>>,
) -> StagedV1<Vec<DependencyEdgeRecordV1>> {
    let mut found = Vec::new();
    for node in nodes {
        if found.len() >= room {
            break;
        }
        match of_node(node) {
            Ok(Ok(edges)) => found.extend(edges),
            refused => return refused,
        }
    }
    found.truncate(room);
    Ok(Ok(found))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    fn parts(first: u64, count: u64) -> Vec<(u64, Range<usize>)> {
        EdgeSpanV1 { first, count }.parts().collect()
    }

    #[test]
    fn a_span_names_its_part_of_each_block_that_holds_it() {
        assert!(parts(0, 0).is_empty());
        assert!(parts(300, 0).is_empty());
        assert_eq!(parts(0, 1), [(0, 0..1)]);
        assert_eq!(parts(0, 256), [(0, 0..256)]);
        assert_eq!(parts(255, 1), [(0, 255..256)]);
        assert_eq!(parts(256, 1), [(1, 0..1)]);
        assert_eq!(parts(255, 2), [(0, 255..256), (1, 0..1)]);
        assert_eq!(parts(200, 400), [(0, 200..256), (1, 0..256), (2, 0..88)]);
        // A corrupt span is read lazily, so it costs no more than one block
        // beyond the stored ones.
        let mut huge = EdgeSpanV1 {
            first: 5,
            count: u64::MAX,
        }
        .parts();
        assert_eq!(huge.next(), Some((0, 5..256)));
        assert_eq!(huge.next(), Some((1, 0..256)));
    }
}
