//! Shared fork-chain stitching for [`pos_core::EventStore`] backends.
//!
//! Child timelines restart local `seq` at 1. Callers that read a forked timeline
//! must see a single logical sequence: parent `0..=fork_seq` + child events,
//! numbered `1..n`. Local sequences are contiguous, so a [`SeqRange`] selects
//! one local window per segment and nothing outside it is read.

use pos_core::{clock::Seq, event::Event, store::SeqRange};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PagePlan {
    pub(crate) raw_start: u64,
    pub(crate) take: usize,
}

pub(crate) fn plan_page(
    logical_offset: u64,
    segment_len: u64,
    from: u64,
    to: u64,
    remaining: usize,
) -> Option<PagePlan> {
    let segment_start = logical_offset.saturating_add(1);
    let segment_end = logical_offset.saturating_add(segment_len);
    let selected_start = from.max(segment_start);
    let selected_end = to.min(segment_end);
    if remaining == 0 || selected_start > selected_end {
        return None;
    }
    let available = selected_end - selected_start + 1;
    Some(PagePlan {
        raw_start: selected_start - logical_offset,
        take: usize::try_from(available)
            .unwrap_or(usize::MAX)
            .min(remaining),
    })
}

/// The local `seq` window that `range` selects from one segment, if it selects any.
///
/// The segment follows `prefix` inherited Events and holds its own up to `cap`,
/// or up to its head without one.
pub(crate) fn local_window(
    prefix: u64,
    cap: Option<u64>,
    range: SeqRange,
) -> Option<(Seq, Option<Seq>)> {
    let from = range.from.as_u64().saturating_sub(prefix);
    let to = range
        .to
        .map(|to| to.as_u64().saturating_sub(prefix))
        .into_iter()
        .chain(cap)
        .min();
    to.is_none_or(|to| from.max(1) <= to)
        .then(|| (Seq::from_u64(from), to.map(Seq::from_u64)))
}

/// Give Events that carry local sequences their logical ones, `prefix` higher.
pub(crate) fn renumber(prefix: u64, events: &mut [Event]) {
    for event in events {
        event.seq = Seq::from_u64(prefix.saturating_add(event.seq.as_u64()));
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use pos_core::{
        clock::WallTime,
        crypto::Hash,
        event::{CanonicalBytes, Kind, SchemaVersion},
        ids::{EntityId, EventId},
    };

    fn ev(payload: &[u8], raw_seq: u64) -> Event {
        Event {
            id: EventId::new(),
            entity: EntityId::new(),
            event_type: Kind::new("t"),
            payload: CanonicalBytes::from_vec(payload.to_vec()),
            wall_time: WallTime::from_micros(0),
            seq: Seq::from_u64(raw_seq),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0u8; 32]),
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn renumbers_colliding_raw_seqs_in_order() {
        // Two levels both have local seq=1: logical order must preserve segment order.
        let mut out = vec![ev(b"parent", 1), ev(b"child", 1), ev(b"child", 2)];
        renumber(0, &mut out[..1]);
        renumber(1, &mut out[1..]);
        let seqs: Vec<u64> = out.iter().map(|event| event.seq.as_u64()).collect();
        assert_eq!(seqs, [1, 2, 3]);
    }

    fn window(prefix: u64, cap: Option<u64>, range: SeqRange) -> Option<(u64, Option<u64>)> {
        local_window(prefix, cap, range).map(|(from, to)| (from.as_u64(), to.map(Seq::as_u64)))
    }

    fn bounded(from: u64, to: u64) -> SeqRange {
        SeqRange::bounded(Seq::from_u64(from), Seq::from_u64(to))
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_logical_range_selects_one_local_window_per_segment() {
        let from_twelve = SeqRange::from_seq(Seq::from_u64(12));
        for (prefix, cap, range, expected) in [
            (0, None, SeqRange::all(), Some((0, None))),
            (10, Some(5), SeqRange::all(), Some((0, Some(5)))),
            (0, Some(10), from_twelve, None),
            (10, Some(5), from_twelve, Some((2, Some(5)))),
            (10, None, from_twelve, Some((2, None))),
            (10, None, bounded(11, 13), Some((1, Some(3)))),
            (10, None, bounded(13, 13), Some((3, Some(3)))),
            (10, Some(2), bounded(13, 14), None),
            (10, None, bounded(1, 10), None),
            (10, None, bounded(1, 11), Some((0, Some(1)))),
            (0, None, bounded(3, 2), None),
        ] {
            assert_eq!(
                window(prefix, cap, range),
                expected,
                "{prefix} {cap:?} {range:?}"
            );
        }
    }
}
