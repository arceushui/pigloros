//! A read of a logical range answers as that part of the whole Timeline, and
//! costs what it returns rather than what the Timeline holds around it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use pos_core::{
    CoreError, EntityId, ErasureContainmentGateV1, EventDraft, EventStore, Seq, SeqRange,
    TimelineId, TimelineMeta,
};

use super::tests::{make_draft, new_store, owned_timeline};
use super::SqliteStore;
use crate::memory::MemoryStore;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// A root holding `history` Events, and a Fork at its head holding one more.
fn grown(owned: bool, history: u64) -> TestResult<(SqliteStore, TimelineId, TimelineId)> {
    let mut store = new_store();
    let root = if owned {
        owned_timeline(&mut store, "root", EntityId::new())
    } else {
        store.create_timeline("root")?
    };
    let drafts: Vec<EventDraft> = (0..history)
        .map(|number| make_draft(EntityId::new(), &number.to_be_bytes()))
        .collect();
    store.append(root.id(), &drafts)?;
    let child = store.fork(root.id(), Seq::from_u64(history), "child")?;
    store.append(child.id(), &[make_draft(EntityId::new(), b"child")])?;
    Ok((store, root.id(), child.id()))
}

/// The logical seqs a read returns and the `SQLite` steps it takes.
fn measured(
    store: &mut SqliteStore,
    timeline: TimelineId,
    range: SeqRange,
) -> TestResult<(Vec<u64>, u64)> {
    // The first read prepares the statements.
    store.read(timeline, range)?;
    let steps = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&steps);
    store.conn.progress_handler(
        1,
        Some(move || {
            counter.fetch_add(1, Ordering::Relaxed);
            false
        }),
    )?;
    let events = store.read(timeline, range)?;
    store.conn.progress_handler(1, None::<fn() -> bool>)?;
    let seqs = events.iter().map(|event| event.seq.as_u64()).collect();
    Ok((seqs, steps.load(Ordering::Relaxed)))
}

/// The steps of reads at both ends of a root and of its Fork.
fn steps_of_short_reads(owned: bool, history: u64) -> TestResult<Vec<u64>> {
    let (mut store, root, child) = grown(owned, history)?;
    let from = |seq| SeqRange::from_seq(Seq::from_u64(seq));
    let first_two = SeqRange::bounded(Seq::from_u64(1), Seq::from_u64(2));
    [
        (root, from(history), vec![history]),
        (root, first_two, vec![1, 2]),
        (child, first_two, vec![1, 2]),
        (child, from(history), vec![history, history + 1]),
        (child, from(history + 1), vec![history + 1]),
    ]
    .into_iter()
    .map(|(timeline, range, expected)| -> TestResult<u64> {
        let (seqs, steps) = measured(&mut store, timeline, range)?;
        assert_eq!(seqs, expected, "{owned} {history}");
        assert!(steps > 0, "{owned} {history}");
        Ok(steps)
    })
    .collect()
}

#[test]
fn a_short_read_takes_the_same_steps_however_long_the_timeline_is() -> TestResult {
    for owned in [false, true] {
        assert_eq!(
            steps_of_short_reads(owned, 8)?,
            steps_of_short_reads(owned, 800)?,
            "owned: {owned}"
        );
    }
    Ok(())
}

/// Timelines and the payloads each one holds: a root, Forks of it and of its
/// Fork, one whose middle segment gives no Event and one forked before any.
fn forked(
    store: &mut dyn EventStore,
    owned: bool,
) -> Result<Vec<(TimelineId, &'static str)>, CoreError> {
    let entity = EntityId::new();
    let draft = |payload: &[u8]| make_draft(entity, payload);
    let root = if owned {
        store.create_timeline_with_meta(TimelineMeta::root_owned("root", EntityId::new()))?
    } else {
        store.create_timeline("root")?
    }
    .id();
    store.append(root, &[draft(b"a"), draft(b"b"), draft(b"c")])?;
    let child = store.fork(root, Seq::from_u64(2), "child")?.id();
    store.append(child, &[draft(b"d"), draft(b"e")])?;
    let grandchild = store.fork(child, Seq::from_u64(3), "grandchild")?.id();
    store.append(grandchild, &[draft(b"f")])?;
    let skipping = store.fork(child, Seq::from_u64(2), "skipping")?.id();
    store.append(skipping, &[draft(b"g")])?;
    let early = store.fork(root, Seq::ZERO, "early")?.id();
    store.append(early, &[draft(b"h")])?;
    Ok(vec![
        (root, "abc"),
        (child, "abde"),
        (grandchild, "abdf"),
        (skipping, "abg"),
        (early, "h"),
    ])
}

fn assert_every_range_is_a_part_of_the_whole(
    store: &mut dyn EventStore,
    owned: bool,
) -> TestResult {
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    for (timeline, payloads) in forked(store, owned)? {
        let numbered = |range: SeqRange| -> Result<Vec<(u64, Vec<u8>)>, CoreError> {
            Ok(store
                .read(timeline, range)?
                .iter()
                .map(|event| (event.seq.as_u64(), event.payload.as_slice().to_vec()))
                .collect())
        };
        let whole: Vec<(u64, Vec<u8>)> = (1..)
            .zip(payloads.bytes().map(|payload| vec![payload]))
            .collect();
        assert_eq!(numbered(SeqRange::all())?, whole, "{owned} {payloads}");
        for from in 0..=5 {
            for to in (0..=5).map(Some).chain([None]) {
                let range = SeqRange {
                    from: Seq::from_u64(from),
                    to: to.map(Seq::from_u64),
                };
                let part: Vec<(u64, Vec<u8>)> = whole
                    .iter()
                    .filter(|(seq, _)| *seq >= from && to.is_none_or(|to| *seq <= to))
                    .cloned()
                    .collect();
                assert_eq!(numbered(range)?, part, "{owned} {payloads} {from} {to:?}");
            }
        }
    }
    Ok(())
}

#[test]
fn every_range_of_a_fork_is_that_part_of_the_whole_timeline() -> TestResult {
    for owned in [false, true] {
        assert_every_range_is_a_part_of_the_whole(&mut SqliteStore::open_in_memory()?, owned)?;
        assert_every_range_is_a_part_of_the_whole(&mut MemoryStore::new(), owned)?;
    }
    Ok(())
}

#[test]
fn a_ranged_read_does_not_fail_for_a_corrupt_row_outside_it() -> TestResult {
    // A blob `seq` sorts after every number, so only a read without an upper
    // bound reaches it.
    for corruption in ["entity_id = x'0102'", "seq = x'01'"] {
        let mut store = new_store();
        let root = store.create_timeline("root")?.id();
        let entity = EntityId::new();
        let draft = |payload: &[u8]| make_draft(entity, payload);
        store.append(root, &[draft(b"a"), draft(b"b"), draft(b"c")])?;
        store
            .conn
            .execute_batch(&format!("UPDATE events SET {corruption} WHERE seq = 3"))?;
        let first_two = SeqRange::bounded(Seq::from_u64(1), Seq::from_u64(2));
        assert_eq!(store.read(root, first_two)?.len(), 2, "{corruption}");
        for range in [SeqRange::all(), SeqRange::from_seq(Seq::from_u64(3))] {
            assert!(store.read(root, range).is_err(), "{corruption} {range:?}");
        }
    }
    Ok(())
}
