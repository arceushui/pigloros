//! Golden vectors and rejections of the segment records and digests.

use pos_core::{
    factual_record_chain_digest_v1, generation_graph_digest_v1, prefix_commitment_digest_v1,
    referenced_root_closure_digest_v1, referenced_roots_digest_v1, CounterfactualDependencyErrorV1,
    FactualDependencyErrorV1, FactualNextSegmentV1, FactualSegmentBindingV1, Hash,
    PrefixCommitmentEntryV1, RecordedSetCountsV1, SegmentErrorV1, SegmentFoldBindingV1,
    SegmentFrontierV1, SegmentSealV1, Seq, TimelineId, MAX_RECORDED_DEPENDENCY_EDGES_V1,
    MAX_RECORDED_DEPENDENCY_NODES_V1, MAX_SEGMENT_FRONTIER_BYTES_V1, MAX_SEGMENT_SEAL_BYTES_V1,
};
use ulid::Ulid;

type DepError = CounterfactualDependencyErrorV1;
type Decoded<T> = Result<T, DepError>;

const SGF1: [&str; 6] = [
    "896453474631015000000000000000000123456789abcdef0105582011111111",
    "1111111111111111111111111111111111111111111111111111111184041901",
    "2c58202222222222222222222222222222222222222222222222222222222222",
    "2222225820222222222222222222222222222222222222222222222222222222",
    "222222222283071a0001117003582040f45ef5c86bad076f4daf173cdf48a5d1",
    "a78739a51f34a3b5effbdd37fced17",
];
const SGF1_DIGEST: &str = "40f45ef5c86bad076f4daf173cdf48a5d1a78739a51f34a3b5effbdd37fced17";
const SGS1: [&str; 6] = [
    "8c6453475331015000000000000000000123456789abcdef00010483071a0001",
    "1170030158203333333333333333333333333333333333333333333333333333",
    "3333333333335820000000000000000000000000000000000000000000000000",
    "0000000000000000582000000000000000000000000000000000000000000000",
    "000000000000000000005820574fbecc7386747b3b10501d03b680c906d12a4f",
    "2922327879b7b4aa72787d70",
];
const SGS1_DIGEST: &str = "574fbecc7386747b3b10501d03b680c906d12a4f2922327879b7b4aa72787d70";
const CHAIN_DIGEST: &str = "095f3bd599b4613773d10f6fb90c3648653fa884547f533bd2ee30a7d2823205";
const PREFIX_COMMITMENT: &str = "3cf88e8ac064e086a13e73d3d9adcbfd79a5b57e475589444614b72cd3b749c5";
const ROOTS_DIGEST: &str = "00ebca5e432589506de9546abd97ae35942e252d38bb809b1ab0dc37b0cba59f";
const GENERATION_DIGEST: &str = "00e79287afdcb2e21f1028e40cea596bd68a0dbc02a111ac16c62c10a1d4018e";
const CLOSURE_DIGEST: &str = "a441cf3d1b9283a162453bbf26e51299b4bdb3088536ff6448d1063f12fb3e21";

/// Where the segment index of both records starts.
const INDEX_AT: usize = 24;

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 15])
        .filter_map(|nibble| char::from_digit(u32::from(nibble), 16))
        .collect()
}

const fn hash(byte: u8) -> Hash {
    Hash::from_bytes([byte; 32])
}

fn timeline(value: u128) -> TimelineId {
    TimelineId::from_ulid(Ulid::from(value))
}

const fn counts(nodes: usize, edges: usize, inputs: usize) -> RecordedSetCountsV1 {
    RecordedSetCountsV1 {
        nodes,
        edges,
        inputs,
    }
}

fn frontier() -> SegmentFrontierV1 {
    SegmentFrontierV1 {
        timeline_id: timeline(0x0123_4567_89ab_cdef),
        segment_index: 1,
        opening_tick: 5,
        previous_seal_digest: hash(0x11),
        fold: SegmentFoldBindingV1 {
            fold_head_tick: 4,
            scanned_through: Seq::from_u64(300),
            head_artifact_digest: hash(0x22),
            last_fold_node_digest: hash(0x22),
        },
        previous_counts: counts(7, 70_000, 3),
    }
}

fn seal() -> SegmentSealV1 {
    SegmentSealV1 {
        timeline_id: timeline(0x0123_4567_89ab_cdef),
        segment_index: 0,
        first_tick: 1,
        last_tick: 4,
        counts: counts(7, 70_000, 3),
        chain_from_tick: 1,
        record_chain_digest: hash(0x33),
        opening_frontier_digest: Hash::zero(),
        previous_seal_digest: Hash::zero(),
    }
}

/// `bytes` with the one-byte integer at `INDEX_AT` in its two-byte form.
fn widened(bytes: &[u8]) -> Vec<u8> {
    let mut wide = bytes.to_vec();
    wide.insert(INDEX_AT, 0x18);
    wide
}

/// Every damaged form of canonical `bytes` is refused.
fn assert_damage_refused<T>(bytes: &[u8], limit: usize, decode: impl Fn(&[u8]) -> Decoded<T>) {
    for length in 0..bytes.len() {
        let refused = decode(&bytes[..length]).err();
        assert_eq!(refused, Some(DepError::InvalidEncoding), "{length}");
    }
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    let mut forged = bytes.to_vec();
    if let Some(last) = forged.last_mut() {
        *last ^= 1;
    }
    let mut shorter_array = bytes.to_vec();
    shorter_array[0] -= 1;
    for damaged in [trailing, forged, shorter_array, widened(bytes)] {
        assert_eq!(decode(&damaged).err(), Some(DepError::InvalidEncoding));
    }
    let oversize = vec![0; limit + 1];
    assert_eq!(decode(&oversize).err(), Some(DepError::FieldOutOfBounds));
}

/// Counts that are above one per-set bound each.
const fn over_bounds() -> [RecordedSetCountsV1; 3] {
    let nodes = MAX_RECORDED_DEPENDENCY_NODES_V1;
    let edges = MAX_RECORDED_DEPENDENCY_EDGES_V1;
    [
        counts(nodes + 1, 0, 0),
        counts(0, edges + 1, 0),
        counts(0, 0, edges + 1),
    ]
}

#[test]
fn the_frontier_encodes_to_its_golden_bytes_and_decodes_back() {
    let frontier = frontier();
    let bytes = frontier.encode();
    assert_eq!(hex(&bytes), SGF1.concat());
    assert_eq!(hex(frontier.digest().as_bytes()), SGF1_DIGEST);
    assert_eq!(SegmentFrontierV1::decode(&bytes), Ok(frontier));
    assert_eq!(
        frontier.binding(),
        FactualSegmentBindingV1 {
            index: 1,
            opening_frontier_digest: frontier.digest(),
        }
    );
}

#[test]
fn a_damaged_or_out_of_bounds_frontier_is_refused() {
    let bytes = frontier().encode();
    let limit = MAX_SEGMENT_FRONTIER_BYTES_V1;
    assert_damage_refused(&bytes, limit, SegmentFrontierV1::decode);
    let mut refused = vec![
        SegmentFrontierV1 {
            segment_index: 0,
            ..frontier()
        },
        SegmentFrontierV1 {
            opening_tick: 0,
            ..frontier()
        },
    ];
    refused.extend(over_bounds().map(|previous_counts| SegmentFrontierV1 {
        previous_counts,
        ..frontier()
    }));
    for frontier in refused {
        let decoded = SegmentFrontierV1::decode(&frontier.encode());
        assert_eq!(decoded, Err(DepError::FieldOutOfBounds), "{frontier:?}");
    }
}

#[test]
fn the_seal_encodes_to_its_golden_bytes_and_decodes_back() {
    let seal = seal();
    let bytes = seal.encode();
    assert_eq!(hex(&bytes), SGS1.concat());
    assert_eq!(hex(seal.digest().as_bytes()), SGS1_DIGEST);
    assert_eq!(SegmentSealV1::decode(&bytes), Ok(seal));
}

#[test]
fn a_damaged_or_out_of_bounds_seal_is_refused() {
    let bytes = seal().encode();
    let limit = MAX_SEGMENT_SEAL_BYTES_V1;
    assert_damage_refused(&bytes, limit, SegmentSealV1::decode);
    let mut refused = vec![
        SegmentSealV1 {
            first_tick: 5,
            chain_from_tick: 5,
            ..seal()
        },
        SegmentSealV1 {
            chain_from_tick: 0,
            ..seal()
        },
        SegmentSealV1 {
            chain_from_tick: 6,
            ..seal()
        },
    ];
    refused.extend(over_bounds().map(|counts| SegmentSealV1 { counts, ..seal() }));
    for seal in refused {
        let decoded = SegmentSealV1::decode(&seal.encode());
        assert_eq!(decoded, Err(DepError::FieldOutOfBounds), "{seal:?}");
    }
    let chainless = SegmentSealV1 {
        chain_from_tick: 5,
        record_chain_digest: Hash::zero(),
        ..seal()
    };
    assert_eq!(SegmentSealV1::decode(&chainless.encode()), Ok(chainless));
}

#[test]
fn the_record_chain_and_closure_digests_match_their_golden_values() {
    let first = timeline(0x0123_4567_89ab_cdef);
    let second = timeline(2);
    let chain = factual_record_chain_digest_v1(first, 5, hash(0x44), hash(0x55));
    assert_eq!(hex(chain.as_bytes()), CHAIN_DIGEST);
    let prefix = prefix_commitment_digest_v1(&[
        PrefixCommitmentEntryV1 {
            timeline_id: first,
            cut_tick: 9,
            seal_digest: hash(0x66),
            chain_digest: hash(0x77),
        },
        PrefixCommitmentEntryV1 {
            timeline_id: second,
            cut_tick: 300,
            seal_digest: Hash::zero(),
            chain_digest: Hash::zero(),
        },
    ]);
    assert_eq!(hex(prefix.as_bytes()), PREFIX_COMMITMENT);
    let roots = referenced_roots_digest_v1(&[(first, hash(0x88)), (second, hash(0x99))]);
    assert_eq!(hex(roots.as_bytes()), ROOTS_DIGEST);
    let nodes = [hash(0xaa), hash(0xbb)];
    let generation = generation_graph_digest_v1(&nodes, &[(hash(0xbb), hash(0xaa))]);
    assert_eq!(hex(generation.as_bytes()), GENERATION_DIGEST);
    let closure = referenced_root_closure_digest_v1(prefix, roots, generation);
    assert_eq!(hex(closure.as_bytes()), CLOSURE_DIGEST);
}

#[test]
fn a_next_segment_is_declarable_only_when_it_follows_the_rollover_rule() {
    let binding = FactualSegmentBindingV1 {
        index: 3,
        opening_frontier_digest: hash(0x11),
    };
    let next = |nodes, opens| FactualNextSegmentV1 {
        open_counts: RecordedSetCountsV1 {
            nodes,
            edges: 0,
            inputs: 0,
        },
        binding,
        opens,
    };
    // 934,464 nodes leave room for one more worst-case Tick.
    assert_eq!(next(934_464, false).declarable(), Ok(binding));
    assert_eq!(next(934_465, true).declarable(), Ok(binding));
    let closed = next(934_465, false).declarable();
    assert_eq!(closed, Err(SegmentErrorV1::RolloverUnavailable));
    let early = next(934_464, true).declarable();
    assert_eq!(early, Err(SegmentErrorV1::SegmentBindingMismatch));

    let unavailable = FactualDependencyErrorV1::from(SegmentErrorV1::RolloverUnavailable);
    assert_eq!(unavailable, FactualDependencyErrorV1::SetExhausted);
    let mismatch = SegmentErrorV1::SegmentBindingMismatch;
    assert_eq!(
        FactualDependencyErrorV1::from(mismatch),
        FactualDependencyErrorV1::Segment(mismatch)
    );
    assert_eq!(
        FactualDependencyErrorV1::Segment(mismatch).to_string(),
        "the next segment disagrees with the open segment's counts"
    );
    assert_eq!(
        SegmentErrorV1::RolloverUnavailable.to_string(),
        "the Timeline cannot open another segment"
    );
}
