//! Protected sizes for one horizon across the CBOR integer-width boundaries.

use pos_core::community_lifecycle::{
    CommunityArtifactHeaderInputV1 as Input, CommunityArtifactHeaderV1 as Header,
    CommunityArtifactKindV1 as Kind, CommunityArtifactOperationV1 as Operation,
    CommunityArtifactPurposeV1 as Purpose, CommunityLifecycleErrorV1 as Error,
    CommunityProtectionSizesV1 as Sizes,
};
use pos_core::{Hash, TimelineId};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const T: TimelineId = TimelineId::from_ulid(ulid::Ulid::from_bytes([1; 16]));
const G: [u8; 16] = [2; 16];
const WIDEST: u64 = u64::MAX / 2;
const HORIZONS: [u64; 14] = [
    1,
    23,
    24,
    255,
    256,
    65_535,
    65_536,
    4_294_967_295,
    4_294_967_296,
    9_000_000_000_000_000,
    WIDEST,
    WIDEST - 1,
    1_700_000_000_000_000,
    100_000_000,
];

fn header_len(horizon: u64) -> Result<u64, Error> {
    Header::new(Input {
        timeline: T,
        generation: G,
        purpose: Purpose::ExecutionState,
        operation: Operation::Control([0xff; 16]),
        record_kind: Kind::StateContent,
        scope_cover_digest: Hash::from_bytes([0xff; 32]),
        evidence_not_after_micros: horizon,
    })
    .map(|header| header.to_canonical_cbor().len() as u64)
}

#[test]
fn the_registration_size_does_not_depend_on_the_horizon() -> TestResult {
    let wide = Sizes::new(T, G)?;
    for horizon in HORIZONS {
        let sizes = Sizes::for_horizon(T, G, horizon)?;
        assert_eq!(sizes.registration_len(0), wide.registration_len(0));
        assert_eq!(sizes.registration_len(7), wide.registration_len(7));
    }
    Ok(())
}

#[test]
fn the_object_size_orders_like_the_header_width() -> TestResult {
    for first in HORIZONS {
        for second in HORIZONS {
            let (a, b) = (
                Sizes::for_horizon(T, G, first)?,
                Sizes::for_horizon(T, G, second)?,
            );
            let widths = header_len(first)?.cmp(&header_len(second)?);
            assert_eq!(a.object_len(10, 2).cmp(&b.object_len(10, 2)), widths);
            assert_eq!(a.object_len(0, 0).cmp(&b.object_len(0, 0)), widths);
        }
    }
    Ok(())
}

#[test]
fn the_widest_horizon_is_what_new_encodes() -> TestResult {
    let sizes = Sizes::for_horizon(T, G, WIDEST)?;
    assert_eq!(sizes, Sizes::new(T, G)?);
    Ok(())
}

#[test]
fn an_invalid_horizon_is_refused() {
    for horizon in [0, WIDEST + 1, u64::MAX] {
        assert_eq!(
            Sizes::for_horizon(T, G, horizon).err(),
            Some(Error::BoundsExceeded)
        );
    }
}

#[test]
fn a_zero_generation_is_refused() {
    assert_eq!(
        Sizes::for_horizon(T, [0; 16], 1).err(),
        Some(Error::InvalidBinding)
    );
}
