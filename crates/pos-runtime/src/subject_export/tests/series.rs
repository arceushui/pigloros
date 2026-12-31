//! The parts of a volume and the positions of a series, through the claim and
//! manifest codecs. Their vectors are in the corpus of the parent module.

use super::*;

const fn part_at(seed: u8, first_local_seq: u64, local_head: Option<u64>) -> ExportPartPositionV1 {
    ExportPartPositionV1 {
        timeline_id: timeline(seed),
        first_local_seq,
        local_head,
    }
}

fn volume2_series() -> ExportSeriesV1 {
    ExportSeriesV1 {
        series_id: Some(event_id(0x51)),
        volume: 2,
        previous_export_id: Some(event_id(0x51)),
        start: Some(ExportPositionV1::Timeline(part_at(0x21, 3, Some(4)))),
        next: Some(ExportPositionV1::Revision(option_spec())),
    }
}

/// The second volume of the corpus series: it starts inside the root.
pub(super) fn volume2_claim() -> ExportClaimV3 {
    ExportClaimV3 {
        produced_under_epochs: vec![nonzero(3)],
        timelines: vec![
            pinned(0x21, 4, true, &[]),
            pinned(0x22, 1, true, &[]),
            pinned(0x23, 2, false, &[]),
        ],
        revisions: vec![ExportClaimRevisionV1 {
            key: preference(),
            available_at_creation: true,
        }],
        series: volume2_series(),
        ..claim_fixture()
    }
}

fn volume2_manifest() -> ExportManifestV3 {
    let members = full_manifest()
        .members
        .into_iter()
        .skip(1)
        .take(4)
        .collect();
    ExportManifestV3 {
        export_id: event_id(0x53),
        produced_under: vec![mode(0x72, 3)],
        series: volume2_series(),
        members,
        ..full_manifest()
    }
}

pub(super) fn check_volume2_claim(record: &Record) {
    let bytes = unhex(&record.bytes);
    assert_eq!(ok(encode_claim(&volume2_claim())), bytes);
    assert_eq!(ok(decode_claim(&bytes)), volume2_claim());
    assert_eq!(hex(&export_member_digest_v1(&bytes)), record.digest);
}

pub(super) fn check_volume2_manifest(record: &Record) {
    check_manifest(record, &volume2_manifest());
}

fn claim_in(series: ExportSeriesV1) -> ExportClaimV3 {
    ExportClaimV3 {
        series,
        ..volume2_claim()
    }
}

/// The parts of the Timeline `0x21` of head 10 with later parts at 4 and 7.
fn parts_between(
    start: Option<ExportPositionV1>,
    next: Option<ExportPositionV1>,
) -> Vec<(u64, u64)> {
    let claim = claim_in(ExportSeriesV1 {
        start,
        next,
        ..volume2_series()
    });
    claim.parts_of(&pinned(0x21, 10, true, &[4, 7]))
}

#[test]
fn the_parts_of_a_timeline_run_from_the_start_to_the_next_position() {
    let whole = [(1, 3), (4, 6), (7, 10)];
    assert_eq!(parts_between(None, None), whole);
    let start = part_at(0x21, 2, Some(10));
    let next = part_at(0x21, 9, Some(10));
    for position in [ExportPositionV1::Timeline, ExportPositionV1::Root] {
        assert_eq!(
            parts_between(Some(position(start)), Some(position(next))),
            [(2, 3), (4, 6), (7, 8)]
        );
    }
    // A position elsewhere leaves the Timeline whole.
    let elsewhere = [
        ExportPositionV1::Timeline(part_at(0x22, 5, Some(9))),
        ExportPositionV1::Root(part_at(0x30, 5, Some(9))),
        ExportPositionV1::Revision(preference()),
    ];
    for position in elsewhere {
        assert_eq!(parts_between(Some(position), Some(position)), whole);
    }
    let empty = volume2_claim().parts_of(&pinned(0x22, 0, true, &[]));
    assert_eq!(empty, [(1, 0)]);
}

#[test]
fn a_volume_counts_every_part_and_revision() {
    assert_eq!(claim_fixture().data_member_count(), 6);
    assert_eq!(ensemble_claim().data_member_count(), 8);
}

/// Every kind of position, at a first row and inside its Timeline.
fn positions() -> [ExportPositionV1; 6] {
    [
        ExportPositionV1::Timeline(part_at(0x21, 1, None)),
        ExportPositionV1::Timeline(part_at(0x21, 4, Some(4))),
        ExportPositionV1::Revision(preference()),
        ExportPositionV1::Revision(option_spec()),
        ExportPositionV1::Root(part_at(0x30, 1, None)),
        ExportPositionV1::Root(part_at(0x30, 2, Some(9))),
    ]
}

#[test]
fn every_position_round_trips_as_a_start_and_as_a_next_position() {
    let mut encoded = Vec::new();
    for position in positions() {
        let starts = claim_in(ExportSeriesV1 {
            start: Some(position),
            next: None,
            ..volume2_series()
        });
        let first = ExportClaimV3 {
            series: ExportSeriesV1::first_volume(Some(position)),
            ..claim_in(volume2_series())
        };
        for claim in [starts, first] {
            let bytes = ok(encode_claim(&claim));
            assert_eq!(ok(decode_claim(&bytes)), claim);
            assert!(!encoded.contains(&bytes));
            encoded.push(bytes);
        }
    }
}

#[test]
fn the_cut_covers_the_start_and_next_positions() {
    let digest = |start, next| {
        export_cut_digest_v1(&claim_in(ExportSeriesV1 {
            start,
            next,
            ..volume2_series()
        }))
    };
    let position = Some(ExportPositionV1::Revision(preference()));
    let digests = [
        digest(None, None),
        digest(position, None),
        digest(None, position),
    ];
    assert_ne!(digests[0], digests[1]);
    assert_ne!(digests[0], digests[2]);
    assert_ne!(digests[1], digests[2]);
    // The volume number and the export IDs are not part of the cut.
    let renumbered = claim_in(ExportSeriesV1 {
        volume: 7,
        ..volume2_series()
    });
    assert_eq!(
        export_cut_digest_v1(&renumbered),
        export_cut_digest_v1(&volume2_claim())
    );
}

/// The position kinds that name a Timeline, with each rule broken once.
fn broken_positions() -> Vec<ExportPositionV1> {
    [(0, None), (1, Some(4)), (2, None), (5, Some(4))]
        .into_iter()
        .flat_map(|(first, head)| {
            let part = part_at(0x2f, first, head);
            [
                ExportPositionV1::Timeline(part),
                ExportPositionV1::Root(part),
            ]
        })
        .collect()
}

/// Series fields of a follow-on volume that hold what its number forbids.
fn broken_series() -> Vec<ExportSeriesV1> {
    let valid = volume2_series();
    let mut broken = vec![
        ExportSeriesV1 { volume: 0, ..valid },
        ExportSeriesV1 { volume: 1, ..valid },
        ExportSeriesV1 {
            series_id: None,
            ..valid
        },
        ExportSeriesV1 {
            previous_export_id: None,
            ..valid
        },
        ExportSeriesV1 {
            start: None,
            ..valid
        },
    ];
    for position in broken_positions() {
        broken.push(ExportSeriesV1 {
            start: Some(position),
            ..valid
        });
        broken.push(ExportSeriesV1 {
            next: Some(position),
            ..valid
        });
    }
    broken
}

#[test]
fn a_series_field_that_does_not_fit_its_volume_is_refused() {
    for series in broken_series() {
        let refused = encode_claim(&claim_in(series));
        assert_eq!(refused.map(|_| ()), INVALID, "{series:?}");
        let manifest = ExportManifestV3 {
            series,
            ..volume2_manifest()
        };
        let refused = encode_export_manifest_v3(&manifest);
        assert_eq!(refused.map(|_| ()), INVALID, "{series:?}");
    }
    let zero = ExportSeriesV1 {
        volume: 0,
        ..ExportSeriesV1::first_volume(None)
    };
    assert_eq!(encode_claim(&claim_in(zero)).map(|_| ()), INVALID);
}

#[test]
fn a_next_position_comes_after_the_start() {
    let timeline_at =
        |seed, first| ExportPositionV1::Timeline(part_at(seed, first, (first > 1).then_some(9)));
    let root_at =
        |seed, first| ExportPositionV1::Root(part_at(seed, first, (first > 1).then_some(9)));
    let revision = ExportPositionV1::Revision(preference());
    let later = ExportPositionV1::Revision(option_spec());
    let encode = |start, next| {
        let series = ExportSeriesV1 {
            start: Some(start),
            next: Some(next),
            ..volume2_series()
        };
        encode_claim(&claim_in(series)).map(|_| ())
    };
    for (start, next) in [
        (timeline_at(0x2e, 3), timeline_at(0x2e, 4)),
        (timeline_at(0x2e, 3), timeline_at(0x2f, 1)),
        (root_at(0x30, 2), root_at(0x30, 3)),
        (revision, later),
        (timeline_at(0x2e, 3), revision),
        (timeline_at(0x2e, 3), root_at(0x30, 1)),
        (revision, root_at(0x30, 1)),
    ] {
        assert_eq!(encode(start, next), Ok(()), "{start:?} {next:?}");
        assert_eq!(encode(next, start), INVALID, "{next:?} {start:?}");
        assert_eq!(encode(start, start), INVALID, "{start:?}");
    }
    assert_eq!(encode(root_at(0x2f, 1), root_at(0x30, 2)), INVALID);
}

/// Volume 1 has no series ID, predecessor or start in its claim.
#[test]
fn the_claim_of_a_first_volume_holds_only_its_next_position() {
    let first = ExportSeriesV1::first_volume(None);
    assert_eq!(encode_claim(&claim_in(first)).map(|_| ()), Ok(()));
    let valid = volume2_series();
    for series in [
        ExportSeriesV1 {
            series_id: valid.series_id,
            ..first
        },
        ExportSeriesV1 {
            previous_export_id: valid.previous_export_id,
            ..first
        },
        ExportSeriesV1 {
            start: valid.start,
            ..first
        },
    ] {
        assert_eq!(encode_claim(&claim_in(series)).map(|_| ()), INVALID);
    }
}

#[test]
fn a_manifest_names_its_series() {
    let encode = |series| {
        let manifest = ExportManifestV3 {
            series,
            ..full_manifest()
        };
        encode_export_manifest_v3(&manifest).map(|_| ())
    };
    assert_eq!(encode(only_volume()), Ok(()));
    let unnamed = ExportSeriesV1::first_volume(None);
    assert_eq!(encode(unnamed), INVALID);
    let other = ExportSeriesV1 {
        series_id: Some(event_id(0x52)),
        ..only_volume()
    };
    assert_eq!(encode(other), INVALID);
}

#[test]
fn a_position_names_the_head_of_a_pinned_timeline() {
    let encode = |series| encode_claim(&claim_in(series)).map(|_| ());
    for head in [3, 5] {
        let position = Some(ExportPositionV1::Timeline(part_at(0x21, 3, Some(head))));
        let start = ExportSeriesV1 {
            start: position,
            ..volume2_series()
        };
        let next = ExportSeriesV1 {
            next: position,
            ..volume2_series()
        };
        assert_eq!(encode(start), INVALID);
        assert_eq!(encode(next), INVALID);
    }
}

/// The later parts of the Timeline `0x21` of head 9, in a volume with these
/// positions.
fn later_parts(
    available: bool,
    later: &[u64],
    next: Option<ExportPositionV1>,
) -> Result<(), SubjectExportErrorV1> {
    let claim = ExportClaimV3 {
        timelines: vec![pinned(0x21, 9, available, later)],
        series: ExportSeriesV1::first_volume(next),
        ..claim_fixture()
    };
    encode_claim(&claim).map(|_| ())
}

#[test]
fn later_parts_ascend_after_the_first_part_within_the_volume() {
    assert_eq!(later_parts(true, &[2, 9], None), Ok(()));
    for later in [&[1][..], &[10], &[5, 5], &[6, 5]] {
        assert_eq!(later_parts(true, later, None), INVALID, "{later:?}");
    }
    assert_eq!(later_parts(false, &[], None), Ok(()));
    assert_eq!(later_parts(false, &[2], None), INVALID);
    let next = Some(ExportPositionV1::Timeline(part_at(0x21, 6, Some(9))));
    assert_eq!(later_parts(true, &[5], next), Ok(()));
    assert_eq!(later_parts(true, &[6], next), INVALID);
}

#[test]
fn an_empty_timeline_has_no_later_part() {
    let claim = ExportClaimV3 {
        timelines: vec![pinned(0x21, 0, true, &[2])],
        ..claim_fixture()
    };
    assert_eq!(encode_claim(&claim).map(|_| ()), INVALID);
}

/// The claim and manifest decoders refuse each series field of the wrong form.
#[test]
fn a_decoder_refuses_each_malformed_series_field_and_position() {
    let claim = bytes_of("exq3-volume2-claim");
    let record: Cbor = ok(ciborium::de::from_reader(claim.as_slice()));
    let series = cbor_array(&cbor_array(&record)[12]).to_vec();
    let start = cbor_array(&series[3]).to_vec();
    let edited = |items: &[Cbor], index: usize, value: Cbor| {
        let mut items = items.to_vec();
        items[index] = value;
        Cbor::Array(items)
    };
    let integer = |value: u64| Cbor::Integer(value.into());
    let mut fields = vec![
        edited(&series, 0, Cbor::Null),
        edited(&series, 0, Cbor::Bytes(vec![0x51; 15])),
        edited(&series, 1, integer(0)),
        edited(&series, 1, integer(1)),
        edited(&series, 2, Cbor::Null),
        edited(&series, 3, Cbor::Null),
        edited(&series, 4, integer(1)),
        Cbor::Array(series[..4].to_vec()),
    ];
    for (index, value) in [
        (0, integer(0)),
        (0, integer(4)),
        (1, Cbor::Bytes(vec![0x21; 15])),
        (2, integer(0)),
        (2, integer(1)),
        (2, integer(5)),
        (3, Cbor::Null),
        (3, integer(5)),
    ] {
        fields.push(edited(&series, 3, edited(&start, index, value)));
    }
    fields.push(edited(&series, 3, Cbor::Array(start[..3].to_vec())));
    for field in fields {
        let decoded = decode_claim(&with_field(&claim, 12, field.clone()));
        assert_eq!(decoded.map(|_| ()), CORRUPT, "{field:?}");
    }
    let manifest = bytes_of("exm3-volume2");
    for (index, value) in [
        (7, Cbor::Null),
        (8, integer(0)),
        (9, Cbor::Null),
        (10, Cbor::Null),
        (11, integer(1)),
    ] {
        let decoded = decode_export_manifest_v3(&with_field(&manifest, index, value));
        assert_eq!(decoded.map(|_| ()), CORRUPT, "field {index}");
    }
}
