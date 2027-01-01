//! A large export made as parts of Timelines and volumes of a series.

use std::time::{Duration, Instant};

use pos_core::{EntityId, EventId, GatewayRevisionKindV1, Seq, TimelineId};
use pos_runtime::{
    decode_export_ensemble_member_v1, decode_export_events_member_v1,
    export_successor_correlation_v1, ExportPartPositionV1, ExportPositionV1, ExportSeriesV1,
    SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1, SUBJECT_EXPORT_VOLUME_EVENT_TYPE_V1,
};
use ulid::Ulid;

use super::tests::{
    admit_export, append_export_event, export_admission_of, export_host, export_ok,
    export_store_path, exports_events, fresh_export_commit, member_bytes_of, migrate_export_host,
    owned_root, pinned_export_timeline, read_export_page, recorded_results_root, refusal_text,
    seed_records, sqlite_export_host, stored_revision, MustV1, BOTH, EVENTS, REVISIONS_ONLY,
};
use super::*;
use crate::executor::decision_preview::tests::erase;
use crate::host_timelines::actor_results_root;

/// The read bytes of an Event of one byte of payload: the payload, the type
/// `note` and 64.
const ONE_EVENT: u64 = 69;

/// The served limits with each part read from at most two small Events.
const TWO_EVENT_PARTS: ExportLimitsV1 = ExportLimitsV1 {
    part_read_bytes: 2 * ONE_EVENT,
    ..ExportLimitsV1::SERVED
};

/// The served limits with each volume of one data member.
const ONE_MEMBER: ExportLimitsV1 = ExportLimitsV1 {
    data_members: 1,
    ..ExportLimitsV1::SERVED
};

/// One `events` member: its Timeline, first sequence, head, rows and bytes.
type PartV1 = (TimelineId, u64, u64, usize, usize);

/// A root of `actor` with `events` Events, whose ID is `id`.
fn root_at(host: &mut ErasureExecutionHostV1, actor: EntityId, id: u128, events: u8) -> TimelineId {
    let root = host
        .command_sender()
        .must()
        .create_owned_root_with_id(TimelineId::from_ulid(Ulid(id)), "t", actor)
        .must()
        .id();
    for byte in 0..events {
        append_export_event(host, root, actor, "note", vec![byte]);
    }
    root
}

/// The request of `actor` under `key` that continues `previous`.
fn follow_on(
    actor: EntityId,
    key: &str,
    include: ExportIncludeV1,
    previous: EventId,
) -> ExportCommitV1 {
    ExportCommitV1 {
        continue_from: Some(previous),
        ..fresh_export_commit(actor, key, include)
    }
}

/// The export `commit` admits under `limits`.
fn admitted(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    limits: ExportLimitsV1,
) -> AdmittedExportV1 {
    export_ok(admit_export(host, commit, &export_admission_of(limits))).must()
}

/// The `events` members of the export, in member order.
fn parts(host: &mut ErasureExecutionHostV1, actor: EntityId, export_id: EventId) -> Vec<PartV1> {
    let page = export_ok(read_export_page(host, actor, export_id, None)).must();
    (1..page.member_count)
        .map(|index| {
            let bytes = export_ok(member_bytes_of(host, actor, export_id, index)).must();
            let member = decode_export_events_member_v1(&bytes, actor)
                .map_err(|error| error.to_string())
                .must();
            (
                member.timeline_id,
                member.first_local_seq,
                member.local_head,
                member.rows.len(),
                bytes.len(),
            )
        })
        .collect()
}

/// `parts` without their byte lengths.
fn rows(parts: &[PartV1]) -> Vec<(TimelineId, u64, u64, usize)> {
    parts
        .iter()
        .map(|&(timeline, first, head, rows, _)| (timeline, first, head, rows))
        .collect()
}

/// The position of the part of `timeline_id` that starts at `first`.
const fn position(
    timeline_id: TimelineId,
    first_local_seq: u64,
    local_head: Option<u64>,
) -> ExportPositionV1 {
    ExportPositionV1::Timeline(ExportPartPositionV1 {
        timeline_id,
        first_local_seq,
        local_head,
    })
}

/// A Timeline is split at the read bytes and at the encoded bytes of a part,
/// each part reaching its bound exactly, and the parts hold the rows 1 to the
/// head in order, on both stores.
#[test]
fn a_timeline_is_split_at_each_bound_of_a_part_on_both_stores() {
    for sqlite in [false, true] {
        let directory = tempfile::tempdir().must();
        let mut host = if sqlite {
            sqlite_export_host(&directory)
        } else {
            export_host()
        };
        let actor = EntityId::new();
        let root = owned_root(&mut host, actor, 6);
        let pairs = [(root, 1, 6, 2), (root, 3, 6, 2), (root, 5, 6, 2)];
        let single: Vec<_> = (1..=6).map(|first| (root, first, 6, 1)).collect();

        let commit = fresh_export_commit(actor, "k-1", EVENTS);
        let exact = admitted(&mut host, &commit, TWO_EVENT_PARTS);
        assert_eq!(exact.claim.timelines[0].later_parts, [3, 5]);
        assert_eq!(exact.claim.series.next, None);
        let split = parts(&mut host, actor, exact.export_id);
        assert_eq!(rows(&split), pairs);
        let two_rows = split[0].4;

        let under = ExportLimitsV1 {
            part_read_bytes: 2 * ONE_EVENT - 1,
            ..ExportLimitsV1::SERVED
        };
        let commit = fresh_export_commit(actor, "k-2", EVENTS);
        let under = admitted(&mut host, &commit, under);
        assert_eq!(rows(&parts(&mut host, actor, under.export_id)), single);

        for (key, part_bytes, expected) in [
            ("k-3", two_rows, pairs.to_vec()),
            ("k-4", two_rows - 1, single),
        ] {
            let limits = ExportLimitsV1 {
                part_bytes,
                ..ExportLimitsV1::SERVED
            };
            let commit = fresh_export_commit(actor, key, EVENTS);
            let export = admitted(&mut host, &commit, limits);
            let split = parts(&mut host, actor, export.export_id);
            assert_eq!(rows(&split), expected, "{key}");
            assert!(split.iter().all(|part| part.4 <= part_bytes), "{key}");
        }
    }
}

/// The bytes of a part are counted across the read calls that fill it.
#[test]
fn a_part_that_spans_read_calls_is_split_at_its_bound() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 0);
    for byte in [1; 600] {
        append_export_event(&mut host, root, actor, "note", vec![byte]);
    }
    let limits = ExportLimitsV1 {
        part_read_bytes: 300 * ONE_EVENT,
        ..ExportLimitsV1::SERVED
    };
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let export = admitted(&mut host, &commit, limits);
    assert_eq!(export.claim.timelines[0].later_parts, [301]);
    assert_eq!(
        rows(&parts(&mut host, actor, export.export_id)),
        [(root, 1, 600, 300), (root, 301, 600, 300)]
    );
}

/// The results root is split like any other Timeline, and a volume cuts it
/// between two of its parts.
#[test]
fn the_results_root_is_split_into_parts_and_cut_between_them() {
    let include = ExportIncludeV1 {
        events: false,
        revisions: false,
        ensemble: true,
    };
    let mut host = export_host();
    let actor = EntityId::new();
    let root = recorded_results_root(&mut host, actor);
    for byte in [1; 6] {
        append_export_event(&mut host, root, actor, "note", vec![byte]);
    }
    let limits = ExportLimitsV1 {
        data_members: 2,
        ..TWO_EVENT_PARTS
    };
    let commit = fresh_export_commit(actor, "k-1", include);
    let first = admitted(&mut host, &commit, limits);
    assert_eq!(first.claim.timelines[0].later_parts, [3]);
    assert_eq!(
        first.claim.series.next,
        Some(ExportPositionV1::Root(ExportPartPositionV1 {
            timeline_id: root,
            first_local_seq: 5,
            local_head: Some(6),
        }))
    );
    let commit = follow_on(actor, "k-2", include, first.export_id);
    let second = admitted(&mut host, &commit, limits);
    assert_eq!(second.claim.series.next, None);
    let bytes = export_ok(member_bytes_of(&mut host, actor, second.export_id, 1)).must();
    let member = decode_export_ensemble_member_v1(&bytes, actor)
        .map_err(|error| error.to_string())
        .must();
    assert_eq!(
        (member.first_local_seq, member.local_head, member.rows.len()),
        (5, 6, 2)
    );
}

/// Each bound of a volume ends it before the first Timeline that passes it,
/// and the next volume starts there.
#[test]
fn each_bound_of_a_volume_ends_it_before_the_next_timeline() {
    let mut probe = export_host();
    let actor = EntityId::new();
    root_at(&mut probe, actor, 1, 1);
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let export = admitted(&mut probe, &commit, ExportLimitsV1::SERVED);
    let one = parts(&mut probe, actor, export.export_id)[0].4;
    let served = ExportLimitsV1::SERVED;
    for limits in [
        ExportLimitsV1 {
            data_members: 2,
            ..served
        },
        ExportLimitsV1 {
            read_bytes: 2 * ONE_EVENT,
            ..served
        },
        ExportLimitsV1 {
            bytes: 2 * one,
            ..served
        },
    ] {
        let mut host = export_host();
        let [a, b, c] = [1, 2, 3].map(|id| root_at(&mut host, actor, id, 1));
        let commit = fresh_export_commit(actor, "k-1", EVENTS);
        let first = admitted(&mut host, &commit, limits);
        assert_eq!(
            first.claim.timelines,
            [
                pinned_export_timeline(a, 1, true),
                pinned_export_timeline(b, 1, true)
            ]
        );
        let next = position(c, 1, None);
        assert_eq!(
            first.claim.series,
            ExportSeriesV1 {
                next: Some(next),
                ..ExportSeriesV1::first_volume(None)
            }
        );
        let commit = follow_on(actor, "k-2", EVENTS, first.export_id);
        let second = admitted(&mut host, &commit, limits);
        assert_eq!(second.claim.timelines, [pinned_export_timeline(c, 1, true)]);
        assert_eq!(
            second.claim.series,
            ExportSeriesV1 {
                series_id: Some(first.export_id),
                volume: 2,
                previous_export_id: Some(first.export_id),
                start: Some(next),
                next: None,
            }
        );
    }
}

/// An empty Timeline is a part of 46 bytes, which may pass the byte bound.
#[test]
fn an_empty_timeline_past_the_byte_bound_starts_the_next_volume() {
    let mut host = export_host();
    let actor = EntityId::new();
    let [a, b] = [1, 2].map(|id| root_at(&mut host, actor, id, 0));
    let limits = ExportLimitsV1 {
        bytes: 46,
        ..ExportLimitsV1::SERVED
    };
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let first = admitted(&mut host, &commit, limits);
    assert_eq!(first.claim.timelines, [pinned_export_timeline(a, 0, true)]);
    assert_eq!(first.claim.series.next, Some(position(b, 1, None)));
}

/// A volume whose first item passes a bound is cut between two of its parts,
/// and the next volume goes on at the next row.
#[test]
fn a_first_timeline_larger_than_a_volume_is_cut_between_parts() {
    let by_read = ExportLimitsV1 {
        read_bytes: 2 * ONE_EVENT,
        ..ExportLimitsV1::SERVED
    };
    let by_members = ExportLimitsV1 {
        data_members: 2,
        ..TWO_EVENT_PARTS
    };
    for (limits, events, cut) in [(by_read, 3, 3), (by_members, 6, 5)] {
        let mut host = export_host();
        let actor = EntityId::new();
        let root = owned_root(&mut host, actor, events);
        let head = u64::from(events);
        let commit = fresh_export_commit(actor, "k-1", EVENTS);
        let first = admitted(&mut host, &commit, limits);
        assert_eq!(
            first.claim.series.next,
            Some(position(root, cut, Some(head)))
        );
        let commit = follow_on(actor, "k-2", EVENTS, first.export_id);
        let second = admitted(&mut host, &commit, limits);
        assert_eq!(second.claim.series.next, None);
        assert_eq!(second.claim.timelines[0].local_head, head);
        let rest = parts(&mut host, actor, second.export_id);
        let count = usize::try_from(head - cut + 1).must();
        assert_eq!(rows(&rest), [(root, cut, head, count)]);
    }
}

/// A later Timeline that does not fit is left out whole, with the parts built
/// of it, though they would have fitted.
#[test]
fn a_later_timeline_that_does_not_fit_is_left_out_whole() {
    let mut host = export_host();
    let actor = EntityId::new();
    let a = root_at(&mut host, actor, 1, 1);
    let b = root_at(&mut host, actor, 2, 6);
    let limits = ExportLimitsV1 {
        data_members: 3,
        ..TWO_EVENT_PARTS
    };
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let first = admitted(&mut host, &commit, limits);
    assert_eq!(first.claim.timelines, [pinned_export_timeline(a, 1, true)]);
    assert_eq!(first.claim.series.next, Some(position(b, 1, None)));
    let commit = follow_on(actor, "k-2", EVENTS, first.export_id);
    let second = admitted(&mut host, &commit, limits);
    assert_eq!(second.claim.timelines[0].later_parts, [3, 5]);
    assert_eq!(second.claim.series.next, None);
}

/// The epochs of a Timeline that is left out are not claimed by its volume,
/// and a volume of one epoch is cut inside the Timeline it starts with.
#[test]
fn the_epoch_bound_drops_a_later_timeline_and_cuts_a_first_one() {
    let mut host = export_host();
    let actor = EntityId::new();
    let a = root_at(&mut host, actor, 1, 1);
    let b = root_at(&mut host, actor, 2, 1);
    let mut host = migrate_export_host(host);
    append_export_event(&mut host, b, actor, "note", vec![1]);
    let limits = ExportLimitsV1 {
        mode_profiles: 1,
        ..ExportLimitsV1::SERVED
    };
    let epochs = |export: &AdmittedExportV1| -> Vec<u64> {
        export
            .claim
            .produced_under_epochs
            .iter()
            .map(|epoch| epoch.get())
            .collect()
    };
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let first = admitted(&mut host, &commit, limits);
    assert_eq!(first.claim.timelines, [pinned_export_timeline(a, 1, true)]);
    assert_eq!(first.claim.series.next, Some(position(b, 1, None)));
    assert_eq!(epochs(&first), [1]);
    let commit = follow_on(actor, "k-2", EVENTS, first.export_id);
    let second = admitted(&mut host, &commit, limits);
    assert_eq!(second.claim.series.next, Some(position(b, 2, Some(2))));
    assert_eq!(epochs(&second), [1]);
    let commit = follow_on(actor, "k-3", EVENTS, second.export_id);
    let third = admitted(&mut host, &commit, limits);
    assert_eq!(third.claim.series.next, None);
    assert_eq!(epochs(&third), [2]);
}

/// A later Timeline is dropped after its epoch was read: the volume claims
/// only the epochs of what it holds.
#[test]
fn the_epochs_of_a_dropped_timeline_are_not_claimed() {
    let mut host = export_host();
    let actor = EntityId::new();
    let a = root_at(&mut host, actor, 1, 1);
    let b = root_at(&mut host, actor, 2, 0);
    let mut host = migrate_export_host(host);
    for byte in [1, 2] {
        append_export_event(&mut host, b, actor, "note", vec![byte]);
    }
    let limits = ExportLimitsV1 {
        read_bytes: 2 * ONE_EVENT,
        ..ExportLimitsV1::SERVED
    };
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let first = admitted(&mut host, &commit, limits);
    assert_eq!(first.claim.timelines, [pinned_export_timeline(a, 1, true)]);
    assert_eq!(first.claim.series.next, Some(position(b, 1, None)));
    assert_eq!(claimed_epochs(&first), [1]);
}

/// The head of a row list is part of its part: the 24th row makes it one byte
/// longer, so a bound one byte short of 24 rows takes 23.
#[test]
fn the_head_of_the_row_list_counts_towards_a_part() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 24);
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let whole = admitted(&mut host, &commit, ExportLimitsV1::SERVED);
    let limits = ExportLimitsV1 {
        part_bytes: parts(&mut host, actor, whole.export_id)[0].4 - 1,
        ..ExportLimitsV1::SERVED
    };
    let commit = fresh_export_commit(actor, "k-2", EVENTS);
    let cut = admitted(&mut host, &commit, limits);
    assert_eq!(
        rows(&parts(&mut host, actor, cut.export_id)),
        [(root, 1, 24, 23), (root, 24, 24, 1)]
    );
}

/// A claim's build does not know the row count of a part it starts, and
/// hashes the part once it is written: the digest is the one of the bytes a
/// read serves.
#[test]
fn a_split_part_of_a_claim_has_the_digest_of_the_bytes_a_read_serves() {
    let mut host = export_host();
    let actor = EntityId::new();
    owned_root(&mut host, actor, 4);
    let admission = export_admission_of(TWO_EVENT_PARTS);
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let new = built(&mut host, &commit, &admission);
    let claimed: Vec<_> = new
        .build
        .members()
        .iter()
        .map(|member| member.row.content.map(|content| content.digest))
        .collect();
    let now = Instant::now();
    let export = export_ok(finish_new_export(&mut host, &commit, &admission, new, now)).must();
    let served: Vec<_> = [1, 2]
        .map(|index| member_bytes_of(&mut host, actor, export.export_id, index))
        .into_iter()
        .map(|read| Some(export_member_digest_v1(&export_ok(read).must())))
        .collect();
    assert_eq!(claimed, served);
}

/// The pin step lists at most one more item than a volume takes, so a cut
/// that the Events fill pins no results root.
#[test]
fn a_full_cut_pins_no_results_root() {
    let include = ExportIncludeV1 {
        events: true,
        revisions: false,
        ensemble: true,
    };
    for (data_members, listed) in [(1, 2), (2, 3)] {
        let mut host = export_host();
        let actor = EntityId::new();
        root_at(&mut host, actor, 1, 1);
        root_at(&mut host, actor, 2, 1);
        let results = recorded_results_root(&mut host, actor);
        seed_records(&mut host, results);
        let admission = export_admission_of(ExportLimitsV1 {
            data_members,
            ..ExportLimitsV1::SERVED
        });
        let commit = fresh_export_commit(actor, "k-1", include);
        let pinned = pin_new_export(&mut host, &commit, &admission, Instant::now());
        let items = match export_ok(pinned).must() {
            ExportPinV1::Build(new) => new.build.items().len(),
            ExportPinV1::Retried(_) => 0,
        };
        assert_eq!(items, listed);
    }
}

/// A volume ends before a revision that does not fit; a first revision that
/// does not fit is the internal-failure arm.
#[test]
fn a_volume_ends_before_a_revision_that_does_not_fit() {
    let by_members = ONE_MEMBER;
    let by_read = ExportLimitsV1 {
        read_bytes: ONE_EVENT,
        ..ExportLimitsV1::SERVED
    };
    for limits in [by_members, by_read] {
        let mut host = export_host();
        let actor = EntityId::new();
        owned_root(&mut host, actor, 1);
        stored_revision(&mut host, GatewayRevisionKindV1::Preference, actor);
        let commit = fresh_export_commit(actor, "k-1", BOTH);
        let first = admitted(&mut host, &commit, limits);
        assert!(first.claim.revisions.is_empty());
        let commit = follow_on(actor, "k-2", BOTH, first.export_id);
        let second = admitted(&mut host, &commit, ExportLimitsV1::SERVED);
        assert!(second.claim.timelines.is_empty());
        let key = second.claim.revisions[0].key;
        assert_eq!(
            first.claim.series.next,
            Some(ExportPositionV1::Revision(key))
        );
    }
    let mut host = export_host();
    let actor = EntityId::new();
    stored_revision(&mut host, GatewayRevisionKindV1::Preference, actor);
    let tiny = export_admission_of(ExportLimitsV1 {
        bytes: 1,
        ..ExportLimitsV1::SERVED
    });
    let commit = fresh_export_commit(actor, "k-1", REVISIONS_ONLY);
    assert_eq!(
        refusal_text(admit_export(&mut host, &commit, &tiny)),
        "Internal"
    );
}

/// A volume that starts at a revision lists none of the earlier ones, and one
/// that starts at the results root lists no revision.
#[test]
fn a_later_volume_lists_no_revision_before_its_start() {
    let include = ExportIncludeV1 {
        events: true,
        revisions: true,
        ensemble: true,
    };
    let kind = GatewayRevisionKindV1::Preference;
    let mut host = export_host();
    let actor = EntityId::new();
    owned_root(&mut host, actor, 1);
    let results = recorded_results_root(&mut host, actor);
    append_export_event(&mut host, results, actor, "note", vec![1]);
    let mut keys = [(); 2].map(|()| {
        let revision = stored_revision(&mut host, kind, actor);
        GatewayRevisionKeyV1::new(kind, revision.id.to_bytes(), revision.revision)
    });
    keys.sort();
    let [early, late] = keys;
    let at_root = ExportPositionV1::Root(ExportPartPositionV1 {
        timeline_id: results,
        first_local_seq: 1,
        local_head: None,
    });
    let mut commit = fresh_export_commit(actor, "k-1", include);
    for (key, listed, next) in [
        ("k-2", Vec::new(), Some(ExportPositionV1::Revision(early))),
        ("k-3", vec![early], Some(ExportPositionV1::Revision(late))),
        ("k-4", vec![late], Some(at_root)),
        ("k-5", Vec::new(), None),
    ] {
        let volume = admitted(&mut host, &commit, ONE_MEMBER);
        let revisions: Vec<_> = volume
            .claim
            .revisions
            .iter()
            .map(|revision| revision.key)
            .collect();
        assert_eq!((revisions, volume.claim.series.next), (listed, next));
        commit = follow_on(actor, key, include, volume.export_id);
    }
}

/// A later volume lists from its start position: a Fork whose parent sorts
/// before it is listed, and so is what was added after volume 1.
#[test]
fn a_later_volume_lists_forks_of_earlier_timelines_and_new_items() {
    let mut host = export_host();
    let actor = EntityId::new();
    let a = root_at(&mut host, actor, 1, 1);
    let b = root_at(&mut host, actor, 2, 1);
    let fork = host
        .command_sender()
        .must()
        .fork_timeline(a, Seq::from_u64(1), "f")
        .must()
        .id();
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let first = admitted(&mut host, &commit, ONE_MEMBER);
    assert_eq!(first.claim.series.next, Some(position(b, 1, None)));
    let added = root_at(&mut host, actor, 3, 1);
    append_export_event(&mut host, a, actor, "note", vec![1]);
    append_export_event(&mut host, b, actor, "note", vec![1]);
    let commit = follow_on(actor, "k-2", EVENTS, first.export_id);
    let second = admitted(&mut host, &commit, ExportLimitsV1::SERVED);
    assert_eq!(
        second.claim.timelines,
        [
            pinned_export_timeline(b, 2, true),
            pinned_export_timeline(added, 1, true),
            pinned_export_timeline(fork, 0, true),
        ]
    );
}

/// The pin step and the build steps of `commit`.
fn built(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    admission: &ExportAdmissionV1,
) -> NewExportV1 {
    let pinned = export_ok(pin_new_export(host, commit, admission, Instant::now())).must();
    let mut new = match pinned {
        ExportPinV1::Build(new) => Some(*new),
        ExportPinV1::Retried(_) => None,
    }
    .ok_or("a fresh request builds")
    .must();
    while !export_ok(new.build.step(host)).must() {
        new.build.hash_parts();
    }
    new.build.hash_parts();
    new
}

/// A predecessor is checked at the pin and again at the final step, and an
/// exact retry answers the committed volume.
#[test]
fn a_follow_on_is_admitted_once_for_a_volume_that_has_more() {
    let mut host = export_host();
    let actor = EntityId::new();
    let [_, b] = [1, 2].map(|id| root_at(&mut host, actor, id, 1));
    let admission = export_admission_of(ONE_MEMBER);
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let first = export_ok(admit_export(&mut host, &commit, &admission)).must();
    let previous = first.export_id;
    let refused = |host: &mut ErasureExecutionHostV1, commit: ExportCommitV1| {
        refusal_text(admit_export(host, &commit, &admission))
    };

    for commit in [
        follow_on(actor, "k-2", EVENTS, EventId::new()),
        follow_on(EntityId::new(), "k-2", EVENTS, previous),
        ExportCommitV1 {
            principal_id: [8; 16],
            ..follow_on(actor, "k-2", EVENTS, previous)
        },
    ] {
        assert_eq!(refused(&mut host, commit), "NotFound");
    }
    let other = follow_on(actor, "k-2", BOTH, previous);
    assert_eq!(refused(&mut host, other), "InvalidContinuation");

    let kept = follow_on(actor, "k-2", EVENTS, previous);
    let late = follow_on(actor, "k-3", EVENTS, previous);
    let kept_new = built(&mut host, &kept, &admission);
    let again = built(&mut host, &kept, &admission);
    let late_new = built(&mut host, &late, &admission);
    let now = Instant::now();
    let second = export_ok(finish_new_export(
        &mut host, &kept, &admission, kept_new, now,
    ))
    .must();
    assert_eq!(second.claim.timelines, [pinned_export_timeline(b, 1, true)]);
    assert_eq!(
        export_ok(finish_new_export(&mut host, &kept, &admission, again, now)).must(),
        second
    );
    let lost = finish_new_export(&mut host, &late, &admission, late_new, now);
    assert_eq!(refusal_text(lost), "IdempotencyConflict");
    assert_eq!(
        export_ok(admit_export(&mut host, &kept, &admission)).must(),
        second
    );
    assert_eq!(refused(&mut host, late), "IdempotencyConflict");

    let past = follow_on(actor, "k-4", EVENTS, second.export_id);
    assert_eq!(refused(&mut host, past), "InvalidContinuation");
    let first_of_series = fresh_export_commit(actor, "k-2", EVENTS);
    assert_eq!(refused(&mut host, first_of_series), "IdempotencyConflict");
    let follow_of_first = follow_on(actor, "k-1", EVENTS, previous);
    assert_eq!(refused(&mut host, follow_of_first), "IdempotencyConflict");

    let events = exports_events(&mut host).must();
    let types: Vec<_> = events
        .iter()
        .map(|event| event.event_type.as_str())
        .collect();
    assert_eq!(
        types,
        [
            SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1,
            SUBJECT_EXPORT_VOLUME_EVENT_TYPE_V1
        ]
    );
    assert_eq!(
        events[1].correlation_id,
        Some(export_successor_correlation_v1(previous))
    );
}

/// The quota and the ceiling count series, so neither stops a later volume.
#[test]
fn a_later_volume_is_not_counted_against_the_quota_or_the_ceiling() {
    let mut host = export_host();
    let actor = EntityId::new();
    for id in [1, 2] {
        root_at(&mut host, actor, id, 1);
    }
    let limits = ExportLimitsV1 {
        exports: 1,
        per_minute: 1,
        ..ONE_MEMBER
    };
    let admission = export_admission_of(limits);
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let first = export_ok(admit_export(&mut host, &commit, &admission)).must();
    let fresh = fresh_export_commit(actor, "k-2", EVENTS);
    assert!(refusal_text(admit_export(&mut host, &fresh, &admission)).starts_with("QuotaExceeded"));
    let commit = follow_on(actor, "k-3", EVENTS, first.export_id);
    export_ok(admit_export(&mut host, &commit, &admission)).must();
    let full = export_admission_of(limits);
    assert_eq!(
        refusal_text(admit_export(&mut host, &fresh, &full)),
        "StoreFull"
    );
}

/// A Timeline that is frozen between two volumes is listed without bytes, to
/// the head the series reads it to.
#[test]
fn a_split_timeline_frozen_between_volumes_is_listed_to_its_head() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 3);
    let limits = ExportLimitsV1 {
        read_bytes: 2 * ONE_EVENT,
        ..ExportLimitsV1::SERVED
    };
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let first = admitted(&mut host, &commit, limits);
    host.freeze_timeline_for_test(root);
    let commit = follow_on(actor, "k-2", EVENTS, first.export_id);
    let second = admitted(&mut host, &commit, limits);
    assert_eq!(
        second.claim.timelines,
        [pinned_export_timeline(root, 3, false)]
    );
    assert_eq!(second.claim.series.next, None);
    let page = export_ok(read_export_page(&mut host, actor, second.export_id, None)).must();
    assert_eq!(page.member_count, 2);
    assert_eq!(page.members[1].content, None);
}

/// A freeze after creation keeps the parts of a split Timeline: their number,
/// indexes and references.
#[test]
fn a_frozen_split_timeline_keeps_its_parts() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 6);
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let export = admitted(&mut host, &commit, TWO_EVENT_PARTS);
    let before = export_ok(read_export_page(&mut host, actor, export.export_id, None)).must();
    host.freeze_timeline_for_test(root);
    let after = export_ok(read_export_page(&mut host, actor, export.export_id, None)).must();
    assert_eq!((before.member_count, after.member_count), (4, 4));
    let listed = |page: &SubjectExportPageV1| {
        page.members
            .iter()
            .map(|member| (member.index, member.member_ref))
            .collect::<Vec<_>>()
    };
    assert_eq!(listed(&before), listed(&after));
    assert!(after.members[1..]
        .iter()
        .all(|member| member.content.is_none()));
}

/// A results root that is no longer current when the series reaches it is
/// listed without bytes.
#[test]
fn a_results_root_closed_before_its_volume_is_listed_unavailable() {
    let include = ExportIncludeV1 {
        events: true,
        revisions: false,
        ensemble: true,
    };
    let mut host = export_host();
    let actor = EntityId::new();
    host.assign_test_person_key(actor).must();
    let root = root_at(&mut host, actor, 1, 1);
    let old = recorded_results_root(&mut host, actor);
    seed_records(&mut host, old);
    let commit = fresh_export_commit(actor, "k-1", include);
    let first = admitted(&mut host, &commit, ONE_MEMBER);
    assert_eq!(
        first.claim.series.next,
        Some(ExportPositionV1::Root(ExportPartPositionV1 {
            timeline_id: old,
            first_local_seq: 1,
            local_head: None,
        }))
    );
    host.freeze_timeline_for_test(root);
    host.freeze_timeline_for_test(old);
    host.destroy_test_person_key(actor).must();
    host.renew_test_person_key(actor).must();
    host.command_sender()
        .must()
        .create_owned_root_with_id(
            actor_results_root(actor.inner(), 2),
            "counterfactual-results",
            actor,
        )
        .must();
    let commit = follow_on(actor, "k-2", include, first.export_id);
    let second = admitted(&mut host, &commit, ONE_MEMBER);
    assert_eq!(
        second.claim.timelines,
        [pinned_export_timeline(old, 0, false)]
    );
    assert_eq!(second.claim.series.next, None);
}

/// The epochs the claim of `export` stores.
fn claimed_epochs(export: &AdmittedExportV1) -> Vec<u64> {
    export
        .claim
        .produced_under_epochs
        .iter()
        .map(|epoch| epoch.get())
        .collect()
}

/// A row that passes a bound of an empty part ends the build at once, not in
/// empty parts.
#[test]
fn a_row_that_fits_no_part_is_the_internal_failure() {
    let served = ExportLimitsV1::SERVED;
    for limits in [
        ExportLimitsV1 {
            part_read_bytes: ONE_EVENT - 1,
            data_members: 2,
            ..served
        },
        ExportLimitsV1 {
            part_bytes: 1,
            data_members: 2,
            ..served
        },
    ] {
        let mut host = export_host();
        let actor = EntityId::new();
        owned_root(&mut host, actor, 1);
        let commit = fresh_export_commit(actor, "k-1", EVENTS);
        let refused = admit_export(&mut host, &commit, &export_admission_of(limits));
        assert_eq!(refusal_text(refused), "Internal");
    }
}

/// The epoch changes just after a size cut inside one read call: the volume
/// that ends there lists no epoch of the later rows and holds no empty part,
/// and the next one lists none of the earlier rows.
#[test]
fn an_epoch_change_after_a_size_cut_is_listed_only_by_the_next_volume() {
    let by_epochs = ExportLimitsV1 {
        mode_profiles: 1,
        ..TWO_EVENT_PARTS
    };
    let by_read = ExportLimitsV1 {
        read_bytes: 2 * ONE_EVENT,
        ..TWO_EVENT_PARTS
    };
    for limits in [by_epochs, by_read] {
        let mut host = export_host();
        let actor = EntityId::new();
        let root = owned_root(&mut host, actor, 2);
        let mut host = migrate_export_host(host);
        for byte in [2, 3] {
            append_export_event(&mut host, root, actor, "note", vec![byte]);
        }
        let commit = fresh_export_commit(actor, "k-1", EVENTS);
        let first = admitted(&mut host, &commit, limits);
        assert_eq!(first.claim.series.next, Some(position(root, 3, Some(4))));
        assert_eq!(claimed_epochs(&first), [1]);
        assert_eq!(
            rows(&parts(&mut host, actor, first.export_id)),
            [(root, 1, 4, 2)]
        );
        let commit = follow_on(actor, "k-2", EVENTS, first.export_id);
        let second = admitted(&mut host, &commit, limits);
        assert_eq!(second.claim.series.next, None);
        assert_eq!(claimed_epochs(&second), [2]);
        assert_eq!(
            rows(&parts(&mut host, actor, second.export_id)),
            [(root, 3, 4, 2)]
        );
    }
}

/// A revision of one epoch more than the volume may hold ends it before the
/// revision.
#[test]
fn a_revision_past_the_epoch_bound_ends_the_volume_before_it() {
    let mut host = export_host();
    let actor = EntityId::new();
    owned_root(&mut host, actor, 1);
    let mut host = migrate_export_host(host);
    stored_revision(&mut host, GatewayRevisionKindV1::Preference, actor);
    let limits = ExportLimitsV1 {
        mode_profiles: 1,
        ..ExportLimitsV1::SERVED
    };
    let commit = fresh_export_commit(actor, "k-1", BOTH);
    let first = admitted(&mut host, &commit, limits);
    assert!(first.claim.revisions.is_empty());
    assert_eq!(claimed_epochs(&first), [1]);
    let commit = follow_on(actor, "k-2", BOTH, first.export_id);
    let second = admitted(&mut host, &commit, limits);
    let key = second.claim.revisions[0].key;
    assert_eq!(
        first.claim.series.next,
        Some(ExportPositionV1::Revision(key))
    );
    assert_eq!(claimed_epochs(&second), [2]);
    assert_eq!(second.claim.series.next, None);
}

/// A follow-on request decided under a newer consent is admitted, and its
/// claim records that consent.
#[test]
fn a_follow_on_under_a_new_consent_records_it() {
    let mut host = export_host();
    let actor = EntityId::new();
    for id in [1, 2, 3] {
        root_at(&mut host, actor, id, 1);
    }
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let first = admitted(&mut host, &commit, ONE_MEMBER);
    let commit = follow_on(actor, "k-2", EVENTS, first.export_id);
    let second = admitted(&mut host, &commit, ONE_MEMBER);
    let commit = follow_on(actor, "k-3", EVENTS, second.export_id)
        .under((EventId::from_ulid(Ulid::from_bytes([7; 16])), [8; 32]));
    let third = admitted(&mut host, &commit, ONE_MEMBER);
    assert_eq!(second.claim.consent_digest, [6; 32]);
    assert_eq!(third.claim.consent_digest, [8; 32]);
    assert_eq!(third.claim.series.volume, 3);
}

/// What one volume holds that does not depend on its export ID: its pinned
/// Timelines, its positions and the bytes of its data members.
type VolumeV1 = (String, Option<ExportPositionV1>, Vec<Vec<u8>>);

/// Every volume of the series of `actor` under `limits`.
fn whole_series(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    limits: ExportLimitsV1,
) -> Vec<VolumeV1> {
    let mut volumes = Vec::new();
    let mut commit = fresh_export_commit(actor, "k-0", EVENTS);
    loop {
        let export = admitted(host, &commit, limits);
        let page = export_ok(read_export_page(host, actor, export.export_id, None)).must();
        let members = (1..page.member_count)
            .map(|index| export_ok(member_bytes_of(host, actor, export.export_id, index)).must())
            .collect();
        let next = export.claim.series.next;
        volumes.push((format!("{:?}", export.claim.timelines), next, members));
        if next.is_none() {
            return volumes;
        }
        let key = format!("k-{}", volumes.len());
        commit = follow_on(actor, &key, EVENTS, export.export_id);
    }
}

/// The two stores cut a series at the same places into the same bytes. The
/// rows are withheld ones, which hold no generated ID or time.
#[test]
fn both_stores_make_the_same_series() {
    let directory = tempfile::tempdir().must();
    let actor = EntityId::new();
    let other = EntityId::new();
    let limits = ExportLimitsV1 {
        data_members: 2,
        ..TWO_EVENT_PARTS
    };
    let [memory, sqlite] = [export_host(), sqlite_export_host(&directory)].map(|mut host| {
        for (id, events) in [(1, 7_u8), (2, 0), (3, 3)] {
            let root = root_at(&mut host, actor, id, 0);
            for byte in 0..events {
                append_export_event(&mut host, root, other, "note", vec![byte]);
            }
        }
        whole_series(&mut host, actor, limits)
    });
    assert_eq!(memory.len(), 4);
    assert_eq!(memory, sqlite);
}

/// A revision the volume left out is no longer pinned, so erasing it before
/// the final step does not stop the volume.
#[test]
fn a_revision_the_volume_left_out_is_no_longer_pinned() {
    let kind = GatewayRevisionKindV1::Preference;
    let mut host = export_host();
    let actor = EntityId::new();
    owned_root(&mut host, actor, 1);
    let mut stored = [(); 2].map(|()| stored_revision(&mut host, kind, actor));
    stored.sort_by_key(|revision| revision.id);
    let [taken, left] = stored.map(|revision| {
        let key = GatewayRevisionKeyV1::new(kind, revision.id.to_bytes(), revision.revision);
        (revision, key)
    });
    let admission = export_admission_of(ExportLimitsV1 {
        data_members: 2,
        ..ExportLimitsV1::SERVED
    });
    let commit = fresh_export_commit(actor, "k-1", BOTH);
    let new = built(&mut host, &commit, &admission);
    erase(&mut host, kind, &left.0).must();
    let now = Instant::now();
    let export = export_ok(finish_new_export(&mut host, &commit, &admission, new, now)).must();
    assert_eq!(export.claim.revisions.len(), 1);
    assert_eq!(export.claim.revisions[0].key, taken.1);
    assert_eq!(
        export.claim.series.next,
        Some(ExportPositionV1::Revision(left.1))
    );
}

/// A part longer than a member may be is the internal failure, wherever the
/// build ends it: at the end of its Timeline, before the next part and where
/// the volume ends.
#[test]
fn a_part_past_the_member_bound_is_the_internal_failure() {
    const PAYLOAD: usize = 256 * 1024;
    // The payload, the type `note` and 64.
    const EVENT: u64 = 256 * 1024 + 4 + 64;
    let unbounded = ExportLimitsV1 {
        bytes: usize::MAX,
        read_bytes: u64::MAX,
        part_bytes: usize::MAX,
        part_read_bytes: u64::MAX,
        ..ExportLimitsV1::SERVED
    };
    for limits in [
        unbounded,
        ExportLimitsV1 {
            part_read_bytes: 33 * EVENT,
            ..unbounded
        },
        ExportLimitsV1 {
            read_bytes: 33 * EVENT,
            ..unbounded
        },
    ] {
        let mut host = export_host();
        let actor = EntityId::new();
        let root = owned_root(&mut host, actor, 0);
        for _ in 0..34 {
            append_export_event(&mut host, root, actor, "note", vec![1; PAYLOAD]);
        }
        let refused = commit_subject_export(
            &mut host,
            &fresh_export_commit(actor, "k-1", EVENTS),
            &export_admission_of(limits),
            Instant::now() + Duration::from_hours(1),
        );
        assert_eq!(refusal_text(refused), "Internal");
    }
}

/// Run `statements` on the store in `directory`, beside its host.
fn damage(directory: &tempfile::TempDir, statements: &str) {
    rusqlite::Connection::open(export_store_path(directory))
        .and_then(|connection| connection.execute_batch(statements))
        .must();
}

/// The number of claims the store in `directory` holds.
fn claim_count(directory: &tempfile::TempDir) -> i64 {
    rusqlite::Connection::open(export_store_path(directory))
        .and_then(|connection| {
            connection.query_row(
                "SELECT COUNT(*) FROM events \
                 WHERE event_type IN ('export.request.v1', 'export.volume.v1')",
                [],
                |row| row.get(0),
            )
        })
        .must()
}

/// A successor that cannot be looked up fails the page read and the
/// follow-on, and neither answers as if there were none.
#[test]
fn a_successor_that_cannot_be_looked_up_is_a_store_failure() {
    let directory = tempfile::tempdir().must();
    let mut host = sqlite_export_host(&directory);
    let actor = EntityId::new();
    for id in [1, 2] {
        root_at(&mut host, actor, id, 1);
    }
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let first = admitted(&mut host, &commit, ONE_MEMBER);
    damage(&directory, "DROP INDEX idx_events_export_successor");
    let page = read_export_page(&mut host, actor, first.export_id, None);
    assert!(refusal_text(page).starts_with("Store("));
    let commit = follow_on(actor, "k-2", EVENTS, first.export_id);
    let refused = admit_export(&mut host, &commit, &export_admission_of(ONE_MEMBER));
    assert!(refusal_text(refused).starts_with("Store("));
    assert_eq!(claim_count(&directory), 1);
}

/// A new series is not admitted while the ceiling cannot be counted.
#[test]
fn a_ceiling_that_cannot_be_counted_admits_no_series() {
    let directory = tempfile::tempdir().must();
    let mut host = sqlite_export_host(&directory);
    let actor = EntityId::new();
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    export_ok(admit_export(&mut host, &commit, &admission)).must();
    damage(&directory, "DROP INDEX idx_events_export_series");
    let commit = fresh_export_commit(actor, "k-2", EVENTS);
    let refused = admit_export(&mut host, &commit, &admission);
    assert!(refusal_text(refused).starts_with("Store("));
    assert_eq!(claim_count(&directory), 1);
}

/// Unreadable key rows leave the results roots unknown, so the final step of
/// a volume, an exact retry and a new series are store failures.
#[test]
fn unreadable_key_rows_stop_every_step_that_needs_a_results_root() {
    let directory = tempfile::tempdir().must();
    let mut host = sqlite_export_host(&directory);
    let actor = EntityId::new();
    let admission = export_admission_of(ExportLimitsV1::SERVED);
    let kept = fresh_export_commit(actor, "k-1", EVENTS);
    export_ok(admit_export(&mut host, &kept, &admission)).must();
    let pending = fresh_export_commit(actor, "k-2", EVENTS);
    let new = built(&mut host, &pending, &admission);
    damage(
        &directory,
        "INSERT INTO resident_records (kind, record_key, record) VALUES (0, x'00', x'00')",
    );
    let now = Instant::now();
    let finished = finish_new_export(&mut host, &pending, &admission, new, now);
    assert!(refusal_text(finished).starts_with("Store("));
    let retried = admit_export(&mut host, &kept, &admission);
    assert!(refusal_text(retried).starts_with("Store("));
    let fresh = fresh_export_commit(actor, "k-3", EVENTS);
    let refused = admit_export(&mut host, &fresh, &admission);
    assert!(refusal_text(refused).starts_with("Store("));
    assert_eq!(claim_count(&directory), 1);
}

/// Revisions that cannot be listed admit no volume.
#[test]
fn revisions_that_cannot_be_listed_are_a_store_failure() {
    let directory = tempfile::tempdir().must();
    let mut host = sqlite_export_host(&directory);
    let actor = EntityId::new();
    damage(&directory, "DROP TABLE gateway_revision_tombstones");
    let commit = fresh_export_commit(actor, "k-1", REVISIONS_ONLY);
    let refused = admit_export(
        &mut host,
        &commit,
        &export_admission_of(ExportLimitsV1::SERVED),
    );
    assert!(refusal_text(refused).starts_with("Store("));
    assert_eq!(claim_count(&directory), 0);
}
