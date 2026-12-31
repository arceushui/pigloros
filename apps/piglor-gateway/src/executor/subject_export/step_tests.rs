//! A stepped export build, with the store changed between its commands.

use std::time::Instant;

use pos_core::{CanonicalBytes, EventDraft, GatewayRevisionKindV1, Kind};
use pos_runtime::{
    decode_export_events_member_v1, PreviewRevisionRefV1, MAX_EXPORT_MEMBER_BYTES_V1,
};

use super::tests::{
    admit_export, admit_geography, export_admission_of, export_host, export_ok, exports_events,
    fresh_export_commit, member_bytes_of, memory_geographic_host, migrate_export_host, owned_root,
    pinned_export_timeline, read_export_page, refusal_text, sqlite_export_host,
    sqlite_geographic_host, stored_revision, MustV1, BOTH, EVENTS, PRINCIPAL, REVISIONS_ONLY,
};
use super::*;
use crate::executor::decision_preview::tests::erase;

/// The answer of a build whose pinned rows changed.
const CHANGED: &str = "Store(ErasureContainmentUnavailable)";
/// More than the Events of one step.
const LARGE: usize = 2_050;

fn served() -> ExportAdmissionV1 {
    export_admission_of(ExportLimitsV1::SERVED)
}

/// A keyed actor's Timeline and one revision on a bound host.
struct StageV1 {
    host: ErasureExecutionHostV1,
    actor: EntityId,
    root: TimelineId,
    revision: PreviewRevisionRefV1,
    _directory: Option<tempfile::TempDir>,
}

fn append_many(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    entity: EntityId,
    count: usize,
) {
    let draft = EventDraft::new(entity, Kind::new("note"), CanonicalBytes::from_vec(vec![1]));
    for chunk in vec![draft; count].chunks(512) {
        host.command_sender().must().append(timeline, chunk).must();
    }
}

fn stage(sqlite: bool, events: usize) -> StageV1 {
    let directory = sqlite.then(|| tempfile::tempdir().must());
    let mut host = directory
        .as_ref()
        .map_or_else(export_host, sqlite_export_host);
    let actor = EntityId::new();
    host.assign_test_person_key(actor).must();
    let root = owned_root(&mut host, actor, 0);
    append_many(&mut host, root, actor, events);
    let revision = stored_revision(&mut host, GatewayRevisionKindV1::Preference, actor);
    StageV1 {
        host,
        actor,
        root,
        revision,
        _directory: directory,
    }
}

/// The pin step of a fresh request.
fn pinned(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    admission: &ExportAdmissionV1,
) -> NewExportV1 {
    let pinned = export_ok(pin_new_export(host, commit, admission, Instant::now())).must();
    let new = match pinned {
        ExportPinV1::Build(new) => Some(*new),
        ExportPinV1::Retried(_) => None,
    };
    new.ok_or("a fresh request builds").must()
}

/// The build steps that are left, then the final step.
fn finish(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    admission: &ExportAdmissionV1,
    mut new: NewExportV1,
) -> ExportResult<AdmittedExportV1> {
    while !new.build.step(host)? {}
    finish_new_export(host, commit, admission, new, Instant::now())
}

/// The rows of the `events` member at `index` of `export_id`.
fn rows_of(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    export_id: EventId,
    index: u64,
) -> usize {
    let bytes = export_ok(member_bytes_of(host, actor, export_id, index)).must();
    decode_export_events_member_v1(&bytes, actor)
        .map_err(|error| error.to_string())
        .must()
        .rows
        .len()
}

#[test]
fn a_build_larger_than_one_step_writes_every_row() {
    for sqlite in [false, true] {
        let mut stage = stage(sqlite, 2 * 2_048 + 4);
        let commit = fresh_export_commit(stage.actor, "k-1", EVENTS);
        let mut new = pinned(&mut stage.host, &commit, &served());
        let mut steps = 1;
        while !export_ok(new.build.step(&mut stage.host)).must() {
            steps += 1;
        }
        assert_eq!(steps, 3);
        let admitted = export_ok(finish(&mut stage.host, &commit, &served(), new)).must();
        assert_eq!(admitted.claim.produced_under_epochs, [NonZeroU64::MIN]);
        assert_eq!(
            rows_of(&mut stage.host, stage.actor, admitted.export_id, 1),
            4_100
        );
    }
}

#[test]
fn what_is_added_between_two_commands_is_not_in_the_export() {
    for sqlite in [false, true] {
        let mut stage = stage(sqlite, LARGE);
        let commit = fresh_export_commit(stage.actor, "k-1", BOTH);
        let mut new = pinned(&mut stage.host, &commit, &served());
        assert!(!export_ok(new.build.step(&mut stage.host)).must());
        append_many(&mut stage.host, stage.root, stage.actor, 1);
        owned_root(&mut stage.host, stage.actor, 1);
        stored_revision(
            &mut stage.host,
            GatewayRevisionKindV1::OptionSpec,
            stage.actor,
        );
        let admitted = export_ok(finish(&mut stage.host, &commit, &served(), new)).must();
        assert_eq!(
            admitted.claim.timelines,
            [pinned_export_timeline(stage.root, 2_050, true)]
        );
        assert_eq!(admitted.claim.revisions.len(), 1);
        assert_eq!(
            rows_of(&mut stage.host, stage.actor, admitted.export_id, 1),
            LARGE
        );
    }
}

#[derive(Clone, Copy, Debug)]
enum ChangeV1 {
    Freeze,
    EraseRevision,
    PendKey,
}

fn apply(stage: &mut StageV1, change: ChangeV1) {
    match change {
        ChangeV1::Freeze => stage.host.freeze_timeline_for_test(stage.root),
        ChangeV1::EraseRevision => erase(
            &mut stage.host,
            GatewayRevisionKindV1::Preference,
            &stage.revision,
        )
        .must(),
        ChangeV1::PendKey => stage.host.pend_test_person_key(stage.actor).must(),
    }
}

/// The answer of a build that `change` reaches after `steps` of its build
/// steps, and that nothing was appended.
fn check_a_change(sqlite: bool, change: ChangeV1, steps: usize) {
    let mut stage = stage(sqlite, LARGE);
    let commit = fresh_export_commit(stage.actor, "k-1", BOTH);
    let mut new = pinned(&mut stage.host, &commit, &served());
    for _ in 0..steps {
        export_ok(new.build.step(&mut stage.host)).must();
    }
    apply(&mut stage, change);
    let answer = refusal_text(finish(&mut stage.host, &commit, &served(), new));
    assert_eq!(answer, CHANGED, "{sqlite} {change:?} {steps}");
    assert!(exports_events(&mut stage.host).must().is_empty());
}

/// A change before the first step, between two steps and before the final
/// step ends the build.
#[test]
fn a_pinned_row_that_changes_between_two_commands_ends_the_build() {
    for change in [ChangeV1::Freeze, ChangeV1::EraseRevision, ChangeV1::PendKey] {
        for steps in 0..3 {
            check_a_change(false, change, steps);
        }
        check_a_change(true, change, 1);
    }
}

#[test]
fn geographic_evidence_between_two_commands_ends_the_build() {
    let directory = tempfile::tempdir().must();
    let actor = EntityId::new();
    let hosts = [
        memory_geographic_host(actor),
        sqlite_geographic_host(&directory, actor),
    ];
    for (mut host, root) in hosts {
        append_many(&mut host, root, actor, 1);
        let commit = fresh_export_commit(actor, "k-1", EVENTS);
        let new = pinned(&mut host, &commit, &served());
        admit_geography(&mut host, root, actor);
        assert_eq!(
            refusal_text(finish(&mut host, &commit, &served(), new)),
            CHANGED
        );
        assert!(exports_events(&mut host).must().is_empty());
    }
}

/// A step that met a freeze has ended its build, though the freeze is lifted
/// right after it; the next request reads the Timeline.
#[test]
fn a_freeze_that_a_step_met_and_that_was_lifted_ends_the_build() {
    for sqlite in [false, true] {
        let mut stage = stage(sqlite, 1);
        let commit = fresh_export_commit(stage.actor, "k-1", EVENTS);
        let mut new = pinned(&mut stage.host, &commit, &served());
        stage.host.freeze_timeline_for_test(stage.root);
        assert_eq!(refusal_text(new.build.step(&mut stage.host)), CHANGED);
        stage.host.lift_timeline_freeze_for_test(stage.root);
        drop(new);
        assert!(exports_events(&mut stage.host).must().is_empty());
        let admitted = export_ok(admit_export(&mut stage.host, &commit, &served())).must();
        assert_eq!(
            admitted.claim.timelines,
            [pinned_export_timeline(stage.root, 1, true)]
        );

        let read = ExportMemberReadV1 {
            export_id: admitted.export_id,
            principal_id: PRINCIPAL,
            actor: stage.actor,
            index: 1,
        };
        let limits = ExportLimitsV1::SERVED;
        let pin = pin_export_member(&mut stage.host, &read, &limits, Instant::now());
        let (_, mut build) = export_ok(pin).must();
        stage.host.freeze_timeline_for_test(stage.root);
        assert_eq!(refusal_text(build.step(&mut stage.host)), CHANGED);
        stage.host.lift_timeline_freeze_for_test(stage.root);
        drop(build);
        assert_eq!(
            rows_of(&mut stage.host, stage.actor, admitted.export_id, 1),
            1
        );
    }
}

#[test]
fn a_row_that_becomes_readable_after_the_pin_ends_the_build() {
    let mut stage = stage(false, 1);
    let commit = fresh_export_commit(stage.actor, "k-1", EVENTS);
    stage.host.freeze_timeline_for_test(stage.root);
    let new = pinned(&mut stage.host, &commit, &served());
    stage.host.lift_timeline_freeze_for_test(stage.root);
    assert_eq!(
        refusal_text(finish(&mut stage.host, &commit, &served(), new)),
        CHANGED
    );
    assert!(exports_events(&mut stage.host).must().is_empty());
}

/// The final step reads the mode binding that is current then.
#[test]
fn a_mode_migration_between_two_commands_is_the_claims_mode() {
    let mut host = export_host();
    let actor = EntityId::new();
    owned_root(&mut host, actor, 1);
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let new = pinned(&mut host, &commit, &served());
    let mut host = migrate_export_host(host);
    let admitted = export_ok(finish(&mut host, &commit, &served(), new)).must();
    let current = export_ok(export_binding_digest(host.gateway_mode_binding())).must();
    assert_eq!(admitted.claim.mode_profile_digest, current);
    assert_eq!(admitted.claim.produced_under_epochs, [NonZeroU64::MIN]);
}

/// A refusal that comes from content is answered only for rows that did not
/// change.
#[test]
fn a_size_refusal_of_a_build_with_a_changed_row_is_the_retryable_failure() {
    let small = export_admission_of(ExportLimitsV1 {
        bytes: 1,
        ..ExportLimitsV1::SERVED
    });
    for (change, expected) in [
        (None, "Gateway(ExportBuildTooLarge { maximum: 1 })"),
        (Some(ChangeV1::EraseRevision), CHANGED),
    ] {
        let mut stage = stage(false, 1);
        let commit = fresh_export_commit(stage.actor, "k-1", BOTH);
        let mut new = pinned(&mut stage.host, &commit, &small);
        if let Some(change) = change {
            apply(&mut stage, change);
        }
        assert_eq!(refusal_text(new.build.step(&mut stage.host)), expected);
    }
}

/// The page and the member of an export are refused one byte under what they
/// need of each byte limit.
#[test]
fn a_read_and_a_member_read_are_refused_one_byte_under_each_limit() {
    let mut host = export_host();
    let actor = EntityId::new();
    owned_root(&mut host, actor, 2);
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let export_id = export_ok(admit_export(&mut host, &commit, &served()))
        .must()
        .export_id;
    let page = export_ok(read_export_page(&mut host, actor, export_id, None)).must();
    let size = page.members[1]
        .content
        .ok_or("a readable member has bytes")
        .must()
        .byte_size;
    let size = usize::try_from(size).must();
    // Each Event: one byte of payload, four of type and 64.
    let read_bytes = 2 * 69;
    let served = ExportLimitsV1::SERVED;
    let cases = [
        (
            ExportLimitsV1 {
                bytes: size,
                ..served
            },
            "",
        ),
        (
            ExportLimitsV1 {
                bytes: size - 1,
                ..served
            },
            "Internal",
        ),
        (
            ExportLimitsV1 {
                read_bytes,
                ..served
            },
            "",
        ),
        (
            ExportLimitsV1 {
                read_bytes: read_bytes - 1,
                ..served
            },
            "Internal",
        ),
    ];
    for (limits, expected) in cases {
        let read = ExportPageReadV1 {
            export_id,
            principal_id: PRINCIPAL,
            actor,
            cursor: None,
        };
        let answer = read_subject_export_page(&mut host, &read, &limits, Instant::now());
        assert_eq!(refusal_text(answer), expected);
        let read = ExportMemberReadV1 {
            export_id,
            principal_id: PRINCIPAL,
            actor,
            index: 1,
        };
        let answer = build_subject_export_member(&mut host, &read, &limits, Instant::now());
        assert_eq!(refusal_text(answer), expected);
    }
}

#[test]
fn a_member_and_the_total_are_refused_only_past_their_limits() {
    let limits = ExportLimitsV1 {
        bytes: 3,
        ..ExportLimitsV1::SERVED
    };
    assert_eq!(build::export_size_check(1, 2, &limits), Ok(()));
    assert_eq!(
        build::export_size_check(2, 2, &limits),
        Err(ExportBuildErrorV1::TooLarge { maximum: 3 })
    );
    let whole = ExportLimitsV1::SERVED;
    let member = MAX_EXPORT_MEMBER_BYTES_V1;
    assert_eq!(build::export_size_check(0, member, &whole), Ok(()));
    assert_eq!(
        build::export_size_check(0, member + 1, &whole),
        Err(ExportBuildErrorV1::TooLarge { maximum: 8_388_608 })
    );
}

#[cfg(target_os = "linux")]
mod linux {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };

    use pos_conformance::draft_execution_profile_bytes_v1;
    use pos_core::{ConsentAuthority, ConsentAuthorityOriginV1, Seq};
    use pos_runtime::{
        decode_export_replay_records_v1, ExportReplayReleaseV1, ExportSkipReasonV1,
        ExportSkippedTimelineV1,
    };

    use super::super::drivers::folded_new;
    use super::*;
    use crate::executor::{StoreExecutor, READ_CAPACITY};

    /// An admission whose export has a seal and Replay records.
    fn sealing() -> ExportAdmissionV1 {
        ExportAdmissionV1 {
            release: Some(ExportReplayReleaseV1 {
                epf1: draft_execution_profile_bytes_v1("replay-v1").must(),
                tps1: b"trust-policy".to_vec(),
                continuity: None,
                evaluator_digest: [7; 32],
            }),
            ..served()
        }
    }

    /// The Timelines the records of `export_id` name as skipped.
    fn skipped(
        host: &mut ErasureExecutionHostV1,
        actor: EntityId,
        export_id: EventId,
    ) -> Vec<ExportSkippedTimelineV1> {
        let bytes = export_ok(member_bytes_of(host, actor, export_id, 2)).must();
        decode_export_replay_records_v1(&bytes)
            .map_err(|error| error.to_string())
            .must()
            .skipped
    }

    #[test]
    fn a_fold_that_meets_a_frozen_ancestor_ends_the_export() {
        for sqlite in [false, true] {
            let mut stage = stage(sqlite, 1);
            stage
                .host
                .command_sender()
                .must()
                .fork_timeline(stage.root, Seq::from_u64(1), "f")
                .must();
            let commit = fresh_export_commit(stage.actor, "k-1", EVENTS);
            let mut new = pinned(&mut stage.host, &commit, &sealing());
            while !export_ok(new.build.step(&mut stage.host)).must() {}
            stage.host.freeze_timeline_for_test(stage.root);
            assert_eq!(refusal_text(folded_new(&mut stage.host, new)), CHANGED);
            assert!(exports_events(&mut stage.host).must().is_empty());
        }
    }

    #[test]
    fn a_fold_past_the_build_deadline_skips_the_rest_and_the_export_succeeds() {
        let mut stage = stage(false, 1);
        let commit = fresh_export_commit(stage.actor, "k-1", EVENTS);
        let admission = sealing();
        let mut new = pinned(&mut stage.host, &commit, &admission);
        while !export_ok(new.build.step(&mut stage.host)).must() {}
        new.build.expire_for_test();
        let new = export_ok(folded_new(&mut stage.host, new)).must();
        let admitted = export_ok(finish_new_export(
            &mut stage.host,
            &commit,
            &admission,
            new,
            Instant::now(),
        ))
        .must();
        assert_eq!(
            admitted.claim.timelines,
            [pinned_export_timeline(stage.root, 1, true)]
        );
        assert_eq!(
            skipped(&mut stage.host, stage.actor, admitted.export_id),
            [ExportSkippedTimelineV1 {
                timeline_id: stage.root,
                reason: ExportSkipReasonV1::PastLimit,
            }]
        );
    }

    /// A fold step that finds the store queue full ends the folding, and the
    /// export is made without it.
    #[tokio::test]
    async fn a_fold_step_that_cannot_be_queued_skips_its_timeline() {
        let StageV1 {
            host, actor, root, ..
        } = stage(false, 1);
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let permit = authority.serving_append_permit().must();
        let executor = StoreExecutor::new_with_harness_host(host, permit).must();
        let commit = fresh_export_commit(actor, "k-1", EVENTS);
        let admission = Arc::new(sealing());
        let (pinning, committed) = (Arc::clone(&admission), commit);
        let new = executor
            .subject_export_command(move |host| Ok(pinned(host, &committed, &pinning)))
            .await
            .must();
        let new = export_ok(new).must();
        let calls = AtomicUsize::new(0);
        let held = Mutex::new(None);
        let wanted = || {
            // The first call is before the only build step, the second
            // before the first fold step.
            if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                let all = u32::try_from(READ_CAPACITY).must();
                let budget = Arc::clone(&executor.control.read_budget);
                // The worker gives the build step's permit back after its
                // answer.
                while budget.available_permits() != READ_CAPACITY {
                    std::thread::yield_now();
                }
                *held.lock().must() = Some(budget.try_acquire_many_owned(all).must());
            }
            true
        };
        let new = export_ok(executor.build_new_export(new, &wanted).await)
            .must()
            .ok_or("the export is wanted")
            .must();
        drop(held.lock().must().take());
        let done = executor
            .subject_export_command(move |host| {
                finish_new_export(host, &commit, &admission, new, Instant::now()).map(|admitted| {
                    let records = skipped(host, actor, admitted.export_id);
                    (admitted, records)
                })
            })
            .await
            .must();
        let (admitted, records) = export_ok(done).must();
        assert_eq!(
            admitted.claim.timelines,
            [pinned_export_timeline(root, 1, true)]
        );
        assert_eq!(
            records,
            [ExportSkippedTimelineV1 {
                timeline_id: root,
                reason: ExportSkipReasonV1::PastLimit,
            }]
        );
        executor.shutdown().await.must();
        drop(executor);
    }

    /// Whether a key step over the Timeline or the actor of `stage` would
    /// wait for a build; a holder is told to stop.
    fn held(stage: &StageV1) -> bool {
        stage
            .host
            .stop_opened_data_for_test(&[stage.root], stage.actor)
    }

    /// The key step waits for a build that holds opened data, the build ends
    /// at its next command, and nothing is left held.
    #[test]
    fn a_key_step_stops_the_build_that_holds_opened_data() {
        for include in [EVENTS, REVISIONS_ONLY] {
            for steps in [0, 1] {
                let mut stage = stage(false, 1);
                let commit = fresh_export_commit(stage.actor, "k-1", include);
                assert!(!held(&stage));
                let mut new = pinned(&mut stage.host, &commit, &served());
                for _ in 0..steps {
                    export_ok(new.build.step(&mut stage.host)).must();
                }
                assert!(held(&stage));
                assert_eq!(
                    refusal_text(finish(&mut stage.host, &commit, &served(), new)),
                    CHANGED
                );
                assert!(!held(&stage));
                assert!(exports_events(&mut stage.host).must().is_empty());
            }
        }
    }

    /// A key that is pending or destroyed before the pin is never held and
    /// nothing under it is read, also when the request is repeated.
    #[test]
    fn a_key_pending_or_destroyed_before_the_pin_is_never_held() {
        for (sqlite, destroyed) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut stage = stage(sqlite, 1);
            if destroyed {
                stage.host.freeze_timeline_for_test(stage.root);
                stage.host.destroy_test_person_key(stage.actor).must();
            } else {
                stage.host.pend_test_person_key(stage.actor).must();
            }
            for key in ["k-1", "k-2"] {
                let commit = fresh_export_commit(stage.actor, key, BOTH);
                let new = pinned(&mut stage.host, &commit, &served());
                assert!(!held(&stage));
                let admitted = export_ok(finish(&mut stage.host, &commit, &served(), new)).must();
                assert_eq!(
                    admitted.claim.timelines,
                    [pinned_export_timeline(stage.root, 0, false)]
                );
                assert!(admitted
                    .claim
                    .revisions
                    .iter()
                    .all(|revision| !revision.available_at_creation));
            }
        }
    }

    /// The fold takes the own Events the member work read: it needs no read
    /// bytes of its own for a Timeline without inherited Events.
    #[test]
    fn a_build_with_a_fold_reads_no_own_event_again() {
        let mut stage = stage(false, LARGE);
        let commit = fresh_export_commit(stage.actor, "k-1", EVENTS);
        let admission = ExportAdmissionV1 {
            limits: ExportLimitsV1 {
                replay_read_bytes: 0,
                ..ExportLimitsV1::SERVED
            },
            ..sealing()
        };
        let mut new = pinned(&mut stage.host, &commit, &admission);
        while !export_ok(new.build.step(&mut stage.host)).must() {}
        let new = export_ok(folded_new(&mut stage.host, new)).must();
        let admitted = export_ok(finish_new_export(
            &mut stage.host,
            &commit,
            &admission,
            new,
            Instant::now(),
        ))
        .must();
        let bytes = export_ok(member_bytes_of(
            &mut stage.host,
            stage.actor,
            admitted.export_id,
            2,
        ))
        .must();
        let records = decode_export_replay_records_v1(&bytes)
            .map_err(|error| error.to_string())
            .must();
        assert_eq!(records.skipped, []);
        let folded: Vec<(TimelineId, u64)> = records
            .entries
            .iter()
            .map(|entry| (entry.timeline_id, entry.event_count))
            .collect();
        assert_eq!(folded, [(stage.root, 2_050)]);
    }
}
