//! A stepped export build, with the store changed between its commands.

use std::time::Instant;

use pos_core::{CanonicalBytes, EventDraft, GatewayRevisionKindV1, Kind};
use pos_runtime::{
    decode_export_events_member_v1, PreviewRevisionRefV1, MAX_EXPORT_MEMBER_BYTES_V1,
};

use super::tests::{
    admit_export, admit_geography, append_export_event, export_admission_of, export_host,
    export_ok, exports_events, fresh_export_commit, member_bytes_of, memory_geographic_host,
    migrate_export_host, owned_root, pinned_export_timeline, read_export_page, refusal_text,
    reopened_export_host, rotate_export_binding_elsewhere, sqlite_export_host,
    sqlite_geographic_host, stored_revision, MustV1, BOTH, EVENTS, PRINCIPAL, REVISIONS_ONLY,
};
use super::volume::{ExportAddedV1, ExportVolumeV1};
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
    directory: Option<tempfile::TempDir>,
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
        directory,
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
    while !new.build.step(host)? {
        new.build.hash_parts();
    }
    new.build.hash_parts();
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

/// One more Event, Timeline and revision of the stage's actor.
fn add_beside(stage: &mut StageV1) {
    append_many(&mut stage.host, stage.root, stage.actor, 1);
    owned_root(&mut stage.host, stage.actor, 1);
    stored_revision(
        &mut stage.host,
        GatewayRevisionKindV1::OptionSpec,
        stage.actor,
    );
}

#[test]
fn what_is_added_between_two_commands_is_not_in_the_export() {
    for sqlite in [false, true] {
        let mut stage = stage(sqlite, LARGE);
        let commit = fresh_export_commit(stage.actor, "k-1", BOTH);
        let mut new = pinned(&mut stage.host, &commit, &served());
        let mut steps = 0;
        let mut done = false;
        // Also between the pin and the first build step.
        add_beside(&mut stage);
        while !done {
            done = export_ok(new.build.step(&mut stage.host)).must();
            steps += 1;
            add_beside(&mut stage);
        }
        assert_eq!(steps, 2);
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

/// The build steps of a fresh export of `include`, and the export.
fn built_in_steps(stage: &mut StageV1, include: ExportIncludeV1) -> (usize, AdmittedExportV1) {
    let commit = fresh_export_commit(stage.actor, "k-1", include);
    let mut new = pinned(&mut stage.host, &commit, &served());
    let mut steps = 1;
    while !export_ok(new.build.step(&mut stage.host)).must() {
        steps += 1;
    }
    let admitted = export_ok(finish(&mut stage.host, &commit, &served(), new)).must();
    (steps, admitted)
}

/// Each read call counts toward a step's calls, so Timelines without Events
/// and revisions do not make one command of many fenced reads.
#[test]
fn a_step_holds_at_most_256_read_calls() {
    let mut timelines = stage(false, 1);
    for _ in 0..512 {
        owned_root(&mut timelines.host, timelines.actor, 0);
    }
    let (steps, admitted) = built_in_steps(&mut timelines, EVENTS);
    assert_eq!(steps, 3);
    assert_eq!(admitted.claim.timelines.len(), 513);

    let mut revisions = stage(false, 1);
    for _ in 0..256 {
        stored_revision(
            &mut revisions.host,
            GatewayRevisionKindV1::Preference,
            revisions.actor,
        );
    }
    let (steps, admitted) = built_in_steps(&mut revisions, REVISIONS_ONLY);
    assert_eq!(steps, 2);
    assert_eq!(admitted.claim.revisions.len(), 257);
}

/// Append `count` Events that each count 256 KiB toward the read bytes.
fn append_large(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    entity: EntityId,
    count: usize,
) {
    let payload = vec![0; (1 << 18) - 64 - "note".len()];
    let draft = EventDraft::new(entity, Kind::new("note"), CanonicalBytes::from_vec(payload));
    for _ in 0..count {
        let drafts = std::slice::from_ref(&draft);
        host.command_sender().must().append(timeline, drafts).must();
    }
}

/// A step ends once its reads reach 2 MiB, and not before.
#[test]
fn a_step_ends_at_2_mib_of_reads() {
    // Two Timelines of five such Events: the first leaves the step room.
    let mut under = stage(false, 0);
    let second = owned_root(&mut under.host, under.actor, 0);
    for timeline in [under.root, second] {
        append_large(&mut under.host, timeline, under.actor, 5);
    }
    let (steps, _) = built_in_steps(&mut under, EVENTS);
    assert_eq!(steps, 1);
    // Eight are exactly 2 MiB, so the ninth is read by the next step.
    let mut reached = stage(false, 0);
    append_large(&mut reached.host, reached.root, reached.actor, 9);
    let (steps, _) = built_in_steps(&mut reached, EVENTS);
    assert_eq!(steps, 2);
}

/// A member whose last Event is alone in a read call has every row.
#[test]
fn a_member_one_event_past_a_read_call_has_every_row() {
    let mut stage = stage(false, 257);
    let (steps, admitted) = built_in_steps(&mut stage, EVENTS);
    assert_eq!(steps, 1);
    let rows = rows_of(&mut stage.host, stage.actor, admitted.export_id, 1);
    assert_eq!(rows, 257);
}

/// A commit after the pin is outside the cut, so its mode is not claimed.
#[test]
fn a_commit_after_the_pin_adds_no_epoch_to_the_claim() {
    let mut host = export_host();
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 1);
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let new = pinned(&mut host, &commit, &served());
    let mut host = migrate_export_host(host);
    append_many(&mut host, root, actor, 1);
    let admitted = export_ok(finish(&mut host, &commit, &served(), new)).must();
    assert_eq!(admitted.claim.produced_under_epochs, [NonZeroU64::MIN]);
}

/// A build past its deadline says so, also when a pinned row changed.
#[test]
fn a_passed_deadline_is_answered_before_a_changed_row() {
    let mut stage = stage(false, 1);
    let commit = fresh_export_commit(stage.actor, "k-1", EVENTS);
    let mut new = pinned(&mut stage.host, &commit, &served());
    stage.host.freeze_timeline_for_test(stage.root);
    new.build.expire_for_test();
    assert_eq!(
        refusal_text(new.build.step(&mut stage.host)),
        "Gateway(EventReadTimeExceeded { maximum_micros: 8000000 })"
    );
}

/// The final step's request is the admitted one under the consent of its own
/// decision.
#[test]
fn a_request_under_a_later_consent_keeps_the_rest_of_itself() {
    let commit = fresh_export_commit(EntityId::new(), "k-1", EVENTS);
    let checked = (EventId::new(), [7; 32]);
    let later = commit.under(checked);
    assert_eq!((later.consent_ref, later.consent_digest), checked);
    assert_eq!(
        (
            later.principal_id,
            later.actor,
            later.include,
            later.claim_key
        ),
        (
            commit.principal_id,
            commit.actor,
            commit.include,
            commit.claim_key
        )
    );
}

/// Two builds of one request append one claim, which both answer.
#[test]
fn two_builds_of_one_request_append_one_claim() {
    let mut stage = stage(false, 1);
    let commit = fresh_export_commit(stage.actor, "k-1", EVENTS);
    let first = pinned(&mut stage.host, &commit, &served());
    let second = pinned(&mut stage.host, &commit, &served());
    let admitted = export_ok(finish(&mut stage.host, &commit, &served(), first)).must();
    let again = export_ok(finish(&mut stage.host, &commit, &served(), second)).must();
    assert_eq!(again.export_id, admitted.export_id);
    assert_eq!(exports_events(&mut stage.host).must().len(), 1);
}

/// The claim is looked up again at the final step, so a build whose key was
/// claimed for another request meanwhile is refused.
#[test]
fn a_key_claimed_for_another_request_during_a_build_refuses_it() {
    let mut stage = stage(false, 1);
    let first = fresh_export_commit(stage.actor, "k-1", EVENTS);
    let second = fresh_export_commit(stage.actor, "k-1", BOTH);
    let admitted = pinned(&mut stage.host, &first, &served());
    let refused = pinned(&mut stage.host, &second, &served());
    export_ok(finish(&mut stage.host, &first, &served(), admitted)).must();
    let answer = finish(&mut stage.host, &second, &served(), refused);
    assert_eq!(refusal_text(answer), "IdempotencyConflict");
    assert_eq!(exports_events(&mut stage.host).must().len(), 1);
}

/// The redaction generation is read again at the final step, so a page whose
/// cursor went stale during its build is refused.
#[test]
fn a_cursor_that_goes_stale_during_a_page_build_is_refused() {
    let mut stage = stage(false, 1);
    let commit = fresh_export_commit(stage.actor, "k-1", EVENTS);
    let admitted = export_ok(admit_export(&mut stage.host, &commit, &served())).must();
    let first = read_export_page(&mut stage.host, stage.actor, admitted.export_id, None);
    let read = ExportPageReadV1 {
        export_id: admitted.export_id,
        principal_id: PRINCIPAL,
        actor: stage.actor,
        cursor: Some(SubjectExportCursorV1 {
            generation: export_ok(first).must().generation,
            next_index: 0,
        }),
    };
    let limits = ExportLimitsV1::SERVED;
    let pin = pin_export_page(&mut stage.host, &read, &limits, Instant::now());
    let (stored, mut build) = export_ok(pin).must();
    while !export_ok(build.step(&mut stage.host)).must() {}
    stage.host.raise_redaction_generation_for_test().must();
    let page = finish_export_page(&mut stage.host, &read, &stored, build);
    assert_eq!(refusal_text(page), "StaleCursor");
}

/// A commit epoch that no lookup can decode refuses the step that reads the
/// Events it covers.
#[test]
fn an_undecodable_commit_epoch_refuses_the_step_that_reads_it() {
    let StageV1 {
        host,
        actor,
        directory,
        ..
    } = stage(true, 1);
    drop(host);
    let directory = directory.ok_or("a SQLite stage").must();
    let changed = rusqlite::Connection::open(directory.path().join("signed.db"))
        .and_then(|connection| {
            connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            connection.execute(
                "UPDATE gateway_mode_commit_epochs SET binding_epoch = 0",
                [],
            )
        })
        .must();
    assert!(changed >= 1);
    let mut host = reopened_export_host(&directory);
    host.assign_test_person_key(actor).must();
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let mut new = pinned(&mut host, &commit, &served());
    assert_eq!(refusal_text(new.build.step(&mut host)), CHANGED);
}

/// The ceiling is checked again at the final step.
#[test]
fn a_claim_past_the_ceiling_at_the_final_step_appends_nothing() {
    let mut stage = stage(false, 1);
    let one = export_admission_of(ExportLimitsV1 {
        exports: 1,
        ..ExportLimitsV1::SERVED
    });
    let first = fresh_export_commit(stage.actor, "k-1", EVENTS);
    let second = fresh_export_commit(stage.actor, "k-2", EVENTS);
    let admitted = pinned(&mut stage.host, &first, &one);
    let refused = pinned(&mut stage.host, &second, &one);
    export_ok(finish(&mut stage.host, &first, &one, admitted)).must();
    let answer = finish(&mut stage.host, &second, &one, refused);
    assert_eq!(refusal_text(answer), "StoreFull");
    assert_eq!(exports_events(&mut stage.host).must().len(), 1);
}

/// The epochs of a Timeline whose commits span a mode migration and more than
/// one read call are all claimed.
#[test]
fn a_mode_migration_inside_a_long_timeline_is_claimed_with_both_epochs() {
    for sqlite in [false, true] {
        let StageV1 {
            host,
            actor,
            root,
            directory: _directory,
            ..
        } = stage(sqlite, 300);
        let mut host = migrate_export_host(host);
        append_many(&mut host, root, actor, 300);
        let commit = fresh_export_commit(actor, "k-1", EVENTS);
        let admitted = export_ok(admit_export(&mut host, &commit, &served())).must();
        let epochs: Vec<u64> = admitted
            .claim
            .produced_under_epochs
            .iter()
            .map(|epoch| epoch.get())
            .collect();
        assert_eq!(epochs, [1, 2]);
    }
}

/// A page of `export_id`, with `change` made after `steps` of its build steps.
fn page_read(
    stage: &mut StageV1,
    export_id: EventId,
    steps: usize,
    change: impl FnOnce(&mut StageV1),
) -> ExportResult<SubjectExportPageV1> {
    let read = ExportPageReadV1 {
        export_id,
        principal_id: PRINCIPAL,
        actor: stage.actor,
        cursor: None,
    };
    let limits = ExportLimitsV1::SERVED;
    let pin = pin_export_page(&mut stage.host, &read, &limits, Instant::now());
    let (stored, mut build) = export_ok(pin).must();
    for _ in 0..steps {
        export_ok(build.step(&mut stage.host)).must();
    }
    change(stage);
    while !build.step(&mut stage.host)? {}
    finish_export_page(&mut stage.host, &read, &stored, build)
}

/// A stage with an export of its Timeline and revision.
fn exported_stage() -> (StageV1, EventId) {
    let mut stage = stage(false, LARGE);
    let commit = fresh_export_commit(stage.actor, "k-1", BOTH);
    let admitted = export_ok(admit_export(&mut stage.host, &commit, &served())).must();
    (stage, admitted.export_id)
}

#[test]
fn what_is_added_between_the_commands_of_a_read_changes_no_page() {
    let (mut stage, export_id) = exported_stage();
    let before = export_ok(page_read(&mut stage, export_id, 0, |_| {})).must();
    for steps in 0..3 {
        let page = page_read(&mut stage, export_id, steps, add_beside);
        assert_eq!(export_ok(page).must(), before, "{steps}");
    }
}

#[test]
fn a_pinned_row_that_changes_between_the_commands_of_a_read_ends_it() {
    for change in [ChangeV1::Freeze, ChangeV1::EraseRevision, ChangeV1::PendKey] {
        for steps in 0..3 {
            let (mut stage, export_id) = exported_stage();
            let page = page_read(&mut stage, export_id, steps, |stage| apply(stage, change));
            assert_eq!(refusal_text(page), CHANGED, "{change:?} {steps}");
        }
    }
}

/// A restart in the middle of a build leaves no claim, and the same key then
/// works.
#[test]
fn a_restart_during_a_build_leaves_no_claim_and_the_key_then_works() {
    let StageV1 {
        mut host,
        actor,
        root,
        directory,
        ..
    } = stage(true, LARGE);
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let mut new = pinned(&mut host, &commit, &served());
    assert!(!export_ok(new.build.step(&mut host)).must());
    drop(new);
    drop(host);
    let directory = directory.ok_or("a SQLite stage").must();
    let mut host = reopened_export_host(&directory);
    host.assign_test_person_key(actor).must();
    assert!(exports_events(&mut host).must().is_empty());
    let admitted = export_ok(admit_export(&mut host, &commit, &served())).must();
    assert_eq!(
        admitted.claim.timelines,
        [pinned_export_timeline(root, 2_050, true)]
    );
}

/// A keyed actor's Timeline of 34 large Events and one of `last` bytes, and
/// the answer of its export.
fn large_member(last: usize) -> (StageV1, ExportResult<AdmittedExportV1>) {
    let mut stage = stage(false, 0);
    for length in std::iter::repeat_n(240_000, 34).chain([last]) {
        let payload = vec![1; length];
        append_export_event(&mut stage.host, stage.root, stage.actor, "note", payload);
    }
    let commit = fresh_export_commit(stage.actor, "k-1", EVENTS);
    let admitted = admit_export(&mut stage.host, &commit, &served());
    (stage, admitted)
}

/// The rows and first local sequence of the `events` part at `index`.
fn part_of(stage: &mut StageV1, export_id: EventId, index: u64) -> (u64, usize) {
    let bytes = export_ok(member_bytes_of(
        &mut stage.host,
        stage.actor,
        export_id,
        index,
    ))
    .must();
    let member = decode_export_events_member_v1(&bytes, stage.actor)
        .map_err(|error| error.to_string())
        .must();
    (member.first_local_seq, member.rows.len())
}

/// A part of exactly 8 MiB is built and read back by both reads, and one byte
/// more ends the part before the last row.
#[test]
fn a_part_of_exactly_8_mib_is_read_back_and_one_byte_more_splits_it() {
    let (mut probed, admitted) = large_member(200_000);
    let export_id = export_ok(admitted).must().export_id;
    let measured = member_bytes_of(&mut probed.host, probed.actor, export_id, 1);
    let last = 200_000 + MAX_EXPORT_MEMBER_BYTES_V1 - export_ok(measured).must().len();
    drop(probed);

    let (mut exact, admitted) = large_member(last);
    let admitted = export_ok(admitted).must();
    assert!(admitted.claim.timelines[0].later_parts.is_empty());
    let export_id = admitted.export_id;
    let page = export_ok(read_export_page(
        &mut exact.host,
        exact.actor,
        export_id,
        None,
    ))
    .must();
    let bytes = export_ok(member_bytes_of(&mut exact.host, exact.actor, export_id, 1)).must();
    assert_eq!(bytes.len(), 8_388_608);
    let content = page
        .members
        .iter()
        .find(|member| member.index == 1)
        .and_then(|member| member.content)
        .ok_or("the page holds the events member")
        .must();
    assert_eq!(content.byte_size, 8_388_608);
    assert_eq!(content.digest, pos_runtime::export_member_digest_v1(&bytes));
    drop(exact);

    let (mut over, admitted) = large_member(last + 1);
    let admitted = export_ok(admitted).must();
    assert_eq!(admitted.claim.timelines[0].later_parts, [35]);
    assert_eq!(admitted.claim.series.next, None);
    assert_eq!(part_of(&mut over, admitted.export_id, 1), (1, 34));
    assert_eq!(part_of(&mut over, admitted.export_id, 2), (35, 1));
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
    let actor = EntityId::new();
    for steps in 0..3 {
        let directory = tempfile::tempdir().must();
        let hosts = [
            memory_geographic_host(actor),
            sqlite_geographic_host(&directory, actor),
        ];
        for (mut host, root) in hosts {
            append_many(&mut host, root, actor, LARGE);
            let commit = fresh_export_commit(actor, "k-1", EVENTS);
            let mut new = pinned(&mut host, &commit, &served());
            for _ in 0..steps {
                export_ok(new.build.step(&mut host)).must();
            }
            admit_geography(&mut host, root, actor);
            let answer = refusal_text(finish(&mut host, &commit, &served(), new));
            assert_eq!(answer, CHANGED, "{steps}");
            assert!(exports_events(&mut host).must().is_empty());
        }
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
    for steps in 0..3 {
        let mut stage = stage(false, LARGE);
        let frozen = owned_root(&mut stage.host, stage.actor, 1);
        let commit = fresh_export_commit(stage.actor, "k-1", EVENTS);
        stage.host.freeze_timeline_for_test(frozen);
        let mut new = pinned(&mut stage.host, &commit, &served());
        for _ in 0..steps {
            export_ok(new.build.step(&mut stage.host)).must();
        }
        stage.host.lift_timeline_freeze_for_test(frozen);
        let answer = refusal_text(finish(&mut stage.host, &commit, &served(), new));
        assert_eq!(answer, CHANGED, "{steps}");
        assert!(exports_events(&mut stage.host).must().is_empty());
    }
}

/// The final step reads the mode binding that is current then.
#[test]
fn a_mode_migration_between_two_commands_is_the_claims_mode() {
    for steps in 0..3 {
        let mut host = export_host();
        let actor = EntityId::new();
        let root = owned_root(&mut host, actor, 0);
        append_many(&mut host, root, actor, LARGE);
        let commit = fresh_export_commit(actor, "k-1", EVENTS);
        let mut new = pinned(&mut host, &commit, &served());
        for _ in 0..steps {
            export_ok(new.build.step(&mut host)).must();
        }
        let mut host = migrate_export_host(host);
        let admitted = export_ok(finish(&mut host, &commit, &served(), new)).must();
        let current = export_ok(export_binding_digest(host.gateway_mode_binding())).must();
        assert_eq!(admitted.claim.mode_profile_digest, current, "{steps}");
        assert_eq!(admitted.claim.produced_under_epochs, [NonZeroU64::MIN]);
    }
}

/// The final step appends under the binding this process attached: a rotation
/// by another connection is the retryable failure.
#[test]
fn a_stale_mode_binding_at_the_final_step_appends_nothing() {
    for steps in 0..3 {
        let directory = tempfile::tempdir().must();
        let mut host = sqlite_export_host(&directory);
        let actor = EntityId::new();
        let root = owned_root(&mut host, actor, 0);
        append_many(&mut host, root, actor, LARGE);
        let commit = fresh_export_commit(actor, "k-1", EVENTS);
        let mut new = pinned(&mut host, &commit, &served());
        for _ in 0..steps {
            export_ok(new.build.step(&mut host)).must();
        }
        rotate_export_binding_elsewhere(&directory);
        let answer = refusal_text(finish(&mut host, &commit, &served(), new));
        assert_eq!(answer, "Store(ModeBindingStale)", "{steps}");
        drop(host);
        let mut host = reopened_export_host(&directory);
        assert!(exports_events(&mut host).must().is_empty());
    }
}

/// A refusal that comes from content is answered only for rows that did not
/// change. A bound too small for one row is such a refusal.
#[test]
fn a_content_refusal_of_a_build_with_a_changed_row_is_the_retryable_failure() {
    let small = export_admission_of(ExportLimitsV1 {
        bytes: 1,
        ..ExportLimitsV1::SERVED
    });
    for (change, expected) in [(None, "Internal"), (Some(ChangeV1::EraseRevision), CHANGED)] {
        let mut stage = stage(false, 1);
        let commit = fresh_export_commit(stage.actor, "k-1", BOTH);
        let mut new = pinned(&mut stage.host, &commit, &small);
        if let Some(change) = change {
            apply(&mut stage, change);
        }
        assert_eq!(refusal_text(new.build.step(&mut stage.host)), expected);
    }
}

/// A read has no volume, so it is refused one byte under its read total and
/// not under the byte total of a volume.
#[test]
fn a_read_and_a_member_read_are_refused_only_past_the_read_total() {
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
            "",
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

/// A volume takes a member that reaches each of its bounds, and none that
/// passes one; an epoch it holds is not counted again.
#[test]
fn a_volume_admits_a_member_up_to_each_of_its_bounds() {
    let limits = ExportLimitsV1 {
        data_members: 2,
        bytes: 10,
        read_bytes: 20,
        mode_profiles: 1,
        ..ExportLimitsV1::SERVED
    };
    let held = NonZeroU64::MIN;
    let mut volume = ExportVolumeV1 {
        read: 5,
        ..ExportVolumeV1::default()
    };
    let exact = ExportAddedV1 {
        members: 2,
        total: 10,
        cost: 15,
        epoch: Some(held),
    };
    assert!(volume.admits(exact, &limits));
    for past in [
        ExportAddedV1 {
            members: 3,
            ..exact
        },
        ExportAddedV1 { total: 11, ..exact },
        ExportAddedV1 { cost: 16, ..exact },
    ] {
        assert!(!volume.admits(past, &limits), "{past:?}");
    }
    volume.epochs.insert(held);
    assert!(volume.admits(exact, &limits));
    let other = ExportAddedV1 {
        epoch: Some(held.saturating_add(1)),
        ..exact
    };
    assert!(!volume.admits(other, &limits));
    let none = ExportAddedV1 {
        epoch: None,
        ..exact
    };
    assert!(volume.admits(none, &limits));
}

#[cfg(target_os = "linux")]
mod linux {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };

    use std::{future::Future, pin::Pin, task::Poll, time::Duration};

    use pos_conformance::{draft_execution_profile_bytes_v1, ExportTimelineFoldV1};
    use pos_core::{ConsentAuthority, ConsentAuthorityOriginV1, Seq, TimelineMeta};
    use pos_runtime::{
        decode_export_claim_v3, decode_export_manifest_v3, decode_export_replay_records_v1,
        decode_export_revision_member_v1, encode_export_ensemble_member_v1,
        encode_export_events_member_v1, encode_export_revision_member_v1,
        export_ensemble_rows_from_v1, export_event_rows_v1, export_logical_history_v1,
        export_manifest_digest_v3, export_member_digest_v1, export_member_ref_v1,
        ExportEnsembleMemberV1, ExportEventsMemberV1, ExportForkPointV1, ExportMemberContentV1,
        ExportReadBudgetV1, ExportReplayReleaseV1, ExportSealResultV1, ExportSkipReasonV1,
        ExportSkippedTimelineV1,
    };

    use super::super::drivers::folded_new;
    use super::super::replay::{
        export_fold_step, export_loaded_seal, plan_export_fold, world_reducers,
        ExportFoldProgressV1, ExportFoldV1,
    };
    use super::*;
    use crate::executor::subject_export::tests::{
        recorded_results_root, seed_records, EVERY_CLASS,
    };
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

    /// The Timelines with a Replay record and their Event counts, and those
    /// skipped.
    type RecordsV1 = (Vec<(TimelineId, u64)>, Vec<ExportSkippedTimelineV1>);

    /// The Replay records of `export_id`, its last member.
    fn records_of(
        host: &mut ErasureExecutionHostV1,
        actor: EntityId,
        export_id: EventId,
    ) -> ExportResult<RecordsV1> {
        let page = read_export_page(host, actor, export_id, None)?;
        let bytes = member_bytes_of(host, actor, export_id, page.member_count - 1)?;
        let records = decode_export_replay_records_v1(&bytes)
            .map_err(|error| error.to_string())
            .must();
        let entries = records
            .entries
            .iter()
            .map(|entry| (entry.timeline_id, entry.event_count))
            .collect();
        Ok((entries, records.skipped))
    }

    /// The listed reference and content, and the bytes, of each data member.
    type DataMembersV1 = Vec<([u8; 32], Option<ExportMemberContentV1>, Vec<u8>)>;

    /// The pinned Timelines of an export and its data members.
    type ExportDataV1 = (Vec<ExportClaimTimelineV1>, DataMembersV1);

    /// The data members of `export_id`, whose members are the manifest, those
    /// and then `records` records members.
    fn data_members(
        host: &mut ErasureExecutionHostV1,
        actor: EntityId,
        export_id: EventId,
        records: u64,
    ) -> DataMembersV1 {
        let page = export_ok(read_export_page(host, actor, export_id, None)).must();
        (1..page.member_count - records)
            .map(|index| {
                let item = page
                    .members
                    .iter()
                    .find(|item| item.index == index)
                    .ok_or("a listed data member")
                    .must();
                let bytes = export_ok(member_bytes_of(host, actor, export_id, index)).must();
                (item.member_ref, item.content, bytes)
            })
            .collect()
    }

    /// What `admitted`, an export with Replay records, holds, and what an
    /// export of the same rows made without the fold holds.
    fn beside_the_unfolded(
        host: &mut ErasureExecutionHostV1,
        actor: EntityId,
        admitted: AdmittedExportV1,
    ) -> [ExportDataV1; 2] {
        let commit = fresh_export_commit(actor, "k-plain", EVENTS);
        let plain = export_ok(admit_export(host, &commit, &served())).must();
        let folded = data_members(host, actor, admitted.export_id, 1);
        let unfolded = data_members(host, actor, plain.export_id, 0);
        [
            (admitted.claim.timelines, folded),
            (plain.claim.timelines, unfolded),
        ]
    }

    /// `root` and two more Timelines of one Event, in the order of their
    /// folds.
    fn with_two_more_roots(
        host: &mut ErasureExecutionHostV1,
        actor: EntityId,
        root: TimelineId,
    ) -> [TimelineId; 3] {
        let mut timelines = [root, owned_root(host, actor, 1), owned_root(host, actor, 1)];
        timelines.sort_unstable();
        timelines
    }

    /// The pinned rows of `timelines`, each of one Event.
    fn pinned_of_one_event(timelines: [TimelineId; 3]) -> [ExportClaimTimelineV1; 3] {
        timelines.map(|timeline| pinned_export_timeline(timeline, 1, true))
    }

    /// Each of `timelines` as skipped past the limit.
    fn past_limit(timelines: &[TimelineId]) -> Vec<ExportSkippedTimelineV1> {
        timelines
            .iter()
            .map(|&timeline_id| ExportSkippedTimelineV1 {
                timeline_id,
                reason: ExportSkipReasonV1::PastLimit,
            })
            .collect()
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
        let timelines = with_two_more_roots(&mut stage.host, stage.actor, stage.root);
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
        let records = records_of(&mut stage.host, stage.actor, admitted.export_id);
        assert_eq!(
            export_ok(records).must(),
            (Vec::new(), past_limit(&timelines))
        );
        let [folded, unfolded] = beside_the_unfolded(&mut stage.host, stage.actor, admitted);
        assert_eq!(folded.0, pinned_of_one_event(timelines));
        assert_eq!(folded.1.len(), 3);
        assert_eq!(folded, unfolded);
    }

    /// A fold step that finds the store queue full ends the folding: its
    /// Timeline and those not yet folded are skipped, and the export is made
    /// without them.
    #[tokio::test]
    async fn a_fold_step_that_cannot_be_queued_skips_its_timeline_and_the_rest() {
        let StageV1 {
            mut host,
            actor,
            root,
            ..
        } = stage(false, 1);
        let timelines = with_two_more_roots(&mut host, actor, root);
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
            // The first call is before the only build step, then one before
            // the fold step of each Timeline.
            if calls.fetch_add(1, Ordering::SeqCst) == 2 {
                let all = u32::try_from(READ_CAPACITY).must();
                let budget = Arc::clone(&executor.control.read_budget);
                // The worker gives the last step's permit back after its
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
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        let done = executor
            .subject_export_command(move |host| {
                finish_new_export(host, &commit, &admission, new, Instant::now()).map(|admitted| {
                    let records = records_of(host, actor, admitted.export_id);
                    (records, beside_the_unfolded(host, actor, admitted))
                })
            })
            .await
            .must();
        let (records, [folded, unfolded]) = export_ok(done).must();
        assert_eq!(
            export_ok(records).must(),
            (vec![(timelines[0], 1)], past_limit(&timelines[1..]))
        );
        assert_eq!(folded.0, pinned_of_one_event(timelines));
        assert_eq!(folded.1.len(), 3);
        assert_eq!(folded, unfolded);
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

    /// Every end of a build releases what it held: success, the quota, a
    /// content refusal, the deadline and a build that is no longer wanted.
    #[test]
    fn every_end_of_a_build_releases_its_holds() {
        let mut stage = stage(false, LARGE);
        let once = |bytes| {
            export_admission_of(ExportLimitsV1 {
                bytes,
                per_minute: 1,
                ..ExportLimitsV1::SERVED
            })
        };
        let admission = once(ExportLimitsV1::SERVED.bytes);
        let first = fresh_export_commit(stage.actor, "k-1", EVENTS);
        let second = fresh_export_commit(stage.actor, "k-2", EVENTS);
        let succeeding = pinned(&mut stage.host, &first, &admission);
        let over_quota = pinned(&mut stage.host, &second, &admission);
        export_ok(finish(&mut stage.host, &first, &admission, succeeding)).must();
        let refused = finish(&mut stage.host, &second, &admission, over_quota);
        assert!(refusal_text(refused).starts_with("QuotaExceeded"));
        assert!(!held(&stage));

        let small = once(1);
        let third = fresh_export_commit(stage.actor, "k-3", EVENTS);
        let mut refusing = pinned(&mut stage.host, &third, &served());
        export_ok(refusing.build.step(&mut stage.host)).must();
        drop(refusing);
        assert!(!held(&stage));
        let mut refusing = pinned(&mut stage.host, &third, &small);
        let refused = refusing.build.step(&mut stage.host);
        assert_eq!(refusal_text(refused), "Internal");
        drop(refusing);
        assert!(!held(&stage));
        let mut late = pinned(&mut stage.host, &third, &served());
        late.build.expire_for_test();
        let refused = late.build.step(&mut stage.host);
        assert!(refusal_text(refused).starts_with("Gateway(EventReadTimeExceeded"));
        drop(late);
        assert!(!held(&stage));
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
        while !export_ok(new.build.step(&mut stage.host)).must() {
            new.build.hash_parts();
        }
        new.build.hash_parts();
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

    /// An executor over `host`.
    fn executor_of(host: ErasureExecutionHostV1) -> StoreExecutor {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let permit = authority.serving_append_permit().must();
        StoreExecutor::new_with_harness_host(host, permit).must()
    }

    /// Poll `future` once, which submits its command: whether it still waits.
    async fn pending<F: Future>(future: &mut Pin<Box<F>>) -> bool {
        std::future::poll_fn(|context| Poll::Ready(future.as_mut().poll(context).is_pending()))
            .await
    }

    /// A command queued behind a build step is answered before the build
    /// ends.
    #[tokio::test(flavor = "multi_thread")]
    async fn another_command_is_answered_between_two_steps_of_a_build() {
        let StageV1 { host, actor, .. } = stage(false, LARGE);
        let executor = executor_of(host);
        let commit = fresh_export_commit(actor, "k-1", EVENTS);
        let new = executor
            .subject_export_command(move |host| Ok(pinned(host, &commit, &served())))
            .await
            .must();
        let new = export_ok(new).must();
        let steps = AtomicUsize::new(0);
        let wanted = || {
            steps.fetch_add(1, Ordering::SeqCst);
            true
        };
        // The worker waits at a gate while the commands queue behind it.
        let (open_first, first_gate) = std::sync::mpsc::channel::<()>();
        let (open_second, second_gate) = std::sync::mpsc::channel::<()>();
        let mut first = Box::pin(executor.run_read_step(move |_| first_gate.recv().is_ok()));
        assert!(pending(&mut first).await);
        let mut building = Box::pin(executor.run_export_build(new.build, &wanted));
        assert!(pending(&mut building).await);
        let mut other = Box::pin(executor.run_read_step(|_| ()));
        assert!(pending(&mut other).await);
        let mut second = Box::pin(executor.run_read_step(move |_| second_gate.recv().is_ok()));
        assert!(pending(&mut second).await);
        open_first.send(()).must();
        assert_eq!(first.await, Some(true));
        assert_eq!(other.await, Some(()));
        // The second step queues behind the second gate: the build has not
        // ended.
        assert!(pending(&mut building).await);
        open_second.send(()).must();
        assert_eq!(second.await, Some(true));
        assert!(export_ok(building.await).must().is_some());
        assert_eq!(steps.load(Ordering::SeqCst), 2);
        executor.shutdown().await.must();
        drop(executor);
    }

    /// The inherited and own Events of `meta`, each read whole, as a build
    /// that reads a Timeline twice takes them.
    fn read_twice(
        host: &mut ErasureExecutionHostV1,
        meta: &TimelineMeta,
        local_head: u64,
    ) -> (Vec<Event>, Vec<Event>) {
        let mut budget = ExportReadBudgetV1 {
            deadline: Instant::now() + Duration::from_mins(1),
            remaining_read_bytes: u64::MAX,
        };
        let fork_seq = meta.fork_point.map_or(0, |(_, seq)| seq.as_u64());
        let (mut inherited, mut own) = (Vec::new(), Vec::new());
        while u64::try_from(inherited.len()).must() < fork_seq {
            let first = u64::try_from(inherited.len()).must() + 1;
            let mut reads = host.read_sender().must();
            let page = reads.read_export_inherited_history(meta, first, &mut budget);
            inherited.extend(page.must());
        }
        while u64::try_from(own.len()).must() < local_head {
            let first = u64::try_from(own.len()).must() + 1;
            let mut reads = host.read_sender().must();
            let page = reads.read_export_timeline_member(meta, first, local_head, &mut budget);
            own.extend(page.must());
        }
        (inherited, own)
    }

    fn meta_of(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> TimelineMeta {
        host.read_fenced(|reads| reads.timeline(timeline))
            .must()
            .ok_or("a stored Timeline")
            .must()
            .meta
    }

    /// The one-call member bytes and seal result of the `events` member of
    /// `timeline`.
    fn whole_timeline(
        host: &mut ErasureExecutionHostV1,
        actor: EntityId,
        (timeline, local_head): (TimelineId, u64),
    ) -> (Vec<u8>, ExportSealResultV1) {
        let meta = meta_of(host, timeline);
        let mut ancestry = vec![meta.clone()];
        if let Some((parent, _)) = meta.fork_point {
            ancestry.push(meta_of(host, parent));
        }
        let (inherited, own) = read_twice(host, &meta, local_head);
        let member = ExportEventsMemberV1 {
            timeline_id: timeline,
            actor_owned: meta.owner == Some(actor),
            fork: meta.fork_point.map(|(parent, fork_seq)| ExportForkPointV1 {
                parent,
                fork_seq: fork_seq.as_u64(),
            }),
            local_head,
            first_local_seq: 1,
            rows: export_event_rows_v1(&own, local_head, actor).must(),
        };
        let bytes = encode_export_events_member_v1(&member, actor).must();
        let history = export_logical_history_v1(&meta, inherited, own);
        let mut reducers = world_reducers().ok().ok_or("no Reducers").must();
        let projections = &mut reducers.projections;
        projections.bind_erasure_gate(host.containment_gate());
        let mut fold = ExportTimelineFoldV1::new(timeline, &history).must();
        fold.fold(projections, &ancestry, &history, usize::MAX, &mut || true)
            .must();
        let result = fold
            .snapshot(projections, &ancestry, &mut || true)
            .must()
            .result(&history, &mut || true)
            .must();
        let hidden = export_event_rows_v1(&history, result.event_count, actor)
            .must()
            .iter()
            .any(|row| matches!(row, pos_runtime::ExportEventRowV1::Withheld(_)));
        let sealed = ExportSealResultV1 {
            timeline_id: timeline,
            event_count: result.event_count,
            hidden,
            result_digest: result.result_digest,
            history_digest: result.history_digest,
        };
        (bytes, sealed)
    }

    /// The one-call bytes of the `ensemble` member of the results root `root`.
    fn whole_ensemble(
        host: &mut ErasureExecutionHostV1,
        actor: EntityId,
        (root, local_head): (TimelineId, u64),
    ) -> Vec<u8> {
        let meta = meta_of(host, root);
        let (_, own) = read_twice(host, &meta, local_head);
        let rows = export_ensemble_rows_from_v1(&own, 1, &export_disclosed_record).must();
        let member = ExportEnsembleMemberV1 {
            timeline_id: root,
            local_head,
            first_local_seq: 1,
            rows,
        };
        encode_export_ensemble_member_v1(&member, actor).must()
    }

    /// The one-call bytes of the revision member whose stepped bytes are
    /// `stepped`.
    fn whole_revision(
        host: &mut ErasureExecutionHostV1,
        actor: EntityId,
        stepped: &[u8],
    ) -> Vec<u8> {
        let key = decode_export_revision_member_v1(stepped, actor).must().key;
        let loaded = read_revisions(host, |port| load_export_revision(port, key));
        encode_export_revision_member_v1(&loaded.must(), actor).must()
    }

    /// The bytes of the member of `source`, which the page also addresses.
    fn member_of(
        host: &mut ErasureExecutionHostV1,
        actor: EntityId,
        (export_id, page): (EventId, &SubjectExportPageV1),
        source: ExportDataSourceV1,
    ) -> Vec<u8> {
        let member_ref = export_member_ref_v1(source);
        let item = page
            .members
            .iter()
            .find(|item| item.member_ref == member_ref)
            .ok_or("a member of the source")
            .must();
        let bytes = export_ok(member_bytes_of(host, actor, export_id, item.index)).must();
        let digest = item.content.map(|content| content.digest);
        assert_eq!(digest, Some(export_member_digest_v1(&bytes)));
        bytes
    }

    /// The results the seal of the one export keeps.
    fn sealed_results(
        host: &mut ErasureExecutionHostV1,
        actor: EntityId,
    ) -> Vec<ExportSealResultV1> {
        let claim = exports_events(host).must();
        let seal_id = decode_export_claim_v3(claim[0].payload.as_slice(), &is_export_results_root)
            .must()
            .seal_id
            .ok_or("a sealed export")
            .must();
        let loaded = host
            .command_sender()
            .must()
            .with_export_seals(|port| port.load_export_seal_of(seal_id, actor))
            .must();
        export_ok(export_loaded_seal(loaded))
            .must()
            .ok_or("a present seal")
            .must()
            .results
    }

    /// Every member of an export built in several steps has the bytes of the
    /// whole read at once, and every result has the digests of a build that
    /// reads its Timeline twice.
    #[test]
    fn a_stepped_export_has_the_bytes_and_digests_of_a_one_call_build() {
        for sqlite in [false, true] {
            let StageV1 {
                mut host,
                actor,
                root,
                directory: _directory,
                ..
            } = stage(sqlite, LARGE);
            append_many(&mut host, root, EntityId::new(), 1);
            let head = u64::try_from(LARGE).must() + 1;
            let fork = host
                .command_sender()
                .must()
                .fork_timeline(root, Seq::from_u64(head), "f")
                .must()
                .id();
            append_many(&mut host, fork, actor, LARGE);
            let results = recorded_results_root(&mut host, actor);
            seed_records(&mut host, results);
            append_many(&mut host, results, actor, LARGE);
            stored_revision(&mut host, GatewayRevisionKindV1::OptionSpec, actor);
            let admission = ExportAdmissionV1 {
                limits: ExportLimitsV1 {
                    build_budget: Duration::from_mins(1),
                    replay_time: Duration::from_mins(1),
                    ..ExportLimitsV1::SERVED
                },
                ..sealing()
            };
            let commit = fresh_export_commit(actor, "k-1", EVERY_CLASS);
            let export = export_ok(admit_export(&mut host, &commit, &admission)).must();
            let export_id = export.export_id;
            let page = export_ok(read_export_page(&mut host, actor, export_id, None)).must();
            let listed = (export_id, &page);
            let local_head = u64::try_from(LARGE).must() + 3;
            let cut = [(root, head), (fork, head - 1), (results, local_head)];
            require_claim(&mut host, &commit, &export.claim, cut);

            let mut expected = Vec::new();
            let mut members = Vec::new();
            for (timeline, local_head) in [(root, head), (fork, head - 1)] {
                let source = ExportDataSourceV1::Timeline(timeline, 1);
                let stepped = member_of(&mut host, actor, listed, source);
                let (bytes, sealed) = whole_timeline(&mut host, actor, (timeline, local_head));
                assert_eq!(stepped, bytes);
                expected.push(sealed);
                members.push((source, content_of(&bytes)));
            }
            expected.sort_by_key(|result| result.timeline_id);
            assert_eq!(sealed_results(&mut host, actor), expected);

            let source = ExportDataSourceV1::Ensemble(results, 1);
            let stepped = member_of(&mut host, actor, listed, source);
            let whole = whole_ensemble(&mut host, actor, (results, local_head));
            assert_eq!(stepped, whole);
            members.push((source, content_of(&whole)));

            assert_eq!(export.claim.revisions.len(), 2);
            for revision in &export.claim.revisions {
                let source = ExportDataSourceV1::Revision(revision.key);
                let stepped = member_of(&mut host, actor, listed, source);
                let whole = whole_revision(&mut host, actor, &stepped);
                assert_eq!(stepped, whole);
                members.push((source, content_of(&whole)));
            }

            require_manifest(&mut host, &page, &members);
        }
    }

    /// The claim of `commit` over the Timelines of `cut` and their heads.
    fn require_claim(
        host: &mut ErasureExecutionHostV1,
        commit: &ExportCommitV1,
        claim: &ExportClaimV3,
        cut: [(TimelineId, u64); 3],
    ) {
        let current = export_ok(export_binding_digest(host.gateway_mode_binding())).must();
        assert_eq!(claim.actor_entity_id, commit.actor);
        assert_eq!(claim.include, EVERY_CLASS);
        assert_eq!(claim.consent_ref, commit.consent_ref);
        assert_eq!(claim.consent_digest, commit.consent_digest);
        assert_eq!(claim.mode_profile_digest, current);
        assert_eq!(claim.produced_under_epochs, [NonZeroU64::MIN]);
        let mut timelines =
            cut.map(|(timeline, head)| pinned_export_timeline(timeline, head, true));
        timelines.sort_by_key(|pinned| pinned.timeline_id);
        assert_eq!(claim.timelines, timelines);
    }

    /// The manifest of `page` lists each of `members` with the content of the
    /// bytes read whole, and the records member it names.
    fn require_manifest(
        host: &mut ErasureExecutionHostV1,
        page: &SubjectExportPageV1,
        members: &[(ExportDataSourceV1, ExportMemberContentV1)],
    ) {
        let (actor, export_id) = (page.claim.actor_entity_id, page.export_id);
        let bytes = export_ok(member_bytes_of(host, actor, export_id, 0)).must();
        assert_eq!(page.manifest.digest, export_manifest_digest_v3(&bytes));
        let manifest = decode_export_manifest_v3(&bytes)
            .map_err(|error| error.to_string())
            .must();
        assert_eq!(manifest.export_id, export_id);
        assert_eq!(manifest.actor_entity_id, actor);
        assert_eq!(manifest.include, EVERY_CLASS);
        assert_eq!(manifest.produced_under, page.produced_under);
        assert_eq!(manifest.members.len(), members.len());
        for (source, content) in members {
            let listed = manifest
                .members
                .iter()
                .find(|member| member.row.source == *source)
                .ok_or("the manifest lists the member")
                .must();
            assert_eq!(listed.row.content, Some(*content), "{source:?}");
        }
        let records = export_ok(member_bytes_of(
            host,
            actor,
            export_id,
            page.member_count - 1,
        ));
        assert_eq!(manifest.replay_records, Some(content_of(&records.must())));
    }

    /// The content address and size of member `bytes`.
    fn content_of(bytes: &[u8]) -> ExportMemberContentV1 {
        ExportMemberContentV1 {
            digest: export_member_digest_v1(bytes),
            byte_size: u64::try_from(bytes.len()).must(),
        }
    }

    /// What runs before a fold step, with its Timeline and its number.
    type BeforeStep<'a> = dyn FnMut(&mut ErasureExecutionHostV1, Option<(TimelineId, usize)>) + 'a;

    /// Fold every Timeline of `fold`, running `before` ahead of each step with
    /// the Timeline and the number of that step of its fold; the steps made.
    fn fold_with(
        host: &mut ErasureExecutionHostV1,
        fold: &mut ExportFoldV1,
        before: &mut BeforeStep<'_>,
    ) -> ExportResult<usize> {
        let mut steps = 0;
        loop {
            let next = fold.next_timeline()?;
            let Some(mut timeline) = next else { break };
            for own_step in 1.. {
                steps += 1;
                before(host, Some((timeline.timeline(), own_step)));
                let step = export_fold_step(host, &mut timeline, &fold.context())?;
                fold.count(step);
                match step.progress {
                    ExportFoldProgressV1::More => {}
                    ExportFoldProgressV1::Folded => {
                        let ended = fold.ending(timeline).end()?;
                        fold.add(ended);
                        break;
                    }
                    ExportFoldProgressV1::Skipped(reason) => {
                        fold.skip(timeline.timeline(), reason);
                        break;
                    }
                }
            }
        }
        Ok(steps)
    }

    /// The fold steps of one export, its Timelines with a record and their
    /// Event counts, and those skipped.
    type FoldedRecords = (usize, Vec<(TimelineId, u64)>, Vec<ExportSkippedTimelineV1>);

    /// A sealing admission with times a slow runner does not meet, whose folds
    /// read at most `replay_read_bytes` of inherited history.
    fn sealing_reading(replay_read_bytes: u64) -> ExportAdmissionV1 {
        ExportAdmissionV1 {
            limits: ExportLimitsV1 {
                build_budget: Duration::from_mins(1),
                replay_time: Duration::from_mins(1),
                replay_read_bytes,
                ..ExportLimitsV1::SERVED
            },
            ..sealing()
        }
    }

    /// [`folded_under`] with the served read limit.
    fn folded_with(
        stage: &mut StageV1,
        key: &str,
        before: &mut BeforeStep<'_>,
    ) -> ExportResult<FoldedRecords> {
        let admission = sealing_reading(ExportLimitsV1::SERVED.replay_read_bytes);
        folded_under(stage, key, &admission, before)
    }

    /// A new export of `stage` under `key` and `admission`. `before` runs ahead
    /// of each fold step, and with nothing before the final step.
    fn folded_under(
        stage: &mut StageV1,
        key: &str,
        admission: &ExportAdmissionV1,
        before: &mut BeforeStep<'_>,
    ) -> ExportResult<FoldedRecords> {
        let commit = fresh_export_commit(stage.actor, key, EVENTS);
        let mut new = pinned(&mut stage.host, &commit, admission);
        while !new.build.step(&mut stage.host)? {
            new.build.hash_parts();
        }
        new.build.hash_parts();
        let mut fold = plan_export_fold(&mut new)?;
        let steps = fold_with(&mut stage.host, &mut fold, before)?;
        new.folded = Some(fold.into_folded());
        before(&mut stage.host, None);
        let now = Instant::now();
        let admitted = finish_new_export(&mut stage.host, &commit, admission, new, now)?;
        let (entries, skipped) = records_of(&mut stage.host, stage.actor, admitted.export_id)?;
        Ok((steps, entries, skipped))
    }

    /// Fork the Timeline of `stage` at its logical sequence `at`.
    fn fork_at(stage: &mut StageV1, at: u64) -> TimelineId {
        stage
            .host
            .command_sender()
            .must()
            .fork_timeline(stage.root, Seq::from_u64(at), "f")
            .must()
            .id()
    }

    /// A root of nine Events of 256 KiB counted bytes, and its Fork at the
    /// head.
    fn large_fork() -> (StageV1, TimelineId) {
        let mut stage = stage(false, 0);
        append_large(&mut stage.host, stage.root, stage.actor, 9);
        let fork = fork_at(&mut stage, 9);
        (stage, fork)
    }

    /// The built members of a new export of `stage` and the plan of their
    /// fold.
    fn planned(stage: &mut StageV1, admission: &ExportAdmissionV1) -> (NewExportV1, ExportFoldV1) {
        let commit = fresh_export_commit(stage.actor, "k-1", EVENTS);
        let mut new = pinned(&mut stage.host, &commit, admission);
        while !export_ok(new.build.step(&mut stage.host)).must() {}
        new.build.hash_parts();
        let fold = export_ok(plan_export_fold(&mut new)).must();
        (new, fold)
    }

    /// A fold step reads inherited Events until they reach 2 MiB.
    #[test]
    fn a_fold_step_reads_2_mib_of_inherited_events() {
        let (mut stage, fork) = large_fork();
        let root = stage.root;
        let folded = folded_with(&mut stage, "k-1", &mut |_, _| {});
        let (steps, entries, skipped) = export_ok(folded).must();
        // One step for the root and two for the Fork.
        assert_eq!(steps, 3);
        assert_eq!(skipped, []);
        let mut expected = [(root, 9), (fork, 9)];
        expected.sort_unstable();
        assert_eq!(entries, expected);
    }

    /// The bytes each fold step reads count against one limit.
    #[test]
    fn inherited_bytes_are_counted_across_fold_steps() {
        let (mut stage, fork) = large_fork();
        let root = stage.root;
        // One byte short of the nine inherited Events.
        let admission = sealing_reading(9 * (1 << 18) - 1);
        let folded = folded_under(&mut stage, "k-1", &admission, &mut |_, _| {});
        let (steps, entries, skipped) = export_ok(folded).must();
        assert_eq!(steps, 3);
        assert_eq!(entries, [(root, 9)]);
        assert_eq!(skipped, past_limit(&[fork]));
    }

    /// A step past a limit is skipped without a look at the pinned rows.
    #[test]
    fn a_fold_step_past_the_read_limit_checks_no_row() {
        let mut stage = stage(false, 1);
        let other = owned_root(&mut stage.host, stage.actor, 1);
        let fork = fork_at(&mut stage, 1);
        let (_new, mut fold) = planned(&mut stage, &sealing_reading(0));
        stage.host.freeze_timeline_for_test(other);
        let mut timeline = loop {
            let next = export_ok(fold.next_timeline()).must();
            let timeline = next.ok_or("the Fork is folded").must();
            if timeline.timeline() == fork {
                break timeline;
            }
        };
        let step = export_fold_step(&mut stage.host, &mut timeline, &fold.context());
        let skipped = ExportFoldProgressV1::Skipped(ExportSkipReasonV1::PastLimit);
        assert_eq!(export_ok(step).must().progress, skipped);
    }

    /// No Timeline is started once the build deadline has passed.
    #[test]
    fn a_fold_past_the_build_deadline_starts_no_timeline() {
        let mut stage = stage(false, 1);
        let commit = fresh_export_commit(stage.actor, "k-1", EVENTS);
        let mut new = pinned(&mut stage.host, &commit, &sealing());
        while !export_ok(new.build.step(&mut stage.host)).must() {}
        new.build.expire_for_test();
        let mut fold = export_ok(plan_export_fold(&mut new)).must();
        assert!(export_ok(fold.next_timeline()).must().is_none());
    }

    /// A key step between two commands of a fold ends it at the next one.
    #[test]
    fn a_key_step_ends_a_fold_before_its_next_step() {
        let mut stage = stage(false, LARGE);
        let (actor, root) = (stage.actor, stage.root);
        let mut calls = Vec::new();
        let mut stop = |host: &mut ErasureExecutionHostV1, at: Option<(TimelineId, usize)>| {
            calls.push(at.map(|(_, step)| step));
            assert!(host.stop_opened_data_for_test(&[root], actor));
        };
        let refused = folded_with(&mut stage, "k-1", &mut stop).map(drop);
        assert_eq!(refusal_text(refused), CHANGED);
        assert_eq!(calls, [Some(1)]);
    }

    /// The Events `build` keeps opened.
    fn kept(build: &ExportBuildV1) -> usize {
        build
            .members()
            .iter()
            .filter_map(|member| member.read.as_ref())
            .map(|read| read.events.as_slice().len())
            .sum()
    }

    /// A new export with a fold keeps its own Events; a page read keeps none.
    #[test]
    fn only_a_build_with_a_fold_keeps_opened_events() {
        let (mut stage, export_id) = exported_stage();
        let commit = fresh_export_commit(stage.actor, "k-2", EVENTS);
        let mut new = pinned(&mut stage.host, &commit, &sealing());
        while !export_ok(new.build.step(&mut stage.host)).must() {}
        assert_eq!(kept(&new.build), LARGE);
        let read = ExportPageReadV1 {
            export_id,
            principal_id: PRINCIPAL,
            actor: stage.actor,
            cursor: None,
        };
        let limits = ExportLimitsV1::SERVED;
        let pin = pin_export_page(&mut stage.host, &read, &limits, Instant::now());
        let (_, mut page) = export_ok(pin).must();
        while !export_ok(page.step(&mut stage.host)).must() {}
        assert_eq!(kept(&page), 0);
    }

    /// A pinned row that cannot be read refuses the page read that pins it,
    /// and a fresh request that pins it too.
    #[test]
    fn a_row_that_cannot_be_read_refuses_its_build() {
        for (statement, refuses_new) in [
            ("UPDATE timeline_owners SET key_epoch = NULL", true),
            ("UPDATE gateway_revisions SET principal_id = x'00'", true),
            ("UPDATE gateway_export_seals SET content = 'x'", false),
        ] {
            let StageV1 {
                mut host,
                actor,
                directory,
                ..
            } = stage(true, 1);
            let commit = fresh_export_commit(actor, "k-1", BOTH);
            let admitted = export_ok(admit_export(&mut host, &commit, &sealing())).must();
            drop(host);
            let directory = directory.ok_or("a SQLite stage").must();
            // A write by another connection stops every read of an open host,
            // so the row changes while none is open.
            let changed = rusqlite::Connection::open(directory.path().join("signed.db"))
                .and_then(|connection| {
                    connection.execute_batch("PRAGMA ignore_check_constraints=ON")?;
                    connection.execute(statement, [])
                })
                .must();
            assert!(changed >= 1, "{statement}");
            let mut host = reopened_export_host(&directory);
            host.assign_test_person_key(actor).must();
            let read = ExportPageReadV1 {
                export_id: admitted.export_id,
                principal_id: PRINCIPAL,
                actor,
                cursor: None,
            };
            let limits = ExportLimitsV1::SERVED;
            let page = pin_export_page(&mut host, &read, &limits, Instant::now());
            let refused = refusal_text(page.map(drop));
            assert!(refused.starts_with("Store("), "{statement}: {refused}");
            let second = fresh_export_commit(actor, "k-2", BOTH);
            let again = admit_export(&mut host, &second, &served());
            assert_eq!(again.is_err(), refuses_new, "{statement}");
        }
    }

    /// A refused fold step whose pinned rows can no longer be read is
    /// answered with the refusal of that read.
    #[test]
    fn a_refused_fold_step_over_unreadable_rows_is_not_skipped() {
        let mut stage = stage(true, 1);
        let fork = fork_at(&mut stage, 1);
        let (_new, mut fold) = planned(&mut stage, &sealing());
        let mut timeline = loop {
            let next = export_ok(fold.next_timeline()).must();
            let timeline = next.ok_or("the Fork is folded").must();
            if timeline.timeline() == fork {
                break timeline;
            }
        };
        let directory = stage.directory.as_ref().ok_or("a SQLite stage").must();
        rusqlite::Connection::open(directory.path().join("signed.db"))
            .and_then(|connection| connection.execute("CREATE TABLE elsewhere (x)", []))
            .must();
        let step = export_fold_step(&mut stage.host, &mut timeline, &fold.context());
        assert_eq!(refusal_text(step.map(drop)), CHANGED);
    }

    /// A Timeline of one Event, its Fork at the head and the pinned export of
    /// both, on a store worker.
    async fn pinned_on_executor(
        admission: &Arc<ExportAdmissionV1>,
    ) -> (StoreExecutor, [TimelineId; 2], ExportCommitV1, NewExportV1) {
        let mut stage = stage(false, 1);
        let timelines = [stage.root, fork_at(&mut stage, 1)];
        let commit = fresh_export_commit(stage.actor, "k-1", EVENTS);
        let executor = executor_of(stage.host);
        let pinning = Arc::clone(admission);
        let new = executor
            .subject_export_command(move |host| Ok(pinned(host, &commit, &pinning)))
            .await
            .must();
        (executor, timelines, commit, export_ok(new).must())
    }

    /// The store worker's fold records a Fork past the read limit as skipped.
    #[tokio::test]
    async fn the_store_worker_fold_skips_a_fork_past_the_read_limit() {
        let admission = Arc::new(sealing_reading(0));
        let (executor, [root, fork], commit, new) = pinned_on_executor(&admission).await;
        let new = export_ok(executor.build_new_export(new, &|| true).await)
            .must()
            .ok_or("the export is wanted")
            .must();
        let done = executor
            .subject_export_command(move |host| {
                finish_new_export(host, &commit, &admission, new, Instant::now())
                    .and_then(|admitted| records_of(host, commit.actor, admitted.export_id))
            })
            .await
            .must();
        let records = export_ok(done).must();
        assert_eq!(records, (vec![(root, 1)], past_limit(&[fork])));
        executor.shutdown().await.must();
        drop(executor);
    }

    /// The store worker's fold ends once the export is no longer wanted, and
    /// with the retryable failure once a key step stopped its build.
    #[tokio::test]
    async fn the_store_worker_fold_ends_when_unwanted_or_stopped() {
        for stopped in [false, true] {
            let admission = Arc::new(sealing_reading(0));
            let (executor, _, _, new) = pinned_on_executor(&admission).await;
            let stop = new.build.stop();
            let calls = AtomicUsize::new(0);
            // The first call is before the build step, the second before the
            // first fold step.
            let wanted = || {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return true;
                }
                stop.store(stopped, Ordering::SeqCst);
                stopped
            };
            let answer = export_ok(executor.build_new_export(new, &wanted).await);
            let expected = if stopped {
                Err(CHANGED.to_owned())
            } else {
                Ok(false)
            };
            assert_eq!(answer.map(|new| new.is_some()), expected);
            executor.shutdown().await.must();
            drop(executor);
        }
    }

    /// Before every fold step and before the final step a Timeline is created,
    /// an unpinned Timeline is frozen and, once, an unpinned revision erased:
    /// the folds go on and end after the same steps with the same records.
    #[test]
    fn what_is_added_or_erased_beside_the_fold_never_restarts_it() {
        for sqlite in [false, true] {
            for changed in [false, true] {
                let mut stage = stage(sqlite, 2 * LARGE);
                let (actor, root) = (stage.actor, stage.root);
                let head = u64::try_from(2 * LARGE).must();
                let fork = stage
                    .host
                    .command_sender()
                    .must()
                    .fork_timeline(root, Seq::from_u64(head), "f")
                    .must()
                    .id();
                let stranger = EntityId::new();
                stage.host.assign_test_person_key(stranger).must();
                let kind = GatewayRevisionKindV1::Preference;
                let revision = stored_revision(&mut stage.host, kind, stranger);
                let mut erased = false;
                let mut disturb =
                    |host: &mut ErasureExecutionHostV1, _: Option<(TimelineId, usize)>| {
                        if changed {
                            let unpinned = owned_root(host, stranger, 1);
                            append_many(host, root, actor, 1);
                            host.freeze_timeline_for_test(unpinned);
                            if !erased {
                                erase(host, kind, &revision).must();
                                erased = true;
                            }
                        }
                    };
                let folded = folded_with(&mut stage, "k-1", &mut disturb);
                let (steps, entries, skipped) = export_ok(folded).must();
                assert_eq!(steps, 8, "{changed}");
                assert_eq!(skipped, []);
                let mut expected = [(root, head), (fork, head)];
                expected.sort_unstable();
                assert_eq!(entries, expected);
            }
        }
    }

    /// A build step that passes its command deadline is the deadline failure;
    /// a fold step that does skips its Timeline and those not yet folded, and
    /// the export succeeds.
    #[tokio::test]
    async fn a_step_past_its_command_deadline_ends_the_build_or_skips_the_fold() {
        let StageV1 {
            mut host,
            actor,
            root,
            ..
        } = stage(false, 1);
        let timelines = with_two_more_roots(&mut host, actor, root);
        let executor = executor_of(host);
        let expiring = executor.with_command_deadline_for_test(Duration::ZERO);
        let commit = fresh_export_commit(actor, "k-1", EVENTS);
        let admission = Arc::new(sealing());
        let pin = |commit: ExportCommitV1| {
            let pinning = Arc::clone(&admission);
            executor.subject_export_command(move |host| Ok(pinned(host, &commit, &pinning)))
        };
        let other = fresh_export_commit(actor, "k-0", EVENTS);
        let late = export_ok(pin(other).await.must()).must();
        let refused = expiring.run_export_build(late.build, &|| true).await;
        assert_eq!(
            refusal_text(refused.map(drop)),
            "Gateway(StoreExecutorDeadlineExceeded)"
        );

        let mut new = export_ok(pin(commit).await.must()).must();
        let built = executor.run_export_build(new.build, &|| true).await;
        new.build = export_ok(built).must().ok_or("the export is wanted").must();
        let new = export_ok(expiring.fold_new_export(new, &|| true).await)
            .must()
            .ok_or("the export is wanted")
            .must();
        drop(expiring);
        let done = executor
            .subject_export_command(move |host| {
                finish_new_export(host, &commit, &admission, new, Instant::now()).map(|admitted| {
                    let records = records_of(host, actor, admitted.export_id);
                    (records, beside_the_unfolded(host, actor, admitted))
                })
            })
            .await
            .must();
        let (records, [folded, unfolded]) = export_ok(done).must();
        assert_eq!(
            export_ok(records).must(),
            (Vec::new(), past_limit(&timelines))
        );
        assert_eq!(folded.0, pinned_of_one_event(timelines));
        assert_eq!(folded.1.len(), 3);
        assert_eq!(folded, unfolded);
        executor.shutdown().await.must();
        drop(executor);
    }

    /// A freeze or a key step after the last fold step ends the export.
    #[test]
    fn a_change_between_the_last_fold_step_and_the_final_step_ends_the_export() {
        for pend in [false, true] {
            let mut stage = stage(false, LARGE);
            let (actor, root) = (stage.actor, stage.root);
            let mut steps = 0;
            let mut change = |host: &mut ErasureExecutionHostV1,
                              at: Option<(TimelineId, usize)>| {
                if at.is_some() {
                    steps += 1;
                } else if pend {
                    host.pend_test_person_key(actor).must();
                } else {
                    host.freeze_timeline_for_test(root);
                }
            };
            let refused = folded_with(&mut stage, "k-1", &mut change).map(drop);
            assert_eq!(refusal_text(refused), CHANGED, "{pend}");
            assert_eq!(steps, 2);
            assert!(exports_events(&mut stage.host).must().is_empty());
        }
    }

    /// A freeze of an ancestor that a fold step meets ends the export; one
    /// lifted before that step changes nothing.
    #[test]
    fn an_ancestor_frozen_between_two_fold_steps_ends_the_export_only_when_met() {
        for sqlite in [false, true] {
            let mut stage = stage(sqlite, LARGE);
            let root = stage.root;
            let fork = stage
                .host
                .command_sender()
                .must()
                .fork_timeline(root, Seq::from_u64(2_050), "f")
                .must()
                .id();
            let mut met = |host: &mut ErasureExecutionHostV1, at: Option<(TimelineId, usize)>| {
                if at == Some((fork, 2)) {
                    host.freeze_timeline_for_test(root);
                }
            };
            let refused = folded_with(&mut stage, "k-1", &mut met).map(drop);
            assert_eq!(refusal_text(refused), CHANGED);
            assert!(exports_events(&mut stage.host).must().is_empty());
            stage.host.lift_timeline_freeze_for_test(root);
            let mut unmet = |host: &mut ErasureExecutionHostV1, at: Option<(TimelineId, usize)>| {
                if at == Some((fork, 2)) {
                    host.freeze_timeline_for_test(root);
                    host.lift_timeline_freeze_for_test(root);
                }
            };
            let folded = folded_with(&mut stage, "k-1", &mut unmet);
            let (_, entries, skipped) = export_ok(folded).must();
            let mut expected = [(root, 2_050), (fork, 2_050)];
            expected.sort_unstable();
            assert_eq!(entries, expected);
            assert_eq!(skipped, []);
        }
    }
}
