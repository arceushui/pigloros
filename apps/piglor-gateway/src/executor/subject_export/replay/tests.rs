//! Export seals, `EXP1` and the manifest signature on a bound in-memory host.

use pos_conformance::draft_execution_profile_bytes_v1;
use std::time::Duration;

use pos_core::{
    store::EventStore as _, subject_exports_timeline, CanonicalBytes, ConsentAuthorityErrorV1,
    EventDraft, ExportSealErasureHostV1, Kind, Seq, TimelineMeta,
};
use pos_runtime::{
    decode_export_claim_v3, decode_export_manifest_v3, decode_export_replay_records_v1,
    encode_export_claim_v3, export_claim_entity_v1, export_manifest_digest_v3,
    export_manifest_signature_payload_v1, export_member_digest_v1, export_record_digest_v1,
    subject_export_claim_key_v1, ExportClaimV3, ExportExpectedFormV1, ExportReplayRecordsV1,
    SubjectExportClassV1, SubjectExportMemberFactV1, SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1,
};

use super::super::tests::{
    admit_export, append_export_event, claim_of, export_admission_of, export_host, export_ok,
    exports_events, fresh_export_commit, member_bytes_of, owned_root, raw_claim, read_export_page,
    refusal_text, seeded_export_host, MustV1, EVENTS, PRINCIPAL,
};
use super::super::{
    is_export_results_root, pin_new_export, pins::ExportRowIdV1, sign_export_page,
    AdmittedExportV1, ExportAdmissionV1, ExportCommitV1, ExportPinV1, NewExportV1,
};
use super::*;
use crate::export_signer::serve_export_signer;

const SEAL: [u8; 16] = [3; 16];

fn release() -> ExportReplayReleaseV1 {
    ExportReplayReleaseV1 {
        epf1: draft_execution_profile_bytes_v1("replay-v1").must(),
        tps1: b"trust-policy".to_vec(),
        continuity: None,
        evaluator_digest: [7; 32],
    }
}

fn sealing(limits: ExportLimitsV1) -> ExportAdmissionV1 {
    ExportAdmissionV1 {
        release: Some(release()),
        ..export_admission_of(limits)
    }
}

/// A host whose `actor` has a person key, so that a seal can be written.
fn keyed_host(actor: EntityId) -> ErasureExecutionHostV1 {
    let mut host = export_host();
    host.assign_test_person_key(actor).must();
    host
}

fn admitted(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    limits: ExportLimitsV1,
) -> AdmittedExportV1 {
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    export_ok(admit_export(host, &commit, &sealing(limits))).must()
}

/// The seal the stored claim of the one export names.
fn named_seal(host: &mut ErasureExecutionHostV1) -> Option<[u8; 16]> {
    let events = exports_events(host).must();
    decode_export_claim_v3(events[0].payload.as_slice(), &is_export_results_root)
        .must()
        .seal_id
}

fn records_of(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    export: &AdmittedExportV1,
    index: u64,
) -> ExportReplayRecordsV1 {
    let bytes = export_ok(member_bytes_of(host, actor, export.export_id, index)).must();
    decode_export_replay_records_v1(&bytes).must()
}

fn fork_at_head(host: &mut ErasureExecutionHostV1, parent: TimelineId) -> TimelineId {
    host.command_sender()
        .must()
        .fork_timeline(parent, Seq::from_u64(1), "f")
        .must()
        .id()
}

#[test]
fn a_sealed_export_lists_a_record_for_each_timeline_and_signs_them() {
    let actor = EntityId::new();
    let mut host = keyed_host(actor);
    let plain = owned_root(&mut host, actor, 1);
    let hidden = owned_root(&mut host, actor, 1);
    append_export_event(&mut host, hidden, EntityId::new(), "note", vec![9]);
    let export = admitted(&mut host, actor, ExportLimitsV1::SERVED);
    assert!(named_seal(&mut host).is_some());

    let page = export_ok(read_export_page(&mut host, actor, export.export_id, None)).must();
    assert_eq!((page.member_count, page.members.len()), (4, 4));
    let last = page.members[3];
    assert_eq!(
        (last.index, last.class),
        (3, SubjectExportClassV1::ReproManifest)
    );

    let records = records_of(&mut host, actor, &export, 3);
    let bytes = export_ok(member_bytes_of(&mut host, actor, export.export_id, 3)).must();
    assert_eq!(
        last.content.map(|content| content.digest),
        Some(export_member_digest_v1(&bytes))
    );
    assert_eq!(records.entries.len(), 2);
    assert!(records.skipped.is_empty());
    let forms: Vec<_> = records
        .entries
        .iter()
        .map(|entry| (entry.timeline_id, entry.expected_form, entry.event_count))
        .collect();
    let mut expected = [
        (plain, ExportExpectedFormV1::Plain, 1),
        (hidden, ExportExpectedFormV1::Commitment, 2),
    ];
    expected.sort_by_key(|(timeline, ..)| *timeline);
    assert_eq!(forms, expected);

    let manifest_bytes = export_ok(member_bytes_of(&mut host, actor, export.export_id, 0)).must();
    assert_eq!(
        page.manifest.digest,
        export_manifest_digest_v3(&manifest_bytes)
    );
    let manifest = decode_export_manifest_v3(&manifest_bytes).must();
    let listed: Vec<_> = manifest
        .members
        .iter()
        .map(|member| member.record_digest)
        .collect();
    let digests: Vec<_> = records
        .entries
        .iter()
        .map(|entry| Some(export_record_digest_v1(&entry.manifest)))
        .collect();
    assert_eq!(listed, digests);
    assert_eq!(
        manifest.replay_records.map(|content| content.digest),
        last.content.map(|content| content.digest)
    );
    // A data member of a sealed export is still built alone.
    let first = export_ok(member_bytes_of(&mut host, actor, export.export_id, 1)).must();
    assert_eq!(
        page.members[1].content.map(|content| content.digest),
        Some(export_member_digest_v1(&first))
    );

    let unsigned = export_ok(sign_export_page(&mut host, page.clone(), None)).must();
    assert_eq!(unsigned.signature, None);
    let host_key = serve_export_signer(&mut host, true, None)
        .must()
        .ok_or("no export key")
        .must();
    let signed = export_ok(sign_export_page(&mut host, page.clone(), Some(&host_key))).must();
    let signature = signed.signature.ok_or("not signed").must();
    assert_eq!(signature.identity, host_key.identity());
    let message = [
        b"pigloros/role-signature/v1".as_slice(),
        &14_u32.to_be_bytes(),
        b"piglor-gateway",
        &[11],
        &1_u64.to_be_bytes(),
        export_manifest_signature_payload_v1(page.manifest.digest).as_slice(),
    ]
    .concat();
    ed25519_dalek::VerifyingKey::from_bytes(&signature.public_key)
        .must()
        .verify_strict(
            &message,
            &ed25519_dalek::Signature::from_bytes(&signature.signature),
        )
        .must();
    // A store whose registry does not hold the key refuses to sign with it.
    let refused = sign_export_page(&mut export_host(), page, Some(&host_key));
    assert_eq!(refusal_text(refused), "Internal");
}

#[test]
fn only_the_registered_export_key_signs_a_manifest() {
    let mut host = export_host();
    let own = serve_export_signer(&mut host, true, None)
        .must()
        .ok_or("no signer")
        .must();
    let other = serve_export_signer(&mut export_host(), true, None)
        .must()
        .ok_or("no signer")
        .must();
    for (signer, signed) in [(Some(&own), true), (Some(&other), false), (None, false)] {
        assert_eq!(
            export_manifest_signed(&mut host, signer, [9; 32]),
            Ok(signed)
        );
    }
}

#[test]
fn an_actor_without_a_person_key_gets_an_export_without_a_seal() {
    let actor = EntityId::new();
    let mut host = export_host();
    owned_root(&mut host, actor, 1);
    let export = admitted(&mut host, actor, ExportLimitsV1::SERVED);
    assert_eq!(named_seal(&mut host), None);
    let page = export_ok(read_export_page(&mut host, actor, export.export_id, None)).must();
    assert_eq!(page.member_count, 2);
}

#[test]
fn an_export_without_a_readable_timeline_has_no_seal() {
    let actor = EntityId::new();
    let mut host = keyed_host(actor);
    admitted(&mut host, actor, ExportLimitsV1::SERVED);
    assert_eq!(named_seal(&mut host), None);
}

/// Each limit leaves the Timeline past it without a record.
#[test]
fn a_timeline_past_a_replay_limit_is_named_as_skipped() {
    let actor = EntityId::new();
    let mut host = keyed_host(actor);
    let root = owned_root(&mut host, actor, 1);
    let export = admitted(
        &mut host,
        actor,
        ExportLimitsV1 {
            replay_time: Duration::ZERO,
            ..ExportLimitsV1::SERVED
        },
    );
    let records = records_of(&mut host, actor, &export, 2);
    assert!(records.entries.is_empty());
    assert_eq!(
        records.skipped,
        [ExportSkippedTimelineV1 {
            timeline_id: root,
            reason: ExportSkipReasonV1::PastLimit,
        }]
    );
}

#[test]
fn a_fork_past_the_inherited_read_limit_is_skipped_and_its_root_is_not() {
    let actor = EntityId::new();
    let mut host = keyed_host(actor);
    let root = owned_root(&mut host, actor, 1);
    let fork = fork_at_head(&mut host, root);
    let export = admitted(
        &mut host,
        actor,
        ExportLimitsV1 {
            replay_read_bytes: 0,
            ..ExportLimitsV1::SERVED
        },
    );
    let records = records_of(&mut host, actor, &export, 3);
    assert_eq!(records.entries.len(), 1);
    assert_eq!(records.entries[0].timeline_id, root);
    assert_eq!(records.skipped.len(), 1);
    assert_eq!(records.skipped[0].timeline_id, fork);
}

#[test]
fn a_fork_folds_its_inherited_events() {
    let actor = EntityId::new();
    let mut host = keyed_host(actor);
    let root = owned_root(&mut host, actor, 1);
    let fork = fork_at_head(&mut host, root);
    let export = admitted(&mut host, actor, ExportLimitsV1::SERVED);
    let records = records_of(&mut host, actor, &export, 3);
    let counted = records
        .entries
        .iter()
        .find(|entry| entry.timeline_id == fork)
        .map(|entry| (entry.event_count, entry.expected_form));
    assert_eq!(counted, Some((1, ExportExpectedFormV1::Plain)));
}

/// The pinned volume of `commit`, built to its end.
fn built_new(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    admission: &ExportAdmissionV1,
) -> NewExportV1 {
    let pinned = pin_new_export(host, commit, admission, Instant::now());
    let mut new = match export_ok(pinned).must() {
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

/// Fold every Timeline of `new` on this thread.
fn folded_of(
    host: &mut ErasureExecutionHostV1,
    new: &mut NewExportV1,
) -> ExportResult<FoldedExportV1> {
    let mut fold = plan_export_fold(new)?;
    loop {
        let next = fold.next_timeline()?;
        let Some(mut timeline) = next else { break };
        loop {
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
    Ok(fold.into_folded())
}

/// A host over another person's root, whose one Event is of `author`, and a
/// Fork of it that `actor` owns.
fn fork_of_anothers_root(
    directory: &tempfile::TempDir,
    (actor, other): (EntityId, EntityId),
    author: EntityId,
) -> (ErasureExecutionHostV1, TimelineId) {
    seeded_export_host(directory, |store| {
        let meta = TimelineMeta::root_owned("r", other);
        let root = store.create_timeline_with_meta(meta).must().id();
        let payload = CanonicalBytes::from_vec(vec![1]);
        let draft = EventDraft::new(author, Kind::new("note"), payload);
        store.append(root, &[draft]).must();
        let at = Seq::from_u64(1);
        let meta = TimelineMeta::forked_from_owned(root, at, "f", actor);
        store.create_timeline_with_meta(meta).must().id()
    })
}

/// Another person's ancestor hides a Fork that inherits only Events of the
/// actor, so no row of its history is withheld.
#[test]
fn another_persons_ancestor_hides_a_fork_without_a_withheld_row() {
    let directory = tempfile::tempdir().must();
    let (actor, other) = (EntityId::new(), EntityId::new());
    let (mut host, fork) = fork_of_anothers_root(&directory, (actor, other), actor);
    host.assign_test_person_key(actor).must();
    host.assign_test_person_key(other).must();
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let admission = sealing(ExportLimitsV1::SERVED);
    let mut new = built_new(&mut host, &commit, &admission);
    let folded = export_ok(folded_of(&mut host, &mut new)).must();
    let results: Vec<_> = folded
        .results
        .iter()
        .map(|result| (result.timeline_id, result.event_count, result.hidden))
        .collect();
    assert_eq!(
        (results, folded.skipped),
        (vec![(fork, 1, true)], Vec::new())
    );
}

/// An ancestor the export leaves out hides its Fork, though the actor owns
/// both.
#[test]
fn a_fork_of_a_left_out_timeline_is_hidden() {
    let actor = EntityId::new();
    let mut host = keyed_host(actor);
    let root = owned_root(&mut host, actor, 1);
    let fork = fork_at_head(&mut host, root);
    let mut admission = sealing(ExportLimitsV1::SERVED);
    admission.excluded.host_roots.push(root);
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let mut new = built_new(&mut host, &commit, &admission);
    let folded = export_ok(folded_of(&mut host, &mut new)).must();
    let results: Vec<_> = folded
        .results
        .iter()
        .map(|result| (result.timeline_id, result.event_count, result.hidden))
        .collect();
    assert_eq!(
        (results, folded.skipped),
        (vec![(fork, 1, true)], Vec::new())
    );
}

/// The ancestor is another person's root. While its key waits for its
/// destruction at the pin, the store freezes the Fork with it, so the Fork's
/// member is not read and has neither a result nor a skip.
#[test]
fn a_fork_of_an_ancestor_with_a_pending_key_is_a_frozen_member() {
    for pending in [false, true] {
        let directory = tempfile::tempdir().must();
        let (actor, other) = (EntityId::new(), EntityId::new());
        let (mut host, fork) = fork_of_anothers_root(&directory, (actor, other), other);
        host.assign_test_person_key(actor).must();
        host.assign_test_person_key(other).must();
        if pending {
            host.pend_test_person_key(other).must();
        }
        let commit = fresh_export_commit(actor, "k-1", EVENTS);
        let admission = sealing(ExportLimitsV1::SERVED);
        let mut new = built_new(&mut host, &commit, &admission);
        let folded = export_ok(folded_of(&mut host, &mut new)).must();
        let frozen = new.build.members().iter().any(|member| {
            member.row.source == ExportDataSourceV1::Timeline(fork, 1)
                && member.row.fact == SubjectExportMemberFactV1::TimelineFrozen
        });
        // Another person's ancestor hides the Fork's history.
        let results: Vec<_> = folded
            .results
            .iter()
            .map(|result| (result.timeline_id, result.event_count, result.hidden))
            .collect();
        let expected = if pending {
            Vec::new()
        } else {
            vec![(fork, 1, true)]
        };
        assert_eq!(
            (frozen, results, folded.skipped),
            (pending, expected, Vec::new())
        );
    }
}

/// A pinned ancestor row that is not readable gives its Fork no result. No
/// store answers so beside a readable Fork, so the row is changed after the
/// pin.
#[test]
fn a_fork_over_an_unreadable_pinned_ancestor_is_skipped() {
    let actor = EntityId::new();
    let mut host = keyed_host(actor);
    let root = owned_root(&mut host, actor, 1);
    let fork = fork_at_head(&mut host, root);
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let admission = sealing(ExportLimitsV1::SERVED);
    let mut new = built_new(&mut host, &commit, &admission);
    new.build.freeze_pinned_row(ExportRowIdV1::Timeline(root));
    let folded = export_ok(folded_of(&mut host, &mut new)).must();
    let mut expected = [root, fork].map(|timeline_id| ExportSkippedTimelineV1 {
        timeline_id,
        reason: ExportSkipReasonV1::AncestorUnreadable,
    });
    expected.sort_by_key(|skipped| skipped.timeline_id);
    assert_eq!(
        (folded.results.len(), folded.skipped),
        (0, expected.to_vec())
    );
}

/// The volume that follows `previous`, sealed under `limits`.
fn next_volume(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    (key, previous): (&str, EventId),
    limits: ExportLimitsV1,
) -> AdmittedExportV1 {
    let commit = ExportCommitV1 {
        continue_from: Some(previous),
        ..fresh_export_commit(actor, key, EVENTS)
    };
    export_ok(admit_export(host, &commit, &sealing(limits))).must()
}

/// The Timelines, Event counts and forms of the records that `export`
/// serves.
fn recorded_of(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    export: &AdmittedExportV1,
) -> Vec<(TimelineId, u64, ExportExpectedFormV1)> {
    let page = export_ok(read_export_page(host, actor, export.export_id, None)).must();
    records_of(host, actor, export, page.member_count - 1)
        .entries
        .iter()
        .map(|entry| (entry.timeline_id, entry.event_count, entry.expected_form))
        .collect()
}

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

/// A volume that holds no whole Timeline has no seal, and a Timeline that a
/// volume cuts has no record.
#[test]
fn only_the_whole_timelines_of_a_volume_are_sealed() {
    let actor = EntityId::new();
    let mut host = keyed_host(actor);
    root_at(&mut host, actor, 1, 3);
    let whole = root_at(&mut host, actor, 2, 1);
    // Each Event is read as 69 bytes: two of them to a volume.
    let limits = ExportLimitsV1 {
        read_bytes: 138,
        ..ExportLimitsV1::SERVED
    };
    let first = admitted(&mut host, actor, limits);
    assert_eq!(first.claim.seal_id, None);
    let second = next_volume(&mut host, actor, ("k-2", first.export_id), limits);
    assert!(second.claim.seal_id.is_some());
    assert_eq!(
        recorded_of(&mut host, actor, &second),
        [(whole, 1, ExportExpectedFormV1::Plain)]
    );
}

/// A Timeline split inside one volume has one record.
#[test]
fn a_split_timeline_has_one_record() {
    let actor = EntityId::new();
    let mut host = keyed_host(actor);
    let root = owned_root(&mut host, actor, 6);
    let limits = ExportLimitsV1 {
        part_read_bytes: 138,
        ..ExportLimitsV1::SERVED
    };
    let export = admitted(&mut host, actor, limits);
    assert_eq!(export.claim.timelines[0].later_parts, [3, 5]);
    assert_eq!(
        recorded_of(&mut host, actor, &export),
        [(root, 6, ExportExpectedFormV1::Plain)]
    );
}

/// An ancestor that is in another volume is not hidden, and stays pinned when
/// the volume leaves a later Timeline out.
#[test]
fn a_fork_of_a_timeline_of_an_earlier_volume_is_not_hidden() {
    let actor = EntityId::new();
    let mut host = keyed_host(actor);
    let root = root_at(&mut host, actor, 1, 1);
    let fork = fork_at_head(&mut host, root);
    root_at(&mut host, actor, u128::MAX, 1);
    let limits = ExportLimitsV1 {
        data_members: 1,
        ..ExportLimitsV1::SERVED
    };
    let first = admitted(&mut host, actor, limits);
    let second = next_volume(&mut host, actor, ("k-2", first.export_id), limits);
    assert_eq!(
        recorded_of(&mut host, actor, &second),
        [(fork, 1, ExportExpectedFormV1::Plain)]
    );
}

/// An erased seal leaves `EXP1` without shared inputs or records.
#[test]
fn an_erased_seal_leaves_an_empty_member_and_another_manifest() {
    let actor = EntityId::new();
    let mut host = keyed_host(actor);
    owned_root(&mut host, actor, 1);
    let export = admitted(&mut host, actor, ExportLimitsV1::SERVED);
    let before = export_ok(read_export_page(&mut host, actor, export.export_id, None)).must();
    let seal_id = named_seal(&mut host).ok_or("no seal").must();
    let permit = ExportSealErasureHostV1::new().authorize_erasure(seal_id);
    host.command_sender()
        .must()
        .with_export_seals(|port| port.erase_subject_content(Vec::new(), vec![permit]))
        .must()
        .must();

    let records = records_of(&mut host, actor, &export, 2);
    assert_eq!(records.shared, None);
    assert!(records.entries.is_empty() && records.skipped.is_empty());
    let after = export_ok(read_export_page(&mut host, actor, export.export_id, None)).must();
    assert_eq!(after.member_count, before.member_count);
    assert_ne!(after.manifest.digest, before.manifest.digest);
}

#[test]
fn a_claim_that_names_an_absent_seal_fails_closed() {
    let actor = EntityId::new();
    let mut host = export_host();
    let claim = claim_of(actor, Vec::new(), Vec::new());
    let export_id = raw_claim_with_seal(&mut host, &claim);
    let read = read_export_page(&mut host, actor, export_id, None);
    assert_eq!(refusal_text(read), "Internal");
}

fn raw_claim_with_seal(host: &mut ErasureExecutionHostV1, claim: &ExportClaimV3) -> EventId {
    // An unsealed claim first, which opens the `exports` Timeline.
    raw_claim(host, claim, "open");
    let sealed = ExportClaimV3 {
        seal_id: Some(SEAL),
        ..claim.clone()
    };
    let payload = encode_export_claim_v3(&sealed, &is_export_results_root).must();
    let entity = export_claim_entity_v1(&subject_export_claim_key_v1(
        PRINCIPAL,
        claim.actor_entity_id,
        "sealed",
    ));
    append_export_event(
        host,
        subject_exports_timeline(),
        entity,
        SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1,
        payload,
    )
    .id
}

#[test]
fn a_history_that_is_not_read_skips_its_timeline_or_fails() {
    let skip = |error| export_ok(export_history_skip(error)).must();
    let frozen = ExportReadErrorV1::Host(ErasureHostErrorV1::AccessFrozen);
    for error in [frozen, ExportReadErrorV1::Incomplete] {
        assert_eq!(skip(error), ExportSkipReasonV1::AncestorUnreadable);
    }
    for error in [
        ExportReadErrorV1::ReadBytesExceeded,
        ExportReadErrorV1::DeadlineExceeded,
    ] {
        assert_eq!(skip(error), ExportSkipReasonV1::PastLimit);
    }
    let host = ExportReadErrorV1::Host(ErasureHostErrorV1::AdapterFailure);
    assert!(refusal_text(export_history_skip(host)).starts_with("Store("));
    let consent = ExportReadErrorV1::Consent(ConsentAuthorityErrorV1::Quarantined);
    assert!(refusal_text(export_history_skip(consent)).starts_with("Store(ConsentAuthority"));
}

#[test]
fn a_fold_without_a_result_skips_its_timeline_or_fails() {
    use ExportTimelineResultErrorV1 as Error;
    let skip = |error| export_ok(export_fold_skip(&error)).must();
    assert_eq!(skip(Error::Stopped), ExportSkipReasonV1::PastLimit);
    assert_eq!(
        refusal_text(export_fold_skip(&Error::Unavailable)),
        "Store(ErasureContainmentUnavailable)"
    );
    let encoding = Error::Encoding(CoreError::CanonicalCborSerialization("x".to_owned()));
    for error in [Error::NonCanonicalOrder, encoding] {
        assert_eq!(refusal_text(export_fold_skip(&error)), "Internal");
    }
}

#[test]
fn a_seal_commit_refusal_leaves_no_seal_or_fails() {
    use ExportSealErrorV1 as Error;
    let outcome = |committed| export_seal_commit_outcome(committed, SEAL);
    assert_eq!(export_ok(outcome(Ok(()))).must(), Some(SEAL));
    for error in [
        Error::SubjectFrozen,
        Error::PersonKeyNotActive,
        Error::SubjectSealLimit,
    ] {
        assert_eq!(export_ok(outcome(Err(error))).must(), None);
    }
    assert!(refusal_text(outcome(Err(Error::Unavailable))).starts_with("Store("));
    for error in [Error::InvalidRecord, Error::SealExists] {
        assert_eq!(refusal_text(outcome(Err(error))), "Internal");
    }
}

#[test]
fn a_loaded_seal_is_opened_erased_or_refused() {
    use ExportSealErrorV1 as Error;
    let seal = ExportSealV1::new([5; 32], release(), BTreeMap::new(), Vec::new(), Vec::new());
    let bytes = encode_export_seal_v1(&seal).must();
    let present = |bytes: Vec<u8>| Ok(Some(ExportSealStateV1::Present(bytes.into())));
    let loaded = export_ok(export_loaded_seal(present(bytes))).must();
    assert_eq!(loaded.map(|seal| seal.evaluator_digest), Some([7; 32]));
    let erased = export_loaded_seal(Ok(Some(ExportSealStateV1::Erased)));
    assert!(export_ok(erased).must().is_none());
    let unavailable = export_loaded_seal(Err(Error::Unavailable));
    assert!(refusal_text(unavailable).starts_with("Store("));
    for loaded in [present(vec![0]), Ok(None), Err(Error::InvalidRecord)] {
        assert_eq!(refusal_text(export_loaded_seal(loaded)), "Internal");
    }
}

/// The `EXP1` member holds as many results as its limit allows, ascending by
/// Timeline; the others are past the limit, and a member too large even
/// without results is left out.
#[test]
fn records_past_the_member_limit_are_skipped_at_creation() {
    let actor = EntityId::new();
    let mut host = keyed_host(actor);
    let mut timelines = [
        owned_root(&mut host, actor, 1),
        owned_root(&mut host, actor, 1),
        owned_root(&mut host, actor, 1),
    ];
    timelines.sort();
    let whole = admitted(&mut host, actor, ExportLimitsV1::SERVED);
    let bytes = export_ok(member_bytes_of(&mut host, actor, whole.export_id, 4)).must();
    let size = bytes.len();
    let mut under = |key: &str, limit: usize| {
        let limits = ExportLimitsV1 {
            replay_records_bytes: limit,
            ..ExportLimitsV1::SERVED
        };
        let commit = fresh_export_commit(actor, key, EVENTS);
        let export = export_ok(admit_export(&mut host, &commit, &sealing(limits))).must();
        let page = export_ok(read_export_page(&mut host, actor, export.export_id, None)).must();
        let records = (page.member_count == 5).then(|| records_of(&mut host, actor, &export, 4));
        (page.member_count, records)
    };
    let kept = |records: &ExportReplayRecordsV1| {
        let skipped: Vec<_> = records
            .skipped
            .iter()
            .map(|skipped| (skipped.timeline_id, skipped.reason))
            .collect();
        let entries: Vec<_> = records
            .entries
            .iter()
            .map(|entry| entry.timeline_id)
            .collect();
        (entries, skipped)
    };

    let past = ExportSkipReasonV1::PastLimit;
    let (_, exact) = under("k-2", size);
    assert_eq!(
        exact.as_ref().map(&kept),
        Some((timelines.to_vec(), vec![]))
    );
    let (_, short) = under("k-3", size - 1);
    assert_eq!(
        short.as_ref().map(&kept),
        Some((timelines[..2].to_vec(), vec![(timelines[2], past)]))
    );
    assert_eq!(under("k-4", 0), (4, None));
}

/// A seal of `count` root results, every second one hidden and so longer, and
/// their members.
fn seal_of(count: u64) -> (ExportSealV1, Vec<ExportReplayMemberV1>) {
    let results: Vec<_> = (0..count)
        .map(|index| ExportSealResultV1 {
            timeline_id: TimelineId::from_ulid(Ulid::from(u128::from(index) + 1)),
            event_count: 1,
            hidden: index % 2 == 1,
            result_digest: [1; 32],
            history_digest: [2; 32],
        })
        .collect();
    let members = results
        .iter()
        .map(|result| ExportReplayMemberV1 {
            timeline_id: result.timeline_id,
            member_digest: [4; 32],
            fork_seq: None,
        })
        .collect();
    let seal = ExportSealV1::new([5; 32], release(), BTreeMap::new(), results, Vec::new());
    (seal, members)
}

fn kept_of(seal: &ExportSealV1) -> Vec<TimelineId> {
    seal.results
        .iter()
        .map(|result| result.timeline_id)
        .collect()
}

fn size_of(seal: &ExportSealV1, members: &[ExportReplayMemberV1]) -> usize {
    export_records_size(seal, members).map_or(0, |(bytes, _)| bytes)
}

#[test]
fn a_record_that_does_not_fit_is_skipped_and_a_later_smaller_one_is_kept() {
    let (seal, members) = seal_of(3);
    let ids: Vec<_> = seal.results.iter().map(|r| r.timeline_id).collect();
    let plain = BTreeSet::from([ids[0], ids[2]]);
    let limit = size_of(&keep_export_results(&seal, &plain), &members);
    let fitted = fit_export_seal(seal.clone(), &members, limit);
    let skipped = fitted.as_ref().map(|fitted| {
        fitted
            .skipped
            .iter()
            .map(|skipped| skipped.timeline_id)
            .collect::<Vec<_>>()
    });
    assert_eq!(skipped, Some(vec![ids[1]]));
    assert_eq!(fitted.as_ref().map(kept_of), Some(vec![ids[0], ids[2]]));
    // One byte less leaves no room for the third record.
    assert_eq!(
        fit_export_seal(seal, &members, limit - 1)
            .as_ref()
            .map(kept_of),
        Some(vec![ids[0]])
    );
}

/// The fit matches one that encodes every attempt, also where the two list
/// heads grow or shrink.
#[test]
fn the_fit_is_exact_where_the_list_heads_change_size() {
    let (seal, members) = seal_of(48);
    for first in [1, 23, 24, 25, 47] {
        let prefix: BTreeSet<_> = seal.results[..first]
            .iter()
            .map(|r| r.timeline_id)
            .collect();
        let size = size_of(&keep_export_results(&seal, &prefix), &members);
        for limit in [size - 1, size] {
            let mut expected = BTreeSet::new();
            for result in &seal.results {
                let mut tried = expected.clone();
                tried.insert(result.timeline_id);
                if size_of(&keep_export_results(&seal, &tried), &members) <= limit {
                    expected = tried;
                }
            }
            assert_eq!(
                fit_export_seal(seal.clone(), &members, limit)
                    .as_ref()
                    .map(kept_of),
                Some(expected.into_iter().collect())
            );
        }
    }
}

#[test]
fn a_list_head_grows_at_the_cbor_boundaries() {
    let heads: Vec<_> = [0, 23, 24, 255, 256]
        .into_iter()
        .map(export_list_head)
        .collect();
    assert_eq!(heads, [1, 1, 2, 2, 3]);
}

/// A fold step that was never run, for a full queue or a passed command
/// deadline, ends the folding; one that ran answers as it did.
#[test]
fn a_fold_step_that_did_not_run_is_told_apart_from_one_that_ran() {
    for error in [
        StoreExecutorError::Saturated,
        StoreExecutorError::DeadlineExceeded,
    ] {
        let not_run = export_ok(queued_export_step::<u8>(Err(error))).must();
        assert_eq!(not_run, None);
    }
    assert_eq!(export_ok(queued_export_step(Ok(Ok(7_u8)))).must(), Some(7));
    let refused = queued_export_step::<u8>(Ok(Err(SubjectExportFailureV1::Internal)));
    assert_eq!(refusal_text(refused), "Internal");
}

/// The pin step of a fresh request.
fn pinned_new(host: &mut ErasureExecutionHostV1, actor: EntityId) -> NewExportV1 {
    let commit = fresh_export_commit(actor, "k-1", EVENTS);
    let admission = sealing(ExportLimitsV1::SERVED);
    let pinned = export_ok(pin_new_export(host, &commit, &admission, Instant::now())).must();
    let new = match pinned {
        ExportPinV1::Build(new) => Some(*new),
        ExportPinV1::Retried(_) => None,
    };
    new.ok_or("a fresh request builds").must()
}

#[test]
fn an_export_whose_only_timeline_is_frozen_is_not_folded() {
    let actor = EntityId::new();
    let mut host = keyed_host(actor);
    let root = owned_root(&mut host, actor, 1);
    host.freeze_timeline_for_test(root);
    assert!(pinned_new(&mut host, actor).release.is_none());
}

/// With no time left a fold runs no step, and a folded Timeline whose result
/// is taken then is skipped.
#[test]
fn a_fold_without_time_left_is_skipped() {
    let actor = EntityId::new();
    let mut host = keyed_host(actor);
    let root = owned_root(&mut host, actor, 1);
    let mut new = pinned_new(&mut host, actor);
    while !export_ok(new.build.step(&mut host)).must() {}
    let mut fold = export_ok(plan_export_fold(&mut new)).must();
    let next = export_ok(fold.next_timeline()).must();
    let mut timeline = next.ok_or("a Timeline to fold").must();
    let step = export_fold_step(&mut host, &mut timeline, &fold.context());
    let step = export_ok(step).must();
    assert_eq!(step.progress, ExportFoldProgressV1::Folded);
    fold.count(ExportFoldStepV1 {
        elapsed: Duration::MAX,
        ..step
    });
    let again = export_fold_step(&mut host, &mut timeline, &fold.context());
    let skipped = ExportFoldProgressV1::Skipped(ExportSkipReasonV1::PastLimit);
    assert_eq!(export_ok(again).must().progress, skipped);
    let ended = export_ok(fold.ending(timeline).end()).must();
    fold.add(ended);
    let folded = fold.into_folded();
    assert!(folded.results.is_empty());
    assert_eq!(
        folded.skipped,
        [ExportSkippedTimelineV1 {
            timeline_id: root,
            reason: ExportSkipReasonV1::PastLimit,
        }]
    );
}
