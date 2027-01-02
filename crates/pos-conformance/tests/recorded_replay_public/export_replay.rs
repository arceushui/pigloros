//! Public-interface tests for the Replay of one exported Timeline against its
//! stored result and history digest: the computation at creation, the
//! published forms, the comparisons, the refusals and the host's stop.

use super::{
    assert_refused, digest, evaluation_exact, projections, result_digest, Fixture, Recording,
    TestResult, EXPORT_DIGEST, LICENCE, REDUCER,
};
use pos_conformance::recorded_replay::{ExportedTimelineMemberV1, RecordedReplayClosureV1};
use pos_conformance::verification_execution::{ResultHeader, VerificationExecutionOutcomeV1};
use pos_conformance::{
    export_manifest_signature_invalid, seal_export_replay_v1, ArtifactRevocationStatusV1,
    DigestSizeV1, DivergenceLocationKindV1, DivergenceMismatchKindV1, ExportReplayErrorV1,
    ExportReplayInputV1, ExportResultDisclosureV1, ExportTimelineFoldV1,
    ExportTimelineResultErrorV1, ExportTimelineResultV1, ProfileSupportStatusV1, ReplayClaimV1,
    SafeErrorCodeV1, VerificationOutcomeV1, NO_SCENARIO_ROOM_DIGEST_V1, NO_SCHEDULER_DIGEST_V1,
};
use pos_core::{
    clock::{Seq, WallTime},
    store::{EventStore, SeqRange},
    CanonicalBytes, CorrelationId, EntityId, ErasureContainmentGateV1,
    ErasureInventoryPersistencePortV1, ErasureRecoveryLimitsV1,
    ErasureVerifiedEmptyInventoryQueryV1, ErasureVerifiedInventoryQueryV1, Event, EventDraft,
    EventId, EventOriginV1, Hash, KeyIdentityV1, KeyRoleV1, Kind, OwnerIdV1, Reducer,
    SchemaVersion, Signature, State, TimelineExport, TimelineId, TimelineMeta,
};
use pos_state::ProjectionRegistry;
use pos_store::memory::MemoryStore;
use std::sync::Arc;

const SECRET: [u8; 32] = [0x5a; 32];
const EXPORT_ID: [u8; 16] = [0x11; 16];
const COMMITTED: ExportResultDisclosureV1<'static> = ExportResultDisclosureV1::Committed {
    secret: &SECRET,
    export_id: EXPORT_ID,
};

// BLAKE3 values of the digests and of the two `VRR1` encodings.
const PINNED_RESULT_DIGEST: &str =
    "8be650c1187c789507d3b4381e331d85d5d165bfb76574ef69adef782c0a6429";
const PINNED_HISTORY_DIGEST: &str =
    "76ab138310b6165b3417e3c7f79e0e1f23dc55920dcebe6c9a7521ea34a4e465";
const PINNED_VERIFIED_BYTES: &str =
    "c70c68f557aa2e4de2ee7439f11d5a2cb6a601acdb7988abaa21befca4778b06";
const PINNED_DIVERGED_BYTES: &str =
    "8184ce5108782a03cf412f26ac599624628685dc846c7df8d2f16c1603f2b70d";

/// Keeps the last payload per entity.
struct LastPayload;

impl Reducer for LastPayload {
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn initial(&self) -> State {
        State::new()
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn apply(&self, state: &mut State, event: &Event) {
        state.set("last", serde_json::json!(event.payload.as_slice()));
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn open_store() -> TestResult<MemoryStore> {
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    Ok(store)
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn append(
    store: &mut MemoryStore,
    timeline: TimelineId,
    entity: EntityId,
    payload: u8,
) -> TestResult {
    let draft = EventDraft::new(
        entity,
        Kind::new("replay.tick"),
        CanonicalBytes::from_vec(vec![payload]),
    );
    store.append(timeline, &[draft])?;
    Ok(())
}

/// The full logical history of one Timeline, inherited Events included, and
/// its Fork ancestry.
#[derive(Clone)]
struct History {
    export: TimelineExport,
    ancestry: Vec<TimelineMeta>,
}

impl History {
    #[cfg_attr(coverage_nightly, coverage(off))]
    const fn id(&self) -> TimelineId {
        self.export.timeline.id()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn history(store: &MemoryStore, id: TimelineId) -> TestResult<History> {
    Ok(History {
        export: TimelineExport {
            timeline: store.get_timeline(id)?.ok_or("missing Timeline")?,
            events: store.read(id, SeqRange::all())?,
            parent_fork_hash: None,
        },
        ancestry: pos_core::fork_ancestry(store, id)?,
    })
}

/// A root with two Events, a Fork with one more and a Fork of that Fork with
/// one more.
#[cfg_attr(coverage_nightly, coverage(off))]
fn lineage() -> TestResult<[History; 3]> {
    let mut store = open_store()?;
    let entity = EntityId::new();
    let root = store.create_timeline("export-root")?.id();
    append(&mut store, root, entity, 1)?;
    append(&mut store, root, entity, 2)?;
    let fork = store.fork(root, Seq::from_u64(2), "export-fork")?.id();
    append(&mut store, fork, entity, 3)?;
    let nested = store.fork(fork, Seq::from_u64(3), "export-nested")?.id();
    append(&mut store, nested, entity, 4)?;
    Ok([
        history(&store, root)?,
        history(&store, fork)?,
        history(&store, nested)?,
    ])
}

/// The whole fold, then its Snapshot, then its result.
#[cfg_attr(coverage_nightly, coverage(off))]
fn folded_result(
    projections: &mut ProjectionRegistry,
    timeline: TimelineId,
    ancestry: &[TimelineMeta],
    events: &[Event],
    mut may_continue: impl FnMut() -> bool,
) -> Result<ExportTimelineResultV1, ExportTimelineResultErrorV1> {
    let mut fold = ExportTimelineFoldV1::new(timeline, events)?;
    fold.fold(projections, ancestry, events, usize::MAX, &mut may_continue)?;
    fold.snapshot(projections, ancestry, &mut may_continue)?
        .result(events, &mut may_continue)
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn compute(
    history: &History,
    projections: &mut ProjectionRegistry,
    may_continue: impl FnMut() -> bool,
) -> Result<ExportTimelineResultV1, ExportTimelineResultErrorV1> {
    folded_result(
        projections,
        history.id(),
        &history.ancestry,
        &history.export.events,
        may_continue,
    )
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn created(
    history: &History,
    projections: &mut ProjectionRegistry,
) -> TestResult<ExportTimelineResultV1> {
    Ok(compute(history, projections, || true)?)
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn published(
    disclosure: ExportResultDisclosureV1<'_>,
    history: &History,
    result: ExportTimelineResultV1,
) -> [u8; 32] {
    disclosure.publish(history.id().inner().to_bytes(), result)
}

/// The record of `history` as an export holds it.
#[cfg_attr(coverage_nightly, coverage(off))]
fn record(history: &History, claim: ReplayClaimV1) -> TestResult<Fixture> {
    let mut fixture = Fixture::recorded()?;
    fixture.manifest.resource_limit = u64::try_from(history.export.events.len())?.max(1);
    fixture.manifest.replay_claim = claim;
    fixture.manifest.scenario_room_digest = NO_SCENARIO_ROOM_DIGEST_V1;
    fixture.manifest.scheduler_digest = NO_SCHEDULER_DIGEST_V1;
    fixture.refresh_manifest_binding()?;
    Ok(fixture)
}

#[cfg_attr(coverage_nightly, coverage(off))]
const fn closure(history: &History) -> RecordedReplayClosureV1<'_> {
    RecordedReplayClosureV1 {
        timeline_export: Some(ExportedTimelineMemberV1 {
            export: &history.export,
            artifact_digest: EXPORT_DIGEST,
        }),
        licence: Some(LICENCE),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn replay(
    fixture: &Fixture,
    closure: RecordedReplayClosureV1<'_>,
    ancestry: &[TimelineMeta],
    disclosure: ExportResultDisclosureV1<'_>,
    (expected, expected_history): ([u8; 32], [u8; 32]),
    projections: &mut ProjectionRegistry,
) -> TestResult<VerificationExecutionOutcomeV1> {
    let evaluation = evaluation_exact()?;
    let input = ExportReplayInputV1 {
        preflight: fixture.preflight(),
        closure,
        replay_claim_evaluation: &evaluation,
        disclosure,
        expected,
        expected_history,
    };
    Ok(seal_export_replay_v1(input, |export| {
        folded_result(
            projections,
            export.timeline.id(),
            ancestry,
            &export.events,
            || true,
        )
    })?)
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn contains(haystack: &[u8], needle: [u8; 32]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn the_none_digests_are_their_domains_and_a_zero_byte() {
    assert_eq!(
        NO_SCENARIO_ROOM_DIGEST_V1,
        digest(b"PiglorOS.ReproManifest.NoScenarioRoom.v1", &[])
    );
    assert_eq!(
        NO_SCHEDULER_DIGEST_V1,
        digest(b"PiglorOS.ReproManifest.NoScheduler.v1", &[])
    );
}

#[test]
fn a_commitment_is_the_keyed_vector_and_binds_every_input() {
    let result = ExportTimelineResultV1 {
        event_count: 3,
        result_digest: [0x33; 32],
        history_digest: [0x44; 32],
    };
    let commitment = COMMITTED.publish([0x22; 16], result);
    assert_eq!(
        blake3::Hash::from_bytes(commitment).to_hex().as_str(),
        "d2ab8da0b666dea8e0c873ee3801b8eed1fa77d514a206b9330c30acf6e9c2bb"
    );
    assert_eq!(
        ExportResultDisclosureV1::Plain.publish([0x22; 16], result),
        [0x33; 32]
    );
    let other_secret = ExportResultDisclosureV1::Committed {
        secret: &[0x5b; 32],
        export_id: EXPORT_ID,
    };
    let other_export = ExportResultDisclosureV1::Committed {
        secret: &SECRET,
        export_id: [0x12; 16],
    };
    let other_count = ExportTimelineResultV1 {
        event_count: 4,
        ..result
    };
    let other_digest = ExportTimelineResultV1 {
        result_digest: [0x34; 32],
        ..result
    };
    let changed = [
        other_secret.publish([0x22; 16], result),
        other_export.publish([0x22; 16], result),
        COMMITTED.publish([0x23; 16], result),
        COMMITTED.publish([0x22; 16], other_count),
        COMMITTED.publish([0x22; 16], other_digest),
    ];
    assert!(changed.iter().all(|value| *value != commitment));
    // The history digest is never published.
    let other_history = ExportTimelineResultV1 {
        history_digest: [0x45; 32],
        ..result
    };
    assert_eq!(COMMITTED.publish([0x22; 16], other_history), commitment);
}

#[test]
fn the_result_at_creation_is_the_recorded_replay_digest() -> TestResult {
    let recording = Recording::new()?;
    let result = folded_result(
        &mut projections(),
        recording.timeline,
        &pos_core::fork_ancestry(&recording.store, recording.timeline)?,
        &recording.export.events,
        || true,
    )?;
    assert_eq!(result.event_count, 2);
    assert_eq!(result.result_digest, result_digest(&recording.expected(2)?));
    Ok(())
}

#[test]
fn a_root_and_its_forks_are_verified_exact_in_both_published_forms() -> TestResult {
    let histories = lineage()?;
    for (history, event_count) in histories.iter().zip([2, 3, 4]) {
        let result = created(history, &mut projections())?;
        assert_eq!(result.event_count, event_count);
        for (disclosure, claim) in [
            (ExportResultDisclosureV1::Plain, ReplayClaimV1::Exact),
            (
                COMMITTED,
                ReplayClaimV1::ExactAuthoritativeWithRedactedViews,
            ),
        ] {
            let expected = published(disclosure, history, result);
            let outcome = replay(
                &record(history, claim)?,
                closure(history),
                &history.ancestry,
                disclosure,
                (expected, result.history_digest),
                &mut projections(),
            )?;
            assert_eq!(
                outcome.result.verification_outcome,
                VerificationOutcomeV1::VerifiedExact
            );
            assert_eq!(outcome.result.replay_claim, claim);
            assert_eq!(outcome.result.authoritative_result_digest, Some(expected));
            assert_eq!(outcome.result.divergence_report_digest, None);
            assert_eq!(outcome.result.fixture_digest, None);
            assert_eq!(outcome.result.first_error, None);
            assert_eq!(outcome.divergence, None);
            let bytes = outcome.result.to_canonical_cbor()?;
            assert_eq!(
                contains(&bytes, result.result_digest),
                expected == result.result_digest
            );
        }
    }
    Ok(())
}

#[test]
fn an_empty_history_is_verified_exact() -> TestResult {
    let mut store = open_store()?;
    let timeline = store.create_timeline("export-empty")?.id();
    let empty = history(&store, timeline)?;
    let result = created(&empty, &mut projections())?;
    assert_eq!(result.event_count, 0);
    let outcome = replay(
        &record(&empty, ReplayClaimV1::Exact)?,
        closure(&empty),
        &empty.ancestry,
        ExportResultDisclosureV1::Plain,
        (result.result_digest, result.history_digest),
        &mut projections(),
    )?;
    assert_eq!(
        outcome.result.verification_outcome,
        VerificationOutcomeV1::VerifiedExact
    );
    Ok(())
}

/// Replay `history` against `expected` and check the one divergence report.
#[cfg_attr(coverage_nightly, coverage(off))]
fn assert_diverged(
    history: &History,
    disclosure: ExportResultDisclosureV1<'_>,
    expected: [u8; 32],
    projections: &mut ProjectionRegistry,
    actual: ExportTimelineResultV1,
) -> TestResult {
    let fixture = record(history, ReplayClaimV1::Exact)?;
    let outcome = replay(
        &fixture,
        closure(history),
        &history.ancestry,
        disclosure,
        // The history differs too; the result is compared first.
        (expected, [0xdd; 32]),
        projections,
    )?;
    let actual_value = published(disclosure, history, actual);
    assert_eq!(
        outcome.result.verification_outcome,
        VerificationOutcomeV1::Diverged
    );
    assert_eq!(
        outcome.result.authoritative_result_digest,
        Some(actual_value)
    );
    assert_eq!(outcome.result.first_error, None);
    let report = outcome.divergence.as_ref().ok_or("diverged without DVR1")?;
    assert_eq!(
        outcome.result.divergence_report_digest,
        Some(report.report_digest)
    );
    assert_eq!(report.location_kind, DivergenceLocationKindV1::TickBoundary);
    assert_eq!(
        report.timeline_or_worldcut_id,
        history.id().inner().to_bytes()
    );
    assert_eq!(
        report.timeline_seq_or_cut_ordinal,
        u64::try_from(history.export.events.len())?
    );
    assert_eq!(report.tick, 0);
    assert_eq!(report.scheduler_position, None);
    assert_eq!(report.driver_or_plugin_id, None);
    assert_eq!(report.output_ordinal, None);
    assert_eq!(report.mismatch_kind, DivergenceMismatchKindV1::Artifact);
    assert_eq!(
        report.expected,
        DigestSizeV1 {
            digest: Some(expected),
            size: None,
        }
    );
    assert_eq!(
        report.actual,
        DigestSizeV1 {
            digest: Some(actual_value),
            size: None,
        }
    );
    assert_eq!(report.prior_matching_checkpoint_digest, None);
    assert!(report.follow_on_counts.is_empty());
    assert_eq!(report.request_digest, fixture.canonical_request_digest);
    assert_eq!(report.replay_claim, ReplayClaimV1::Exact);
    for bytes in [
        outcome.result.to_canonical_cbor()?,
        report.to_canonical_cbor()?,
    ] {
        assert_eq!(
            contains(&bytes, actual.result_digest),
            actual_value == actual.result_digest
        );
    }
    Ok(())
}

#[test]
fn a_changed_stored_result_event_or_reducer_is_diverged() -> TestResult {
    let [root, _, _] = lineage()?;
    let stored = created(&root, &mut projections())?;
    let mut changed = root.clone();
    changed.export.events[0].payload = CanonicalBytes::from_vec(vec![9]);
    let changed_result = created(&changed, &mut projections())?;
    let mut reducers = ProjectionRegistry::new()
        .with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()));
    reducers.register(REDUCER, Box::new(LastPayload));
    let reducer_result = created(&root, &mut reducers)?;
    for disclosure in [ExportResultDisclosureV1::Plain, COMMITTED] {
        let expected = published(disclosure, &root, stored);
        assert_diverged(&root, disclosure, [0xee; 32], &mut projections(), stored)?;
        assert_diverged(
            &changed,
            disclosure,
            expected,
            &mut projections(),
            changed_result,
        )?;
        assert_diverged(&root, disclosure, expected, &mut reducers, reducer_result)?;
    }
    Ok(())
}

#[test]
fn a_divergence_coordinate_outside_the_report_shape_is_an_error() -> TestResult {
    let [mut root, _, _] = lineage()?;
    root.export.events[1].seq = Seq::from_u64(u64::MAX);
    let fixture = record(&root, ReplayClaimV1::Exact)?;
    let evaluation = evaluation_exact()?;
    let input = ExportReplayInputV1 {
        preflight: fixture.preflight(),
        closure: closure(&root),
        replay_claim_evaluation: &evaluation,
        disclosure: ExportResultDisclosureV1::Plain,
        expected: [0xee; 32],
        expected_history: [0xdd; 32],
    };
    let outcome = seal_export_replay_v1(input, |_| compute(&root, &mut projections(), || true));
    assert!(matches!(outcome, Err(ExportReplayErrorV1::Codec(_))));
    Ok(())
}

#[test]
fn the_host_can_stop_the_computation_before_each_step() -> TestResult {
    let [root, _, _] = lineage()?;
    let entity = root.export.events[0].entity;
    // One question before each of the two Events, then one before and one
    // after the final digest.
    for (stop_at, folded) in [(1, None), (2, Some(1)), (3, Some(2)), (4, Some(2))] {
        let mut registry = projections();
        let mut asked = 0;
        let outcome = compute(&root, &mut registry, || {
            asked += 1;
            asked != stop_at
        });
        assert!(matches!(outcome, Err(ExportTimelineResultErrorV1::Stopped)));
        assert_eq!(asked, stop_at);
        assert_eq!(
            registry
                .state_for(root.id(), &entity)?
                .and_then(|state| state.fields.get("count").cloned()),
            folded.map(|count| serde_json::json!(count))
        );
    }
    let mut asked = 0;
    compute(&root, &mut projections(), || {
        asked += 1;
        true
    })?;
    assert_eq!(asked, 4);
    Ok(())
}

#[test]
fn a_history_a_replay_would_refuse_has_no_result() -> TestResult {
    let [root, _, _] = lineage()?;
    let entity = root.export.events[0].entity;
    let mut duplicated = root.clone();
    duplicated.export.events[1].seq = duplicated.export.events[0].seq;
    let mut reordered = root.clone();
    reordered.export.events.swap(0, 1);
    for history in [duplicated, reordered] {
        let mut registry = projections();
        let mut asked = 0;
        let outcome = compute(&history, &mut registry, || {
            asked += 1;
            true
        });
        assert!(matches!(
            outcome,
            Err(ExportTimelineResultErrorV1::NonCanonicalOrder)
        ));
        assert_eq!(asked, 0);
        assert_eq!(registry.state_for(root.id(), &entity)?, None);
    }
    Ok(())
}

#[test]
fn a_denied_snapshot_has_no_result() -> TestResult {
    let [root, fork, _] = lineage()?;
    let without_gate = compute(&root, &mut ProjectionRegistry::new(), || true);
    let mut foreign = fork;
    foreign.ancestry = root.ancestry;
    let wrong_ancestry = compute(&foreign, &mut projections(), || true);
    for outcome in [without_gate, wrong_ancestry] {
        assert!(matches!(
            outcome,
            Err(ExportTimelineResultErrorV1::Unavailable)
        ));
    }
    Ok(())
}

#[test]
fn a_frozen_ancestor_denies_a_fork_at_creation_and_at_replay() -> TestResult {
    let [root, _, nested] = lineage()?;
    let stored = created(&nested, &mut projections())?;
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    let mut registry = ProjectionRegistry::new().with_erasure_gate(gate.clone());
    registry.register(REDUCER, Box::new(super::CountReducer));
    gate.freeze_timeline_for_test(root.id());

    assert!(matches!(
        compute(&nested, &mut registry, || true),
        Err(ExportTimelineResultErrorV1::Unavailable)
    ));
    let outcome = replay(
        &record(&nested, ReplayClaimV1::Exact)?,
        closure(&nested),
        &nested.ancestry,
        ExportResultDisclosureV1::Plain,
        (stored.result_digest, stored.history_digest),
        &mut registry,
    )?;
    assert_refused(
        &outcome,
        (
            VerificationOutcomeV1::UnverifiableArtifactsMissing,
            ReplayClaimV1::UnverifiableArtifactsMissing,
            SafeErrorCodeV1::ProvenanceMissing,
        ),
        Some("replay_claim"),
    );
    Ok(())
}

#[test]
fn a_changed_history_is_never_verified_exact() -> TestResult {
    let [root, _, _] = lineage()?;
    let stored = created(&root, &mut projections())?;
    let fixture = record(&root, ReplayClaimV1::Exact)?;
    let run = |history: &History| {
        replay(
            &fixture,
            closure(history),
            &history.ancestry,
            ExportResultDisclosureV1::Plain,
            (stored.result_digest, stored.history_digest),
            &mut projections(),
        )
    };

    let mut removed = root.clone();
    removed.export.events.truncate(1);
    let mut entity = root.clone();
    entity.export.events[0].entity = EntityId::new();
    let mut event_type = root.clone();
    event_type.export.events[0].event_type = Kind::new("replay.other");
    let mut event_id = root.clone();
    event_id.export.events[0].id = EventId::new();
    for changed in [removed, entity, event_type, event_id] {
        let outcome = run(&changed)?;
        assert_eq!(
            outcome.result.verification_outcome,
            VerificationOutcomeV1::Diverged
        );
        assert_ne!(
            outcome.result.authoritative_result_digest,
            Some(stored.result_digest)
        );
        assert!(outcome.divergence.is_some());
    }

    let mut added = root.clone();
    let mut extra = added.export.events[1].clone();
    extra.id = EventId::new();
    extra.seq = Seq::from_u64(3);
    added.export.events.push(extra);
    assert_refused(
        &run(&added)?,
        (
            VerificationOutcomeV1::ResourceLimitExceeded,
            ReplayClaimV1::Exact,
            SafeErrorCodeV1::ResourceLimitExceeded,
        ),
        None,
    );

    let mut reordered = root;
    reordered.export.events.swap(0, 1);
    assert_refused(
        &run(&reordered)?,
        (
            VerificationOutcomeV1::InvalidManifest,
            ReplayClaimV1::Exact,
            SafeErrorCodeV1::NonCanonicalOrder,
        ),
        Some("artifact_closure"),
    );
    Ok(())
}

#[test]
fn refusals_compare_nothing_and_fold_nothing() -> TestResult {
    let [root, _, _] = lineage()?;
    let entity = root.export.events[0].entity;
    let result = created(&root, &mut projections())?;
    let stored = (result.result_digest, result.history_digest);
    let plain = ExportResultDisclosureV1::Plain;
    let mut untouched = projections();

    let unreadable = replay(
        &record(&root, ReplayClaimV1::Exact)?,
        RecordedReplayClosureV1 {
            timeline_export: None,
            licence: Some(LICENCE),
        },
        &root.ancestry,
        plain,
        stored,
        &mut untouched,
    )?;
    assert_refused(
        &unreadable,
        (
            VerificationOutcomeV1::UnverifiableArtifactsMissing,
            ReplayClaimV1::UnverifiableArtifactsMissing,
            SafeErrorCodeV1::ClosureIncomplete,
        ),
        Some("artifact_closure"),
    );

    let mut updated = record(&root, ReplayClaimV1::Exact)?;
    updated.evidence.profile_support = ProfileSupportStatusV1::Unsupported;
    let other_release = replay(
        &updated,
        closure(&root),
        &root.ancestry,
        plain,
        stored,
        &mut untouched,
    )?;
    assert_refused(
        &other_release,
        (
            VerificationOutcomeV1::IncompatibleProfile,
            ReplayClaimV1::IncompatibleProfile,
            SafeErrorCodeV1::ProfileUnsupported,
        ),
        Some("execution_profile"),
    );

    let mut revoked = record(&root, ReplayClaimV1::Exact)?;
    revoked.evidence.artifact_revocation = ArtifactRevocationStatusV1::Revoked;
    let refused = replay(
        &revoked,
        closure(&root),
        &root.ancestry,
        plain,
        stored,
        &mut untouched,
    )?;
    assert_eq!(
        refused.result.verification_outcome,
        VerificationOutcomeV1::InvalidManifest
    );
    assert_eq!(
        refused.result.first_error.map(|error| error.code),
        Some(SafeErrorCodeV1::ArtifactRevoked)
    );
    assert_eq!(untouched.state_for(root.id(), &entity)?, None);
    Ok(())
}

#[test]
fn a_missing_manifest_signature_is_invalid_manifest_without_a_coordinate() -> TestResult {
    let [root, _, _] = lineage()?;
    let claim = ReplayClaimV1::ExactAuthoritativeWithRedactedViews;
    let fixture = record(&root, claim)?;
    let outcome = ResultHeader::new(
        &fixture.preflight(),
        Some(EXPORT_DIGEST.digest()),
        Some(LICENCE),
        None,
    )
    .refuse(export_manifest_signature_invalid(claim))?;
    assert_refused(
        &outcome,
        (
            VerificationOutcomeV1::InvalidManifest,
            claim,
            SafeErrorCodeV1::SignatureInvalid,
        ),
        None,
    );
    assert_eq!(
        outcome.result.request_digest,
        fixture.canonical_request_digest
    );
    Ok(())
}

/// A root with two Events and a Fork with one more of the same entity and one
/// of another, their sequences spread out so that one can move and stay in
/// Timeline Order.
#[cfg_attr(coverage_nightly, coverage(off))]
fn spread_fork() -> TestResult<History> {
    let mut store = open_store()?;
    let entity = EntityId::new();
    let root = store.create_timeline("export-fields-root")?.id();
    append(&mut store, root, entity, 1)?;
    append(&mut store, root, entity, 2)?;
    let fork = store
        .fork(root, Seq::from_u64(2), "export-fields-fork")?
        .id();
    append(&mut store, fork, entity, 3)?;
    append(&mut store, fork, EntityId::new(), 4)?;
    let mut spread = history(&store, fork)?;
    for (event, seq) in spread.export.events.iter_mut().zip([10, 20, 30, 40]) {
        event.seq = Seq::from_u64(seq);
    }
    Ok(spread)
}

type Change = fn(&mut Event);

/// One change per item of the history digest that the result also covers.
fn covered_changes() -> [Change; 5] {
    [
        |event| event.id = EventId::new(),
        |event| event.entity = EntityId::new(),
        |event| event.event_type = Kind::new("replay.other"),
        |event| event.payload = CanonicalBytes::from_vec(vec![0x77]),
        |event| event.seq = Seq::from_u64(event.seq.as_u64() + 1),
    ]
}

/// One change per item that only the history digest covers. The schema version
/// has one legal value, so nothing can change it.
fn uncovered_changes() -> [Change; 7] {
    [
        |event| event.payload_hash = Hash::from_bytes([0x66; 32]),
        |event| event.causation_id = Some(EventId::new()),
        |event| event.correlation_id = Some(CorrelationId::new()),
        |event| event.wall_time = WallTime::from_micros(event.wall_time.as_micros() + 1),
        |event| event.signature = Some(Signature::from_bytes([0x55; 64])),
        |event| {
            event.signature_identity = Some(KeyIdentityV1 {
                owner_id: OwnerIdV1::from("owner"),
                role: KeyRoleV1::TimelineIntegritySigning,
                epoch: 1,
            });
        },
        |event| {
            event.origin = event.origin.map(|origin| EventOriginV1 {
                origin_logical_seq: Seq::from_u64(origin.origin_logical_seq.as_u64() + 1),
                ..origin
            });
        },
    ]
}

/// Replay `history` with `change` made to its Event at `index`.
#[cfg_attr(coverage_nightly, coverage(off))]
fn replay_changed(
    history: &History,
    stored: ExportTimelineResultV1,
    index: usize,
    change: impl Fn(&mut Event),
) -> TestResult<VerificationExecutionOutcomeV1> {
    let mut changed = history.clone();
    change(&mut changed.export.events[index]);
    assert_ne!(changed.export.events, history.export.events);
    let fixture = record(history, ReplayClaimV1::ExactAuthoritativeWithRedactedViews)?;
    let mut registry = projections();
    let outcome = replay(
        &fixture,
        closure(&changed),
        &changed.ancestry,
        COMMITTED,
        (published(COMMITTED, history, stored), stored.history_digest),
        &mut registry,
    )?;
    Ok(outcome)
}

#[test]
fn a_change_to_any_field_of_any_event_is_noticed() -> TestResult {
    let history = spread_fork()?;
    let stored = created(&history, &mut projections())?;
    // An inherited Event, one of the Fork's own and one of another entity.
    for index in [0, 2, 3] {
        for change in covered_changes() {
            let outcome = replay_changed(&history, stored, index, change)?;
            assert_eq!(
                outcome.result.verification_outcome,
                VerificationOutcomeV1::Diverged
            );
            assert!(outcome.divergence.is_some());
        }
        for change in uncovered_changes() {
            let outcome = replay_changed(&history, stored, index, change)?;
            assert_refused(
                &outcome,
                (
                    VerificationOutcomeV1::InvalidManifest,
                    ReplayClaimV1::ExactAuthoritativeWithRedactedViews,
                    SafeErrorCodeV1::DigestMismatch,
                ),
                Some("artifact_closure"),
            );
            let bytes = outcome.result.to_canonical_cbor()?;
            assert!(!contains(&bytes, stored.history_digest));
            assert!(!contains(&bytes, stored.result_digest));
        }
        let both = replay_changed(&history, stored, index, |event| {
            event.payload = CanonicalBytes::from_vec(vec![0x77]);
            event.wall_time = WallTime::from_micros(event.wall_time.as_micros() + 1);
        })?;
        assert_eq!(
            both.result.verification_outcome,
            VerificationOutcomeV1::Diverged
        );
    }
    let out_of_order = replay_changed(&history, stored, 2, |event| {
        event.seq = Seq::from_u64(20);
    })?;
    assert_refused(
        &out_of_order,
        (
            VerificationOutcomeV1::InvalidManifest,
            ReplayClaimV1::ExactAuthoritativeWithRedactedViews,
            SafeErrorCodeV1::NonCanonicalOrder,
        ),
        Some("artifact_closure"),
    );
    Ok(())
}

/// Two Events with chosen values: the first has every optional item, the
/// second none.
fn chosen_events() -> [Event; 2] {
    let full = Event {
        id: EventId::new(),
        entity: EntityId::new(),
        event_type: Kind::new("replay.tick"),
        payload: CanonicalBytes::from_vec(vec![7, 8]),
        wall_time: WallTime::from_micros(0x01_0203_0405),
        seq: Seq::from_u64(1),
        causation_id: Some(EventId::new()),
        correlation_id: Some(CorrelationId::new()),
        schema_version: SchemaVersion::V1,
        signature: Some(Signature::from_bytes([5; 64])),
        signature_identity: Some(KeyIdentityV1 {
            owner_id: OwnerIdV1::from("owner"),
            role: KeyRoleV1::TimelineIntegritySigning,
            epoch: 300,
        }),
        origin: Some(EventOriginV1 {
            origin_timeline_id: TimelineId::new(),
            origin_logical_seq: Seq::from_u64(24),
        }),
        payload_hash: Hash::from_bytes([9; 32]),
    };
    let bare = Event {
        payload: CanonicalBytes::from_vec(Vec::new()),
        wall_time: WallTime::from_micros(0),
        seq: Seq::from_u64(2),
        causation_id: None,
        correlation_id: None,
        signature: None,
        signature_identity: None,
        origin: None,
        ..full.clone()
    };
    [full, bare]
}

/// The canonical CBOR of the two chosen Events, written by hand.
#[cfg_attr(coverage_nightly, coverage(off))]
fn chosen_rows(full: &Event) -> TestResult<Vec<u8>> {
    let id = |value: [u8; 16]| [vec![0x50], value.to_vec()].concat();
    let cause = full.causation_id.ok_or("no causation id")?;
    let correlation = full.correlation_id.ok_or("no correlation id")?;
    let origin = full.origin.ok_or("no origin")?;
    let head = [
        vec![0x8d],
        id(full.id.inner().to_bytes()),
        id(full.entity.inner().to_bytes()),
        vec![0x6b],
        b"replay.tick".to_vec(),
    ]
    .concat();
    let hash = [vec![0x58, 0x20], vec![9; 32]].concat();
    Ok([
        head.clone(),
        vec![0x42, 7, 8],
        hash.clone(),
        vec![0x01],
        id(cause.inner().to_bytes()),
        id(correlation.inner().to_bytes()),
        vec![0x01, 0x1b, 0, 0, 0, 0x01, 0x02, 0x03, 0x04, 0x05],
        vec![0x58, 0x40],
        vec![5; 64],
        vec![0x83, 0x65],
        b"owner".to_vec(),
        vec![0x02, 0x19, 0x01, 0x2c, 0x82],
        id(origin.origin_timeline_id.inner().to_bytes()),
        vec![0x18, 0x18],
        head,
        vec![0x40],
        hash,
        vec![0x02, 0xf6, 0xf6, 0x01, 0x00, 0xf6, 0xf6, 0xf6],
    ]
    .concat())
}

#[test]
fn the_history_digest_is_the_hand_built_vector() -> TestResult {
    let [mut root, _, _] = lineage()?;
    let events = chosen_events();
    let rows = chosen_rows(&events[0])?;
    root.export.events = events.to_vec();
    let result = created(&root, &mut projections())?;
    let vector = digest(
        b"PiglorOS.GatewayExportHistory.v1",
        &[&root.id().inner().to_bytes(), &2_u64.to_be_bytes(), &rows],
    );
    assert_eq!(result.history_digest, vector);
    // A Replay of the same history computes the same value.
    let outcome = replay(
        &record(&root, ReplayClaimV1::Exact)?,
        closure(&root),
        &root.ancestry,
        ExportResultDisclosureV1::Plain,
        (result.result_digest, vector),
        &mut projections(),
    )?;
    assert_eq!(
        outcome.result.verification_outcome,
        VerificationOutcomeV1::VerifiedExact
    );
    Ok(())
}

#[test]
fn the_host_can_stop_a_replay_before_each_step() -> TestResult {
    let [root, _, _] = lineage()?;
    let entity = root.export.events[0].entity;
    let stored = created(&root, &mut projections())?;
    let fixture = record(&root, ReplayClaimV1::Exact)?;
    let evaluation = evaluation_exact()?;
    let run = |closure: RecordedReplayClosureV1<'_>,
               registry: &mut ProjectionRegistry,
               may_continue: &mut dyn FnMut() -> bool| {
        let input = ExportReplayInputV1 {
            preflight: fixture.preflight(),
            closure,
            replay_claim_evaluation: &evaluation,
            disclosure: ExportResultDisclosureV1::Plain,
            expected: stored.result_digest,
            expected_history: stored.history_digest,
        };
        seal_export_replay_v1(input, |export| {
            folded_result(
                registry,
                export.timeline.id(),
                &root.ancestry,
                &export.events,
                may_continue,
            )
        })
    };
    for (stop_at, folded) in [(1, None), (2, Some(1)), (3, Some(2)), (4, Some(2))] {
        let mut registry = projections();
        let mut asked = 0;
        let outcome = run(closure(&root), &mut registry, &mut || {
            asked += 1;
            asked != stop_at
        });
        assert!(matches!(outcome, Err(ExportReplayErrorV1::Stopped)));
        assert_eq!(asked, stop_at);
        assert_eq!(
            registry
                .state_for(root.id(), &entity)?
                .and_then(|state| state.fields.get("count").cloned()),
            folded.map(|count| serde_json::json!(count))
        );
    }
    // A refusal before the fold never asks.
    let mut asked = 0;
    let unreadable = RecordedReplayClosureV1 {
        timeline_export: None,
        licence: Some(LICENCE),
    };
    run(unreadable, &mut projections(), &mut || {
        asked += 1;
        false
    })?;
    assert_eq!(asked, 0);
    Ok(())
}

#[test]
fn a_fold_taken_in_parts_has_the_result_of_one_fold() -> TestResult {
    for history in lineage()? {
        let events = &history.export.events;
        let mut registry = projections();
        let mut fold = ExportTimelineFoldV1::new(history.id(), events)?;
        let mut parts = 1;
        while !fold.fold(&mut registry, &history.ancestry, events, 1, &mut || true)? {
            parts += 1;
        }
        assert_eq!(parts, events.len());
        let result = fold
            .snapshot(&mut registry, &history.ancestry, &mut || true)?
            .result(events, &mut || true)?;
        assert_eq!(result, created(&history, &mut projections())?);
    }
    Ok(())
}

#[test]
fn a_fold_goes_on_in_a_replaced_inventory_generation() -> TestResult {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let timeline = store.create_timeline("export-generation")?.id();
    let entity = EntityId::new();
    append(&mut store, timeline, entity, 1)?;
    append(&mut store, timeline, entity, 2)?;
    append(&mut store, timeline, entity, 3)?;
    let root = history(&store, timeline)?;
    let events = &root.export.events;
    let mut registry = ProjectionRegistry::new().with_erasure_gate(Arc::clone(&gate) as _);
    registry.register(REDUCER, Box::new(super::CountReducer));
    let mut fold = ExportTimelineFoldV1::new(timeline, events)?;
    let mut asked = 0;
    let mut ask = || {
        asked += 1;
        true
    };
    assert!(!fold.fold(&mut registry, &root.ancestry, events, 1, &mut ask)?);

    let limits = ErasureRecoveryLimitsV1::compiled_maximum();
    let snapshot = store.complete_erasure_inventory_snapshot_with_limits(limits)?;
    let mut query = ErasureVerifiedEmptyInventoryQueryV1::new(snapshot);
    gate.install_verified_inventory(
        Arc::new(query.verified_inventory_with_limits(limits)?),
        limits,
    )?;

    assert!(!fold.fold(&mut registry, &root.ancestry, events, 1, &mut ask)?);
    assert!(fold.fold(&mut registry, &root.ancestry, events, 1, &mut ask)?);
    assert_eq!(asked, 3);
    let result = fold
        .snapshot(&mut registry, &root.ancestry, &mut || true)?
        .result(events, &mut || true)?;
    assert_eq!(result, created(&root, &mut projections())?);
    Ok(())
}

#[test]
fn a_later_part_of_a_fold_behind_a_blocked_ancestor_is_unavailable() -> TestResult {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let parent = store.create_timeline("export-parent")?.id();
    let entity = EntityId::new();
    append(&mut store, parent, entity, 1)?;
    append(&mut store, parent, entity, 2)?;
    let fork = store.fork(parent, Seq::from_u64(2), "export-child")?.id();
    let child = history(&store, fork)?;
    let events = &child.export.events;
    let mut registry = ProjectionRegistry::new().with_erasure_gate(Arc::clone(&gate) as _);
    registry.register(REDUCER, Box::new(super::CountReducer));
    let mut fold = ExportTimelineFoldV1::new(fork, events)?;
    assert!(!fold.fold(&mut registry, &child.ancestry, events, 1, &mut || true)?);

    gate.block_timeline(parent);
    let refused = fold.fold(&mut registry, &child.ancestry, events, 1, &mut || true);
    assert!(matches!(
        refused,
        Err(ExportTimelineResultErrorV1::Unavailable)
    ));
    Ok(())
}

/// A Fork at Event 2 of a root, with one Event of its own; every identity and
/// time is fixed, so the sealed results of its Replay are too.
#[cfg_attr(coverage_nightly, coverage(off))]
fn pinned_history() -> TestResult<History> {
    let fixed = |last: &str| serde_json::json!(format!("{last:0>26}"));
    let parent: TimelineId = serde_json::from_value(fixed("1"))?;
    let child: TimelineId = serde_json::from_value(fixed("2"))?;
    let entity: EntityId = serde_json::from_value(fixed("3"))?;
    let mut events = Vec::new();
    for seq in 1..=3_u8 {
        let payload = CanonicalBytes::from_vec(vec![seq]);
        events.push(Event {
            id: serde_json::from_value(fixed(&format!("1{seq}")))?,
            entity,
            event_type: Kind::new("replay.tick"),
            wall_time: WallTime::from_micros(u64::from(seq)),
            seq: Seq::from_u64(u64::from(seq)),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes(*blake3::hash(payload.as_slice()).as_bytes()),
            payload,
        });
    }
    let meta = TimelineMeta {
        id: child,
        ..TimelineMeta::forked_from(parent, Seq::from_u64(2), "pinned-fork")
    };
    let root = TimelineMeta {
        id: parent,
        ..TimelineMeta::root("pinned-root")
    };
    Ok(History {
        export: TimelineExport {
            timeline: pos_core::Timeline {
                meta: meta.clone(),
                head: Seq::from_u64(3),
            },
            events,
            parent_fork_hash: None,
        },
        ancestry: vec![meta, root],
    })
}

/// The fold of `history`, one Event a part.
#[cfg_attr(coverage_nightly, coverage(off))]
fn stepped_result(
    history: &History,
    timeline: TimelineId,
    events: &[Event],
) -> Result<ExportTimelineResultV1, ExportTimelineResultErrorV1> {
    let ancestry = &history.ancestry;
    let mut projections = projections();
    let mut fold = ExportTimelineFoldV1::new(timeline, events)?;
    while !fold.fold(&mut projections, ancestry, events, 1, &mut || true)? {}
    fold.snapshot(&mut projections, ancestry, &mut || true)?
        .result(events, &mut || true)
}

/// The digests and result bytes of a Replay folded in parts are those that the
/// one-call Replay wrote for this history before it was built in steps.
#[test]
fn a_stepped_replay_writes_the_pinned_result_bytes() -> TestResult {
    let history = pinned_history()?;
    let result = stepped_result(&history, history.id(), &history.export.events)?;
    let hex = |digest: [u8; 32]| blake3::Hash::from_bytes(digest).to_hex().to_string();
    assert_eq!(hex(result.result_digest), PINNED_RESULT_DIGEST);
    assert_eq!(hex(result.history_digest), PINNED_HISTORY_DIGEST);
    let verdicts = [
        (result.result_digest, PINNED_VERIFIED_BYTES),
        ([0x0d; 32], PINNED_DIVERGED_BYTES),
    ];
    for (expected, pinned) in verdicts {
        let fixture = record(&history, ReplayClaimV1::Exact)?;
        let evaluation = evaluation_exact()?;
        let input = ExportReplayInputV1 {
            preflight: fixture.preflight(),
            closure: closure(&history),
            replay_claim_evaluation: &evaluation,
            disclosure: ExportResultDisclosureV1::Plain,
            expected,
            expected_history: result.history_digest,
        };
        let outcome = seal_export_replay_v1(input, |export| {
            stepped_result(&history, export.timeline.id(), &export.events)
        })?;
        let bytes = outcome.result.to_canonical_cbor()?;
        assert_eq!(blake3::hash(&bytes).to_hex().as_str(), pinned);
    }
    Ok(())
}
