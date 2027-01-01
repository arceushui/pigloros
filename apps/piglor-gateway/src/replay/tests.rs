use std::{
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use pos_conformance::{
    verification_execution::recorded_replay_closure_digest_v1, ReplayClaimV1, ReproManifestV1,
    SafeErrorCodeV1, TrustPolicySnapshotV1, VerificationResultV1,
};
use pos_core::{
    store::{EventReadBounds, SeqRange},
    CanonicalBytes, CoreError, EntityId, ErasureRecoveryLimitsV1, Event, EventDraft, EventId,
    ExportSealErasureHostV1, Kind, Seq, TimelineId,
};
use pos_runtime::{
    decode_export_claim_v3, export_record_digest_v1, ErasureExecutionHostV1, ExportReplayReleaseV1,
};
use pos_store::StoreConfig;
use ulid::Ulid;

use super::{
    worker::{end_of, marked, step_end},
    *,
};
use crate::{
    decision_preview::{tests::store_path, InstalledProfilesV1, ReplayReleaseV1, ReplayTrustV1},
    executor::{
        counterfactual::{
            claim_records::RESULT_EVENT_TYPE,
            claim_run::{ClaimOutcomeV1, WriteRefusalV1},
            host::{append_terminal_marker, scan_requests},
            quota::{CounterfactualQuotaV1, QuotaLimitsV1},
            read_models::{replay::ReplayStateViewV1, CounterfactualReadErrorV1},
            rebuild::HostClassificationV1,
            records::{
                replay::{ReplayOutcomeV1, ReplayResultRecordV1},
                MemberStateV1,
            },
            replay::{
                append_replay_result, replay_content, replay_records,
                run::{
                    check_replay, finish_replay_run, give_up_replay, pin_replay_run,
                    rebuilt_verdict, replay_failed, replay_fold_step, replay_result, run_replay,
                    verify, ReplayHistoryStateV1, ReplayPendingV1, ReplayRunV1, ReplayStepV1,
                },
                StoredReplayV1,
            },
            timelines::CounterfactualTimelinesV1,
            worker::{terminal_marker, ClaimEndV1},
        },
        subject_export::{
            commit_subject_export, is_export_results_root, pin_replay_export,
            rebuild_replay_export,
            tests::{
                append_export_event, export_admission_of, exports_events, fresh_export_commit,
                member_bytes_of, owned_root, read_export_page, MustV1, EVENTS, PRINCIPAL,
            },
            ExportAdmissionV1, ExportKeepV1, ExportLimitsV1, ReplayExportRecordV1,
        },
    },
    export_signer::{serve_export_signer, ExportSignerV1},
    host_timelines::{HostTimelinesV1, ResultsRootsV1},
    installed_profiles::{
        tests::{replace_signing_root, revoke_digest, revoke_signing_key, Deployment, Row, LOCAL},
        DeploymentProfilesV1,
    },
    mode_profile::{
        attach_offline_writer_v1, migrate_gateway_mode_v1, test_bound_host, GatewayModeProfileIdV1,
    },
};

const CLAIMS: [RequestedClaimV1; 2] = [
    RequestedClaimV1::Exact,
    RequestedClaimV1::ExactAuthoritativeWithRedactedViews,
];

#[test]
fn a_record_weaker_than_the_minimum_is_insufficient() {
    let [exact, redacted] = CLAIMS;
    assert!(matches!(
        require_claim(exact, redacted),
        Err(ReplayErrorV1::ClaimInsufficient)
    ));
    for (minimum, record) in [(exact, exact), (redacted, exact), (redacted, redacted)] {
        assert!(require_claim(minimum, record).is_ok());
    }
}

/// A manifest that does not decode states no claim.
#[test]
fn an_undecodable_manifest_states_no_claim() {
    assert_eq!(record_claim(b"no"), None);
}

#[test]
fn the_marker_of_a_failure_follows_its_code() {
    let stopped = |cause| ClaimEndV1::ConsentStopped {
        cause,
        committed: false,
    };
    for (code, end) in [
        ("revoked", stopped(ConsentStopV1::Revoked)),
        ("consent-invalid", stopped(ConsentStopV1::NotFound)),
        ("input-changed", ClaimEndV1::Settled(MemberStateV1::Failed)),
    ] {
        assert_eq!(end_of(&replay_failed(code, false)), end);
    }
}

/// A bound host with one export of a keyed actor's Timeline.
struct Lab {
    host: ErasureExecutionHostV1,
    actor: EntityId,
    release: ReplayReleaseV1,
    signer: Option<Arc<ExportSignerV1>>,
    quota: Mutex<CounterfactualQuotaV1>,
    timelines: RwLock<CounterfactualTimelinesV1>,
    deployment: Deployment,
}

/// The served limits, with times that a slow runner does not meet.
const UNHURRIED: ExportLimitsV1 = ExportLimitsV1 {
    build_budget: Duration::from_mins(1),
    replay_time: Duration::from_mins(1),
    ..ExportLimitsV1::SERVED
};

/// The Memory store and a `SQLite` store in `directory`.
fn stores(directory: &tempfile::TempDir) -> [StoreConfig; 2] {
    let path = store_path(directory).must();
    [StoreConfig::Memory, StoreConfig::Sqlite { path }]
}

/// Every Event of `timeline`.
fn events_of(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> Vec<Event> {
    let bounds = EventReadBounds::new(1 << 20, 256, 0, 256);
    host.read_fenced(|reads| reads.read_bounded(timeline, SeqRange::all(), bounds))
        .must()
}

/// The profiles a Gateway that starts now composes from `deployment`.
fn composed(deployment: &Deployment) -> DeploymentProfilesV1 {
    let tuples = deployment.tuples(&Row::ALL);
    let (profiles, _) = DeploymentProfilesV1::compose(&tuples, &deployment.path(), LOCAL, None);
    profiles.ok_or("nothing was composed").must()
}

fn release_of(deployment: &Deployment) -> ReplayReleaseV1 {
    match composed(deployment).replay_trust() {
        Some(ReplayTrustV1::Installed(installed)) => Some(installed),
        _ => None,
    }
    .ok_or("no Replay profile")
    .must()
}

impl Lab {
    fn new(config: StoreConfig) -> Self {
        let mut host = ErasureExecutionHostV1::open_verified_empty(
            config,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .must();
        drop(test_bound_host(&mut host, GatewayModeProfileIdV1::Local));
        let actor = EntityId::new();
        host.assign_test_person_key(actor).must();
        let signer = serve_export_signer(&mut host, true, None)
            .must()
            .map(Arc::new);
        let deployment = Deployment::provisioned(LOCAL).must();
        Self {
            host,
            actor,
            release: release_of(&deployment),
            signer,
            quota: Mutex::new(CounterfactualQuotaV1::new(QuotaLimitsV1::SERVED)),
            timelines: RwLock::default(),
            deployment,
        }
    }

    /// Export the actor's Timelines and give the request to replay
    /// `timeline` of it.
    fn exported(&mut self, timeline: TimelineId) -> ReplayRequestV1 {
        self.exported_under(timeline, UNHURRIED)
    }

    /// [`Self::exported`] under `limits`.
    fn exported_under(&mut self, timeline: TimelineId, limits: ExportLimitsV1) -> ReplayRequestV1 {
        let commit = fresh_export_commit(self.actor, "e-1", EVENTS);
        let admission = ExportAdmissionV1 {
            release: Some(self.release.release.clone()),
            ..export_admission_of(limits)
        };
        let export =
            commit_subject_export(&mut self.host, &commit, &admission, Instant::now()).must();
        let page = read_export_page(&mut self.host, self.actor, export.export_id, None).must();
        ReplayRequestV1 {
            export_id: export.export_id.inner(),
            expected_manifest_digest: page.manifest.digest,
            timeline_id: timeline.inner(),
            profile_id: "replay-v1".to_owned(),
            minimum_replay_claim: RequestedClaimV1::Exact,
        }
    }

    /// Admit `request` under `release`.
    fn admit(
        &mut self,
        request: ReplayRequestV1,
        release: ExportReplayReleaseV1,
    ) -> Result<Ulid, ReplayErrorV1> {
        self.admit_as(b"r-1", request, release)
    }

    /// Admit `request` under `release` and the idempotency key `key`.
    fn admit_as(
        &mut self,
        key: &[u8],
        request: ReplayRequestV1,
        release: ExportReplayReleaseV1,
    ) -> Result<Ulid, ReplayErrorV1> {
        self.admit_after(key, request, release, |_| {})
    }

    /// What the admitting command of `request` under `release` and `key` runs
    /// with.
    fn admission(
        &mut self,
        key: &[u8],
        request: ReplayRequestV1,
        release: ExportReplayReleaseV1,
    ) -> AdmitReplayV1 {
        let query = ReplayExportQueryV1 {
            export_id: EventId::from_ulid(request.export_id),
            principal_id: PRINCIPAL,
            actor: self.actor,
        };
        let commit = ReplayCommitV1 {
            principal_id: PRINCIPAL,
            actor: self.actor.inner(),
            entity: replay_entity(PRINCIPAL, self.actor.inner(), key),
            request_digest: request.request_digest().must(),
            request,
            now: Instant::now(),
        };
        let profile_digest = installed_profile_digest(&release, "replay-v1")
            .ok_or("no profile digest")
            .must();
        AdmitReplayV1 {
            query,
            commit,
            release,
            profile_digest,
            stop: None,
            limits: CommitLimitsV1 {
                max_roots: 64,
                host_roots: HostTimelinesV1::of_host(&mut self.host).must().roots(),
                actor_root_events: 64,
                requests_events: 64,
            },
        }
    }

    /// The export `query` names, pinned and built as a request builds it.
    fn built_export_of(
        &mut self,
        query: ReplayExportQueryV1,
    ) -> Result<(StoredExportV1, ExportBuildV1), ReplayErrorV1> {
        let limits = (ExportKeepV1::Nothing, &UNHURRIED);
        pin_replay_export(&mut self.host, query, limits, Instant::now())
            .and_then(|(stored, mut build)| {
                while !build.step(&mut self.host)? {}
                Ok((stored, build))
            })
            .map_err(source_failure)
    }

    /// [`Self::admit_as`] with `built` run between the export's build and the
    /// admission.
    fn admit_after(
        &mut self,
        key: &[u8],
        request: ReplayRequestV1,
        release: ExportReplayReleaseV1,
        built: impl FnOnce(&mut ErasureExecutionHostV1),
    ) -> Result<Ulid, ReplayErrorV1> {
        let admit = self.admission(key, request, release);
        let export = self.built_export_of(admit.query)?;
        let ledger = CommitStateV1 {
            quota: &self.quota,
            timelines: &self.timelines,
        };
        built(&mut self.host);
        admit_replay(&mut self.host, &ledger, &admit, export).map(|admitted| match admitted {
            AdmittedV1::Fresh(committed) | AdmittedV1::Retried(committed) => {
                committed.claim_event_id
            }
            AdmittedV1::Stopped(_) => Ulid::nil(),
        })
    }

    /// The run step of the claim `id`.
    fn run_of(&mut self, id: Ulid) -> ReplayRunV1 {
        let replay = scan_requests(&mut self.host)
            .must()
            .events
            .iter()
            .find(|event| event.id.inner() == id)
            .and_then(StoredReplayV1::of)
            .ok_or("no stored claim")
            .must();
        ReplayRunV1 {
            replay: Arc::new(replay),
            trust: Some(ReplayTrustV1::Installed(self.release.clone())),
            signer: self.signer.clone(),
            stop: None,
            limits: ExportLimitsV1::SERVED,
            max_events: 64,
        }
    }

    /// Admit a Replay of a Timeline with one Event.
    fn admitted(&mut self) -> Ulid {
        let timeline = owned_root(&mut self.host, self.actor, 1);
        let request = self.exported(timeline);
        let release = self.release.release.clone();
        self.admit(request, release).must()
    }

    /// Fork `parent` at its logical sequence `at`.
    fn fork(&mut self, parent: TimelineId, at: u64) -> TimelineId {
        self.host
            .command_sender()
            .must()
            .fork_timeline(parent, Seq::from_u64(at), "f")
            .must()
            .id()
    }

    /// The run step of an admitted Replay of a Fork, which gives no result but
    /// `internal-safe-failure` if it reads the history.
    fn admitted_fork(&mut self) -> (ReplayRunV1, ReplayRequestV1) {
        let root = owned_root(&mut self.host, self.actor, 1);
        let fork = self.fork(root, 1);
        let request = self.exported(fork);
        let release = self.release.release.clone();
        let id = self.admit(request.clone(), release).must();
        let mut run = self.run_of(id);
        run.limits.replay_read_bytes = 0;
        (run, request)
    }

    /// The export record `request` names.
    fn record_of(&mut self, request: &ReplayRequestV1) -> ReplayExportRecordV1 {
        let query = ReplayExportQueryV1 {
            export_id: EventId::from_ulid(request.export_id),
            principal_id: PRINCIPAL,
            actor: self.actor,
        };
        rebuild_replay_export(
            &mut self.host,
            query,
            &ExportLimitsV1::SERVED,
            Instant::now(),
        )
        .must()
        .record(TimelineId::from_ulid(request.timeline_id))
        .ok_or("no record")
        .must()
    }

    fn view(&mut self, id: Ulid) -> Result<ReplayViewV1, CounterfactualReadErrorV1> {
        let query = CounterfactualReadQueryV1 {
            claim_event_id: id,
            principal_id: Ulid::from_bytes(PRINCIPAL),
            actor: self.actor.inner(),
        };
        read_replay(&mut self.host, query)
    }

    /// Mark the claim `id` with the end its last `step` gives, as the worker
    /// does next.
    fn mark_step(&mut self, id: Ulid, step: &ReplayStepV1) {
        let end = step_end(step).ok().ok_or("no end").must();
        let marker = terminal_marker(id, end);
        append_terminal_marker(&mut self.host, &marker, 64).must();
    }
}

/// The outcome of the `VRR1` a step recorded, or its failure code.
fn recorded(step: &ReplayStepV1) -> String {
    match step {
        ReplayStepV1::Recorded(ReplayOutcomeV1::Failed(failure)) => failure.code.clone(),
        ReplayStepV1::Recorded(ReplayOutcomeV1::Complete { vrr1, .. }) => {
            let result = pos_conformance::VerificationResultV1::from_canonical_cbor(vrr1).must();
            format!("{:?}", result.verification_outcome)
        }
        other => format!("{other:?}"),
    }
}

#[test]
fn a_replay_is_created_run_and_read_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let id = lab.admitted();
        assert_eq!(lab.view(id).must().generation, 1);
        let run = lab.run_of(id);
        let step = run_replay(&mut lab.host, &run);
        assert_eq!(recorded(&step), "VerifiedExact");
        // A claim with a result keeps it.
        assert_eq!(run_replay(&mut lab.host, &run), step);
        assert_eq!(give_up_replay(&mut lab.host, &run), step);
        // A stored result is not reported before the claim's marker.
        let unmarked = lab.view(id).must();
        assert_eq!(unmarked.state, ReplayStateViewV1::Admitted);
        assert_eq!(unmarked.generation, 1);
        lab.mark_step(id, &step);
        let view = lab.view(id).must();
        assert!(matches!(view.state, ReplayStateViewV1::Complete(_)));
        assert_eq!((view.generation, view.replay_claim.as_str()), (2, "exact"));
    }
}

/// A claim with a second result is corrupt.
#[test]
fn a_second_result_is_damage_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let id = lab.admitted();
        let run = lab.run_of(id);
        for _ in 0..2 {
            let outcome = replay_failed("input-changed", false);
            assert_eq!(
                append_replay_result(&mut lab.host, &run.replay, outcome, 64),
                Ok(())
            );
        }
        assert_eq!(run_replay(&mut lab.host, &run), ReplayStepV1::Corrupt);
        assert_eq!(give_up_replay(&mut lab.host, &run), ReplayStepV1::Corrupt);
        assert_eq!(lab.view(id), Err(CounterfactualReadErrorV1::Corrupt));
    }
}

/// A result of the claim's entity that the claim did not cause does not bind
/// it.
#[test]
fn a_result_the_claim_did_not_cause_is_damage_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let id = lab.admitted();
        let run = lab.run_of(id);
        let record = ReplayResultRecordV1 {
            claim_event_id: run.replay.claim_event_id,
            outcome: replay_failed("input-changed", false),
        };
        append_export_event(
            &mut lab.host,
            TimelineId::from_ulid(run.replay.claim.request_content_ref.timeline_id),
            run.replay.entity,
            RESULT_EVENT_TYPE,
            record.to_payload().must(),
        );
        assert_eq!(run_replay(&mut lab.host, &run), ReplayStepV1::Corrupt);
        assert_eq!(lab.view(id), Err(CounterfactualReadErrorV1::Corrupt));
    }
}

/// A result whose `VRR1` does not decode is corrupt, also before the claim's
/// marker.
#[test]
fn an_unmarked_undecodable_verification_result_is_damage_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let id = lab.admitted();
        let run = lab.run_of(id);
        let mut payload = vec![0x87];
        payload.extend(text_item("RRS1"));
        payload.push(0x01);
        payload.extend(text_item(&run.replay.claim_event_id.to_string()));
        payload.extend(text_item("complete"));
        payload.extend([0x41, 0x00, 0xf6, 0xf6]);
        let mut draft = EventDraft::new(
            run.replay.entity,
            Kind::new(RESULT_EVENT_TYPE),
            CanonicalBytes::from_vec(payload),
        );
        draft.causation_id = Some(EventId::from_ulid(run.replay.claim_event_id));
        let root = TimelineId::from_ulid(run.replay.claim.request_content_ref.timeline_id);
        let appended = lab.host.command_sender().must().append(root, &[draft]);
        assert_eq!(appended.must().len(), 1);
        assert_eq!(lab.view(id), Err(CounterfactualReadErrorV1::Corrupt));
    }
}

/// The unsigned export runs no fold; the signed one is stopped in it, and so
/// is a rebuild without time.
#[test]
fn a_run_without_a_signature_or_time_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let id = lab.admitted();
        let mut run = lab.run_of(id);
        run.limits.build_budget = Duration::ZERO;
        assert_eq!(run_replay(&mut lab.host, &run), ReplayStepV1::Retry);
        run.limits = ExportLimitsV1::SERVED;
        run.limits.replay_time = Duration::ZERO;
        assert_eq!(run_replay(&mut lab.host, &run), ReplayStepV1::Retry);
        run.signer = None;
        assert_eq!(
            recorded(&run_replay(&mut lab.host, &run)),
            "InvalidManifest"
        );
    }
}

/// A Fork past the inherited read limit is never read again.
#[test]
fn a_fork_past_the_read_limit_fails_for_good_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let root = owned_root(&mut lab.host, lab.actor, 1);
        let fork = lab
            .host
            .command_sender()
            .must()
            .fork_timeline(root, Seq::from_u64(1), "f")
            .must()
            .id();
        let request = lab.exported(fork);
        let release = lab.release.release.clone();
        let id = lab.admit(request, release).must();
        let mut run = lab.run_of(id);
        run.limits.replay_read_bytes = 0;
        assert_eq!(
            recorded(&run_replay(&mut lab.host, &run)),
            "internal-safe-failure"
        );
    }
}

/// An erased seal changes the manifest after admission.
#[test]
fn an_export_that_changed_is_input_changed_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let id = lab.admitted();
        let events = exports_events(&mut lab.host).must();
        let seal_id = decode_export_claim_v3(events[0].payload.as_slice(), &is_export_results_root)
            .must()
            .seal_id
            .ok_or("no seal")
            .must();
        let permit = ExportSealErasureHostV1::new().authorize_erasure(seal_id);
        lab.host
            .command_sender()
            .must()
            .with_export_seals(|port| port.erase_subject_content(Vec::new(), vec![permit]))
            .must()
            .must();
        let run = lab.run_of(id);
        assert_eq!(recorded(&run_replay(&mut lab.host, &run)), "input-changed");
    }
}

/// A source Timeline another owner's erasure froze changes the manifest; only
/// the acting subject's erasure, which freezes the results root, is `Erased`.
#[test]
fn only_the_acting_subjects_erasure_is_deleted_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let before = owned_root(&mut lab.host, lab.actor, 1);
        let later = owned_root(&mut lab.host, lab.actor, 1);
        lab.host.freeze_timeline_for_test(before);
        let id = lab.admitted();
        let run = lab.run_of(id);
        lab.host.freeze_timeline_for_test(later);
        let step = run_replay(&mut lab.host, &run);
        assert_eq!(recorded(&step), "input-changed");
        lab.mark_step(id, &step);
        assert_eq!(lab.view(id).must().generation, 2);
        let root = ResultsRootsV1::of_host(&mut lab.host)
            .must()
            .current(lab.actor);
        lab.host.freeze_timeline_for_test(root);
        assert_eq!(run_replay(&mut lab.host, &run), ReplayStepV1::Erased);
        assert_eq!(give_up_replay(&mut lab.host, &run), ReplayStepV1::Erased);
        assert_eq!(lab.view(id), Err(CounterfactualReadErrorV1::Deleted));
    }
}

#[test]
fn an_export_sealed_by_another_evaluator_is_refused_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let timeline = owned_root(&mut lab.host, lab.actor, 1);
        append_export_event(&mut lab.host, timeline, lab.actor, "note", vec![2]);
        let request = lab.exported(timeline);
        let mut release = lab.release.release.clone();
        release.evaluator_digest = [0; 32];
        assert!(matches!(
            lab.admit(request, release),
            Err(ReplayErrorV1::OtherRelease)
        ));
    }
}

/// A host whose mode binding moved on writes nothing.
#[test]
fn a_stale_mode_binding_writes_nothing() {
    let directory = tempfile::tempdir().must();
    let path = store_path(&directory).must();
    let mut lab = Lab::new(StoreConfig::Sqlite { path: path.clone() });
    let id = lab.admitted();
    let mut run = lab.run_of(id);
    run.stop = Some(ConsentStopV1::Revoked);
    migrate_gateway_mode_v1(
        &path,
        GatewayModeProfileIdV1::Local,
        GatewayModeProfileIdV1::AirGapped,
    )
    .must();
    assert_eq!(run_replay(&mut lab.host, &run), ReplayStepV1::Stale);
    assert_eq!(give_up_replay(&mut lab.host, &run), ReplayStepV1::Stale);
}

#[test]
fn a_failed_read_of_the_source_export_keeps_its_cause() {
    let cause = |failure| format!("{:?}", source_failure(failure));
    let frozen = SubjectExportFailureV1::Store(CoreError::ErasureAccessFrozen);
    assert_eq!(cause(frozen), "Counterfactual(Deleted)");
    assert_eq!(cause(SubjectExportFailureV1::BuildBusy), "BuildBusy");
    assert_eq!(
        cause(SubjectExportFailureV1::NotFound),
        "Counterfactual(NotFound)"
    );
    assert_eq!(
        cause(SubjectExportFailureV1::Internal),
        "Counterfactual(Internal)"
    );
    let store = SubjectExportFailureV1::Store(CoreError::ModeBindingStale);
    assert_eq!(
        cause(store),
        "Counterfactual(Gateway(Store(ModeBindingStale)))"
    );
    let gateway = SubjectExportFailureV1::Gateway(GatewayError::AuthorizationUnavailable);
    assert_eq!(
        cause(gateway),
        "Counterfactual(Gateway(AuthorizationUnavailable))"
    );
}

/// The outcome and the first error of the `VRR1` a step recorded.
fn refused(step: &ReplayStepV1) -> (String, Option<SafeErrorCodeV1>) {
    let code = match step {
        ReplayStepV1::Recorded(ReplayOutcomeV1::Complete { vrr1, .. }) => {
            VerificationResultV1::from_canonical_cbor(vrr1)
                .must()
                .first_error
                .map(|error| error.code)
        }
        _ => None,
    };
    (recorded(step), code)
}

/// The installed trust with its release changed by `change`.
fn other_release(
    installed: &ReplayReleaseV1,
    change: fn(&mut ExportReplayReleaseV1),
) -> ReplayTrustV1 {
    let mut installed = installed.clone();
    change(&mut installed.release);
    ReplayTrustV1::Installed(installed)
}

/// The trust state after a change, from the installed one.
type TrustChange = fn(&ReplayReleaseV1) -> Option<ReplayTrustV1>;

/// A release changed after admission refuses the Replay without reading
/// history; an unreadable trust state is repeated.
#[test]
fn a_changed_release_refuses_a_waiting_replay_without_reading_on_both_stores() {
    let unsupported = || {
        (
            "IncompatibleProfile".to_owned(),
            Some(SafeErrorCodeV1::ProfileUnsupported),
        )
    };
    let cases: [(TrustChange, (String, Option<SafeErrorCodeV1>)); 4] = [
        (
            |installed| {
                Some(other_release(installed, |release| {
                    release.evaluator_digest = [0; 32];
                }))
            },
            unsupported(),
        ),
        (
            |installed| Some(other_release(installed, |release| release.epf1.push(0))),
            unsupported(),
        ),
        (|_| Some(ReplayTrustV1::NotInstalled(None)), unsupported()),
        (
            |_| Some(ReplayTrustV1::Revoked),
            (
                "InvalidManifest".to_owned(),
                Some(SafeErrorCodeV1::ArtifactRevoked),
            ),
        ),
    ];
    for (change, expected) in cases {
        let directory = tempfile::tempdir().must();
        for config in stores(&directory) {
            let mut lab = Lab::new(config);
            let (mut run, _) = lab.admitted_fork();
            run.trust = None;
            assert_eq!(run_replay(&mut lab.host, &run), ReplayStepV1::Retry);
            run.trust = change(&lab.release);
            assert_eq!(refused(&run_replay(&mut lab.host, &run)), expected);
        }
    }
}

/// What the deployment's current policy says after `change`, for a waiting
/// Replay; `change` also gets the digests the Replay names.
///
/// The Gateway that runs it started before the change, or after it when
/// `restarted`.
fn under_a_successor(
    digest: usize,
    change: fn(&mut TrustPolicySnapshotV1, [u8; 32]),
    restarted: bool,
) -> (String, Option<SafeErrorCodeV1>) {
    let mut lab = Lab::new(StoreConfig::Memory);
    let (mut run, request) = lab.admitted_fork();
    let record = lab.record_of(&request);
    let manifest: ReproManifestV1 =
        pos_crypto::canonical::decode(&CanonicalBytes::from_vec(record.manifest.clone())).must();
    let named = [
        export_record_digest_v1(&record.manifest),
        *blake3::hash(&record.shared.epf1).as_bytes(),
        *blake3::hash(&record.shared.tps1).as_bytes(),
        manifest.artifact_closure_digest,
        manifest.evaluator_digest,
        record.member_digest,
        recorded_replay_closure_digest_v1(record.member_digest, &record.shared.licence),
        record.part_digests[0],
    ];
    let running = composed(&lab.deployment);
    lab.deployment
        .advance(|successor| change(successor, named[digest]))
        .must();
    let profiles = if restarted {
        composed(&lab.deployment)
    } else {
        running
    };
    run.trust = profiles.replay_trust();
    refused(&run_replay(&mut lab.host, &run))
}

/// A successor that revokes any digest the Replay names, or the profile's
/// signing key, stops it; one that replaces the signing root no longer
/// supports the profile.
#[test]
fn a_successor_policy_stops_a_waiting_replay_without_reading() {
    let revoked = (
        "InvalidManifest".to_owned(),
        Some(SafeErrorCodeV1::ArtifactRevoked),
    );
    let unsupported = (
        "IncompatibleProfile".to_owned(),
        Some(SafeErrorCodeV1::ProfileUnsupported),
    );
    for restarted in [false, true] {
        for digest in 0..8 {
            assert_eq!(
                under_a_successor(digest, revoke_digest, restarted),
                revoked,
                "{digest} {restarted}"
            );
        }
        assert_eq!(
            under_a_successor(0, revoke_signing_key, restarted),
            revoked,
            "{restarted}"
        );
        assert_eq!(
            under_a_successor(0, replace_signing_root, restarted),
            unsupported,
            "{restarted}"
        );
    }
}

/// A Timeline exported in parts, and a Fork of it that inherits across them,
/// replay as their whole histories.
#[test]
fn a_split_timeline_and_its_fork_replay_exactly_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let root = owned_root(&mut lab.host, lab.actor, 6);
        let fork = lab.fork(root, 5);
        // Each Event is read as 69 bytes: two of them to a part.
        let parts = ExportLimitsV1 {
            part_read_bytes: 138,
            ..UNHURRIED
        };
        let request = lab.exported_under(root, parts);
        for (key, timeline) in [(b"r-1", root), (b"r-2", fork)] {
            let request = ReplayRequestV1 {
                timeline_id: timeline.inner(),
                ..request.clone()
            };
            lab.quota = Mutex::new(CounterfactualQuotaV1::new(QuotaLimitsV1::SERVED));
            let release = lab.release.release.clone();
            let id = lab.admit_as(key, request, release).must();
            let run = lab.run_of(id);
            assert_eq!(recorded(&run_replay(&mut lab.host, &run)), "VerifiedExact");
        }
    }
}

/// The signature is made and checked by the key of the serve that runs.
#[test]
fn a_replaced_export_key_still_verifies_a_waiting_replay_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let (mut run, request) = lab.admitted_fork();
        run.limits = ExportLimitsV1::SERVED;
        let manifest = lab.record_of(&request).manifest;
        run.signer = serve_export_signer(&mut lab.host, true, None)
            .must()
            .map(Arc::new);
        assert_eq!(lab.record_of(&request).manifest, manifest);
        assert_eq!(recorded(&run_replay(&mut lab.host, &run)), "VerifiedExact");
    }
}

/// A Timeline's claim is redacted when it or an ancestor withholds an Event.
#[test]
fn a_fork_chain_replays_verified_exact_with_its_claim_on_both_stores() {
    let [exact, redacted] = CLAIMS;
    // The level of the chain that has a withheld Event, if any.
    for hidden in [None, Some(0), Some(1), Some(2)] {
        let directory = tempfile::tempdir().must();
        for config in stores(&directory) {
            let mut lab = Lab::new(config);
            let mut chain = vec![owned_root(&mut lab.host, lab.actor, 1)];
            let mut head = 1;
            for level in 0..3 {
                if level > 0 {
                    let fork = lab.fork(chain[level - 1], head);
                    append_export_event(&mut lab.host, fork, lab.actor, "note", vec![1]);
                    head += 1;
                    chain.push(fork);
                }
                if hidden == Some(level) {
                    let other = EntityId::new();
                    append_export_event(&mut lab.host, chain[level], other, "note", vec![2]);
                    head += 1;
                }
            }
            let request = lab.exported(chain[0]);
            for (level, timeline) in chain.into_iter().enumerate() {
                let claim = if hidden.is_some_and(|hidden| hidden <= level) {
                    redacted
                } else {
                    exact
                };
                let mut request = ReplayRequestV1 {
                    timeline_id: timeline.inner(),
                    ..request.clone()
                };
                lab.quota = Mutex::new(CounterfactualQuotaV1::new(QuotaLimitsV1::SERVED));
                let release = lab.release.release.clone();
                let key = [b'k', u8::try_from(level).must()];
                if claim == redacted {
                    assert!(matches!(
                        lab.admit_as(&key, request.clone(), release.clone()),
                        Err(ReplayErrorV1::ClaimInsufficient)
                    ));
                }
                request.minimum_replay_claim = claim;
                let id = lab.admit_as(&key, request, release).must();
                let run = lab.run_of(id);
                let step = run_replay(&mut lab.host, &run);
                assert_eq!(recorded(&step), "VerifiedExact");
                lab.mark_step(id, &step);
                assert_eq!(lab.view(id).must().replay_claim, claim.as_str());
            }
        }
    }
}

/// The unsealed `wall_time` of a withheld Event is in no member, only in the
/// history digest.
///
/// A running host reads nothing more once its store was written from outside,
/// so the change is found after a restart.
#[test]
fn a_tampered_withheld_event_is_an_invalid_manifest() {
    let directory = tempfile::tempdir().must();
    let path = store_path(&directory).must();
    let mut lab = Lab::new(StoreConfig::Sqlite { path: path.clone() });
    let timeline = owned_root(&mut lab.host, lab.actor, 1);
    let hidden = append_export_event(&mut lab.host, timeline, EntityId::new(), "note", vec![2]);
    let mut request = lab.exported(timeline);
    request.minimum_replay_claim = CLAIMS[1];
    let release = lab.release.release.clone();
    let id = lab.admit(request, release).must();
    let run = lab.run_of(id);
    let changed = rusqlite::Connection::open(&path)
        .must()
        .execute(
            "UPDATE events SET wall_time = wall_time + 1 WHERE event_id = ?1",
            [hidden.id.to_string()],
        )
        .must();
    assert_eq!(changed, 1);
    assert_eq!(run_replay(&mut lab.host, &run), ReplayStepV1::Retry);
    drop(lab.host);
    lab.host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .must();
    // As a serve does, or every write is refused as stale.
    attach_offline_writer_v1(lab.host.gateway_mode_binding()).must();
    lab.host.assign_test_person_key(lab.actor).must();
    assert_eq!(
        refused(&run_replay(&mut lab.host, &run)),
        (
            "InvalidManifest".to_owned(),
            Some(SafeErrorCodeV1::DigestMismatch)
        )
    );
}

/// The history digests of the seal are in no member, record or view.
#[test]
fn the_history_digest_is_never_disclosed() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let id = lab.admitted();
    let run = lab.run_of(id);
    let step = run_replay(&mut lab.host, &run);
    assert_eq!(recorded(&step), "VerifiedExact");
    let export_id = EventId::from_ulid(run.replay.claim.export_id);
    let query = ReplayExportQueryV1 {
        export_id,
        principal_id: PRINCIPAL,
        actor: lab.actor,
    };
    let seal = rebuild_replay_export(
        &mut lab.host,
        query,
        &ExportLimitsV1::SERVED,
        Instant::now(),
    )
    .must()
    .seal(&mut lab.host)
    .must()
    .ok_or("no seal")
    .must();
    let page = read_export_page(&mut lab.host, lab.actor, export_id, None).must();
    let root = ResultsRootsV1::of_host(&mut lab.host)
        .must()
        .current(lab.actor);
    let mut disclosed: Vec<_> = events_of(&mut lab.host, root)
        .iter()
        .map(|event| event.payload.as_slice().to_vec())
        .collect();
    lab.mark_step(id, &step);
    disclosed.push(format!("{:?}", lab.view(id).must()).into_bytes());
    for index in 0..page.member_count {
        disclosed.push(member_bytes_of(&mut lab.host, lab.actor, export_id, index).must());
    }
    for result in &seal.results {
        let digest = result.history_digest;
        let hex = blake3::Hash::from_bytes(digest).to_hex();
        let listed = format!("{digest:?}");
        let listed = listed.trim_matches(['[', ']']);
        for bytes in &disclosed {
            let text = String::from_utf8_lossy(bytes);
            assert!(!bytes.windows(32).any(|window| window == digest));
            assert!(!text.contains(hex.as_str()) && !text.contains(listed));
        }
    }
}

/// One deterministic CBOR text item of at most 255 bytes.
fn text_item(text: &str) -> Vec<u8> {
    let length = u8::try_from(text.len()).must();
    let mut item = if length < 24 {
        vec![0x60 + length]
    } else {
        vec![0x78, length]
    };
    item.extend_from_slice(text.as_bytes());
    item
}

/// The text item of a digest in lowercase hex.
fn hex_item(digest: &[u8; 32]) -> Vec<u8> {
    text_item(blake3::Hash::from_bytes(*digest).to_hex().as_str())
}

/// The provenance digest of a Replay, built byte by byte from its stored
/// claim, its request and the digest of the result it has.
fn hand_built_provenance(
    run: &ReplayRunV1,
    request: &ReplayRequestV1,
    result: Option<[u8; 32]>,
) -> [u8; 32] {
    let claim = &run.replay.claim;
    let mut bytes = b"PiglorOS.GatewayForkProvenance.v1\0".to_vec();
    bytes.push(0x8b);
    bytes.extend(text_item("host-derived"));
    bytes.extend(text_item("replay"));
    bytes.extend(text_item(&Ulid::from_bytes(PRINCIPAL).to_string()));
    bytes.extend(text_item(&claim.actor_entity_id.to_string()));
    bytes.extend(text_item(&run.replay.claim_event_id.to_string()));
    bytes.extend(hex_item(blake3::hash(&run.replay.payload).as_bytes()));
    bytes.extend(hex_item(&request.request_digest().must()));
    bytes.push(0x81);
    bytes.extend(result.map_or_else(|| vec![0xf6], |result| hex_item(&result)));
    bytes.extend(text_item("gateway-mode-local-v1"));
    bytes.extend(hex_item(&claim.mode_profile_digest));
    bytes.push(1);
    *blake3::hash(&bytes).as_bytes()
}

/// The digest covers the claim, the request and, once there is one, the stored
/// result.
#[test]
fn the_provenance_digest_of_a_replay_matches_a_hand_built_one_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let (mut run, request) = lab.admitted_fork();
        run.limits = ExportLimitsV1::SERVED;
        let id = run.replay.claim_event_id;
        assert_eq!(
            lab.view(id).must().provenance_digest,
            hand_built_provenance(&run, &request, None)
        );
        let step = run_replay(&mut lab.host, &run);
        assert_eq!(recorded(&step), "VerifiedExact");
        lab.mark_step(id, &step);
        let root = ResultsRootsV1::of_host(&mut lab.host)
            .must()
            .current(lab.actor);
        let result = events_of(&mut lab.host, root)
            .pop()
            .ok_or("no result")
            .must();
        let digest = *blake3::hash(result.payload.as_slice()).as_bytes();
        assert_eq!(
            lab.view(id).must().provenance_digest,
            hand_built_provenance(&run, &request, Some(digest))
        );
    }
}

/// A stored Replay claim counts against the running quota of a restarted
/// Gateway.
#[test]
fn a_waiting_replay_holds_its_running_slot_after_a_restart_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let (_, request) = lab.admitted_fork();
        let mut restored = CounterfactualQuotaV1::new(QuotaLimitsV1 {
            running: 1,
            ..QuotaLimitsV1::SERVED
        });
        let events = scan_requests(&mut lab.host).must().events;
        HostClassificationV1::of(&events)
            .restore(&mut restored, |_, _| Ok::<_, ()>(Vec::new()))
            .ok()
            .ok_or("not restored")
            .must();
        lab.quota = Mutex::new(restored);
        let release = lab.release.release.clone();
        let refusal = lab.admit_as(b"r-2", request, release);
        assert!(
            format!("{refusal:?}").contains("Quota(Running)"),
            "{refusal:?}"
        );
    }
}

/// A retry counts a stored claim the ledger missed.
#[test]
fn a_retried_replay_counts_the_claim_the_ledger_missed_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let (run, request) = lab.admitted_fork();
        lab.quota = Mutex::new(CounterfactualQuotaV1::new(QuotaLimitsV1 {
            running: 1,
            ..QuotaLimitsV1::SERVED
        }));
        let release = lab.release.release.clone();
        let retried = lab.admit(request.clone(), release.clone()).must();
        assert_eq!(retried, run.replay.claim_event_id);
        let refusal = lab.admit_as(b"r-2", request, release);
        assert!(
            format!("{refusal:?}").contains("Quota(Running)"),
            "{refusal:?}"
        );
    }
}

/// Only the content Event the claim names is its content.
#[test]
fn another_content_event_of_the_claim_is_not_its_content() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let id = lab.admitted();
        let run = lab.run_of(id);
        let claim = &run.replay.claim;
        let root = TimelineId::from_ulid(claim.request_content_ref.timeline_id);
        let named = events_of(&mut lab.host, root)
            .into_iter()
            .find(|event| event.id.inner() == claim.request_content_ref.event_id)
            .ok_or("no content")
            .must();
        let mut other = named.clone();
        other.id = EventId::new();
        other.payload = CanonicalBytes::from_vec(vec![0]);
        assert!(replay_content(&[other, named], run.replay.entity, claim).is_some());
    }
}

#[test]
fn a_marker_append_tells_how_the_claim_is_left() {
    for (appended, outcome) in [
        (Ok(()), ClaimOutcomeV1::Marked),
        (Err(WriteRefusalV1::Stale), ClaimOutcomeV1::StaleStopped),
        (Err(WriteRefusalV1::Refused), ClaimOutcomeV1::Unwritten),
    ] {
        assert_eq!(marked(appended), outcome);
    }
}

#[test]
fn the_last_step_decides_the_marker() {
    let failed = replay_failed("input-changed", false);
    for (step, end) in [
        (
            ReplayStepV1::Recorded(failed),
            Ok(ClaimEndV1::Settled(MemberStateV1::Failed)),
        ),
        (ReplayStepV1::Erased, Ok(ClaimEndV1::InputDeleted)),
        (ReplayStepV1::Corrupt, Ok(ClaimEndV1::Corrupt)),
        (ReplayStepV1::Retry, Err(ClaimOutcomeV1::Unwritten)),
        (ReplayStepV1::Stale, Err(ClaimOutcomeV1::StaleStopped)),
    ] {
        assert_eq!(step_end(&step), end);
    }
}

/// Only the two exact claims of a manifest are served.
#[test]
fn a_manifest_of_a_weaker_claim_states_no_claim() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let (_, request) = lab.admitted_fork();
    let bytes = CanonicalBytes::from_vec(lab.record_of(&request).manifest);
    let mut manifest: ReproManifestV1 = pos_crypto::canonical::decode(&bytes).must();
    manifest.replay_claim = ReplayClaimV1::StructuralOnly;
    let weaker = pos_crypto::canonical::encode(&manifest).must();
    assert_eq!(record_claim(weaker.as_slice()), None);
}

/// A rebuild that fails and a Timeline without a record end as internal
/// failures.
#[test]
fn a_run_without_an_export_or_record_fails_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let id = lab.admitted();
        let run = lab.run_of(id);
        let content = replay_records(&mut lab.host, &run.replay).must().content;
        let mut unowned = (*run.replay).clone();
        unowned.claim.principal_id = Ulid::generate();
        let mut unrecorded = (*run.replay).clone();
        unrecorded.claim.timeline_id = Ulid::generate();
        for replay in [unowned, unrecorded] {
            let other = ReplayRunV1 {
                replay: Arc::new(replay),
                ..run.clone()
            };
            assert_eq!(
                rebuilt_verdict(&mut lab.host, &other, &content),
                Ok(replay_failed("internal-safe-failure", false))
            );
        }
        let mut unowned = (*run.replay).clone();
        unowned.claim.principal_id = Ulid::generate();
        let unowned = ReplayRunV1 {
            replay: Arc::new(unowned),
            ..run
        };
        assert_eq!(
            verify(&mut lab.host, &unowned),
            Ok(replay_failed("internal-safe-failure", false))
        );
    }
}

/// A Timeline without a readable member has no history, and a frozen one is
/// erased.
#[test]
fn an_unreadable_history_is_told_apart_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let timeline = owned_root(&mut lab.host, lab.actor, 1);
        let request = lab.exported(timeline);
        let query = ReplayExportQueryV1 {
            export_id: EventId::from_ulid(request.export_id),
            principal_id: PRINCIPAL,
            actor: lab.actor,
        };
        let export = rebuild_replay_export(
            &mut lab.host,
            query,
            &ExportLimitsV1::SERVED,
            Instant::now(),
        )
        .must();
        let unknown = TimelineId::new();
        assert!(export.record(unknown).is_none());
        let limits = ExportLimitsV1::SERVED;
        let pinned = |host: &mut ErasureExecutionHostV1| {
            let keep = ExportKeepV1::TimelineEvents(timeline);
            pin_replay_export(host, query, (keep, &limits), Instant::now())
                .must()
                .1
        };
        let build = pinned(&mut lab.host);
        assert!(build.ancestry(unknown).is_none());
        assert!(build.ancestry(timeline).is_some());
        lab.host.freeze_timeline_for_test(timeline);
        assert!(build.require_unchanged(&mut lab.host).is_err());
        assert!(pinned(&mut lab.host).ancestry(timeline).is_none());
    }
}

/// The admitting command looks the key up and rebuilds the export again.
#[test]
fn the_admitting_command_refuses_a_reused_key_and_an_unknown_export() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let (_, request) = lab.admitted_fork();
    let release = lab.release.release.clone();
    let mut other = request.clone();
    other.minimum_replay_claim = CLAIMS[1];
    let refusal = lab.admit(other, release.clone());
    assert!(
        format!("{refusal:?}").contains("IdempotencyConflict"),
        "{refusal:?}"
    );
    let mut unknown = request;
    unknown.export_id = Ulid::generate();
    let refusal = lab.admit_as(b"r-2", unknown, release);
    assert!(format!("{refusal:?}").contains("NotFound"), "{refusal:?}");
}

#[test]
fn a_frozen_requests_timeline_reads_no_replay() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let id = lab.admitted();
    lab.host
        .freeze_timeline_for_test(pos_core::counterfactual_requests_timeline());
    assert!(lab.view(id).is_err());
}

/// What happens at one pause between two commands of an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PauseV1 {
    Pinned,
    Built,
    Checked,
    /// A fold step left more to fold.
    Between,
    /// The history is folded and its result not yet taken.
    Finish,
    Folded,
}

const PAUSES: [PauseV1; 5] = [
    PauseV1::Pinned,
    PauseV1::Built,
    PauseV1::Checked,
    PauseV1::Finish,
    PauseV1::Folded,
];

/// The commands of one attempt, with `pause` run between each two of them,
/// then the final command of `run` under `trust`.
fn paused_attempt(
    host: &mut ErasureExecutionHostV1,
    run: &ReplayRunV1,
    trust: ReplayTrustV1,
    mut pause: impl FnMut(&mut ErasureExecutionHostV1, PauseV1),
) -> ReplayStepV1 {
    let last = ReplayRunV1 {
        trust: Some(trust),
        ..run.clone()
    };
    let pinned = pin_replay_run(host, run, Instant::now()).ok();
    let (stored, mut build) = pinned.ok_or("the export is pinned").must();
    pause(host, PauseV1::Pinned);
    loop {
        match build.step(host) {
            Ok(true) => break,
            Ok(false) => {}
            Err(_) => return ReplayStepV1::Retry,
        }
    }
    pause(host, PauseV1::Built);
    let pending = match check_replay(host, run, (stored, build)) {
        Err(step) => return step,
        Ok(ReplayPendingV1::Open(open, mut history)) => {
            pause(host, PauseV1::Checked);
            loop {
                history = match history {
                    ReplayHistoryStateV1::Folding(fold) => {
                        let Ok(state) = replay_fold_step(host, &open, fold) else {
                            return ReplayStepV1::Retry;
                        };
                        if matches!(state, ReplayHistoryStateV1::Folding(_)) {
                            pause(host, PauseV1::Between);
                        }
                        state
                    }
                    ReplayHistoryStateV1::Ready(fold) => {
                        pause(host, PauseV1::Finish);
                        replay_result(*fold).must()
                    }
                    done => break ReplayPendingV1::Open(open, done),
                };
            }
        }
        Ok(refused) => refused,
    };
    pause(host, PauseV1::Folded);
    finish_replay_run(host, &last, pending)
}

/// An admitted Replay of a Timeline with one Event, the Timeline and its run.
fn admitted_run(lab: &mut Lab) -> (TimelineId, ReplayRunV1) {
    let timeline = owned_root(&mut lab.host, lab.actor, 1);
    let request = lab.exported(timeline);
    let release = lab.release.release.clone();
    let id = lab.admit(request, release).must();
    (timeline, lab.run_of(id))
}

/// A freeze or a key step at any pause writes nothing, and the repeated
/// attempt verifies once the freeze is lifted.
#[test]
fn a_freeze_or_a_key_step_between_two_commands_repeats_the_attempt_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let (timeline, run) = admitted_run(&mut lab);
        let trust = ReplayTrustV1::Installed(lab.release.clone());
        for at in PAUSES {
            let freeze = |host: &mut ErasureExecutionHostV1, pause: PauseV1| {
                if pause == at {
                    host.freeze_timeline_for_test(timeline);
                }
            };
            let step = paused_attempt(&mut lab.host, &run, trust.clone(), freeze);
            assert_eq!(step, ReplayStepV1::Retry, "{at:?}");
            lab.host.lift_timeline_freeze_for_test(timeline);
            let actor = lab.actor;
            let erase = |host: &mut ErasureExecutionHostV1, pause: PauseV1| {
                if pause == at {
                    assert!(host.stop_opened_data_for_test(&[timeline], actor));
                }
            };
            let step = paused_attempt(&mut lab.host, &run, trust.clone(), erase);
            assert_eq!(step, ReplayStepV1::Retry, "{at:?}");
        }
        assert_eq!(recorded(&run_replay(&mut lab.host, &run)), "VerifiedExact");
    }
}

/// A freeze that the fold meets, at its last step for the claim's own
/// Timeline and at a read for an ancestor, records nothing.
#[test]
fn a_freeze_met_by_the_fold_is_never_recorded_on_both_stores() {
    for inherited in [false, true] {
        let directory = tempfile::tempdir().must();
        for config in stores(&directory) {
            let mut lab = Lab::new(config);
            let root = owned_root(&mut lab.host, lab.actor, 1);
            let replayed = if inherited { lab.fork(root, 1) } else { root };
            let request = lab.exported(replayed);
            let release = lab.release.release.clone();
            let id = lab.admit(request, release).must();
            let run = lab.run_of(id);
            let trust = ReplayTrustV1::Installed(lab.release.clone());
            let freeze = |host: &mut ErasureExecutionHostV1, pause: PauseV1| {
                if pause == PauseV1::Checked {
                    host.freeze_timeline_for_test(root);
                }
            };
            let step = paused_attempt(&mut lab.host, &run, trust, freeze);
            assert_eq!(step, ReplayStepV1::Retry, "{inherited}");
            lab.host.lift_timeline_freeze_for_test(root);
            assert_eq!(recorded(&run_replay(&mut lab.host, &run)), "VerifiedExact");
        }
    }
}

/// Section 6: a freeze of an ancestor met by a later fold step records
/// nothing; one lifted before that step changes nothing, and the stepped
/// result is the one of one command.
#[test]
fn a_freeze_between_two_fold_steps_is_met_or_changes_nothing_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let root = owned_root(&mut lab.host, lab.actor, 1);
        let payload = CanonicalBytes::from_vec(vec![1]);
        let draft = EventDraft::new(lab.actor, Kind::new("note"), payload);
        for chunk in vec![draft; 2_049].chunks(512) {
            let mut commands = lab.host.command_sender().must();
            commands.append(root, chunk).must();
        }
        let fork = lab.fork(root, 2_050);
        let request = lab.exported(fork);
        let release = lab.release.release.clone();
        let id = lab.admit(request, release).must();
        let mut run = lab.run_of(id);
        run.limits = UNHURRIED;
        let one_command = verify(&mut lab.host, &run);
        let trust = ReplayTrustV1::Installed(lab.release.clone());
        let met = |host: &mut ErasureExecutionHostV1, pause: PauseV1| {
            if pause == PauseV1::Between {
                host.freeze_timeline_for_test(root);
            }
        };
        let step = paused_attempt(&mut lab.host, &run, trust.clone(), met);
        assert_eq!(step, ReplayStepV1::Retry);
        lab.host.lift_timeline_freeze_for_test(root);
        let unmet = |host: &mut ErasureExecutionHostV1, pause: PauseV1| {
            if pause == PauseV1::Between {
                host.freeze_timeline_for_test(root);
                host.lift_timeline_freeze_for_test(root);
            }
        };
        let step = paused_attempt(&mut lab.host, &run, trust, unmet);
        assert_eq!(recorded(&step), "VerifiedExact");
        assert_eq!(one_command.map(ReplayStepV1::Recorded), Ok(step));
        // The ended Replay holds nothing a key step would wait for.
        #[cfg(target_os = "linux")]
        assert!(!lab.host.stop_opened_data_for_test(&[root, fork], lab.actor));
    }
}

/// A Timeline created and frozen between every two fold steps, which the
/// Replay does not read, lets the fold go on: it ends after the same steps
/// with the result of one command.
#[test]
fn what_is_added_between_the_fold_steps_never_restarts_them_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let root = owned_root(&mut lab.host, lab.actor, 0);
        let payload = CanonicalBytes::from_vec(vec![1]);
        let draft = EventDraft::new(lab.actor, Kind::new("note"), payload);
        for chunk in vec![draft; 4_100].chunks(512) {
            let mut commands = lab.host.command_sender().must();
            commands.append(root, chunk).must();
        }
        let request = lab.exported(root);
        let release = lab.release.release.clone();
        let id = lab.admit(request, release).must();
        let mut run = lab.run_of(id);
        run.limits = UNHURRIED;
        let one_command = verify(&mut lab.host, &run);
        let trust = ReplayTrustV1::Installed(lab.release.clone());
        let mut between = 0;
        let added = |host: &mut ErasureExecutionHostV1, pause: PauseV1| {
            if pause == PauseV1::Between {
                between += 1;
                let unread = owned_root(host, EntityId::new(), 1);
                host.freeze_timeline_for_test(unread);
            }
        };
        let step = paused_attempt(&mut lab.host, &run, trust, added);
        assert_eq!(between, 2);
        assert_eq!(recorded(&step), "VerifiedExact");
        assert_eq!(one_command.map(ReplayStepV1::Recorded), Ok(step));
    }
}

/// A Timeline created after the last fold step changes the inventory
/// generation, which fails nothing: the Snapshot is already taken.
#[test]
fn a_timeline_created_before_the_result_is_taken_changes_nothing_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let (_, run) = admitted_run(&mut lab);
        let trust = ReplayTrustV1::Installed(lab.release.clone());
        let actor = lab.actor;
        let create = |host: &mut ErasureExecutionHostV1, pause: PauseV1| {
            if pause == PauseV1::Finish {
                owned_root(host, actor, 1);
            }
        };
        let step = paused_attempt(&mut lab.host, &run, trust, create);
        assert_eq!(recorded(&step), "VerifiedExact");
    }
}

/// The final command reads the trust state after the fold, so a revocation
/// published during the fold is the result.
#[test]
fn a_revocation_published_during_the_fold_is_never_verified_exact() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let (_, run) = admitted_run(&mut lab);
    let step = paused_attempt(&mut lab.host, &run, ReplayTrustV1::Revoked, |_, _| {});
    assert_eq!(
        refused(&step),
        (
            "InvalidManifest".to_owned(),
            Some(SafeErrorCodeV1::ArtifactRevoked)
        )
    );
}

/// The attempt of `run` up to its final command, with nothing folded yet.
fn checked_attempt(host: &mut ErasureExecutionHostV1, run: &ReplayRunV1) -> ReplayPendingV1 {
    let pinned = pin_replay_run(host, run, Instant::now()).ok();
    let (stored, mut build) = pinned.ok_or("the export is pinned").must();
    while !build.step(host).must() {}
    check_replay(host, run, (stored, build))
        .ok()
        .ok_or("the export is checked")
        .must()
}

/// A final command that was given a history still to fold repeats the attempt,
/// and one that was given an unreadable history records that.
#[test]
fn an_unfolded_history_repeats_and_an_unreadable_one_is_recorded() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let (_, run) = admitted_run(&mut lab);
    let folding = checked_attempt(&mut lab.host, &run);
    assert!(matches!(
        &folding,
        ReplayPendingV1::Open(_, ReplayHistoryStateV1::Folding(_))
    ));
    let step = finish_replay_run(&mut lab.host, &run, folding);
    assert_eq!(step, ReplayStepV1::Retry);
    let unreadable = match checked_attempt(&mut lab.host, &run) {
        ReplayPendingV1::Open(open, _) => {
            ReplayPendingV1::Open(open, ReplayHistoryStateV1::Unreadable)
        }
        refused @ ReplayPendingV1::Refused(..) => refused,
    };
    let step = finish_replay_run(&mut lab.host, &run, unreadable);
    assert_eq!(recorded(&step), "UnverifiableArtifactsMissing");
}

/// The check and the final command of an attempt read the claim first and
/// answer the result it has.
#[test]
fn an_attempt_that_meets_a_result_answers_it() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let (_, run) = admitted_run(&mut lab);
    let pinned = pin_replay_run(&mut lab.host, &run, Instant::now()).ok();
    let (stored, mut build) = pinned.ok_or("the export is pinned").must();
    while !build.step(&mut lab.host).must() {}
    let pending = checked_attempt(&mut lab.host, &run);
    let first = run_replay(&mut lab.host, &run);
    assert_eq!(recorded(&first), "VerifiedExact");
    let checked = check_replay(&mut lab.host, &run, (stored, build));
    assert_eq!(checked.err(), Some(first.clone()));
    let finished = finish_replay_run(&mut lab.host, &run, pending);
    assert_eq!(finished, first);
}

/// The admission checks the pinned rows again, so a freeze that came after the
/// build admits nothing.
#[test]
fn a_freeze_after_the_build_admits_no_claim() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let timeline = owned_root(&mut lab.host, lab.actor, 1);
    let request = lab.exported(timeline);
    let release = lab.release.release.clone();
    let refused = lab.admit_after(b"r-1", request, release, |host| {
        host.freeze_timeline_for_test(timeline);
    });
    assert!(refused.is_err());
}

/// A claim appended under the key since the retry lookup answers the pin step
/// of the same request, and refuses that of another request.
#[tokio::test]
async fn the_pin_step_answers_a_key_claimed_since_the_lookup() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let timeline = owned_root(&mut lab.host, lab.actor, 1);
    let request = lab.exported(timeline);
    let release = lab.release.release.clone();
    let id = lab.admit(request.clone(), release.clone()).must();
    let other = ReplayRequestV1 {
        minimum_replay_claim: RequestedClaimV1::ExactAuthoritativeWithRedactedViews,
        ..request.clone()
    };
    let same = lab.admission(b"r-1", request, release.clone());
    let conflicting = lab.admission(b"r-1", other, release);
    let actor = lab.actor;
    let gateway = Gateway::unprotected_for_harness(lab.host).must();
    let abandoned = AtomicBool::new(false);
    let mut answers = Vec::new();
    for admit in [same, conflicting] {
        let built = gateway
            .build_replay(
                gateway
                    .authorize_operation(GatewayOperationV1::CREATE_REPLAY, Some(actor), None, None)
                    .await
                    .must(),
                actor,
                (admit, EventId::new()),
                &abandoned,
            )
            .await
            .map(|(_, admitted)| admitted);
        answers.push(match built {
            Ok(AdmittedV1::Retried(committed)) => Ok(committed.claim_event_id),
            Ok(_) => Err("built anew".to_owned()),
            Err(refusal) => Err(format!("{refusal:?}")),
        });
    }
    drop(gateway);
    assert_eq!(
        answers,
        [
            Ok(id),
            Err("Counterfactual(IdempotencyConflict)".to_owned())
        ]
    );
}

/// The result of the final command of an attempt on a `SQLite` store, when
/// `statement` changed the store after the checks, while no host was open.
fn finished_after(statement: &str) -> String {
    let directory = tempfile::tempdir().must();
    let path = store_path(&directory).must();
    let mut lab = Lab::new(StoreConfig::Sqlite { path: path.clone() });
    let id = lab.admitted();
    let run = lab.run_of(id);
    let pending = match checked_attempt(&mut lab.host, &run) {
        ReplayPendingV1::Open(open, _) => {
            ReplayPendingV1::Open(open, ReplayHistoryStateV1::Unreadable)
        }
        refused @ ReplayPendingV1::Refused(..) => refused,
    };
    drop(lab.host);
    let changed = rusqlite::Connection::open(&path)
        .and_then(|connection| connection.execute(statement, []))
        .must();
    assert!(changed >= 1, "{statement}");
    lab.host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .must();
    attach_offline_writer_v1(lab.host.gateway_mode_binding()).must();
    lab.host.assign_test_person_key(lab.actor).must();
    recorded(&finish_replay_run(&mut lab.host, &run, pending))
}

/// The final command reads the seal and the signing keys again: a seal that no
/// longer decodes is recorded, and a key registry that cannot be read repeats
/// the attempt.
#[test]
fn the_final_command_answers_a_seal_or_registry_it_cannot_read() {
    // The last byte of the sealed row changes, so the row still names its key
    // and no longer opens.
    for (statement, expected) in [
        (
            "UPDATE gateway_export_seals SET content = CAST(
                 substr(content, 1, length(content) - 1)
                 || CASE substr(content, -1) WHEN x'00' THEN x'01' ELSE x'00' END
             AS BLOB)",
            "internal-safe-failure",
        ),
        ("UPDATE key_registry SET state_cbor = x'00'", "Retry"),
    ] {
        assert_eq!(finished_after(statement), expected, "{statement}");
    }
}

/// A consent stopped after the last build step stops the admission, which
/// claims nothing.
#[test]
fn a_consent_stopped_after_the_build_claims_nothing() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let timeline = owned_root(&mut lab.host, lab.actor, 1);
    let request = lab.exported(timeline);
    let release = lab.release.release.clone();
    let mut admit = lab.admission(b"r-1", request, release);
    admit.stop = Some(ConsentStopV1::Revoked);
    let export = lab.built_export_of(admit.query).must();
    let ledger = CommitStateV1 {
        quota: &lab.quota,
        timelines: &lab.timelines,
    };
    let admitted = admit_replay(&mut lab.host, &ledger, &admit, export);
    assert!(matches!(
        admitted,
        Ok(AdmittedV1::Stopped(ConsentStopV1::Revoked))
    ));
    assert_eq!(scan_requests(&mut lab.host).must().events.len(), 0);
}
