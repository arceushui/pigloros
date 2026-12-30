use std::{
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use pos_core::{
    CoreError, EntityId, ErasureRecoveryLimitsV1, ExportSealErasureHostV1, Seq, TimelineId,
};
use pos_runtime::{decode_export_claim_v2, ErasureExecutionHostV1};
use pos_store::StoreConfig;
use ulid::Ulid;

use super::{worker::end_of, *};
use crate::{
    decision_preview::{tests::store_path, InstalledProfilesV1},
    executor::{
        counterfactual::{
            host::scan_requests,
            quota::{CounterfactualQuotaV1, QuotaLimitsV1},
            read_models::CounterfactualReadErrorV1,
            records::{replay::ReplayOutcomeV1, MemberStateV1},
            replay::{
                append_replay_result,
                run::{give_up_replay, replay_failed, run_replay, ReplayRunV1, ReplayStepV1},
                StoredReplayV1,
            },
            timelines::CounterfactualTimelinesV1,
            worker::ClaimEndV1,
        },
        subject_export::{
            commit_subject_export, is_export_results_root,
            tests::{
                append_export_event, export_admission_of, exports_events, fresh_export_commit,
                owned_root, read_export_page, MustV1, EVENTS, PRINCIPAL,
            },
            ExportAdmissionV1,
        },
    },
    export_signer::{serve_export_signer, ExportSignerV1},
    host_timelines::HostTimelinesV1,
    installed_profiles::{
        tests::{Deployment, Row, LOCAL},
        DeploymentProfilesV1,
    },
    mode_profile::{migrate_gateway_mode_v1, test_bound_host, GatewayModeProfileIdV1},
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
    _deployment: Deployment,
}

/// The Memory store and a `SQLite` store in `directory`.
fn stores(directory: &tempfile::TempDir) -> [StoreConfig; 2] {
    let path = store_path(directory).must();
    [StoreConfig::Memory, StoreConfig::Sqlite { path }]
}

fn release_of(deployment: &Deployment) -> ReplayReleaseV1 {
    let tuples = deployment.tuples(&Row::ALL);
    let (profiles, _) = DeploymentProfilesV1::compose(&tuples, &deployment.path(), LOCAL, None);
    let profiles = profiles.ok_or("nothing was composed").must();
    ReplayReleaseV1 {
        release: profiles.replay_release().ok_or("no Replay profile").must(),
        operator_key: profiles
            .replay_operator_key()
            .ok_or("no operator key")
            .must(),
    }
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
            _deployment: deployment,
        }
    }

    /// Export the actor's Timelines and give the request to replay
    /// `timeline` of it.
    fn exported(&mut self, timeline: TimelineId) -> ReplayRequestV1 {
        let commit = fresh_export_commit(self.actor, "e-1", EVENTS);
        let admission = ExportAdmissionV1 {
            release: Some(self.release.release.clone()),
            ..export_admission_of(ExportLimitsV1::SERVED)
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
        let query = ReplayExportQueryV1 {
            export_id: EventId::from_ulid(request.export_id),
            principal_id: PRINCIPAL,
            actor: self.actor,
        };
        let commit = ReplayCommitV1 {
            principal_id: PRINCIPAL,
            actor: self.actor.inner(),
            entity: replay_entity(PRINCIPAL, self.actor.inner(), b"r-1"),
            request_digest: request.request_digest().must(),
            request,
            now: Instant::now(),
        };
        let profile_digest = installed_profile_digest(&release, "replay-v1")
            .ok_or("no profile digest")
            .must();
        let admit = AdmitReplayV1 {
            query,
            commit,
            release,
            profile_digest,
            stop: None,
            export_limits: ExportLimitsV1::SERVED,
            limits: CommitLimitsV1 {
                max_roots: 64,
                host_roots: HostTimelinesV1::of_host(&mut self.host).must().roots(),
                actor_root_events: 64,
                requests_events: 64,
            },
        };
        let ledger = CommitStateV1 {
            quota: &self.quota,
            timelines: &self.timelines,
        };
        admit_replay(&mut self.host, &ledger, &admit).map(|admitted| match admitted {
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
            release: Some(self.release.clone()),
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

    fn view(&mut self, id: Ulid) -> Result<ReplayViewV1, CounterfactualReadErrorV1> {
        let query = CounterfactualReadQueryV1 {
            claim_event_id: id,
            principal_id: Ulid::from_bytes(PRINCIPAL),
            actor: self.actor.inner(),
        };
        read_replay(&mut self.host, query)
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
        let view = lab.view(id).must();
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
        let seal_id = decode_export_claim_v2(events[0].payload.as_slice(), &is_export_results_root)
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

/// A Timeline unavailable before the export does not count; one erased
/// afterwards ends the run and its reads.
#[test]
fn only_a_later_erasure_reaches_a_replay_on_both_stores() {
    let directory = tempfile::tempdir().must();
    for config in stores(&directory) {
        let mut lab = Lab::new(config);
        let before = owned_root(&mut lab.host, lab.actor, 1);
        let later = owned_root(&mut lab.host, lab.actor, 1);
        lab.host.freeze_timeline_for_test(before);
        let id = lab.admitted();
        let run = lab.run_of(id);
        let step = run_replay(&mut lab.host, &run);
        assert_eq!(recorded(&step), "VerifiedExact");
        lab.host.freeze_timeline_for_test(later);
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
    let gateway = SubjectExportFailureV1::Gateway(GatewayError::AuthorizationUnavailable);
    for failure in [store, gateway] {
        assert!(cause(failure).starts_with("Counterfactual("));
    }
}
