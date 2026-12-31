//! How a Replay runs, in short store commands.
//!
//! The claim is read under the authority fence, then the export is built, its
//! checks made and its Timeline folded. Under the fence again, the checks run
//! once more with the comparison and the result.

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use pos_conformance::{
    export_manifest_signature_invalid,
    recorded_replay::{ExportedTimelineMemberV1, RecordedReplayClosureV1},
    seal_export_replay_v1,
    verification_execution::{
        preflight_bound_closure, recorded_replay_closure_digest_v1, trust_signature_evidence_v1,
        Refusal, ResultHeader, VerificationExecutionOutcomeV1,
    },
    ArtifactClosureStatusV1, ArtifactRevocationStatusV1, ExecutionProfileV1, ExportReplayErrorV1,
    ExportReplayInputV1, ExportResultDisclosureV1, ExportTimelineResultErrorV1,
    ProfileSupportStatusV1, ReproManifestV1, ReproVerificationRequestV1, ReproducibilityClassV1,
    TrustPolicySnapshotV1, TrustRootStatusV1, TrustSignatureStatusV1, TrustSnapshotContinuityV1,
    VerificationPreflightEvidenceV1, VerificationPreflightInputV1,
};
use pos_core::{
    ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
    ArtifactTransitionRuleV1, CanonicalBytes, CoreError, ErasureArtifactClassV1, ErasureErrorV1,
    ErasureHostErrorV1, ErasureReferenceV1, ErasureReplayClaimV1, Event, RegisteredArtifactV1,
    ReplayClaimEvaluationV1, ReplayClaimEvaluatorV1, Seq, Timeline, TimelineExport, TimelineId,
    TimelineMeta,
};
use pos_runtime::{
    export_owner_ref_v1, export_record_digest_v1, ErasureExecutionHostV1, ExportExpectedFormV1,
    ExportReadBudgetV1, ExportReadErrorV1, ExportReplayReducersV1, ExportSealV1,
    SubjectExportClassV1,
};

use super::{append_replay_result, replay_records, ReplayInputErrorV1, StoredReplayV1};
use crate::{
    decision_preview::{ReplayReleaseV1, ReplayTrustV1},
    executor::{
        counterfactual::{
            claim_records::refusal_of,
            claim_run::WriteRefusalV1,
            records::{
                replay::{ReplayContentV1, ReplayOutcomeV1},
                FailureV1,
            },
            worker::ConsentStopV1,
        },
        subject_export::{
            before_deadline, export_manifest_signed, finish_replay_export, is_erased_history,
            pin_replay_export, world_reducers, ExportBuildV1, ExportKeepV1, ExportLimitsV1,
            FoldedTimelineV1, OpenedEventsV1, ReplayExportRecordV1, ReplayExportV1, StoredExportV1,
            TimelineFoldErrorV1, TimelineFoldV1,
        },
    },
    export_signer::ExportSignerV1,
    subject_export::SubjectExportFailureV1,
};

/// The most report bytes a Replay's verification request allows.
const REPORT_BYTES_LIMIT: u64 = 16_384;
const MANIFEST_DOMAIN: &[u8] = b"PiglorOS.ReproManifest.v1\0";

/// Everything one run step takes besides the store.
#[derive(Clone)]
pub(crate) struct ReplayRunV1 {
    pub(crate) replay: Arc<StoredReplayV1>,
    /// What the current trust policy says, read before the step; `None` when
    /// the trust state gave no answer.
    pub(crate) trust: Option<ReplayTrustV1>,
    pub(crate) signer: Option<Arc<ExportSignerV1>>,
    /// How the claim's consent stops it, read under the authority fence.
    pub(crate) stop: Option<ConsentStopV1>,
    pub(crate) limits: ExportLimitsV1,
    /// The most Events the results root may hold.
    pub(crate) max_events: u64,
}

/// How one run step ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReplayStepV1 {
    /// The claim has this result.
    Recorded(ReplayOutcomeV1),
    /// An erasure reached an input, so there is no result.
    Erased,
    /// A record of the claim is corrupt, so there is no result.
    Corrupt,
    /// Nothing was written; the step may be repeated.
    Retry,
    /// The mode binding is stale: write nothing more.
    Stale,
}

/// A final answer of a step, or how the step ends without one.
pub(crate) type Verdict = Result<ReplayOutcomeV1, ReplayStepV1>;

/// A closed failure as a Replay result records it.
pub(crate) fn replay_failed(code: &str, retryable: bool) -> ReplayOutcomeV1 {
    ReplayOutcomeV1::Failed(FailureV1 {
        code: code.to_owned(),
        retryable,
    })
}

/// The answer to damage and to a passed read limit, never repeated.
fn internal() -> ReplayOutcomeV1 {
    replay_failed("internal-safe-failure", false)
}

const fn write_step(refusal: WriteRefusalV1) -> ReplayStepV1 {
    match refusal {
        WriteRefusalV1::Erased => ReplayStepV1::Erased,
        WriteRefusalV1::Stale => ReplayStepV1::Stale,
        WriteRefusalV1::Refused => ReplayStepV1::Retry,
    }
}

const fn host_step(error: ErasureHostErrorV1) -> ReplayStepV1 {
    write_step(refusal_of(error))
}

const fn input_step(error: ReplayInputErrorV1) -> ReplayStepV1 {
    match error {
        ReplayInputErrorV1::Erased => ReplayStepV1::Erased,
        ReplayInputErrorV1::Corrupt => ReplayStepV1::Corrupt,
        ReplayInputErrorV1::Read(refusal) => write_step(refusal),
    }
}

/// What a rebuild or seal read that failed means for the claim.
pub(crate) fn export_failure(failure: &SubjectExportFailureV1) -> Verdict {
    match failure {
        SubjectExportFailureV1::Store(CoreError::ErasureAccessFrozen) => Err(ReplayStepV1::Erased),
        SubjectExportFailureV1::Store(_) | SubjectExportFailureV1::Gateway(_) => {
            Err(ReplayStepV1::Retry)
        }
        _ => Ok(internal()),
    }
}

/// What a history that was not read means for the claim.
fn history_failure(error: ExportReadErrorV1) -> Verdict {
    match error {
        ExportReadErrorV1::ReadBytesExceeded => Ok(internal()),
        ExportReadErrorV1::Host(error) => Err(host_step(error)),
        _ => Err(ReplayStepV1::Retry),
    }
}

/// End a claim whose steps kept failing: its result, if it has one, stays, and
/// a claim its consent stops records that stop.
pub(crate) fn give_up_replay(host: &mut ErasureExecutionHostV1, run: &ReplayRunV1) -> ReplayStepV1 {
    replay_gate(host, run).map_or_else(
        |step| step,
        |_| {
            let outcome = replay_failed("temporarily-unavailable", true);
            record_outcome(host, run, outcome)
        },
    )
}

/// A Replay whose export is rebuilt, between its check and its final command.
pub(crate) struct ReplayOpenV1 {
    content: ReplayContentV1,
    export: ReplayExportV1,
    /// The build, which holds what it opened until the result is written.
    build: ExportBuildV1,
}

impl ReplayOpenV1 {
    /// The build, for a refusal met while the Timeline is folded.
    pub(crate) fn into_build(self) -> ExportBuildV1 {
        self.build
    }
}

/// How far the history of a Replay came.
pub(crate) enum ReplayHistoryStateV1 {
    /// A check refused, so nothing is folded.
    Refused,
    /// The history cannot be read.
    Unreadable,
    Folding(Box<ReplayFoldV1>),
    /// The whole history is folded; its result is still to take.
    Ready(Box<ReplayFoldV1>),
    Folded(Box<FoldedTimelineV1>),
}

/// The fold of a Replay between its steps, with what is left of its limits.
pub(crate) struct ReplayFoldV1 {
    timeline: TimelineFoldV1,
    read_bytes: u64,
    time_left: Duration,
    deadline: Instant,
}

/// What the final command of an attempt writes.
pub(crate) enum ReplayPendingV1 {
    /// A refusal met before the export was rebuilt, with the build whose rows
    /// it came from.
    Refused(ReplayOutcomeV1, Option<Box<ExportBuildV1>>),
    /// The comparison of a rebuilt export.
    Open(Box<ReplayOpenV1>, ReplayHistoryStateV1),
}

/// Read the claim: its result if it has one, the result of a consent stop, and
/// else what it asks for.
///
/// # Errors
/// The end of the step when nothing is left to verify.
pub(crate) fn replay_gate(
    host: &mut ErasureExecutionHostV1,
    run: &ReplayRunV1,
) -> Result<ReplayContentV1, ReplayStepV1> {
    let records = replay_records(host, &run.replay).map_err(input_step)?;
    if let Some((stored, _)) = records.result {
        return Err(ReplayStepV1::Recorded(stored.outcome));
    }
    match run.stop {
        Some(stop) => Err(record_outcome(
            host,
            run,
            ReplayOutcomeV1::Failed(stop.failure()),
        )),
        None => Ok(records.content),
    }
}

/// Append `outcome` as the claim's result.
fn record_outcome(
    host: &mut ErasureExecutionHostV1,
    run: &ReplayRunV1,
    outcome: ReplayOutcomeV1,
) -> ReplayStepV1 {
    append_replay_result(host, &run.replay, outcome.clone(), run.max_events)
        .map_or_else(write_step, |()| ReplayStepV1::Recorded(outcome))
}

/// The pin step of the build of the claim's export.
///
/// # Errors
/// The result to record, or how the step ends without one.
pub(crate) fn pin_replay_run(
    host: &mut ErasureExecutionHostV1,
    run: &ReplayRunV1,
    now: Instant,
) -> Result<(StoredExportV1, ExportBuildV1), Verdict> {
    let timeline = TimelineId::from_ulid(run.replay.claim.timeline_id);
    let keep = ExportKeepV1::TimelineEvents(timeline);
    pin_replay_export(host, run.replay.export_query(), (keep, &run.limits), now)
        .map_err(|failure| export_failure(&failure))
}

/// The end of a build that was refused, as the final command takes it.
///
/// # Errors
/// How the step ends without a result.
pub(crate) fn replay_refusal(
    verdict: Verdict,
    build: Option<ExportBuildV1>,
) -> Result<ReplayPendingV1, ReplayStepV1> {
    verdict.map(|outcome| ReplayPendingV1::Refused(outcome, build.map(Box::new)))
}

/// Rebuild the export from its finished build and check it against the claim,
/// before any history is folded.
///
/// # Errors
/// How the step ends without a result.
pub(crate) fn check_replay(
    host: &mut ErasureExecutionHostV1,
    run: &ReplayRunV1,
    (stored, mut build): (StoredExportV1, ExportBuildV1),
) -> Result<ReplayPendingV1, ReplayStepV1> {
    let content = replay_gate(host, run)?;
    let timeline = TimelineId::from_ulid(run.replay.claim.timeline_id);
    let own = build.take_own_events(timeline);
    let export = match finish_replay_export(host, stored, &mut build) {
        Ok(export) => export,
        Err(failure) => return replay_refusal(export_failure(&failure), Some(build)),
    };
    let history = match checked_replay(host, run, &content, &export, |_, _, reducers| reducers) {
        Ok(reducers) => replay_history(&build, (timeline, own), reducers, &run.limits),
        // The final command makes the check again and records its refusal.
        Err(Ok(_)) => ReplayHistoryStateV1::Refused,
        Err(Err(step)) => return Err(step),
    };
    let open = ReplayOpenV1 {
        content,
        export,
        build,
    };
    Ok(ReplayPendingV1::Open(Box::new(open), history))
}

/// The history to fold: unreadable when a Timeline of the chain was not
/// readable at the pin.
fn replay_history(
    build: &ExportBuildV1,
    (timeline, own): (TimelineId, OpenedEventsV1),
    reducers: ExportReplayReducersV1,
    limits: &ExportLimitsV1,
) -> ReplayHistoryStateV1 {
    build
        .ancestry(timeline)
        .and_then(|ancestry| TimelineFoldV1::new(ancestry, own, reducers).ok())
        .map_or(ReplayHistoryStateV1::Unreadable, |timeline| {
            ReplayHistoryStateV1::Folding(Box::new(ReplayFoldV1 {
                timeline,
                read_bytes: limits.replay_read_bytes,
                time_left: limits.replay_time,
                deadline: build.deadline(),
            }))
        })
}

/// Refuse once a pinned row no longer answers as it did at the pin; the
/// attempt is repeated.
fn require_rows(
    host: &mut ErasureExecutionHostV1,
    build: &ExportBuildV1,
) -> Result<(), ReplayStepV1> {
    build.require_unchanged(host).or(Err(ReplayStepV1::Retry))
}

/// Run one fold step.
///
/// # Errors
/// The result to record, or how the step ends without one.
pub(crate) fn replay_fold_step(
    host: &mut ErasureExecutionHostV1,
    open: &ReplayOpenV1,
    mut fold: Box<ReplayFoldV1>,
) -> Result<ReplayHistoryStateV1, Verdict> {
    open.build
        .require_unstopped()
        .or(Err(Err(ReplayStepV1::Retry)))?;
    let started = Instant::now();
    let deadline = fold.deadline.min(started + fold.time_left);
    let mut budget = ExportReadBudgetV1 {
        deadline,
        remaining_read_bytes: fold.read_bytes,
    };
    let mut may_continue = || before_deadline(deadline);
    // A fold with no time left runs no step, so one whose steps do not move on
    // still ends at its limit.
    let stepped = if may_continue() {
        fold.timeline.step(host, &mut budget, &mut may_continue)
    } else {
        Err(TimelineFoldErrorV1::Fold(
            ExportTimelineResultErrorV1::Stopped,
        ))
    };
    fold.read_bytes = budget.remaining_read_bytes;
    fold.time_left = fold.time_left.saturating_sub(started.elapsed());
    let read = match stepped {
        Ok(done) => Ok(done),
        Err(TimelineFoldErrorV1::Read(error)) => Err(error),
        Err(TimelineFoldErrorV1::Fold(error)) => return refused_fold(*fold, error),
    };
    match folded_history(read)? {
        Some(true) => Ok(ReplayHistoryStateV1::Ready(fold)),
        Some(false) => Ok(ReplayHistoryStateV1::Folding(fold)),
        None => require_rows(host, &open.build)
            .map(|()| ReplayHistoryStateV1::Unreadable)
            .map_err(Err),
    }
}

/// A fold that refused its history: the comparison answers the refusal.
fn refused_fold(
    fold: ReplayFoldV1,
    error: ExportTimelineResultErrorV1,
) -> Result<ReplayHistoryStateV1, Verdict> {
    match error {
        // A Snapshot denied to the last step is a change, never an answer.
        ExportTimelineResultErrorV1::Stopped | ExportTimelineResultErrorV1::Unavailable => {
            Err(Err(ReplayStepV1::Retry))
        }
        error => Ok(ReplayHistoryStateV1::Folded(Box::new(
            fold.timeline.refuse(error),
        ))),
    }
}

/// Take the result of a folded history, off the store worker.
///
/// # Errors
/// A retry once the fold has no time left.
pub(crate) fn replay_result(fold: ReplayFoldV1) -> Result<ReplayHistoryStateV1, ReplayStepV1> {
    let end = fold.deadline.min(Instant::now() + fold.time_left);
    let folded = fold.timeline.finish(|| before_deadline(end));
    if matches!(folded.result, Err(ExportTimelineResultErrorV1::Stopped)) {
        return Err(ReplayStepV1::Retry);
    }
    Ok(ReplayHistoryStateV1::Folded(Box::new(folded)))
}

/// The final command of an attempt: the claim again, the row check, the checks
/// again with the trust state read last, the comparison and the result.
pub(crate) fn finish_replay_run(
    host: &mut ErasureExecutionHostV1,
    run: &ReplayRunV1,
    pending: ReplayPendingV1,
) -> ReplayStepV1 {
    pending_outcome(host, run, pending)
        .map_or_else(|step| step, |outcome| record_outcome(host, run, outcome))
}

fn pending_outcome(
    host: &mut ErasureExecutionHostV1,
    run: &ReplayRunV1,
    pending: ReplayPendingV1,
) -> Verdict {
    replay_gate(host, run)?;
    match pending {
        ReplayPendingV1::Refused(outcome, build) => build
            .map_or(Ok(()), |build| require_rows(host, &build))
            .map(|()| outcome),
        ReplayPendingV1::Open(open, history) => {
            require_rows(host, &open.build)?;
            compare(host, run, &open, history)
        }
    }
}

/// Check the rebuilt export again, then compare the folded result with the one
/// it stored.
fn compare(
    host: &mut ErasureExecutionHostV1,
    run: &ReplayRunV1,
    open: &ReplayOpenV1,
    history: ReplayHistoryStateV1,
) -> Verdict {
    checked_replay(
        host,
        run,
        &open.content,
        &open.export,
        |inputs, preflight, _| match history {
            ReplayHistoryStateV1::Unreadable => seal_replay(run, inputs, preflight, None),
            ReplayHistoryStateV1::Folded(folded) => {
                seal_replay(run, inputs, preflight, Some(*folded))
            }
            // Nothing was folded, so the attempt is repeated.
            _ => Err(ReplayStepV1::Retry),
        },
    )
    .unwrap_or_else(std::convert::identity)
}

/// The checks of a Replay against the rebuilt export and, when none refuses,
/// `then`.
///
/// # Errors
/// The result a refusal records, or how the step ends without one.
fn checked_replay<T>(
    host: &mut ErasureExecutionHostV1,
    run: &ReplayRunV1,
    content: &ReplayContentV1,
    export: &ReplayExportV1,
    then: impl FnOnce(&Inputs<'_>, VerificationPreflightInputV1<'_>, ExportReplayReducersV1) -> T,
) -> Result<T, Verdict> {
    let seal = export
        .seal(host)
        .map_err(|failure| export_failure(&failure))?;
    if export.manifest_digest() != content.request.expected_manifest_digest {
        return Err(Ok(replay_failed("input-changed", false)));
    }
    let timeline = TimelineId::from_ulid(run.replay.claim.timeline_id);
    let record = export.record(timeline);
    let decoded = world_reducers().ok().and_then(|reducers| {
        record
            .as_ref()
            .zip(seal.as_ref())
            .and_then(|(record, seal)| {
                let versions = reducers.plugin_versions.clone();
                Inputs::decode(record, seal, timeline, content.request_digest, versions)
            })
            .map(|inputs| (inputs, reducers))
    });
    let Some((inputs, reducers)) = decoded else {
        return Err(Ok(internal()));
    };
    // Repeated, then ended as temporarily unavailable.
    let Some(trust) = &run.trust else {
        return Err(Err(ReplayStepV1::Retry));
    };
    let preflight = VerificationPreflightInputV1 {
        request: &inputs.request,
        canonical_request_bytes: &inputs.request_bytes,
        canonical_request_digest: inputs.request_digest,
        manifest: &inputs.manifest,
        execution_profile: &inputs.profile,
        trust_policy_snapshot: &inputs.trust,
        evidence: inputs.evidence(run, trust),
    };
    let signed = export_manifest_signed(host, run.signer.as_deref(), export.manifest_digest())
        .map_err(|error| Err(host_step(error)))?;
    if !signed {
        let refusal = export_manifest_signature_invalid(inputs.manifest.replay_claim);
        return Err(Ok(refused(&preflight, &inputs, refusal)));
    }
    // Refuse before any history is read.
    let closure = recorded_replay_closure_digest_v1(
        inputs.record.member_digest,
        &inputs.record.shared.licence,
    );
    if let Err(refusal) = preflight_bound_closure(&preflight, closure) {
        return Err(Ok(refused(&preflight, &inputs, refusal)));
    }
    Ok(then(&inputs, preflight, reducers))
}

/// The decoded inputs of one Timeline's record.
struct Inputs<'a> {
    record: &'a ReplayExportRecordV1,
    seal: &'a ExportSealV1,
    manifest: ReproManifestV1,
    profile: ExecutionProfileV1,
    trust: TrustPolicySnapshotV1,
    expected_history: [u8; 32],
    /// The Plugin versions of the installed Reducers.
    plugin_versions: BTreeMap<String, String>,
    /// The `RVR1` of this record for the request digest of the claim.
    request: ReproVerificationRequestV1,
    request_bytes: Vec<u8>,
    request_digest: [u8; 32],
    evaluation: ReplayClaimEvaluationV1,
}

impl<'a> Inputs<'a> {
    fn decode(
        record: &'a ReplayExportRecordV1,
        seal: &'a ExportSealV1,
        timeline: TimelineId,
        request_digest: [u8; 32],
        plugin_versions: BTreeMap<String, String>,
    ) -> Option<Self> {
        let bytes = CanonicalBytes::from_vec(record.manifest.clone());
        let manifest: Option<ReproManifestV1> = pos_crypto::canonical::decode(&bytes).ok();
        let profile = ExecutionProfileV1::from_canonical_cbor(&record.shared.epf1).ok();
        let trust = TrustPolicySnapshotV1::from_canonical_cbor(&record.shared.tps1).ok();
        let expected_history = seal
            .results
            .iter()
            .find(|result| result.timeline_id == timeline)
            .map(|result| result.history_digest);
        let request = manifest
            .as_ref()
            .map(|manifest| verification_request(record, manifest, request_digest));
        let encoded = request.and_then(|request| {
            request
                .to_canonical_cbor()
                .ok()
                .zip(request.digest().ok())
                .map(|(bytes, digest)| (request, bytes, digest))
        });
        let evaluation = member_evaluation(record.member_digest).ok();
        manifest
            .zip(profile)
            .zip(trust.zip(expected_history))
            .zip(encoded.zip(evaluation))
            .map(
                |(
                    ((manifest, profile), (trust, expected_history)),
                    ((request, request_bytes, request_digest), evaluation),
                )| Self {
                    record,
                    seal,
                    manifest,
                    profile,
                    trust,
                    expected_history,
                    plugin_versions,
                    request,
                    request_bytes,
                    request_digest,
                    evaluation,
                },
            )
    }

    /// Whether the installed release is the one the claim and the record name.
    fn supported(&self, release: &ReplayReleaseV1, profile_digest: [u8; 32]) -> bool {
        let installed = *blake3::hash(&release.release.epf1).as_bytes();
        installed == profile_digest
            && *blake3::hash(&self.record.shared.epf1).as_bytes() == profile_digest
            && self.seal.evaluator_digest == release.release.evaluator_digest
            && self.plugin_versions == self.manifest.plugin_versions
    }

    /// Whether the current trust policy revokes the installed profile or an
    /// artifact of the record.
    fn revoked(&self, trust: &ReplayTrustV1) -> bool {
        match trust {
            ReplayTrustV1::Revoked => true,
            ReplayTrustV1::Installed(installed) => self.revoked_by(&installed.release.tps1),
            ReplayTrustV1::NotInstalled(current) => current
                .as_deref()
                .is_some_and(|current| self.revoked_by(current)),
        }
    }

    /// Whether the TPS1 bytes `current` revoke an artifact of the record.
    fn revoked_by(&self, current: &[u8]) -> bool {
        let named = [
            export_record_digest_v1(&self.record.manifest),
            *blake3::hash(&self.record.shared.epf1).as_bytes(),
            self.profile.profile_digest,
            *blake3::hash(&self.record.shared.tps1).as_bytes(),
            self.manifest.artifact_closure_digest,
            self.manifest.evaluator_digest,
            self.record.member_digest,
        ];
        TrustPolicySnapshotV1::from_canonical_cbor(current).is_ok_and(|current| {
            current.revoked_artifact_digests.iter().any(|revoked| {
                named.contains(revoked) || self.record.part_digests.contains(revoked)
            })
        })
    }

    /// The preflight evidence of this record under `trust`.
    fn evidence(
        &self,
        run: &ReplayRunV1,
        trust: &ReplayTrustV1,
    ) -> VerificationPreflightEvidenceV1 {
        let release = match trust {
            ReplayTrustV1::Installed(installed) => Some(installed),
            ReplayTrustV1::NotInstalled(_) | ReplayTrustV1::Revoked => None,
        };
        let profile_digest = run.replay.claim.profile_digest;
        let supported = release.is_some_and(|release| self.supported(release, profile_digest));
        let revoked = self.revoked(trust);
        let continuity = self.record.shared.continuity;
        VerificationPreflightEvidenceV1 {
            trust_root: TrustRootStatusV1::Known,
            // Without an installed release nothing checks the signature, and
            // the profile is unsupported or revoked anyway.
            trust_signature: release.map_or(TrustSignatureStatusV1::Valid, |release| {
                trust_signature_evidence_v1(&self.trust, &release.operator_key)
            }),
            artifact_revocation: if revoked {
                ArtifactRevocationStatusV1::Revoked
            } else {
                ArtifactRevocationStatusV1::Clear
            },
            trust_continuity: TrustSnapshotContinuityV1 {
                previous_epoch: continuity.map(|continuity| continuity.previous_epoch),
                previous_snapshot_digest: continuity.map(|continuity| continuity.previous_digest),
            },
            artifact_closure: ArtifactClosureStatusV1::Complete,
            profile_support: if supported {
                ProfileSupportStatusV1::Supported
            } else {
                ProfileSupportStatusV1::Unsupported
            },
        }
    }
}

/// The `RVR1` of `record` for the request digest of the claim.
fn verification_request(
    record: &ReplayExportRecordV1,
    manifest: &ReproManifestV1,
    request_digest: [u8; 32],
) -> ReproVerificationRequestV1 {
    let mut manifest_digest = blake3::Hasher::new();
    manifest_digest.update(MANIFEST_DOMAIN);
    manifest_digest.update(&record.manifest);
    ReproVerificationRequestV1 {
        request_digest,
        manifest_digest: *manifest_digest.finalize().as_bytes(),
        reproducibility_class: ReproducibilityClassV1::RecordedReplay,
        execution_profile_digest: manifest.execution_profile_digest,
        trust_policy_snapshot_digest: manifest.trust_policy_snapshot_digest,
        artifact_closure_digest: manifest.artifact_closure_digest,
        evaluator_digest: manifest.evaluator_digest,
        report_bytes_limit: REPORT_BYTES_LIMIT,
    }
}

/// The claim evaluation of the one exported member a Replay reads.
fn member_evaluation(member_digest: [u8; 32]) -> Result<ReplayClaimEvaluationV1, ErasureErrorV1> {
    let owner = export_owner_ref_v1(SubjectExportClassV1::Events);
    let member = ArtifactClaimInputV1 {
        registration: RegisteredArtifactV1::new(
            ErasureArtifactClassV1::Export,
            ErasureReferenceV1::from_digest(member_digest),
            ArtifactDataClassV1::PrivateSubjectData,
            None,
            ErasureReferenceV1::from_digest(owner),
            ArtifactOptionalityV1::Required,
            ArtifactTransitionRuleV1::Remove,
        ),
        current_claim: ErasureReplayClaimV1::Exact,
        state: ArtifactStateV1::Retained,
    };
    ReplayClaimEvaluatorV1::evaluate(ErasureReplayClaimV1::Exact, &[member])
}

/// The canonical `VRR1` and `DVR1` of `outcome`.
fn completed(outcome: &VerificationExecutionOutcomeV1) -> ReplayOutcomeV1 {
    let report = outcome
        .divergence
        .as_ref()
        .map(pos_conformance::DivergenceReportV1::to_canonical_cbor)
        .transpose();
    outcome
        .result
        .to_canonical_cbor()
        .ok()
        .zip(report.ok())
        .map_or_else(internal, |(vrr1, dvr1)| ReplayOutcomeV1::Complete {
            vrr1,
            dvr1,
        })
}

/// The result of a refusal that read no history.
fn refused(
    preflight: &VerificationPreflightInputV1<'_>,
    inputs: &Inputs<'_>,
    refusal: Refusal,
) -> ReplayOutcomeV1 {
    let member = Some(inputs.record.member_digest);
    let licence = Some(inputs.record.shared.licence.as_slice());
    ResultHeader::new(preflight, member, licence, None)
        .refuse(refusal)
        .ok()
        .as_ref()
        .map_or_else(internal, completed)
}

/// Whether the step read its share of the history or folded it whole; `None`
/// once an erasure reached what was read; any other failed read ends with its
/// verdict.
fn folded_history(read: Result<bool, ExportReadErrorV1>) -> Result<Option<bool>, Verdict> {
    match read {
        Ok(done) => Ok(Some(done)),
        Err(error) if is_erased_history(error) => Ok(None),
        Err(error) => Err(history_failure(error)),
    }
}

/// Compare the folded result of `history` with the export's stored result.
fn seal_replay(
    run: &ReplayRunV1,
    inputs: &Inputs<'_>,
    preflight: VerificationPreflightInputV1<'_>,
    history: Option<FoldedTimelineV1>,
) -> Verdict {
    let (exported, computed) = history.map_or_else(
        || (None, Err(ExportTimelineResultErrorV1::Unavailable)),
        |mut folded| {
            let exported = exported_timeline(folded.meta, folded.history.take());
            (Some(exported), folded.result)
        },
    );
    let closure = RecordedReplayClosureV1 {
        timeline_export: exported.as_ref().map(|export| ExportedTimelineMemberV1 {
            export,
            artifact_digest: ErasureReferenceV1::from_digest(inputs.record.member_digest),
        }),
        licence: Some(&inputs.record.shared.licence),
    };
    let disclosure = match inputs.record.expected_form {
        ExportExpectedFormV1::Plain => ExportResultDisclosureV1::Plain,
        ExportExpectedFormV1::Commitment => ExportResultDisclosureV1::Committed {
            secret: &inputs.seal.secret,
            export_id: run.replay.claim.export_id.to_bytes(),
        },
    };
    let input = ExportReplayInputV1 {
        preflight,
        closure,
        replay_claim_evaluation: &inputs.evaluation,
        disclosure,
        expected: inputs.record.expected,
        expected_history: inputs.expected_history,
    };
    let sealed = seal_export_replay_v1(input, |_| computed);
    // Wiped like every other opened Event.
    drop(exported.map(|export| OpenedEventsV1::new(export.events)));
    match sealed {
        Err(ExportReplayErrorV1::Stopped) => Err(ReplayStepV1::Retry),
        executed => Ok(executed.ok().as_ref().map_or_else(internal, completed)),
    }
}

fn exported_timeline(meta: TimelineMeta, events: Vec<Event>) -> TimelineExport {
    let head = events.last().map_or(Seq::ZERO, |event| event.seq);
    TimelineExport {
        timeline: Timeline { meta, head },
        events,
        parent_fork_hash: None,
    }
}

/// A whole attempt on one host, step after step, with nothing between them.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) fn run_replay(host: &mut ErasureExecutionHostV1, run: &ReplayRunV1) -> ReplayStepV1 {
    replay_gate(host, run)
        .and_then(|_| attempted(host, run))
        .map_or_else(|step| step, |pending| finish_replay_run(host, run, pending))
}

/// The answer a whole attempt would record, without recording it.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) fn verify(host: &mut ErasureExecutionHostV1, run: &ReplayRunV1) -> Verdict {
    attempted(host, run).and_then(|pending| pending_outcome(host, run, pending))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn attempted(
    host: &mut ErasureExecutionHostV1,
    run: &ReplayRunV1,
) -> Result<ReplayPendingV1, ReplayStepV1> {
    let (stored, mut build) = match pin_replay_run(host, run, Instant::now()) {
        Ok(pinned) => pinned,
        Err(verdict) => return replay_refusal(verdict, None),
    };
    loop {
        match build.step(host) {
            Ok(true) => break,
            Ok(false) => {}
            Err(failure) => return replay_refusal(export_failure(&failure), None),
        }
    }
    let (open, mut history) = match check_replay(host, run, (stored, build))? {
        ReplayPendingV1::Open(open, history) => (open, history),
        refused @ ReplayPendingV1::Refused(..) => return Ok(refused),
    };
    loop {
        history = match history {
            ReplayHistoryStateV1::Folding(fold) => match replay_fold_step(host, &open, fold) {
                Ok(state) => state,
                Err(verdict) => return replay_refusal(verdict, Some(open.build)),
            },
            ReplayHistoryStateV1::Ready(fold) => replay_result(*fold)?,
            done => return Ok(ReplayPendingV1::Open(open, done)),
        };
    }
}

/// The checks of a rebuilt export of `run` against `content`, which the
/// final command reads again from the claim.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) fn rebuilt_verdict(
    host: &mut ErasureExecutionHostV1,
    run: &ReplayRunV1,
    content: &ReplayContentV1,
) -> Verdict {
    let (stored, mut build) = match pin_replay_run(host, run, Instant::now()) {
        Ok(pinned) => pinned,
        Err(verdict) => return verdict,
    };
    loop {
        match build.step(host) {
            Ok(true) => break,
            Ok(false) => {}
            Err(failure) => return export_failure(&failure),
        }
    }
    let export = match finish_replay_export(host, stored, &mut build) {
        Ok(export) => export,
        Err(failure) => return export_failure(&failure),
    };
    let unfolded =
        |_: &Inputs<'_>, _: VerificationPreflightInputV1<'_>, _| Err(ReplayStepV1::Retry);
    checked_replay(host, run, content, &export, unfolded).unwrap_or_else(|verdict| verdict)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
