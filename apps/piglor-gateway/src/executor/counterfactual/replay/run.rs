//! How a Replay runs: one guarded step in one store command.

use std::{collections::BTreeMap, sync::Arc, time::Instant};

use pos_conformance::{
    execute_export_replay_v1, export_manifest_signature_invalid,
    recorded_replay::{ExportedTimelineMemberV1, RecordedReplayClosureV1},
    verification_execution::{
        preflight_bound_closure, recorded_replay_closure_digest_v1, trust_signature_evidence_v1,
        Refusal, ResultHeader, VerificationExecutionOutcomeV1,
    },
    ArtifactClosureStatusV1, ArtifactRevocationStatusV1, ExecutionProfileV1, ExportReplayErrorV1,
    ExportReplayInputV1, ExportResultDisclosureV1, ProfileSupportStatusV1, ReproManifestV1,
    ReproVerificationRequestV1, ReproducibilityClassV1, TrustPolicySnapshotV1, TrustRootStatusV1,
    TrustSignatureStatusV1, TrustSnapshotContinuityV1, VerificationPreflightEvidenceV1,
    VerificationPreflightInputV1,
};
use pos_core::{
    ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
    ArtifactTransitionRuleV1, CanonicalBytes, CoreError, ErasureArtifactClassV1, ErasureErrorV1,
    ErasureHostErrorV1, ErasureReferenceV1, ErasureReplayClaimV1, RegisteredArtifactV1,
    ReplayClaimEvaluationV1, ReplayClaimEvaluatorV1, Seq, Timeline, TimelineExport, TimelineId,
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
            export_manifest_signed, is_erased_history, rebuild_replay_export, world_reducers,
            ExportLimitsV1, ReplayExportRecordV1, ReplayExportV1, ReplayHistoryV1,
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
type Verdict = Result<ReplayOutcomeV1, ReplayStepV1>;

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
fn export_failure(failure: &SubjectExportFailureV1) -> Verdict {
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

/// End a claim whose steps kept failing: its result, if it has one, stays.
pub(crate) fn give_up_replay(host: &mut ErasureExecutionHostV1, run: &ReplayRunV1) -> ReplayStepV1 {
    record_unavailable(host, run).map_or_else(|step| step, ReplayStepV1::Recorded)
}

fn record_unavailable(host: &mut ErasureExecutionHostV1, run: &ReplayRunV1) -> Verdict {
    let records = replay_records(host, &run.replay).map_err(input_step)?;
    if let Some((stored, _)) = records.result {
        return Ok(stored.outcome);
    }
    let outcome = replay_failed("temporarily-unavailable", true);
    append_replay_result(host, &run.replay, outcome.clone(), run.max_events)
        .map_err(write_step)
        .map(|()| outcome)
}

/// Run the claim's step: check its inputs, then give it its result.
pub(crate) fn run_replay(host: &mut ErasureExecutionHostV1, run: &ReplayRunV1) -> ReplayStepV1 {
    run_open(host, run).map_or_else(|step| step, ReplayStepV1::Recorded)
}

fn run_open(host: &mut ErasureExecutionHostV1, run: &ReplayRunV1) -> Verdict {
    let records = replay_records(host, &run.replay).map_err(input_step)?;
    if let Some((stored, _)) = records.result {
        return Ok(stored.outcome);
    }
    let outcome = match run.stop {
        Some(stop) => ReplayOutcomeV1::Failed(stop.failure()),
        None => verify(host, run, &records.content)?,
    };
    append_replay_result(host, &run.replay, outcome.clone(), run.max_events)
        .map_err(write_step)
        .map(|()| outcome)
}

/// Rebuild the export and replay the claim's Timeline.
pub(crate) fn verify(
    host: &mut ErasureExecutionHostV1,
    run: &ReplayRunV1,
    content: &ReplayContentV1,
) -> Verdict {
    let query = run.replay.export_query();
    let opened = rebuild_replay_export(host, query, &run.limits, Instant::now())
        .and_then(|export| export.seal(host).map(|seal| (export, seal)));
    let (export, seal) = match opened {
        Ok(opened) => opened,
        Err(failure) => return export_failure(&failure),
    };
    if export.manifest_digest() != content.request.expected_manifest_digest {
        return Ok(replay_failed("input-changed", false));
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
    let Some((inputs, mut reducers)) = decoded else {
        return Ok(internal());
    };
    // Repeated, then ended as temporarily unavailable.
    let Some(trust) = &run.trust else {
        return Err(ReplayStepV1::Retry);
    };
    execute(host, run, &export, &inputs, trust, &mut reducers)
}

/// The decoded inputs of one Timeline's record.
struct Inputs<'a> {
    record: &'a ReplayExportRecordV1,
    seal: &'a ExportSealV1,
    timeline: TimelineId,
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
                    timeline,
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
            current
                .revoked_artifact_digests
                .iter()
                .any(|revoked| named.contains(revoked))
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

/// Check the manifest signature, then the preflight, the fold and the
/// comparison.
fn execute(
    host: &mut ErasureExecutionHostV1,
    run: &ReplayRunV1,
    export: &ReplayExportV1,
    inputs: &Inputs<'_>,
    trust: &ReplayTrustV1,
    reducers: &mut ExportReplayReducersV1,
) -> Verdict {
    let preflight = VerificationPreflightInputV1 {
        request: &inputs.request,
        canonical_request_bytes: &inputs.request_bytes,
        canonical_request_digest: inputs.request_digest,
        manifest: &inputs.manifest,
        execution_profile: &inputs.profile,
        trust_policy_snapshot: &inputs.trust,
        evidence: inputs.evidence(run, trust),
    };
    export_manifest_signed(host, run.signer.as_deref(), export.manifest_digest())
        .map_err(host_step)
        .and_then(|signed| {
            if !signed {
                let refusal = export_manifest_signature_invalid(inputs.manifest.replay_claim);
                return Ok(refused(&preflight, inputs, refusal));
            }
            // Refuse before any history is read.
            let closure = recorded_replay_closure_digest_v1(
                inputs.record.member_digest,
                &inputs.record.shared.licence,
            );
            if let Err(refusal) = preflight_bound_closure(&preflight, closure) {
                return Ok(refused(&preflight, inputs, refusal));
            }
            fold(host, run, export, inputs, preflight, reducers)
        })
}

/// The history a Replay folds, `None` once an erasure reached what was read;
/// any other failed read ends with its verdict.
fn folded_history(
    read: Result<ReplayHistoryV1, ExportReadErrorV1>,
) -> Result<Option<ReplayHistoryV1>, Verdict> {
    match read {
        Ok(history) => Ok(Some(history)),
        Err(error) if is_erased_history(error) => Ok(None),
        Err(error) => Err(history_failure(error)),
    }
}

/// Read the full history and replay it against the export's stored result.
fn fold(
    host: &mut ErasureExecutionHostV1,
    run: &ReplayRunV1,
    export: &ReplayExportV1,
    inputs: &Inputs<'_>,
    preflight: VerificationPreflightInputV1<'_>,
    reducers: &mut ExportReplayReducersV1,
) -> Verdict {
    let deadline = Instant::now() + run.limits.replay_time;
    let mut budget = ExportReadBudgetV1 {
        deadline,
        remaining_read_bytes: run.limits.replay_read_bytes,
    };
    let history = match folded_history(export.history(host, inputs.timeline, &mut budget)) {
        Ok(history) => history,
        Err(verdict) => return verdict,
    };
    let exported = history.as_ref().map(exported_timeline);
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
        ancestry: history
            .as_ref()
            .map_or(&[], |history| history.ancestry.as_slice()),
        disclosure,
        expected: inputs.record.expected,
        expected_history: inputs.expected_history,
    };
    reducers
        .projections
        .bind_erasure_gate(host.containment_gate());
    let may_continue = || deadline.checked_duration_since(Instant::now()).is_some();
    match execute_export_replay_v1(input, &mut reducers.projections, may_continue) {
        Err(ExportReplayErrorV1::Stopped) => Err(ReplayStepV1::Retry),
        executed => Ok(executed.ok().as_ref().map_or_else(internal, completed)),
    }
}

fn exported_timeline(history: &ReplayHistoryV1) -> TimelineExport {
    let head = history.events.last().map_or(Seq::ZERO, |event| event.seq);
    TimelineExport {
        timeline: Timeline {
            meta: history.meta.clone(),
            head,
        },
        events: history.events.clone(),
        parent_fork_hash: None,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
