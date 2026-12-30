//! The admission and reads of a Replay of the caller's own export.
//!
//! This is the Gateway side of `createReplay` and `getReplay`. Each store step
//! runs as one command on the store worker. The routes are [`route`] and the
//! worker's handler is [`worker`].

use std::time::Instant;

use pos_conformance::{ExecutionProfileV1, ReplayClaimV1, ReproManifestV1};
use pos_core::{CanonicalBytes, CoreError, EventId, TimelineId};
use pos_runtime::{ErasureExecutionHostV1, ExportReplayReleaseV1};
use ulid::Ulid;

use crate::{
    counterfactual_routes::{acting, ActingV1, CounterfactualErrorV1},
    counterfactual_service::CounterfactualSlotV1,
    decision_preview::ReplayTrustV1,
    executor::{
        counterfactual::{
            commit::{
                replay::{
                    commit_replay, lookup_replay, replay_entity, CommittedReplayV1,
                    ReplayBindingV1, ReplayCommitV1,
                },
                CommitLimitsV1, CommitStateV1,
            },
            read_models::{
                replay::{locate_replay, read_replay, ReplayViewV1},
                CounterfactualReadQueryV1,
            },
            records::{replay::ReplayRequestV1, RequestedClaimV1},
            worker::ConsentStopV1,
        },
        subject_export::{
            rebuild_replay_export, replay_export_claim, ExportLimitsV1, ReplayExportQueryV1,
            ReplayExportRecordV1, ReplayExportV1,
        },
    },
    subject_export::SubjectExportFailureV1,
    Gateway, GatewayError, GatewayOperationPermitV1,
};

pub mod route;
pub mod worker;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

/// The digest of a request for a reproducibility class that is not served,
/// which no stored request has.
const UNSERVED_REQUEST_DIGEST: [u8; 32] = [0; 32];

/// Why a Replay operation was not answered with its resource.
#[derive(Debug)]
pub(crate) enum ReplayErrorV1 {
    /// A failure Fork and Ensemble operations share.
    Counterfactual(CounterfactualErrorV1),
    /// No Replay profile of the requested ID is installed, or the requested
    /// reproducibility class is not served.
    ProfileNotInstalled,
    /// Another export build holds the store-wide build slot.
    BuildBusy,
    /// The export holds no Replay record for the Timeline.
    ArtifactMissing,
    /// The export was sealed by another release.
    OtherRelease,
    /// The record's claim is weaker than the request accepts.
    ClaimInsufficient,
}

impl From<CounterfactualErrorV1> for ReplayErrorV1 {
    fn from(error: CounterfactualErrorV1) -> Self {
        Self::Counterfactual(error)
    }
}

/// The `202` admission of one Replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReplayReceiptV1 {
    pub(crate) claim_event_id: Ulid,
    pub(crate) idempotency_key_digest: [u8; 32],
    pub(crate) manifest_digest: [u8; 32],
    pub(crate) profile_digest: [u8; 32],
}

fn receipt(committed: &CommittedReplayV1, idempotency_key: &str) -> ReplayReceiptV1 {
    ReplayReceiptV1 {
        claim_event_id: committed.claim_event_id,
        idempotency_key_digest: *blake3::hash(idempotency_key.as_bytes()).as_bytes(),
        manifest_digest: committed.content.request.expected_manifest_digest,
        profile_digest: committed.claim.profile_digest,
    }
}

/// What a failed read or rebuild of the source export answers.
fn source_failure(failure: SubjectExportFailureV1) -> ReplayErrorV1 {
    let error = match failure {
        SubjectExportFailureV1::BuildBusy => return ReplayErrorV1::BuildBusy,
        SubjectExportFailureV1::NotFound => CounterfactualErrorV1::NotFound,
        SubjectExportFailureV1::Gateway(error) => error.into(),
        SubjectExportFailureV1::Store(CoreError::ErasureAccessFrozen) => {
            CounterfactualErrorV1::Deleted
        }
        SubjectExportFailureV1::Store(error) => GatewayError::Store(error).into(),
        _ => CounterfactualErrorV1::Internal,
    };
    error.into()
}

/// The claim the canonical manifest of one exported Timeline states, which is
/// one of the two exact ones.
fn record_claim(manifest: &[u8]) -> Option<RequestedClaimV1> {
    let bytes = CanonicalBytes::from_vec(manifest.to_vec());
    let manifest: ReproManifestV1 = pos_crypto::canonical::decode(&bytes).ok()?;
    match manifest.replay_claim {
        ReplayClaimV1::Exact => Some(RequestedClaimV1::Exact),
        ReplayClaimV1::ExactAuthoritativeWithRedactedViews => {
            Some(RequestedClaimV1::ExactAuthoritativeWithRedactedViews)
        }
        _ => None,
    }
}

/// The installed Replay profile's digest, when it is the one named `profile_id`.
fn installed_profile_digest(release: &ExportReplayReleaseV1, profile_id: &str) -> Option<[u8; 32]> {
    ExecutionProfileV1::from_canonical_cbor(&release.epf1)
        .ok()
        .filter(|profile| profile.profile_id == profile_id)
        .map(|_| *blake3::hash(&release.epf1).as_bytes())
}

/// What the one admitting store command runs with.
struct AdmitReplayV1 {
    query: ReplayExportQueryV1,
    commit: ReplayCommitV1,
    release: ExportReplayReleaseV1,
    profile_digest: [u8; 32],
    /// How the source export's consent stops the request.
    stop: Option<ConsentStopV1>,
    export_limits: ExportLimitsV1,
    limits: CommitLimitsV1,
}

/// How the admitting store command ended without a refusal of its own.
enum AdmittedV1 {
    /// The claim was appended.
    Fresh(CommittedReplayV1),
    /// Another request with the key appended first.
    Retried(CommittedReplayV1),
    /// The consent stops the request; nothing was appended.
    Stopped(ConsentStopV1),
}

/// The record of the requested Timeline in the rebuilt export, with its claim,
/// once it passes the manifest, release and claim checks.
fn admissible_record(
    host: &mut ErasureExecutionHostV1,
    export: &ReplayExportV1,
    admit: &AdmitReplayV1,
) -> Result<RequestedClaimV1, ReplayErrorV1> {
    let request = &admit.commit.request;
    if export.manifest_digest() != request.expected_manifest_digest {
        return Err(CounterfactualErrorV1::NotFound.into());
    }
    let timeline = TimelineId::from_ulid(request.timeline_id);
    let (record, seal): (ReplayExportRecordV1, _) = export
        .seal(host)
        .map_err(source_failure)
        .and_then(|seal| {
            export
                .record(timeline)
                .zip(seal)
                .ok_or(ReplayErrorV1::ArtifactMissing)
        })?;
    if record.shared.epf1 != admit.release.epf1
        || seal.evaluator_digest != admit.release.evaluator_digest
    {
        return Err(ReplayErrorV1::OtherRelease);
    }
    record_claim(&record.manifest)
        .ok_or(ReplayErrorV1::Counterfactual(
            CounterfactualErrorV1::Internal,
        ))
        .and_then(|claim| require_claim(request.minimum_replay_claim, claim).map(|()| claim))
}

/// Refuse a record whose claim is weaker than `minimum`; the claims are
/// declared from the strongest to the weakest.
const fn require_claim(
    minimum: RequestedClaimV1,
    record: RequestedClaimV1,
) -> Result<(), ReplayErrorV1> {
    if (minimum as u8) < (record as u8) {
        Err(ReplayErrorV1::ClaimInsufficient)
    } else {
        Ok(())
    }
}

/// What the claim of an admissible record is bound to.
fn replay_binding(
    host: &mut ErasureExecutionHostV1,
    admit: &AdmitReplayV1,
    replay_claim: RequestedClaimV1,
) -> Result<ReplayBindingV1, ReplayErrorV1> {
    replay_export_claim(host, admit.query)
        .and_then(|claim| {
            ReplayExportV1::mode_digest(host).map(|mode_profile_digest| ReplayBindingV1 {
                consent_ref: claim.consent_ref.inner(),
                profile_digest: admit.profile_digest,
                mode_profile_digest,
                replay_claim,
            })
        })
        .map_err(source_failure)
}

/// Look the key up again, rebuild the export, check it and append the claim.
fn admit_replay(
    host: &mut ErasureExecutionHostV1,
    ledger: &CommitStateV1<'_>,
    admit: &AdmitReplayV1,
) -> Result<AdmittedV1, ReplayErrorV1> {
    let held = lookup_replay(host, ledger, &admit.commit).map_err(CounterfactualErrorV1::from)?;
    if let Some(committed) = held {
        return Ok(AdmittedV1::Retried(committed));
    }
    let export = rebuild_replay_export(host, admit.query, &admit.export_limits, Instant::now())
        .map_err(source_failure)?;
    let binding = admissible_record(host, &export, admit)
        .and_then(|replay_claim| replay_binding(host, admit, replay_claim))?;
    if let Some(stop) = admit.stop {
        return Ok(AdmittedV1::Stopped(stop));
    }
    commit_replay(host, ledger, &admit.limits, &admit.commit, binding)
        .map(AdmittedV1::Fresh)
        .map_err(|error| CounterfactualErrorV1::from(error).into())
}

impl Gateway {
    /// Admit one `createReplay` request under its decision's `permit`;
    /// `served` says whether its reproducibility class is served.
    ///
    /// The steps run in this order: the Principal's in-flight slot, the claim
    /// of the key, then either the exact retry or the served class, the
    /// installed profile, the source export and, under the export build slot,
    /// the rebuild and the commit.
    ///
    /// # Errors
    /// The [`ReplayErrorV1`] of the first step that fails.
    pub(crate) async fn create_replay(
        &self,
        permit: GatewayOperationPermitV1,
        idempotency_key: &str,
        request: ReplayRequestV1,
        served: bool,
    ) -> Result<ReplayReceiptV1, ReplayErrorV1> {
        let (acting, _slot, commit) =
            self.prepare_replay(&permit, idempotency_key, request, served)?;
        let (permit, admitted) = match self.held_replay(commit.clone()).await? {
            Some(committed) => (permit, AdmittedV1::Retried(committed)),
            None if served => self.fresh_replay(permit, &acting, commit).await?,
            None => return Err(ReplayErrorV1::ProfileNotInstalled),
        };
        let (permit, committed) = match admitted {
            AdmittedV1::Fresh(committed) => {
                self.counterfactual.wake_worker();
                (permit, committed)
            }
            AdmittedV1::Retried(committed) => {
                self.retried_replay(permit, &acting, committed).await?
            }
            AdmittedV1::Stopped(stop) => {
                return Err(self.refuse_stopped(permit, stop).await.into());
            }
        };
        drop(permit);
        Ok(receipt(&committed, idempotency_key))
    }

    /// The acting Principal, its in-flight slot and the commit of one request.
    fn prepare_replay(
        &self,
        permit: &GatewayOperationPermitV1,
        idempotency_key: &str,
        request: ReplayRequestV1,
        served: bool,
    ) -> Result<(ActingV1, CounterfactualSlotV1, ReplayCommitV1), ReplayErrorV1> {
        acting(permit)
            .and_then(|acting| {
                self.counterfactual
                    .take_slot(Ulid::from_bytes(acting.principal_id))
                    .map_err(CounterfactualErrorV1::Quota)
                    .map(|slot| (acting, slot))
            })
            .and_then(|(acting, slot)| {
                self.require_person_data()
                    .map_err(CounterfactualErrorV1::from)
                    .map(|()| (acting, slot))
            })
            .and_then(|(acting, slot)| {
                let digest = if served {
                    request
                        .request_digest()
                        .or(Err(CounterfactualErrorV1::Internal))
                } else {
                    Ok(UNSERVED_REQUEST_DIGEST)
                };
                digest.map(|request_digest| {
                    let commit = ReplayCommitV1 {
                        principal_id: acting.principal_id,
                        actor: acting.actor.inner(),
                        entity: replay_entity(
                            acting.principal_id,
                            acting.actor.inner(),
                            idempotency_key.as_bytes(),
                        ),
                        request,
                        request_digest,
                        now: Instant::now(),
                    };
                    (acting, slot, commit)
                })
            })
            .map_err(ReplayErrorV1::from)
    }

    /// Run one Replay store operation on the store worker.
    async fn replay_command<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut ErasureExecutionHostV1) -> Result<T, ReplayErrorV1> + Send + 'static,
    ) -> Result<T, ReplayErrorV1> {
        self.store
            .run_on_host(operation)
            .await
            .map_err(GatewayError::from)
            .map_err(CounterfactualErrorV1::from)
            .map_err(ReplayErrorV1::from)
            .and_then(|ran| ran.unwrap_or(Err(CounterfactualErrorV1::Unavailable.into())))
    }

    /// The claim the key of `commit` already has.
    async fn held_replay(
        &self,
        commit: ReplayCommitV1,
    ) -> Result<Option<CommittedReplayV1>, ReplayErrorV1> {
        let state = self.counterfactual.clone();
        self.replay_command(move |host| {
            state
                .commit_with(|ledger| lookup_replay(host, ledger, &commit))
                .map_err(|error| CounterfactualErrorV1::from(error).into())
        })
        .await
    }

    /// An exact retry: the claim's consent must still hold.
    async fn retried_replay(
        &self,
        permit: GatewayOperationPermitV1,
        acting: &ActingV1,
        committed: CommittedReplayV1,
    ) -> Result<(GatewayOperationPermitV1, CommittedReplayV1), ReplayErrorV1> {
        let consent_ref = EventId::from_ulid(committed.claim.consent_ref);
        let stop = self.pinned_replay_stop(acting.actor, consent_ref);
        let permit = self.unstopped(permit, stop).await?;
        Ok((permit, committed))
    }

    /// A fresh request: the installed profile, the source export, then the
    /// admitting command under the build slot.
    async fn fresh_replay(
        &self,
        permit: GatewayOperationPermitV1,
        acting: &ActingV1,
        commit: ReplayCommitV1,
    ) -> Result<(GatewayOperationPermitV1, AdmittedV1), ReplayErrorV1> {
        let release = match self.replay_trust().await {
            Some(ReplayTrustV1::Installed(installed)) => installed.release,
            Some(_) => return Err(ReplayErrorV1::ProfileNotInstalled),
            None => return Err(CounterfactualErrorV1::Unavailable.into()),
        };
        let profile_digest = installed_profile_digest(&release, &commit.request.profile_id)
            .ok_or(ReplayErrorV1::ProfileNotInstalled)?;
        let query = ReplayExportQueryV1 {
            export_id: EventId::from_ulid(commit.request.export_id),
            principal_id: acting.principal_id,
            actor: acting.actor,
        };
        let timeline = TimelineId::from_ulid(commit.request.timeline_id);
        let claimed = self
            .replay_command(move |host| {
                let claim = replay_export_claim(host, query).map_err(source_failure)?;
                claim
                    .events
                    .contains(&timeline)
                    .then_some(claim.consent_ref)
                    .ok_or_else(|| CounterfactualErrorV1::NotFound.into())
            })
            .await;
        // The actor's results root is their own Timeline.
        let consent_ref = match claimed {
            Ok(consent_ref) => {
                self.assign_person_key(acting.actor)
                    .await
                    .map(|_| consent_ref)
                    .or(Err(CounterfactualErrorV1::Unavailable.into()))
            }
            Err(error) => Err(error),
        }?;
        let admit = AdmitReplayV1 {
            query,
            commit,
            release,
            profile_digest,
            stop: self.pinned_replay_stop(acting.actor, consent_ref),
            export_limits: self.subject_exports.limits,
            limits: CommitLimitsV1 {
                max_roots: self.limits.max_timelines,
                host_roots: self.store.host_timelines().roots(),
                actor_root_events: self.limits.max_events_per_timeline,
                requests_events: self.limits.max_events_per_timeline,
            },
        };
        let slot = self.export_build_slot().map_err(source_failure)?;
        let state = self.counterfactual.clone();
        let admitting = self.replay_command(move |host| {
            state.commit_with(|ledger| admit_replay(host, ledger, &admit))
        });
        let admitted = self.telemetry.commit(admitting).await;
        // Released before any denial is recorded.
        drop(slot);
        admitted.map(|admitted| (permit, admitted))
    }

    /// What the installed release gives a Replay, read off the async runtime;
    /// `None` when the trust state gave no answer.
    pub(crate) async fn replay_trust(&self) -> Option<ReplayTrustV1> {
        let gateway = self.clone();
        tokio::task::spawn_blocking(move || gateway.replay_trust_now())
            .await
            .ok()
            .flatten()
    }

    /// Read one Replay under its decision's `permit`.
    ///
    /// The claim must be the acting Principal's and entity's and not erased,
    /// and its consent must still hold.
    ///
    /// # Errors
    /// The [`ReplayErrorV1`] of the first step that fails.
    pub(crate) async fn read_own_replay(
        &self,
        permit: GatewayOperationPermitV1,
        claim_event_id: Ulid,
    ) -> Result<ReplayViewV1, ReplayErrorV1> {
        let acting = acting(&permit)?;
        let query = CounterfactualReadQueryV1 {
            claim_event_id,
            principal_id: Ulid::from_bytes(acting.principal_id),
            actor: acting.actor.inner(),
        };
        let consent_ref = self
            .replay_command(move |host| {
                locate_replay(host, query)
                    .map(|located| EventId::from_ulid(located.replay.claim.consent_ref))
                    .map_err(|error| CounterfactualErrorV1::from(error).into())
            })
            .await?;
        let stop = self.pinned_replay_stop(acting.actor, consent_ref);
        let permit = self.unstopped(permit, stop).await?;
        let view = self
            .replay_command(move |host| {
                read_replay(host, query)
                    .map_err(CounterfactualErrorV1::from)
                    .map_err(ReplayErrorV1::from)
            })
            .await;
        drop(permit);
        view
    }
}
