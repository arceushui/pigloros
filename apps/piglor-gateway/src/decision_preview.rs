//! The Decision Preview admission and read (ADR-140, Redmine #305).
//!
//! A Decision Preview binds one Preference revision, one `OptionSpec`
//! revision and one Scenario Room revision of the acting entity to the
//! `pigloros.match-score.v1` Recommendation, under one installed EPF1. This
//! module is the Gateway side of the ADR-140 section 6 admission and the
//! section 7 read: the acting Principal and entity of the operation permit,
//! the per-Principal in-flight slot (P35), the installed-profile port (P31),
//! the consent re-check with its ADN1 denial evidence (D6) and the typed
//! outcomes. Each store step runs as one command on the store worker
//! ([`crate::executor::decision_preview`]).
//!
//! The routes, the problem mapping and the JSON rendering are [`route`];
//! nothing else here names an HTTP type.

use std::{
    collections::HashMap,
    num::NonZeroU64,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use pos_core::{CoreError, EntityId, EventId, GatewayRevisionErrorV1, Seq};
use pos_runtime::{
    ErasureExecutionHostV1, ExportReplayReleaseV1, PreviewClaimKeyV1, PreviewClaimV1,
    PreviewFailureCodeV1, PreviewRequestV1, RecommendationV1,
};
use tokio::task::JoinError;

use crate::{
    executor::decision_preview::{
        admit_inputs, commit_preview, lookup_claim, read_preview, AdmittedPreviewV1,
        ClaimedPreviewV1, FreshPreviewV1, PreviewCommitV1, PreviewLimitsV1, PreviewQuotaV1,
    },
    mode_profile::GatewayModeProfileIdV1,
    simulated_action::DecisionPreviewActionsV1,
    Gateway, GatewayError, GatewayOperationPermitV1,
};

// Public so its crate-only items satisfy `unreachable_pub` and
// `clippy::redundant_pub_crate`, as the crate's other route modules.
pub mod route;

/// The name the `decision-previews` Timeline is opened with; it is never
/// looked up by this name (ADR-140 P9).
pub(crate) const DECISION_PREVIEWS_TIMELINE_NAME: &str = "decision-previews";
/// The most `createDecisionPreview` requests one Principal has in flight.
pub(crate) const MAX_IN_FLIGHT_PER_PRINCIPAL: usize = 4;

/// Why a Decision Preview operation was not answered with its resource.
#[derive(Debug)]
pub enum DecisionPreviewErrorV1 {
    /// A failure every protected operation shares.
    ///
    /// An authority or consent denial (recorded as ADN1 evidence first), a
    /// permit without a decision, or a store command that never ran.
    Gateway(GatewayError),
    /// The Principal has its four `createDecisionPreview` requests in flight.
    InFlightLimit,
    /// No such preview or input, or one the caller may not use (`404`).
    NotFound,
    /// The `Idempotency-Key` was used for a different request.
    IdempotencyConflict,
    /// The profile is not servable in the bound mode or has no installed EPF1.
    IncompatibleProfile,
    /// The Principal used its per-minute admissions until the window closes.
    QuotaExceeded {
        /// The time left in the current window.
        retry_after: Duration,
    },
    /// The `decision-previews` Timeline holds no room for another preview.
    StoreFull,
    /// The store is not bound to an execution mode this Gateway knows.
    ModeUnavailable,
    /// The revision store refused or could not answer.
    Revisions(GatewayRevisionErrorV1),
    /// The store is inconsistent: the closed internal-failure arm (P29).
    Internal,
    /// The store refused or failed the operation.
    Store(CoreError),
}

impl From<GatewayError> for DecisionPreviewErrorV1 {
    fn from(error: GatewayError) -> Self {
        Self::Gateway(error)
    }
}

/// The `202` admission of one Decision Preview (ADR-140 P21).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionPreviewReceiptV1 {
    /// The preview ID: the claim Event's ID, the receipt's `request_id` and
    /// its `operation_id`.
    pub preview_id: EventId,
    /// BLAKE3 of the presented `Idempotency-Key` bytes.
    pub idempotency_key_digest: [u8; 32],
    /// The stored `PRQ1`, whose fields 4 to 6, 9 and 10 the receipt binds.
    pub claim: PreviewClaimV1,
}

/// The `preview.result.v1` Event a preview's `committed` member names (P23).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecisionPreviewResultEventV1 {
    /// The result Event's ID.
    pub event_id: EventId,
    /// Its sequence on the `decision-previews` Timeline.
    pub seq: Seq,
}

/// The GMP1 binding a preview's claim committed under (ADR-140 section 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecisionPreviewModeV1 {
    /// The bound execution-mode profile.
    pub profile: GatewayModeProfileIdV1,
    /// Its GMP1 digest, equal to `PRQ1` field 10.
    pub digest: [u8; 32],
    /// The binding epoch the claim's commit recorded.
    pub binding_epoch: NonZeroU64,
}

/// The lifecycle state of one preview (ADR-140 P17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecisionPreviewStateV1 {
    /// The claim committed with no result yet.
    Admitted,
    /// The result is `computed` and every bound input is readable.
    Committed {
        /// The result Event.
        result: DecisionPreviewResultEventV1,
        /// The Recommendation, recomputed from the bound revisions.
        recommendation: RecommendationV1,
    },
    /// The result is `failed`.
    Failed {
        /// The typed failure code.
        code: PreviewFailureCodeV1,
    },
    /// The result is `computed`, and a bound input was erased afterwards.
    Degraded {
        /// The result Event.
        result: DecisionPreviewResultEventV1,
    },
}

impl DecisionPreviewStateV1 {
    /// The preview's `generation`: 1 while admitted, else 2 (D12).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        if matches!(self, Self::Admitted) {
            1
        } else {
            2
        }
    }
}

/// One Decision Preview as `getDecisionPreview` reads it (ADR-140 section 7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionPreviewV1 {
    /// The preview ID.
    pub preview_id: EventId,
    /// The stored `PRQ1`: the bound inputs, consent and profiles.
    pub claim: PreviewClaimV1,
    /// The binding the claim's commit evidence records.
    pub mode_profile: DecisionPreviewModeV1,
    /// The `provenance.digest` of P24.
    pub provenance_digest: [u8; 32],
    /// The lifecycle state.
    pub state: DecisionPreviewStateV1,
    /// What the preview's simulated actions add to its read (ADR-141 P20).
    pub actions: DecisionPreviewActionsV1,
}

/// The trust policy snapshot one profile check read.
#[cfg(target_os = "linux")]
pub(crate) type GateSnapshotV1 = pos_conformance::TrustPolicySnapshotV1;
/// Non-Linux builds have no trust policy.
#[cfg(not(target_os = "linux"))]
pub(crate) type GateSnapshotV1 = ();

/// The plan values an installed deterministic EPF1 fixes, and `None` for any
/// other row.
#[cfg(target_os = "linux")]
pub(crate) type GatePlanValuesV1 = Option<crate::installed_profiles::ProfilePlanValuesV1>;
/// Non-Linux builds derive no plan.
#[cfg(not(target_os = "linux"))]
pub(crate) type GatePlanValuesV1 = ();

/// One installed EPF1 as one read of the trust policy admits it.
///
/// The profile ID, the raw EPF1 digest, whether the scope's live tuple passed
/// the same read, the snapshot of that read and the EPF1's plan values.
pub(crate) type InstalledEpf1V1 = (String, [u8; 32], bool, GateSnapshotV1, GatePlanValuesV1);

/// What the installed release gives a Replay, read off the async runtime.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub(crate) struct ReplayReleaseV1 {
    pub(crate) release: ExportReplayReleaseV1,
    /// The release anchor's operator key, which signs the trust policy.
    pub(crate) operator_key: [u8; 32],
}

/// What one read of the current trust policy says of the Replay profile.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub(crate) enum ReplayTrustV1 {
    /// The installed Replay profile, which the policy admits.
    Installed(ReplayReleaseV1),
    /// No Replay profile is installed, or the policy no longer supports it,
    /// with the current TPS1 bytes when there is a trust state.
    NotInstalled(Option<Vec<u8>>),
    /// The policy revokes the release's Replay profile or its signing key.
    Revoked,
}

#[cfg(target_os = "linux")]
impl ReplayTrustV1 {
    /// The admitted release, when the Replay profile is installed.
    pub(crate) fn into_release(self) -> Option<ExportReplayReleaseV1> {
        match self {
            Self::Installed(installed) => Some(installed.release),
            _ => None,
        }
    }
}

/// The installed-profile port of ADR-140 P31.
///
/// [`crate::installed_profiles`] implements it over the release table. A
/// Gateway without one has no installed profile, so every fresh request is
/// `409 incompatible-profile`.
pub(crate) trait InstalledProfilesV1: Send + Sync {
    /// The installed EPF1 of `profile_id` under the current trust policy.
    ///
    /// It reads the trust state store, so it must not run on the async
    /// runtime.
    fn installed_epf1(&self, profile_id: &str) -> Option<InstalledEpf1V1>;

    /// What the installed release answers for a replayable export, or `None`
    /// without an installed Replay profile.
    ///
    /// It reads the trust state store, as [`Self::installed_epf1`] does.
    fn replay_release(&self) -> Option<ExportReplayReleaseV1> {
        None
    }

    /// What the current trust policy says of the Replay profile, or `None`
    /// when the trust state can't be read or isn't valid now.
    ///
    /// It reads the trust state store, as [`Self::installed_epf1`] does.
    #[cfg(target_os = "linux")]
    fn replay_trust(&self) -> Option<ReplayTrustV1> {
        Some(ReplayTrustV1::NotInstalled(None))
    }
}

impl crate::Gateway {
    /// What a Replay takes from the installed release, or `None` when the
    /// trust state can't be read.
    ///
    /// It reads the trust state store, so it must not run on the async runtime.
    #[cfg(target_os = "linux")]
    pub(crate) fn replay_trust_now(&self) -> Option<ReplayTrustV1> {
        self.decision_previews
            .installed
            .as_ref()
            .map_or(Some(ReplayTrustV1::NotInstalled(None)), |profiles| {
                profiles.replay_trust()
            })
    }

    /// What the installed release answers for a replayable export.
    ///
    /// That is its Replay profile, the current trust policy and the one before
    /// it, and its evaluator identity; both policies come from one read of the
    /// trust state.
    ///
    /// `None` when no Replay profile of this mode is installed, the current
    /// trust policy refuses it, or the trust state can't be read. It reads
    /// that state store, so it must not run on the async runtime.
    #[must_use]
    pub fn export_replay_release(&self) -> Option<ExportReplayReleaseV1> {
        self.decision_previews
            .installed
            .as_ref()
            .and_then(|profiles| profiles.replay_release())
    }
}

/// The installed EPF1 of `profile_id`, when the live row passes the same read
/// of the trust policy.
///
/// It reads the trust state store, so it must not run on the async runtime.
pub(crate) fn passing_epf1(
    installed: &dyn InstalledProfilesV1,
    profile_id: &str,
) -> Option<InstalledEpf1V1> {
    installed
        .installed_epf1(profile_id)
        .filter(|(_, _, live_passed, ..)| *live_passed)
}

/// The in-flight requests of each Principal, one counter per operation.
pub(crate) type InFlightV1 = Arc<Mutex<HashMap<[u8; 16], usize>>>;

/// The Decision Preview state one Gateway holds in memory.
#[derive(Clone, Default)]
pub(crate) struct DecisionPreviewsV1 {
    pub(crate) installed: Option<Arc<dyn InstalledProfilesV1>>,
    quota: Arc<Mutex<PreviewQuotaV1>>,
    in_flight: InFlightV1,
}

/// One taken in-flight slot of a Principal, released when it is dropped.
pub(crate) struct InFlightSlotV1 {
    slots: InFlightV1,
    principal_id: [u8; 16],
}

impl InFlightSlotV1 {
    /// Take a slot for `principal_id`, unless its `maximum` slots are taken.
    pub(crate) fn take(slots: &InFlightV1, principal_id: [u8; 16], maximum: usize) -> Option<Self> {
        let mut taken = slots.lock().unwrap_or_else(PoisonError::into_inner);
        let held = taken.get(&principal_id).copied().unwrap_or(0);
        if held >= maximum {
            return None;
        }
        taken.insert(principal_id, held + 1);
        drop(taken);
        Some(Self {
            slots: Arc::clone(slots),
            principal_id,
        })
    }
}

impl Drop for InFlightSlotV1 {
    fn drop(&mut self) {
        let mut taken = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let count = taken.entry(self.principal_id).or_default();
        *count = count.saturating_sub(1);
        taken.retain(|_, count| *count > 0);
    }
}

/// The Principal and acting entity of the decision `permit` carries.
fn acting(
    permit: &GatewayOperationPermitV1,
) -> Result<([u8; 16], EntityId), DecisionPreviewErrorV1> {
    permit
        .decision()
        .map(|decision| {
            (
                *decision.principal().principal_id(),
                decision.actor_entity_id(),
            )
        })
        .ok_or(DecisionPreviewErrorV1::Gateway(
            GatewayError::AuthorizationUnavailable,
        ))
}

impl Gateway {
    /// Admit one `createDecisionPreview` request under its decision's `permit`.
    ///
    /// This is ADR-140 section 6 from step 4 on; the route answers steps 1
    /// to 3. The Principal's in-flight slot is held until the answer. A
    /// claim under the same key is an exact retry when its request digest is
    /// equal: its consent is re-checked, an interrupted attempt is finished,
    /// and the receipt is rebuilt from the stored `PRQ1`. A fresh request
    /// passes the profile gate, the room and binding checks, then the
    /// consent check, and commits in one store command. The permit is held
    /// until the last store command settles.
    ///
    /// # Errors
    /// [`DecisionPreviewErrorV1::InFlightLimit`] when the Principal's slots
    /// are taken; a recorded consent denial (`403`); the store refusals of
    /// ADR-140 section 6 as their [`DecisionPreviewErrorV1`] variants; and
    /// [`GatewayError::AuthorizationUnavailable`] for a permit without a
    /// decision.
    pub async fn create_decision_preview(
        &self,
        permit: GatewayOperationPermitV1,
        idempotency_key: &str,
        request: PreviewRequestV1,
    ) -> Result<DecisionPreviewReceiptV1, DecisionPreviewErrorV1> {
        let (principal_id, actor) = acting(&permit)?;
        let _slot = InFlightSlotV1::take(
            &self.decision_previews.in_flight,
            principal_id,
            MAX_IN_FLIGHT_PER_PRINCIPAL,
        )
        .ok_or(DecisionPreviewErrorV1::InFlightLimit)?;
        let key = PreviewClaimKeyV1::derive(principal_id, actor, idempotency_key);
        let request_digest = request.digest();
        let found = self
            .preview_command(move |host| lookup_claim(host, &key, request_digest))
            .await?;
        let commit = PreviewCommitV1 {
            key,
            request_digest,
            fresh: None,
        };
        let admitted = match found {
            Some(claimed) => self.retry_preview(permit, commit, claimed).await,
            None => {
                self.admit_preview(permit, commit, (principal_id, actor), request)
                    .await
            }
        }?;
        Ok(DecisionPreviewReceiptV1 {
            preview_id: admitted.preview_id,
            idempotency_key_digest: *blake3::hash(idempotency_key.as_bytes()).as_bytes(),
            claim: admitted.claim,
        })
    }

    /// Read one Decision Preview under its decision's `permit`.
    ///
    /// This is ADR-140 section 7 from step 3 on: the claim must be the
    /// acting Principal's and entity's, its consent is re-checked, and the
    /// state is built, a computed result recomputed.
    ///
    /// # Errors
    /// [`DecisionPreviewErrorV1::NotFound`] for no claim or another caller's;
    /// a recorded consent denial (`403`); the internal-failure arm and the
    /// store failures; and [`GatewayError::AuthorizationUnavailable`] for a
    /// permit without a decision.
    pub async fn read_decision_preview(
        &self,
        permit: GatewayOperationPermitV1,
        preview_id: EventId,
    ) -> Result<DecisionPreviewV1, DecisionPreviewErrorV1> {
        let (principal_id, actor) = acting(&permit)?;
        let read = self
            .preview_command(move |host| read_preview(host, preview_id, principal_id, actor))
            .await?;
        drop(self.preview_consent(permit, read.consent_ref).await?);
        read.view
    }

    /// The exact retry of ADR-140 section 6 step 6.
    async fn retry_preview(
        &self,
        permit: GatewayOperationPermitV1,
        commit: PreviewCommitV1,
        claimed: ClaimedPreviewV1,
    ) -> Result<AdmittedPreviewV1, DecisionPreviewErrorV1> {
        let permit = self
            .preview_consent(permit, claimed.claim.consent_ref)
            .await?;
        let admitted = if claimed.is_finished() {
            Ok(claimed.admitted())
        } else {
            self.commit_preview(commit).await
        };
        drop(permit);
        admitted
    }

    /// Steps 7 to 12 of a fresh request by `actor` for `principal_id`.
    async fn admit_preview(
        &self,
        permit: GatewayOperationPermitV1,
        commit: PreviewCommitV1,
        (principal_id, actor): ([u8; 16], EntityId),
        request: PreviewRequestV1,
    ) -> Result<AdmittedPreviewV1, DecisionPreviewErrorV1> {
        let installed = self
            .gated_profile(request.profile_id.clone())
            .await
            .map(|(installed_id, digest, ..)| (installed_id, digest));
        let gated = request.clone();
        let (consent_ref, profile_digest) = self
            .preview_command(move |host| admit_inputs(host, actor, &gated, installed))
            .await?;
        let permit = self.preview_consent(permit, consent_ref).await?;
        let fresh = FreshPreviewV1 {
            principal_id,
            actor,
            request,
            profile_digest,
        };
        let admitted = self
            .commit_preview(PreviewCommitV1 {
                fresh: Some(fresh),
                ..commit
            })
            .await;
        drop(permit);
        admitted
    }

    /// The installed EPF1 of `profile_id` with an active registration.
    ///
    /// The composition registered its launch entries and the live tuple
    /// passed the same trust policy read.
    pub(crate) async fn gated_profile(&self, profile_id: String) -> Option<InstalledEpf1V1> {
        let read = self
            .registration_active()
            .then(|| self.trusted_profile(profile_id))?;
        let read = read.await.ok().flatten();
        read.filter(|(_, _, live_passed, ..)| *live_passed)
    }

    /// The installed EPF1 of `profile_id` as one trust policy read admits it.
    ///
    /// The read runs on a blocking thread, outside the store worker, and is an
    /// error when it did not finish.
    pub(crate) async fn trusted_profile(
        &self,
        profile_id: String,
    ) -> Result<Option<InstalledEpf1V1>, JoinError> {
        let installed = self.decision_previews.installed.clone();
        tokio::task::spawn_blocking(move || {
            installed.and_then(|port| port.installed_epf1(&profile_id))
        })
        .await
    }

    /// The commit command of step 12, or the finish of step 6.2.
    async fn commit_preview(
        &self,
        commit: PreviewCommitV1,
    ) -> Result<AdmittedPreviewV1, DecisionPreviewErrorV1> {
        let limits = PreviewLimitsV1 {
            max_events: self.limits.max_events_per_timeline,
            quota: Arc::clone(&self.decision_previews.quota),
        };
        let committing =
            self.preview_command(move |host| commit_preview(host, commit, &limits, Instant::now()));
        self.telemetry.commit(committing).await
    }

    /// `permit` again when the consent `consent_ref` is held and unrevoked;
    /// otherwise the permit is released and the denial recorded and returned.
    ///
    /// A simulated action re-checks its preview's consent with it (ADR-141
    /// D12).
    pub(crate) async fn preview_consent(
        &self,
        permit: GatewayOperationPermitV1,
        consent_ref: EntityId,
    ) -> Result<GatewayOperationPermitV1, GatewayError> {
        let denial = self.consent_denial(&permit, consent_ref)?;
        let Some((authorization, pending)) = denial else {
            return Ok(permit);
        };
        drop(permit);
        let recorded = self.recorded_denial(&authorization, pending).await;
        Err(recorded)
    }

    /// Run one Decision Preview store operation on the store worker.
    async fn preview_command<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut ErasureExecutionHostV1) -> Result<T, DecisionPreviewErrorV1>
            + Send
            + 'static,
    ) -> Result<T, DecisionPreviewErrorV1> {
        self.store
            .decision_preview(operation)
            .await
            .unwrap_or_else(|error| Err(GatewayError::from(error).into()))
    }

    /// This Gateway with `installed` as its installed-profile port.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[must_use]
    pub(crate) fn with_installed_profiles_for_test(
        mut self,
        installed: Arc<dyn InstalledProfilesV1>,
    ) -> Self {
        self.decision_previews.installed = Some(installed);
        self
    }
}

/// The `#[cfg(test)]` installed-profile seam of ADR-140 P31.
///
/// It is never compiled into a release binary and adds no tuple to any
/// table: it answers one installed EPF1, `deterministic-local-v1` with a
/// fixture digest, and a passing live row.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod test_seam {
    use super::{GatePlanValuesV1, GateSnapshotV1, InstalledEpf1V1, InstalledProfilesV1};

    /// The Draft trust policy, as the seam's snapshot.
    #[cfg(target_os = "linux")]
    pub(crate) fn seam_snapshot() -> Option<GateSnapshotV1> {
        pos_conformance::draft_trust_policy_snapshot_bytes_v1()
            .ok()
            .and_then(|bytes| GateSnapshotV1::from_canonical_cbor(&bytes).ok())
    }

    /// Non-Linux builds have no trust policy.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn seam_snapshot() -> Option<GateSnapshotV1> {
        Some(())
    }

    /// The one profile the seam reports installed.
    pub(crate) const SEAM_PROFILE_ID: &str = "deterministic-local-v1";
    /// The fixture EPF1 digest of [`SEAM_PROFILE_ID`].
    pub(crate) const SEAM_PROFILE_DIGEST: [u8; 32] = [0x01; 32];

    /// The seam port.
    pub(crate) struct SeamInstalledProfilesV1;

    impl InstalledProfilesV1 for SeamInstalledProfilesV1 {
        fn installed_epf1(&self, profile_id: &str) -> Option<InstalledEpf1V1> {
            seam_snapshot()
                .filter(|_| profile_id == SEAM_PROFILE_ID)
                .map(|snapshot| {
                    (
                        SEAM_PROFILE_ID.to_owned(),
                        SEAM_PROFILE_DIGEST,
                        true,
                        snapshot,
                        GatePlanValuesV1::default(),
                    )
                })
        }
    }
}

// Public so the route tests share its fixtures, as
// `executor::decision_preview::tests` is.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;
