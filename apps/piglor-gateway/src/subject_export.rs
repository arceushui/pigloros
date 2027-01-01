//! The Subject Export admission and reads (ADR-142, Redmine #1402, slice S2).
//!
//! A Subject Export is the acting subject's pinned export of its Timelines,
//! with their Fork descendants but without counterfactual Timelines, its
//! revisions and, when asked for, its counterfactual requests and results.
//! This module is the Gateway side of the ADR-142 section 7 admission and the
//! section 8 and 9 reads: the acting Principal and entity of the operation
//! permit, the consent the `export.create` decision was taken under (P3) and
//! the stored consent re-check of a member read (P4), both with ADN1 denial
//! evidence, the export seal of a new export, the signature of a served
//! manifest, the store-wide single-flight build slot
//! (`export_builds_in_flight`) and the typed outcomes. One request builds one
//! volume; a follow-on names the volume it continues. A request builds its
//! export in short commands on the store worker
//! ([`crate::executor::subject_export`]): a pin step, build steps and a final
//! step. The permit of its decision is held across the pin step and, decided
//! again, across the final step; the per-minute quota is counted inside the
//! final command of an admission.
//!
//! Nothing here names an HTTP type: the routes, the problem mapping and the
//! rendering are slice S3.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use pos_core::{
    ArtifactRedactionStateV1, AuthorityErrorV1, AuthorizationOutcomeV1, ConsentEvidenceV1,
    ConsentGrantRefV1, CoreError, EntityId, ErasureReplayClaimV1, EventId,
    GatewayModeBindingRecordV1, KeyIdentityV1,
};
use pos_runtime::{
    export_cut_digest_v1, export_idempotency_key_digest_v1, subject_export_claim_key_v1,
    ErasureExecutionHostV1, ExportClaimV3, ExportIncludeV1, ExportMemberContentV1,
    ExportReplayReleaseV1, SubjectExportClassV1, SubjectExportLifecycleV1,
};

use crate::{
    authorization::{GatewayConsentV1, PendingAuthorityDenial},
    executor::subject_export::{
        finish_export_member, finish_export_page, finish_new_export, lookup_subject_export,
        lookup_subject_export_member, pin_export_member, pin_export_page, pin_new_export,
        sign_export_page, AdmittedExportV1, ExportAdmissionV1, ExportBuildV1, ExportCommitV1,
        ExportExcludedV1, ExportLimitsV1, ExportMemberReadV1, ExportPageReadV1, ExportPinV1,
        ExportQuotaV1,
    },
    export_signer::ExportSignerV1,
    Gateway, GatewayAuthorization, GatewayAuthorizationRequest, GatewayError,
    GatewayOperationPermitV1, GatewayOperationV1,
};

pub mod route;

/// The name the `exports` Timeline is opened with; it is never looked up by
/// this name (P21).
pub(crate) const SUBJECT_EXPORTS_TIMELINE_NAME: &str = "exports";

/// Why a Subject Export operation was not answered with its resource.
#[derive(Debug)]
pub enum SubjectExportFailureV1 {
    /// A failure every protected operation shares.
    ///
    /// An authority or consent denial (recorded as ADN1 evidence first), a
    /// permit without a decision, a store command that never ran or a passed
    /// build deadline ([`GatewayError::EventReadTimeExceeded`]).
    Gateway(GatewayError),
    /// Another export build holds the store-wide build slot (P33).
    BuildBusy,
    /// No such export or member, one the caller may not read, or a member
    /// whose Timeline the store hides for geographic evidence (`404`).
    NotFound,
    /// The `Idempotency-Key` was used for a different request, or the volume
    /// to continue already has a successor.
    IdempotencyConflict,
    /// The volume to continue is the last of its series, or includes other
    /// classes.
    InvalidContinuation,
    /// The Principal used its per-minute export claims until the window closes.
    QuotaExceeded {
        /// The time left in the current window.
        retry_after: Duration,
    },
    /// The `exports` Timeline holds `exports_per_store` claims (P23).
    StoreFull,
    /// The cursor names an older redaction generation (D8).
    StaleCursor,
    /// The cursor's index is at or beyond the export's member count (P36).
    CursorOutOfRange,
    /// The member's evidence is erased or frozen, so it has no bytes.
    MemberDeleted,
    /// The store is inconsistent: the closed internal-failure arm (P32).
    Internal,
    /// The store refused or failed the operation.
    Store(CoreError),
}

impl From<GatewayError> for SubjectExportFailureV1 {
    fn from(error: GatewayError) -> Self {
        Self::Gateway(error)
    }
}

/// The `202` admission of one Subject Export (ADR-142 P31).
///
/// Every member is a function of the stored `EXQ3` and the presented key,
/// so an exact retry answers exactly these values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubjectExportReceiptV1 {
    /// The export ID: the claim Event's ID, the receipt's `request_id` and
    /// its `operation_id`.
    pub export_id: EventId,
    /// BLAKE3 of the presented `Idempotency-Key` bytes.
    pub idempotency_key_digest: [u8; 32],
    /// `bound_inputs.cut`: the digest of the cut the claim pins.
    pub cut: [u8; 32],
    /// `bound_inputs.consent`: `EXQ3` field 6.
    pub consent: [u8; 32],
    /// `bound_inputs.mode_profile`: `EXQ3` field 7.
    pub mode_profile: [u8; 32],
}

/// The position a `getExport` page continues from (ADR-142 D8, P36).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubjectExportCursorV1 {
    /// The redaction generation the cursor is bound to.
    pub generation: u64,
    /// The index of the next member.
    pub next_index: u64,
}

/// One member item of an export page (ADR-142 P35).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubjectExportMemberItemV1 {
    /// The member's index in the pinned cut.
    pub index: u64,
    /// The member's class.
    pub class: SubjectExportClassV1,
    /// The member's stable `ref`.
    pub member_ref: [u8; 32],
    /// The digest and size of its bytes, `None` exactly when evidence is missing.
    pub content: Option<ExportMemberContentV1>,
    /// The member's state.
    pub state: ArtifactRedactionStateV1,
    /// The member's claim; the export's claim for the manifest.
    pub replay_claim: ErasureReplayClaimV1,
    /// Whether the store hides the member's Timeline for geographic
    /// evidence, so that it has no evidence without an erasure.
    pub hidden: bool,
}

/// The place of one export in its series of volumes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubjectExportSeriesV1 {
    /// The export ID of the first volume.
    pub series_id: EventId,
    /// The number of this volume, from 1.
    pub volume: u64,
    /// The export ID of the next volume, once one committed.
    pub next_export_id: Option<EventId>,
    /// Whether the series holds more than this volume and those before it.
    pub more: bool,
}

/// One page of one Subject Export as `getExport` reads it (ADR-142 P35).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectExportPageV1 {
    /// The export ID.
    pub export_id: EventId,
    /// The stored claim, without the seal it names.
    pub claim: ExportClaimV3,
    /// The place of the export in its series.
    pub series: SubjectExportSeriesV1,
    /// The store's redaction generation (P37).
    pub generation: u64,
    /// The binding the claim's commit evidence records.
    pub mode_profile: GatewayModeBindingRecordV1,
    /// The `provenance.digest` of P38.
    pub provenance_digest: [u8; 32],
    /// The digest and size of this read's `EXM3`.
    pub manifest: ExportMemberContentV1,
    /// The export's claim.
    pub replay_claim: ErasureReplayClaimV1,
    /// `exported` or `degraded` (P19).
    pub lifecycle: SubjectExportLifecycleV1,
    /// The bindings of the exported commits, ascending by epoch (section 6).
    pub produced_under: Vec<GatewayModeBindingRecordV1>,
    /// The manifest and the data members of the cut.
    pub member_count: u64,
    /// This page's members, in member order.
    pub members: Vec<SubjectExportMemberItemV1>,
    /// The continuation, or `None` after the last member.
    pub next: Option<SubjectExportCursorV1>,
    /// The signature of the manifest, when the serve holds the export key.
    pub signature: Option<SubjectExportSignatureV1>,
}

/// The export key's signature of one served manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubjectExportSignatureV1 {
    /// The registered identity of the key.
    pub identity: KeyIdentityV1,
    /// The Ed25519 public key.
    pub public_key: [u8; 32],
    /// The role-bound Ed25519 signature.
    pub signature: [u8; 64],
}

/// The Subject Export state one Gateway holds in memory.
#[derive(Clone)]
pub(crate) struct SubjectExportsV1 {
    pub(crate) limits: ExportLimitsV1,
    quota: Arc<Mutex<ExportQuotaV1>>,
    building: Arc<AtomicBool>,
    /// The export signing key of this serve, set by `Gateway::with_export_signer`.
    pub(crate) signer: Option<Arc<ExportSignerV1>>,
    /// Runs at each pause between two commands of a build.
    #[cfg(test)]
    between_steps: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Default for SubjectExportsV1 {
    fn default() -> Self {
        Self {
            limits: ExportLimitsV1::SERVED,
            quota: Arc::default(),
            building: Arc::default(),
            signer: None,
            #[cfg(test)]
            between_steps: None,
        }
    }
}

/// The taken store-wide build slot, released when it is dropped (P33).
pub(crate) struct ExportBuildSlotV1 {
    building: Arc<AtomicBool>,
}

impl ExportBuildSlotV1 {
    /// Take the slot, unless another build holds it.
    fn take_export_build_slot(building: &Arc<AtomicBool>) -> Option<Self> {
        building
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self {
                building: Arc::clone(building),
            })
    }
}

impl Drop for ExportBuildSlotV1 {
    fn drop(&mut self) {
        self.building.store(false, Ordering::Release);
    }
}

/// The consent refusal the `export.create` decision of `permit` meets.
type ExportConsentRefusalV1 = (AuthorizationOutcomeV1, AuthorityErrorV1);

/// The refusal of a decision with no consent that may govern `export.create`.
const EXPORT_CONSENT_MISSING: ExportConsentRefusalV1 = (
    AuthorizationOutcomeV1::ConsentMissing,
    AuthorityErrorV1::ConsentMissing,
);

/// The Principal and acting entity of the decision `permit` carries.
fn export_acting(
    permit: &GatewayOperationPermitV1,
) -> Result<([u8; 16], EntityId), SubjectExportFailureV1> {
    permit
        .decision()
        .map(|decision| {
            (
                *decision.principal().principal_id(),
                decision.actor_entity_id(),
            )
        })
        .ok_or(SubjectExportFailureV1::Gateway(
            GatewayError::AuthorizationUnavailable,
        ))
}

/// The consent grant a decided `request` was bound to whose subject is
/// `actor`: none on the root chain, where no consent governs the request.
fn export_covering_grant(
    request: &GatewayAuthorizationRequest,
    actor: EntityId,
) -> Option<&ConsentGrantRefV1> {
    match &request.consent {
        ConsentEvidenceV1::Resolved { grants } => {
            grants.iter().find(|grant| grant.subject_id() == actor)
        }
        _ => None,
    }
}

impl Gateway {
    /// Admit one `createExport` request under its decision's `permit`.
    ///
    /// This is ADR-142 section 7 from step 4 on; the route answers steps 1
    /// to 3. With `continue_from`, the request makes the volume after that
    /// export of the same caller. The consent check comes first, then a
    /// read-only claim lookup:
    /// an exact retry is answered from its stored `EXQ3` without a build
    /// slot. A fresh request takes the store-wide build slot, pins its cut,
    /// releases the permit and builds its members in steps. The decision and
    /// the consent are taken again for the final command, which appends the
    /// claim; the claim records that consent. The permit is released before
    /// any denial is recorded.
    ///
    /// # Errors
    /// A recorded denial (`403`); [`SubjectExportFailureV1::BuildBusy`]
    /// while another build runs; the refusals of section 7 as their
    /// [`SubjectExportFailureV1`] variants; the retryable store failure for
    /// an item of the export that changed during the build; and
    /// [`GatewayError::AuthorizationUnavailable`] for a permit without a
    /// decision.
    pub async fn admit_subject_export(
        &self,
        permit: GatewayOperationPermitV1,
        idempotency_key: &str,
        include: ExportIncludeV1,
        continue_from: Option<EventId>,
    ) -> Result<SubjectExportReceiptV1, SubjectExportFailureV1> {
        let abandoned = AtomicBool::new(false);
        let request = (include, continue_from);
        self.admit_subject_export_unless(permit, idempotency_key, request, &abandoned)
            .await
    }

    /// [`Self::admit_subject_export`] for a request whose build ends once
    /// `abandoned` is set.
    pub(crate) async fn admit_subject_export_unless(
        &self,
        permit: GatewayOperationPermitV1,
        idempotency_key: &str,
        (include, continue_from): (ExportIncludeV1, Option<EventId>),
        abandoned: &AtomicBool,
    ) -> Result<SubjectExportReceiptV1, SubjectExportFailureV1> {
        let (principal_id, actor) = export_acting(&permit)?;
        let (permit, (consent_ref, consent_digest)) =
            self.export_create_permit(permit, actor).await?;
        let commit = ExportCommitV1 {
            principal_id,
            actor,
            include,
            continue_from,
            claim_key: subject_export_claim_key_v1(principal_id, actor, idempotency_key),
            consent_ref,
            consent_digest,
        };
        self.admit_export_commit(permit, commit, abandoned)
            .await
            .map(|admitted| export_receipt(&admitted, idempotency_key))
    }

    /// Read one page of the export `export_id` under its decision's `permit`.
    ///
    /// A read takes the build slot, then a pin step
    /// that finds the claim and checks the cursor, the build of every member
    /// in steps, then the decision again for the final command, which makes
    /// the page. The operation is consent-exempt.
    ///
    /// # Errors
    /// [`SubjectExportFailureV1::BuildBusy`] while another build runs; the
    /// read refusals of [`SubjectExportFailureV1`]; and
    /// [`GatewayError::AuthorizationUnavailable`] for a permit without a
    /// decision.
    pub async fn read_subject_export(
        &self,
        permit: GatewayOperationPermitV1,
        export_id: EventId,
        cursor: Option<SubjectExportCursorV1>,
    ) -> Result<SubjectExportPageV1, SubjectExportFailureV1> {
        let abandoned = AtomicBool::new(false);
        self.read_subject_export_unless(permit, export_id, cursor, &abandoned)
            .await
    }

    /// [`Self::read_subject_export`] for a request whose build ends once
    /// `abandoned` is set.
    pub(crate) async fn read_subject_export_unless(
        &self,
        permit: GatewayOperationPermitV1,
        export_id: EventId,
        cursor: Option<SubjectExportCursorV1>,
        abandoned: &AtomicBool,
    ) -> Result<SubjectExportPageV1, SubjectExportFailureV1> {
        let (principal_id, actor) = export_acting(&permit)?;
        let slot = self.export_build_slot()?;
        let read = ExportPageReadV1 {
            export_id,
            principal_id,
            actor,
            cursor,
        };
        let limits = self.subject_exports.limits;
        let (stored, build) = self
            .export_command(move |host| pin_export_page(host, &read, &limits, Instant::now()))
            .await?;
        drop(permit);
        let wanted = || {
            #[cfg(test)]
            self.pause_between_steps();
            !abandoned.load(Ordering::Acquire)
        };
        let build = self.built_export(build, &wanted).await?;
        let permit = self
            .authorize_operation(GatewayOperationV1::READ_EXPORT, Some(actor), None, None)
            .await?;
        let signer = self.subject_exports.signer.clone();
        let page = self
            .export_command(move |host| {
                finish_export_page(host, &read, &stored, build)
                    .and_then(|page| sign_export_page(host, page, signer.as_deref()))
            })
            .await;
        drop(slot);
        drop(permit);
        page
    }

    /// Read the bytes of member `index` of the export `export_id`.
    ///
    /// This is ADR-142 section 9 from step 3 on: a read-only lookup, the
    /// stored consent re-check (before any build slot is held), the build
    /// slot, a pin step, the build of that member in steps, then the decision
    /// and the consent again for the final command.
    ///
    /// # Errors
    /// [`SubjectExportFailureV1::NotFound`] for no claim, another caller's or
    /// an index past the export; a recorded denial (`403`);
    /// [`SubjectExportFailureV1::BuildBusy`];
    /// [`SubjectExportFailureV1::MemberDeleted`] for a member without
    /// evidence; the internal-failure arm and the store failures.
    pub async fn read_subject_export_member(
        &self,
        permit: GatewayOperationPermitV1,
        export_id: EventId,
        index: u64,
    ) -> Result<Vec<u8>, SubjectExportFailureV1> {
        let abandoned = AtomicBool::new(false);
        self.read_subject_export_member_unless(permit, export_id, index, &abandoned)
            .await
    }

    /// [`Self::read_subject_export_member`] for a request whose build ends
    /// once `abandoned` is set.
    pub(crate) async fn read_subject_export_member_unless(
        &self,
        permit: GatewayOperationPermitV1,
        export_id: EventId,
        index: u64,
        abandoned: &AtomicBool,
    ) -> Result<Vec<u8>, SubjectExportFailureV1> {
        let (principal_id, actor) = export_acting(&permit)?;
        let read = ExportMemberReadV1 {
            export_id,
            principal_id,
            actor,
            index,
        };
        let consent_ref = self
            .export_command(move |host| lookup_subject_export_member(host, &read))
            .await?;
        let permit = self.export_member_consent(permit, consent_ref).await?;
        let slot = self.export_build_slot()?;
        let limits = self.subject_exports.limits;
        let (stored, build) = self
            .export_command(move |host| pin_export_member(host, &read, &limits, Instant::now()))
            .await?;
        drop(permit);
        let wanted = || {
            #[cfg(test)]
            self.pause_between_steps();
            !abandoned.load(Ordering::Acquire)
                && self.standing_consent(actor, consent_ref).is_some()
        };
        let build = Box::pin(self.store.run_export_build(build, &wanted)).await?;
        // The member's bytes are held from here to the final command.
        #[cfg(test)]
        self.pause_between_steps();
        let permit = self
            .authorize_operation(
                GatewayOperationV1::READ_EXPORT_MEMBER,
                Some(actor),
                None,
                None,
            )
            .await?;
        let permit = self.export_member_consent(permit, consent_ref).await?;
        let build = build.ok_or_else(export_ended)?;
        let bytes = self
            .export_command(move |host| finish_export_member(host, &stored, read.index, build))
            .await;
        drop(slot);
        drop(permit);
        bytes
    }

    /// The exact retry of step 5, or the build of a fresh request.
    async fn admit_export_commit(
        &self,
        permit: GatewayOperationPermitV1,
        commit: ExportCommitV1,
        abandoned: &AtomicBool,
    ) -> Result<AdmittedExportV1, SubjectExportFailureV1> {
        let found = self
            .export_command(move |host| lookup_subject_export(host, &commit))
            .await?;
        if let Some(admitted) = found {
            return Ok(admitted);
        }
        Box::pin(self.build_export_commit(permit, commit, abandoned)).await
    }

    /// Under the build slot: pin the cut, build it in steps and, under the
    /// decision taken again, commit the claim.
    async fn build_export_commit(
        &self,
        permit: GatewayOperationPermitV1,
        commit: ExportCommitV1,
        abandoned: &AtomicBool,
    ) -> Result<AdmittedExportV1, SubjectExportFailureV1> {
        let slot = self.export_build_slot()?;
        let release = self.export_release().await;
        let admission = Arc::new(ExportAdmissionV1 {
            limits: self.subject_exports.limits,
            quota: Arc::clone(&self.subject_exports.quota),
            excluded: ExportExcludedV1 {
                host_roots: self.host_timelines().roots(),
                #[cfg(target_os = "linux")]
                counterfactual: self.counterfactual_timelines(),
            },
            release,
        });
        let pinning = Arc::clone(&admission);
        let pinned = self
            .export_command(move |host| pin_new_export(host, &commit, &pinning, Instant::now()))
            .await?;
        let new = match pinned {
            ExportPinV1::Retried(admitted) => return Ok(*admitted),
            ExportPinV1::Build(new) => *new,
        };
        drop(permit);
        let wanted = || {
            #[cfg(test)]
            self.pause_between_steps();
            !abandoned.load(Ordering::Acquire)
                && self
                    .standing_consent(commit.actor, commit.consent_ref)
                    .is_some_and(|consent| consent.export_permitted())
        };
        let new = Box::pin(self.store.build_new_export(new, &wanted)).await?;
        let (permit, checked) = self
            .export_create_permit(
                self.authorize_operation(
                    GatewayOperationV1::CREATE_EXPORT,
                    Some(commit.actor),
                    None,
                    None,
                )
                .await?,
                commit.actor,
            )
            .await?;
        let new = new.ok_or_else(export_ended)?;
        let commit = commit.under(checked);
        let committing = self.export_command(move |host| {
            finish_new_export(host, &commit, &admission, new, Instant::now())
        });
        let admitted = self.telemetry.commit(committing).await;
        drop(slot);
        drop(permit);
        admitted
    }

    /// The member work of a read; a build that is no longer wanted ends.
    async fn built_export(
        &self,
        build: ExportBuildV1,
        wanted: &(dyn Fn() -> bool + Sync),
    ) -> Result<ExportBuildV1, SubjectExportFailureV1> {
        Box::pin(self.store.run_export_build(build, wanted))
            .await
            .and_then(|build| build.ok_or_else(export_ended))
    }

    /// The consent `consent_ref` of `actor`, while the pinned consents hold
    /// it unrevoked. It reads memory only.
    fn standing_consent(&self, actor: EntityId, consent_ref: EventId) -> Option<GatewayConsentV1> {
        self.authorization
            .as_deref()
            .and_then(GatewayAuthorization::principal_consents)
            .and_then(|(consents, _)| consents.named_for(actor, consent_ref))
            .filter(|consent| consent.revocation().is_none())
    }

    /// `permit` again with the consent `export.create` was decided under;
    /// otherwise the permit is released and the denial recorded and returned.
    async fn export_create_permit(
        &self,
        permit: GatewayOperationPermitV1,
        actor: EntityId,
    ) -> Result<(GatewayOperationPermitV1, (EventId, [u8; 32])), SubjectExportFailureV1> {
        match self.export_create_consent(&permit, actor) {
            Ok(consent) => Ok((permit, consent)),
            Err(refusal) => Err(self.subject_export_denial(permit, refusal).await),
        }
    }

    /// What the installed release answers for a replayable export, read off
    /// the async runtime.
    pub(crate) async fn export_release(&self) -> Option<ExportReplayReleaseV1> {
        let gateway = self.clone();
        tokio::task::spawn_blocking(move || gateway.export_replay_release())
            .await
            .ok()
            .flatten()
    }

    /// The store-wide build slot, or [`SubjectExportFailureV1::BuildBusy`].
    pub(crate) fn export_build_slot(&self) -> Result<ExportBuildSlotV1, SubjectExportFailureV1> {
        ExportBuildSlotV1::take_export_build_slot(&self.subject_exports.building)
            .ok_or(SubjectExportFailureV1::BuildBusy)
    }

    /// The consent the `export.create` decision of `permit` was taken
    /// under, with its ADR-039 consent ID (ADR-142 P3).
    ///
    /// The decision must be bound to a consent grant whose subject is the
    /// acting entity, which the pinned consents still hold with
    /// `export_permitted`; anything else is `ConsentMissing`. A revoked
    /// consent never reaches this check: the decision itself answers it
    /// `403 revoked`, and the permit's commit fence keeps any revocation from
    /// committing until the permit is released.
    fn export_create_consent(
        &self,
        permit: &GatewayOperationPermitV1,
        actor: EntityId,
    ) -> Result<(EventId, [u8; 32]), ExportConsentRefusalV1> {
        let grant = permit
            .decision()
            .and_then(|decision| export_covering_grant(decision.request(), actor))
            .ok_or(EXPORT_CONSENT_MISSING)?;
        self.consent_granted_at(permit, grant.grant_position())
            .filter(GatewayConsentV1::export_permitted)
            .map(|consent| (consent.consent_ref(), *grant.consent_id().as_bytes()))
            .ok_or(EXPORT_CONSENT_MISSING)
    }

    /// Release `permit`, then record and answer the consent `refusal` as an
    /// ADN1 denial through the commit-fence path.
    async fn subject_export_denial(
        &self,
        permit: GatewayOperationPermitV1,
        (outcome, error): ExportConsentRefusalV1,
    ) -> SubjectExportFailureV1 {
        let pending = self
            .authorization
            .clone()
            .zip(permit.decision().and_then(|decision| {
                GatewayAuthorization::deny_at_commit_fence(decision, outcome, Some(error))
            }))
            .ok_or(GatewayError::AuthorizationEvidenceUnavailable);
        drop(permit);
        SubjectExportFailureV1::Gateway(self.record_export_denial(pending).await)
    }

    /// Record `pending` as denial evidence and answer it; a denial that could
    /// not be built fails closed as it was given.
    async fn record_export_denial(
        &self,
        pending: Result<(Arc<GatewayAuthorization>, PendingAuthorityDenial), GatewayError>,
    ) -> GatewayError {
        match pending {
            Ok((authorization, pending)) => self.recorded_denial(&authorization, pending).await,
            Err(error) => error,
        }
    }

    /// `permit` again when the stored consent `consent_ref` is held and
    /// unrevoked (P4); otherwise the permit is released and the denial
    /// recorded and returned.
    async fn export_member_consent(
        &self,
        permit: GatewayOperationPermitV1,
        consent_ref: EventId,
    ) -> Result<GatewayOperationPermitV1, SubjectExportFailureV1> {
        let denial = self
            .consent_denial(&permit, EntityId::from_ulid(consent_ref.inner()))
            .transpose();
        let Some(pending) = denial else {
            return Ok(permit);
        };
        drop(permit);
        let recorded = self.record_export_denial(pending).await;
        Err(recorded.into())
    }

    /// Run one Subject Export store operation on the store worker.
    async fn export_command<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut ErasureExecutionHostV1) -> Result<T, SubjectExportFailureV1>
            + Send
            + 'static,
    ) -> Result<T, SubjectExportFailureV1> {
        self.store
            .subject_export_command(operation)
            .await
            .unwrap_or_else(|error| Err(GatewayError::from(error).into()))
    }

    /// Run the pause a test set.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn pause_between_steps(&self) {
        self.subject_exports
            .between_steps
            .iter()
            .for_each(|pause| pause());
    }

    /// This Gateway with `pause` run between two commands of each build.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[must_use]
    pub(crate) fn with_between_steps_for_test(
        mut self,
        pause: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        self.subject_exports.between_steps = Some(pause);
        self
    }

    /// This Gateway with `limits` as its Subject Export limits.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[must_use]
    pub(crate) const fn with_subject_export_limits_for_test(
        mut self,
        limits: ExportLimitsV1,
    ) -> Self {
        self.subject_exports.limits = limits;
        self
    }
}

/// The answer of a build that ended before its final step: the retryable
/// failure of an export that changed under it.
const fn export_ended() -> SubjectExportFailureV1 {
    SubjectExportFailureV1::Store(CoreError::ErasureContainmentUnavailable)
}

/// The receipt of `admitted` under the presented key (P31).
fn export_receipt(admitted: &AdmittedExportV1, idempotency_key: &str) -> SubjectExportReceiptV1 {
    SubjectExportReceiptV1 {
        export_id: admitted.export_id,
        idempotency_key_digest: export_idempotency_key_digest_v1(idempotency_key),
        cut: export_cut_digest_v1(&admitted.claim),
        consent: admitted.claim.consent_digest,
        mode_profile: admitted.claim.mode_profile_digest,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
