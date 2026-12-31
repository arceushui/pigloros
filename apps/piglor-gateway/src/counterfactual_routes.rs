//! The admission and reads of counterfactual Forks and Ensembles.
//!
//! This is the Gateway side of `createFork`, `createEnsemble`, `getFork`,
//! `getEnsemble` and `getEnsembleResult`: the in-flight slot, the installed
//! inputs, the exact retry, the consent decision and the typed outcomes. Each
//! store step runs as one command on the store worker.
//!
//! The routes, the problem mapping and the JSON rendering are [`route`];
//! nothing else here names an HTTP type.

use std::{sync::Arc, time::Instant};

use pos_conformance::counterfactual::plan::PlanTrustPolicyRefV1;
use pos_core::{
    factual_classification_bundle_digest, AuthorityErrorV1, AuthorizationOutcomeV1,
    ConsentEvidenceV1, CoreError, EntityId, ErasureHostErrorV1, EventId, Seq, TimelineId,
};
use pos_runtime::{counterfactual::request_plan::PlanBindingsV1, ErasureExecutionHostV1};
use tokio::task::JoinError;
use ulid::Ulid;

use crate::{
    authorization::{GatewayAuthorizationDecision, GatewayConsentsV1, PendingAuthorityDenial},
    counterfactual_service::{CounterfactualSlotV1, CounterfactualStateV1},
    decision_preview::{DecisionPreviewErrorV1, InstalledEpf1V1},
    executor::counterfactual::{
        admission::{
            admit_request, commit_admitted, commit_admitted_appends, preview_digest,
            AdmissionErrorV1, AdmissionV1, AdmittedRequestV1, CommitRefusalV1,
            InstalledAdmissionV1,
        },
        claim_consents::{consent_subjects, participant_is_person, replay_stop_of, stop_of},
        commit::{
            lookup_claim, request_entity, CommitCommandV1, CommitErrorV1, CommitLimitsV1,
            CommitRequestV1, CommittedClaimV1, RequesterV1,
        },
        quota::QuotaRefusalV1,
        read_models::{
            locate_claim, read_ensemble, read_ensemble_result, read_fork,
            CounterfactualReadErrorV1, CounterfactualReadQueryV1, EnsembleResultReadV1,
            EnsembleViewV1, ForkViewV1,
        },
        records::{ClaimRecordV1, ConsentRefsV1, CounterfactualKindV1},
        worker::ConsentStopV1,
    },
    projection::{ProjectionBudgetsV1, MAX_PROJECTION_CHUNK_EVENTS},
    Gateway, GatewayAuthorization, GatewayError, GatewayOperationPermitV1,
};

mod body;
mod render;
mod result_render;
// Public so a router outside this module can register the handlers.
pub mod route;

/// What the host composition has installed for new counterfactual requests.
///
/// It gives what the Plugin composition fixes; the profile gate replaces what
/// the installed EPF1 fixes. A composition that did not register installs
/// nothing, so every fresh request is `409 incompatible-profile`.
pub(crate) trait AdmissionInputsPortV1: Send + Sync {
    /// The installed inputs of the profile `profile_id`, if any.
    fn installed(&self, profile_id: &str) -> Option<InstalledAdmissionV1>;
}

/// The port of a composition that did not register: nothing is installed.
pub(crate) struct NoAdmissionInputsV1;

impl AdmissionInputsPortV1 for NoAdmissionInputsV1 {
    fn installed(&self, _profile_id: &str) -> Option<InstalledAdmissionV1> {
        None
    }
}

/// `inputs` with every value the profile gate's one read fixes.
///
/// Those are the EPF1's plan values, its raw digest and the trust policy the
/// read saw. `None` for a row without plan values, which no Fork is served
/// under, and for a classification bundle other than the Gateway's own.
pub(crate) fn bound_to_gate(
    inputs: InstalledAdmissionV1,
    (_, profile_digest, _, snapshot, values): InstalledEpf1V1,
) -> Option<InstalledAdmissionV1> {
    let bundle = *factual_classification_bundle_digest().as_bytes();
    let values = values.filter(|values| values.classification_bundle_digest == bundle)?;
    PlanTrustPolicyRefV1::from_trust_policy_snapshot_v1(&snapshot)
        .ok()
        .map(|trust_policy| InstalledAdmissionV1 {
            bindings: PlanBindingsV1 {
                classification_bundle_digest: values.classification_bundle_digest,
                unknown_edge_policy: values.unknown_edge_policy,
                execution_profile: values.execution_profile,
                trust_policy,
                scheduler_digest: values.scheduler_digest,
                numeric_profile_digest: values.numeric_profile_digest,
                budget_digest: values.budget_digest,
                failure_policy_digest: values.failure_policy_digest,
                ..inputs.bindings
            },
            profile_digest,
            ..inputs
        })
}

/// Why a counterfactual operation was not answered with its resource.
#[derive(Debug)]
pub enum CounterfactualErrorV1 {
    /// A failure every protected operation shares.
    Gateway(GatewayError),
    /// The Gateway serves no Local erasure composition, so no claim can run.
    NotComposed,
    /// No such claim, preview or parent cut, or one the caller may not use.
    NotFound,
    /// The subject erased an input of the claim.
    Deleted,
    /// A consent revocation stopped the claim.
    Revoked,
    /// The `Idempotency-Key` was used for a different request.
    IdempotencyConflict,
    /// The profile or composition is not the installed one.
    IncompatibleProfile,
    /// The request is well formed and not admissible.
    Rejected(String),
    /// A quota or ceiling refused the request.
    Quota(QuotaRefusalV1),
    /// The preview records, the mode binding or the store did not answer.
    Preview(DecisionPreviewErrorV1),
    /// The host, the consent authority or the counterfactual store did not
    /// answer now.
    Unavailable,
    /// A record is inconsistent.
    Internal,
}

impl From<GatewayError> for CounterfactualErrorV1 {
    fn from(error: GatewayError) -> Self {
        Self::Gateway(error)
    }
}

impl From<DecisionPreviewErrorV1> for CounterfactualErrorV1 {
    fn from(error: DecisionPreviewErrorV1) -> Self {
        Self::Preview(error)
    }
}

impl From<AdmissionErrorV1> for CounterfactualErrorV1 {
    fn from(error: AdmissionErrorV1) -> Self {
        match error {
            AdmissionErrorV1::NotFound => Self::NotFound,
            AdmissionErrorV1::IncompatibleProfile => Self::IncompatibleProfile,
            AdmissionErrorV1::Rejected(detail) => Self::Rejected(detail),
            AdmissionErrorV1::Preview(error) => Self::Preview(error),
        }
    }
}

/// A stale mode binding stops the store; any other host failure may pass.
fn host_failure(error: ErasureHostErrorV1) -> CounterfactualErrorV1 {
    if error == ErasureHostErrorV1::ModeBindingStale {
        CounterfactualErrorV1::Preview(error.into())
    } else {
        CounterfactualErrorV1::Unavailable
    }
}

impl From<CommitErrorV1> for CounterfactualErrorV1 {
    fn from(error: CommitErrorV1) -> Self {
        match error {
            CommitErrorV1::IdempotencyConflict => Self::IdempotencyConflict,
            CommitErrorV1::Deleted => Self::Deleted,
            CommitErrorV1::NotFound => Self::NotFound,
            CommitErrorV1::Rejected => Self::Rejected("the request is not admissible".to_owned()),
            CommitErrorV1::Quota(refusal) => Self::Quota(refusal),
            CommitErrorV1::Record(_) | CommitErrorV1::Internal => Self::Internal,
            CommitErrorV1::Host(error) => host_failure(error),
            CommitErrorV1::Authority(_) => Self::Unavailable,
        }
    }
}

impl From<CommitRefusalV1> for CounterfactualErrorV1 {
    fn from(refusal: CommitRefusalV1) -> Self {
        match refusal {
            CommitRefusalV1::Admission(error) => error.into(),
            CommitRefusalV1::Commit(error) => error.into(),
        }
    }
}

impl From<CounterfactualReadErrorV1> for CounterfactualErrorV1 {
    fn from(error: CounterfactualReadErrorV1) -> Self {
        match error {
            CounterfactualReadErrorV1::NotFound => Self::NotFound,
            CounterfactualReadErrorV1::Deleted => Self::Deleted,
            CounterfactualReadErrorV1::Corrupt => Self::Internal,
            CounterfactualReadErrorV1::Revoked => Self::Revoked,
            CounterfactualReadErrorV1::Binding(_) => {
                Self::Preview(DecisionPreviewErrorV1::ModeUnavailable)
            }
            CounterfactualReadErrorV1::Host(error) => host_failure(error),
            CounterfactualReadErrorV1::Authority(_) | CounterfactualReadErrorV1::Store(_) => {
                Self::Unavailable
            }
        }
    }
}

/// The stored result of an Ensemble as one read may show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnsembleResultViewV1 {
    /// The result and the resource it is served under.
    pub read: EnsembleResultReadV1,
    /// Whether the measured values and statistics are shown.
    pub values_shown: bool,
}

/// The `202` admission of one Fork or Ensemble.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CounterfactualReceiptV1 {
    /// Whether a Fork or an Ensemble was admitted.
    pub kind: CounterfactualKindV1,
    /// The claim Event's ID: the resource, request and operation ID.
    pub claim_event_id: Ulid,
    /// BLAKE3 of the presented `Idempotency-Key` bytes.
    pub idempotency_key_digest: [u8; 32],
    /// The `provenance.digest` of the preview the claim forks.
    pub preview_digest: [u8; 32],
    /// The digest of the whole request.
    pub request_digest: [u8; 32],
    /// The EPF1 digest the claim committed under.
    pub profile_digest: [u8; 32],
}

/// The decision's values a counterfactual operation uses.
pub(crate) struct ActingV1 {
    pub(crate) principal_id: [u8; 16],
    pub(crate) actor: EntityId,
    /// The consent Timeline position of the grant consent the decision used.
    grant_seq: Option<Seq>,
    decision_digest: [u8; 32],
}

/// The consent grant the decision was bound to whose subject is `actor`.
fn covering_grant(consent: &ConsentEvidenceV1, actor: EntityId) -> Option<Seq> {
    match consent {
        ConsentEvidenceV1::Resolved { grants } => grants
            .iter()
            .find(|grant| grant.subject_id() == actor)
            .map(pos_core::ConsentGrantRefV1::grant_position),
        _ => None,
    }
}

pub(crate) fn acting(permit: &GatewayOperationPermitV1) -> Result<ActingV1, CounterfactualErrorV1> {
    permit
        .decision()
        .map(|decision| ActingV1 {
            principal_id: *decision.principal().principal_id(),
            actor: decision.actor_entity_id(),
            grant_seq: covering_grant(&decision.request().consent, decision.actor_entity_id()),
            decision_digest: *decision.decision_digest().as_bytes(),
        })
        .ok_or(CounterfactualErrorV1::Gateway(
            GatewayError::AuthorizationUnavailable,
        ))
}

/// Why the consent decision refuses a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConsentRefusalV1 {
    /// A consent is missing, is not the actor's own or does not permit a Fork.
    Invalid,
    /// A consent is revoked.
    Revoked,
    /// A participant that is not a persona is a known person.
    KnownPerson,
    /// Measures of a parent whose World actions the actor may not submit.
    MeasuresUncovered,
}

impl ConsentRefusalV1 {
    /// What the denial record names.
    const fn evidence(self) -> (AuthorizationOutcomeV1, AuthorityErrorV1) {
        match self {
            Self::Revoked => (
                AuthorizationOutcomeV1::RevokedAtFence,
                AuthorityErrorV1::RevokedAtFence,
            ),
            unrevoked => unrevoked.unrevoked_evidence(),
        }
    }

    /// What the denial record of a refusal other than a revocation names.
    const fn unrevoked_evidence(self) -> (AuthorizationOutcomeV1, AuthorityErrorV1) {
        if matches!(self, Self::MeasuresUncovered) {
            (
                AuthorizationOutcomeV1::IndeterminateFailClosed,
                AuthorityErrorV1::CapabilityMissing,
            )
        } else {
            (
                AuthorizationOutcomeV1::ConsentMissing,
                AuthorityErrorV1::ConsentMissing,
            )
        }
    }
}

/// The room consent and the grant consent of a new request, with the consent
/// position they were decided at.
fn decide_consent(
    consents: &GatewayConsentsV1,
    actor: EntityId,
    grant_seq: Option<Seq>,
    admitted: &AdmittedRequestV1,
) -> Result<(ConsentRefsV1, u64), ConsentRefusalV1> {
    let room = consents.named_for(actor, EventId::from_ulid(admitted.room_consent.inner()));
    let grant = grant_seq.and_then(|seq| {
        consents
            .of_party(actor)
            .find(|consent| consent.grant_seq() == seq)
            .copied()
    });
    let (Some(room), Some(grant)) = (room, grant) else {
        return Err(ConsentRefusalV1::Invalid);
    };
    if consents.subject() != actor || admitted.factual_owner != Some(actor) {
        return Err(ConsentRefusalV1::Invalid);
    }
    if [room, grant]
        .iter()
        .any(|consent| consent.revocation().is_some())
    {
        return Err(ConsentRefusalV1::Revoked);
    }
    if !room.fork_permitted() {
        return Err(ConsentRefusalV1::Invalid);
    }
    if participant_is_person(&admitted.participants, actor, &consent_subjects(consents)) {
        return Err(ConsentRefusalV1::KnownPerson);
    }
    let refs = ConsentRefsV1 {
        room: room.consent_ref().inner(),
        grant: grant.consent_ref().inner(),
    };
    Ok((refs, consents.head().as_u64()))
}

/// The answer to a measure read that failed: an erased parent is answered as
/// the admission checks before it answer one.
fn measure_read_refusal(error: GatewayError) -> CounterfactualErrorV1 {
    match error {
        GatewayError::Store(CoreError::ErasureAccessFrozen) => CounterfactualErrorV1::NotFound,
        other => CounterfactualErrorV1::Gateway(other),
    }
}

/// What a recorded refusal answers: a known person is a property of the
/// request, not a denial of the caller.
fn refused_answer(refusal: ConsentRefusalV1, recorded: GatewayError) -> CounterfactualErrorV1 {
    match recorded {
        GatewayError::AuthorizationDenied(_) if refusal == ConsentRefusalV1::KnownPerson => {
            CounterfactualErrorV1::Rejected(
                "a participant that is not a persona is a known person".to_owned(),
            )
        }
        recorded => recorded.into(),
    }
}

/// One operation on the set of counterfactual Timelines and the claim records.
fn locate(
    host: &mut ErasureExecutionHostV1,
    state: &CounterfactualStateV1,
    kind: CounterfactualKindV1,
    query: CounterfactualReadQueryV1,
) -> Result<ClaimRecordV1, CounterfactualReadErrorV1> {
    state.read_timelines(|timelines| locate_claim(host, timelines, kind, query))
}

/// The caller's claim of either kind; `None` when it has none, and `Deleted`
/// when an erasure reached the claim it owns.
fn own_claim(
    host: &mut ErasureExecutionHostV1,
    state: &CounterfactualStateV1,
    query: CounterfactualReadQueryV1,
) -> Result<Option<ClaimRecordV1>, CounterfactualErrorV1> {
    let found = match locate(host, state, CounterfactualKindV1::Fork, query) {
        Err(CounterfactualReadErrorV1::NotFound) => {
            locate(host, state, CounterfactualKindV1::Ensemble, query)
        }
        found => found,
    };
    match found {
        Ok(record) => Ok(Some(record)),
        Err(CounterfactualReadErrorV1::NotFound) => Ok(None),
        Err(CounterfactualReadErrorV1::Deleted) => Err(CounterfactualErrorV1::Deleted),
        Err(_) => Err(CounterfactualErrorV1::Unavailable),
    }
}

/// The evidence of a consent refusal, ready to record; `None` when its
/// decision cannot name one.
type PendingRefusalV1 = Option<(Arc<GatewayAuthorization>, PendingAuthorityDenial)>;

/// Why the caller's own counterfactual Fork is not listed.
pub(crate) enum ForkRefusalV1 {
    /// A consent of the claim refuses it; recorded once the caller holds no
    /// authority fence.
    Consent(PendingRefusalV1),
    /// An erasure froze the caller's Fork, or ownership could not be decided
    /// now; no evidence is recorded.
    Failed(GatewayError),
}

/// An erased claim is `403 deleted`, and a listing that could not decide
/// ownership is a retryable `503`.
fn listing_failure(error: CounterfactualErrorV1) -> ForkRefusalV1 {
    ForkRefusalV1::Failed(match error {
        CounterfactualErrorV1::Gateway(error) => error,
        CounterfactualErrorV1::Deleted => GatewayError::Store(CoreError::ErasureAccessFrozen),
        _ => GatewayError::StoreExecutorUnhealthy,
    })
}

/// What a stored claim whose consents `stop` it is refused as.
const fn refusal_of(stop: ConsentStopV1) -> ConsentRefusalV1 {
    match stop {
        ConsentStopV1::Revoked => ConsentRefusalV1::Revoked,
        _ => ConsentRefusalV1::Invalid,
    }
}

impl Gateway {
    /// Admit one `createFork` or `createEnsemble` request under its decision's
    /// `permit`.
    ///
    /// The steps run in this order: the Principal's in-flight slot, the Local
    /// erasure composition, the claim of the key, then either the exact retry
    /// or the profile gate, the preview and Intervention checks, the consent
    /// decision and the commit. The permit is held until the last store command
    /// settles. The profile gate passes a request only with an active
    /// registration, a composed World catalogue and an installed EPF1 of the
    /// mode's deterministic profile; an exact retry never asks it.
    ///
    /// # Errors
    /// The [`CounterfactualErrorV1`] of the first step that fails.
    pub async fn create_counterfactual(
        &self,
        permit: GatewayOperationPermitV1,
        idempotency_key: &str,
        request: CommitRequestV1,
    ) -> Result<CounterfactualReceiptV1, CounterfactualErrorV1> {
        let acting = acting(&permit)?;
        let _slot = self.person_slot(acting.principal_id)?;
        // Boxed: held inline, admission makes every caller's future too large.
        let (permit, committed) = Box::pin(self.claimed_or_admitted(
            self.measures_covered(permit, &request).await?,
            &acting,
            idempotency_key,
            request,
        ))
        .await?;
        let receipt = self
            .admission_receipt(permit, &acting, idempotency_key, committed)
            .await?;
        Ok(receipt)
    }

    /// An in-flight slot of a Principal, on a Gateway that takes what a person
    /// writes.
    fn person_slot(
        &self,
        principal_id: [u8; 16],
    ) -> Result<CounterfactualSlotV1, CounterfactualErrorV1> {
        let slot = self
            .counterfactual
            .take_slot(Ulid::from_bytes(principal_id))
            .map_err(CounterfactualErrorV1::Quota)?;
        self.require_person_counterfactuals()?;
        Ok(slot)
    }

    /// The receipt of a stored claim, under the permit that admitted it.
    async fn admission_receipt(
        &self,
        permit: GatewayOperationPermitV1,
        acting: &ActingV1,
        idempotency_key: &str,
        committed: CommittedClaimV1,
    ) -> Result<CounterfactualReceiptV1, CounterfactualErrorV1> {
        let preview_id = committed.claim.preview_id;
        let (principal_id, actor) = (acting.principal_id, acting.actor);
        let preview_digest = self
            .counterfactual_command(move |host| {
                preview_digest(host, preview_id, principal_id, actor)
                    .map_err(CounterfactualErrorV1::from)
            })
            .await?;
        drop(permit);
        Ok(CounterfactualReceiptV1 {
            kind: committed.claim.kind,
            claim_event_id: committed.claim_event_id,
            idempotency_key_digest: *blake3::hash(idempotency_key.as_bytes()).as_bytes(),
            preview_digest,
            request_digest: committed.content.request_digest(),
            profile_digest: committed.claim.profile_digest,
        })
    }

    /// Refuse a commit without the composed routes, or on a database that
    /// takes nothing a person writes.
    fn require_person_counterfactuals(&self) -> Result<(), CounterfactualErrorV1> {
        if !self.counterfactual.composed() {
            return Err(CounterfactualErrorV1::NotComposed);
        }
        self.require_person_data()
            .map_err(CounterfactualErrorV1::Gateway)
    }

    /// Read one Fork under its decision's `permit`.
    ///
    /// The claim must be the acting Principal's and entity's and not erased,
    /// and both its consents must still hold.
    ///
    /// # Errors
    /// The [`CounterfactualErrorV1`] of the first step that fails.
    pub async fn read_counterfactual_fork(
        &self,
        permit: GatewayOperationPermitV1,
        claim_event_id: Ulid,
    ) -> Result<ForkViewV1, CounterfactualErrorV1> {
        let (permit, query) = self
            .readable_claim(permit, CounterfactualKindV1::Fork, claim_event_id)
            .await?;
        let state = self.counterfactual.clone();
        let view = self
            .counterfactual_command(move |host| {
                state
                    .read_timelines(|timelines| read_fork(host, timelines, query))
                    .map_err(CounterfactualErrorV1::from)
            })
            .await?;
        drop(permit);
        Ok(view)
    }

    /// Read one Ensemble under its decision's `permit`, as
    /// [`Self::read_counterfactual_fork`] reads a Fork.
    ///
    /// # Errors
    /// The [`CounterfactualErrorV1`] of the first step that fails.
    pub async fn read_counterfactual_ensemble(
        &self,
        permit: GatewayOperationPermitV1,
        claim_event_id: Ulid,
    ) -> Result<EnsembleViewV1, CounterfactualErrorV1> {
        let (permit, query) = self
            .readable_claim(permit, CounterfactualKindV1::Ensemble, claim_event_id)
            .await?;
        let state = self.counterfactual.clone();
        let view = self
            .counterfactual_command(move |host| {
                state
                    .read_timelines(|timelines| read_ensemble(host, timelines, query))
                    .map_err(CounterfactualErrorV1::from)
            })
            .await?;
        drop(permit);
        Ok(view)
    }

    /// Read the result of one Ensemble, in the read order of an Ensemble. The
    /// measured values are shown only while the permit's actor may submit a
    /// World action on the parent Timeline.
    ///
    /// # Errors
    /// Those of [`Gateway::read_counterfactual_ensemble`], and
    /// [`CounterfactualErrorV1::NotFound`] for an Ensemble that has no result
    /// yet.
    pub async fn read_counterfactual_ensemble_result(
        &self,
        permit: GatewayOperationPermitV1,
        claim_event_id: Ulid,
    ) -> Result<EnsembleResultViewV1, CounterfactualErrorV1> {
        self.stored_ensemble_result(permit, claim_event_id)
            .await
            .map(|(permit, read)| self.shown_ensemble_result(permit, read))
    }

    /// The stored result of one Ensemble the permit's actor may read.
    async fn stored_ensemble_result(
        &self,
        permit: GatewayOperationPermitV1,
        claim_event_id: Ulid,
    ) -> Result<(GatewayOperationPermitV1, EnsembleResultReadV1), CounterfactualErrorV1> {
        let (permit, query) = self
            .readable_claim(permit, CounterfactualKindV1::Ensemble, claim_event_id)
            .await?;
        let state = self.counterfactual.clone();
        let read = self
            .counterfactual_command(move |host| {
                state
                    .read_timelines(|timelines| read_ensemble_result(host, timelines, query))
                    .map_err(CounterfactualErrorV1::from)
            })
            .await?;
        Ok((permit, read))
    }

    /// `read` as the permit's actor may see it; releases the permit.
    fn shown_ensemble_result(
        &self,
        permit: GatewayOperationPermitV1,
        read: EnsembleResultReadV1,
    ) -> EnsembleResultViewV1 {
        let parent = TimelineId::from_ulid(read.resource.claim.parent_cut.timeline_id);
        let values_shown = permit.covers_world_actions(self.authorization.as_deref(), parent);
        drop(permit);
        EnsembleResultViewV1 { read, values_shown }
    }

    /// The Fork Timeline `timeline` when the decision's caller may list its
    /// Events: a counterfactual Fork of its Principal's and `actor`'s own
    /// claim that no erasure reached and whose consents both hold. `None` for
    /// every other Timeline.
    ///
    /// # Errors
    /// For the caller's own claim only: [`ForkRefusalV1::Failed`] with
    /// `ErasureAccessFrozen` once an erasure reached it, else
    /// [`ForkRefusalV1::Consent`] when a consent is revoked or not held.
    /// [`ForkRefusalV1::Failed`] also when the store does not answer.
    pub(crate) async fn listed_fork(
        &self,
        decision: &GatewayAuthorizationDecision,
        actor: EntityId,
        timeline: TimelineId,
    ) -> Result<Option<TimelineId>, ForkRefusalV1> {
        let Some((claim_event_id, _)) = self
            .counterfactual
            .read_timelines(|timelines| timelines.claim_of(timeline))
        else {
            return Ok(None);
        };
        let Some((consents, principal_id)) = self
            .authorization
            .as_deref()
            .and_then(GatewayAuthorization::principal_consents)
        else {
            return Ok(None);
        };
        let query = CounterfactualReadQueryV1 {
            claim_event_id,
            principal_id: Ulid::from_bytes(principal_id),
            actor: actor.inner(),
        };
        let state = self.counterfactual.clone();
        let record = self
            .counterfactual_command(move |host| own_claim(host, &state, query))
            .await
            .map_err(listing_failure)?;
        let Some(stop) = record
            .as_ref()
            .and_then(|record| stop_of(&consents, record))
        else {
            return Ok(record.map(|_| timeline));
        };
        let denial = self.pending_denial(Some(decision), refusal_of(stop));
        Err(ForkRefusalV1::Consent(denial))
    }

    /// Record and answer why a Fork is not listed; call it with no authority
    /// fence held.
    pub(crate) async fn answer_fork_refusal(&self, refusal: ForkRefusalV1) -> GatewayError {
        match refusal {
            ForkRefusalV1::Consent(denial) => self.record_refusal(denial).await,
            ForkRefusalV1::Failed(error) => error,
        }
    }

    /// Whether the permit's caller may project the counterfactual Fork
    /// `timeline`: [`Self::listed_fork`] admits it.
    ///
    /// # Errors
    /// Those of [`Self::listed_fork`].
    pub(crate) async fn projects_fork(
        &self,
        permit: &GatewayOperationPermitV1,
        timeline: TimelineId,
    ) -> Result<bool, ForkRefusalV1> {
        let Some(decision) = permit.decision() else {
            return Ok(false);
        };
        let listed = self
            .listed_fork(decision, decision.actor_entity_id(), timeline)
            .await?;
        Ok(listed.is_some())
    }

    /// The claim of the key once its exact retry is checked, or else the claim
    /// a fresh request commits.
    async fn claimed_or_admitted(
        &self,
        permit: GatewayOperationPermitV1,
        acting: &ActingV1,
        idempotency_key: &str,
        request: CommitRequestV1,
    ) -> Result<(GatewayOperationPermitV1, CommittedClaimV1), CounterfactualErrorV1> {
        let entity = request_entity(
            request.kind(),
            acting.principal_id,
            acting.actor.inner(),
            idempotency_key.as_bytes(),
        );
        let looked_up = request.clone();
        let state = self.counterfactual.clone();
        let found = self
            .counterfactual_command(move |host| {
                state
                    .commit_with(|ledger| {
                        lookup_claim(host, ledger, entity, &looked_up, Instant::now())
                    })
                    .map_err(CounterfactualErrorV1::from)
            })
            .await?;
        let Some(committed) = found else {
            return self
                .admit_counterfactual(permit, acting, entity, idempotency_key, request)
                .await;
        };
        // A command that failed may have stored the claim and woken nobody.
        self.counterfactual.wake_worker();
        let permit = self.claim_consents(permit, &committed.claim).await?;
        Ok((permit, committed))
    }

    /// `permit` again when the request has no measures or its actor may
    /// submit World actions on the parent Timeline; otherwise the permit is
    /// released and the denial recorded and answered.
    async fn measures_covered(
        &self,
        permit: GatewayOperationPermitV1,
        request: &CommitRequestV1,
    ) -> Result<GatewayOperationPermitV1, CounterfactualErrorV1> {
        let parent = TimelineId::from_ulid(request.parent_cut().timeline_id);
        if request.measures().is_empty()
            || permit.covers_world_actions(self.authorization.as_deref(), parent)
        {
            return Ok(permit);
        }
        Err(self
            .refuse_consent(permit, ConsentRefusalV1::MeasuresUncovered)
            .await)
    }

    /// Refuse a measure whose entity the parent has not observed at the cut.
    /// This is the last admission check, since it reads the parent's Events.
    async fn measures_observed(
        &self,
        request: &CommitRequestV1,
    ) -> Result<(), CounterfactualErrorV1> {
        let cut = request.parent_cut();
        let budgets = ProjectionBudgetsV1 {
            bytes: usize::MAX,
            time: self.counterfactual.measure_time,
            chunk_events: MAX_PROJECTION_CHUNK_EVENTS,
        };
        let unobserved = self
            .unobserved_measure(
                request.measures(),
                TimelineId::from_ulid(cut.timeline_id),
                Seq::from_u64(cut.seq),
                budgets,
            )
            .await
            .map_err(measure_read_refusal)?;
        unobserved.map_or(Ok(()), |index| {
            Err(CounterfactualErrorV1::Rejected(format!(
                "measure {index} names an entity with no world.body.v1 Event in the parent at \
                 the cut"
            )))
        })
    }

    /// Check a fresh request, decide its consents and commit it.
    async fn admit_counterfactual(
        &self,
        permit: GatewayOperationPermitV1,
        acting: &ActingV1,
        entity: EntityId,
        idempotency_key: &str,
        request: CommitRequestV1,
    ) -> Result<(GatewayOperationPermitV1, CommittedClaimV1), CounterfactualErrorV1> {
        let installed = self
            .gated_admission(request.profile_id().to_owned())
            .await
            .ok_or(CounterfactualErrorV1::IncompatibleProfile)?;
        let consents = self
            .authorization
            .as_deref()
            .and_then(GatewayAuthorization::principal_consents)
            .map(|(consents, _)| consents);
        let admission = AdmissionV1 {
            principal_id: acting.principal_id,
            actor: acting.actor,
            subject: consents.as_ref().map(GatewayConsentsV1::subject),
            entity,
            installed,
        };
        let admitted = self.checked_request(&admission, &request).await?;
        let (permit, consent_refs, consent_epoch) = self
            .consented(permit, consents.as_ref(), acting, &admitted)
            .await?;
        let command = CommitCommandV1 {
            requester: RequesterV1 {
                principal_id: acting.principal_id,
                actor: acting.actor.inner(),
                consent_epoch,
                consent_decision_digest: acting.decision_digest,
                consent_refs,
                idempotency_key: idempotency_key.as_bytes().to_vec(),
            },
            request,
            now: Instant::now(),
        };
        let committed = self.commit_counterfactual(admission, command).await;
        // The claim may be stored even when the command failed.
        self.counterfactual.wake_worker();
        let committed = committed?;
        // A claim another request committed first is an exact retry.
        let permit = if committed.retried {
            self.claim_consents(permit, &committed.claim).await?
        } else {
            permit
        };
        Ok((permit, committed))
    }

    /// Every admission check of a fresh request before its consents.
    async fn checked_request(
        &self,
        admission: &AdmissionV1,
        request: &CommitRequestV1,
    ) -> Result<AdmittedRequestV1, CounterfactualErrorV1> {
        let (checked, asked) = (admission.clone(), request.clone());
        let admitted = self
            .counterfactual_command(move |host| {
                admit_request(host, &checked, &asked).map_err(CounterfactualErrorV1::from)
            })
            .await?;
        self.measures_observed(request).await?;
        Ok(admitted)
    }

    /// `permit` with the consents of an admitted request; otherwise the permit
    /// is released and the denial recorded and answered.
    async fn consented(
        &self,
        permit: GatewayOperationPermitV1,
        consents: Option<&GatewayConsentsV1>,
        acting: &ActingV1,
        admitted: &AdmittedRequestV1,
    ) -> Result<(GatewayOperationPermitV1, ConsentRefsV1, u64), CounterfactualErrorV1> {
        let decided = consents.map_or(Err(ConsentRefusalV1::Invalid), |consents| {
            decide_consent(consents, acting.actor, acting.grant_seq, admitted)
        });
        match decided {
            Ok((refs, epoch)) => Ok((permit, refs, epoch)),
            Err(refusal) => Err(self.refuse_consent(permit, refusal).await),
        }
    }

    /// The admission inputs of `profile_id` and the one trust policy read that
    /// admits it, not yet bound to each other.
    ///
    /// Without inputs nothing is read. An error is a read that did not finish.
    pub(crate) async fn trusted_admission(
        &self,
        profile_id: String,
    ) -> Result<Option<(InstalledAdmissionV1, InstalledEpf1V1)>, JoinError> {
        let Some(inputs) = self.counterfactual.installed(&profile_id) else {
            return Ok(None);
        };
        let read = self.trusted_profile(profile_id).await?;
        Ok(read.map(|read| (inputs, read)))
    }

    /// What a fresh request of `profile_id` is admitted under, or `None` when
    /// the profile gate refuses it.
    ///
    /// Its trust policy is read once, after the checks that need no read.
    async fn gated_admission(&self, profile_id: String) -> Option<InstalledAdmissionV1> {
        let trusted = (self.world_composed() && self.registration_active())
            .then(|| self.trusted_admission(profile_id))?;
        trusted
            .await
            .ok()
            .flatten()
            .filter(|(_, (_, _, live_passed, ..))| *live_passed)
            .and_then(|(inputs, read)| bound_to_gate(inputs, read))
    }

    /// Commit the request on the store worker, under the host's ceilings.
    async fn commit_counterfactual(
        &self,
        admission: AdmissionV1,
        command: CommitCommandV1,
    ) -> Result<CommittedClaimV1, CounterfactualErrorV1> {
        let limits = CommitLimitsV1 {
            max_roots: self.limits.max_timelines,
            host_roots: self.store.host_timelines().roots(),
            actor_root_events: self.limits.max_events_per_timeline,
            requests_events: self.limits.max_events_per_timeline,
        };
        Box::pin(self.commit_keyed(admission, command, limits)).await
    }

    /// Give the actor a key if the commit appends, then commit.
    async fn commit_keyed(
        &self,
        admission: AdmissionV1,
        command: CommitCommandV1,
        limits: CommitLimitsV1,
    ) -> Result<CommittedClaimV1, CounterfactualErrorV1> {
        let state = self.counterfactual.clone();
        // The actor gets a person key only for a commit that appends, so a
        // retry or a refusal needs none.
        let appends = self
            .counterfactual_command(append_check(
                state.clone(),
                admission.clone(),
                command.clone(),
                limits.clone(),
            ))
            .await?;
        if appends {
            // The actor's results root is their own Timeline.
            self.assign_person_key(EntityId::from_ulid(command.requester.actor))
                .await
                .or(Err(CounterfactualErrorV1::Unavailable))?;
        }
        let committing = self.counterfactual_command(move |host| {
            state
                .commit_with(|ledger| commit_admitted(host, &admission, ledger, &limits, &command))
                .map_err(CounterfactualErrorV1::from)
        });
        self.telemetry.commit(committing).await
    }

    /// The claim of `claim_event_id` when the permit's caller may read it, with
    /// the query that reads it and the permit again.
    async fn readable_claim(
        &self,
        permit: GatewayOperationPermitV1,
        kind: CounterfactualKindV1,
        claim_event_id: Ulid,
    ) -> Result<(GatewayOperationPermitV1, CounterfactualReadQueryV1), CounterfactualErrorV1> {
        let acting = acting(&permit)?;
        let query = CounterfactualReadQueryV1 {
            claim_event_id,
            principal_id: Ulid::from_bytes(acting.principal_id),
            actor: acting.actor.inner(),
        };
        let state = self.counterfactual.clone();
        let record = self
            .counterfactual_command(move |host| {
                locate(host, &state, kind, query).map_err(CounterfactualErrorV1::from)
            })
            .await?;
        let permit = self.claim_consents(permit, &record).await?;
        Ok((permit, query))
    }

    /// `permit` again when both consents of the stored claim hold; otherwise
    /// the permit is released and the denial recorded and answered.
    pub(crate) async fn claim_consents(
        &self,
        permit: GatewayOperationPermitV1,
        record: &ClaimRecordV1,
    ) -> Result<GatewayOperationPermitV1, CounterfactualErrorV1> {
        let stop = self
            .authorization
            .as_deref()
            .and_then(GatewayAuthorization::principal_consents)
            .map_or(Some(ConsentStopV1::NotFound), |(consents, _)| {
                stop_of(&consents, record)
            });
        let Some(stop) = stop else {
            return Ok(permit);
        };
        Err(self.refuse_consent(permit, refusal_of(stop)).await)
    }

    /// How the pinned consents stop a Replay of `actor` under `consent_ref`;
    /// without consents it is not found.
    pub(crate) fn pinned_replay_stop(
        &self,
        actor: EntityId,
        consent_ref: EventId,
    ) -> Option<ConsentStopV1> {
        self.authorization
            .as_deref()
            .and_then(GatewayAuthorization::principal_consents)
            .map_or(Some(ConsentStopV1::NotFound), |(consents, _)| {
                replay_stop_of(&consents, actor, consent_ref)
            })
    }

    /// `permit` again without a `stop`; otherwise the permit is released and
    /// the denial recorded and answered.
    pub(crate) async fn unstopped(
        &self,
        permit: GatewayOperationPermitV1,
        stop: Option<ConsentStopV1>,
    ) -> Result<GatewayOperationPermitV1, CounterfactualErrorV1> {
        let Some(stop) = stop else {
            return Ok(permit);
        };
        Err(self.refuse_stopped(permit, stop).await)
    }

    /// Release `permit`, record the denial of a `stop` and answer it.
    pub(crate) async fn refuse_stopped(
        &self,
        permit: GatewayOperationPermitV1,
        stop: ConsentStopV1,
    ) -> CounterfactualErrorV1 {
        self.refuse_consent(permit, refusal_of(stop)).await
    }

    /// Release `permit`, record the refusal as denial evidence and answer it.
    async fn refuse_consent(
        &self,
        permit: GatewayOperationPermitV1,
        refusal: ConsentRefusalV1,
    ) -> CounterfactualErrorV1 {
        let denial = self.pending_denial(permit.decision(), refusal);
        drop(permit);
        refused_answer(refusal, self.record_refusal(denial).await)
    }

    /// The denial evidence of `refusal` under `decision`, ready to record.
    fn pending_denial(
        &self,
        decision: Option<&GatewayAuthorizationDecision>,
        refusal: ConsentRefusalV1,
    ) -> PendingRefusalV1 {
        let (outcome, error) = refusal.evidence();
        self.authorization
            .clone()
            .zip(decision.and_then(|decision| {
                GatewayAuthorization::deny_at_commit_fence(decision, outcome, Some(error))
            }))
    }

    /// Record `denial` and answer what it was recorded as.
    async fn record_refusal(&self, denial: PendingRefusalV1) -> GatewayError {
        let Some((authorization, pending)) = denial else {
            return GatewayError::AuthorizationEvidenceUnavailable;
        };
        let recorded = self.recorded_denial(&authorization, pending).await;
        drop(authorization);
        recorded
    }

    /// Run one counterfactual store operation on the store worker.
    async fn counterfactual_command<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut ErasureExecutionHostV1) -> Result<T, CounterfactualErrorV1>
            + Send
            + 'static,
    ) -> Result<T, CounterfactualErrorV1> {
        self.store
            .run_on_host(operation)
            .await
            .map_err(|error| CounterfactualErrorV1::from(GatewayError::from(error)))
            .and_then(|ran| ran.unwrap_or(Err(CounterfactualErrorV1::Unavailable)))
    }
}

/// The store command that tells whether committing the request would append,
/// without writing.
fn append_check(
    state: CounterfactualStateV1,
    admission: AdmissionV1,
    command: CommitCommandV1,
    limits: CommitLimitsV1,
) -> impl FnOnce(&mut ErasureExecutionHostV1) -> Result<bool, CounterfactualErrorV1> + Send + 'static
{
    move |host| {
        Ok(state.commit_with(|ledger| {
            commit_admitted_appends(host, &admission, ledger, &limits, &command)
        }))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;
