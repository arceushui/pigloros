//! The pure part of a commit: the claim key, the member plans and the content record.

use std::num::NonZeroU16;

use pos_conformance::counterfactual::plan::{
    CounterfactualPlanContractErrorV1, CounterfactualPlanV1,
};
use pos_conformance::counterfactual::InterventionContractErrorV1;
use pos_conformance::counterfactual::InterventionV1;
use pos_conformance::ReplayClaimV1;
use pos_core::EntityId;
use pos_runtime::counterfactual::request_plan::{
    derive_interventions_v1, derive_plan_v1, DerivationErrorV1, InterventionOriginV1,
    PlanBindingsV1, RequestedInterventionV1,
};
use ulid::Ulid;

use super::{internal, CommitErrorV1, RequesterV1};
use crate::executor::counterfactual::host_inputs::authority::PinnedAuthorityV1;
use crate::executor::counterfactual::records::{
    plan_id, replicate_ensemble_id, truncated, value_descriptors, ConsentRefsV1,
    CounterfactualKindV1, EnsembleContentV1, EnsemblePlanRecordV1, EnsembleRequestV1, ForkContentV1,
    ForkRequestV1, InterventionRequestV1, MeasureRequestV1, ParentCutV1, RecordErrorV1,
    RequestedClaimV1, RoomRevisionRefV1,
};
use crate::GatewayOperationV1;

const CLAIM_KEY_CONTEXT: &str = "PiglorOS Gateway CounterfactualRequest v1";

/// The entity of a claim key, equal for every retry with the same key.
#[must_use]
pub fn request_entity(
    kind: CounterfactualKindV1,
    principal_id: [u8; 16],
    actor: Ulid,
    idempotency_key: &[u8],
) -> EntityId {
    let tag: u8 = match kind {
        CounterfactualKindV1::Fork => 0x01,
        CounterfactualKindV1::Ensemble => 0x02,
    };
    keyed_entity(tag, principal_id, actor, idempotency_key)
}

/// The entity of the claim key whose resource kind is `tag`.
pub(super) fn keyed_entity(
    tag: u8,
    principal_id: [u8; 16],
    actor: Ulid,
    idempotency_key: &[u8],
) -> EntityId {
    let material = [
        &[tag][..],
        &principal_id,
        &actor.to_bytes(),
        idempotency_key,
    ]
    .concat();
    let key = blake3::derive_key(CLAIM_KEY_CONTEXT, &material);
    EntityId::from_ulid(Ulid::from_bytes(truncated(key)))
}

/// The identity every INT1 record of a claim binds.
///
/// The commit and every later plan rebuild must derive it here: the Principal
/// is its 26-character ULID text and the capability is the operation name.
#[must_use]
pub fn pinned_authority(
    kind: CounterfactualKindV1,
    principal_id: [u8; 16],
    consent_epoch: u64,
    consent_decision_digest: [u8; 32],
) -> PinnedAuthorityV1 {
    let operation = match kind {
        CounterfactualKindV1::Fork => GatewayOperationV1::CREATE_FORK,
        CounterfactualKindV1::Ensemble => GatewayOperationV1::CREATE_ENSEMBLE,
    };
    PinnedAuthorityV1 {
        principal_id: Ulid::from_bytes(principal_id).to_string(),
        capability: operation.name().to_owned(),
        consent_epoch,
        consent_decision_digest,
    }
}

/// The canonical request of a commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitRequestV1 {
    /// One Fork.
    Fork(ForkRequestV1),
    /// Two to sixteen Forks.
    Ensemble(EnsembleRequestV1),
}

impl CommitRequestV1 {
    /// Whether this is a Fork or an Ensemble.
    #[must_use]
    pub const fn kind(&self) -> CounterfactualKindV1 {
        match self {
            Self::Fork(_) => CounterfactualKindV1::Fork,
            Self::Ensemble(_) => CounterfactualKindV1::Ensemble,
        }
    }

    /// The Decision Preview of the request path.
    #[must_use]
    pub const fn preview_id(&self) -> Ulid {
        match self {
            Self::Fork(request) => request.preview_id,
            Self::Ensemble(request) => request.preview_id,
        }
    }

    /// The parent cut.
    #[must_use]
    pub const fn parent_cut(&self) -> &ParentCutV1 {
        match self {
            Self::Fork(request) => &request.parent_cut,
            Self::Ensemble(request) => &request.parent_cut,
        }
    }

    /// The measures of an Ensemble; a Fork has none.
    #[must_use]
    pub fn measures(&self) -> &[MeasureRequestV1] {
        match self {
            Self::Fork(_) => &[],
            Self::Ensemble(request) => &request.measures,
        }
    }

    /// The horizon in Ticks.
    #[must_use]
    pub const fn horizon_ticks(&self) -> u16 {
        match self {
            Self::Fork(request) => request.horizon_ticks,
            Self::Ensemble(request) => request.horizon_ticks,
        }
    }

    /// The execution profile identifier.
    #[must_use]
    pub fn profile_id(&self) -> &str {
        match self {
            Self::Fork(request) => &request.profile_id,
            Self::Ensemble(request) => &request.profile_id,
        }
    }

    /// The number of members.
    #[must_use]
    pub fn member_count(&self) -> u8 {
        match self {
            Self::Fork(_) => 1,
            Self::Ensemble(request) => u8::try_from(request.forks.len()).unwrap_or_default(),
        }
    }

    /// The digest that binds the whole request.
    ///
    /// # Errors
    /// A request outside its bounds or too large for one content record.
    pub fn request_digest(&self) -> Result<[u8; 32], RecordErrorV1> {
        match self {
            Self::Fork(request) => request.request_digest(),
            Self::Ensemble(request) => request.request_digest(),
        }
    }
}

/// What the host admitted for a request at the commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedInputsV1 {
    /// The plan bindings shared by the members.
    ///
    /// Its plan identifier and exogenous descriptors are replaced per member.
    pub bindings: PlanBindingsV1,
    /// The bound Scenario Room revision.
    pub room: RoomRevisionRefV1,
    /// The execution-mode profile digest read inside the commit.
    pub mode_profile_digest: [u8; 32],
    /// The raw digest of the installed EPF1.
    pub profile_digest: [u8; 32],
    /// The declared target schema of every Intervention, per member in request order.
    pub schema_ids: Vec<Vec<u32>>,
}

/// The request content record of a claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredContentV1 {
    /// The `FRC1` record.
    Fork(ForkContentV1),
    /// The `ERC1` record.
    Ensemble(EnsembleContentV1),
}

impl StoredContentV1 {
    /// Read the content record of a claim of `kind`.
    ///
    /// # Errors
    /// [`RecordErrorV1::Corrupt`].
    pub fn from_payload(kind: CounterfactualKindV1, payload: &[u8]) -> Result<Self, RecordErrorV1> {
        match kind {
            CounterfactualKindV1::Fork => ForkContentV1::from_payload(payload).map(Self::Fork),
            CounterfactualKindV1::Ensemble => {
                EnsembleContentV1::from_payload(payload).map(Self::Ensemble)
            }
        }
    }

    /// The canonical bytes of the record.
    ///
    /// # Errors
    /// The record is outside its bounds or too large.
    pub fn to_payload(&self) -> Result<Vec<u8>, RecordErrorV1> {
        match self {
            Self::Fork(content) => content.to_payload(),
            Self::Ensemble(content) => content.to_payload(),
        }
    }

    /// The digest of the request the record carries.
    #[must_use]
    pub const fn request_digest(&self) -> [u8; 32] {
        match self {
            Self::Fork(content) => content.request_digest,
            Self::Ensemble(content) => content.request_digest,
        }
    }
}

const fn requested_claim(claim: ReplayClaimV1) -> RequestedClaimV1 {
    match claim {
        ReplayClaimV1::Exact => RequestedClaimV1::Exact,
        ReplayClaimV1::ExactAuthoritativeWithRedactedViews => {
            RequestedClaimV1::ExactAuthoritativeWithRedactedViews
        }
        ReplayClaimV1::StructuralOnly => RequestedClaimV1::StructuralOnly,
        ReplayClaimV1::UnverifiableArtifactsMissing => {
            RequestedClaimV1::UnverifiableArtifactsMissing
        }
        ReplayClaimV1::IncompatibleProfile => RequestedClaimV1::IncompatibleProfile,
    }
}

/// The plan claim a stored requested claim stands for.
#[must_use]
pub(in crate::executor::counterfactual) const fn replay_claim_of(
    claim: RequestedClaimV1,
) -> ReplayClaimV1 {
    match claim {
        RequestedClaimV1::Exact => ReplayClaimV1::Exact,
        RequestedClaimV1::ExactAuthoritativeWithRedactedViews => {
            ReplayClaimV1::ExactAuthoritativeWithRedactedViews
        }
        RequestedClaimV1::StructuralOnly => ReplayClaimV1::StructuralOnly,
        RequestedClaimV1::UnverifiableArtifactsMissing => {
            ReplayClaimV1::UnverifiableArtifactsMissing
        }
        RequestedClaimV1::IncompatibleProfile => ReplayClaimV1::IncompatibleProfile,
    }
}

/// The plan horizon of a request horizon; a zero horizon, which the request
/// digest refuses, reads as one Tick.
#[must_use]
pub(in crate::executor::counterfactual) const fn horizon_of(horizon_ticks: u16) -> NonZeroU16 {
    NonZeroU16::MIN.saturating_add(horizon_ticks.saturating_sub(1))
}

/// Derives the member plans of one claim, at the commit and at every rebuild.
pub(in crate::executor::counterfactual) struct MemberPlanner<'a> {
    /// The room consent and the grant consent.
    pub(in crate::executor::counterfactual) consent_refs: &'a ConsentRefsV1,
    /// The identity every Intervention binds.
    pub(in crate::executor::counterfactual) pinned: PinnedAuthorityV1,
    /// The host inputs.
    pub(in crate::executor::counterfactual) inputs: &'a AdmittedInputsV1,
    /// The claim-key entity.
    pub(in crate::executor::counterfactual) entity: EntityId,
    /// The digest of the whole request.
    pub(in crate::executor::counterfactual) request_digest: [u8; 32],
    /// The horizon in Ticks.
    pub(in crate::executor::counterfactual) horizon: NonZeroU16,
}

impl MemberPlanner<'_> {
    fn origin(&self, member: u8) -> InterventionOriginV1 {
        InterventionOriginV1 {
            request_entity: self.entity,
            member,
            principal_id: self.pinned.principal_id.clone(),
            capability: self.pinned.capability.clone(),
            consent_epoch: self.pinned.consent_epoch,
            consent_decision_digest: self.pinned.consent_decision_digest,
            consent_refs: [self.consent_refs.room, self.consent_refs.grant],
        }
    }

    /// The INT1 Interventions of member `member`.
    pub(in crate::executor::counterfactual) fn interventions(
        &self,
        member: u8,
        requested: &[InterventionRequestV1],
        schemas: &[u32],
    ) -> Result<Vec<InterventionV1>, CommitErrorV1> {
        if requested.len() != schemas.len() {
            return Err(CommitErrorV1::Internal);
        }
        let resolved: Vec<_> = requested
            .iter()
            .zip(schemas)
            .map(|(item, schema)| resolved_intervention(item, *schema))
            .collect();
        derive_interventions_v1(&self.origin(member), &resolved).map_err(internal)
    }

    /// The plan of member `member` over its Interventions; a request or room
    /// cause is [`CommitErrorV1::Rejected`], a binding one `Internal`.
    pub(in crate::executor::counterfactual) fn plan(
        &self,
        member: u8,
        interventions: Vec<InterventionV1>,
    ) -> Result<CounterfactualPlanV1, CommitErrorV1> {
        let values: Vec<_> = interventions
            .iter()
            .map(|item| (item.value_digest, item.consent_decision_digest))
            .collect();
        let bindings = PlanBindingsV1 {
            plan_id: plan_id(self.entity.inner(), member),
            exogenous_descriptors: value_descriptors(&values, self.request_digest),
            ..self.inputs.bindings.clone()
        };
        let horizon_tick = bindings
            .parent_cut_tick
            .saturating_add(u64::from(self.horizon.get()));
        let past_horizon = interventions
            .iter()
            .any(|item| item.effective_tick > horizon_tick);
        derive_plan_v1(bindings, self.horizon, interventions)
            .map_err(|error| refusal(error, past_horizon))
    }

    /// The plan of member `member` with the Interventions `requested`.
    ///
    /// # Errors
    /// A member the host inputs do not cover, or a plan the request cannot derive.
    pub(in crate::executor::counterfactual) fn member_plan(
        &self,
        member: u8,
        requested: &[InterventionRequestV1],
    ) -> Result<CounterfactualPlanV1, CommitErrorV1> {
        self.inputs
            .schema_ids
            .get(usize::from(member))
            .ok_or(CommitErrorV1::Internal)
            .and_then(|schemas| self.interventions(member, requested, schemas))
            .and_then(|interventions| self.plan(member, interventions))
    }

    fn member_digest(
        &self,
        member: u8,
        requested: &[InterventionRequestV1],
    ) -> Result<[u8; 32], CommitErrorV1> {
        self.member_plan(member, requested)
            .map(|plan| plan.plan_digest)
    }

    const fn replay_claim(&self) -> RequestedClaimV1 {
        requested_claim(self.inputs.bindings.replay_claim)
    }

    fn fork_content(&self, request: &ForkRequestV1) -> Result<StoredContentV1, CommitErrorV1> {
        self.member_digest(0, &request.interventions)
            .map(|plan_digest| {
                StoredContentV1::Fork(ForkContentV1 {
                    request: request.clone(),
                    request_digest: self.request_digest,
                    plan_digest,
                    consent_epoch: self.pinned.consent_epoch,
                    consent_decision_digest: self.pinned.consent_decision_digest,
                    replay_claim: self.replay_claim(),
                })
            })
    }

    fn ensemble_content(
        &self,
        request: &EnsembleRequestV1,
    ) -> Result<StoredContentV1, CommitErrorV1> {
        let plan_digests = (0..)
            .zip(&request.forks)
            .map(|(member, fork)| self.member_digest(member, &fork.interventions))
            .collect::<Result<Vec<_>, _>>()?;
        let plan = EnsemblePlanRecordV1::launch(
            request,
            replicate_ensemble_id(self.entity.inner()),
            &plan_digests,
        );
        Ok(StoredContentV1::Ensemble(EnsembleContentV1 {
            request: request.clone(),
            request_digest: self.request_digest,
            ensemble_plan_digest: plan.digest(),
            plan,
            consent_epoch: self.pinned.consent_epoch,
            consent_decision_digest: self.pinned.consent_decision_digest,
            replay_claim: self.replay_claim(),
        }))
    }
}

/// Whether a plan error is one the request or the room revision causes.
///
/// `past_horizon` tells a Tick past the window apart from a host binding out
/// of bounds.
fn request_caused(error: CounterfactualPlanContractErrorV1, past_horizon: bool) -> bool {
    matches!(
        error,
        CounterfactualPlanContractErrorV1::InterventionBeforeCut
            | CounterfactualPlanContractErrorV1::Intervention(
                InterventionContractErrorV1::NonCanonicalOrder
                    | InterventionContractErrorV1::NonContiguousOrdinal
            )
    ) || (past_horizon && error == CounterfactualPlanContractErrorV1::FieldOutOfBounds)
}

/// A request or room cause is rejected; a host binding or identity fault is internal.
fn refusal(error: DerivationErrorV1, past_horizon: bool) -> CommitErrorV1 {
    match error {
        DerivationErrorV1::ReservedPolicyBit
        | DerivationErrorV1::SetNotPermitted
        | DerivationErrorV1::HorizonOverflow
        | DerivationErrorV1::HorizonBeyondRoom => CommitErrorV1::Rejected,
        DerivationErrorV1::Plan(plan) if request_caused(plan, past_horizon) => {
            CommitErrorV1::Rejected
        }
        DerivationErrorV1::InterventionIndex | DerivationErrorV1::Plan(_) => {
            CommitErrorV1::Internal
        }
    }
}

fn resolved_intervention(
    item: &InterventionRequestV1,
    target_schema_id: u32,
) -> RequestedInterventionV1 {
    RequestedInterventionV1 {
        effective_tick: item.effective_tick,
        ordinal: u32::from(item.ordinal),
        target_schema_id,
        target_entity_id: item.target_entity_id.to_string(),
        target_field: item.field.clone(),
        value_micro: item.value_micro,
        rationale: item.rationale.clone(),
    }
}

/// A field outside its bound is the request's fault; an oversized request stays a record error.
fn digest_refusal(error: RecordErrorV1) -> CommitErrorV1 {
    if error == RecordErrorV1::OutOfBounds {
        CommitErrorV1::Rejected
    } else {
        CommitErrorV1::Record(error)
    }
}

/// Build the content record of a fresh request from its member plans.
///
/// # Errors
/// A request outside its bounds, a plan the request cannot derive, or inputs
/// that do not cover every Intervention.
pub fn build_content(
    request: &CommitRequestV1,
    requester: &RequesterV1,
    inputs: &AdmittedInputsV1,
    entity: EntityId,
) -> Result<StoredContentV1, CommitErrorV1> {
    let request_digest = request.request_digest().map_err(digest_refusal)?;
    let planner = MemberPlanner {
        consent_refs: &requester.consent_refs,
        pinned: pinned_authority(
            request.kind(),
            requester.principal_id,
            requester.consent_epoch,
            requester.consent_decision_digest,
        ),
        inputs,
        entity,
        request_digest,
        horizon: horizon_of(request.horizon_ticks()),
    };
    match request {
        CommitRequestV1::Fork(fork) => planner.fork_content(fork),
        CommitRequestV1::Ensemble(ensemble) => planner.ensemble_content(ensemble),
    }
}
