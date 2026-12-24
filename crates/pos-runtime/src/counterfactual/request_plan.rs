//! The host-built plan, INT1 Interventions and Fork provenance of one
//! counterfactual Fork request.
//!
//! Every function is pure: it reads no store, clock or randomness, so the
//! admission that builds a plan and the worker that rebuilds it from the stored
//! request derive byte-identical values from the same inputs. A client never
//! supplies a plan, an Intervention ID, an authority field or a digest; it
//! supplies only the requested Interventions, and the host supplies every
//! other binding.

use std::num::NonZeroU16;

use pos_conformance::counterfactual::plan::{
    CounterfactualPlanContractErrorV1, CounterfactualPlanV1, FrozenArtifactDescriptorV1,
    PlanExecutionProfileRefV1, PlanTrustPolicyRefV1,
};
use pos_conformance::counterfactual::{InterventionOperationV1, InterventionV1};
use pos_conformance::{ReplayClaimV1, UnknownEdgePolicyV1};
use pos_core::{EntityId, EventId};
use ulid::Ulid;

use crate::community_plugin_host::cbor;
use crate::scenario_room::hex;

/// The rationale recorded for an Intervention that carries none.
pub const DEFAULT_RATIONALE_V1: &str = "gateway-intervention";
/// The `intervention_policy` bit that permits the `set` operation.
pub const POLICY_SET_BIT_V1: u8 = 0b0000_0001;
/// The `intervention_policy` bits no operation is assigned to.
pub const POLICY_RESERVED_BITS_V1: u8 = 0b1111_1110;

const INTERVENTION_ID_CONTEXT: &str = "PiglorOS Gateway InterventionId v1";
const VALUE_DOMAIN: &[u8] = b"PiglorOS.GatewayInterventionValue.v1\0";
const INTERVENTION_PROVENANCE_DOMAIN: &[u8] = b"PiglorOS.GatewayInterventionProvenance.v1\0";
const FORK_PROVENANCE_DOMAIN: &[u8] = b"PiglorOS.GatewayForkProvenance.v1\0";
const CBOR_NEGATIVE_MAJOR: u8 = 1 << 5;
const CBOR_ARGUMENT_MASK: u8 = 0b0001_1111;

/// Why a request plan cannot be derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DerivationErrorV1 {
    /// The room revision has a reserved `intervention_policy` bit set.
    #[error("the room revision sets a reserved intervention policy bit")]
    ReservedPolicyBit,
    /// The request has Interventions and the room revision does not permit `set`.
    #[error("the room revision does not permit the set operation")]
    SetNotPermitted,
    /// An Intervention index does not fit the 16-bit identity field.
    #[error("an intervention index does not fit 16 bits")]
    InterventionIndex,
    /// The horizon Tick does not fit a 64-bit Tick.
    #[error("the horizon tick overflows")]
    HorizonOverflow,
    /// The horizon Tick lies beyond the room's `max_ticks`.
    #[error("the horizon tick lies beyond the room's maximum")]
    HorizonBeyondRoom,
    /// The assembled plan is not a valid CFP1 record.
    #[error("the derived plan is not a valid counterfactual plan")]
    Plan(#[source] CounterfactualPlanContractErrorV1),
}

/// One Intervention as the client requested it, with the schema the host resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestedInterventionV1 {
    /// Tick Boundary from which the assignment is effective.
    pub effective_tick: u64,
    /// Zero-based ordinal within the effective Tick.
    pub ordinal: u32,
    /// Schema ID the registered Driver declares for the target field.
    pub target_schema_id: u32,
    /// Entity ID of the intervened target.
    pub target_entity_id: String,
    /// Field of the target entity.
    pub target_field: String,
    /// Assigned value in integer micro-units.
    pub value_micro: i64,
    /// Optional rationale; the default text is recorded when absent.
    pub rationale: Option<String>,
}

/// The host-known origin and authority shared by every Intervention of one member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterventionOriginV1 {
    /// The claim-key entity of the request, known before any append and equal across retries.
    pub request_entity: EntityId,
    /// The member ordinal, 0 for a single Fork.
    pub member: u8,
    /// The acting Principal.
    pub principal_id: String,
    /// The capability the operation's grant names.
    pub capability: String,
    /// The consent Timeline position at which the admission decision was pinned.
    pub consent_epoch: u64,
    /// The digest of the admission decision.
    pub consent_decision_digest: [u8; 32],
    /// The room consent and the grant consent, in that order.
    pub consent_refs: [Ulid; 2],
}

/// The host-read values the plan binds besides the Interventions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanBindingsV1 {
    /// Plan identifier.
    pub plan_id: [u8; 16],
    /// Scenario Room identifier.
    pub room_id: String,
    /// The room revision's descriptor hash.
    pub room_digest: [u8; 32],
    /// The room revision's `max_ticks`.
    pub room_max_ticks: u32,
    /// The room revision's `intervention_policy`.
    pub intervention_policy: u8,
    /// Timeline identifier of the parent.
    pub parent_timeline_id: [u8; 16],
    /// Parent logical-head sequence number at the cut.
    pub parent_cut_seq: u64,
    /// Last parent Tick inherited through the cut.
    pub parent_cut_tick: u64,
    /// Digest of the parent cut.
    pub parent_cut_digest: [u8; 32],
    /// Digest of the dependency-classification bundle.
    pub classification_bundle_digest: [u8; 32],
    /// How recomputation treats an unresolvable dependency edge.
    pub unknown_edge_policy: UnknownEdgePolicyV1,
    /// The installed EPF1 identity.
    pub execution_profile: PlanExecutionProfileRefV1,
    /// The Gateway's TPS1 identity.
    pub trust_policy: PlanTrustPolicyRefV1,
    /// Digest of the pinned Plugin composition.
    pub plugin_composition_digest: [u8; 32],
    /// Digest of the pinned scheduler and Driver order.
    pub scheduler_digest: [u8; 32],
    /// Digest of the pinned numeric profile.
    pub numeric_profile_digest: [u8; 32],
    /// Digest of the deterministic budgets.
    pub budget_digest: [u8; 32],
    /// Digest of the failure policy.
    pub failure_policy_digest: [u8; 32],
    /// The host-evaluated requested claim.
    pub replay_claim: ReplayClaimV1,
    /// Strictly ordered `ExogenousFrozen` descriptors.
    pub exogenous_descriptors: Vec<FrozenArtifactDescriptorV1>,
    /// Strictly ordered `FixedPolicy` descriptors.
    pub fixed_policy_descriptors: Vec<FrozenArtifactDescriptorV1>,
}

/// The five values of the Fork provenance record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkProvenanceRecordV1 {
    /// The room revision's descriptor hash.
    pub descriptor_hash: [u8; 32],
    /// Sequence number of the parent logical head at the post-fold cut.
    pub parent_logical_head_seq: u64,
    /// Digest of the parent logical head at the post-fold cut.
    pub parent_logical_head_digest: [u8; 32],
    /// Sequence number of the Tick boundary.
    pub tick_boundary_seq: u64,
    /// The room revision's scheduler seed.
    pub scheduler_seed: [u8; 32],
    /// The room revision's Plugin composition hash.
    pub plugin_composition_hash: [u8; 32],
}

impl ForkProvenanceRecordV1 {
    /// The record of a plan, from the plan's cut and room digests and the room's own values.
    #[must_use]
    pub const fn derive(
        plan: &CounterfactualPlanV1,
        scheduler_seed: [u8; 32],
        plugin_composition_hash: [u8; 32],
    ) -> Self {
        Self {
            descriptor_hash: plan.room_digest,
            parent_logical_head_seq: plan.parent_cut_seq,
            parent_logical_head_digest: plan.parent_cut_digest,
            tick_boundary_seq: plan.parent_cut_seq,
            scheduler_seed,
            plugin_composition_hash,
        }
    }

    /// The digest a Fork reports as its provenance.
    ///
    /// The hashed bytes are the domain, then one flat canonical CBOR array of nine
    /// items in this order: the descriptor hash, the parent logical head sequence,
    /// the parent logical head digest, the Tick boundary sequence, the scheduler
    /// seed, the Plugin composition hash, the correlation ID, the plan digest and
    /// the claim Event ID. Sequences are unsigned integers, digests, the seed and
    /// the correlation ID are lowercase hex text, and the claim Event ID is its
    /// ULID text.
    #[must_use]
    pub fn digest(
        &self,
        correlation_id: &[u8; 16],
        plan_digest: &[u8; 32],
        claim_event_id: EventId,
    ) -> [u8; 32] {
        let mut out = FORK_PROVENANCE_DOMAIN.to_vec();
        cbor::array(&mut out, 9);
        cbor::text(&mut out, &hex(&self.descriptor_hash));
        cbor::unsigned(&mut out, self.parent_logical_head_seq);
        cbor::text(&mut out, &hex(&self.parent_logical_head_digest));
        cbor::unsigned(&mut out, self.tick_boundary_seq);
        cbor::text(&mut out, &hex(&self.scheduler_seed));
        cbor::text(&mut out, &hex(&self.plugin_composition_hash));
        cbor::text(&mut out, &hex(correlation_id));
        cbor::text(&mut out, &hex(plan_digest));
        cbor::text(&mut out, &claim_event_id.to_string());
        *blake3::hash(&out).as_bytes()
    }
}

/// The canonical CBOR bytes of an Intervention value, as the content Event carries them.
#[must_use]
pub fn intervention_value_cbor_v1(value_micro: i64) -> Vec<u8> {
    let argument = (value_micro ^ (value_micro >> 63)).cast_unsigned();
    let major = u8::from(value_micro < 0) * CBOR_NEGATIVE_MAJOR;
    let mut out = Vec::new();
    cbor::unsigned(&mut out, argument);
    out.first_mut()
        .into_iter()
        .for_each(|head| *head = head.wrapping_add(major));
    out
}

/// The value behind the canonical CBOR bytes of an Intervention value.
///
/// Returns `None` for any bytes that [`intervention_value_cbor_v1`] does not
/// produce, including non-canonical heads and trailing bytes.
#[must_use]
pub fn intervention_value_micro_from_cbor_v1(bytes: &[u8]) -> Option<i64> {
    let (&head, tail) = bytes.split_first()?;
    let mut argument = [0; 8];
    argument[7] = head & CBOR_ARGUMENT_MASK;
    let start = argument.len().checked_sub(tail.len())?;
    argument[start..].copy_from_slice(tail);
    let magnitude = i64::try_from(u64::from_be_bytes(argument)).ok()?;
    let value = if head & CBOR_NEGATIVE_MAJOR == 0 {
        magnitude
    } else {
        !magnitude
    };
    (intervention_value_cbor_v1(value) == bytes).then_some(value)
}

/// The digest INT1 records for an Intervention value.
#[must_use]
pub fn intervention_value_digest_v1(value_micro: i64) -> [u8; 32] {
    intervention_value_digest_of_bytes_v1(&intervention_value_cbor_v1(value_micro))
}

/// The digest INT1 records for the canonical bytes of an Intervention value.
///
/// The bytes are hashed as given; this does not check that they are canonical.
#[must_use]
pub fn intervention_value_digest_of_bytes_v1(value_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(VALUE_DOMAIN);
    hasher.update(value_bytes);
    *hasher.finalize().as_bytes()
}

/// Derive the INT1 Interventions of one member, in request order.
///
/// # Errors
/// [`DerivationErrorV1::InterventionIndex`] when the request holds more than
/// 65,536 Interventions.
pub fn derive_interventions_v1(
    origin: &InterventionOriginV1,
    requested: &[RequestedInterventionV1],
) -> Result<Vec<InterventionV1>, DerivationErrorV1> {
    requested
        .iter()
        .enumerate()
        .map(|(index, item)| intervention_of(origin, index, item))
        .collect()
}

/// Derive the sealed CFP1 plan of one Fork.
///
/// # Errors
/// A [`DerivationErrorV1`] when the room revision refuses Interventions, the
/// horizon lies beyond the room, or the assembled plan is not a valid CFP1
/// record (an Intervention outside the Tick window, an invalid Intervention,
/// or no Intervention at all).
pub fn derive_plan_v1(
    bindings: PlanBindingsV1,
    horizon_ticks: NonZeroU16,
    interventions: Vec<InterventionV1>,
) -> Result<CounterfactualPlanV1, DerivationErrorV1> {
    check_intervention_policy(bindings.intervention_policy, interventions.len())?;
    let (first_tick, horizon_tick) = tick_window(
        bindings.parent_cut_tick,
        horizon_ticks,
        bindings.room_max_ticks,
    )?;
    let mut plan = CounterfactualPlanV1 {
        plan_id: bindings.plan_id,
        room_id: bindings.room_id,
        room_digest: bindings.room_digest,
        parent_timeline_id: bindings.parent_timeline_id,
        parent_cut_seq: bindings.parent_cut_seq,
        parent_cut_tick: bindings.parent_cut_tick,
        parent_cut_digest: bindings.parent_cut_digest,
        first_tick,
        horizon_tick,
        interventions,
        exogenous_descriptors: bindings.exogenous_descriptors,
        fixed_policy_descriptors: bindings.fixed_policy_descriptors,
        classification_bundle_digest: bindings.classification_bundle_digest,
        unknown_edge_policy: bindings.unknown_edge_policy,
        execution_profile: bindings.execution_profile,
        trust_policy: bindings.trust_policy,
        plugin_composition_digest: bindings.plugin_composition_digest,
        scheduler_digest: bindings.scheduler_digest,
        numeric_profile_digest: bindings.numeric_profile_digest,
        budget_digest: bindings.budget_digest,
        failure_policy_digest: bindings.failure_policy_digest,
        replay_claim: bindings.replay_claim,
        previous_plan_digest: None,
        plan_digest: [0; 32],
    };
    plan.digest()
        .and_then(|digest| {
            plan.plan_digest = digest;
            plan.validate()
        })
        .map(|()| plan)
        .map_err(DerivationErrorV1::Plan)
}

const fn check_intervention_policy(
    policy: u8,
    interventions: usize,
) -> Result<(), DerivationErrorV1> {
    if policy & POLICY_RESERVED_BITS_V1 != 0 {
        Err(DerivationErrorV1::ReservedPolicyBit)
    } else if interventions > 0 && policy & POLICY_SET_BIT_V1 == 0 {
        Err(DerivationErrorV1::SetNotPermitted)
    } else {
        Ok(())
    }
}

fn tick_window(
    cut_tick: u64,
    horizon_ticks: NonZeroU16,
    room_max_ticks: u32,
) -> Result<(u64, u64), DerivationErrorV1> {
    cut_tick
        .checked_add(u64::from(horizon_ticks.get()))
        .ok_or(DerivationErrorV1::HorizonOverflow)
        .and_then(|horizon_tick| {
            if horizon_tick > u64::from(room_max_ticks) {
                Err(DerivationErrorV1::HorizonBeyondRoom)
            } else {
                Ok((cut_tick.saturating_add(1), horizon_tick))
            }
        })
}

fn intervention_of(
    origin: &InterventionOriginV1,
    index: usize,
    item: &RequestedInterventionV1,
) -> Result<InterventionV1, DerivationErrorV1> {
    let index = identity_index(index)?;
    let rationale = item.rationale.as_deref().unwrap_or(DEFAULT_RATIONALE_V1);
    Ok(InterventionV1 {
        intervention_id: intervention_id(origin.request_entity, origin.member, index),
        target_schema_id: item.target_schema_id,
        target_entity_id: item.target_entity_id.clone(),
        target_field: item.target_field.clone(),
        operation: InterventionOperationV1::AssignValue,
        value_digest: intervention_value_digest_v1(item.value_micro),
        effective_tick: item.effective_tick,
        ordinal: item.ordinal,
        principal_id: origin.principal_id.clone(),
        capability: origin.capability.clone(),
        consent_epoch: origin.consent_epoch,
        consent_decision_digest: origin.consent_decision_digest,
        rationale: rationale.to_owned(),
        provenance_digest: intervention_provenance_digest(origin, index),
    })
}

fn identity_index(index: usize) -> Result<u16, DerivationErrorV1> {
    u16::try_from(index).map_err(|_| DerivationErrorV1::InterventionIndex)
}

fn intervention_id(request_entity: EntityId, member: u8, index: u16) -> [u8; 16] {
    let mut material = request_entity.inner().to_bytes().to_vec();
    material.push(member);
    material.extend_from_slice(&index.to_be_bytes());
    let key = blake3::derive_key(INTERVENTION_ID_CONTEXT, &material);
    std::array::from_fn(|position| key[position])
}

fn intervention_provenance_digest(origin: &InterventionOriginV1, index: u16) -> [u8; 32] {
    let mut out = INTERVENTION_PROVENANCE_DOMAIN.to_vec();
    cbor::array(&mut out, 6);
    cbor::text(&mut out, &origin.request_entity.to_string());
    cbor::unsigned(&mut out, u64::from(origin.member));
    cbor::unsigned(&mut out, u64::from(index));
    cbor::text(&mut out, &origin.principal_id);
    cbor::text(&mut out, &origin.capability);
    cbor::array(&mut out, origin.consent_refs.len());
    origin
        .consent_refs
        .iter()
        .for_each(|reference| cbor::text(&mut out, &reference.to_string()));
    *blake3::hash(&out).as_bytes()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
