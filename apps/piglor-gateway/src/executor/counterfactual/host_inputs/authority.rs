//! The Intervention authority decision shared by the synchronous admission
//! check and the worker.

use std::collections::BTreeSet;

use pos_conformance::counterfactual::{InterventionOperationV1, InterventionV1};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualInterventionAuthorityV1, InterventionDecisionV1,
};

/// The Principal, capability and consent decision pinned at admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinnedAuthorityV1 {
    /// The acting Principal.
    pub principal_id: String,
    /// The capability the operation's grant exercises.
    pub capability: String,
    /// The consent Timeline position the decision was pinned at.
    pub consent_epoch: u64,
    /// The digest of the pinned consent decision.
    pub consent_decision_digest: [u8; 32],
}

/// The Scenario Room revision scope an Intervention must fall inside.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RoomScopeV1 {
    participants: BTreeSet<String>,
    allows_set: bool,
}

impl RoomScopeV1 {
    /// Bind the participant entity IDs of the room revision and whether its
    /// `intervention_policy` permits `set` (bit 0).
    #[must_use]
    pub fn new(participants: impl IntoIterator<Item = String>, allows_set: bool) -> Self {
        Self {
            participants: participants.into_iter().collect(),
            allows_set,
        }
    }

    fn admits(&self, intervention: &InterventionV1) -> bool {
        self.allows_set && self.participants.contains(&intervention.target_entity_id)
    }
}

/// The `(schema ID, field)` targets a registered Driver declares.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeclaredTargetsV1 {
    targets: BTreeSet<(u32, String)>,
}

impl DeclaredTargetsV1 {
    /// Collect the declared targets.
    #[must_use]
    pub fn new(targets: impl IntoIterator<Item = (u32, String)>) -> Self {
        Self {
            targets: targets.into_iter().collect(),
        }
    }

    fn declares(&self, intervention: &InterventionV1) -> bool {
        self.targets
            .range((intervention.target_schema_id, String::new())..)
            .take_while(|(schema, _)| *schema == intervention.target_schema_id)
            .any(|(_, field)| *field == intervention.target_field)
    }
}

impl PinnedAuthorityV1 {
    fn authorizes(&self, intervention: &InterventionV1) -> bool {
        intervention.principal_id == self.principal_id && intervention.capability == self.capability
    }

    fn binds_consent(&self, intervention: &InterventionV1) -> bool {
        intervention.consent_epoch == self.consent_epoch
            && intervention.consent_decision_digest == self.consent_decision_digest
    }
}

/// Whether the target and shape of `intervention` may be intervened on.
///
/// It needs no consent state, so the synchronous admission check can run it
/// before the consent decision is pinned. It requires the `AssignValue`
/// operation, a room whose policy permits `set`, a target entity that
/// participates in the room revision, and a `(schema, field)` that a Driver
/// declares; consent, capability, trust, erasure, Timeline identity and audit
/// state are never declared.
///
/// It deliberately does not check the reserved `intervention_policy` bits 1 to
/// 7, which are a room-level refusal made for the whole request.
#[must_use]
pub fn target_is_intervenable(
    scope: &RoomScopeV1,
    targets: &DeclaredTargetsV1,
    intervention: &InterventionV1,
) -> bool {
    intervention.operation == InterventionOperationV1::AssignValue
        && scope.admits(intervention)
        && targets.declares(intervention)
}

/// Decide one Intervention against the pinned authority and its target.
///
/// The precedence is Principal and capability, then consent, then
/// [`target_is_intervenable`]. Like it, this does not check the reserved room
/// policy bits.
#[must_use]
pub fn decide_intervention(
    pinned: &PinnedAuthorityV1,
    scope: &RoomScopeV1,
    targets: &DeclaredTargetsV1,
    intervention: &InterventionV1,
) -> InterventionDecisionV1 {
    if !pinned.authorizes(intervention) {
        InterventionDecisionV1::Unauthorized
    } else if !pinned.binds_consent(intervention) {
        InterventionDecisionV1::ConsentInvalid
    } else if !target_is_intervenable(scope, targets, intervention) {
        InterventionDecisionV1::TargetNotIntervenable
    } else {
        InterventionDecisionV1::Authorized
    }
}

/// The authority a coordinator consults for every Intervention of a plan.
#[derive(Clone, Copy, Debug)]
pub struct GatewayInterventionAuthorityV1<'a> {
    pinned: &'a PinnedAuthorityV1,
    scope: &'a RoomScopeV1,
    targets: &'a DeclaredTargetsV1,
}

impl<'a> GatewayInterventionAuthorityV1<'a> {
    /// Bind the pinned authority, the room scope and the declared targets.
    #[must_use]
    pub const fn new(
        pinned: &'a PinnedAuthorityV1,
        scope: &'a RoomScopeV1,
        targets: &'a DeclaredTargetsV1,
    ) -> Self {
        Self {
            pinned,
            scope,
            targets,
        }
    }
}

impl CounterfactualInterventionAuthorityV1 for GatewayInterventionAuthorityV1<'_> {
    fn decide(&self, intervention: &InterventionV1) -> InterventionDecisionV1 {
        decide_intervention(self.pinned, self.scope, self.targets, intervention)
    }
}
