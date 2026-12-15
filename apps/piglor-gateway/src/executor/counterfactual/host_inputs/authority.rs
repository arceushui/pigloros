//! The Intervention authority decision shared by the synchronous admission
//! check and the worker.

use std::collections::BTreeSet;

use pos_conformance::counterfactual::InterventionV1;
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
        self.targets.contains(&(
            intervention.target_schema_id,
            intervention.target_field.clone(),
        ))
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

/// Decide one Intervention against the pinned authority and declared targets.
///
/// A target no Driver declares, which includes consent, capability, trust,
/// erasure, Timeline identity and audit state, is not intervenable.
#[must_use]
pub fn decide_intervention(
    pinned: &PinnedAuthorityV1,
    targets: &DeclaredTargetsV1,
    intervention: &InterventionV1,
) -> InterventionDecisionV1 {
    if !pinned.authorizes(intervention) {
        InterventionDecisionV1::Unauthorized
    } else if !pinned.binds_consent(intervention) {
        InterventionDecisionV1::ConsentInvalid
    } else if !targets.declares(intervention) {
        InterventionDecisionV1::TargetNotIntervenable
    } else {
        InterventionDecisionV1::Authorized
    }
}

/// The authority a coordinator consults for every Intervention of a plan.
#[derive(Clone, Copy, Debug)]
pub struct GatewayInterventionAuthorityV1<'a> {
    pinned: &'a PinnedAuthorityV1,
    targets: &'a DeclaredTargetsV1,
}

impl<'a> GatewayInterventionAuthorityV1<'a> {
    /// Bind the pinned authority and the declared targets.
    #[must_use]
    pub const fn new(pinned: &'a PinnedAuthorityV1, targets: &'a DeclaredTargetsV1) -> Self {
        Self { pinned, targets }
    }
}

impl CounterfactualInterventionAuthorityV1 for GatewayInterventionAuthorityV1<'_> {
    fn decide(&self, intervention: &InterventionV1) -> InterventionDecisionV1 {
        decide_intervention(self.pinned, self.targets, intervention)
    }
}
