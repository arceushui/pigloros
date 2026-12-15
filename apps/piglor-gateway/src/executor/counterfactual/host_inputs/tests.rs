use pos_conformance::counterfactual::{
    plan::FrozenArtifactDescriptorV1, InterventionOperationV1, InterventionV1,
};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualFrozenArtifactsV1, CounterfactualInterventionAuthorityV1,
    FrozenArtifactAvailabilityV1, InterventionDecisionV1,
};

use super::authority::{
    decide_intervention, DeclaredTargetsV1, GatewayInterventionAuthorityV1, PinnedAuthorityV1,
};
use super::frozen::{
    intervention_value_digest, GatewayFrozenArtifactsV1, INTERVENTION_VALUE_SCHEMA_ID,
};

const VALUE: &[u8] = &[0x1a, 0x00, 0x0f, 0x42, 0x40];

fn descriptor(schema_id: u32, artifact_digest: [u8; 32]) -> FrozenArtifactDescriptorV1 {
    FrozenArtifactDescriptorV1 {
        schema_id,
        artifact_digest,
        authorization_digest: [2; 32],
        provenance_digest: [3; 32],
    }
}

fn pinned() -> PinnedAuthorityV1 {
    PinnedAuthorityV1 {
        principal_id: "principal".to_owned(),
        capability: "forks.create".to_owned(),
        consent_epoch: 7,
        consent_decision_digest: [9; 32],
    }
}

fn targets() -> DeclaredTargetsV1 {
    DeclaredTargetsV1::new([(5, "mood".to_owned()), (6, "tone".to_owned())])
}

fn intervention() -> InterventionV1 {
    InterventionV1 {
        intervention_id: [1; 16],
        target_schema_id: 5,
        target_entity_id: "entity".to_owned(),
        target_field: "mood".to_owned(),
        operation: InterventionOperationV1::AssignValue,
        value_digest: [4; 32],
        effective_tick: 3,
        ordinal: 0,
        principal_id: "principal".to_owned(),
        capability: "forks.create".to_owned(),
        consent_epoch: 7,
        consent_decision_digest: [9; 32],
        rationale: "gateway-intervention".to_owned(),
        provenance_digest: [5; 32],
    }
}

fn decide(intervention: &InterventionV1) -> InterventionDecisionV1 {
    decide_intervention(&pinned(), &targets(), intervention)
}

#[test]
fn value_digest_is_the_domain_separated_blake3() {
    let mut input = b"PiglorOS.GatewayInterventionValue.v1\0".to_vec();
    input.extend_from_slice(VALUE);
    assert_eq!(
        intervention_value_digest(VALUE),
        *blake3::hash(&input).as_bytes()
    );
}

#[test]
fn reserved_schema_id_is_fixed() {
    assert_eq!(INTERVENTION_VALUE_SCHEMA_ID, 0x4749_5631);
}

#[test]
fn held_value_is_present() {
    let frozen = GatewayFrozenArtifactsV1::from_values([&[0_u8][..], VALUE]);
    let held = descriptor(
        INTERVENTION_VALUE_SCHEMA_ID,
        intervention_value_digest(VALUE),
    );
    assert_eq!(
        frozen.availability(&held),
        FrozenArtifactAvailabilityV1::Present
    );
}

#[test]
fn unknown_digest_is_missing() {
    let frozen = GatewayFrozenArtifactsV1::from_values([VALUE]);
    assert_eq!(
        frozen.availability(&descriptor(INTERVENTION_VALUE_SCHEMA_ID, [0xee; 32])),
        FrozenArtifactAvailabilityV1::Missing
    );
}

#[test]
fn other_schema_is_missing() {
    let frozen = GatewayFrozenArtifactsV1::from_values([VALUE]);
    let other = descriptor(1, intervention_value_digest(VALUE));
    assert_eq!(
        frozen.availability(&other),
        FrozenArtifactAvailabilityV1::Missing
    );
}

#[test]
fn empty_claim_holds_nothing() {
    let frozen = GatewayFrozenArtifactsV1::from_values([]);
    let held = descriptor(
        INTERVENTION_VALUE_SCHEMA_ID,
        intervention_value_digest(VALUE),
    );
    assert_eq!(
        frozen.availability(&held),
        FrozenArtifactAvailabilityV1::Missing
    );
}

#[test]
fn matching_intervention_is_authorized() {
    assert_eq!(decide(&intervention()), InterventionDecisionV1::Authorized);
}

#[test]
fn second_declared_target_is_authorized() {
    let mut other = intervention();
    other.target_schema_id = 6;
    other.target_field = "tone".to_owned();
    assert_eq!(decide(&other), InterventionDecisionV1::Authorized);
}

#[test]
fn wrong_principal_is_unauthorized() {
    let mut other = intervention();
    other.principal_id = "someone".to_owned();
    assert_eq!(decide(&other), InterventionDecisionV1::Unauthorized);
}

#[test]
fn wrong_capability_is_unauthorized() {
    let mut other = intervention();
    other.capability = "other".to_owned();
    assert_eq!(decide(&other), InterventionDecisionV1::Unauthorized);
}

#[test]
fn wrong_consent_epoch_is_consent_invalid() {
    let mut other = intervention();
    other.consent_epoch = 8;
    assert_eq!(decide(&other), InterventionDecisionV1::ConsentInvalid);
}

#[test]
fn wrong_consent_digest_is_consent_invalid() {
    let mut other = intervention();
    other.consent_decision_digest = [8; 32];
    assert_eq!(decide(&other), InterventionDecisionV1::ConsentInvalid);
}

#[test]
fn undeclared_field_is_not_intervenable() {
    let mut other = intervention();
    other.target_field = "consent".to_owned();
    assert_eq!(
        decide(&other),
        InterventionDecisionV1::TargetNotIntervenable
    );
}

#[test]
fn undeclared_schema_is_not_intervenable() {
    let mut other = intervention();
    other.target_schema_id = 99;
    assert_eq!(
        decide(&other),
        InterventionDecisionV1::TargetNotIntervenable
    );
}

#[test]
fn authority_refusal_precedes_consent_and_target() {
    let mut other = intervention();
    other.principal_id = "someone".to_owned();
    other.consent_epoch = 8;
    other.target_field = "consent".to_owned();
    assert_eq!(decide(&other), InterventionDecisionV1::Unauthorized);
}

#[test]
fn consent_refusal_precedes_target() {
    let mut other = intervention();
    other.consent_epoch = 8;
    other.target_field = "consent".to_owned();
    assert_eq!(decide(&other), InterventionDecisionV1::ConsentInvalid);
}

#[test]
fn trait_object_matches_the_shared_function() {
    let (pinned, targets) = (pinned(), DeclaredTargetsV1::default());
    let authority = GatewayInterventionAuthorityV1::new(&pinned, &targets);
    assert_eq!(
        authority.decide(&intervention()),
        InterventionDecisionV1::TargetNotIntervenable
    );
    let targets = self::targets();
    let authority = GatewayInterventionAuthorityV1::new(&pinned, &targets);
    assert_eq!(
        authority.decide(&intervention()),
        InterventionDecisionV1::Authorized
    );
}
