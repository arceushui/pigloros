//! The derivation seam. Every expected value below comes from an independent
//! Python encoding (a hand-written deterministic CBOR encoder and the
//! reference BLAKE3), never from the code under test.

use std::error::Error;

use pos_conformance::counterfactual::{
    validate_plan_interventions_v1, InterventionContractErrorV1,
};

use super::*;
use crate::scenario_room::hex;

type TestResult = Result<(), Box<dyn Error>>;

const SAFE_MAX: i64 = 9_007_199_254_740_991;

const PLAN_DIGEST: &str = "5a9fad8e7a03cc72dea7846ba328fcb689bd650371e279332d86178a65a39625";
const FORK_PROVENANCE: &str = "96df3075ae742c1fb4c4f070e5a1233d459793d7179f0c576ca3eefdc573ce95";
const INT1_0: &str = concat!(
    "9064494e543101500b6de278e96ac2042dcb5be4a8b90ae107781a3031485a5a",
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a426570726963650058208f71",
    "3857c6a8281ded0f9adaa4a2f5f23fe9f9d8581f70e8ca7f1569087f87de0500",
    "6b7072696e636970616c2d376b666f726b2e637265617465182a582077777777",
    "7777777777777777777777777777777777777777777777777777777774676174",
    "657761792d696e74657276656e74696f6e58202bfa8a56f0c3b054a1ed3fc802",
    "3bba36bc1dc9dd41ac8b316a955ecd6ef92f09",
);
const INT1_1: &str = concat!(
    "9064494e54310150856a827e6780ac12f0034878ebc242d407781a3031485a5a",
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a426570726963650058209440",
    "1de0df87fca7862a67d8529ec3f7f5e51de5f3a1c03ec0e2ce367fc2524e0501",
    "6b7072696e636970616c2d376b666f726b2e637265617465182a582077777777",
    "7777777777777777777777777777777777777777777777777777777767626563",
    "6175736558201ad2758409797499bf02a8275fa1c84f4d5820b192b424b8783e",
    "e21402934935",
);
const INT1_2: &str = concat!(
    "9064494e5431015089cb85785d00bdd3e4c536fc86ff99be08781a3031485a5a",
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a43637461780058201527c2e3",
    "d5f4d07887c4f201e3e3672d3a1d622a316ff6172747ca9100b78a5907006b70",
    "72696e636970616c2d376b666f726b2e637265617465182a5820777777777777",
    "7777777777777777777777777777777777777777777777777777746761746577",
    "61792d696e74657276656e74696f6e5820d342381e33f7bc8f7d8860f5baae74",
    "5e48f9dee9aad5cbaabafc6e49c8273ed5",
);

const fn claim_event_id() -> EventId {
    EventId::from_ulid(Ulid::from_bytes([0x11; 16]))
}

fn origin() -> InterventionOriginV1 {
    InterventionOriginV1 {
        claim_event_id: claim_event_id(),
        member: 3,
        principal_id: "principal-7".to_owned(),
        capability: "fork.create".to_owned(),
        consent_epoch: 42,
        consent_decision_digest: [0x77; 32],
        consent_refs: [Ulid::from_bytes([0x21; 16]), Ulid::from_bytes([0x22; 16])],
    }
}

fn requested() -> Vec<RequestedInterventionV1> {
    vec![
        RequestedInterventionV1 {
            effective_tick: 5,
            ordinal: 0,
            target_schema_id: 7,
            target_entity_id: "01HZZZZZZZZZZZZZZZZZZZZZZB".to_owned(),
            target_field: "price".to_owned(),
            value_micro: -1,
            rationale: None,
        },
        RequestedInterventionV1 {
            effective_tick: 5,
            ordinal: 1,
            target_schema_id: 7,
            target_entity_id: "01HZZZZZZZZZZZZZZZZZZZZZZB".to_owned(),
            target_field: "price".to_owned(),
            value_micro: 1_000_000,
            rationale: Some("because".to_owned()),
        },
        RequestedInterventionV1 {
            effective_tick: 7,
            ordinal: 0,
            target_schema_id: 8,
            target_entity_id: "01HZZZZZZZZZZZZZZZZZZZZZZC".to_owned(),
            target_field: "tax".to_owned(),
            value_micro: 0,
            rationale: None,
        },
    ]
}

fn single(effective_tick: u64) -> RequestedInterventionV1 {
    RequestedInterventionV1 {
        effective_tick,
        ..requested().remove(0)
    }
}

fn bindings() -> PlanBindingsV1 {
    PlanBindingsV1 {
        plan_id: [0x31; 16],
        room_id: "room-1".to_owned(),
        room_digest: [0x41; 32],
        room_max_ticks: 100,
        intervention_policy: 1,
        parent_timeline_id: [0x32; 16],
        parent_cut_seq: 9,
        parent_cut_tick: 4,
        parent_cut_digest: [0x42; 32],
        classification_bundle_digest: [0x43; 32],
        unknown_edge_policy: UnknownEdgePolicyV1::Reject,
        execution_profile: PlanExecutionProfileRefV1 {
            profile_id: "epf-1".to_owned(),
            semantic_version: "1.0.0".to_owned(),
            profile_digest: [0x44; 32],
        },
        trust_policy: PlanTrustPolicyRefV1 {
            policy_id: "tps-1".to_owned(),
            epoch: 3,
            snapshot_digest: [0x45; 32],
        },
        plugin_composition_digest: [0x46; 32],
        scheduler_digest: [0x47; 32],
        numeric_profile_digest: [0x48; 32],
        budget_digest: [0x49; 32],
        failure_policy_digest: [0x4a; 32],
        replay_claim: ReplayClaimV1::Exact,
        exogenous_descriptors: Vec::new(),
        fixed_policy_descriptors: Vec::new(),
    }
}

fn horizon(ticks: u16) -> NonZeroU16 {
    NonZeroU16::try_from(ticks).unwrap_or(NonZeroU16::MIN)
}

fn descriptor(schema_id: u32, seed: u8) -> FrozenArtifactDescriptorV1 {
    FrozenArtifactDescriptorV1 {
        schema_id,
        artifact_digest: [seed; 32],
        authorization_digest: [seed + 1; 32],
        provenance_digest: [seed + 2; 32],
    }
}

fn plan_of(
    bindings: PlanBindingsV1,
    items: &[RequestedInterventionV1],
) -> Result<CounterfactualPlanV1, DerivationErrorV1> {
    derive_interventions_v1(&origin(), items)
        .and_then(|interventions| derive_plan_v1(bindings, horizon(10), interventions))
}

#[test]
fn value_bytes_are_the_shortest_canonical_cbor() {
    let cases = [
        (0, "00"),
        (23, "17"),
        (24, "1818"),
        (255, "18ff"),
        (256, "190100"),
        (65_535, "19ffff"),
        (65_536, "1a00010000"),
        (4_294_967_295, "1affffffff"),
        (4_294_967_296, "1b0000000100000000"),
        (SAFE_MAX, "1b001fffffffffffff"),
        (i64::MAX, "1b7fffffffffffffff"),
        (-1, "20"),
        (-24, "37"),
        (-25, "3818"),
        (-256, "38ff"),
        (-257, "390100"),
        (-SAFE_MAX, "3b001ffffffffffffe"),
        (i64::MIN, "3b7fffffffffffffff"),
    ];
    for (value, expected) in cases {
        assert_eq!(hex(&intervention_value_cbor_v1(value)), expected);
    }
}

#[test]
fn value_digests_match_the_reference() {
    let cases = [
        (
            0,
            "1527c2e3d5f4d07887c4f201e3e3672d3a1d622a316ff6172747ca9100b78a59",
        ),
        (
            -1,
            "8f713857c6a8281ded0f9adaa4a2f5f23fe9f9d8581f70e8ca7f1569087f87de",
        ),
        (
            SAFE_MAX,
            "78784768a26aaf0757005579aeecfc395f324e5e7e0fac9f133dce97db948568",
        ),
        (
            -SAFE_MAX,
            "b866247535a55231b82a1b4e0b607a0065935ca63f2379f8b0e8fb7220f54c39",
        ),
    ];
    for (value, expected) in cases {
        assert_eq!(hex(&intervention_value_digest_v1(value)), expected);
    }
}

#[test]
fn interventions_match_the_reference_records() -> TestResult {
    let derived = derive_interventions_v1(&origin(), &requested())?;
    let encoded = derived
        .iter()
        .map(|item| item.to_canonical_cbor().map(|bytes| hex(&bytes)))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(encoded, [INT1_0, INT1_1, INT1_2]);
    assert_eq!(derived[0].rationale, DEFAULT_RATIONALE_V1);
    assert_eq!(derived[1].rationale, "because");
    validate_plan_interventions_v1(&derived)?;
    Ok(())
}

#[test]
fn intervention_identity_depends_on_member_and_index() {
    let cases = [
        (3, 0, "0b6de278e96ac2042dcb5be4a8b90ae1"),
        (0, 0, "cfc7b0e3f7ae115ea7f6d80061ec6295"),
        (255, 65_535, "613ab70f8ced09f9eb929f7d9e78ba2d"),
    ];
    for (member, index, expected) in cases {
        assert_eq!(
            hex(&intervention_id(claim_event_id(), member, index)),
            expected
        );
    }
}

#[test]
fn the_identity_index_is_sixteen_bits() {
    let item = requested().remove(0);
    let at_bound = derive_interventions_v1(&origin(), &vec![item.clone(); 65_536]);
    assert_eq!(at_bound.map(|derived| derived.len()), Ok(65_536));
    let over_bound = derive_interventions_v1(&origin(), &vec![item; 65_537]);
    assert_eq!(over_bound, Err(DerivationErrorV1::InterventionIndex));
}

#[test]
fn the_plan_matches_the_reference_digest() -> TestResult {
    let plan = plan_of(bindings(), &requested())?;
    assert_eq!(hex(&plan.plan_digest), PLAN_DIGEST);
    assert_eq!((plan.first_tick, plan.horizon_tick), (5, 14));
    assert_eq!(plan.previous_plan_digest, None);
    plan.validate()?;
    Ok(())
}

#[test]
fn the_plan_keeps_each_descriptor_in_its_own_list() -> TestResult {
    let bindings = PlanBindingsV1 {
        exogenous_descriptors: vec![descriptor(1, 0x10)],
        fixed_policy_descriptors: vec![descriptor(2, 0x20)],
        ..bindings()
    };
    let plan = plan_of(bindings, &requested())?;
    assert_eq!(plan.exogenous_descriptors, [descriptor(1, 0x10)]);
    assert_eq!(plan.fixed_policy_descriptors, [descriptor(2, 0x20)]);
    Ok(())
}

#[test]
fn the_policy_bits_decide_admission() {
    let cases = [
        (0b0000_0001, 1, Ok(())),
        (0b0000_0001, 0, Ok(())),
        (0b0000_0000, 0, Ok(())),
        (0b0000_0000, 1, Err(DerivationErrorV1::SetNotPermitted)),
        (0b0000_0010, 1, Err(DerivationErrorV1::ReservedPolicyBit)),
        (0b0000_0011, 0, Err(DerivationErrorV1::ReservedPolicyBit)),
        (0b1000_0000, 1, Err(DerivationErrorV1::ReservedPolicyBit)),
        (0b1111_1111, 1, Err(DerivationErrorV1::ReservedPolicyBit)),
    ];
    for (policy, count, expected) in cases {
        assert_eq!(check_intervention_policy(policy, count), expected);
    }
}

#[test]
fn a_reserved_policy_bit_stops_the_plan() {
    let bindings = PlanBindingsV1 {
        intervention_policy: 0b0000_0011,
        ..bindings()
    };
    assert_eq!(
        plan_of(bindings, &requested()),
        Err(DerivationErrorV1::ReservedPolicyBit)
    );
}

#[test]
fn a_policy_without_set_stops_the_plan() {
    let bindings = PlanBindingsV1 {
        intervention_policy: 0,
        ..bindings()
    };
    assert_eq!(
        plan_of(bindings, &requested()),
        Err(DerivationErrorV1::SetNotPermitted)
    );
}

#[test]
fn the_horizon_may_reach_the_room_maximum() {
    let bindings = PlanBindingsV1 {
        room_max_ticks: 14,
        ..bindings()
    };
    let plan = plan_of(bindings, &[single(5)]);
    assert_eq!(plan.map(|plan| plan.horizon_tick), Ok(14));
}

#[test]
fn the_horizon_may_not_pass_the_room_maximum() {
    let bindings = PlanBindingsV1 {
        room_max_ticks: 13,
        ..bindings()
    };
    let plan = plan_of(bindings, &[single(5)]);
    assert_eq!(
        plan.map(|plan| plan.horizon_tick),
        Err(DerivationErrorV1::HorizonBeyondRoom)
    );
}

#[test]
fn the_horizon_tick_cannot_overflow() {
    assert_eq!(
        tick_window(u64::MAX - 5, horizon(10), 100),
        Err(DerivationErrorV1::HorizonOverflow)
    );
    assert_eq!(
        tick_window(u64::MAX - 10, horizon(10), 100),
        Err(DerivationErrorV1::HorizonBeyondRoom)
    );
}

#[test]
fn the_window_is_the_ticks_after_the_cut() {
    assert_eq!(tick_window(4, horizon(10), 100), Ok((5, 14)));
    assert_eq!(tick_window(0, horizon(1), 1), Ok((1, 1)));
}

#[test]
fn an_intervention_may_take_either_end_of_the_window() {
    for tick in [5, 14] {
        let plan = plan_of(bindings(), &[single(tick)]);
        assert_eq!(plan.map(|plan| plan.first_tick), Ok(5));
    }
}

#[test]
fn an_intervention_before_the_cut_is_refused() {
    let plan = plan_of(bindings(), &[single(4)]);
    assert_eq!(
        plan.map(|plan| plan.first_tick),
        Err(DerivationErrorV1::Plan(
            CounterfactualPlanContractErrorV1::InterventionBeforeCut
        ))
    );
}

#[test]
fn an_intervention_after_the_horizon_is_refused() {
    let plan = plan_of(bindings(), &[single(15)]);
    assert_eq!(
        plan.map(|plan| plan.first_tick),
        Err(DerivationErrorV1::Plan(
            CounterfactualPlanContractErrorV1::FieldOutOfBounds
        ))
    );
}

#[test]
fn a_plan_needs_an_intervention() {
    let plan = plan_of(bindings(), &[]);
    assert_eq!(
        plan.map(|plan| plan.first_tick),
        Err(DerivationErrorV1::Plan(
            CounterfactualPlanContractErrorV1::Intervention(
                InterventionContractErrorV1::FieldOutOfBounds
            )
        ))
    );
}

#[test]
fn an_invalid_intervention_is_refused() {
    let item = RequestedInterventionV1 {
        rationale: Some(String::new()),
        ..single(5)
    };
    assert_eq!(
        plan_of(bindings(), &[item]).map(|plan| plan.first_tick),
        Err(DerivationErrorV1::Plan(
            CounterfactualPlanContractErrorV1::Intervention(
                InterventionContractErrorV1::FieldOutOfBounds
            )
        ))
    );
}

#[test]
fn the_fork_provenance_matches_the_reference_digest() -> TestResult {
    let plan = plan_of(bindings(), &requested())?;
    let record = ForkProvenanceRecordV1::derive(&plan, [0x51; 32], [0x46; 32]);
    let expected = ForkProvenanceRecordV1 {
        descriptor_hash: [0x41; 32],
        parent_logical_head_seq: 9,
        parent_logical_head_digest: [0x42; 32],
        tick_boundary_seq: 9,
        scheduler_seed: [0x51; 32],
        plugin_composition_hash: [0x46; 32],
    };
    assert_eq!(record, expected);
    let digest = record.digest(&[0x61; 16], &plan.plan_digest, claim_event_id());
    assert_eq!(hex(&digest), FORK_PROVENANCE);
    Ok(())
}

#[test]
fn the_errors_name_their_cause() {
    let plan = DerivationErrorV1::Plan(CounterfactualPlanContractErrorV1::DigestMismatch);
    let cases = [
        (
            DerivationErrorV1::ReservedPolicyBit,
            "the room revision sets a reserved intervention policy bit",
        ),
        (
            DerivationErrorV1::SetNotPermitted,
            "the room revision does not permit the set operation",
        ),
        (
            DerivationErrorV1::InterventionIndex,
            "an intervention index does not fit 16 bits",
        ),
        (
            DerivationErrorV1::HorizonOverflow,
            "the horizon tick overflows",
        ),
        (
            DerivationErrorV1::HorizonBeyondRoom,
            "the horizon tick lies beyond the room's maximum",
        ),
        (plan, "the derived plan is not a valid counterfactual plan"),
    ];
    for (error, expected) in cases {
        assert_eq!(error.to_string(), expected);
    }
    assert!(plan.source().is_some());
    assert!(DerivationErrorV1::HorizonOverflow.source().is_none());
}
