//! The claim of a counterfactual result and the responses it admits.

use pos_conformance::counterfactual::{
    claim::{CounterfactualClaimV1, EndogenousResponseSourceV1},
    result::CounterfactualTerminalErrorCodeV1,
};

const RECOMPUTED: CounterfactualClaimV1 = CounterfactualClaimV1::ProfileRecomputation;
const RECORDED: CounterfactualClaimV1 = CounterfactualClaimV1::RecordedCounterfactual;
const REFUSED: Result<(), CounterfactualTerminalErrorCodeV1> =
    Err(CounterfactualTerminalErrorCodeV1::UnclosedEndogenousInput);

const fn slot(control_replicate_zero: bool, hit: bool) -> EndogenousResponseSourceV1 {
    EndogenousResponseSourceV1::FactualSlot {
        control_replicate_zero,
        hit,
    }
}

#[test]
fn a_claim_has_its_wire_text_and_the_recorded_claim_is_the_weaker_one() {
    assert_eq!(CounterfactualClaimV1::default(), RECOMPUTED);
    assert_eq!(
        [RECOMPUTED, RECORDED].map(CounterfactualClaimV1::as_str),
        ["profile-recomputation", "recorded-counterfactual"]
    );
    assert_eq!(RECOMPUTED.max(RECORDED), RECORDED);
    assert_eq!(
        CounterfactualClaimV1::TEXTS,
        [
            ("profile-recomputation", RECOMPUTED),
            ("recorded-counterfactual", RECORDED),
        ]
    );
}

#[test]
fn both_claims_take_a_deterministic_provider_and_a_frozen_fixture() {
    for claim in [RECOMPUTED, RECORDED] {
        for source in [
            EndogenousResponseSourceV1::DeterministicProvider,
            EndogenousResponseSourceV1::FrozenFixture,
        ] {
            assert_eq!(claim.admit_endogenous_response(source), Ok(()));
        }
    }
}

#[test]
fn a_profile_recomputation_refuses_a_committed_attempt_and_every_factual_slot() {
    for source in [
        EndogenousResponseSourceV1::CommittedAttempt,
        slot(true, true),
        slot(true, false),
        slot(false, true),
        slot(false, false),
    ] {
        assert_eq!(RECOMPUTED.admit_endogenous_response(source), REFUSED);
    }
}

#[test]
fn a_recorded_counterfactual_takes_a_committed_attempt() {
    let source = EndogenousResponseSourceV1::CommittedAttempt;
    assert_eq!(RECORDED.admit_endogenous_response(source), Ok(()));
}

#[test]
fn a_recorded_counterfactual_takes_a_factual_slot_only_in_the_control_on_a_hit() {
    assert_eq!(RECORDED.admit_endogenous_response(slot(true, true)), Ok(()));
    for source in [slot(true, false), slot(false, true), slot(false, false)] {
        assert_eq!(RECORDED.admit_endogenous_response(source), REFUSED);
    }
}
