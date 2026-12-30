use super::{worker::end_of, *};
use crate::executor::counterfactual::{
    records::MemberStateV1, replay::run::replay_failed, worker::ClaimEndV1,
};

const CLAIMS: [RequestedClaimV1; 2] = [
    RequestedClaimV1::Exact,
    RequestedClaimV1::ExactAuthoritativeWithRedactedViews,
];

#[test]
fn a_record_weaker_than_the_minimum_is_insufficient() {
    let [exact, redacted] = CLAIMS;
    assert!(matches!(
        require_claim(exact, redacted),
        Err(ReplayErrorV1::ClaimInsufficient)
    ));
    for (minimum, record) in [(exact, exact), (redacted, exact), (redacted, redacted)] {
        assert!(require_claim(minimum, record).is_ok());
    }
}

/// A manifest that does not decode states no claim.
#[test]
fn an_undecodable_manifest_states_no_claim() {
    assert_eq!(record_claim(b"no"), None);
}

#[test]
fn the_marker_of_a_failure_follows_its_code() {
    let stopped = |cause| ClaimEndV1::ConsentStopped {
        cause,
        committed: false,
    };
    for (code, end) in [
        ("revoked", stopped(ConsentStopV1::Revoked)),
        ("consent-invalid", stopped(ConsentStopV1::NotFound)),
        ("input-changed", ClaimEndV1::Settled(MemberStateV1::Failed)),
    ] {
        assert_eq!(end_of(&replay_failed(code, false)), end);
    }
}
