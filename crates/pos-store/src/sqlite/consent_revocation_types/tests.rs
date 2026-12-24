#![cfg(any(test, feature = "test-support"))]
//! I8: the closed error texts and the operation identity.

use super::{
    ConsentAuthorityErrorV1, ConsentRevocationJournalErrorV1, ConsentRevocationOperationIdV1,
};

type Journal = ConsentRevocationJournalErrorV1;
type Authority = ConsentAuthorityErrorV1;

#[test]
fn a_fresh_operation_identity_is_new_each_time_and_keeps_its_bytes() {
    let first = ConsentRevocationOperationIdV1::fresh();
    let second = ConsentRevocationOperationIdV1::fresh();
    assert_ne!(first, second);
    let bytes = [7_u8; 16];
    assert_eq!(
        ConsentRevocationOperationIdV1::from_bytes(bytes).as_bytes(),
        &bytes
    );
}

#[test]
fn every_authority_refusal_has_one_fixed_text() {
    for (error, text) in [
        (Authority::LeaseFenced, "consent authority lease fenced"),
        (Authority::Busy, "consent authority busy"),
        (Authority::Quarantined, "consent authority quarantined"),
    ] {
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn every_journal_refusal_has_one_fixed_text() {
    for (error, text) in [
        (
            Journal::Authority(Authority::Busy),
            "consent authority busy",
        ),
        (Journal::NoConsent, "consent revocation names no grant"),
        (Journal::FenceMismatch, "consent revocation fence mismatch"),
        (Journal::JournalBusy, "consent revocation journal busy"),
        (
            Journal::UnknownOperation,
            "consent revocation operation unknown",
        ),
        (
            Journal::Indeterminate,
            "consent revocation outcome indeterminate",
        ),
        (
            Journal::SigningIdentityUnavailable,
            "consent revocation signing identity unavailable",
        ),
        (
            Journal::AdmittedFork,
            "consent revocation names an admitted fork",
        ),
        (
            Journal::RetryBoundExhausted,
            "consent revocation retry bound exhausted",
        ),
        (
            Journal::InventoryIncomplete,
            "consent revocation inventory incomplete",
        ),
        (
            Journal::ContainmentUnavailable,
            "consent revocation containment unavailable",
        ),
        (Journal::Corrupt, "consent revocation journal corrupt"),
    ] {
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn an_authority_refusal_converts_into_the_journal_error() {
    assert_eq!(
        Journal::from(Authority::LeaseFenced),
        Journal::Authority(Authority::LeaseFenced)
    );
}

#[test]
fn a_store_or_sqlite_failure_is_indeterminate_unless_containment_is_unavailable() {
    assert_eq!(
        Journal::from(pos_core::CoreError::Storage("x".to_owned())),
        Journal::Indeterminate
    );
    assert_eq!(
        Journal::from(pos_core::CoreError::ErasureContainmentUnavailable),
        Journal::ContainmentUnavailable
    );
    assert_eq!(
        Journal::from(rusqlite::Error::InvalidQuery),
        Journal::Indeterminate
    );
}
