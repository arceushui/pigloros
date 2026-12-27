//! The mappings, cursors, digests and page sizes on their own values.

use pos_core::{ConsentAuthorityErrorV1, CounterfactualStoreErrorV1, ErasureHostErrorV1, EventId};
use pos_runtime::counterfactual::{
    evidence::CounterfactualEvidenceErrorV1, suffix::CounterfactualSuffixErrorV1,
};
use serde_json::json;
use ulid::Ulid;

use super::super::{
    cursor::{
        after_reaction, from_entry, knowledge_cursor, reaction_cursor, BoundV1, PinsV1,
        ReactionPositionV1,
    },
    fork_failure, lending_failure,
    provenance::{evidence_digest, generations_digest, ForkLineV1},
    rebuild_failure,
    render::{hex, page_of},
    values_failure, EvidenceErrorV1,
};
use crate::{
    counterfactual_routes::CounterfactualErrorV1,
    executor::counterfactual::{
        commit::InterventionValuesErrorV1, plan_rebuild::ResumeRefusalV1, worker::ClaimEndV1,
    },
};

/// The refusal `error` stands for, as text.
fn refusal(error: &EvidenceErrorV1) -> String {
    match error {
        EvidenceErrorV1::Refused(CounterfactualErrorV1::Deleted) => "deleted",
        EvidenceErrorV1::Refused(CounterfactualErrorV1::Internal) => "internal",
        EvidenceErrorV1::Refused(CounterfactualErrorV1::Unavailable) => "unavailable",
        EvidenceErrorV1::ReadLimit => "read-limit",
        EvidenceErrorV1::ForkChanged => "fork-changed",
        EvidenceErrorV1::Redacted => "redacted",
        _ => "other",
    }
    .to_owned()
}

#[test]
fn a_frozen_timeline_is_an_erased_one() {
    let frozen = lending_failure(ErasureHostErrorV1::AccessFrozen);
    assert_eq!(refusal(&frozen), "deleted");
    let failed = lending_failure(ErasureHostErrorV1::AdapterFailure);
    assert_eq!(refusal(&failed), "unavailable");
}

#[test]
fn a_failed_fork_read_names_its_limit_or_stale_generation() {
    let limit = fork_failure(CounterfactualEvidenceErrorV1::DeclaredInputLimit);
    assert_eq!(refusal(&limit), "read-limit");
    let stale = CounterfactualSuffixErrorV1::Store(CounterfactualStoreErrorV1::MixedForkGeneration);
    let changed = fork_failure(CounterfactualEvidenceErrorV1::Read(stale));
    assert_eq!(refusal(&changed), "fork-changed");
    let mismatch = fork_failure(CounterfactualEvidenceErrorV1::Mismatch);
    assert_eq!(refusal(&mismatch), "internal");
}

#[test]
fn a_refused_plan_rebuild_is_erased_retryable_or_corrupt() {
    let cases = [
        (ResumeRefusalV1::Claim(ClaimEndV1::InputDeleted), "deleted"),
        (ResumeRefusalV1::Unread, "unavailable"),
        (ResumeRefusalV1::Held, "unavailable"),
        (ResumeRefusalV1::Stale, "unavailable"),
        (ResumeRefusalV1::Claim(ClaimEndV1::Corrupt), "internal"),
    ];
    for (refused, expected) in cases {
        assert_eq!(refusal(&rebuild_failure(refused)), expected);
    }
}

#[test]
fn a_failed_value_read_is_erased_retryable_or_corrupt() {
    let cases = [
        (InterventionValuesErrorV1::Erased, "deleted"),
        (InterventionValuesErrorV1::Missing, "internal"),
        (InterventionValuesErrorV1::Corrupt, "internal"),
        (
            InterventionValuesErrorV1::Host(ErasureHostErrorV1::AdapterFailure),
            "unavailable",
        ),
        (
            InterventionValuesErrorV1::Authority(ConsentAuthorityErrorV1::Busy),
            "unavailable",
        ),
    ];
    for (failed, expected) in cases {
        assert_eq!(refusal(&values_failure(failed)), expected);
    }
}

fn pins(forks: &str, redaction: u64) -> PinsV1 {
    PinsV1 {
        forks: forks.to_owned(),
        redaction,
    }
}

#[test]
fn a_read_is_stale_once_a_pin_changes() {
    let pinned = pins("a", 1);
    assert!(pinned.still(&pins("a", 1)).is_ok());
    let changed = pinned.still(&pins("b", 2)).err().as_ref().map(refusal);
    assert_eq!(changed.as_deref(), Some("fork-changed"));
    let redacted = pinned.still(&pins("a", 2)).err().as_ref().map(refusal);
    assert_eq!(redacted.as_deref(), Some("redacted"));
}

#[test]
fn a_cursor_belongs_to_its_kind_preview_and_ensemble() {
    let bound = BoundV1 {
        preview_id: EventId::new(),
        ensemble_id: Ulid::generate(),
    };
    let last = ReactionPositionV1 { fork: 1, seq: 7 };
    let reaction = after_reaction(bound, &pins("a", 3), last);
    let parsed = reaction_cursor(&reaction, bound);
    let parsed = parsed.map(|cursor| (cursor.pins, cursor.start));
    assert_eq!(parsed, Some((pins("a", 3), last)));
    let entry = from_entry(bound, &pins("a", 3), 5);
    let parsed = knowledge_cursor(&entry, bound).map(|cursor| cursor.start);
    assert_eq!(parsed, Some(5));

    assert!(reaction_cursor(&entry, bound).is_none());
    assert!(knowledge_cursor(&reaction, bound).is_none());
    let other_preview = BoundV1 {
        preview_id: EventId::new(),
        ..bound
    };
    assert!(knowledge_cursor(&entry, other_preview).is_none());
    let other_ensemble = BoundV1 {
        ensemble_id: Ulid::generate(),
        ..bound
    };
    assert!(knowledge_cursor(&entry, other_ensemble).is_none());

    let head = format!("er1.{}.{}.a", bound.preview_id, bound.ensemble_id);
    for tail in ["", ".x.1.1", ".3.x.1", ".3.1", ".3.256.1", ".3.1.1.1"] {
        let text = format!("{head}{tail}");
        assert!(reaction_cursor(&text, bound).is_none(), "{text}");
    }
    let head = format!("ek1.{}.{}.a.3", bound.preview_id, bound.ensemble_id);
    for tail in ["", ".x", ".1.1"] {
        let text = format!("{head}{tail}");
        assert!(knowledge_cursor(&text, bound).is_none(), "{text}");
    }
}

#[test]
fn reaction_positions_are_ordered_by_fork_then_seq() {
    let at = |fork, seq| ReactionPositionV1 { fork, seq };
    assert!(ReactionPositionV1::default() < at(0, 1));
    assert!(at(0, 9) < at(1, 1));
    assert!(at(1, 1) < at(1, 2));
}

/// The expected bytes are encoded and hashed by an independent Python
/// canonical CBOR encoder.
#[test]
fn the_digests_match_their_golden_vectors() {
    assert_eq!(
        hex(evidence_digest(&[0x11; 32], None)),
        "e55d954b625a4a87fb944b6ca598c93ec3003f77b0571ecd36c7461f00cb6910"
    );
    let forks = [
        ForkLineV1 {
            state: "complete",
            fork_generation: Some(1),
            result: Some([0x22; 32]),
        },
        ForkLineV1 {
            state: "failed",
            fork_generation: None,
            result: None,
        },
    ];
    assert_eq!(
        hex(evidence_digest(
            &[0x11; 32],
            Some((Ulid::from(7_u128), &forks))
        )),
        "80a86be3f60dffcbfc7fc2bbb6d1cba58f1dc340c33071437f1da1bccbc21f58"
    );
    assert_eq!(
        generations_digest(&forks),
        "09e5df0764e81ee676ecc7938d7eb2699e5c7af6102111408c96b346d3ac82c8"
    );
}

/// Each item is four bytes of JSON and its comma.
#[test]
fn a_page_holds_its_count_or_bytes_but_at_least_one_item() {
    let page = |maximum, bytes| {
        let items = [json!("aa"), json!("bb"), json!("cc")];
        page_of(items.into_iter(), maximum, bytes).len()
    };
    assert_eq!(page(3, 15), 3);
    assert_eq!(page(3, 14), 2);
    assert_eq!(page(3, 10), 2);
    assert_eq!(page(3, 9), 1);
    assert_eq!(page(3, 0), 1);
    assert_eq!(page(2, 100), 2);
    assert_eq!(page(0, 100), 0);
}
