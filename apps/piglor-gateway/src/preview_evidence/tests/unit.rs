//! The mappings, cursors, digests and page sizes on their own values.

use pos_core::{
    ConsentAuthorityErrorV1, CounterfactualStoreErrorV1, EntityId, ErasureHostErrorV1, EventId,
    Kind, RecordedDependencyClassV1, Seq, TimelineId,
};
use pos_runtime::counterfactual::{
    evidence::{
        CounterfactualEvidenceErrorV1, EvidenceInputV1, EvidenceKnowledgeV1, EvidenceReactionV1,
    },
    suffix::CounterfactualSuffixErrorV1,
};
use pos_runtime::{RoomCorrelationIdV1, ScenarioRoomDescriptorV1};
use serde_json::json;
use ulid::Ulid;

use super::super::{
    cursor::{
        after_reaction, from_entry, knowledge_cursor, reaction_cursor, BoundV1, PinsV1,
        ReactionPositionV1,
    },
    fork_failure, frontier_failure, lending_failure,
    provenance::{evidence_digest, generations_digest, ForkLineV1},
    read::society_of,
    rebuild_failure,
    render::{hex, knowledge_json, page_of, reaction_json},
    values_failure, EvidenceErrorV1,
};
use super::lab::{room_input, society_registry, TestResult};
use crate::{
    counterfactual_routes::CounterfactualErrorV1,
    executor::counterfactual::{
        claim_run::WriteRefusalV1,
        commit::InterventionValuesErrorV1,
        plan_rebuild::{
            evidence_plan::{host_refusal, store_refusal},
            ResumeRefusalV1,
        },
        worker::ClaimEndV1,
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

/// Each dependency class has its name, and an `other` input no digest.
#[test]
fn an_other_input_names_its_class() {
    use RecordedDependencyClassV1 as Class;
    let classes = [
        (Class::ExogenousFrozen, "exogenous-frozen"),
        (Class::InterventionAssigned, "intervention-assigned"),
        (Class::EndogenousRecomputed, "endogenous-recomputed"),
        (Class::FixedPolicy, "fixed-policy"),
        (Class::PresentationOnly, "presentation-only"),
    ];
    let reaction = EvidenceReactionV1 {
        seq: Seq::from_u64(1),
        tick: 1,
        event_id: EventId::new(),
        entity_id: EntityId::new(),
        event_type: Kind::new("society.signal"),
        inputs_total: classes.len(),
        inputs: classes
            .iter()
            .map(|(class, _)| EvidenceInputV1::Other { class: *class })
            .collect(),
    };
    let shown = reaction_json(0, TimelineId::new(), &reaction);
    let expected: Vec<_> = classes
        .iter()
        .map(|(_, name)| json!({"kind": "other", "class": name}))
        .collect();
    assert_eq!(shown["inputs"], json!(expected));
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
    let failed = CounterfactualSuffixErrorV1::Store(CounterfactualStoreErrorV1::StorageFailure);
    let read = fork_failure(CounterfactualEvidenceErrorV1::Read(failed));
    assert_eq!(refusal(&read), "unavailable");
    let mismatch = fork_failure(CounterfactualEvidenceErrorV1::Mismatch);
    assert_eq!(refusal(&mismatch), "internal");
    let erased = fork_failure(CounterfactualEvidenceErrorV1::Erased);
    assert_eq!(refusal(&erased), "deleted");
}

#[test]
fn a_refused_frontier_read_is_erased_stale_damaged_or_retryable() {
    use CounterfactualStoreErrorV1 as Store;
    let cases = [
        (store_refusal(Store::CorruptState), "internal"),
        (store_refusal(Store::InvalidArtifactReuse), "internal"),
        (store_refusal(Store::ForkNotFound), "internal"),
        (store_refusal(Store::MixedForkGeneration), "fork-changed"),
        (store_refusal(Store::StorageFailure), "unavailable"),
        (host_refusal(WriteRefusalV1::Erased), "deleted"),
        (host_refusal(WriteRefusalV1::Stale), "unavailable"),
        (host_refusal(WriteRefusalV1::Refused), "unavailable"),
    ];
    for (refused, expected) in cases {
        assert_eq!(refusal(&frontier_failure(refused)), expected);
    }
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

fn bound() -> BoundV1 {
    BoundV1 {
        preview_id: EventId::new(),
        ensemble_id: Ulid::generate(),
    }
}

/// The digest a cursor pins the Fork generations with.
fn digest() -> String {
    "a".repeat(64)
}

#[test]
fn a_cursor_belongs_to_its_kind_preview_and_ensemble() {
    let bound = bound();
    let last = ReactionPositionV1 { fork: 1, seq: 7 };
    let reaction = after_reaction(bound, &pins(&digest(), 3), last);
    let parsed = reaction_cursor(&reaction, bound);
    let parsed = parsed.map(|cursor| (cursor.pins, cursor.start));
    assert_eq!(parsed, Some((pins(&digest(), 3), last)));
    let entry = from_entry(bound, &pins(&digest(), 3), 5);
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
}

/// Each number of a cursor has one form and the bound of what it counts.
#[test]
fn a_cursor_out_of_its_bounds_is_not_one() {
    let bound = bound();
    let head = format!("er1.{}.{}", bound.preview_id, bound.ensemble_id);
    let pinned = format!("{head}.{}", digest());
    let reaction = |tail: &str| reaction_cursor(&format!("{pinned}{tail}"), bound).is_some();
    for tail in [".3.15.1", ".0.0.9007199254740991", ".9007199254740991.0.1"] {
        assert!(reaction(tail), "{tail}");
    }
    for tail in [
        "",
        ".3",
        ".x.1.1",
        ".3.x.1",
        ".3.1",
        ".3.16.1",
        ".3.256.1",
        ".3.1.1.1",
        ".3.1.0",
        ".3.1.9007199254740992",
        ".9007199254740992.1.1",
        ".03.1.1",
        ".3.01.1",
        ".3.1.+1",
    ] {
        assert!(!reaction(tail), "{tail}");
    }
    let forks = [
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
    ];
    for forks in forks {
        let text = format!("{head}.{forks}.3.1.1");
        assert!(reaction_cursor(&text, bound).is_none(), "{text}");
    }
    let head = format!("ek1.{}.{}", bound.preview_id, bound.ensemble_id);
    let pinned = format!("{head}.{}.3", digest());
    let knowledge = |tail: &str| knowledge_cursor(&format!("{pinned}{tail}"), bound).is_some();
    // Sixteen Forks of 64 participants hold 1,024 entries.
    assert!(knowledge(".1"));
    assert!(knowledge(".1023"));
    for tail in ["", ".x", ".0", ".01", ".1024", ".9007199254740992", ".1.1"] {
        assert!(!knowledge(tail), "{tail}");
    }
}

/// A room has a society only when exactly one participant is one.
#[test]
fn the_society_of_a_room_is_its_only_society_participant() -> TestResult {
    let societies = [EntityId::new(), EntityId::new()];
    let society = |count: usize| -> TestResult<Option<EntityId>> {
        let input = room_input(&societies[..count], EntityId::new())?;
        let catalogue = society_registry(societies[0]).scenario_room_catalogue_v1();
        let correlation = RoomCorrelationIdV1::generate()?;
        let room =
            ScenarioRoomDescriptorV1::admit_first(EntityId::new(), correlation, input, &catalogue)?;
        Ok(society_of(&room))
    };
    assert_eq!(society(0)?, None);
    assert_eq!(society(1)?, Some(societies[0]));
    assert_eq!(society(2)?, None);
    Ok(())
}

fn knowing(writes: usize, reads: usize) -> EvidenceKnowledgeV1 {
    let kinds = |count: usize| -> Vec<Kind> {
        (0..count)
            .map(|index| Kind::new(format!("probe.{index}")))
            .collect()
    };
    EvidenceKnowledgeV1 {
        plugin_id: "probe".to_owned(),
        writes: kinds(writes),
        reads: kinds(reads),
        from_seq: None,
        through_seq: None,
        changes_total: 0,
        changes: Vec::new(),
    }
}

#[test]
fn knowledge_that_names_more_than_32_event_types_is_not_listed() {
    let listed = |writes, reads| {
        let mut entries = [knowing(1, 1), knowing(writes, reads)];
        knowledge_json(0, "entity", &mut entries).map(|entries| entries.len())
    };
    assert_eq!(listed(32, 32), Some(2));
    assert_eq!(listed(33, 1), None);
    assert_eq!(listed(1, 33), None);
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

/// Each item is four bytes of JSON and its comma. The size counts only the
/// items the page holds.
#[test]
fn a_page_holds_its_count_or_bytes_but_at_least_one_item() {
    let page = |maximum, bytes| {
        let items = [json!("aa"), json!("bb"), json!("cc")];
        let (page, size) = page_of(items.into_iter(), maximum, bytes);
        (page.len(), size)
    };
    assert_eq!(page(3, 15), (3, 15));
    assert_eq!(page(3, 14), (2, 10));
    assert_eq!(page(3, 10), (2, 10));
    assert_eq!(page(3, 9), (1, 5));
    assert_eq!(page(3, 0), (1, 5));
    assert_eq!(page(2, 100), (2, 10));
    assert_eq!(page(0, 100), (0, 0));
}
