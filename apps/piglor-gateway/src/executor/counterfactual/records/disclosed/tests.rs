use std::fmt::Debug;
use std::io::Write as _;

use ulid::Ulid;

use crate::executor::counterfactual::records::{
    replicate_ensemble_id, ConditionV1, EnsembleContentV1, EnsembleForkRequestV1,
    EnsemblePlanRecordV1, EnsembleRefV1, EnsembleRequestV1, FailureV1, ForkContentV1,
    ForkProvenanceV1, ForkRequestV1, InterventionRequestV1, MemberLabelsV1, MemberResultV1,
    MemberStateV1, ParentCutV1, RequestedClaimV1,
};

fn must<T, E: Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        drop(writeln!(
            std::io::stderr().lock(),
            "fixture failure: {error:?}"
        ));
        std::panic::resume_unwind(Box::new(format!("{error:?}")))
    })
}

/// One deterministic CBOR text item of at most 255 bytes.
fn text(value: &str) -> Vec<u8> {
    let length = must(u8::try_from(value.len()));
    let mut item = if length < 24 {
        vec![0x60 + length]
    } else {
        vec![0x78, length]
    };
    item.extend_from_slice(value.as_bytes());
    item
}

/// The text item of a digest whose bytes are all `byte`.
fn digest_item(byte: u8) -> Vec<u8> {
    text(&format!("{byte:02x}").repeat(32))
}

fn ulid_item(value: u128) -> Vec<u8> {
    text(&Ulid::from(value).to_string())
}

fn intervention() -> InterventionRequestV1 {
    InterventionRequestV1 {
        effective_tick: 5,
        ordinal: 0,
        target_entity_id: Ulid::from(9_u128),
        field: "mood".to_owned(),
        value_micro: 1,
        rationale: None,
    }
}

fn cut() -> ParentCutV1 {
    ParentCutV1 {
        timeline_id: Ulid::from(7_u128),
        seq: 2,
    }
}

fn fork_content() -> ForkContentV1 {
    ForkContentV1 {
        request: ForkRequestV1 {
            preview_id: Ulid::from(6_u128),
            parent_cut: cut(),
            horizon_ticks: 10,
            profile_id: "deterministic-local-v1".to_owned(),
            label: "calm".to_owned(),
            interventions: vec![intervention()],
        },
        request_digest: [0x11; 32],
        plan_digest: [0x22; 32],
        consent_epoch: 9,
        consent_decision_digest: [0x33; 32],
        replay_claim: RequestedClaimV1::StructuralOnly,
    }
}

fn ensemble_content() -> EnsembleContentV1 {
    let member = |label: &str, condition| EnsembleForkRequestV1 {
        label: label.to_owned(),
        condition,
        interventions: vec![intervention()],
    };
    let request = EnsembleRequestV1 {
        preview_id: Ulid::from(6_u128),
        parent_cut: cut(),
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        forks: vec![
            member("base", ConditionV1::Ordinary),
            member("worst", ConditionV1::Adversarial),
        ],
        measures: Vec::new(),
    };
    let plan = EnsemblePlanRecordV1::launch(
        &request,
        replicate_ensemble_id(Ulid::from(8_u128)),
        &[[0x22; 32], [0x55; 32]],
    );
    EnsembleContentV1 {
        request,
        request_digest: [0x11; 32],
        ensemble_plan_digest: plan.digest(),
        plan,
        consent_epoch: 9,
        consent_decision_digest: [0x33; 32],
        replay_claim: RequestedClaimV1::Exact,
    }
}

/// A six-item disclosed content record.
fn content_bytes(magic: &str, version: u8, request: Vec<u8>, claim: &str) -> Vec<u8> {
    [
        vec![0x86],
        text(magic),
        vec![version],
        request,
        digest_item(0x11),
        vec![0x09],
        text(claim),
    ]
    .concat()
}

#[test]
fn a_disclosed_fork_content_keeps_the_request_the_epoch_and_the_claim() {
    let content = fork_content();
    let expected = content_bytes(
        "FRD1",
        1,
        must(content.request.to_bytes()),
        "structural-only",
    );
    assert_eq!(content.disclosed_bytes(), expected);
    let other_plan = ForkContentV1 {
        plan_digest: [0x99; 32],
        consent_decision_digest: [0x98; 32],
        ..content
    };
    assert_eq!(other_plan.disclosed_bytes(), expected);
}

#[test]
fn a_disclosed_ensemble_content_keeps_the_request_the_epoch_and_the_claim() {
    let content = ensemble_content();
    let expected = content_bytes("ERD1", 2, must(content.request.to_bytes()), "exact");
    assert_eq!(content.disclosed_bytes(), expected);
    let other_plans = EnsembleContentV1 {
        ensemble_plan_digest: [0x99; 32],
        consent_decision_digest: [0x96; 32],
        ..content
    };
    assert_eq!(other_plans.disclosed_bytes(), expected);
}

fn complete_result() -> MemberResultV1 {
    MemberResultV1 {
        claim_event_id: Ulid::from(3_u128),
        member: 1,
        state: MemberStateV1::Complete,
        timeline_id: Some(Ulid::from(4_u128)),
        fork_generation: Some(2),
        committed_through_tick: Some(17),
        suffix_digest: Some([0x66; 32]),
        cfr1_digest: Some([0x77; 32]),
        failure: None,
        fork_provenance: Some(ForkProvenanceV1 {
            descriptor_hash: [0x61; 32],
            parent_logical_head_seq: 2,
            parent_logical_head_digest: [0x62; 32],
            tick_boundary_seq: 3,
            scheduler_seed: [0x04; 32],
            plugin_composition_hash: [0x63; 32],
        }),
        labels: MemberLabelsV1::RECOMPUTED,
        ensemble: None,
    }
}

/// The five items every result ends with, for a member of no Ensemble.
fn labels_items() -> Vec<u8> {
    [
        text("profile-recomputation"),
        text("strict"),
        text("absent"),
        vec![0xf6, 0xf6],
    ]
    .concat()
}

#[test]
fn a_disclosed_result_leaves_out_the_three_digests() {
    let result = complete_result();
    let expected = [
        vec![0x8f],
        text("CMD1"),
        vec![0x02],
        ulid_item(3),
        vec![0x01],
        text("complete"),
        ulid_item(4),
        vec![0x02],
        vec![0x11],
        vec![0xf6],
        vec![0x85],
        digest_item(0x61),
        vec![0x02],
        vec![0x03],
        digest_item(0x04),
        digest_item(0x63),
        labels_items(),
    ]
    .concat();
    assert_eq!(result.disclosed_bytes(), expected);
}

#[test]
fn a_disclosed_failed_result_holds_its_failure_and_nulls() {
    let result = MemberResultV1 {
        claim_event_id: Ulid::from(3_u128),
        member: 0,
        state: MemberStateV1::Failed,
        timeline_id: None,
        fork_generation: None,
        committed_through_tick: None,
        suffix_digest: None,
        cfr1_digest: None,
        failure: Some(FailureV1 {
            code: "revoked".to_owned(),
            retryable: false,
        }),
        fork_provenance: None,
        labels: MemberLabelsV1::RECOMPUTED,
        ensemble: None,
    };
    let expected = [
        vec![0x8f],
        text("CMD1"),
        vec![0x02],
        ulid_item(3),
        vec![0x00],
        text("failed"),
        vec![0xf6, 0xf6, 0xf6],
        vec![0x82],
        text("revoked"),
        vec![0xf4],
        vec![0xf6],
        labels_items(),
    ]
    .concat();
    assert_eq!(result.disclosed_bytes(), expected);
}

#[test]
fn a_disclosed_ensemble_result_keeps_the_member_place() {
    let result = MemberResultV1 {
        ensemble: Some(EnsembleRefV1 {
            replicate_ensemble_id: [0x44; 32],
            condition_index: 1,
            replicate_index: 0,
        }),
        ..complete_result()
    };
    let place = [vec![0x83], digest_item(0x44), vec![0x01, 0x00]].concat();
    let disclosed = result.disclosed_bytes();
    assert!(disclosed.ends_with(&place));
}
