use std::num::NonZeroU64;

use pos_conformance::counterfactual::claim::CounterfactualClaimV1;
use ulid::Ulid;

use super::*;
use crate::{
    executor::counterfactual::{
        read_models::{ClaimModeProfileV1, CounterfactualResourceV1, EnsembleResultReadV1},
        records::{
            ClaimRecordV1, ConditionV1, ConsentRefsV1, CounterfactualKindV1, EventRefV1,
            MeasureStatusV1, MemberStateV1, NonHitV1, ParentCutV1, PeopleAfterCutV1,
            PeopleWithheldV1, ReplayTierV1, RequestedClaimV1, ResultMeasureV1, RoomRevisionRefV1,
            UnavailableV1,
        },
    },
    mode_profile::GatewayModeProfileIdV1,
};

fn resource() -> CounterfactualResourceV1 {
    let id = Ulid::from(1_u128);
    CounterfactualResourceV1 {
        claim_event_id: id,
        claim: ClaimRecordV1 {
            kind: CounterfactualKindV1::Ensemble,
            principal_id: id,
            actor_entity_id: id,
            preview_id: id,
            scenario_room: RoomRevisionRefV1 {
                room_id: id,
                revision: 1,
                provenance_digest: [1; 32],
            },
            parent_cut: ParentCutV1 {
                timeline_id: id,
                seq: 1,
            },
            horizon_ticks: 10,
            profile_id: "deterministic-local-v1".to_owned(),
            profile_digest: [2; 32],
            trust_policy_digest: [3; 32],
            consent_refs: ConsentRefsV1 {
                room: id,
                grant: id,
            },
            member_count: 2,
            request_content_ref: EventRefV1 {
                timeline_id: id,
                event_id: id,
            },
            mode_profile_digest: [4; 32],
        },
        mode_profile: ClaimModeProfileV1 {
            profile: GatewayModeProfileIdV1::Local,
            digest: [4; 32],
            binding_epoch: NonZeroU64::MIN,
        },
        replay_claim: RequestedClaimV1::Exact,
        tier: "strict",
        people_after_cut: "held-fixed",
        generation: 3,
        provenance_digest: [5; 32],
    }
}

const fn excluded() -> ExcludedV1 {
    ExcludedV1 {
        out_of_range: 1,
        entity_absent: 2,
    }
}

const fn stats() -> StatsV1 {
    StatsV1 {
        min: -5,
        max: 7,
        sum: 2,
        quantiles: [-5, -4, 0, 6, 7],
    }
}

fn measure() -> ResultMeasureV1 {
    ResultMeasureV1 {
        state_schema_id: "world.body.v1".to_owned(),
        entity_id: Ulid::from(1_u128),
        field: "pos_x".to_owned(),
        unit: "micrometre".to_owned(),
        conversion: "measure-micro-v1".to_owned(),
    }
}

/// A record whose every optional item is present, with three served models.
fn record() -> EnsembleResultRecordV1 {
    let distribution = DistributionV1 {
        label: ReplayTierV1::Recorded,
        model_set: Some(vec![0, 2]),
        count: 1,
        excluded: excluded(),
        stats: Some(stats()),
    };
    let paired = PairedV1 {
        label: ReplayTierV1::Recorded,
        model_sets: Some((vec![1, 2], vec![0])),
        differences: vec![(1, -5)],
        count: 1,
        excluded: excluded(),
        stats: Some(stats()),
    };
    EnsembleResultRecordV1 {
        claim_event_id: Ulid::from(1_u128),
        tier: ReplayTierV1::Recorded,
        control_check_recorded: true,
        people_after_cut: PeopleAfterCutV1::HeldFixed,
        people_withheld: Some(PeopleWithheldV1 {
            count: 2,
            from_tick: 3,
        }),
        control_check: Some(ControlCheckV1 {
            through_tick: 9,
            outcomes: vec![("society.group".to_owned(), 4)],
            first_non_hit: Some(NonHitV1 {
                slot: "slot".to_owned(),
                section: Some("social".to_owned()),
            }),
            tainted_residents: 1,
        }),
        served_models: ["model-a", "model-b", "model-c"]
            .map(str::to_owned)
            .to_vec(),
        measures: vec![measure()],
        measures_outcome: MeasuresOutcomeV1::Complete,
        conditions: vec![ResultConditionV1 {
            condition_index: 0,
            label: "base".to_owned(),
            condition: ConditionV1::Ordinary,
            common_random_numbers: false,
            provider_change: Some("changed".to_owned()),
            complete_members: 1,
            excluded_members: 1,
            exclusion_rate_differs_from_control: true,
            mixed_models: true,
            measures: vec![ConditionMeasureV1 {
                measure_index: 0,
                status: MeasureStatusV1::Computed,
                exclusion_rate_differs_from_control: true,
                distributions: vec![distribution],
                paired: vec![paired],
            }],
        }],
        members: vec![ResultMemberV1 {
            ordinal: 0,
            condition_index: 0,
            replicate_index: 1,
            counterfactual_claim: CounterfactualClaimV1::RecordedCounterfactual,
            control_check: true,
            state: MemberStateV1::Complete,
            reached_tick: Some(8),
            failure: None,
            stop_reason: Some(StopReasonV1::ParticipantIsPerson),
            cfr1_digest: Some([6; 32]),
            model_set: vec![2, 0],
            horizon_bound_ticks: Some(8),
            values: vec![MeasureValueV1::Unavailable(UnavailableV1::EntityAbsent)],
        }],
    }
}

fn rendered(record: EnsembleResultRecordV1) -> Value {
    ensemble_result_json(&EnsembleResultViewV1 {
        read: EnsembleResultReadV1 {
            resource: resource(),
            record,
        },
        values_shown: true,
    })
}

/// The statistics members of [`stats`], with the other members of `block`.
fn with_stats(block: Value) -> Value {
    joined(
        block,
        json!({
            "min": -5,
            "max": 7,
            "sum": 2,
            "quantiles": {
                "ppm_100000": -5,
                "ppm_250000": -4,
                "ppm_500000": 0,
                "ppm_750000": 6,
                "ppm_900000": 7,
            },
        }),
    )
}

#[test]
fn a_model_set_is_served_as_the_names_it_indexes() {
    let result = rendered(record());
    let measure = &result["conditions"][0]["measures"][0];
    assert_eq!(
        measure["distributions"],
        json!([with_stats(json!({
            "label": "recorded",
            "model_key": ["model-a", "model-c"],
            "count": 1,
            "excluded": {"out_of_range": 1, "entity_absent": 2},
        }))])
    );
    assert_eq!(
        measure["paired_differences"],
        json!([with_stats(json!({
            "label": "recorded",
            "model_keys": {"condition": ["model-b", "model-c"], "control": ["model-a"]},
            "differences": [{"replicate_index": 1, "difference_micro": -5}],
            "count": 1,
            "excluded": {"out_of_range": 1, "entity_absent": 2},
        }))])
    );
    assert_eq!(
        result["members"][0]["served_models"],
        json!(["model-c", "model-a"])
    );
}

#[test]
fn every_optional_item_of_a_result_is_served() {
    let result = rendered(record());
    assert_eq!(
        result["control_check"],
        json!({
            "through_tick": 9,
            "outcomes": [{"outcome_type": "society.group", "slots": 4}],
            "first_non_hit": {"slot": "slot", "section": "social"},
            "tainted_residents": 1,
        })
    );
    assert_eq!(
        result["people_withheld"],
        json!({"count": 2, "from_tick": 3})
    );
    assert_eq!(result["measures_outcome"], json!({"state": "complete"}));
    assert_eq!(
        result["members"][0]["measures"],
        json!([{"unavailable": "entity-absent"}])
    );
}

#[test]
fn a_failed_measures_outcome_serves_no_value_or_statistic() {
    let mut failed = record();
    failed.measures_outcome = MeasuresOutcomeV1::Failed("input-deleted".to_owned());
    for condition in &mut failed.conditions {
        condition.measures.clear();
    }
    for member in &mut failed.members {
        member.values.clear();
    }
    let result = rendered(failed);
    assert_eq!(
        result["measures_outcome"],
        json!({"state": "failed", "code": "input-deleted", "retryable": false})
    );
    assert_eq!(result["conditions"][0]["measures"], json!([]));
    assert_eq!(result["members"][0]["measures"], json!([]));
}
