//! The JSON of an Ensemble's result.

use serde_json::{json, Value};

use super::{
    render::{envelope_json, failure_json, joined},
    EnsembleResultViewV1,
};
use crate::{
    decision_preview::route::availability_json,
    executor::counterfactual::records::{
        ConditionMeasureV1, ControlCheckV1, DistributionV1, EnsembleResultRecordV1, ExcludedV1,
        MeasureValueV1, MeasuresOutcomeV1, PairedV1, ResultConditionV1, ResultMemberV1, StatsV1,
        StopReasonV1,
    },
};

const RESULT_SCHEMA_ID: &str = "urn:pigloros:gateway:v1:schema:ensemble-result";

/// The models that the indices of a model set name.
fn models_json(served: &[String], indices: &[u8]) -> Value {
    indices
        .iter()
        .filter_map(|index| served.get(usize::from(*index)))
        .map(String::as_str)
        .collect::<Vec<_>>()
        .into()
}

fn excluded_json(excluded: ExcludedV1) -> Value {
    json!({
        "out_of_range": excluded.out_of_range,
        "entity_absent": excluded.entity_absent,
    })
}

/// The statistics of a block, all null for a block of no value.
fn stats_json(stats: Option<StatsV1>) -> Value {
    let quantiles = stats.map(|stats| {
        let [p10, p25, p50, p75, p90] = stats.quantiles;
        json!({
            "ppm_100000": p10,
            "ppm_250000": p25,
            "ppm_500000": p50,
            "ppm_750000": p75,
            "ppm_900000": p90,
        })
    });
    json!({
        "min": stats.map(|stats| stats.min),
        "max": stats.map(|stats| stats.max),
        "sum": stats.map(|stats| stats.sum),
        "quantiles": quantiles,
    })
}

fn distribution_json(served: &[String], block: &DistributionV1) -> Value {
    let key = block
        .model_set
        .as_deref()
        .map(|set| models_json(served, set));
    let head = json!({
        "label": block.label.as_str(),
        "model_key": key,
        "count": block.count,
        "excluded": excluded_json(block.excluded),
    });
    joined(head, stats_json(block.stats))
}

fn paired_json(served: &[String], block: &PairedV1) -> Value {
    let keys = block.model_sets.as_ref().map(|(condition, control)| {
        json!({
            "condition": models_json(served, condition),
            "control": models_json(served, control),
        })
    });
    let differences: Vec<_> = block
        .differences
        .iter()
        .map(|(replicate_index, difference_micro)| {
            json!({
                "replicate_index": replicate_index,
                "difference_micro": difference_micro,
            })
        })
        .collect();
    let head = json!({
        "label": block.label.as_str(),
        "model_keys": keys,
        "differences": differences,
        "count": block.count,
        "excluded": excluded_json(block.excluded),
    });
    joined(head, stats_json(block.stats))
}

fn condition_measure_json(served: &[String], measure: &ConditionMeasureV1) -> Value {
    let distributions: Vec<_> = measure
        .distributions
        .iter()
        .map(|block| distribution_json(served, block))
        .collect();
    let paired: Vec<_> = measure
        .paired
        .iter()
        .map(|block| paired_json(served, block))
        .collect();
    json!({
        "measure_index": measure.measure_index,
        "status": measure.status.as_str(),
        "exclusion_rate_differs_from_control": measure.exclusion_rate_differs_from_control,
        "distributions": distributions,
        "paired_differences": paired,
    })
}

fn condition_json(condition: &ResultConditionV1) -> Value {
    json!({
        "condition_index": condition.condition_index,
        "label": condition.label,
        "condition": condition.condition.as_str(),
        "common_random_numbers": condition.common_random_numbers,
        "provider_change": condition.provider_change,
        "complete_members": condition.complete_members,
        "excluded_members": condition.excluded_members,
        "exclusion_rate_differs_from_control": condition.exclusion_rate_differs_from_control,
        "mixed_models": condition.mixed_models,
    })
}

fn value_json(value: &MeasureValueV1) -> Value {
    match value {
        MeasureValueV1::Observed {
            value_micro,
            observed_seq,
            observed_in_horizon_tick,
        } => json!({
            "value_micro": value_micro,
            "observed_seq": observed_seq,
            "observed_in_horizon_tick": observed_in_horizon_tick,
        }),
        MeasureValueV1::Unavailable(reason) => json!({"unavailable": reason.as_str()}),
    }
}

/// A member without its result digest, which is never served.
fn member_json(served: &[String], member: &ResultMemberV1) -> Value {
    json!({
        "ordinal": member.ordinal,
        "condition_index": member.condition_index,
        "replicate_index": member.replicate_index,
        "counterfactual_claim": member.counterfactual_claim.as_str(),
        "control_check": member.control_check,
        "state": member.state.as_str(),
        "reached_tick": member.reached_tick,
        "failure": failure_json(member.failure.as_ref()),
        "stop_reason": member.stop_reason.map(StopReasonV1::as_str),
        "served_models": models_json(served, &member.model_set),
        "horizon_bound_ticks": member.horizon_bound_ticks,
    })
}

fn control_check_json(check: &ControlCheckV1) -> Value {
    let outcomes: Vec<_> = check
        .outcomes
        .iter()
        .map(|(outcome_type, slots)| json!({"outcome_type": outcome_type, "slots": slots}))
        .collect();
    let first_non_hit = check
        .first_non_hit
        .as_ref()
        .map(|non_hit| json!({"slot": non_hit.slot, "section": non_hit.section}));
    json!({
        "through_tick": check.through_tick,
        "outcomes": outcomes,
        "first_non_hit": first_non_hit,
        "tainted_residents": check.tainted_residents,
    })
}

fn outcome_json(outcome: &MeasuresOutcomeV1) -> Value {
    match outcome {
        MeasuresOutcomeV1::Complete => json!({"state": "complete"}),
        MeasuresOutcomeV1::Failed(code) => {
            json!({"state": "failed", "code": code, "retryable": false})
        }
    }
}

/// The conditions and members, each with its measured values when `shown`.
fn measured_json(record: &EnsembleResultRecordV1, shown: bool) -> (Vec<Value>, Vec<Value>) {
    let served = &record.served_models;
    let conditions = record.conditions.iter().map(|condition| {
        let base = condition_json(condition);
        if !shown {
            return base;
        }
        let measures: Vec<_> = condition
            .measures
            .iter()
            .map(|measure| condition_measure_json(served, measure))
            .collect();
        joined(base, json!({"measures": measures}))
    });
    let members = record.members.iter().map(|member| {
        let base = member_json(served, member);
        if !shown {
            return base;
        }
        let values: Vec<_> = member.values.iter().map(value_json).collect();
        joined(base, json!({"measures": values}))
    });
    (conditions.collect(), members.collect())
}

/// The availability report: the values that are not shown.
fn withheld_json(record: &EnsembleResultRecordV1, shown: bool) -> Value {
    if shown {
        return availability_json(&[]);
    }
    let entries = |name: &'static str, count: usize| {
        (0..count).map(move |index| {
            json!({"member": format!("/{name}/{index}/measures"), "reason": "unauthorized"})
        })
    };
    let withheld: Vec<_> = entries("conditions", record.conditions.len())
        .chain(entries("members", record.members.len()))
        .collect();
    availability_json(&withheld)
}

/// The `EnsembleResult` resource.
pub(super) fn ensemble_result_json(view: &EnsembleResultViewV1) -> Value {
    let record = &view.read.record;
    let (conditions, members) = measured_json(record, view.values_shown);
    let measures: Vec<_> = record
        .measures
        .iter()
        .map(|measure| {
            json!({
                "state_schema_id": measure.state_schema_id,
                "entity_id": measure.entity_id.to_string(),
                "field": measure.field,
                "unit": measure.unit,
                "conversion": measure.conversion,
            })
        })
        .collect();
    let people_withheld = record
        .people_withheld
        .map(|people| json!({"count": people.count, "from_tick": people.from_tick}));
    let result = json!({
        "availability": withheld_json(record, view.values_shown),
        "tier": record.tier.as_str(),
        "control_check_recorded": record.control_check_recorded,
        "people_after_cut": record.people_after_cut.as_str(),
        "people_withheld": people_withheld,
        "control_check": record.control_check.as_ref().map(control_check_json),
        "conditions": conditions,
        "members": members,
        "measures": measures,
        "measures_outcome": outcome_json(&record.measures_outcome),
    });
    joined(envelope_json(RESULT_SCHEMA_ID, &view.read.resource), result)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
