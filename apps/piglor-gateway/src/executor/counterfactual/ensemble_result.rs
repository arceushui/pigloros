//! The result record of an Ensemble whose members all ended, built from its
//! plan record, their results and the measured values.

use std::collections::BTreeMap;

use ulid::Ulid;

use super::{
    measure::{measure_unit, MEASURE_CONVERSION},
    records::{
        ConditionMeasureV1, DistributionV1, EnsembleConditionPlanV1, EnsemblePlanRecordV1,
        EnsembleResultRecordV1, ExcludedV1, MeasureRequestV1, MeasureStatusV1, MeasureValueV1,
        MeasuresOutcomeV1, MemberResultV1, MemberStateV1, PeopleAfterCutV1, ReplayTierV1,
        ResultConditionV1, ResultMeasureV1, ResultMemberV1, StatsV1, UnavailableV1,
    },
};

/// The points of the quantiles, in parts per million.
const QUANTILE_POINTS: [u64; 5] = [100_000, 250_000, 500_000, 750_000, 900_000];
const MILLION: u64 = 1_000_000;

/// What the measure read gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeasureReadingV1 {
    /// The values of each completed member by ordinal, in measure order.
    Values(BTreeMap<u8, Vec<MeasureValueV1>>),
    /// No value can be reported, with the failure code.
    Failed(&'static str),
}

/// One member's result with its place in the plan and its values.
struct PlacedMemberV1<'a> {
    condition_index: u8,
    result: &'a MemberResultV1,
    values: &'a [MeasureValueV1],
}

/// The result record of an Ensemble without a control, or `None` when a member
/// of the plan has no result.
#[must_use]
pub fn ensemble_result(
    claim_event_id: Ulid,
    plan: &EnsemblePlanRecordV1,
    results: &BTreeMap<u8, MemberResultV1>,
    reading: &MeasureReadingV1,
) -> Option<EnsembleResultRecordV1> {
    let placed = (0..)
        .zip(&plan.members)
        .map(|(ordinal, member)| {
            results.get(&ordinal).map(|result| PlacedMemberV1 {
                condition_index: member.condition_index,
                result,
                values: values_of(reading, ordinal),
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let (measures_outcome, measured) = match reading {
        MeasureReadingV1::Values(_) => (MeasuresOutcomeV1::Complete, plan.measures.len()),
        MeasureReadingV1::Failed(code) => (MeasuresOutcomeV1::Failed((*code).to_owned()), 0),
    };
    let conditions = (0..)
        .zip(&plan.conditions)
        .map(|(index, condition)| result_condition(plan.tier, index, condition, measured, &placed))
        .collect();
    let members = (0..)
        .zip(placed.iter().zip(&plan.members))
        .map(|(ordinal, (member, planned))| ResultMemberV1 {
            ordinal,
            condition_index: planned.condition_index,
            replicate_index: planned.replicate_index,
            counterfactual_claim: member.result.labels.counterfactual_claim,
            control_check: false,
            state: member.result.state,
            reached_tick: member.result.committed_through_tick,
            failure: member.result.failure.clone(),
            stop_reason: member.result.labels.stop_reason,
            cfr1_digest: member.result.cfr1_digest,
            model_set: Vec::new(),
            horizon_bound_ticks: None,
            values: member.values.to_vec(),
        })
        .collect();
    Some(EnsembleResultRecordV1 {
        claim_event_id,
        tier: plan.tier,
        control_check_recorded: false,
        people_after_cut: PeopleAfterCutV1::Absent,
        people_withheld: None,
        control_check: None,
        served_models: Vec::new(),
        measures: plan.measures.iter().map(result_measure).collect(),
        measures_outcome,
        conditions,
        members,
    })
}

/// The values of a member, which only a completed one has.
fn values_of(reading: &MeasureReadingV1, ordinal: u8) -> &[MeasureValueV1] {
    match reading {
        MeasureReadingV1::Values(values) => values.get(&ordinal).map_or(&[], Vec::as_slice),
        MeasureReadingV1::Failed(_) => &[],
    }
}

fn result_measure(measure: &MeasureRequestV1) -> ResultMeasureV1 {
    ResultMeasureV1 {
        state_schema_id: measure.state_schema_id.clone(),
        entity_id: measure.entity_id,
        field: measure.field.clone(),
        unit: measure_unit(&measure.field).unwrap_or_default().to_owned(),
        conversion: MEASURE_CONVERSION.to_owned(),
    }
}

fn result_condition(
    tier: ReplayTierV1,
    condition_index: u8,
    condition: &EnsembleConditionPlanV1,
    measure_count: usize,
    placed: &[PlacedMemberV1<'_>],
) -> ResultConditionV1 {
    let members: Vec<_> = placed
        .iter()
        .filter(|member| member.condition_index == condition_index)
        .collect();
    let complete: Vec<_> = members
        .iter()
        .filter(|member| member.result.state == MemberStateV1::Complete)
        .collect();
    let complete_members = count_of(complete.len());
    let enough = complete_members >= condition.min_complete;
    let measures = (0..)
        .zip(0..measure_count)
        .map(|(measure_index, position)| {
            let values: Vec<_> = complete
                .iter()
                .filter_map(|member| member.values.get(position))
                .collect();
            let block = distribution(tier, &values)
                .filter(|block| enough && block.count >= condition.min_complete);
            ConditionMeasureV1 {
                measure_index,
                status: if block.is_some() {
                    MeasureStatusV1::Computed
                } else {
                    MeasureStatusV1::InsufficientMembers
                },
                exclusion_rate_differs_from_control: false,
                distributions: block.into_iter().collect(),
                paired: Vec::new(),
            }
        })
        .collect();
    ResultConditionV1 {
        condition_index,
        label: condition.label.clone(),
        condition: condition.condition,
        common_random_numbers: true,
        provider_change: None,
        complete_members,
        excluded_members: count_of(members.len() - complete.len()),
        exclusion_rate_differs_from_control: false,
        mixed_models: false,
        measures,
    }
}

/// A count of members, of which there are at most sixteen.
fn count_of(members: usize) -> u8 {
    u8::try_from(members).unwrap_or(u8::MAX)
}

/// The distribution of the values under the label of their tier, or `None` when
/// none is available.
fn distribution(label: ReplayTierV1, values: &[&MeasureValueV1]) -> Option<DistributionV1> {
    let mut excluded = ExcludedV1::default();
    let mut available = Vec::new();
    for value in values {
        match value {
            MeasureValueV1::Observed { value_micro, .. } => available.push(*value_micro),
            MeasureValueV1::Unavailable(UnavailableV1::OutOfRange) => excluded.out_of_range += 1,
            MeasureValueV1::Unavailable(UnavailableV1::EntityAbsent) => {
                excluded.entity_absent += 1;
            }
        }
    }
    available.sort_unstable();
    stats(&available).map(|stats| DistributionV1 {
        label,
        model_set: None,
        count: count_of(available.len()),
        excluded,
        stats: Some(stats),
    })
}

/// The statistics of `sorted` values, or `None` for none.
fn stats(sorted: &[i64]) -> Option<StatsV1> {
    let (min, max) = sorted.first().zip(sorted.last())?;
    let count = sorted.len() as u64;
    let quantiles = QUANTILE_POINTS.map(|point| {
        let rank = (point * count).div_ceil(MILLION).max(1);
        let index = usize::try_from(rank - 1).unwrap_or_default();
        sorted.get(index).copied().unwrap_or_default()
    });
    Some(StatsV1 {
        min: *min,
        max: *max,
        sum: sorted.iter().sum(),
        quantiles,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
