use pos_conformance::counterfactual::claim::CounterfactualClaimV1;
use pos_core::EntityId;

use super::*;
use crate::executor::counterfactual::records::{
    ConditionV1, EnsembleForkRequestV1, EnsembleRequestV1, FailureV1, MemberLabelsV1, ParentCutV1,
};

fn entity() -> Ulid {
    Ulid::from(9_u128)
}

fn measure(field: &str) -> MeasureRequestV1 {
    MeasureRequestV1 {
        state_schema_id: "world.body.v1".to_owned(),
        entity_id: entity(),
        field: field.to_owned(),
    }
}

/// A launch plan of `conditions` conditions with the measures `fields`.
fn plan(conditions: u8, fields: &[&str]) -> EnsemblePlanRecordV1 {
    let fork = |_| EnsembleForkRequestV1 {
        label: "base".to_owned(),
        condition: ConditionV1::Ordinary,
        interventions: Vec::new(),
    };
    let request = EnsembleRequestV1 {
        preview_id: EntityId::new().inner(),
        parent_cut: ParentCutV1 {
            timeline_id: Ulid::from(7_u128),
            seq: 2,
        },
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        forks: (0..conditions).map(fork).collect(),
        measures: fields.iter().map(|field| measure(field)).collect(),
    };
    let digests = vec![[1; 32]; usize::from(conditions)];
    EnsemblePlanRecordV1::launch(&request, [2; 32], &digests)
}

fn result(member: u8, state: MemberStateV1) -> MemberResultV1 {
    let complete = state == MemberStateV1::Complete;
    MemberResultV1 {
        claim_event_id: Ulid::from(3_u128),
        member,
        state,
        timeline_id: Some(Ulid::from(4_u128)),
        fork_generation: Some(1),
        committed_through_tick: Some(12),
        suffix_digest: None,
        cfr1_digest: Some([5; 32]),
        failure: (!complete).then(|| FailureV1 {
            code: "revoked".to_owned(),
            retryable: false,
        }),
        fork_provenance: None,
        labels: MemberLabelsV1::RECOMPUTED,
        ensemble: None,
    }
}

fn results(states: &[MemberStateV1]) -> BTreeMap<u8, MemberResultV1> {
    (0..)
        .zip(states)
        .map(|(member, state)| (member, result(member, *state)))
        .collect()
}

const fn observed(value_micro: i64) -> MeasureValueV1 {
    MeasureValueV1::Observed {
        value_micro,
        observed_seq: 1,
        observed_in_horizon_tick: false,
    }
}

fn build(
    plan: &EnsemblePlanRecordV1,
    states: &[MemberStateV1],
    reading: &MeasureReadingV1,
) -> Option<EnsembleResultRecordV1> {
    ensemble_result(Ulid::from(3_u128), plan, &results(states), reading)
}

fn blocks(record: &EnsembleResultRecordV1, condition: usize) -> &[ConditionMeasureV1] {
    &record.conditions[condition].measures
}

#[test]
fn members_keep_their_own_results_and_values() {
    use MemberStateV1::{Complete, Failed};
    let values = BTreeMap::from([(0, vec![observed(-4)])]);
    let reading = MeasureReadingV1::Values(values);
    let plan = plan(2, &["pos_x"]);
    let Some(record) = build(&plan, &[Complete, Failed], &reading) else {
        std::panic::resume_unwind(Box::new("no record"));
    };
    assert_eq!(record.measures_outcome, MeasuresOutcomeV1::Complete);
    assert_eq!(record.measures[0].unit, "micrometre");
    assert_eq!(record.measures[0].conversion, "measure-micro-v1");
    let first = &record.members[0];
    assert_eq!((first.ordinal, first.condition_index), (0, 0));
    assert_eq!(first.reached_tick, Some(12));
    assert_eq!(first.cfr1_digest, Some([5; 32]));
    assert_eq!(
        first.counterfactual_claim,
        CounterfactualClaimV1::ProfileRecomputation
    );
    assert_eq!(first.values, [observed(-4)]);
    let second = &record.members[1];
    assert_eq!(second.state, Failed);
    assert!(second.values.is_empty());
    assert_eq!(
        (
            record.conditions[1].complete_members,
            record.conditions[1].excluded_members
        ),
        (0, 1)
    );
    assert_eq!(
        blocks(&record, 1)[0].status,
        MeasureStatusV1::InsufficientMembers
    );
    assert!(blocks(&record, 1)[0].distributions.is_empty());
    assert_eq!(blocks(&record, 0)[0].status, MeasureStatusV1::Computed);
    assert_eq!(
        blocks(&record, 0)[0].distributions[0].stats,
        Some(StatsV1 {
            min: -4,
            max: -4,
            sum: -4,
            quantiles: [-4; 5],
        })
    );
    // The record reads back from its own bytes.
    let bytes = record.to_payload();
    assert_eq!(
        bytes.and_then(|bytes| EnsembleResultRecordV1::from_payload(&bytes)),
        Ok(record)
    );
}

#[test]
fn a_block_counts_what_it_leaves_out_and_needs_enough_values() {
    let mut plan = plan(1, &["pos_x"]);
    plan.members = vec![plan.members[0]; 4];
    let states = [MemberStateV1::Complete; 4];
    let unavailable = |reason| MeasureValueV1::Unavailable(reason);
    let values = BTreeMap::from([
        (0, vec![observed(5)]),
        (1, vec![observed(1)]),
        (2, vec![unavailable(UnavailableV1::OutOfRange)]),
        (3, vec![unavailable(UnavailableV1::EntityAbsent)]),
    ]);
    let reading = MeasureReadingV1::Values(values);
    plan.conditions[0].min_complete = 2;
    let block = |plan: &EnsemblePlanRecordV1| {
        build(plan, &states, &reading).map(|record| blocks(&record, 0)[0].clone())
    };
    let computed = block(&plan);
    let distributions = computed.map(|measure| measure.distributions);
    let excluded = distributions.map(|blocks| (blocks[0].count, blocks[0].excluded));
    let expected = ExcludedV1 {
        out_of_range: 1,
        entity_absent: 1,
    };
    assert_eq!(excluded, Some((2, expected)));
    plan.conditions[0].min_complete = 3;
    assert_eq!(
        block(&plan).map(|measure| measure.status),
        Some(MeasureStatusV1::InsufficientMembers)
    );
}

#[test]
fn the_record_and_its_statistics_are_labelled_with_the_tier_of_the_plan() {
    let reading = MeasureReadingV1::Values(BTreeMap::from([(0, vec![observed(5)])]));
    let mut plan = plan(1, &["pos_x"]);
    for tier in [ReplayTierV1::Strict, ReplayTierV1::Recorded] {
        plan.tier = tier;
        let labels = build(&plan, &[MemberStateV1::Complete], &reading)
            .map(|record| (record.tier, blocks(&record, 0)[0].distributions[0].label));
        assert_eq!(labels, Some((tier, tier)));
    }
}

#[test]
fn quantiles_are_the_nearest_rank() {
    let values: Vec<i64> = (1..=16).collect();
    assert_eq!(
        stats(&values),
        Some(StatsV1 {
            min: 1,
            max: 16,
            sum: 136,
            quantiles: [2, 4, 8, 12, 15],
        })
    );
    assert_eq!(stats(&[7]).map(|stats| stats.quantiles), Some([7; 5]));
    assert_eq!(stats(&[]), None);
}

#[test]
fn a_failed_read_reports_no_value_and_no_statistic() {
    let reading = MeasureReadingV1::Failed("input-deleted");
    let plan = plan(1, &["pos_x"]);
    let Some(record) = build(&plan, &[MemberStateV1::Complete], &reading) else {
        std::panic::resume_unwind(Box::new("no record"));
    };
    assert_eq!(
        record.measures_outcome,
        MeasuresOutcomeV1::Failed("input-deleted".to_owned())
    );
    assert_eq!(record.measures.len(), 1);
    assert!(blocks(&record, 0).is_empty());
    assert!(record.members[0].values.is_empty());
}

#[test]
fn a_member_without_a_result_gives_no_record() {
    let reading = MeasureReadingV1::Values(BTreeMap::new());
    assert_eq!(
        build(&plan(2, &[]), &[MemberStateV1::Complete], &reading),
        None
    );
}
